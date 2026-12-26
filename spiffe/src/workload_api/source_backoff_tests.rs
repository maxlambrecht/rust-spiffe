// Included for each source: every wait between attempts is within `reconnect_backoff`.

use super::ReconnectConfig;
use crate::workload_api::lifecycle_test_support::Factory;
use crate::workload_api::sequence_test_support::check_random;
use crate::workload_api::startup_test_support::{serve_duplex, Step};
use crate::workload_api::supervisor_common::{next_backoff, next_backoff_for_no_identity};
use crate::WorkloadApiError;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::TestCaseResult;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// Two bounds in any order, whether the agent issues no identity at each attempt, and the seed
/// of the jitter.
type Delays = (Duration, Duration, Vec<bool>, u64);

fn bound() -> impl Strategy<Value = Duration> {
    prop_oneof![
        select(vec![0, 1, 10, 30, 60, u64::MAX]).prop_map(Duration::from_secs),
        (0..5_000_000u64).prop_map(Duration::from_nanos),
        (0..100_000u64).prop_map(Duration::from_millis),
        Just(Duration::MAX),
    ]
}

fn delays() -> impl Strategy<Value = Delays> {
    let bounds = prop_oneof![
        1 => bound().prop_map(|bound| (bound, bound)),
        3 => (bound(), bound()),
    ];
    let attempts = prop::collection::vec(any::<bool>(), 1..=30);
    (bounds, attempts, any::<u64>()).prop_map(|((a, b), attempts, seed)| (a, b, attempts, seed))
}

fn check_delays((a, b, attempts, seed): &Delays) -> TestCaseResult {
    fastrand::seed(*seed);
    let range = ReconnectConfig::new(*a, *b).normalize();
    let (min, max) = (range.min_backoff, range.max_backoff);
    let mut delay = min;
    for no_identity in attempts {
        let highest = if *no_identity {
            delay = next_backoff_for_no_identity(delay, min, max);
            max.min(Duration::from_secs(10).max(min.saturating_add(min / 9)))
        } else {
            delay = next_backoff(delay, min, max);
            max
        };
        prop_assert!(
            (min..=highest).contains(&delay),
            "{delay:?} is not in {min:?}..={highest:?}"
        );
    }
    Ok(())
}

#[test]
fn every_delay_is_within_any_configured_range() {
    check_random(&delays(), check_delays);
}

/// How the agent answers one attempt. `None` fails to create the client.
type Attempt = Option<Step>;
const NO_CLIENT: Attempt = None;
const NO_IDENTITY: Attempt = Some(Step::NoIdentity);
const UNAVAILABLE: Attempt = Some(Step::Headers(tonic::Code::Unavailable));

/// Builds a source, lets it lose its stream, and returns the waits of both phases.
async fn waits(
    (min, max): (Duration, Duration),
    startup: Vec<Attempt>,
    supervised: Vec<Attempt>,
) -> [Vec<Duration>; 2] {
    let in_startup = startup.len();
    let script: Vec<Attempt> = startup.into_iter().chain(supervised).collect();

    let (_server, connect) = serve_duplex(script.iter().copied().flatten().collect());
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let (started, expected) = (Arc::clone(&attempts), script.len());
    let factory: Factory = Arc::new(move || {
        let mut started = started.lock().unwrap();
        let attempt = script.get(started.len()).copied().flatten();
        started.push(Instant::now());
        drop(started);
        if attempt.is_some() {
            connect()
        } else {
            Box::pin(async { Err(WorkloadApiError::EmptyResponse) })
        }
    });
    let source = Box::pin(
        Source::builder()
            .client_factory(factory)
            .reconnect_backoff(min, max)
            .build(),
    )
    .await
    .unwrap();
    // Long enough for every attempt. The clock is paused.
    tokio::time::sleep(max * 30).await;
    source.shutdown().await.unwrap();

    let attempts = std::mem::take(&mut *attempts.lock().unwrap());
    assert_eq!(attempts.len(), expected);
    let (startup, supervised) = attempts.split_at(in_startup);
    // Failures take no time, so the time between two attempts is the wait.
    let between = |attempts: &[Instant]| {
        let pairs = attempts.iter().zip(attempts.iter().skip(1));
        pairs.map(|(before, after)| *after - *before).collect()
    };
    [between(startup), between(supervised)]
}

/// Tokio's timers have a resolution of 1 ms.
const TIMER: Duration = Duration::from_millis(2);

#[tokio::test(start_paused = true)]
async fn every_wait_is_within_the_configured_range() {
    let startup = vec![
        NO_CLIENT,
        NO_IDENTITY,
        NO_IDENTITY,
        UNAVAILABLE,
        UNAVAILABLE,
        UNAVAILABLE,
        Some(Step::Valid),
    ];
    let supervised = vec![
        // Repeats the held material, so the backoff isn't reset.
        Some(Step::ValidThenEof),
        NO_CLIENT,
        NO_CLIENT,
        NO_IDENTITY,
        NO_IDENTITY,
        UNAVAILABLE,
        UNAVAILABLE,
        // Ends the withdrawal, so the backoff is reset.
        Some(Step::ValidThenEof),
        UNAVAILABLE,
        Some(Step::Valid),
    ];
    let mut wrong = Vec::new();
    // No room for jitter, and a minimum above the 10 s limit while no identity is issued.
    for (min, max) in [(10, 10), (15, 300)] {
        let (min, max) = (Duration::from_secs(min), Duration::from_secs(max));
        let [startup, supervised] =
            waits((min, max), startup.clone(), supervised.clone()).await;
        for (phase, waits) in [("startup", startup), ("lost stream", supervised)] {
            let previous = std::iter::once(&min).chain(&waits);
            // The backoff doubles at most twice between two waits.
            let in_range = |(wait, previous): (&Duration, &Duration)| {
                (min..=max.min(*previous * 4) + TIMER).contains(wait)
            };
            if !waits.iter().zip(previous).all(in_range) {
                wrong.push(format!("{phase}, {min:?} to {max:?}: {waits:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A minimum above the 10 s limit must not make a fleet of unregistered workloads retry in step.
#[tokio::test(start_paused = true)]
async fn waits_without_an_identity_vary_just_above_a_high_minimum() {
    let (min, max) = (Duration::from_secs(30), Duration::from_secs(60));
    let startup = [vec![NO_IDENTITY; 10], vec![Some(Step::Valid)]].concat();
    let supervised = [vec![Some(Step::ValidThenEof)], startup.clone()].concat();
    for waits in waits((min, max), startup, supervised).await {
        let range = min..=min + min / 9 + TIMER;
        assert!(waits.iter().all(|wait| range.contains(wait)), "{waits:?}");
        let different: std::collections::HashSet<_> = waits.iter().collect();
        assert!(different.len() > waits.len() / 2, "in step: {waits:?}");
    }
}
