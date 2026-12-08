// Included for each source, after `source_startup_tests.rs`: the metric kinds and log
// levels an operator sees for agent outages, withdrawals and flapping streams.
use crate::observability::capture::{self, Level};

/// Records error kinds and the time of each steady-state reconnect.
struct Observed {
    errors: mpsc::UnboundedSender<MetricsErrorKind>,
    reconnects: mpsc::UnboundedSender<tokio::time::Instant>,
}

impl MetricsRecorder for Observed {
    fn record_update(&self) {}
    fn record_reconnect(&self) {
        let _sent = self.reconnects.send(tokio::time::Instant::now());
    }
    fn record_error(&self, kind: MetricsErrorKind) {
        let _sent = self.errors.send(kind);
    }
}

struct ObservedRx {
    errors: mpsc::UnboundedReceiver<MetricsErrorKind>,
    reconnects: mpsc::UnboundedReceiver<tokio::time::Instant>,
}

fn observed() -> (Arc<Observed>, ObservedRx) {
    let (errors_tx, errors) = mpsc::unbounded_channel();
    let (reconnects_tx, reconnects) = mpsc::unbounded_channel();
    (
        Arc::new(Observed {
            errors: errors_tx,
            reconnects: reconnects_tx,
        }),
        ObservedRx { errors, reconnects },
    )
}

fn drain_unbounded(errors: &mut mpsc::UnboundedReceiver<MetricsErrorKind>) -> Vec<MetricsErrorKind> {
    std::iter::from_fn(|| errors.try_recv().ok()).collect()
}

#[tokio::test]
async fn initial_permission_denied_records_its_own_kind() {
    let server = support::server(vec![Step::Headers(tonic::Code::PermissionDenied), Step::Valid])
        .await;
    let (metrics, mut rx) = observed();
    let source = watchdog(
        Source::builder()
            .endpoint(&server.endpoint)
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .metrics(metrics)
            .build(),
    )
    .await
    .unwrap();
    assert_eq!(
        drain_unbounded(&mut rx.errors),
        [
            MetricsErrorKind::PermissionDenied,
            MetricsErrorKind::InitialSyncFailed
        ]
    );
    assert_eq!(MetricsErrorKind::PermissionDenied.as_str(), "permission_denied");
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test]
async fn permission_denied_withdrawal_has_its_own_kind_and_logs_the_transition_once() {
    let denied = Step::Headers(tonic::Code::PermissionDenied);
    let server =
        support::server(vec![Step::Valid, denied, denied, denied, denied, Step::Valid]).await;
    let logs = capture::start();
    let (metrics, mut rx) = observed();
    let source = watchdog(
        Source::builder()
            .endpoint(&server.endpoint)
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .metrics(metrics)
            .build(),
    )
    .await
    .unwrap();
    let mut updates = source.updated();

    for _ in 0..4 {
        assert_eq!(
            watchdog(rx.errors.recv()).await.unwrap(),
            MetricsErrorKind::PermissionDenied,
            "a withdrawal is not a connection failure"
        );
    }
    // Withdrawal (revision 1), then reauthorization by the next valid response.
    while watchdog(updates.changed()).await.unwrap() < 2 {}
    assert!(source.state().withdrawal().is_none());
    watchdog(source.shutdown()).await.unwrap();

    assert_eq!(drain_unbounded(&mut rx.errors), []);
    let withdrawn = logs.lines(Level::Warn, "withdrawn");
    assert_eq!(withdrawn.len(), 1, "{:?}", logs.all(""));
    for line in &withdrawn {
        assert!(line.contains("permission denied"), "{line}");
        assert!(
            !line.contains("required RPC unavailable"),
            "the agent's status text is never logged: {line}"
        );
    }
    assert_eq!(
        logs.count(Level::Info, "reauthorized"),
        1,
        "{:?}",
        logs.all("")
    );
}

/// An agent that re-sends the held material on every new stream, then fails or closes it.
#[tokio::test]
async fn flapping_stream_backs_off_and_warns_three_times() {
    for (step, line) in [
        (
            Step::ValidThenTrailers(tonic::Code::Unavailable),
            "Workload API stream error",
        ),
        (Step::ValidThenEof, "Workload API stream ended"),
    ] {
        let server = support::server(vec![step]).await;
        let logs = capture::start();
        let (metrics, mut rx) = observed();
        let source = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_millis(4), Duration::from_millis(128))
                .metrics(metrics)
                .build(),
        )
        .await
        .unwrap();

        let first = watchdog(rx.reconnects.recv()).await.unwrap();
        let mut last = first;
        for _ in 0..7 {
            last = tokio::time::timeout(Duration::from_secs(5), rx.reconnects.recv())
                .await
                .unwrap()
                .unwrap();
        }
        watchdog(source.shutdown()).await.unwrap();

        // An unchanged re-delivery does not reset the backoff: 4+8+16+32+64+128+128 ms,
        // less up to 10% jitter, between the first and the eighth reconnect.
        let elapsed = last - first;
        assert!(
            elapsed >= Duration::from_millis(300),
            "{step:?}: backoff did not grow: {elapsed:?}"
        );
        assert_eq!(logs.count(Level::Warn, line), 3, "{step:?}: {:?}", logs.all(line));
        assert!(
            logs.count(Level::Debug, line) >= 5,
            "{step:?}: {:?}",
            logs.all(line)
        );
        let connected = logs.count(Level::Info, "phase=Supervisor");
        assert!(
            connected <= 1,
            "{step:?}: repeated reconnects are logged at debug: {:?}",
            logs.all("phase=Supervisor")
        );
    }
}

/// A long client-creation outage warns again periodically, and its end is logged at info.
#[tokio::test]
async fn long_outage_warns_periodically_and_logs_recovery() {
    let server = support::server(vec![Step::Valid]).await;
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let factory: Factory = {
        let down = Arc::clone(&down);
        let endpoint = server.endpoint.clone();
        Arc::new(move || {
            let down = down.load(Ordering::SeqCst);
            let endpoint = endpoint.clone();
            Box::pin(async move {
                if down {
                    Err(WorkloadApiError::from_status(tonic::Status::unavailable(
                        "agent down",
                    )))
                } else {
                    crate::WorkloadApiClient::connect_to(endpoint).await
                }
            })
        })
    };
    let logs = capture::start();
    let (metrics, mut rx) = observed();
    let source = watchdog(
        Source::builder()
            .client_factory(factory)
            .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(500))
            .metrics(metrics)
            .build(),
    )
    .await
    .unwrap();
    // Every client the supervisor creates fails until the agent is back.
    down.store(true, Ordering::SeqCst);
    assert_eq!(
        watchdog(rx.errors.recv()).await.unwrap(),
        MetricsErrorKind::ClientCreation
    );

    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(30 * 60)).await;
    tokio::time::resume();
    let warned = logs.lines(Level::Warn, "Failed to create WorkloadApiClient");
    assert!(
        warned.len() >= 3 + 5,
        "expected a warning every 5 minutes after the first three: {warned:?}"
    );
    for line in warned.iter().skip(3) {
        assert!(
            line.contains("consecutive_failures=") && line.contains("outage_secs="),
            "{line}"
        );
    }

    down.store(false, Ordering::SeqCst);
    let recovered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let lines = logs.lines(Level::Info, "recovered after");
            if !lines.is_empty() {
                break lines;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recovery is logged at info");
    assert_eq!(recovered.len(), 1, "{recovered:?}");
    assert!(
        recovered.iter().all(|line| line.contains("consecutive failures")),
        "{recovered:?}"
    );
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test]
async fn client_creation_failure_names_the_endpoint() {
    let unavailable = support::UnavailableTcp::new().await;
    let addr = unavailable.addr();
    let logs = capture::start();
    let _timeout = watchdog(
        Source::builder()
            .endpoint(format!("tcp://{addr}"))
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .initial_sync_timeout(Duration::from_millis(50))
            .build(),
    )
    .await
    .unwrap_err();
    let warned = logs.lines(Level::Warn, "Failed to create WorkloadApiClient");
    assert_ne!(warned.len(), 0);
    for line in &warned {
        assert!(line.contains(&format!("endpoint=tcp://{addr}")), "{line}");
    }
    drop(unavailable);
}

/// An agent that accepts the material RPC and then fails its first message: initial sync
/// warns three times, then logs at debug, with a warning every five minutes.
#[tokio::test(start_paused = true)]
async fn initial_sync_first_message_failures_warn_three_times_then_periodically() {
    for (step, line) in [
        (
            Step::Trailers(tonic::Code::Unavailable),
            "Initial sync: Workload API stream error",
        ),
        (Step::Eof, "Initial sync: Workload API stream ended"),
        (
            Step::Malformed,
            "Initial sync: Rejected response on Workload API stream",
        ),
        (
            Step::NoIdentityTrailers,
            "Initial sync: No identity issued on Workload API stream",
        ),
        // "Initial X509 context rejected" or "Initial JWT bundle set rejected".
        (Step::Valid, " rejected"),
    ] {
        let (mut server, factory) = support::serve_duplex(vec![step]);
        // The mock logs each RPC to a bounded channel; this test makes ~180 of them.
        let mut calls = std::mem::replace(&mut server.calls, mpsc::channel(1).1);
        tokio::spawn(async move { while calls.recv().await.is_some() {} });
        let logs = capture::start();
        let mut builder = Source::builder()
            .client_factory(factory)
            .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(10))
            .initial_sync_timeout(Duration::from_secs(30 * 60));
        if matches!(step, Step::Valid) {
            // The first context arrives and is rejected at validation.
            builder = reject_initial_material(builder);
        }
        let error = Box::pin(builder.build()).await.unwrap_err();
        assert!(
            matches!(error, SourceError::InitialSyncTimeout { .. }),
            "{step:?}: {error:?}"
        );

        let warned = logs.count(Level::Warn, line);
        let repeated = logs.count(Level::Debug, line);
        // At least one attempt every 10 s for 30 minutes: three warnings, then one per
        // five minutes after the last.
        assert!(
            (3..=3 + 6).contains(&warned) && repeated >= 100,
            "{step:?}: warn={warned}, debug={repeated}"
        );
        for line in logs.lines(Level::Warn, line).iter().skip(3) {
            assert!(
                line.contains("consecutive_failures=") && line.contains("outage_secs="),
                "{line}"
            );
        }
        assert!(
            logs.count(Level::Info, "phase=InitialSync") <= 1,
            "{step:?}: repeated attempts log the connection at debug"
        );
    }
}

/// The recovery line counts failures of every kind during initial sync.
#[tokio::test(start_paused = true)]
async fn initial_sync_recovery_counts_first_message_failures() {
    let (_server, factory) = support::serve_duplex(vec![
        Step::Trailers(tonic::Code::Unavailable),
        Step::Eof,
        Step::Malformed,
        Step::NoIdentityTrailers,
        Step::Headers(tonic::Code::Unavailable),
        Step::Valid,
    ]);
    let logs = capture::start();
    let source = Box::pin(
        Source::builder()
            .client_factory(factory)
            .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(10))
            .build(),
    )
    .await
    .unwrap();
    let recovered = logs.lines(Level::Info, "Initial sync succeeded after");
    assert_eq!(
        recovered,
        [format!(
            "Initial sync succeeded after 5 consecutive failures over {}s",
            recovered
                .first()
                .and_then(|line| line.rsplit(' ').next())
                .and_then(|secs| secs.strip_suffix('s'))
                .unwrap_or("?")
        )],
        "{:?}",
        logs.all("Initial sync")
    );
    source.shutdown().await.unwrap();
}
