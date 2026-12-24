//! `JwtSource` under random sequences of agent responses, compared with a small model.
//!
//! The model follows the documentation: "Updates, rejections and withdrawal", "Empty values" and
//! "Shutdown" on [`JwtSource`], [`JwtSourceState`], `JwtSourceBuilder::reconnect_backoff` for the
//! waits, and `docs/security-model.md`. If it disagrees with the source, one of the two is wrong:
//! don't adjust the model to the source.
//!
//! The source is a real one, from its builder to its supervisor. Only the agent is fake, on an
//! in-process connection, and the clock is paused, so waits take no time. One thread drives
//! everything, so this can't find races. The agent answers only the bundle stream; that JWT-SVID
//! fetches don't affect the bundles is tested in `source.rs`.
//!
//! The cases and the seed are fixed, so a failure repeats on every run, unless it depends on the
//! order in which the source reads the `bundles` map, which is random. On failure, the test
//! prints a reduced sequence that can be copied into a regression test, next to the ones at the
//! end of this file. To try other sequences, change `SEED` in `sequence_test_support.rs`.

use super::*;
use crate::workload_api::client::JwtBundlesUpdateError;
use crate::workload_api::pb::workload::JwtBundlesResponse;
use crate::workload_api::sequence_test_support::{
    check_random, run_paused, Agent, Backoff, Failure, INITIAL_SYNC_TIMEOUT, MAX_BACKOFF,
    MIN_BACKOFF,
};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::TestCaseResult;
use std::collections::BTreeMap;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use Edit::{Remove, RemoveAll, RemoveKey, Set, SetKey, SwapKeys};
use Event::{Close, Disconnect, Respond};
use Failure::{Denied, InvalidArgument, NoIdentity, Unavailable, Unimplemented};
use Value::{Empty, Keys, Malformed};

const DOMAINS: [&str; 4] = ["example.org", "other.org", THIRD, "fourth.org"];
/// The agent names this one by its SPIFFE ID.
const THIRD: &str = "third.org";
/// Map keys that name no trust domain: a SPIFFE ID with a path doesn't either.
const NO_DOMAIN: [&str; 2] = ["Not A Trust Domain", "spiffe://example.org/path"];

const KIDS: [&str; 3] = ["k1", "k2", "k3"];
/// The coordinates of P-256 public keys. A key is an index into this.
const KEYS: [(&str, &str); 3] = [
    (
        "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
        "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM",
    ),
    (
        "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
    ),
    (
        "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    ),
];

fn jwk(kid: &str, key: usize) -> serde_json::Value {
    let (x, y) = KEYS.get(key).unwrap();
    serde_json::json!({ "kid": kid, "kty": "EC", "crv": "P-256", "x": x, "y": y })
}

#[derive(Clone, Debug)]
struct Sequence {
    /// Failed attempts before the first response.
    refused: Vec<Failure>,
    /// The first response, as edits of an empty one.
    first: Vec<Edit>,
    events: Vec<Event>,
}

#[derive(Clone, Debug)]
enum Event {
    /// The last accepted response with these edits. Without any, it is repeated.
    Respond(Vec<Edit>),
    /// The stream ends or fails, and then these attempts to open another fail.
    Disconnect(Option<Failure>, Vec<Failure>),
    /// The application closes the source. The events after it arrive as if the supervisor had
    /// received them just before.
    Close,
}

/// A change to a response. The first field is a key of its `bundles` map.
#[derive(Clone, Debug)]
enum Edit {
    Set(&'static str, Value),
    Remove(&'static str),
    RemoveAll,
    /// Adds the key or replaces the one with its `kid`, in a new bundle if there is none.
    SetKey(&'static str, &'static str, usize),
    RemoveKey(&'static str, &'static str),
    /// Swaps the keys of the first two `kid`s.
    SwapKeys(&'static str),
}

/// A value of the `bundles` map.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    /// A JWK Set, as pairs of `kid` and key. Without any, it is still valid.
    Keys(Vec<(&'static str, usize)>),
    /// Zero-length, which isn't a JWK Set.
    Empty,
    Malformed,
}

#[derive(Clone, Default)]
struct Response(BTreeMap<&'static str, Value>);

impl Response {
    fn edited(&self, edits: &[Edit]) -> Self {
        let mut response = self.clone();
        for edit in edits {
            response.edit(edit);
        }
        response
    }

    fn edit(&mut self, edit: &Edit) {
        match edit {
            Set(name, value) => {
                self.0.insert(name, value.clone());
            }
            Remove(name) => {
                self.0.remove(name);
            }
            RemoveAll => self.0.clear(),
            SetKey(name, kid, key) => {
                let value = self.0.entry(name).or_insert_with(|| Keys(vec![]));
                if let Keys(keys) = value {
                    keys.retain(|(known, _)| known != kid);
                    keys.push((kid, *key));
                }
            }
            RemoveKey(name, kid) => {
                if let Some(Keys(keys)) = self.0.get_mut(name) {
                    keys.retain(|(known, _)| known != kid);
                }
            }
            SwapKeys(name) => {
                if let Some(Keys(keys)) = self.0.get_mut(name) {
                    if let [(_, first), (_, second), ..] = keys.as_mut_slice() {
                        std::mem::swap(first, second);
                    }
                }
            }
        }
    }

    fn wire(&self) -> JwtBundlesResponse {
        let bundles = self.0.iter().map(|(name, value)| {
            let name = match *name {
                THIRD => format!("spiffe://{THIRD}"),
                name => name.to_owned(),
            };
            let value = match value {
                Keys(keys) => {
                    let keys: Vec<_> = keys.iter().map(|(kid, key)| jwk(kid, *key)).collect();
                    serde_json::json!({ "keys": keys }).to_string()
                }
                Empty => String::new(),
                Malformed => "{}".to_owned(),
            };
            (name, value.into())
        });
        JwtBundlesResponse {
            bundles: bundles.collect(),
        }
    }
}

/// The key of each `kid`, for each trust domain.
type Bundles = BTreeMap<&'static str, Bundle>;
type Bundle = BTreeMap<&'static str, usize>;

/// What the documentation says about the source.
#[derive(Default)]
struct Model {
    held: Bundles,
    /// The denial that withdrew the bundles.
    withdrawn: Option<Failure>,
    closed: bool,
    revision: u64,
    rejections: u64,
    /// What the last rejected response had: `Empty` or `Malformed`.
    rejected: Option<Value>,
    /// Whether the source gave up the open stream.
    reconnects: bool,
    backoff: Backoff,
}

impl Model {
    /// Returns whether the source accepts the response.
    fn respond(&mut self, response: &Response) -> bool {
        if self.closed {
            return false;
        }
        let accepted = Self::accepted(response);
        let emptied = response.0.is_empty() || response.0.values().any(|value| *value == Empty);
        let changed = if let Some(bundles) = &accepted {
            self.rejections = 0;
            self.rejected = None;
            let changed = self.withdrawn.take().is_some() || *bundles != self.held;
            if changed {
                self.held.clone_from(bundles);
                self.backoff.reset();
            }
            changed
        } else {
            self.rejections += 1;
            self.rejected = Some(if emptied { Empty } else { Malformed });
            let before = self.held.clone();
            self.drop_emptied(response);
            self.withdrawn.is_none() && self.held != before
        };
        self.revision += u64::from(changed);
        // The stream is documented to stay open after an empty value. That a malformed response
        // ends it is only what the source does today.
        self.reconnects = accepted.is_none() && !emptied;
        accepted.is_some()
    }

    /// All of a response, or nothing if it has no entries or one key or value in it is invalid.
    fn accepted(response: &Response) -> Option<Bundles> {
        let bundles = response.0.iter().map(|(name, value)| match value {
            Keys(keys) if DOMAINS.contains(name) => Some((*name, keys.iter().copied().collect())),
            _ => None,
        });
        let bundles: Bundles = bundles.collect::<Option<_>>()?;
        (!bundles.is_empty()).then_some(bundles)
    }

    /// An empty map drops every bundle. A zero-length value drops the one of its trust domain,
    /// or every one if its key names none.
    fn drop_emptied(&mut self, response: &Response) {
        if response.0.is_empty() {
            self.held.clear();
        }
        for (name, _) in response.0.iter().filter(|(_, value)| **value == Empty) {
            if DOMAINS.contains(name) {
                self.held.remove(name);
            } else {
                self.held.clear();
            }
        }
    }

    /// Only a denial withdraws the bundles. Every failure is retried, `InvalidArgument` and
    /// `Unimplemented` included.
    fn fail(&mut self, failure: Failure) {
        if matches!(failure, Denied | NoIdentity) && self.withdrawn.is_none() && !self.closed {
            self.withdrawn = Some(failure);
            self.revision += 1;
        }
    }

    fn check(&self, source: &JwtSource, notified: u64) -> TestCaseResult {
        let state = source.state();
        let held = match self.withdrawn {
            None => Ok(self.held.clone()),
            withdrawn => Err(withdrawn),
        };
        let bundles = state.bundle_set().map(|set| known_bundles(&set));
        prop_assert_eq!(
            bundles.map_err(|e| denial(&e)),
            held.clone(),
            "held bundles"
        );
        let withdrawal = state.withdrawal().map(|reason| known_denial(reason));
        prop_assert_eq!(withdrawal, self.withdrawn, "withdrawal");
        prop_assert_eq!(state.revision(), self.revision, "revision");
        prop_assert_eq!(notified, self.revision, "notifications");
        prop_assert_eq!(
            state.consecutive_rejections(),
            self.rejections,
            "rejections"
        );
        let rejected = state.last_rejection().map(|rejection| match rejection {
            JwtUpdateRejection::MissingRequiredField { .. } => Empty,
            _ => Malformed,
        });
        prop_assert_eq!(&rejected, &self.rejected, "last rejection");
        prop_assert_eq!(state.is_closed(), self.closed, "closed");
        let usable = held.iter().flat_map(Bundles::values).any(|b| !b.is_empty());
        prop_assert_eq!(state.is_usable(), usable, "usable");
        prop_assert_eq!(source.is_healthy(), usable && !self.closed, "healthy");

        // The source's own getters fail once it is closed.
        let served = if self.closed { Err(None) } else { held };
        let bundles = source.bundle_set().map(|set| known_bundles(&set));
        prop_assert_eq!(
            bundles.map_err(|e| denial(&e)),
            served.clone(),
            "bundle_set()"
        );
        for name in DOMAINS {
            let domain = TrustDomain::new(name)?;
            let bundle = source.bundle_for_trust_domain(&domain);
            let bundle = bundle.map(|bundle| bundle.map(|b| known_bundle(&domain, &b).1));
            let expected = served.clone().map(|held| held.get(name).cloned());
            prop_assert_eq!(
                bundle.map_err(|e| denial(&e)),
                expected,
                "bundle of {}",
                name
            );
        }
        Ok(())
    }
}

fn known_bundles(set: &JwtBundleSet) -> Bundles {
    let bundles = set
        .iter()
        .map(|(domain, bundle)| known_bundle(domain, bundle));
    let bundles: Bundles = bundles.collect();
    assert_eq!(bundles.len(), set.len(), "one bundle for each trust domain");
    bundles
}

fn known_bundle(domain: &TrustDomain, bundle: &JwtBundle) -> (&'static str, Bundle) {
    assert_eq!(
        bundle.trust_domain(),
        domain,
        "the bundle's own trust domain"
    );
    let keys = KIDS.into_iter().filter_map(|kid| {
        let authority = bundle.find_jwt_authority(kid)?;
        assert_eq!(authority.key_id(), kid, "the authority's own `kid`");
        let held: serde_json::Value = serde_json::from_slice(authority.jwk_json()).unwrap();
        let key = (0..KEYS.len()).find(|key| jwk(kid, *key) == held);
        Some((kid, key.expect("a JWK that some response contained")))
    });
    let keys: Bundle = keys.collect();
    let count = bundle.jwt_authorities().count();
    assert_eq!(count, keys.len(), "one authority for each `kid`");
    let mut names = DOMAINS.into_iter();
    (names.find(|name| *name == domain.as_str()).unwrap(), keys)
}

/// The denial behind a getter's error, or `None` if the source is closed.
fn denial(error: &JwtSourceError) -> Option<Failure> {
    match error {
        JwtSourceError::Closed => None,
        JwtSourceError::Withdrawn(reason) => Some(known_denial(reason)),
        other => panic!("{other}"),
    }
}

fn known_denial(reason: &WorkloadApiError) -> Failure {
    match reason {
        WorkloadApiError::PermissionDenied(_) => Denied,
        WorkloadApiError::NoIdentityIssued => NoIdentity,
        other => panic!("{other}"),
    }
}

fn check(sequence: &Sequence) -> TestCaseResult {
    run_paused(run(sequence))
}

async fn run(sequence: &Sequence) -> TestCaseResult {
    let mut last = Response::default().edited(&sequence.first);
    let mut model = Model {
        held: Model::accepted(&last).expect("a valid first response"),
        ..Model::default()
    };

    let (factory, mut agent) = Agent::start();
    let build = JwtSource::builder()
        .client_factory(factory)
        .reconnect_backoff(MIN_BACKOFF, MAX_BACKOFF)
        .initial_sync_timeout(INITIAL_SYNC_TIMEOUT)
        .build();
    let (source, ()) = tokio::join!(build, async {
        for refusal in &sequence.refused {
            agent.answer(Some(*refusal)).await;
        }
        agent.answer(None).await;
        agent.send(Some(Ok(last.wire()))).await;
    });
    let source = source?;
    // The supervisor opens its own stream.
    agent.answer(None).await;
    let updates = source.updated();
    model.check(&source, updates.last())?;

    for event in &sequence.events {
        let mut failed_at = Instant::now();
        let mut refused = [].as_slice();
        let message = match event {
            Respond(edits) => {
                let response = last.edited(edits);
                let message = Ok(response.wire());
                if model.respond(&response) {
                    last = response;
                }
                Some(message)
            }
            Disconnect(end, then) => {
                end.iter()
                    .chain(then)
                    .for_each(|failure| model.fail(*failure));
                refused = then;
                model.reconnects = true;
                end.map(|failure| Err(failure.status()))
            }
            Close => {
                source.shutdown().await?;
                model.closed = true;
                None
            }
        };
        if model.closed {
            deliver_late(&source, message).await;
        } else {
            agent.send(message).await;
            if std::mem::take(&mut model.reconnects) {
                for refusal in refused.iter().copied().map(Some).chain([None]) {
                    let attempted_at = agent.answer(refusal).await;
                    model.backoff.wait(attempted_at - failed_at)?;
                    failed_at = attempted_at;
                }
            }
        }
        model.check(&source, updates.last())?;
    }
    Ok(())
}

/// Delivers a message as if the supervisor had received it just before the source closed.
async fn deliver_late(source: &JwtSource, message: Option<Result<JwtBundlesResponse, Status>>) {
    let update = message.map(|message| match message {
        Ok(response) => WorkloadApiClient::parse_jwt_bundles_update(response),
        Err(status) => Err(JwtBundlesUpdateError::from(WorkloadApiError::from_status(
            status,
        ))),
    });
    let mut stream = futures::stream::iter(update);
    let open = CancellationToken::new();
    let inner = &source.inner;
    inner.process_stream_updates(&mut stream, &open, 0).await;
}

fn keys() -> impl Strategy<Value = Value> {
    select(vec![
        Keys(vec![]),
        Keys(vec![("k1", 0)]),
        Keys(vec![("k1", 1)]),
        Keys(vec![("k2", 0)]),
        Keys(vec![("k1", 0), ("k2", 1)]),
        Keys(vec![("k1", 2), ("k2", 0), ("k3", 1)]),
    ])
}

fn edit() -> impl Strategy<Value = Edit> {
    let domain = || select(DOMAINS.to_vec());
    let kid = || select(KIDS.to_vec());
    let no_domain = || select(NO_DOMAIN.to_vec());
    prop_oneof![
        5 => (domain(), keys()).prop_map(|(domain, keys)| Set(domain, keys)),
        3 => domain().prop_map(Remove),
        4 => (domain(), kid(), 0..KEYS.len()).prop_map(|(domain, kid, key)| SetKey(domain, kid, key)),
        2 => (domain(), kid()).prop_map(|(domain, kid)| RemoveKey(domain, kid)),
        3 => domain().prop_map(SwapKeys),
        3 => domain().prop_map(|domain| Set(domain, Empty)),
        3 => domain().prop_map(|domain| Set(domain, Malformed)),
        1 => no_domain().prop_map(|name| Set(name, Empty)),
        1 => (no_domain(), keys()).prop_map(|(name, keys)| Set(name, keys)),
        1 => Just(RemoveAll),
    ]
}

fn event() -> impl Strategy<Value = Event> {
    let failure = || {
        prop_oneof![
            3 => Just(Unavailable),
            2 => select(vec![Denied, NoIdentity, InvalidArgument, Unimplemented]),
        ]
    };
    // Mostly one edit: responses that differ in more rarely reach the interesting cases.
    let edits = prop_oneof![
        1 => Just(0..=0),
        6 => Just(1..=1),
        3 => Just(2..=3),
    ]
    .prop_flat_map(|count| prop::collection::vec(edit(), count));
    prop_oneof![
        12 => edits.prop_map(Respond),
        3 => (prop::option::of(failure()), prop::collection::vec(failure(), 0..=2))
            .prop_map(|(end, refused)| Disconnect(end, refused)),
        1 => Just(Close),
    ]
}

fn sequence() -> impl Strategy<Value = Sequence> {
    let bundle = (select(DOMAINS.to_vec()), keys()).prop_map(|(domain, keys)| Set(domain, keys));
    let first = prop::collection::vec(bundle, 1..=4);
    // `InvalidArgument` and `Unimplemented` would end the construction.
    let refusal = select(vec![Denied, NoIdentity, Unavailable]);
    let refused = prop_oneof![3 => Just(vec![]), 1 => prop::collection::vec(refusal, 1..=2)];
    (refused, first, prop::collection::vec(event(), 1..=8)).prop_map(|(refused, first, events)| {
        Sequence {
            refused,
            first,
            events,
        }
    })
}

#[test]
fn the_source_matches_its_documentation_after_any_sequence() {
    check_random(&sequence(), check);
}

/// Runs `events` after a first response with two keys for one trust domain, and one for each of
/// two others.
#[track_caller]
fn check_after_first_response(events: Vec<Event>) {
    let sequence = Sequence {
        refused: vec![],
        first: vec![
            Set("example.org", Keys(vec![("k1", 0), ("k2", 1)])),
            Set("other.org", Keys(vec![("k1", 1)])),
            Set("third.org", Keys(vec![("k1", 2)])),
        ],
        events,
    };
    check(&sequence).unwrap();
}

#[test]
fn a_bundle_that_a_response_leaves_out_is_removed() {
    check_after_first_response(vec![Respond(vec![Remove("third.org")])]);
}

#[test]
fn a_response_that_changes_only_a_federated_bundle_is_an_update() {
    check_after_first_response(vec![
        Respond(vec![SetKey("fourth.org", "k1", 0)]),
        Respond(vec![SetKey("fourth.org", "k2", 1)]),
        Respond(vec![Remove("fourth.org")]),
    ]);
}

/// The `kid`s stay the same, and so do the keys, but not which key each `kid` names.
#[test]
fn a_response_that_swaps_the_keys_of_two_kids_is_an_update() {
    check_after_first_response(vec![Respond(vec![SwapKeys("example.org")])]);
}

#[test]
fn a_malformed_bundle_rejects_the_rest_of_the_response() {
    check_after_first_response(vec![Respond(vec![
        SetKey("example.org", "k1", 2),
        Remove("other.org"),
        Set("third.org", Malformed),
    ])]);
}

/// An empty JWK Set is valid: the trust domain has a bundle, without authorities.
#[test]
fn an_empty_jwk_set_replaces_the_bundle_and_a_zero_length_value_removes_it() {
    check_after_first_response(vec![
        Respond(vec![Set("example.org", Keys(vec![]))]),
        Respond(vec![Set("example.org", Empty)]),
    ]);
}

/// Each zero-length value drops its bundle, and not only the first one or in a response that is
/// valid otherwise.
#[test]
fn every_zero_length_value_of_a_response_drops_its_bundle() {
    let emptied = vec![Set("example.org", Empty), Set("third.org", Empty)];
    check_after_first_response(vec![Respond(emptied.clone())]);
    let malformed = [Set("other.org", Malformed)];
    check_after_first_response(vec![Respond(
        emptied.into_iter().chain(malformed).collect(),
    )]);
}

/// The value could be for any trust domain, also when its key has a trust domain and a path.
#[test]
fn a_zero_length_value_that_names_no_trust_domain_drops_every_bundle() {
    for name in NO_DOMAIN {
        check_after_first_response(vec![Respond(vec![Set(name, Empty)])]);
    }
}

/// The second wait is the minimum again only if the update reset it.
#[test]
fn an_applied_update_resets_the_backoff() {
    check_after_first_response(vec![
        Disconnect(None, vec![Unavailable, Unavailable]),
        Respond(vec![SetKey("example.org", "k1", 2)]),
        Disconnect(None, vec![]),
    ]);
}

/// Repeating the held bundles is not enough: an agent that does only that and fails would be
/// retried at the minimum for ever.
#[test]
fn a_repeated_response_does_not_reset_the_backoff() {
    check_after_first_response(vec![
        Disconnect(None, vec![Unavailable, Unavailable]),
        Respond(vec![]),
        Disconnect(None, vec![]),
    ]);
}

#[test]
fn an_update_and_a_denial_after_closure_are_discarded() {
    check_after_first_response(vec![
        // The supervisor is reading the stream when the source closes, and has to stop.
        Respond(vec![]),
        Close,
        Respond(vec![SetKey("example.org", "k1", 2)]),
        Disconnect(Some(Denied), vec![]),
    ]);
}
