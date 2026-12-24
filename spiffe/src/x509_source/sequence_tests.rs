//! `X509Source` under random sequences of agent responses, compared with a small model.
//!
//! The model follows the documentation: "Updates, rejections and withdrawal" and "Empty values"
//! on [`X509Source`], `X509SourceBuilder::reconnect_backoff` for the waits, and
//! `docs/security-model.md`. If it disagrees with the source, one of the two is wrong: don't
//! adjust the model to the source.
//!
//! The source is a real one, from its builder to its supervisor. Only the agent is fake, on an
//! in-process connection, and the clock is paused, so waits take no time. One thread drives
//! everything, so this can't find races.
//!
//! The cases and the seed are fixed, so a failure repeats on every run. On failure, the test
//! prints a reduced sequence that can be copied into a regression test, next to the ones at the
//! end of this file. To try other sequences, change `SEED`.

use super::tests::generated_svid;
use super::*;
use crate::workload_api::pb::workload::{X509svid, X509svidRequest, X509svidResponse};
use crate::workload_api::startup_test_support::duplex_transport;
use crate::X509Source;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::{RngSeed, TestCaseResult, TestError, TestRunner};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;
use tokio::sync::{mpsc, oneshot, OnceCell};
use tonic::Status;
use Edit::{AddSvid, Cert, Key, Name, RemoveBundle, RemoveSvid, Reverse, RotateSvid, SetBundle};
use Event::{Close, Disconnect, Respond};
use Failure::{Denied, InvalidArgument, NoIdentity, Unavailable, Unimplemented};
use Field::{Empty, Good, Malformed};

const CASES: u32 = 2_000;
const SEED: u64 = 1;

const MIN_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Ends the test of a source that never accepts the first response. The clock is paused.
const INITIAL_SYNC_TIMEOUT: Duration = Duration::from_secs(300);

const A: &str = "spiffe://example.org/a";
const B: &str = "spiffe://example.org/b";
const C: &str = "spiffe://other.org/c";
const DOMAINS: [&str; 4] = ["example.org", "other.org", "third.org", "fourth.org"];

fn domain_of(id: &str) -> &'static str {
    if id == C {
        "other.org"
    } else {
        "example.org"
    }
}

/// The certificate and key of each SPIFFE ID and version.
static SVIDS: LazyLock<HashMap<SvidId, CertAndKey>> = LazyLock::new(|| {
    [(A, 0), (A, 1), (B, 0), (B, 1), (C, 0), (C, 1)]
        .map(|svid| (svid, generated_svid(svid.0)))
        .into()
});
type SvidId = (&'static str, usize);
type CertAndKey = (Vec<u8>, Vec<u8>);

/// A bundle is a list of indexes into this.
const AUTHORITIES: [&[u8]; 3] = [
    include_bytes!("../../tests/testdata/bundle/x509/cert1.der"),
    include_bytes!("../../tests/testdata/bundle/x509/cert2.der"),
    MALFORMED,
];
const MALFORMED: &[u8] = b"not DER";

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

#[derive(Clone, Copy, Debug)]
enum Failure {
    Denied,
    NoIdentity,
    Unavailable,
    InvalidArgument,
    Unimplemented,
}

/// A change to a response. The index of an SVID wraps around.
#[derive(Clone, Debug)]
enum Edit {
    /// Adds the SVID, and a bundle for its trust domain if there is none.
    AddSvid(&'static str),
    RemoveSvid(usize),
    RotateSvid(usize),
    /// Reverses the SVIDs. The first one is the default.
    Reverse,
    SetBundle(&'static str, Vec<usize>),
    RemoveBundle(&'static str),
    Cert(usize, Field),
    Key(usize, Field),
    /// Changes the `spiffe_id` field, and not the certificate.
    Name(usize, &'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Good,
    Empty,
    Malformed,
}

#[derive(Clone)]
struct Svid {
    issued: SvidId,
    name: &'static str,
    cert: Field,
    key: Field,
}

/// Each SVID carries its trust domain's bundle, empty if there is none. The other bundles are
/// federated.
#[derive(Clone, Default)]
struct Response {
    svids: Vec<Svid>,
    bundles: BTreeMap<&'static str, Vec<usize>>,
}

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
            AddSvid(id) => {
                self.bundles.entry(domain_of(id)).or_insert_with(|| vec![0]);
                self.svids.push(Svid {
                    issued: (id, 0),
                    name: id,
                    cert: Good,
                    key: Good,
                });
            }
            RemoveSvid(index) => {
                if !self.svids.is_empty() {
                    self.svids.remove(index % self.svids.len());
                }
            }
            Reverse => self.svids.reverse(),
            RotateSvid(index) => self.change(*index, |svid| svid.issued.1 = 1 - svid.issued.1),
            Cert(index, cert) => self.change(*index, |svid| svid.cert = *cert),
            Key(index, key) => self.change(*index, |svid| svid.key = *key),
            Name(index, name) => self.change(*index, |svid| svid.name = name),
            SetBundle(domain, authorities) => {
                self.bundles.insert(domain, authorities.clone());
            }
            RemoveBundle(domain) => {
                self.bundles.remove(domain);
            }
        }
    }

    fn change(&mut self, index: usize, change: impl FnOnce(&mut Svid)) {
        let count = self.svids.len().max(1);
        self.svids.get_mut(index % count).map(change);
    }

    fn own_bundle(&self, svid: &Svid) -> &[usize] {
        self.bundles
            .get(domain_of(svid.issued.0))
            .map_or(&[], Vec::as_slice)
    }

    fn wire(&self) -> X509svidResponse {
        let bundle = |authorities: &[usize]| {
            let certs = authorities
                .iter()
                .map(|index| *AUTHORITIES.get(*index).unwrap());
            certs.collect::<Vec<_>>().concat().into()
        };
        let field = |field: Field, value: &[u8]| match field {
            Good => value.to_vec().into(),
            Empty => Vec::new().into(),
            Malformed => MALFORMED.to_vec().into(),
        };
        let svids = self.svids.iter().map(|svid| {
            let (cert, key) = SVIDS.get(&svid.issued).unwrap();
            X509svid {
                spiffe_id: svid.name.to_owned(),
                x509_svid: field(svid.cert, cert),
                x509_svid_key: field(svid.key, key),
                bundle: bundle(self.own_bundle(svid)),
                hint: String::new(),
            }
        });
        let own = |domain: &str| {
            self.svids
                .iter()
                .any(|svid| domain_of(svid.issued.0) == domain)
        };
        let federated = self.bundles.iter().filter(|(domain, _)| !own(domain));
        X509svidResponse {
            svids: svids.collect(),
            federated_bundles: federated
                .map(|(domain, authorities)| ((*domain).to_owned(), bundle(authorities)))
                .collect(),
            ..X509svidResponse::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Material {
    /// The first one is the default. It can differ from the selected one after an empty value.
    svids: Vec<SvidId>,
    selected: Option<SvidId>,
    bundles: BTreeMap<&'static str, BTreeSet<usize>>,
}

impl Material {
    /// Sorts the SVIDs after the default one: the documentation promises nothing about their
    /// order.
    fn comparable(&self) -> Self {
        let mut material = self.clone();
        if let [_default, others @ ..] = material.svids.as_mut_slice() {
            others.sort_unstable();
        }
        material
    }
}

/// What the documentation says about the source.
#[derive(Default)]
struct Model {
    held: Material,
    withdrawn: bool,
    closed: bool,
    revision: u64,
    rejections: u64,
    /// Whether the source gave up the open stream.
    reconnects: bool,
    /// The waits before each attempt since a stream last applied an update.
    waits: Vec<Duration>,
}

impl Model {
    /// Returns whether the source accepts the response.
    fn respond(&mut self, response: &Response) -> bool {
        if self.closed {
            return false;
        }
        let accepted = Self::accepted(response);
        let changed = if let Some(material) = &accepted {
            self.rejections = 0;
            let changed = self.withdrawn || material.comparable() != self.held.comparable();
            // A response that only reorders the other SVIDs isn't an update. That the held order
            // then decides the next default is only what the source does today.
            if changed {
                self.held = material.clone();
                self.waits.clear();
            }
            changed
        } else {
            self.rejections += 1;
            let before = self.held.clone();
            self.drop_emptied(response);
            !self.withdrawn && self.held != before
        };
        self.revision += u64::from(changed);
        self.withdrawn &= accepted.is_none();
        // The stream is documented to stay open after an empty value. That a malformed response
        // ends it is only what the source does today.
        self.reconnects = accepted.is_none()
            && !response.svids.iter().any(|svid| {
                svid.cert == Empty || svid.key == Empty || response.own_bundle(svid).is_empty()
            });
        accepted.is_some()
    }

    /// All of a response, or nothing if one value in it is malformed or a required one is empty.
    /// A federated bundle isn't required: an empty one revokes the trust domain's authorities.
    fn accepted(response: &Response) -> Option<Material> {
        let valid = |svid: &Svid| {
            (svid.cert, svid.key) == (Good, Good)
                && !svid.name.is_empty()
                && !response.own_bundle(svid).is_empty()
        };
        let malformed = |index: &usize| AUTHORITIES.get(*index) == Some(&MALFORMED);
        if !response.svids.iter().all(valid) || response.bundles.values().flatten().any(malformed) {
            return None;
        }
        let svids: Vec<SvidId> = response.svids.iter().map(|svid| svid.issued).collect();
        let selected = Some(*svids.first()?);
        let bundles = response.bundles.iter();
        Some(Material {
            svids,
            selected,
            bundles: bundles
                .map(|(domain, authorities)| (*domain, authorities.iter().copied().collect()))
                .collect(),
        })
    }

    /// Empty values drop what they replace. They are for the SPIFFE ID in the certificate and
    /// for the one in `spiffe_id`, or for any held SVID if those can't be read.
    fn drop_emptied(&mut self, response: &Response) {
        let held = self.held.svids.clone();
        for svid in &response.svids {
            let leaf = (svid.cert == Good).then_some(svid.issued.0);
            let name = Some(svid.name).filter(|name| !name.is_empty());
            let ids: Vec<&str> = leaf.into_iter().chain(name).collect();
            if response.own_bundle(svid).is_empty() {
                let any = held.iter().map(|svid| svid.0).filter(|_| leaf.is_none());
                for id in ids.iter().copied().chain(any) {
                    if let Some(bundle) = self.held.bundles.get_mut(domain_of(id)) {
                        bundle.clear();
                    }
                }
            }
            if svid.cert == Empty || svid.key == Empty {
                let kept = |held: &SvidId| !ids.is_empty() && !ids.contains(&held.0);
                self.held.svids.retain(kept);
                self.held.selected = self.held.selected.filter(kept);
            }
        }
    }

    /// Only a denial withdraws the material. Every failure is retried, `InvalidArgument` and
    /// `Unimplemented` included.
    fn fail(&mut self, failure: Failure) {
        if matches!(failure, Denied | NoIdentity) && !self.withdrawn && !self.closed {
            self.withdrawn = true;
            self.revision += 1;
        }
    }

    /// The first wait is the minimum. Then they grow exponentially: over two attempts at least
    /// by half, whatever the jitter, until they are near the maximum.
    fn wait(&mut self, wait: Duration) -> TestCaseResult {
        let timer = Duration::from_millis(2);
        let range = match *self.waits {
            [] => MIN_BACKOFF..=MIN_BACKOFF + timer,
            [_] => MIN_BACKOFF..=MAX_BACKOFF + timer,
            [.., before, _] => (before * 3 / 2).min(MAX_BACKOFF * 9 / 10)..=MAX_BACKOFF + timer,
        };
        prop_assert!(range.contains(&wait), "waited {wait:?}, not {range:?}");
        self.waits.push(wait);
        Ok(())
    }

    fn check(&self, source: &X509Source, notified: u64) -> TestCaseResult {
        let state = source.state();
        let material = state.context().ok().map(|context| Material {
            svids: context.svids().iter().map(|svid| svid_id(svid)).collect(),
            selected: state.svid().ok().map(|svid| svid_id(&svid)),
            bundles: context.bundle_set().iter().map(bundle_id).collect(),
        });
        let material = material.map(|material| material.comparable());
        let expected = (!self.withdrawn).then(|| self.held.comparable());
        prop_assert_eq!(material, expected, "held material");
        prop_assert_eq!(state.revision(), self.revision, "revision");
        prop_assert_eq!(notified, self.revision, "notifications");
        prop_assert_eq!(
            state.consecutive_rejections(),
            self.rejections,
            "rejections"
        );
        prop_assert_eq!(state.is_closed(), self.closed, "closed");
        // The source's own getters fail once it is closed.
        let open = !self.withdrawn && !self.closed;
        prop_assert_eq!(source.bundle_set().is_ok(), open, "bundle_set()");
        let selected = open && self.held.selected.is_some();
        prop_assert_eq!(source.svid().is_ok(), selected, "svid()");
        Ok(())
    }
}

fn svid_id(svid: &X509Svid) -> SvidId {
    let mut known = SVIDS.iter();
    let known = known.find(|(_, (cert, _))| cert == svid.leaf().as_bytes());
    *known.expect("an SVID that some response contained").0
}

fn bundle_id(
    (domain, bundle): (&crate::TrustDomain, &Arc<crate::X509Bundle>),
) -> (&'static str, BTreeSet<usize>) {
    let index = |cert: &[u8]| AUTHORITIES.iter().position(|known| *known == cert);
    let authorities = bundle.authorities().iter();
    (
        DOMAINS
            .into_iter()
            .find(|name| *name == domain.as_str())
            .unwrap(),
        authorities
            .map(|cert| index(cert.as_bytes()).unwrap())
            .collect(),
    )
}

type Message = Result<X509svidResponse, Status>;

/// The Workload API, as the source's transport sees it.
struct Agent {
    /// One for each attempt to open a stream, waiting for the answer.
    attempts: mpsc::UnboundedReceiver<oneshot::Sender<Answer>>,
    stream: Option<mpsc::UnboundedSender<Message>>,
}
type Answer = Result<mpsc::UnboundedReceiver<Message>, Status>;

impl Agent {
    fn start() -> (ClientFactory, Self) {
        let (attempt, attempts) = mpsc::unbounded_channel();
        let (incoming, connect) = duplex_transport();
        // One connection for all attempts, which makes the test much faster.
        let connection = Arc::new(OnceCell::new());
        let factory: ClientFactory = Arc::new(move || {
            let (connection, connect) = (Arc::clone(&connection), connect());
            Box::pin(async move { connection.get_or_try_init(|| connect).await.cloned() })
        });
        let service = tower::service_fn(move |request| {
            let attempt = attempt.clone();
            async move {
                let handler = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                    let (answer, answered) = oneshot::channel();
                    attempt.send(answer).unwrap();
                    async move {
                        let mut messages: mpsc::UnboundedReceiver<Message> =
                            answered.await.unwrap()?;
                        let stream = futures::stream::poll_fn(move |cx| messages.poll_recv(cx));
                        Ok(tonic::Response::new(stream))
                    }
                });
                let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                Ok::<_, std::convert::Infallible>(grpc.server_streaming(handler, request).await)
            }
        });
        let server = tonic::transport::Server::builder().serve_with_incoming(service, incoming);
        tokio::spawn(server);
        let agent = Self {
            attempts,
            stream: None,
        };
        (factory, agent)
    }

    /// Refuses the next attempt, or opens a stream.
    async fn answer(&mut self, refusal: Option<Failure>) -> Instant {
        let attempt = tokio::time::timeout(MAX_BACKOFF * 2, self.attempts.recv()).await;
        let answer = attempt.expect("an attempt to connect").unwrap();
        let (sender, messages) = mpsc::unbounded_channel();
        self.stream = Some(sender);
        let refusal = refusal.map(Failure::status);
        answer.send(refusal.map_or(Ok(messages), Err)).unwrap();
        Instant::now()
    }

    /// Sends the message, or ends the stream, and lets the source process it: the clock moves
    /// only when nothing else can run.
    async fn send(&mut self, message: Option<Message>) {
        let stream = self.stream.take().unwrap();
        let open = matches!(message, Some(Ok(_)));
        if let Some(message) = message {
            stream.send(message).unwrap();
        }
        self.stream = open.then_some(stream);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

impl Failure {
    fn status(self) -> Status {
        match self {
            Denied => Status::permission_denied("denied"),
            NoIdentity => Status::permission_denied("no identity issued"),
            Unavailable => Status::unavailable("down"),
            InvalidArgument => Status::invalid_argument("invalid"),
            Unimplemented => Status::unimplemented("unknown"),
        }
    }
}

fn check(sequence: &Sequence) -> TestCaseResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(run(sequence))
}

async fn run(sequence: &Sequence) -> TestCaseResult {
    let mut last = Response::default().edited(&sequence.first);
    let mut model = Model {
        held: Model::accepted(&last).expect("a valid first response"),
        ..Model::default()
    };

    let (factory, mut agent) = Agent::start();
    let build = X509Source::builder()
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
                    model.wait(attempted_at - failed_at)?;
                    failed_at = attempted_at;
                }
            }
        }
        model.check(&source, updates.last())?;
    }
    Ok(())
}

/// Delivers a message as if the supervisor had received it just before the source closed.
async fn deliver_late(source: &X509Source, message: Option<Message>) {
    let update = message.map(|message| match message {
        Ok(response) => WorkloadApiClient::parse_x509_context_update(response),
        Err(status) => Err(WorkloadApiError::from_status(status).into()),
    });
    let mut stream = futures::stream::iter(update);
    let open = CancellationToken::new();
    let inner = source.inner_for_test();
    inner.process_stream_updates(&mut stream, &open, 0).await;
}

fn authorities() -> impl Strategy<Value = Vec<usize>> {
    select(vec![vec![0], vec![1], vec![0, 1]])
}

fn edit() -> impl Strategy<Value = Edit> {
    let id = || select(vec![A, B, C]);
    let domain = || select(DOMAINS.to_vec());
    let index = || 0..3usize;
    let fault = || select(vec![Empty, Malformed]);
    prop_oneof![
        2 => id().prop_map(AddSvid),
        2 => index().prop_map(RemoveSvid),
        3 => index().prop_map(RotateSvid),
        1 => Just(Reverse),
        5 => (domain(), authorities()).prop_map(|(domain, bundle)| SetBundle(domain, bundle)),
        2 => (domain(), select(vec![vec![], vec![2], vec![0, 2]]))
            .prop_map(|(domain, bundle)| SetBundle(domain, bundle)),
        3 => domain().prop_map(RemoveBundle),
        2 => (index(), fault()).prop_map(|(index, field)| Cert(index, field)),
        2 => (index(), fault()).prop_map(|(index, field)| Key(index, field)),
        1 => (index(), select(vec![A, B, C, ""])).prop_map(|(index, name)| Name(index, name)),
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
    let svids = prop::collection::vec(select(vec![A, B, C]).prop_map(AddSvid), 1..=3);
    let bundle = (select(DOMAINS.to_vec()), authorities());
    let bundle = bundle.prop_map(|(domain, bundle)| SetBundle(domain, bundle));
    let first = (svids, prop::collection::vec(bundle, 0..=3))
        .prop_map(|(svids, bundles)| svids.into_iter().chain(bundles).collect());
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
    let config = ProptestConfig {
        cases: CASES,
        rng_seed: RngSeed::Fixed(SEED),
        // The seed is fixed, and the tests below keep the sequences worth keeping.
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    match TestRunner::new(config).run(&sequence(), |sequence| check(&sequence)) {
        Ok(()) => {}
        Err(TestError::Fail(reason, sequence)) => {
            let code = format!("{sequence:?}").replace('[', "vec![");
            panic!("{reason}\nseed: {SEED}\nas a test: check(&{code}).unwrap();");
        }
        Err(error) => panic!("{error}"),
    }
}

/// Runs `events` after a first response with an SVID in each of two trust domains, and the
/// bundle of a third.
#[track_caller]
fn check_after_first_response(events: Vec<Event>) {
    let sequence = Sequence {
        refused: vec![],
        first: vec![AddSvid(A), AddSvid(C), SetBundle("third.org", vec![0])],
        events,
    };
    check(&sequence).unwrap();
}

#[test]
fn a_bundle_that_a_response_leaves_out_is_removed() {
    check_after_first_response(vec![Respond(vec![RemoveBundle("third.org")])]);
}

#[test]
fn a_response_that_changes_only_a_federated_bundle_is_an_update() {
    check_after_first_response(vec![
        Respond(vec![SetBundle("fourth.org", vec![0])]),
        Respond(vec![SetBundle("fourth.org", vec![0, 1])]),
    ]);
}

#[test]
fn a_malformed_federated_bundle_rejects_the_rest_of_the_response() {
    check_after_first_response(vec![Respond(vec![
        RotateSvid(0),
        SetBundle("example.org", vec![1]),
        SetBundle("third.org", vec![2]),
    ])]);
}

/// The second wait is the minimum again only if the update reset it.
#[test]
fn an_applied_update_resets_the_backoff() {
    check_after_first_response(vec![
        Disconnect(None, vec![Unavailable, Unavailable]),
        Respond(vec![RotateSvid(0)]),
        Disconnect(None, vec![]),
    ]);
}

/// Repeating the held material is not enough: an agent that does only that and fails would be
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
        Respond(vec![RotateSvid(0)]),
        Disconnect(Some(Denied), vec![]),
    ]);
}

/// Each empty value drops what it replaces, and not only the first one.
#[test]
fn every_empty_value_of_a_response_drops_what_it_replaces() {
    check_after_first_response(vec![Respond(vec![
        RemoveBundle("example.org"),
        RemoveBundle("other.org"),
    ])]);
    check_after_first_response(vec![Respond(vec![Key(0, Empty), Cert(1, Empty)])]);
}

/// Without a picker, no other SVID is selected, but the context's default is the first one left.
#[test]
fn dropping_the_default_svid_makes_the_next_one_the_default() {
    let sequence = Sequence {
        refused: vec![],
        first: vec![AddSvid(A), AddSvid(C), AddSvid(B)],
        events: vec![Respond(vec![Key(0, Empty)])],
    };
    check(&sequence).unwrap();
}
