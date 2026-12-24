//! What the sequence tests of `X509Source` and `JwtSource` share: the fake agent, the check of
//! the waits between attempts, and the run over random sequences.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "Test setup and assertions"
)]

use super::lifecycle_test_support::Factory;
use super::startup_test_support::duplex_transport;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestCaseResult, TestError, TestRunner};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, OnceCell};
use tokio::time::Instant;
use tonic::Status;
use Failure::{Denied, InvalidArgument, NoIdentity, Unavailable, Unimplemented};

const CASES: u32 = 2_000;
const SEED: u64 = 1;

pub(crate) const MIN_BACKOFF: Duration = Duration::from_millis(200);
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Ends the test of a source that never accepts the first response. The clock is paused.
pub(crate) const INITIAL_SYNC_TIMEOUT: Duration = Duration::from_secs(300);

/// How the agent refuses an attempt or ends a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Denied,
    NoIdentity,
    Unavailable,
    InvalidArgument,
    Unimplemented,
}

impl Failure {
    pub(crate) fn status(self) -> Status {
        match self {
            Denied => Status::permission_denied("denied"),
            NoIdentity => Status::permission_denied("no identity issued"),
            Unavailable => Status::unavailable("down"),
            InvalidArgument => Status::invalid_argument("invalid"),
            Unimplemented => Status::unimplemented("unknown"),
        }
    }
}

/// The waits before each attempt since a stream last applied an update.
#[derive(Default)]
pub(crate) struct Backoff(Vec<Duration>);

impl Backoff {
    pub(crate) fn reset(&mut self) {
        self.0.clear();
    }

    /// The first wait is the minimum. Then they grow exponentially: over two attempts at least
    /// by half, whatever the jitter, until they are near the maximum.
    pub(crate) fn wait(&mut self, wait: Duration) -> TestCaseResult {
        let timer = Duration::from_millis(2);
        let range = match *self.0 {
            [] => MIN_BACKOFF..=MIN_BACKOFF + timer,
            [_] => MIN_BACKOFF..=MAX_BACKOFF + timer,
            [.., before, _] => (before * 3 / 2).min(MAX_BACKOFF * 9 / 10)..=MAX_BACKOFF + timer,
        };
        prop_assert!(range.contains(&wait), "waited {wait:?}, not {range:?}");
        self.0.push(wait);
        Ok(())
    }
}

/// The Workload API, as the source's transport sees it. `Response` is the message that its one
/// RPC streams.
pub(crate) struct Agent<Response> {
    /// One for each attempt to open a stream, waiting for the answer.
    attempts: mpsc::UnboundedReceiver<oneshot::Sender<Answer<Response>>>,
    stream: Option<mpsc::UnboundedSender<Message<Response>>>,
}
type Answer<Response> = Result<mpsc::UnboundedReceiver<Message<Response>>, Status>;
type Message<Response> = Result<Response, Status>;

impl<Response: prost::Message + 'static> Agent<Response> {
    pub(crate) fn start() -> (Factory, Self) {
        let (attempt, attempts) = mpsc::unbounded_channel();
        let (incoming, connect) = duplex_transport();
        // One connection for all attempts, which makes the test much faster.
        let connection = Arc::new(OnceCell::new());
        let factory: Factory = Arc::new(move || {
            let (connection, connect) = (Arc::clone(&connection), connect());
            Box::pin(async move { connection.get_or_try_init(|| connect).await.cloned() })
        });
        let service = tower::service_fn(move |request| {
            let attempt = attempt.clone();
            async move {
                // The request message has no fields.
                let handler = tower::service_fn(move |_: tonic::Request<()>| {
                    let (answer, answered) = oneshot::channel::<Answer<Response>>();
                    attempt.send(answer).unwrap();
                    async move {
                        let mut messages = answered.await.unwrap()?;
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
    pub(crate) async fn answer(&mut self, refusal: Option<Failure>) -> Instant {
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
    pub(crate) async fn send(&mut self, message: Option<Message<Response>>) {
        let stream = self.stream.take().unwrap();
        let open = matches!(message, Some(Ok(_)));
        if let Some(message) = message {
            stream.send(message).unwrap();
        }
        self.stream = open.then_some(stream);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Runs one sequence with the clock paused.
pub(crate) fn run_paused(sequence: impl Future<Output = TestCaseResult>) -> TestCaseResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(sequence)
}

/// Runs `check` on `CASES` random sequences.
pub(crate) fn check_random<S: Debug>(
    sequences: &impl Strategy<Value = S>,
    check: fn(&S) -> TestCaseResult,
) {
    let config = ProptestConfig {
        cases: CASES,
        rng_seed: RngSeed::Fixed(SEED),
        // The seed is fixed, and each test keeps the sequences worth keeping.
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    match TestRunner::new(config).run(sequences, |sequence| check(&sequence)) {
        Ok(()) => {}
        Err(TestError::Fail(reason, sequence)) => {
            let code = format!("{sequence:?}").replace('[', "vec![");
            panic!("{reason}\nseed: {SEED}\nas a test: check(&{code}).unwrap();");
        }
        Err(error) => panic!("{error}"),
    }
}
