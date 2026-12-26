// Included for each source, after `source_startup_tests.rs`: a panicking `MetricsRecorder`
// changes nothing but the one line logged about it. Paused time and in-process connections
// make the runs repeatable, so each one is compared with a recorder that doesn't panic.

/// One call that a recorder received.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Update,
    Reconnect,
    Error(MetricsErrorKind),
}

/// Keeps the calls it receives, then runs `fail` with each one.
struct FailingRecorder {
    calls: std::sync::Mutex<Vec<Call>>,
    fail: fn(Call),
}

impl FailingRecorder {
    fn new(fail: fn(Call)) -> Arc<Self> {
        Arc::new(Self {
            calls: std::sync::Mutex::default(),
            fail,
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn receive(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
        (self.fail)(call);
    }
}

impl MetricsRecorder for FailingRecorder {
    fn record_update(&self) {
        self.receive(Call::Update);
    }
    fn record_reconnect(&self) {
        self.receive(Call::Reconnect);
    }
    fn record_error(&self, kind: MetricsErrorKind) {
        self.receive(Call::Error(kind));
    }
}

const NEVER: fn(Call) = |_| {};
const ALWAYS: fn(Call) = |call| panic!("controlled recorder failure: {call:?}");

/// Two outages, each ended by an update that is applied and announced.
async fn run_updates(fail: fn(Call)) -> Vec<Call> {
    let (_server, factory) = support::serve_duplex(vec![
        Step::Valid,
        Step::NoIdentity,
        Step::ValidThenEof,
        Step::NoIdentity,
        Step::Valid,
    ]);
    let metrics = FailingRecorder::new(fail);
    let source = Box::pin(
        Source::builder()
            .client_factory(factory)
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .metrics(Arc::<FailingRecorder>::clone(&metrics))
            .build(),
    )
    .await
    .unwrap();
    let mut updates = source.updated();
    // Withdrawn, reauthorized, withdrawn, reauthorized. A source that closed returns an error.
    let last = watchdog(updates.wait_for(|revision| *revision >= 4)).await;
    assert_eq!(last.expect("the source keeps updating"), 4);
    assert!(source.is_healthy());
    assert!(source.state().withdrawal().is_none());
    watchdog(source.shutdown()).await.unwrap();
    metrics.calls()
}

async fn assert_updates_survive(fail: fn(Call), failing: fn(&Call) -> bool) {
    let calls = run_updates(fail).await;
    assert!(
        calls.iter().filter(|call| failing(call)).count() >= 2,
        "the recorder is still called after its first panic: {calls:?}"
    );
    assert_eq!(calls, run_updates(NEVER).await);
}

#[tokio::test(start_paused = true)]
async fn updates_continue_when_record_update_panics() {
    let failing = |call: &Call| matches!(call, Call::Update);
    assert_updates_survive(|call| assert!(call != Call::Update, "controlled"), failing).await;
}

#[tokio::test(start_paused = true)]
async fn updates_continue_when_record_reconnect_panics() {
    let failing = |call: &Call| matches!(call, Call::Reconnect);
    assert_updates_survive(|call| assert!(call != Call::Reconnect, "controlled"), failing).await;
}

#[tokio::test(start_paused = true)]
async fn updates_continue_when_record_error_panics() {
    let failing = |call: &Call| matches!(call, Call::Error(_));
    let fail = |call| assert!(!matches!(call, Call::Error(_)), "controlled");
    assert_updates_survive(fail, failing).await;
}

/// Builds a source, and returns what `build()` returned and what the recorder received.
async fn run_build(
    fail: fn(Call),
    builder: fn() -> SourceBuilder,
) -> (Result<(), String>, Vec<Call>) {
    let metrics = FailingRecorder::new(fail);
    let built = Box::pin(
        builder()
            .metrics(Arc::<FailingRecorder>::clone(&metrics))
            .build(),
    )
    .await;
    let calls = metrics.calls();
    let result = match built {
        Ok(source) => {
            watchdog(source.shutdown()).await.unwrap();
            Ok(())
        }
        Err(error) => Err(format!("{error:?}")),
    };
    (result, calls)
}

/// `build()` returns the same with a recorder that panics. `expected` is what it records.
async fn assert_build_survives(expected: &[MetricsErrorKind], builder: fn() -> SourceBuilder) {
    let outcome = run_build(ALWAYS, builder).await;
    let expected: Vec<_> = expected.iter().copied().map(Call::Error).collect();
    assert_eq!(outcome.1, expected);
    assert_eq!(outcome, run_build(NEVER, builder).await);
}

/// A builder for an agent that answers with `steps`, once `failures` clients failed.
fn scripted(failures: usize, steps: Vec<Step>) -> SourceBuilder {
    let (server, connect) = support::serve_duplex(steps);
    let attempts = AtomicUsize::new(0);
    let factory: Factory = Arc::new(move || {
        // Runs the server for as long as the factory lives.
        let _server = &server;
        if attempts.fetch_add(1, Ordering::SeqCst) < failures {
            Box::pin(async { Err(WorkloadApiError::EmptyResponse) })
        } else {
            connect()
        }
    });
    Source::builder().client_factory(factory)
}

#[tokio::test(start_paused = true)]
async fn the_initial_sync_survives_a_panicking_recorder() {
    use MetricsErrorKind as Kind;

    // Every failure that is retried, up to a source.
    assert_build_survives(
        &[
            Kind::ClientCreation,
            Kind::InitialSyncFailed,
            Kind::StreamConnect,
            Kind::InitialSyncFailed,
            Kind::StreamError,
            Kind::InitialSyncFailed,
            Kind::StreamEnded,
            Kind::InitialSyncFailed,
        ],
        || {
            scripted(
                1,
                vec![
                    Step::Headers(tonic::Code::Unavailable),
                    Step::Trailers(tonic::Code::Unavailable),
                    Step::Eof,
                    Step::Valid,
                ],
            )
        },
    )
    .await;
    // A failure that isn't.
    assert_build_survives(&[Kind::StreamConnect, Kind::InitialSyncFailed], || {
        scripted(0, vec![Step::Headers(tonic::Code::Unimplemented)])
    })
    .await;
    // Material over a resource limit, until the deadline during the first backoff.
    assert_build_survives(&[Kind::LimitMaxBundles, Kind::InitialSyncFailed], || {
        reject_initial_material(scripted(0, vec![Step::Valid]))
            .reconnect_backoff(Duration::from_secs(10), Duration::from_secs(10))
            .initial_sync_timeout(Duration::from_secs(1))
    })
    .await;
}

/// One line for each source, however many calls panic and wherever they come from.
#[tokio::test(start_paused = true)]
async fn only_the_first_recorder_panic_of_a_source_is_logged() {
    for method in ["record_error", "record_update"] {
        let fail: fn(Call) = if method == "record_error" {
            ALWAYS
        } else {
            |call| assert!(call != Call::Update, "controlled recorder failure")
        };
        let logs = capture::start();
        // The first call is made by the initial synchronization, and the others by the
        // supervisor.
        let (_server, factory) = support::serve_duplex(vec![
            Step::NoIdentity,
            Step::Valid,
            Step::NoIdentity,
            Step::ValidThenEof,
            Step::NoIdentity,
            Step::Valid,
        ]);
        let metrics = FailingRecorder::new(fail);
        let source = Box::pin(
            Source::builder()
                .client_factory(factory)
                .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
                .metrics(Arc::<FailingRecorder>::clone(&metrics))
                .build(),
        )
        .await
        .unwrap();
        let mut updates = source.updated();
        watchdog(updates.wait_for(|revision| *revision >= 4))
            .await
            .unwrap();
        watchdog(source.shutdown()).await.unwrap();

        let updates = metrics.calls().iter().filter(|c| **c == Call::Update).count();
        assert_eq!(updates, 2);
        let lines = logs.all("MetricsRecorder");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (level, line) = lines.first().unwrap();
        assert_eq!(*level, Level::Warn);
        assert!(line.contains(method) && line.contains(SOURCE), "{line}");
        assert!(!line.contains("controlled"), "the panic's message: {line}");
    }
}

/// A panic payload that panics when it is dropped, with another one like it. A second panic
/// while the thread unwinds would abort the test process, so it doesn't start one.
struct Relentless;

impl Drop for Relentless {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            std::panic::panic_any(Self);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn updates_continue_when_dropping_the_panic_payload_panics() {
    let calls = run_updates(|_| std::panic::panic_any(Relentless)).await;
    assert_eq!(calls, run_updates(NEVER).await);
}
