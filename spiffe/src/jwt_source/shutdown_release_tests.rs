//! What `JwtSource::shutdown` releases: open connections at a loopback agent, and the
//! drop of in-process test clients.

use super::*;
use crate::transport::Endpoint;
use crate::workload_api::client::JwtFetchTestHook;
use crate::workload_api::startup_test_support::{counted_server, Server, Step};
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::Weak;
use tokio::sync::Notify;

/// How long a released connection may take to reach the agent as closed.
const RELEASE_WITHIN: Duration = Duration::from_secs(2);

/// Holds the next client creation until the test releases it.
#[derive(Default)]
struct Park {
    armed: AtomicBool,
    entered: Notify,
    release: Notify,
}

struct Agent {
    _server: Server,
    endpoint: String,
    open: Arc<AtomicUsize>,
    made: Arc<AtomicUsize>,
    park: Arc<Park>,
}

impl Agent {
    async fn start() -> Self {
        // Bundle streams stay open, so the supervisor does not reconnect; JWT-SVID
        // fetches are denied, which still opens the fetch client's connection.
        let (mut server, open) = counted_server(vec![Step::Valid]).await;
        // The server logs each call to a bounded channel; drain it so cycles don't fill it.
        let mut calls = std::mem::replace(&mut server.calls, tokio::sync::mpsc::channel(1).1);
        tokio::spawn(async move { while calls.recv().await.is_some() {} });
        Self {
            endpoint: server.endpoint.clone(),
            _server: server,
            open,
            made: Arc::new(AtomicUsize::new(0)),
            park: Arc::new(Park::default()),
        }
    }

    /// A factory that connects a new client to the agent on every call.
    fn factory(&self) -> ClientFactory {
        let endpoint = self.endpoint.clone();
        let made = Arc::clone(&self.made);
        let park = Arc::clone(&self.park);
        Arc::new(move || {
            let endpoint = endpoint.clone();
            let made = Arc::clone(&made);
            let park = Arc::clone(&park);
            Box::pin(async move {
                made.fetch_add(1, Ordering::SeqCst);
                if park.armed.swap(false, Ordering::SeqCst) {
                    park.entered.notify_one();
                    park.release.notified().await;
                }
                WorkloadApiClient::connect_to(endpoint).await
            })
        })
    }

    /// Builds a source and waits until its supervisor has created its stream client, so
    /// the next factory call is the JWT-SVID fetch client.
    async fn source(&self) -> JwtSource {
        let before = self.made.load(Ordering::SeqCst);
        let source = JwtSource::builder()
            .client_factory(self.factory())
            .build()
            .await
            .unwrap();
        // Initial sync and the supervisor each create one client.
        eventually(|| self.made.load(Ordering::SeqCst) >= before + 2).await;
        source
    }

    async fn open_eventually(&self, expected: usize) -> usize {
        let open = &self.open;
        let reached = tokio::time::timeout(RELEASE_WITHIN, async {
            while open.load(Ordering::SeqCst) != expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let now = open.load(Ordering::SeqCst);
        if reached.is_err() {
            eprintln!(
                "open connections: expected {expected}, still {now} after {RELEASE_WITHIN:?}"
            );
        }
        now
    }
}

/// Shuts the source down, failing the test instead of hanging if shutdown blocks.
async fn shutdown_within(source: &JwtSource) {
    tokio::time::timeout(RELEASE_WITHIN, source.shutdown())
        .await
        .expect("shutdown watchdog")
        .unwrap();
}

async fn eventually(condition: impl Fn() -> bool + Send + Sync) {
    tokio::time::timeout(RELEASE_WITHIN, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition watchdog");
}

/// Opens the source's cached JWT-SVID fetch client. The agent denies the fetch.
async fn open_fetch_client(source: &JwtSource) {
    let denied = tokio::time::timeout(RELEASE_WITHIN, source.fetch_jwt_svid(["audience"]))
        .await
        .expect("fetch watchdog");
    assert!(
        matches!(denied, Err(JwtSourceError::FetchJwtSvid(_))),
        "{denied:?}"
    );
    assert!(source.inner.cached_client.load().is_some());
}

#[tokio::test]
async fn shutdown_releases_owned_fetch_client_while_a_handle_lives() {
    let agent = Agent::start().await;
    let source = agent.source().await;
    open_fetch_client(&source).await;
    // The supervisor's stream and the fetch client.
    assert_eq!(agent.open_eventually(2).await, 2);

    let handle = source.clone();
    source.shutdown().await.unwrap();

    assert_eq!(agent.open_eventually(0).await, 0);
    assert!(handle.inner.cached_client.load().is_none());
    drop(handle);
}

#[tokio::test]
async fn fetch_parked_in_client_factory_does_not_cache_a_client_after_shutdown() {
    let agent = Agent::start().await;
    let source = agent.source().await;
    assert_eq!(agent.open_eventually(1).await, 1);

    agent.park.armed.store(true, Ordering::SeqCst);
    let fetching = source.clone();
    let fetch = tokio::spawn(async move { fetching.fetch_jwt_svid(["audience"]).await });
    tokio::time::timeout(RELEASE_WITHIN, agent.park.entered.notified())
        .await
        .expect("fetch reached the client factory");

    shutdown_within(&source).await;
    agent.park.release.notify_one();
    let fetched = tokio::time::timeout(RELEASE_WITHIN, fetch)
        .await
        .expect("fetch watchdog")
        .unwrap();

    assert!(
        matches!(fetched, Err(JwtSourceError::Closed)),
        "{fetched:?}"
    );
    assert!(source.inner.cached_client.load().is_none());
    assert_eq!(agent.open_eventually(0).await, 0);
}

#[tokio::test]
async fn repeated_build_and_shutdown_returns_to_baseline_connections() {
    const CYCLES: usize = 50;
    let agent = Agent::start().await;
    assert_eq!(agent.open_eventually(0).await, 0);

    // Positive control: a source that is not shut down keeps its connections, and the
    // counter sees them.
    let control = agent.source().await;
    open_fetch_client(&control).await;
    assert_eq!(agent.open_eventually(2).await, 2);
    control.shutdown().await.unwrap();

    let mut handles = Vec::with_capacity(CYCLES + 1);
    handles.push(control);
    for _ in 0..CYCLES {
        let source = agent.source().await;
        open_fetch_client(&source).await;
        source.shutdown().await.unwrap();
        handles.push(source);
    }

    assert_eq!(agent.open_eventually(0).await, 0);
    drop(handles);
}

#[tokio::test]
async fn shutdown_leaves_a_caller_captured_client_usable() {
    let agent = Agent::start().await;
    let captured = WorkloadApiClient::connect_to(&agent.endpoint)
        .await
        .unwrap();
    let factory_client = captured.clone();
    let factory: ClientFactory = Arc::new(move || {
        let client = factory_client.clone();
        Box::pin(async move { Ok(client) })
    });
    let source = JwtSource::builder()
        .client_factory(factory)
        .build()
        .await
        .unwrap();
    open_fetch_client(&source).await;

    source.shutdown().await.unwrap();

    let bundles = tokio::time::timeout(RELEASE_WITHIN, captured.fetch_jwt_bundles())
        .await
        .expect("fetch watchdog");
    assert!(bundles.is_ok(), "{bundles:?}");
    // Only the caller's connection remains.
    assert_eq!(agent.open_eventually(1).await, 1);

    // The source keeps its factory, and the client the factory captured, until its last
    // handle drops.
    drop(captured);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(agent.open_eventually(1).await, 1);
    drop(source);
    assert_eq!(agent.open_eventually(0).await, 0);
}

type FetchFuture = Pin<Box<dyn Future<Output = Result<JwtSvid, WorkloadApiError>> + Send>>;

/// Calls `on_drop` when the test client holding it is dropped.
struct DropProbe(Arc<dyn Fn() + Send + Sync>);

impl Drop for DropProbe {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// An in-process client whose JWT-SVID fetches run `fetch`; `probe` drops with the client.
fn hook_client(
    probe: DropProbe,
    fetch: impl Fn() -> FetchFuture + Send + Sync + 'static,
) -> WorkloadApiClient {
    let hook: JwtFetchTestHook = Arc::new(move |_audience, _spiffe_id| {
        let _held: &DropProbe = &probe;
        fetch()
    });
    WorkloadApiClient::new_with_jwt_fetch_hook(Endpoint::parse("tcp://127.0.0.1:1").unwrap(), hook)
}

/// A source without a supervisor, so shutdown only releases the fetch client.
fn hooked_source(factory: ClientFactory) -> JwtSource {
    JwtSource::new_for_test_with_client_factory(
        Arc::new(JwtBundleSet::new()),
        ReconnectConfig::default(),
        ResourceLimits::default(),
        None,
        factory,
    )
}

fn denied() -> FetchFuture {
    Box::pin(async { Err(WorkloadApiError::NoIdentityIssued) })
}

fn unavailable() -> FetchFuture {
    Box::pin(async {
        Err(WorkloadApiError::from_status(tonic::Status::unavailable(
            "agent unavailable",
        )))
    })
}

#[tokio::test]
async fn shutdown_drops_the_released_client_outside_the_slot_lock() {
    // Records, for each dropped client, whether the slot lock was free at the time.
    let inner: Arc<OnceLock<Weak<Inner>>> = Arc::new(OnceLock::new());
    let lock_free_at_drop = Arc::new(std::sync::Mutex::new(Vec::new()));
    let factory: ClientFactory = {
        let inner = Arc::clone(&inner);
        let lock_free_at_drop = Arc::clone(&lock_free_at_drop);
        Arc::new(move || {
            let inner = Arc::clone(&inner);
            let lock_free_at_drop = Arc::clone(&lock_free_at_drop);
            let probe = DropProbe(Arc::new(move || {
                let inner = inner.get().and_then(Weak::upgrade).unwrap();
                let free = inner.client_slot.try_lock().is_ok();
                lock_free_at_drop.lock().unwrap().push(free);
            }));
            Box::pin(async move { Ok(hook_client(probe, denied)) })
        })
    };
    let source = hooked_source(factory);
    inner.set(Arc::downgrade(&source.inner)).unwrap();

    let fetched = source.fetch_jwt_svid(["audience"]).await;
    assert!(
        matches!(fetched, Err(JwtSourceError::FetchJwtSvid(_))),
        "{fetched:?}"
    );
    assert!(source.inner.cached_client.load().is_some());

    shutdown_within(&source).await;

    assert_eq!(*lock_free_at_drop.lock().unwrap(), vec![true]);
}

/// A factory whose `park_at`th call (1-based) waits for `park.release` and then fails;
/// earlier calls return clients whose fetches run `fetch`.
fn parking_factory(park: &Arc<Park>, park_at: usize, fetch: fn() -> FetchFuture) -> ClientFactory {
    let park = Arc::clone(park);
    let calls = Arc::new(AtomicUsize::new(0));
    Arc::new(move || {
        let park = Arc::clone(&park);
        let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            if call == park_at {
                park.entered.notify_one();
                park.release.notified().await;
                return Err(WorkloadApiError::EmptyResponse);
            }
            Ok(hook_client(DropProbe(Arc::new(|| {})), fetch))
        })
    })
}

async fn fetch_after_failed_creation_returns_closed(park_at: usize) {
    let park = Arc::new(Park::default());
    let source = hooked_source(parking_factory(&park, park_at, unavailable));
    let fetching = source.clone();
    let fetch = tokio::spawn(async move { fetching.fetch_jwt_svid(["audience"]).await });
    tokio::time::timeout(RELEASE_WITHIN, park.entered.notified())
        .await
        .expect("fetch reached the client factory");

    shutdown_within(&source).await;
    park.release.notify_one();
    let fetched = tokio::time::timeout(RELEASE_WITHIN, fetch)
        .await
        .expect("fetch watchdog")
        .unwrap();

    assert!(
        matches!(fetched, Err(JwtSourceError::Closed)),
        "{fetched:?}"
    );
    assert!(source.inner.cached_client.load().is_none());
}

#[tokio::test]
async fn factory_error_after_shutdown_returns_closed_on_initial_creation() {
    fetch_after_failed_creation_returns_closed(1).await;
}

#[tokio::test]
async fn factory_error_after_shutdown_returns_closed_on_retry() {
    // The first client's fetch fails with `Unavailable`; its replacement parks.
    fetch_after_failed_creation_returns_closed(2).await;
}

#[tokio::test]
async fn fetch_in_progress_keeps_its_client_until_it_returns() {
    let park = Arc::new(Park::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    let factory: ClientFactory = {
        let park = Arc::clone(&park);
        let dropped = Arc::clone(&dropped);
        Arc::new(move || {
            let park = Arc::clone(&park);
            let dropped = Arc::clone(&dropped);
            let probe = DropProbe(Arc::new(move || {
                dropped.fetch_add(1, Ordering::SeqCst);
            }));
            let client = hook_client(probe, move || {
                let park = Arc::clone(&park);
                Box::pin(async move {
                    park.entered.notify_one();
                    park.release.notified().await;
                    Err(WorkloadApiError::NoIdentityIssued)
                })
            });
            Box::pin(async move { Ok(client) })
        })
    };
    let source = hooked_source(factory);
    let fetching = source.clone();
    let fetch = tokio::spawn(async move { fetching.fetch_jwt_svid(["audience"]).await });
    tokio::time::timeout(RELEASE_WITHIN, park.entered.notified())
        .await
        .expect("fetch reached the agent");

    shutdown_within(&source).await;
    assert!(source.inner.cached_client.load().is_none());
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        0,
        "the fetch still holds its client"
    );

    park.release.notify_one();
    let fetched = tokio::time::timeout(RELEASE_WITHIN, fetch)
        .await
        .expect("fetch watchdog")
        .unwrap();
    assert!(
        matches!(fetched, Err(JwtSourceError::FetchJwtSvid(_))),
        "{fetched:?}"
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}
