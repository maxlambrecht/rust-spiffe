use super::builder::{JwtSourceBuilder, ReconnectConfig, ResourceLimits};
use super::errors::{JwtSourceError, JwtUpdateRejection, MetricsErrorKind};
use super::limits::{metric_kind_for_limit, validate_limits};
use super::metrics::MetricsRecorder;
use super::supervisor::initial_sync_with_retry;
use super::types::ClientFactory;
use crate::bundle::BundleSource;
use crate::observability::error_chain;
use crate::prelude::{debug, info, warn};
use crate::transport::{GrpcStatusCode, TransportError};
use crate::workload_api::client::requested_audience;
use crate::workload_api::source_publication::{Lifecycle, Published, SourceClosed, UpdateReceiver};
use crate::workload_api::supervisor_common::{
    assert_time_driver, with_initial_deadline, ClientConfig, ClientSetup, SourceOwner,
    SupervisorTask,
};
use crate::workload_api::WorkloadApiClient;
use crate::{JwtBundle, JwtBundleSet, JwtSvid, SpiffeId, TrustDomain, WorkloadApiError};
use arc_swap::ArcSwap;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::Mutex;

/// Handle for receiving update notifications from a [`JwtSource`].
///
/// This type wraps the underlying notification mechanism and provides a clean
/// API for detecting when the JWT bundle set has been updated.
///
/// Cloning this handle creates another receiver that shares the same update
/// stream. Each receiver observes the latest sequence number; if a receiver
/// is slow to consume updates, intermediate sequence numbers may be skipped
/// (this is the standard behavior of `watch` channels).
///
/// # Examples
///
/// ```no_run
/// # use spiffe::JwtSource;
/// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
/// let mut updates = source.updated();
///
/// // Wait for an update
/// updates.changed().await?;
/// println!("Update sequence: {}", updates.last());
///
/// // Wait for another update
/// updates.changed().await?;
/// println!("New sequence: {}", updates.last());
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct JwtSourceUpdates {
    updates: UpdateReceiver,
}

impl JwtSourceUpdates {
    /// Waits for the next update and returns the new sequence number.
    ///
    /// This method waits for the next rotation after initial synchronization.
    /// The initial sync does not trigger a notification; only subsequent updates
    /// are notified.
    ///
    /// This method will return an error if the source has been closed or
    /// the internal update task has terminated (e.g., due to shutdown or
    /// an internal error). An update published before closure that this handle
    /// has not seen yet is returned first, including after the last source handle
    /// is dropped; the next call returns the error, and so does every call after it.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::Closed`] if the source has been shut down
    /// or the internal update task has terminated. This can occur due to:
    /// - Explicit shutdown via [`JwtSource::shutdown`] or [`JwtSource::shutdown_with_timeout`]
    /// - Internal task termination (e.g., supervisor task panic)
    pub async fn changed(&mut self) -> Result<u64, JwtSourceError> {
        self.updates
            .changed()
            .await
            .map_err(|SourceClosed| JwtSourceError::Closed)
    }

    /// Returns the last sequence number without waiting.
    ///
    /// This method never blocks and always returns immediately with the
    /// current sequence number.
    pub fn last(&self) -> u64 {
        self.updates.last()
    }

    /// Waits for the sequence number to satisfy a predicate.
    ///
    /// This method first checks whether the source is closed, then checks the
    /// current sequence number; if the predicate is already satisfied, it returns
    /// immediately without waiting and marks that sequence number seen, so the next
    /// `changed()` waits for a newer one. Otherwise, it repeatedly calls `changed()`
    /// until the predicate returns `true`. Every sequence number passed to the predicate
    /// counts as seen, even if the returned future is dropped before it completes, so a
    /// later `changed()` doesn't return it.
    ///
    /// # Errors
    ///
    /// Returns an error if the source has been closed.
    pub async fn wait_for<F>(&mut self, f: F) -> Result<u64, JwtSourceError>
    where
        F: FnMut(&u64) -> bool,
    {
        self.updates
            .wait_for(f)
            .await
            .map_err(|SourceClosed| JwtSourceError::Closed)
    }
}

/// JWT bundles from the Workload API, kept current, and JWT-SVIDs fetched on demand.
///
/// Construction waits for the first JWT bundles. After that, a background task follows
/// bundle rotations and reconnects with backoff, and the getters return the current
/// bundles without waiting. Clones share that task. JWT-SVIDs are not streamed: each
/// [`JwtSource::fetch_jwt_svid`] call asks the agent for one with the given audience.
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe::JwtSource;
/// use std::time::Duration;
/// use tokio::time::timeout;
///
/// let source = JwtSource::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
/// let fetch = source.fetch_jwt_svid(&["https://api.example.org"]);
/// let svid = timeout(Duration::from_secs(10), fetch).await??;
/// let bearer_token: &str = svid.token();
/// # let _ = bearer_token;
/// source.shutdown().await?;
/// # Ok(())
/// # }
/// ```
///
/// A ready source holds JWT bundles; it does not mean the workload can be issued a
/// JWT-SVID. [`JwtSource::updated`] signals bundle changes, and [`JwtSource::state`]
/// returns one coherent revision with its withdrawal reason and the latest rejection.
///
/// # Startup
///
/// During initial sync, `InvalidArgument` from the client factory or the
/// material stream RPC fails construction without retry. `Unimplemented`
/// from the material stream RPC also fails construction, while a factory
/// `Unimplemented` is retried with backoff.
///
/// After readiness, both statuses trigger reconnection with backoff and leave
/// the snapshot and its permission unchanged. Existing withdrawals and normal
/// usability checks, including expiry where applicable, still apply.
/// Retrying `InvalidArgument` after readiness is a deliberate exception to
/// [SPIFFE Workload Endpoint §6].
///
/// [SPIFFE Workload Endpoint §6]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#6-error-codes
///
/// # Updates, rejections and withdrawal
///
/// Updates are applied atomically. `PermissionDenied` on the bundle stream withdraws the
/// bundles until a valid complete response reauthorizes it; a denied JWT-SVID fetch does
/// not.
///
/// Malformed and over-limit updates are rejected and retain the current bundles and
/// revision. A response with an empty `bundles` map is also rejected (Workload API §4.5),
/// but drops the held bundles (§4.4): the source then holds an empty set, so JWT-SVID
/// validation fails closed until a valid complete response arrives. A zero-length value in
/// the map is rejected the same way and drops only the held bundle of its trust domain, or
/// every held bundle if its key isn't a valid trust domain. Read [`JwtSource::state`] to see
/// the latest rejection and count since the last accepted response, including when the bundle
/// revision stays the same.
///
/// # Shutdown
///
/// Use [`JwtSource::shutdown`] to stop the supervisor within the builder's
/// shutdown deadline, or [`JwtSource::shutdown_with_timeout`] for an explicit one.
///
/// Closure is final, however the source closes: an update it hasn't published by then,
/// a withdrawal included, is discarded, and [`JwtSource::state`] no longer changes.
///
/// Shutdown releases the Workload API clients the source holds, even while other
/// handles to it are alive: the supervisor's bundle stream client, and the cached
/// client for JWT-SVID fetches. When the source creates its clients itself, without a
/// custom client factory, their connections to the agent close. A fetch in progress
/// keeps its client until it returns. The source's remaining state, such as its last
/// bundles, is freed when the last handle drops.
///
/// Clients from a custom
/// [`client_factory`](crate::JwtSourceBuilder::client_factory) stay the caller's: the
/// source only drops its own references to them. The source keeps the factory itself,
/// and anything the factory captures, until the last handle drops.
///
/// # Runtime
///
/// Build and use the source under Tokio with the I/O and time drivers enabled
/// (`#[tokio::main]` and `Builder::enable_all()` do). `build()` panics in the caller if
/// the current runtime has no time driver, before contacting the Workload API.
///
/// The supervisor is spawned onto the runtime that is current when `build()` runs. That
/// runtime must outlive the source and keep being polled: a current-thread runtime that
/// nothing drives leaves the source stale, serving its last material, and `is_healthy()`
/// can stay `true`. If the runtime is dropped, the supervisor stops and the source fails
/// closed: getters return [`JwtSourceError::Closed`] and `is_healthy()` is `false`.
#[derive(Clone, Debug)]
pub struct JwtSource {
    inner: Arc<Inner>,
    _shutdown_guard: Arc<SourceOwner>,
}

/// Coherent JWT bundle permission and revision, independent of JWT issuance RPCs.
///
/// The revision changes on accepted material changes, withdrawal, recovery, and a rejected
/// empty bundle response that drops permitted bundles. Other rejections change only the
/// diagnostics, at the same revision. Diagnostics clear on any accepted response.
#[derive(Clone, Debug)]
pub struct JwtSourceState {
    bundles: Arc<JwtBundleSet>,
    revision: u64,
    withdrawal: Option<Arc<WorkloadApiError>>,
    last_rejection: Option<JwtUpdateRejection>,
    consecutive_rejections: u64,
    closed: bool,
}
impl JwtSourceState {
    /// Authoritative bundle revision (initial synchronization is revision zero).
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Whether refresh has permanently ended or shutdown was requested.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    /// Permission error withdrawing the bundle RPC, if any.
    pub const fn withdrawal(&self) -> Option<&Arc<WorkloadApiError>> {
        self.withdrawal.as_ref()
    }
    /// Reason for the latest rejected response since the last accepted response, if any.
    ///
    /// Most rejections keep the last accepted bundles. An empty bundle map
    /// ([`JwtUpdateRejection::MissingRequiredField`]) also drops them; see
    /// [`JwtUpdateRejection`].
    pub const fn last_rejection(&self) -> Option<JwtUpdateRejection> {
        self.last_rejection
    }
    /// Number of responses rejected since the last accepted response, saturating at `u64::MAX`.
    ///
    /// Transport failures and permission withdrawals leave this count unchanged. An accepted
    /// response resets it to zero, including a re-delivery of unchanged material.
    pub const fn consecutive_rejections(&self) -> u64 {
        self.consecutive_rejections
    }
    /// Current permitted bundles, including after terminal closure.
    ///
    /// # Errors
    /// Returns `Withdrawn` until a valid complete bundle response reauthorizes the RPC.
    pub fn bundle_set(&self) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
        if let Some(reason) = &self.withdrawal {
            return Err(JwtSourceError::Withdrawn(Arc::clone(reason)));
        }
        Ok(Arc::clone(&self.bundles))
    }
    /// Whether this view permits bundles containing at least one authority.
    pub fn is_usable(&self) -> bool {
        self.withdrawal.is_none()
            && self
                .bundles
                .iter()
                .any(|(_, b)| b.jwt_authorities().next().is_some())
    }
}

pub(super) struct Inner {
    // Atomically replaced JWT bundles, permission, revision, and rejection,
    // with the update notifications and the closure they are ordered against.
    published: Published<JwtSourceState>,
    limits: ResourceLimits,

    // Cached client for on-demand SVID fetching (recreated on failure).
    // Uses Option to allow lazy initialization.
    // Protected by Mutex to prevent concurrent creation.
    cached_client: ArcSwap<Option<Arc<WorkloadApiClient>>>,
    client_creation_mutex: Mutex<()>,
    // Orders storing a client against shutdown releasing it. Held only for the closed
    // check and the store, never across an await.
    client_slot: std::sync::Mutex<()>,

    // Supervisor configuration and dependencies.
    reconnect: ReconnectConfig,
    client: ClientConfig<ClientFactory>,
    metrics: Option<Arc<dyn MetricsRecorder>>,

    // Lifecycle / shutdown.
    supervisor_running: AtomicBool,
    shutdown_timeout: Option<Duration>,

    // Supervisor task handle (joined/aborted at shutdown).
    supervisor: OnceLock<SupervisorTask>,
}

impl Inner {
    pub(super) const fn reconnect(&self) -> ReconnectConfig {
        self.reconnect
    }
    pub(super) fn metrics(&self) -> Option<&dyn MetricsRecorder> {
        self.metrics.as_deref()
    }
    pub(super) fn client_setup(&self) -> ClientSetup<'_, ClientFactory> {
        self.client.setup()
    }

    fn is_closed(&self) -> bool {
        self.published.lifecycle().is_closed()
    }

    /// Gets the cached client or creates a new one if not available.
    ///
    /// This method is safe to call concurrently. If multiple tasks call this
    /// simultaneously when the cache is empty, only one will create the client;
    /// the others will wait and reuse the newly created client.
    pub(super) async fn get_or_recreate_client(
        &self,
    ) -> Result<Arc<WorkloadApiClient>, JwtSourceError> {
        // Fast path: check cache first
        let cached = self.cached_client.load();
        if let Some(client) = cached.as_ref() {
            return Ok(Arc::clone(client));
        }

        // Slow path: serialize client creation to avoid races
        let _guard = self.client_creation_mutex.lock().await;

        // Double-check: another task might have created it while we waited
        let cached = self.cached_client.load();
        if let Some(client) = cached.as_ref() {
            return Ok(Arc::clone(client));
        }

        // We're the first, create the client
        self.recreate_client_inner().await
    }

    /// Replaces `failed` with a new cached client, stored atomically.
    ///
    /// This method should be called when `failed` returned a retryable error.
    /// It serializes creation to avoid concurrent recreation: if another task
    /// already replaced `failed` while this one waited, the cached replacement
    /// is returned instead of building another client.
    pub(super) async fn recreate_client(
        &self,
        failed: &Arc<WorkloadApiClient>,
    ) -> Result<Arc<WorkloadApiClient>, JwtSourceError> {
        let _guard = self.client_creation_mutex.lock().await;

        let cached = self.cached_client.load();
        if let Some(client) = cached.as_ref() {
            if !Arc::ptr_eq(client, failed) {
                return Ok(Arc::clone(client));
            }
        }

        self.recreate_client_inner().await
    }

    /// Internal helper that actually creates and stores the client.
    /// Must be called while holding `client_creation_mutex`.
    ///
    /// Returns `Closed` when the source closed while the factory ran, whether the
    /// factory succeeded or failed; a created client is dropped without being cached.
    async fn recreate_client_inner(&self) -> Result<Arc<WorkloadApiClient>, JwtSourceError> {
        if self.is_closed() {
            return Err(JwtSourceError::Closed);
        }
        let client = match (self.client.make_client)().await {
            Ok(client) => Arc::new(client),
            Err(_) if self.is_closed() => return Err(JwtSourceError::Closed),
            Err(e) => return Err(JwtSourceError::Source(e)),
        };
        // Clients are dropped after the slot lock is released: a client's destructor
        // runs caller code, which may call back into the source.
        let displaced = {
            let _slot = self.lock_client_slot();
            (!self.is_closed())
                .then(|| self.cached_client.swap(Arc::new(Some(Arc::clone(&client)))))
        };
        match displaced {
            Some(displaced) => {
                drop(displaced);
                Ok(client)
            }
            None => Err(JwtSourceError::Closed),
        }
    }

    /// Drops the source's reference to its cached JWT-SVID client.
    ///
    /// Call after marking the source closed: a client creation that finishes later sees
    /// the closure under the same lock and does not cache its client. The client is
    /// dropped after the lock is released.
    fn release_client(&self) {
        let released = {
            let _slot = self.lock_client_slot();
            self.cached_client.swap(Arc::new(None))
        };
        drop(released);
    }

    fn lock_client_slot(&self) -> std::sync::MutexGuard<'_, ()> {
        // The guarded data is `()`, so a poisoned lock carries no broken state.
        self.client_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtSource")
            .field("published", &"<Published<JwtSourceState>>")
            .field(
                "cached_client",
                &"<ArcSwap<Option<Arc<WorkloadApiClient>>>>",
            )
            .field("client_creation_mutex", &"<Mutex<()>>")
            .field("client_slot", &"<Mutex<()>>")
            .field("reconnect", &self.reconnect)
            .field("limits", &self.limits)
            .field("make_client", &"<ClientFactory>")
            .field("endpoint", &self.client.endpoint)
            .field(
                "metrics",
                &self.metrics.as_ref().map(|_| "<MetricsRecorder>"),
            )
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("lifecycle", &self.published.lifecycle())
            .field(
                "supervisor_running",
                &self.supervisor_running.load(Ordering::Relaxed),
            )
            .field("supervisor", &"<OnceLock<SupervisorTask>>")
            .finish()
    }
}

impl JwtSource {
    /// Creates a `JwtSource` using the default Workload API endpoint.
    ///
    /// The endpoint is resolved from `SPIFFE_ENDPOINT_SOCKET`.
    ///
    /// This waits until `FetchJWTBundles` returns an accepted bundle set, with no timeout;
    /// go-spiffe's `NewJWTSource` also waits for the first update unless its context is
    /// cancelled. An agent that is not running, a socket that does not exist, and a denied
    /// `FetchJWTBundles` are retried with backoff, so `new()` does not return in those cases.
    /// To bound the wait, build the source with [`JwtSourceBuilder::initial_sync_timeout`]:
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use spiffe::JwtSource;
    /// use std::time::Duration;
    ///
    /// let source = JwtSource::builder()
    ///     .initial_sync_timeout(Duration::from_secs(30))
    ///     .build()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// On success, the returned source is already synchronized with the agent and will keep
    /// updating in the background until it is closed. Readiness means JWT bundles only: an
    /// agent that serves bundles to unregistered workloads (SPIRE's
    /// `allow_unauthenticated_verifiers`) lets `new()` return, and
    /// [`JwtSource::fetch_jwt_svid`] then fails with `FetchJwtSvid(NoIdentityIssued)` or
    /// `FetchJwtSvid(PermissionDenied(_))`. The
    /// [module documentation](crate::jwt_source#startup) describes startup in full.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] only for failures that retrying can't fix:
    /// - `SPIFFE_ENDPOINT_SOCKET` is unset, not Unicode, or not a valid endpoint URI
    ///   ([`JwtSourceError::Source`], before any connection attempt),
    /// - the agent answers `FetchJWTBundles` with gRPC `INVALID_ARGUMENT`
    ///   ([`JwtSourceError::Source`]),
    /// - or the agent doesn't implement `FetchJWTBundles` ([`JwtSourceError::UnsupportedRpc`]).
    ///
    /// Failing to connect to the endpoint is retried rather than returned.
    ///
    /// # Panics
    ///
    /// Panics if the current Tokio runtime has no time driver; see the `# Runtime` section
    /// of [`JwtSource`].
    pub async fn new() -> Result<Self, JwtSourceError> {
        JwtSourceBuilder::new().build().await
    }

    /// Creates a builder for configuring a [`JwtSource`].
    ///
    /// The builder allows customizing how the source connects to the SPIFFE
    /// Workload API and how JWT material is managed (e.g. endpoint selection,
    /// reconnection behavior, resource limits).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSource;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = JwtSource::builder()
    ///     .endpoint("unix:///tmp/spire-agent/public/api.sock")
    ///     .build()
    ///     .await?;
    ///
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> JwtSourceBuilder {
        JwtSourceBuilder::new()
    }

    /// Returns a handle for receiving update notifications.
    ///
    /// The handle yields a monotonically increasing sequence number on each
    /// authoritative bundle change, withdrawal, or recovery. This can be used to detect when
    /// the bundle set has changed without polling.
    ///
    /// **Note:** The initial sequence number is 0. Notifications are sent for changed
    /// bundle material, permission withdrawal, and recovery.
    /// The initial sync does not trigger a notification, and neither do re-deliveries
    /// of an unchanged bundle set (e.g. on reconnect after a dropped stream or agent
    /// restart). A byte-identical valid response after withdrawal restores permission
    /// and advances the sequence. An empty bundle response that drops permitted bundles
    /// also advances it. Observe rejection diagnostics through [`Self::state`]. Diagnostic
    /// changes alone leave this sequence unchanged.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::JwtSource;
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut updates = source.updated();
    /// // Wait for the first update notification
    /// updates.changed().await?;
    /// println!("Update sequence: {}", updates.last());
    /// # Ok(())
    /// # }
    /// ```
    pub fn updated(&self) -> JwtSourceUpdates {
        JwtSourceUpdates {
            updates: self.inner.published.subscribe(),
        }
    }

    /// Returns `true` if the source appears healthy and can likely provide usable JWT
    /// bundle material (at least one bundle with at least one JWT authority).
    ///
    /// This method checks that:
    /// - The source is not closed or cancelled
    /// - The update supervisor is still running
    /// - The cached [`JwtBundleSet`] has at least one bundle with at least one JWT authority
    ///   (see `JwtBundle::jwt_authorities`)
    ///
    /// As for `X509Source::is_healthy`, rejected updates alone do not
    /// change the result: a malformed or over-limit update keeps the last accepted bundles.
    /// An empty bundle response drops them, so this method then returns `false` until a
    /// valid complete response arrives. Use [`JwtSourceState::last_rejection`] and
    /// [`JwtSourceState::consecutive_rejections`] to alert on rejected updates.
    ///
    /// This does not perform network probes, does not validate that your Workload API client
    /// is still connected or responsive, and does not verify client liveness. It reflects
    /// local, cached state only.
    ///
    /// **Note:** This check is inherently racy. Between calling `is_healthy()` and
    /// `bundle_set()`, the source may be shut down or the bundle set may change. Use this
    /// for best-effort health checks (e.g., monitoring), not for synchronization.
    /// If you need a guaranteed check, call `bundle_set()` directly and handle the error.
    /// `build()` / builder `build()` only indicates that initial sync completed successfully;
    /// `is_healthy()` is a runtime health signal, not a construction-success signal. There
    /// may be a brief scheduler-dependent window immediately after construction where this
    /// method returns `false` until the background supervisor task is first polled.
    ///
    /// If a [`MetricsRecorder`] callback panics, the supervisor task terminates, update
    /// handles close, and this method reports `false` afterward. Rebuild the source to
    /// resume updates.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::JwtSource;
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// if source.is_healthy() {
    ///     println!("Source appears healthy");
    /// } else {
    ///     println!("Source is unhealthy");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_healthy(&self) -> bool {
        if self.inner.is_closed() || !self.inner.supervisor_running.load(Ordering::Acquire) {
            return false;
        }

        self.state().is_usable()
    }

    /// Acquires a coherent bundle permission/revision observation, including final state.
    /// On a closed source, the snapshot is loaded after the closure is observed, so it is
    /// the final one: nothing is published after the closure.
    /// This immutable observation remains caller-owned; reacquire for current authorization.
    pub fn state(&self) -> JwtSourceState {
        self.observe(|| self.inner.is_closed())
    }

    // Takes the closure check as an argument so tests can close the source between the
    // snapshot load and that check.
    fn observe(&self, is_closed: impl FnOnce() -> bool) -> JwtSourceState {
        let snapshot = self.inner.published.load();
        let closed = is_closed();
        // The source may have published a newer snapshot before closing. Reload it: nothing
        // is published after the closure, so a closed observation carries the final one.
        let snapshot = if closed {
            self.inner.published.load()
        } else {
            snapshot
        };
        let mut state = snapshot.as_ref().clone();
        state.closed = closed;
        state
    }

    /// Returns the current JWT bundle set.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] if the source is closed.
    pub fn bundle_set(&self) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
        self.assert_open()?;
        self.state().bundle_set()
    }

    /// Returns the current bundle for the trust domain, or `None` if unavailable.
    ///
    /// Returns `None` instead of an error
    /// when the bundle cannot be retrieved. Use this when `None` is an acceptable
    /// value for your use case.
    ///
    /// **Note:** This method swallows all errors, including `Closed`. If you need
    /// to detect shutdown, use [`JwtSource::bundle_for_trust_domain`] instead.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::{TrustDomain, JwtSource};
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// let trust_domain = TrustDomain::new("example.org")?;
    ///
    /// if let Some(bundle) = source.try_bundle_for_trust_domain(&trust_domain) {
    ///     println!("Got bundle for {}", trust_domain);
    /// } else {
    ///     println!("No bundle available for {}", trust_domain);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn try_bundle_for_trust_domain(&self, td: &TrustDomain) -> Option<Arc<JwtBundle>> {
        self.bundle_for_trust_domain(td).ok().flatten()
    }

    /// Fetches a JWT SVID for the given audience, for the workload's default identity.
    ///
    /// Unlike X.509 SVIDs which are streamed continuously, JWT SVIDs are fetched
    /// on-demand with specific audiences. This method asks the Workload API for
    /// all identities the workload is entitled to and returns the first parsed
    /// JWT SVID in response order. To ask for one identity, use
    /// [`Self::fetch_jwt_svid_for`]. [`WorkloadApiClient::fetch_jwt_svid`] takes
    /// the same arguments.
    ///
    /// Every value in every token's `aud` must be one of the requested audiences.
    /// The tokens are parsed without local signature verification.
    ///
    /// This method retries once if the request fails with a transient
    /// transport or status error. The retry recreates the cached client.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] if:
    /// - the source is closed
    /// - `audience` is empty, holds an empty value, or has more than
    ///   [`MAX_JWT_AUDIENCE_COUNT`](crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT) values
    ///   (no request is sent)
    /// - the Workload API request fails (after retry)
    /// - no SVID is returned, a token cannot be parsed, or a token's `aud` holds a
    ///   value that was not requested
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::JwtSource;
    /// use std::time::Duration;
    /// use tokio::time::timeout;
    ///
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// // Fetch a JWT-SVID for specific audiences
    /// let fetch = source.fetch_jwt_svid(&["service-a", "service-b"]);
    /// let jwt_svid = timeout(Duration::from_secs(10), fetch).await??;
    /// println!("SPIFFE ID: {}", jwt_svid.spiffe_id());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn fetch_jwt_svid<I>(&self, audience: I) -> Result<JwtSvid, JwtSourceError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_first_jwt_svid(audience, None).await
    }

    /// Fetches a JWT SVID for the given audience, for the identity `spiffe_id`.
    ///
    /// The request asks for `spiffe_id` only. Every token's subject must match it,
    /// including on retry, and every value in every token's `aud` must be one of
    /// the requested audiences. This method returns the first token in response
    /// order. [`WorkloadApiClient::fetch_jwt_svid_for`] takes the same arguments.
    /// The tokens are parsed without local signature verification.
    ///
    /// This method retries once if the request fails with a transient
    /// transport or status error. The retry recreates the cached client.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] if:
    /// - the source is closed
    /// - `audience` is empty, holds an empty value, or has more than
    ///   [`MAX_JWT_AUDIENCE_COUNT`](crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT) values
    ///   (no request is sent)
    /// - the Workload API request fails (after retry)
    /// - the response is empty, a token cannot be parsed, a token's `aud` holds a
    ///   value that was not requested, or a token's subject differs from
    ///   `spiffe_id`
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::JwtSource;
    /// use std::time::Duration;
    /// use tokio::time::timeout;
    ///
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// let spiffe_id = "spiffe://example.org/myservice".parse()?;
    /// let fetch = source.fetch_jwt_svid_for(&["service-a"], &spiffe_id);
    /// let jwt_svid = timeout(Duration::from_secs(10), fetch).await??;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn fetch_jwt_svid_for<I>(
        &self,
        audience: I,
        spiffe_id: &SpiffeId,
    ) -> Result<JwtSvid, JwtSourceError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.fetch_first_jwt_svid(audience, Some(spiffe_id)).await
    }

    /// Fetches a JWT SVID for the given audience and optional SPIFFE ID.
    ///
    /// `None` calls [`Self::fetch_jwt_svid`] and `Some(id)` calls
    /// [`Self::fetch_jwt_svid_for`].
    ///
    /// # Errors
    ///
    /// The errors of the method it calls.
    ///
    /// # Migration
    ///
    /// ```no_run
    /// # async fn example(
    /// #     source: &spiffe::JwtSource,
    /// #     id: &spiffe::SpiffeId,
    /// # ) -> Result<(), spiffe::JwtSourceError> {
    /// // Was: source.fetch_jwt_svid_with_id(["service-a"], None)
    /// let default = source.fetch_jwt_svid(["service-a"]).await?;
    /// // Was: source.fetch_jwt_svid_with_id(["service-a"], Some(id))
    /// let for_id = source.fetch_jwt_svid_for(["service-a"], id).await?;
    /// # let _ = (default, for_id);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Existing calls still build, with a deprecation warning:
    ///
    /// ```no_run
    /// #![allow(deprecated)]
    /// async fn example(
    ///     source: &spiffe::JwtSource,
    ///     id: &spiffe::SpiffeId,
    /// ) -> Result<(), spiffe::JwtSourceError> {
    ///     let _ = source.fetch_jwt_svid_with_id(["service-a"], None).await?;
    ///     let _ = source.fetch_jwt_svid_with_id(["service-a"], Some(id)).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// and fail to build where deprecation warnings are denied:
    ///
    /// ```compile_fail
    /// #![deny(deprecated)]
    /// async fn example(
    ///     source: &spiffe::JwtSource,
    ///     id: &spiffe::SpiffeId,
    /// ) -> Result<(), spiffe::JwtSourceError> {
    ///     let _ = source.fetch_jwt_svid_with_id(["service-a"], None).await?;
    ///     let _ = source.fetch_jwt_svid_with_id(["service-a"], Some(id)).await?;
    ///     Ok(())
    /// }
    /// ```
    #[deprecated(
        since = "0.20.0",
        note = "use `fetch_jwt_svid(audience)` for the default identity or `fetch_jwt_svid_for(audience, &spiffe_id)` for one SPIFFE ID"
    )]
    pub async fn fetch_jwt_svid_with_id<I>(
        &self,
        audience: I,
        spiffe_id: Option<&SpiffeId>,
    ) -> Result<JwtSvid, JwtSourceError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        match spiffe_id {
            None => self.fetch_jwt_svid(audience).await,
            Some(spiffe_id) => self.fetch_jwt_svid_for(audience, spiffe_id).await,
        }
    }

    async fn fetch_first_jwt_svid<I>(
        &self,
        audience: I,
        spiffe_id: Option<&SpiffeId>,
    ) -> Result<JwtSvid, JwtSourceError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.assert_open()?;

        // The caller's error is returned before a client is created. The list is
        // kept for the retry.
        let audience = requested_audience(audience).map_err(JwtSourceError::FetchJwtSvid)?;

        let client = self.inner.get_or_recreate_client().await?;

        match client
            .fetch_first_jwt_svid(audience.clone(), spiffe_id)
            .await
        {
            Ok(svid) => Ok(svid),
            Err(e) if is_retryable_jwt_fetch_error(&e) => {
                debug!("JWT-SVID fetch failed with retryable Workload API error; recreating client and retrying once: error={}", error_chain(&e));
                self.assert_open()?; // Check if closed before retry
                let new_client = self.inner.recreate_client(&client).await?;
                new_client
                    .fetch_first_jwt_svid(audience, spiffe_id)
                    .await
                    .map_err(JwtSourceError::FetchJwtSvid)
            }
            Err(e) => Err(JwtSourceError::FetchJwtSvid(e)),
        }
    }

    /// Requests cancellation and waits for the source supervisor to terminate,
    /// using the builder's graceful deadline.
    ///
    /// The deadline is set by
    /// [`JwtSourceBuilder::shutdown_timeout`](crate::JwtSourceBuilder::shutdown_timeout)
    /// and defaults to 30 seconds. When it expires, this requests supervisor
    /// abort and continues waiting for actual completion, with the same
    /// guarantees as [`JwtSource::shutdown_with_timeout`]. With
    /// `shutdown_timeout(None)`, this waits indefinitely and never aborts.
    ///
    /// The first poll closes admission and requests cancellation. Dropping this
    /// shutdown future preserves that request and the source's join ownership.
    /// Concurrent and repeated callers all observe actual supervisor completion.
    ///
    /// Completion covers the source supervisor, including destruction of its
    /// directly owned futures. It does not join dependency-owned transport workers
    /// or caller-owned JWT fetches.
    ///
    /// The first poll also drops the source's cached JWT-SVID client, without waiting
    /// for fetches in progress: each keeps its client until it returns. A fetch that is
    /// creating a client when shutdown starts returns [`JwtSourceError::Closed`], also
    /// when the factory fails, and drops any client it created. Once shutdown returns,
    /// the source holds no client it got from its factory, even while other handles to
    /// it are alive. It keeps the factory, and anything the factory captures, until the
    /// last handle drops.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::ShutdownTimeout`] after joining if the configured
    /// grace period expired. Supervisor panic counts as termination under the
    /// existing error contract.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::JwtSource;
    /// use std::time::Duration;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = JwtSource::builder()
    ///     .shutdown_timeout(Some(Duration::from_secs(5)))
    ///     .build()
    ///     .await?;
    /// // Graceful for up to 5 seconds, then abort and join.
    /// source.shutdown().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn shutdown(&self) -> Result<(), JwtSourceError> {
        if self.join_supervisor(self.inner.shutdown_timeout).await {
            Err(JwtSourceError::ShutdownTimeout)
        } else {
            Ok(())
        }
    }

    async fn join_supervisor(&self, timeout: Option<Duration>) -> bool {
        self.inner.published.lifecycle().close();
        self.inner.release_client();
        // Production builds install the task synchronously before returning a source.
        // Test-only sources may intentionally have no supervisor.
        let Some(task) = self.inner.supervisor.get() else {
            return false;
        };
        let (outcome, timed_out) = task.join(timeout).await;
        if !timed_out && task.report_failure_once(outcome) {
            warn!("Error joining supervisor task during shutdown: {outcome:?}");
            self.inner
                .record_error(MetricsErrorKind::SupervisorJoinFailed);
        }
        if timed_out {
            warn!("Shutdown grace expired; supervisor aborted and joined");
        }
        timed_out
    }

    /// Requests cancellation, then aborts and joins after a graceful deadline.
    ///
    /// Releases the same clients as [`JwtSource::shutdown`].
    ///
    /// Each caller has its own `timeout`. When its grace period expires, it
    /// requests abort and continues waiting for actual supervisor completion.
    /// Another caller can observe that completion within its own grace period
    /// and return `Ok(())`. Repeated calls after completion return promptly.
    ///
    /// Dropping a shutdown future never loses join ownership. The grace period
    /// is not an absolute wall-clock bound: abort cannot preempt synchronous
    /// callbacks or destructors, and this method waits for them to finish.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::ShutdownTimeout`] after joining if this caller's
    /// grace period expired. Supervisor panic counts as termination under the
    /// existing error contract.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::JwtSource;
    /// use std::time::Duration;
    /// # async fn example(source: JwtSource) -> Result<(), Box<dyn std::error::Error>> {
    /// // Shutdown with 10 second timeout (graceful, then abort if needed)
    /// source.shutdown_with_timeout(Duration::from_secs(10)).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn shutdown_with_timeout(&self, timeout: Duration) -> Result<(), JwtSourceError> {
        if self.join_supervisor(Some(timeout)).await {
            Err(JwtSourceError::ShutdownTimeout)
        } else {
            Ok(())
        }
    }

    /// Shuts down the supervisor using the builder's graceful deadline.
    ///
    /// Deprecated alias for [`JwtSource::shutdown`], which now honors the
    /// configured deadline.
    ///
    /// # Errors
    ///
    /// Same as [`JwtSource::shutdown`].
    #[deprecated(since = "0.20.0", note = "use shutdown()")]
    pub async fn shutdown_configured(&self) -> Result<(), JwtSourceError> {
        self.shutdown().await
    }
}

const fn is_retryable_jwt_fetch_error(error: &WorkloadApiError) -> bool {
    match error {
        WorkloadApiError::Transport(TransportError::Connect(_)) => true,
        WorkloadApiError::Transport(TransportError::Status(status)) => matches!(
            status.code(),
            GrpcStatusCode::Cancelled
                | GrpcStatusCode::DeadlineExceeded
                | GrpcStatusCode::Unavailable
        ),
        _ => false,
    }
}

struct BuildParts {
    client: ClientConfig<ClientFactory>,
    reconnect: ReconnectConfig,
    limits: ResourceLimits,
    metrics: Option<Arc<dyn MetricsRecorder>>,
    shutdown_timeout: Option<Duration>,
    lifecycle: Arc<Lifecycle>,
    shutdown_guard: Arc<SourceOwner>,
}

impl JwtSource {
    fn build_from_synced_bundle_set(
        parts: BuildParts,
        initial_bundle_set: Arc<JwtBundleSet>,
    ) -> Self {
        let BuildParts {
            client,
            reconnect,
            limits,
            metrics,
            shutdown_timeout,
            lifecycle,
            shutdown_guard,
        } = parts;

        let inner = Arc::new(Inner {
            published: Published::new(
                JwtSourceState {
                    bundles: initial_bundle_set,
                    revision: 0,
                    withdrawal: None,
                    last_rejection: None,
                    consecutive_rejections: 0,
                    closed: false,
                },
                lifecycle,
            ),
            cached_client: ArcSwap::from(Arc::new(None)),
            client_creation_mutex: Mutex::new(()),
            client_slot: std::sync::Mutex::new(()),
            reconnect,
            client,
            limits,
            metrics,
            shutdown_timeout,
            supervisor_running: AtomicBool::new(false),
            supervisor: OnceLock::new(),
        });

        let task_inner = Arc::clone(&inner);
        let token = task_inner.published.lifecycle().token().clone();
        let guard_inner = Arc::clone(&task_inner);
        let terminate_on_drop = SupervisorTerminationGuard { inner: guard_inner };
        let handle = tokio::spawn(async move {
            let _terminate_on_drop = terminate_on_drop;
            task_inner.supervisor_running.store(true, Ordering::Release);
            task_inner.run_update_supervisor(token).await;
        });

        let task = SupervisorTask::new(handle);
        shutdown_guard.install_abort(task.abort_handle());
        let installed = inner.supervisor.set(task);
        debug_assert!(installed.is_ok(), "source supervisor installed only once");

        Self {
            inner,
            _shutdown_guard: shutdown_guard,
        }
    }

    /// Awaits an initial sync future that has already applied the construction deadline.
    async fn build_with_initial_sync<F>(
        parts: BuildParts,
        initial_sync: F,
    ) -> Result<Self, JwtSourceError>
    where
        F: Future<Output = Result<Arc<JwtBundleSet>, JwtSourceError>>,
    {
        let initial_bundle_set = initial_sync.await?;

        Ok(Self::build_from_synced_bundle_set(
            parts,
            initial_bundle_set,
        ))
    }

    pub(super) async fn build_with(
        client: ClientConfig<ClientFactory>,
        reconnect: ReconnectConfig,
        limits: ResourceLimits,
        metrics: Option<Arc<dyn MetricsRecorder>>,
        shutdown_timeout: Option<Duration>,
        initial_sync_timeout: Option<Duration>,
    ) -> Result<Self, JwtSourceError> {
        assert_time_driver();
        let reconnect = super::builder::normalize_reconnect(reconnect);

        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown_guard = Arc::new(SourceOwner::new(Arc::clone(&lifecycle)));
        let initial_sync_client = ClientConfig {
            make_client: Arc::clone(&client.make_client),
            endpoint: client.endpoint.clone(),
        };
        let initial_sync_cancel = lifecycle.token().clone();
        let initial_sync_metrics = metrics.clone();
        let initial_sync = async move {
            let mut last_error = None;
            let outcome = with_initial_deadline(
                initial_sync_with_retry(
                    initial_sync_client.setup(),
                    &initial_sync_cancel,
                    reconnect,
                    limits,
                    initial_sync_metrics.as_deref(),
                    &mut last_error,
                ),
                &initial_sync_cancel,
                initial_sync_timeout,
            )
            .await;
            // The initial sync future, and its borrow of `last_error`, has been dropped.
            match outcome {
                Some(result) => result,
                None => Err(JwtSourceError::InitialSyncTimeout {
                    last_error: last_error.map(Box::new),
                }),
            }
        };

        let parts = BuildParts {
            client,
            reconnect,
            limits,
            metrics,
            shutdown_timeout,
            lifecycle,
            shutdown_guard,
        };

        Self::build_with_initial_sync(parts, initial_sync).await
    }

    /// Test-only constructor that creates a `JwtSource` with a provided initial bundle set
    /// without spawning the supervisor task or performing initial sync.
    ///
    /// This allows deterministic unit tests without requiring a real Workload API client.
    #[cfg(test)]
    pub(super) fn new_for_test(
        initial_bundle_set: Arc<JwtBundleSet>,
        reconnect: ReconnectConfig,
        limits: ResourceLimits,
        metrics: Option<Arc<dyn MetricsRecorder>>,
    ) -> Self {
        let make_client: ClientFactory =
            Arc::new(|| Box::pin(async move { Err(WorkloadApiError::EmptyResponse) }));

        Self::new_for_test_with_client_factory(
            initial_bundle_set,
            reconnect,
            limits,
            metrics,
            make_client,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_client_factory(
        initial_bundle_set: Arc<JwtBundleSet>,
        reconnect: ReconnectConfig,
        limits: ResourceLimits,
        metrics: Option<Arc<dyn MetricsRecorder>>,
        make_client: ClientFactory,
    ) -> Self {
        // Normalize reconnect config at the boundary (same as build_with)
        let reconnect = super::builder::normalize_reconnect(reconnect);

        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown_guard = Arc::new(SourceOwner::new(Arc::clone(&lifecycle)));

        let inner = Inner {
            published: Published::new(
                JwtSourceState {
                    bundles: initial_bundle_set,
                    revision: 0,
                    withdrawal: None,
                    last_rejection: None,
                    consecutive_rejections: 0,
                    closed: false,
                },
                lifecycle,
            ),
            cached_client: ArcSwap::from(Arc::new(None)),
            client_creation_mutex: Mutex::new(()),
            client_slot: std::sync::Mutex::new(()),
            reconnect,
            client: ClientConfig {
                make_client,
                endpoint: None,
            },
            limits,
            metrics,
            shutdown_timeout: None,
            supervisor_running: AtomicBool::new(false),
            supervisor: OnceLock::new(),
        };

        Self {
            inner: Arc::new(inner),
            _shutdown_guard: shutdown_guard,
        }
    }

    fn assert_open(&self) -> Result<(), JwtSourceError> {
        if self.inner.is_closed() {
            return Err(JwtSourceError::Closed);
        }
        Ok(())
    }
}

struct SupervisorTerminationGuard {
    inner: Arc<Inner>,
}

#[cfg(test)]
impl SupervisorTerminationGuard {
    fn new(inner: Arc<Inner>) -> Self {
        inner.supervisor_running.store(true, Ordering::Release);
        Self { inner }
    }
}

impl Drop for SupervisorTerminationGuard {
    fn drop(&mut self) {
        self.inner
            .supervisor_running
            .store(false, Ordering::Release);
        self.inner.published.lifecycle().close();
    }
}

/// Mandatory bundle map of `FetchJWTBundles` responses.
pub(super) const EMPTY_BUNDLES_FIELD: &str = crate::workload_api::client::JWT_BUNDLES_FIELD;

/// Outcome of a successfully validated update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ApplyUpdateResult {
    /// The incoming bundle set differed and was stored, notified, and recorded.
    Applied,
    /// The incoming bundle set matched the held material; nothing was stored or notified.
    Unchanged,
    /// The source closed before the update was stored, so it was discarded.
    Discarded,
}

impl Inner {
    pub(super) fn record_error(&self, kind: MetricsErrorKind) {
        if let Some(metrics) = self.metrics.as_deref() {
            metrics.record_error(kind);
        }
    }

    pub(super) fn record_update(&self) {
        if let Some(metrics) = self.metrics.as_deref() {
            metrics.record_update();
        }
    }

    pub(super) fn apply_update(
        &self,
        new_bundle_set: Arc<JwtBundleSet>,
    ) -> Result<ApplyUpdateResult, JwtSourceError> {
        self.apply_update_with(new_bundle_set, || {})
    }

    // Runs `before_store` once the update has passed every check, so tests can close the
    // source between those checks and the store.
    fn apply_update_with(
        &self,
        new_bundle_set: Arc<JwtBundleSet>,
        before_store: impl FnOnce(),
    ) -> Result<ApplyUpdateResult, JwtSourceError> {
        if let Err(e) = validate_limits(&new_bundle_set, self.limits) {
            if let JwtSourceError::ResourceLimitExceeded { kind, .. } = &e {
                self.publish_rejection(JwtUpdateRejection::ResourceLimitExceeded { kind: *kind });
                self.record_error(metric_kind_for_limit(*kind));
            }
            self.record_error(MetricsErrorKind::UpdateRejected);
            return Err(e);
        }
        // The client reports an empty map as `MissingRequiredField`, which the supervisor
        // handles; this keeps any other caller fail-closed in the same way.
        if new_bundle_set.is_empty() {
            let _dropped = self.reject_empty_bundles(None);
            self.record_error(MetricsErrorKind::UpdateRejected);
            return Err(JwtSourceError::Source(
                WorkloadApiError::MissingRequiredField {
                    field: EMPTY_BUNDLES_FIELD,
                },
            ));
        }
        // The Workload API re-delivers the current bundle set as the first item on
        // every new stream (initial sync, reconnect after agent restart, dropped
        // stream, etc.). Skip the store/notify/record when the incoming bundle set is
        // identical to what we already hold and remains permitted. Withdrawal
        // recovery is observable even with identical bytes. This also avoids spurious cache invalidation
        // for consumers who flush JWKS-derived caches on bundle change.
        let current = self.published.load();
        if current.withdrawal.is_none() && current.bundles.as_ref() == new_bundle_set.as_ref() {
            if current.last_rejection.is_some() {
                let mut accepted = current.as_ref().clone();
                accepted.last_rejection = None;
                accepted.consecutive_rejections = 0;
                if !self.published.publish(accepted, false) {
                    return Ok(ApplyUpdateResult::Discarded);
                }
            }
            return Ok(ApplyUpdateResult::Unchanged);
        }
        before_store();
        let accepted = JwtSourceState {
            bundles: new_bundle_set,
            revision: current.revision + 1,
            withdrawal: None,
            last_rejection: None,
            consecutive_rejections: 0,
            closed: false,
        };
        if !self.published.publish(accepted, true) {
            return Ok(ApplyUpdateResult::Discarded);
        }
        if let Some(reason) = &current.withdrawal {
            info!("JWT bundles reauthorized by a valid response; withdrawal ({reason}) cleared");
        }
        self.record_update();
        Ok(ApplyUpdateResult::Applied)
    }

    /// Rejects a response with an empty `bundles` map, or with zero-length values in it, and
    /// drops the held bundles those replace.
    ///
    /// The field is mandatory (Workload API §6.2.2), so the response is reported as rejected
    /// (§4.5: report an error and discard the message), the same way for both.
    /// Previously received values must not be retained after an empty value (§4.4). An empty
    /// map (`trust_domains` is `None`) replaces every bundle, so the source holds an empty set
    /// until a valid complete response, as go-spiffe does. A zero-length value removes the
    /// held bundle of its trust domain (in `trust_domains`) until a valid complete response;
    /// the rest of that response is not adopted, so the other held bundles stay, as for an
    /// empty `X509SVID.bundle` in `X509Source`. Dropping permitted bundles advances the
    /// revision and notifies. A withdrawal stays in place: an empty value does not
    /// reauthorize, and the bundles it hid are dropped silently.
    ///
    /// Returns whether held bundles were dropped: `false` when none was held for them, or
    /// when the source has closed.
    pub(super) fn reject_empty_bundles(
        &self,
        trust_domains: Option<&BTreeSet<TrustDomain>>,
    ) -> bool {
        let current = self.published.load();
        let mut rejected = current.as_ref().clone();
        rejected.last_rejection = Some(JwtUpdateRejection::MissingRequiredField {
            field: EMPTY_BUNDLES_FIELD,
        });
        rejected.consecutive_rejections = rejected.consecutive_rejections.saturating_add(1);
        let kept = trust_domains.map_or_else(JwtBundleSet::new, |dropped| {
            let mut kept = JwtBundleSet::new();
            for (trust_domain, bundle) in current.bundles.iter() {
                if !dropped.contains(trust_domain) {
                    kept.add_bundle(bundle.as_ref().clone());
                }
            }
            kept
        });
        let dropped = kept.len() != current.bundles.len();
        let notify = dropped && current.withdrawal.is_none();
        if dropped {
            rejected.bundles = Arc::new(kept);
        }
        if notify {
            rejected.revision += 1;
        }
        let stored = self.published.publish(rejected, notify);
        stored && dropped
    }

    pub(super) fn publish_rejection(&self, reason: JwtUpdateRejection) {
        let current = self.published.load();
        let mut rejected = current.as_ref().clone();
        rejected.last_rejection = Some(reason);
        rejected.consecutive_rejections = rejected.consecutive_rejections.saturating_add(1);
        let _stored = self.published.publish(rejected, false);
    }

    pub(super) fn withdraw(&self, error: &WorkloadApiError) {
        let reason = match error {
            WorkloadApiError::PermissionDenied(message) => {
                WorkloadApiError::PermissionDenied(message.clone())
            }
            WorkloadApiError::NoIdentityIssued => WorkloadApiError::NoIdentityIssued,
            _ => return,
        };
        let current = self.published.load();
        if current.withdrawal.is_some() {
            return;
        }
        let mut withdrawn = current.as_ref().clone();
        withdrawn.revision += 1;
        let reason = Arc::new(reason);
        withdrawn.withdrawal = Some(Arc::clone(&reason));
        if !self.published.publish(withdrawn, true) {
            return;
        }
        warn!(
            "JWT bundles withdrawn: {reason}; bundle getters fail until a valid response \
             reauthorizes FetchJWTBundles"
        );
    }
}

impl BundleSource for JwtSource {
    type Item = JwtBundle;
    type Error = JwtSourceError;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error> {
        self.assert_open()?;
        Ok(self.state().bundle_set()?.get(trust_domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::jwt::JwtAuthority;
    use crate::transport::Endpoint;
    use crate::workload_api::client::JwtFetchTestHook;
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;

    fn updates_for_test(rx: watch::Receiver<u64>) -> JwtSourceUpdates {
        JwtSourceUpdates {
            updates: UpdateReceiver::new(rx, Arc::new(Lifecycle::default())),
        }
    }

    /// Publishes the current state again, as a new update.
    fn publish_again(source: &JwtSource) {
        let current = source.inner.published.load().as_ref().clone();
        assert!(source.inner.published.publish(current, true));
    }

    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    #[test]
    #[expect(clippy::indexing_slicing, reason = "reviewed signed fixture JSON")]
    fn jwt_authority_policy_preserves_source_bundle_withdrawal() {
        use crate::{JwtSvid, JwtSvidError};
        use serde_json::{json, Value};

        let fixtures: Vec<Value> = serde_json::from_str(include_str!(
            "../../tests/testdata/jwt/authority-policy.json"
        ))
        .unwrap();
        let fixture = fixtures
            .iter()
            .find(|row| row["name"] == "ec_ES256")
            .unwrap();
        let token = fixture["token"].as_str().unwrap();
        let domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(domain.clone());
        bundle
            .add_jwk_authority_json(&serde_json::to_vec(&fixture["jwk"]).unwrap())
            .unwrap();
        let initial: JwtBundleSet = std::iter::once(bundle.clone()).collect();
        let source = JwtSource::new_for_test(
            Arc::new(initial.clone()),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        JwtSvid::parse_and_validate(token, &source, &["receiver"]).unwrap();

        let withdrawn: JwtBundleSet = std::iter::once(JwtBundle::new(domain)).collect();
        source.inner.apply_update(Arc::new(withdrawn)).unwrap();
        assert!(matches!(
            JwtSvid::parse_and_validate(token, &source, &["receiver"]),
            Err(JwtSvidError::AuthorityNotFound(_))
        ));
        assert!(!source.is_healthy());
        assert_eq!(source.updated().last(), 1);

        let mut incompatible = fixture["jwk"].clone();
        incompatible["key_ops"] = json!(["sign"]);
        bundle
            .add_jwk_authority_json(&serde_json::to_vec(&incompatible).unwrap())
            .unwrap();
        source
            .inner
            .apply_update(Arc::new(std::iter::once(bundle).collect()))
            .unwrap();
        assert!(matches!(
            JwtSvid::parse_and_validate(token, &source, &["receiver"]),
            Err(JwtSvidError::AuthorityVerificationNotPermitted)
        ));
        assert_eq!(source.updated().last(), 2);

        source.inner.apply_update(Arc::new(initial)).unwrap();
        JwtSvid::parse_and_validate(token, &source, &["receiver"]).unwrap();
        assert_eq!(source.updated().last(), 3);
    }

    fn jwk_with_kid(kid: &str) -> JwtAuthority {
        let json = format!(
            r#"{{
                "kty": "oct",
                "kid": "{kid}",
                "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
            }}"#
        );
        JwtAuthority::from_jwk_json(json.as_bytes()).expect("valid JWK JSON")
    }

    fn create_test_bundle_set() -> Arc<JwtBundleSet> {
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(jwk_with_kid("kid-1"));
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(bundle);
        Arc::new(bundle_set)
    }

    fn test_jwt_svid() -> JwtSvid {
        let header = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#);
        let claims = Base64UrlUnpadded::encode_string(
            br#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );
        JwtSvid::parse_insecure(&format!("{header}.{claims}.sig")).unwrap()
    }

    #[derive(Clone)]
    enum FetchOutcome {
        Ok,
        PermissionDenied(&'static str),
        NoIdentityIssued,
        HintNotFound(&'static str),
        InvalidJwt,
        Unavailable,
    }

    impl FetchOutcome {
        fn into_result(self) -> Result<JwtSvid, WorkloadApiError> {
            match self {
                Self::Ok => Ok(test_jwt_svid()),
                Self::PermissionDenied(msg) => {
                    Err(WorkloadApiError::PermissionDenied(msg.to_owned()))
                }
                Self::NoIdentityIssued => Err(WorkloadApiError::NoIdentityIssued),
                Self::HintNotFound(hint) => Err(WorkloadApiError::HintNotFound(hint.to_owned())),
                Self::InvalidJwt => Err(WorkloadApiError::JwtSvid(
                    JwtSvid::parse_insecure("not-a-jwt").unwrap_err(),
                )),
                Self::Unavailable => Err(WorkloadApiError::from_status(
                    tonic::Status::unavailable("agent unavailable"),
                )),
            }
        }
    }

    struct FetchTestSource {
        source: JwtSource,
        factory_calls: Arc<AtomicUsize>,
        fetch_calls: Arc<AtomicUsize>,
    }

    fn source_with_fetch_outcomes(outcomes: Vec<FetchOutcome>) -> FetchTestSource {
        let outcomes = Arc::new(Mutex::new(VecDeque::from(outcomes)));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let fetch_calls = Arc::new(AtomicUsize::new(0));

        let make_client: ClientFactory = {
            let outcomes = Arc::clone(&outcomes);
            let factory_calls = Arc::clone(&factory_calls);
            let fetch_calls = Arc::clone(&fetch_calls);

            Arc::new(move || {
                factory_calls.fetch_add(1, Ordering::SeqCst);

                let hook: JwtFetchTestHook = {
                    let outcomes = Arc::clone(&outcomes);
                    let fetch_calls = Arc::clone(&fetch_calls);

                    Arc::new(move |_audience, _spiffe_id| {
                        fetch_calls.fetch_add(1, Ordering::SeqCst);
                        let outcome = outcomes
                            .lock()
                            .unwrap()
                            .pop_front()
                            .expect("test fetch outcome must be available");
                        Box::pin(async move { outcome.into_result() })
                    })
                };

                Box::pin(async move {
                    Ok(WorkloadApiClient::new_with_jwt_fetch_hook(
                        Endpoint::parse("tcp://127.0.0.1:1").unwrap(),
                        hook,
                    ))
                })
            })
        };

        let source = JwtSource::new_for_test_with_client_factory(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            make_client,
        );

        FetchTestSource {
            source,
            factory_calls,
            fetch_calls,
        }
    }

    async fn fetch_test_result(
        outcomes: Vec<FetchOutcome>,
    ) -> (Result<JwtSvid, JwtSourceError>, FetchTestSource) {
        let test_source = source_with_fetch_outcomes(outcomes);
        let spiffe_id = SpiffeId::new("spiffe://example.org/service").unwrap();
        let result = test_source
            .source
            .fetch_jwt_svid_for(["aud1"], &spiffe_id)
            .await;
        (result, test_source)
    }

    #[tokio::test]
    async fn fetch_jwt_svid_does_not_retry_permission_denied() {
        let (result, test_source) =
            fetch_test_result(vec![FetchOutcome::PermissionDenied("not allowed")]).await;

        assert!(matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(
                WorkloadApiError::PermissionDenied(msg)
            )) if msg == "not allowed"
        ));
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 1);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fetch_jwt_svid_does_not_retry_no_identity_issued() {
        let (result, test_source) = fetch_test_result(vec![FetchOutcome::NoIdentityIssued]).await;

        assert!(matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(
                WorkloadApiError::NoIdentityIssued
            ))
        ));
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 1);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fetch_jwt_svid_does_not_retry_hint_not_found() {
        let (result, test_source) =
            fetch_test_result(vec![FetchOutcome::HintNotFound("external")]).await;

        assert!(matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(
                WorkloadApiError::HintNotFound(hint)
            )) if hint == "external"
        ));
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 1);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fetch_jwt_svid_does_not_retry_jwt_parse_error() {
        let (result, test_source) = fetch_test_result(vec![FetchOutcome::InvalidJwt]).await;

        assert!(matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(WorkloadApiError::JwtSvid(_)))
        ));
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 1);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fetch_jwt_svid_retries_once_on_unavailable() {
        let (result, test_source) =
            fetch_test_result(vec![FetchOutcome::Unavailable, FetchOutcome::Ok]).await;

        result.expect("retry should return second successful JWT-SVID fetch");
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 2);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn fetch_jwt_svid_returns_second_failure_after_retry() {
        let (result, test_source) = fetch_test_result(vec![
            FetchOutcome::Unavailable,
            FetchOutcome::PermissionDenied("still denied"),
        ])
        .await;

        assert!(matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(
                WorkloadApiError::PermissionDenied(msg)
            )) if msg == "still denied"
        ));
        assert_eq!(test_source.factory_calls.load(Ordering::SeqCst), 2);
        assert_eq!(test_source.fetch_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_fetch_retries_share_one_replacement_client() {
        let factory_calls = Arc::new(AtomicUsize::new(0));
        // Holds both fetches on the first client until both have reached it,
        // so both fail on it before either retries.
        let first_client_gate = Arc::new(tokio::sync::Barrier::new(2));

        let make_client: ClientFactory = {
            let factory_calls = Arc::clone(&factory_calls);
            Arc::new(move || {
                let client_index = factory_calls.fetch_add(1, Ordering::SeqCst);
                let gate = Arc::clone(&first_client_gate);
                let hook: JwtFetchTestHook = Arc::new(move |_audience, _spiffe_id| {
                    let gate = Arc::clone(&gate);
                    Box::pin(async move {
                        if client_index == 0 {
                            gate.wait().await;
                            FetchOutcome::Unavailable.into_result()
                        } else {
                            FetchOutcome::Ok.into_result()
                        }
                    })
                });
                Box::pin(async move {
                    Ok(WorkloadApiClient::new_with_jwt_fetch_hook(
                        Endpoint::parse("tcp://127.0.0.1:1").unwrap(),
                        hook,
                    ))
                })
            })
        };

        let source = JwtSource::new_for_test_with_client_factory(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            make_client,
        );
        let spiffe_id = SpiffeId::new("spiffe://example.org/service").unwrap();

        let (first, second) = tokio::join!(
            source.fetch_jwt_svid_for(["aud1"], &spiffe_id),
            source.fetch_jwt_svid_for(["aud1"], &spiffe_id),
        );

        first.expect("first fetch should succeed on the replacement client");
        second.expect("second fetch should succeed on the replacement client");
        // The original client plus exactly one replacement.
        assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
    }

    /// Trust domain present but no JWT keys (e.g. empty JWKS) — not sufficient for `is_healthy`.
    fn create_bundle_set_trust_domain_without_jwt_authorities() -> Arc<JwtBundleSet> {
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(JwtBundle::new(trust_domain));
        Arc::new(bundle_set)
    }

    fn supervisor_running_guard_for_test(source: &JwtSource) -> SupervisorTerminationGuard {
        SupervisorTerminationGuard::new(Arc::clone(&source.inner))
    }

    async fn terminate_supervisor_for_test(terminate_guard: SupervisorTerminationGuard) {
        tokio::spawn(async move {
            let _terminate_on_drop = terminate_guard;
        })
        .await
        .expect("supervisor termination task should not panic");
    }

    #[tokio::test]
    async fn build_with_initial_sync_timeout_does_not_eagerly_create_jwt_client() {
        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown_guard = Arc::new(SourceOwner::new(Arc::clone(&lifecycle)));
        let make_client: ClientFactory = Arc::new(|| {
            Box::pin(async {
                std::future::pending::<Result<WorkloadApiClient, WorkloadApiError>>().await
            })
        });

        let source = tokio::time::timeout(
            Duration::from_millis(100),
            JwtSource::build_with_initial_sync(
                BuildParts {
                    client: ClientConfig {
                        make_client,
                        endpoint: None,
                    },
                    reconnect: ReconnectConfig {
                        min_backoff: Duration::from_millis(10),
                        max_backoff: Duration::from_millis(10),
                    },
                    limits: ResourceLimits::default(),
                    metrics: None,
                    shutdown_timeout: Some(Duration::from_millis(10)),
                    lifecycle,
                    shutdown_guard,
                },
                async { Ok::<_, JwtSourceError>(create_test_bundle_set()) },
            ),
        )
        .await
        .expect("build_with post-initial-sync path should not wait on on-demand client creation")
        .expect("initial sync should succeed before timeout");

        assert!(
            source.inner.cached_client.load().is_none(),
            "on-demand JWT client should start empty and be created lazily"
        );

        let _unused = source
            .shutdown_with_timeout(Duration::from_millis(10))
            .await;
    }

    #[tokio::test]
    async fn test_wait_for_immediate_satisfaction() {
        let (tx, rx) = watch::channel(5u64);
        let mut updates = updates_for_test(rx);

        // Predicate is already satisfied (current value is 5, which is > 3)
        let result = updates.wait_for(|&seq| seq > 3).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 5);

        // Update the value
        let _unused: Result<_, _> = tx.send(10);

        // Wait for predicate to be satisfied again (should return immediately with new value)
        let result = updates.wait_for(|&seq| seq > 8).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 10);
    }

    #[tokio::test]
    async fn test_wait_for_waits_when_not_satisfied() {
        let (tx, rx) = watch::channel(1u64);
        let mut updates = updates_for_test(rx);

        // Spawn a task to update the value after a short delay
        let tx_clone = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _unused: Result<_, _> = tx_clone.send(5);
        });

        // Predicate is not satisfied initially (1 is not > 3)
        // Should wait and then return when value becomes 5
        let result = tokio::time::timeout(Duration::from_secs(1), updates.wait_for(|&seq| seq > 3))
            .await
            .expect("Should complete within timeout");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 5);
    }

    #[tokio::test]
    async fn test_updated_only_notifies_on_rotations_after_initial_sync() {
        // Verify that updated().changed() only notifies on rotations after initial sync,
        // not on the initial sync itself. The initial sequence number is 0.
        let (tx, rx) = watch::channel(0u64);
        let mut updates = updates_for_test(rx.clone());

        // Initial value is 0, so changed() should wait for an update
        let tx_clone = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Simulate first rotation after initial sync
            let _unused: Result<_, _> = tx_clone.send(1);
        });

        // Should wait and then return when value becomes 1 (first rotation)
        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("Should complete within timeout");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);
        assert_eq!(updates.last(), 1);
    }

    #[tokio::test]
    async fn test_updated_initial_sequence_is_zero() {
        // Verify that the initial sequence number is 0
        let (_tx, rx) = watch::channel(0u64);
        let updates = updates_for_test(rx);
        assert_eq!(updates.last(), 0);
    }

    #[tokio::test]
    async fn test_updated_subscribes_at_current_sequence() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );

        publish_again(&source);

        let mut updates = source.updated();
        assert_eq!(updates.last(), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), updates.changed())
                .await
                .is_err(),
            "new subscribers should wait for updates after subscription"
        );

        publish_again(&source);
        assert_eq!(updates.changed().await.unwrap(), 2);
    }

    /// Publishes `seq` from another thread and returns once that thread holds the value
    /// lock. Until it releases the lock, about 100 ms later, the receivers' version still
    /// names the previous sequence while reading the value blocks. A receiver that sees
    /// that version in `changed()` therefore reads `seq` before the version moves to it.
    fn publish_during_next_read(tx: &watch::Sender<u64>, seq: u64) -> std::thread::JoinHandle<()> {
        let tx = tx.clone();
        let (locked, wait_locked) = std::sync::mpsc::channel();
        let publisher = std::thread::spawn(move || {
            tx.send_modify(|value| {
                *value = seq;
                locked.send(()).unwrap();
                // Only the test's sensitivity depends on this delay: if the receiver
                // reaches `changed()` after the release, it sees `seq` there and passes.
                std::thread::sleep(Duration::from_millis(100));
            });
        });
        wait_locked.recv().unwrap();
        publisher
    }

    #[tokio::test(start_paused = true)]
    async fn changed_does_not_return_a_sequence_published_during_its_read_twice() {
        let (tx, rx) = watch::channel(0u64);
        let mut updates = updates_for_test(rx);

        // Unseen sequence: `changed()` takes its immediate path.
        tx.send(1).unwrap();
        let publisher = publish_during_next_read(&tx, 2);
        assert_eq!(updates.changed().await.unwrap(), 2);
        publisher.join().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), updates.changed())
                .await
                .is_err(),
            "sequence 2 was already returned"
        );

        // No unseen sequence: `changed()` waits in its `select!`.
        {
            let mut changed = std::pin::pin!(updates.changed());
            assert!(
                tokio::time::timeout(Duration::from_secs(1), changed.as_mut())
                    .await
                    .is_err(),
                "no update was published"
            );
            tx.send(3).unwrap();
            let publisher = publish_during_next_read(&tx, 4);
            assert_eq!(changed.await.unwrap(), 4);
            publisher.join().unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), updates.changed())
                .await
                .is_err(),
            "sequence 4 was already returned"
        );

        tx.send(5).unwrap();
        assert_eq!(updates.changed().await.unwrap(), 5);
    }

    /// With no `updated()` / `watch` subscribers yet, a publication must still advance the
    /// shared sequence; the first `updated()` should observe that value.
    #[test]
    fn test_publication_advances_sequence_before_first_subscriber() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        publish_again(&source);
        let updates = source.updated();
        assert_eq!(updates.last(), 1);
    }

    #[tokio::test]
    async fn test_updates_changed_returns_closed_after_shutdown() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        source.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return after shutdown");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_wait_for_returns_closed_after_shutdown() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        source.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), updates.wait_for(|&seq| seq > 0))
            .await
            .expect("wait_for should return after shutdown");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test]
    async fn wait_for_returns_closed_after_shutdown_even_when_predicate_matches_current() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();
        let current = updates.last();

        source.shutdown().await.unwrap();

        let result = updates.wait_for(|seq| *seq == current).await;
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_changed_delivers_pending_update_before_closed() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        publish_again(&source);
        source.inner.published.lifecycle().close();

        assert_eq!(updates.changed().await.unwrap(), 1);
        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return closed after pending update is observed");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_changed_returns_closed_after_last_source_drop() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        drop(source);

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return after last source handle is dropped");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn changed_delivers_an_unseen_update_after_the_sender_drops() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        publish_again(&source);
        drop(source);
        assert!(updates.updates.sender_is_gone(), "the sender is gone");

        assert_eq!(updates.last(), 1);
        assert_eq!(updates.changed().await.unwrap(), 1);
        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return closed after the final update is observed");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn changed_delivers_an_update_published_just_before_closure() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let mut updates = source.updated();

        // `changed` found the source open; the source then publishes sequence 1 and closes.
        let result = updates.updates.next_unseen(|| {
            publish_again(&source);
            source.inner.published.lifecycle().close();
        });

        assert_eq!(result, Some(Ok(1)));
        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return closed after the final update is observed");
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_marks_an_immediately_matching_sequence_seen() {
        let (tx, rx) = watch::channel(0u64);
        let mut updates = updates_for_test(rx);

        tx.send(1).unwrap();
        assert_eq!(updates.wait_for(|seq| *seq == 1).await.unwrap(), 1);

        let mut changed = std::pin::pin!(updates.changed());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), changed.as_mut())
                .await
                .is_err(),
            "sequence 1 was already returned by wait_for"
        );
        tx.send(2).unwrap();
        assert_eq!(changed.await.unwrap(), 2);
    }

    #[test]
    fn closed_state_does_not_carry_a_snapshot_older_than_the_closure() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );

        // Publish revision 1 and close the source after `state` loaded revision 0.
        let state = source.observe(|| {
            source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
            source.inner.published.lifecycle().close();
            source.inner.is_closed()
        });

        assert!(state.is_closed());
        assert_eq!(state.revision(), 1);
        assert!(state.withdrawal().is_some());
    }

    #[tokio::test]
    async fn test_dropping_last_source_handle_cancels_supervisor_token() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let clone = source.clone();
        let task_inner = Arc::clone(&source.inner);
        let token = task_inner.published.lifecycle().token().clone();
        let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            token.cancelled().await;
            let _unused: Result<_, _> = stopped_tx.send(());
            drop(task_inner);
        });

        drop(source);
        // One public handle still holds the shutdown guard, so cancellation must not fire yet.
        assert!(!clone.inner.published.lifecycle().token().is_cancelled());

        drop(clone);
        tokio::time::timeout(Duration::from_secs(1), stopped_rx)
            .await
            .expect("supervisor token should be cancelled when last source handle is dropped")
            .expect("supervisor observer should send stop notification");
    }

    #[tokio::test]
    async fn test_supervisor_termination_marks_unhealthy_and_closes_updates() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let running_guard = supervisor_running_guard_for_test(&source);
        let mut changed_updates = source.updated();
        let mut wait_updates = source.updated();

        assert!(
            source.is_healthy(),
            "cached bundle set should be healthy while supervisor is running"
        );

        terminate_supervisor_for_test(running_guard).await;

        assert!(
            !source.is_healthy(),
            "source must be unhealthy after supervisor termination"
        );
        let changed = tokio::time::timeout(Duration::from_secs(1), changed_updates.changed())
            .await
            .expect("changed should stop waiting after supervisor termination");
        assert!(matches!(changed, Err(JwtSourceError::Closed)));

        let waited = tokio::time::timeout(
            Duration::from_secs(1),
            wait_updates.wait_for(|&seq| seq > 0),
        )
        .await
        .expect("wait_for should stop waiting after supervisor termination");
        assert!(matches!(waited, Err(JwtSourceError::Closed)));
    }

    #[tokio::test]
    async fn wait_for_returns_closed_after_supervisor_termination_even_when_predicate_matches_current(
    ) {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let running_guard = supervisor_running_guard_for_test(&source);
        let mut updates = source.updated();
        let current = updates.last();

        terminate_supervisor_for_test(running_guard).await;

        let result = updates.wait_for(|seq| *seq == current).await;
        assert!(matches!(result, Err(JwtSourceError::Closed)));
    }

    #[test]
    fn test_is_healthy_false_when_bundle_set_is_empty() {
        let source = JwtSource::new_for_test(
            Arc::new(JwtBundleSet::new()),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let _guard = supervisor_running_guard_for_test(&source);
        assert!(!source.is_healthy(), "empty bundle set must be unhealthy");
    }

    #[test]
    fn test_is_healthy_false_when_trust_domain_has_no_jwt_authorities() {
        let source = JwtSource::new_for_test(
            create_bundle_set_trust_domain_without_jwt_authorities(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let _guard = supervisor_running_guard_for_test(&source);
        assert!(
            !source.is_healthy(),
            "bundle with no signing keys must be unhealthy even if the trust domain is present"
        );
    }

    #[test]
    fn test_is_healthy_true_when_trust_domain_has_jwt_authority() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let _guard = supervisor_running_guard_for_test(&source);
        assert!(source.is_healthy());
    }

    #[tokio::test]
    async fn is_healthy_false_after_shutdown() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let _guard = supervisor_running_guard_for_test(&source);

        assert!(source.is_healthy());
        source.shutdown().await.unwrap();
        assert!(!source.is_healthy());
    }

    #[test]
    fn is_healthy_false_after_cancel() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let _guard = supervisor_running_guard_for_test(&source);

        assert!(source.is_healthy());
        source.inner.published.lifecycle().close();
        assert!(!source.is_healthy());
    }

    /// Test metrics recorder that counts error recordings by kind.
    struct TestMetricsRecorder {
        counts: Arc<Mutex<HashMap<MetricsErrorKind, u64>>>,
    }

    impl TestMetricsRecorder {
        fn new() -> Self {
            Self {
                counts: Arc::new(Mutex::new(HashMap::new())),
            }
        }

        fn count(&self, kind: MetricsErrorKind) -> u64 {
            *self.counts.lock().unwrap().get(&kind).unwrap_or(&0)
        }
    }

    impl MetricsRecorder for TestMetricsRecorder {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            *self.counts.lock().unwrap().entry(kind).or_insert(0) += 1;
        }
    }

    struct OrderingMetricsRecorder {
        updates: Mutex<Option<JwtSourceUpdates>>,
        update_sequences: Mutex<Vec<Option<u64>>>,
    }

    impl OrderingMetricsRecorder {
        fn new() -> Self {
            Self {
                updates: Mutex::new(None),
                update_sequences: Mutex::new(Vec::new()),
            }
        }

        fn set_updates(&self, updates: JwtSourceUpdates) {
            *self.updates.lock().unwrap() = Some(updates);
        }

        fn update_sequences(&self) -> Vec<Option<u64>> {
            self.update_sequences.lock().unwrap().clone()
        }

        fn record_observed_update(&self) {
            let sequence = self
                .updates
                .lock()
                .unwrap()
                .as_ref()
                .map(JwtSourceUpdates::last);
            self.update_sequences.lock().unwrap().push(sequence);
        }
    }

    impl MetricsRecorder for OrderingMetricsRecorder {
        fn record_update(&self) {
            self.record_observed_update();
        }

        fn record_reconnect(&self) {}
        fn record_error(&self, _kind: MetricsErrorKind) {}
    }

    struct PanickingOrderingMetricsRecorder {
        inner: OrderingMetricsRecorder,
    }

    impl PanickingOrderingMetricsRecorder {
        fn new() -> Self {
            Self {
                inner: OrderingMetricsRecorder::new(),
            }
        }

        fn set_updates(&self, updates: JwtSourceUpdates) {
            self.inner.set_updates(updates);
        }

        fn update_sequences(&self) -> Vec<Option<u64>> {
            self.inner.update_sequences()
        }
    }

    impl MetricsRecorder for PanickingOrderingMetricsRecorder {
        fn record_update(&self) {
            self.inner.record_observed_update();
            panic!("intentional metrics panic for update ordering test");
        }

        fn record_reconnect(&self) {}
        fn record_error(&self, _kind: MetricsErrorKind) {}
    }

    #[test]
    fn test_apply_update_notifies_before_recording_success_metrics() {
        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            Arc::new(JwtBundleSet::new()),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
        );
        metrics.set_updates(source.updated());

        let result = source.inner.apply_update(create_test_bundle_set());

        assert_eq!(
            result.expect("valid JWT bundle set update should be accepted"),
            ApplyUpdateResult::Applied
        );
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.bundle_set().unwrap().iter().count(), 1);
    }

    #[test]
    fn test_apply_update_skips_notify_for_unchanged_bundle_set() {
        // The Workload API re-delivers the current bundle set as the first item on every
        // new stream (initial sync, reconnect after a dropped stream, agent restart, etc.).
        // apply_update must not treat re-delivery of an identical bundle set as a rotation.
        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
        );
        metrics.set_updates(source.updated());

        // Same bundle set (by value) delivered again, e.g. on reconnect.
        let result = source.inner.apply_update(create_test_bundle_set());

        assert_eq!(
            result.expect("re-delivery of an unchanged bundle set should be accepted"),
            ApplyUpdateResult::Unchanged
        );
        assert_eq!(
            source.updated().last(),
            0,
            "no notification should be sent for an unchanged bundle set"
        );
        assert!(
            metrics.update_sequences().is_empty(),
            "record_update should not be called for an unchanged bundle set"
        );

        // A genuine rotation (different bundle set) must still notify.
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut rotated_bundle = JwtBundle::new(trust_domain);
        rotated_bundle.add_jwt_authority(jwk_with_kid("kid-2"));
        let mut rotated_bundle_set = JwtBundleSet::new();
        rotated_bundle_set.add_bundle(rotated_bundle);

        let result = source
            .inner
            .apply_update(Arc::new(rotated_bundle_set))
            .expect("valid rotation should be accepted");
        assert_eq!(result, ApplyUpdateResult::Applied);
        assert_eq!(
            source.updated().last(),
            1,
            "a genuine rotation should still notify"
        );
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
    }

    #[test]
    fn test_apply_update_publishes_and_notifies_before_panicking_success_metrics() {
        let metrics = Arc::new(PanickingOrderingMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            Arc::new(JwtBundleSet::new()),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<PanickingOrderingMetricsRecorder>::clone(&metrics)),
        );
        metrics.set_updates(source.updated());

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source.inner.apply_update(create_test_bundle_set())
        }));

        result.expect_err("metrics recorder should panic after notification");
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.bundle_set().unwrap().iter().count(), 1);
    }

    #[test]
    fn test_metrics_recorded_exactly_once_per_rejected_update() {
        // Verify that UpdateRejected and limit metrics are recorded exactly once
        // per rejected update, with no double-counting.
        use super::super::builder::ResourceLimits;
        use crate::bundle::jwt::JwtBundle;

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_jwks_bytes: Some(1000),
        };

        // Create a bundle set with 1 bundle (exceeds max_bundles=0)
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(jwk_with_kid("kid-1"));
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(bundle);

        // Create source using test seam
        let source = {
            let metrics = Arc::clone(&metrics);
            JwtSource::new_for_test(
                Arc::new(JwtBundleSet::new()),
                ReconnectConfig::default(),
                limits,
                Some(metrics),
            )
        };

        // Apply update that should be rejected due to max_bundles limit
        let result = source.inner.apply_update(Arc::new(bundle_set));

        // Should fail with ResourceLimitExceeded
        assert!(matches!(
            result,
            Err(JwtSourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        // Verify metrics recorded exactly once
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 1);
        // Verify no other limit metrics were recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleJwksBytes), 0);
    }

    #[test]
    fn test_new_with_normalizes_reconnect_config() {
        // Verify that JwtSource::build_with() normalizes reconnect config at the authoritative boundary.
        use super::super::builder::ResourceLimits;
        use std::time::Duration;

        let initial_bundle_set = create_test_bundle_set();

        // Create reconnect config with inverted min/max (min > max)
        let inverted_reconnect = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };

        // Create source using test seam with inverted reconnect config
        let source = JwtSource::new_for_test(
            initial_bundle_set,
            inverted_reconnect,
            ResourceLimits::default(),
            None,
        );

        // Verify that reconnect config was normalized (swapped)
        assert_eq!(source.inner.reconnect.min_backoff, Duration::from_secs(1));
        assert_eq!(source.inner.reconnect.max_backoff, Duration::from_secs(10));
    }

    #[test]
    fn test_initial_sync_validation_records_correct_metrics() {
        // Verify that validation records limit metrics,
        // but does NOT record UpdateRejected (that's recorded by apply_update).
        use super::super::builder::ResourceLimits;
        use super::super::limits::validate_bundle_set;

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_jwks_bytes: Some(1000),
        };

        // Create a bundle set with 1 bundle (exceeds max_bundles=0)
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(jwk_with_kid("kid-1"));
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(bundle);

        // Validate bundle set (simulating validation used in both initial sync and updates)
        let result = validate_bundle_set(&bundle_set, limits, Some(metrics.as_ref()));

        // Should fail with ResourceLimitExceeded
        assert!(matches!(
            result,
            Err(JwtSourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        // Verify limit metric was recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        // Verify UpdateRejected was NOT recorded (that's recorded by apply_update, not validate_bundle_set)
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 0);
        // Verify no other limit metrics were recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleJwksBytes), 0);
    }

    #[test]
    fn test_resource_limits_unlimited() {
        // Verify that ResourceLimits::unlimited() creates limits with all fields set to None.
        use super::super::builder::ResourceLimits;

        let unlimited = ResourceLimits::unlimited();
        assert_eq!(unlimited.max_bundles, None);
        assert_eq!(unlimited.max_bundle_jwks_bytes, None);
    }

    #[test]
    fn test_resource_limits_default_limits() {
        // Verify that ResourceLimits::default_limits() creates limits with conservative defaults.
        use super::super::builder::ResourceLimits;

        let limits = ResourceLimits::default_limits();
        assert_eq!(limits.max_bundles, Some(200));
        assert_eq!(limits.max_bundle_jwks_bytes, Some(4 * 1024 * 1024)); // 4MB
    }

    #[test]
    fn test_resource_limits_mixed() {
        // Verify that ResourceLimits can have mixed unlimited and limited fields.
        use super::super::builder::ResourceLimits;

        let mixed = ResourceLimits {
            max_bundles: Some(50),
            max_bundle_jwks_bytes: None, // Unlimited
        };

        assert_eq!(mixed.max_bundles, Some(50));
        assert_eq!(mixed.max_bundle_jwks_bytes, None);
    }
    #[tokio::test]
    async fn issuance_denial_does_not_withdraw_bundles_and_issuance_cannot_reauthorize_them() {
        let test = source_with_fetch_outcomes(vec![
            FetchOutcome::PermissionDenied("ID A denied"),
            FetchOutcome::Ok,
            FetchOutcome::Ok,
        ]);
        let source = &test.source;
        source.fetch_jwt_svid(["aud1"]).await.unwrap_err();
        source.bundle_set().unwrap();
        assert_eq!(source.state().revision(), 0);
        source.fetch_jwt_svid(["aud1"]).await.unwrap();
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        source.fetch_jwt_svid(["aud1"]).await.unwrap();
        source.bundle_set().unwrap_err();
        assert_eq!(
            source.inner.apply_update(create_test_bundle_set()).unwrap(),
            ApplyUpdateResult::Applied
        );
        source.bundle_set().unwrap();
    }

    #[test]
    fn bundle_withdrawal_is_sticky_through_invalid_updates_and_closure() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        source
            .inner
            .withdraw(&WorkloadApiError::PermissionDenied("denied".into()));
        assert_eq!(source.state().revision(), 1);
        source
            .inner
            .apply_update(Arc::new(JwtBundleSet::new()))
            .unwrap_err();
        source.bundle_set().unwrap_err();
        // The empty response still drops the withdrawn bundles, without a new revision.
        let state = source.state();
        assert_eq!(state.revision(), 1);
        assert_eq!(state.consecutive_rejections(), 1);
        assert!(state.bundles.is_empty());
        source.inner.published.lifecycle().close();
        assert!(source.state().is_closed());
        source.state().bundle_set().unwrap_err();
    }

    /// Feeds one stream of items through the supervisor's update loop.
    async fn run_stream(source: &JwtSource, items: Vec<Result<JwtBundleSet, WorkloadApiError>>) {
        let mut stream = futures::stream::iter(items);
        let _result = source
            .inner
            .process_stream_updates(&mut stream, &CancellationToken::new(), 0)
            .await;
    }

    /// The error the client returns for `JWTBundlesResponse { bundles: {} }`.
    const fn empty_response() -> WorkloadApiError {
        WorkloadApiError::MissingRequiredField {
            field: EMPTY_BUNDLES_FIELD,
        }
    }

    const EMPTY_REJECTION: JwtUpdateRejection = JwtUpdateRejection::MissingRequiredField {
        field: "JWTBundlesResponse.bundles",
    };

    #[tokio::test]
    async fn parse_rejection_records_update_rejected_instead_of_stream_error() {
        let metrics = Arc::new(TestMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<TestMetricsRecorder>::clone(&metrics)),
        );
        run_stream(
            &source,
            vec![Err(WorkloadApiError::InvalidResponseField {
                field: "JWTBundlesResponse.bundles",
            })],
        )
        .await;
        assert_eq!(source.state().consecutive_rejections(), 1);
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 1);
        assert_eq!(
            metrics.count(MetricsErrorKind::StreamError),
            0,
            "one kind per rejected response"
        );
    }

    #[tokio::test]
    async fn stream_permission_denied_records_its_own_kind() {
        use crate::observability::capture::Level;
        let metrics = Arc::new(TestMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<TestMetricsRecorder>::clone(&metrics)),
        );
        let logs = crate::observability::capture::start();
        for _ in 0..2 {
            run_stream(
                &source,
                vec![Err(WorkloadApiError::PermissionDenied("denied".into()))],
            )
            .await;
        }
        assert!(source.state().withdrawal().is_some());
        assert_eq!(metrics.count(MetricsErrorKind::PermissionDenied), 2);
        assert_eq!(metrics.count(MetricsErrorKind::StreamError), 0);
        assert_eq!(
            logs.count(Level::Warn, "withdrawn"),
            1,
            "{:?}",
            logs.all("")
        );

        run_stream(&source, vec![Ok(create_test_bundle_set().as_ref().clone())]).await;
        assert!(source.state().withdrawal().is_none());
        assert_eq!(
            logs.count(Level::Info, "reauthorized"),
            1,
            "{:?}",
            logs.all("")
        );
    }

    #[tokio::test]
    async fn repeated_empty_response_rejections_log_at_debug_after_three() {
        use crate::observability::capture::Level;
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let logs = crate::observability::capture::start();
        run_stream(
            &source,
            std::iter::repeat_with(|| Err(empty_response()))
                .take(5)
                .collect(),
        )
        .await;
        assert_eq!(
            logs.count(Level::Warn, "missing JWTBundlesResponse.bundles"),
            3
        );
        let repeated = logs.lines(Level::Debug, "missing JWTBundlesResponse.bundles");
        assert_eq!(repeated.len(), 2, "{:?}", logs.all("bundles"));
        assert!(
            repeated
                .last()
                .is_some_and(|line| line.contains("consecutive_rejections=5")),
            "{repeated:?}"
        );
    }

    #[tokio::test]
    async fn empty_response_drops_bundles_and_same_stream_recovers() {
        let metrics = Arc::new(TestMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<TestMetricsRecorder>::clone(&metrics)),
        );
        let updates = source.updated();

        run_stream(&source, vec![Err(empty_response()), Err(empty_response())]).await;
        let state = source.state();
        assert_eq!(state.last_rejection(), Some(EMPTY_REJECTION));
        assert_eq!(state.consecutive_rejections(), 2);
        assert_eq!((state.revision(), updates.last()), (1, 1));
        assert!(state.bundle_set().unwrap().is_empty());
        assert!(!state.is_usable());
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 2);

        // The stream stays open after an empty response; a later item on it recovers.
        run_stream(
            &source,
            vec![
                Err(empty_response()),
                Ok(create_test_bundle_set().as_ref().clone()),
            ],
        )
        .await;
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.consecutive_rejections(), 0);
        assert_eq!((state.revision(), updates.last()), (2, 2));
        assert!(state.is_usable());
    }

    #[tokio::test]
    async fn parser_errors_are_classified_and_retain_bundles() {
        let initial = create_test_bundle_set();
        let source = JwtSource::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let bundle_error: WorkloadApiError =
            JwtBundle::from_jwt_authorities(TrustDomain::new("example.org").unwrap(), b"not json")
                .unwrap_err()
                .into();
        let trust_domain_error: WorkloadApiError =
            TrustDomain::try_from("Bad Domain").unwrap_err().into();
        for (count, (error, reason)) in [
            (bundle_error, JwtUpdateRejection::InvalidBundle),
            (trust_domain_error, JwtUpdateRejection::InvalidTrustDomain),
        ]
        .into_iter()
        .enumerate()
        {
            run_stream(&source, vec![Err(error)]).await;
            let state = source.state();
            assert_eq!(state.last_rejection(), Some(reason));
            assert_eq!(state.consecutive_rejections(), count as u64 + 1);
            assert_eq!(state.revision(), 0);
            assert!(Arc::ptr_eq(&state.bundle_set().unwrap(), &initial));
        }

        // A transport error neither counts nor clears the diagnostic.
        run_stream(&source, vec![Err(WorkloadApiError::EmptyResponse)]).await;
        let state = source.state();
        assert_eq!(
            state.last_rejection(),
            Some(JwtUpdateRejection::InvalidTrustDomain)
        );
        assert_eq!(state.consecutive_rejections(), 2);
    }

    #[tokio::test]
    async fn empty_response_then_withdrawal_recovers_on_valid_response() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let updates = source.updated();

        run_stream(
            &source,
            vec![
                Err(empty_response()),
                Err(WorkloadApiError::NoIdentityIssued),
            ],
        )
        .await;
        let state = source.state();
        assert_eq!((state.revision(), updates.last()), (2, 2));
        assert!(state.withdrawal().is_some());
        state.bundle_set().unwrap_err();
        // The rejection survives the withdrawal, as in `X509SourceState`.
        assert_eq!(state.last_rejection(), Some(EMPTY_REJECTION));
        assert_eq!(state.consecutive_rejections(), 1);

        run_stream(&source, vec![Ok(create_test_bundle_set().as_ref().clone())]).await;
        let state = source.state();
        assert_eq!((state.revision(), updates.last()), (3, 3));
        assert!(state.withdrawal().is_none());
        assert_eq!(state.last_rejection(), None);
        assert!(state.is_usable());
    }

    #[test]
    fn empty_response_reports_whether_it_dropped_bundles() {
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        assert!(
            source.inner.reject_empty_bundles(None),
            "held bundles are dropped"
        );
        assert!(
            !source.inner.reject_empty_bundles(None),
            "nothing left to drop"
        );

        // Under a withdrawal the held bundles are still dropped, without a new revision.
        assert_eq!(
            source.inner.apply_update(create_test_bundle_set()).unwrap(),
            ApplyUpdateResult::Applied
        );
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        let revision = source.state().revision();
        assert!(source.inner.reject_empty_bundles(None));
        assert!(!source.inner.reject_empty_bundles(None));
        assert_eq!(source.state().revision(), revision);
    }

    #[test]
    fn empty_bundle_value_drops_only_its_trust_domain() {
        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();
        let mut two_domains = create_test_bundle_set().as_ref().clone();
        let mut other_bundle = JwtBundle::new(other.clone());
        other_bundle.add_jwt_authority(jwk_with_kid("kid-2"));
        two_domains.add_bundle(other_bundle);
        let source = JwtSource::new_for_test(
            Arc::new(two_domains.clone()),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
        );
        let held_other = source.state().bundles.get(&other);
        for domain in [&example, &other] {
            assert_eq!(
                source.try_bundle_for_trust_domain(domain),
                two_domains.get(domain)
            );
            assert!(source.try_bundle_for_trust_domain(domain).is_some());
        }
        assert!(source
            .try_bundle_for_trust_domain(&TrustDomain::new("unknown.org").unwrap())
            .is_none());

        assert!(source
            .inner
            .reject_empty_bundles(Some(&BTreeSet::from([example.clone()]))));
        let state = source.state();
        assert_eq!(state.bundles.get(&example), None);
        assert_eq!(state.bundles.get(&other), held_other);
        assert!(source.try_bundle_for_trust_domain(&example).is_none());
        assert_eq!(source.try_bundle_for_trust_domain(&other), held_other);
        assert_eq!(state.revision(), 1);
        assert_eq!(state.last_rejection(), Some(EMPTY_REJECTION));
        assert!(state.is_usable());
        // A repeat, or a trust domain without a held bundle, drops nothing.
        assert!(!source
            .inner
            .reject_empty_bundles(Some(&BTreeSet::from([example.clone()]))));
        assert!(!source.inner.reject_empty_bundles(Some(&BTreeSet::new())));
        assert_eq!(source.state().revision(), 1);
        assert_eq!(source.state().consecutive_rejections(), 3);

        // Under a withdrawal the bundle is still dropped, without a new revision.
        assert_eq!(
            source.inner.apply_update(Arc::new(two_domains)).unwrap(),
            ApplyUpdateResult::Applied
        );
        for domain in [&example, &other] {
            assert!(source.try_bundle_for_trust_domain(domain).is_some());
        }
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        for domain in [&example, &other] {
            assert!(source.try_bundle_for_trust_domain(domain).is_none());
        }
        let revision = source.state().revision();
        assert!(source
            .inner
            .reject_empty_bundles(Some(&BTreeSet::from([other.clone()]))));
        let state = source.state();
        assert_eq!(state.revision(), revision);
        assert_eq!(state.bundles.get(&other), None);
        assert!(state.bundles.get(&example).is_some());
    }

    #[test]
    fn over_limit_update_retains_bundles_until_an_accepted_update() {
        let initial = create_test_bundle_set();
        let source = JwtSource::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits {
                max_bundles: Some(1),
                max_bundle_jwks_bytes: None,
            },
            None,
        );
        let mut oversized = initial.as_ref().clone();
        let mut other = JwtBundle::new(TrustDomain::new("other.org").unwrap());
        other.add_jwt_authority(jwk_with_kid("kid-2"));
        oversized.add_bundle(other);

        for count in [1, 2] {
            source
                .inner
                .apply_update(Arc::new(oversized.clone()))
                .unwrap_err();
            let state = source.state();
            assert_eq!(
                state.last_rejection(),
                Some(JwtUpdateRejection::ResourceLimitExceeded {
                    kind: super::super::errors::LimitKind::MaxBundles,
                })
            );
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(state.revision(), 0);
            assert!(Arc::ptr_eq(&state.bundle_set().unwrap(), &initial));
        }
        assert_eq!(source.updated().last(), 0);

        // An unchanged re-delivery is accepted and clears the diagnostic.
        assert_eq!(
            source.inner.apply_update(create_test_bundle_set()).unwrap(),
            ApplyUpdateResult::Unchanged
        );
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.consecutive_rejections(), 0);
        assert_eq!(state.revision(), 0);
        assert_eq!(source.updated().last(), 0);
    }
}

#[cfg(test)]
mod closure_tests {
    use super::*;

    type Source = JwtSource;
    type SourceError = JwtSourceError;
    type Updates = JwtSourceUpdates;
    type Writer = fn(&Inner);

    fn bundles(kid: &str) -> Arc<JwtBundleSet> {
        let jwks = format!(
            r#"{{"keys":[{{"kid":"{kid}","kty":"EC","crv":"P-256","x":"unused","y":"unused"}}]}}"#
        );
        let mut bundles = JwtBundleSet::new();
        bundles.add_bundle(
            JwtBundle::from_jwt_authorities(
                TrustDomain::new("example.org").unwrap(),
                jwks.as_bytes(),
            )
            .unwrap(),
        );
        Arc::new(bundles)
    }

    fn new_source(metrics: Option<Arc<dyn MetricsRecorder>>) -> Source {
        Source::new_for_test(
            bundles("initial"),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            metrics,
        )
    }

    const ROTATE: Writer = |inner| {
        let _result = inner.apply_update(bundles("rotated")).unwrap();
    };

    /// What the supervisor writes. Each writer advances the revision by one, except the
    /// rejection, which changes only the diagnostics.
    const WRITERS: [(&str, Writer); 4] = [
        ("rotation", ROTATE),
        ("empty bundles", |inner| {
            let _dropped = inner.reject_empty_bundles(None);
        }),
        ("withdrawal", |inner| {
            inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        }),
        ("rejection", |inner| {
            inner.publish_rejection(JwtUpdateRejection::InvalidBundle);
        }),
    ];

    /// Everything a state holds, except whether the source is closed.
    fn material(state: &JwtSourceState) -> impl PartialEq + Debug + use<> {
        (
            state.revision,
            Arc::as_ptr(&state.bundles) as usize,
            state.withdrawal.is_some(),
            state.last_rejection,
            state.consecutive_rejections,
        )
    }

    fn stored(inner: &Inner) -> Arc<JwtSourceState> {
        inner.published.load()
    }

    /// Stores revision 1 as an update does, up to waking the subscribers.
    fn store_unnotified(inner: &Inner) {
        let mut next = stored(inner).as_ref().clone();
        next.revision += 1;
        assert!(inner.published.store(next, true));
    }

    fn notify(inner: &Inner) {
        inner.published.wake_subscribers();
    }

    include!("../workload_api/source_closure_tests.rs");

    /// The source closes after the update passed every check and before it is stored.
    #[test]
    fn an_update_caught_before_its_store_by_the_closure_is_discarded() {
        for closer in CLOSERS {
            let context = format!("{closer:?}");
            let metrics = Arc::new(UpdateCount::default());
            let source = new_source(Some(Arc::<UpdateCount>::clone(&metrics)));
            let inner = Arc::clone(&source.inner);
            let mut updates = source.updated();
            let before = material(&stored(&inner));

            let _result = inner
                .apply_update_with(bundles("rotated"), || {
                    let _source = closer.close(source);
                    assert_closed(&mut updates, &context);
                })
                .unwrap();

            assert_eq!(material(&stored(&inner)), before, "{context}");
            assert_closed(&mut updates, &context);
            assert_eq!(metrics.get(), 0, "{context}");
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::workload_api::lifecycle_test_support::*;
    use tokio::sync::oneshot;

    type Source = JwtSource;
    type SourceError = JwtSourceError;

    async fn build(factory: Factory, timeout: Option<Duration>) -> Source {
        Source::builder()
            .client_factory(factory)
            .shutdown_timeout(timeout)
            .build()
            .await
            .unwrap()
    }

    fn observer(source: &Source) -> tokio::task::AbortHandle {
        source.inner.supervisor.get().unwrap().abort_handle()
    }

    fn controlled(
        timeout: Option<Duration>,
    ) -> (Source, oneshot::Sender<()>, oneshot::Receiver<()>) {
        controlled_with_metrics(timeout, None)
    }

    #[expect(
        clippy::used_underscore_binding,
        reason = "Test fixture installs abort permission in the public-owner drop guard"
    )]
    fn controlled_with_metrics(
        timeout: Option<Duration>,
        metrics: Option<Arc<dyn MetricsRecorder>>,
    ) -> (Source, oneshot::Sender<()>, oneshot::Receiver<()>) {
        let mut bundles = JwtBundleSet::new();
        bundles.add_bundle(
            JwtBundle::from_jwt_authorities(
                TrustDomain::new("example.org").unwrap(),
                br#"{"keys":[{"kid":"probe","kty":"EC","crv":"P-256","x":"unused","y":"unused"}]}"#,
            )
            .unwrap(),
        );
        let mut source = Source::new_for_test(
            Arc::new(bundles),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            metrics,
        );
        Arc::get_mut(&mut source.inner).unwrap().shutdown_timeout = timeout;
        let (release, released) = oneshot::channel();
        let (dropped, destroyed) = oneshot::channel();
        let guard = SupervisorTerminationGuard {
            inner: Arc::clone(&source.inner),
        };
        let drop = OnDrop(Some(dropped));
        let task = tokio::spawn(async move {
            let _guard = guard;
            let _drop = drop;
            let _result = released.await;
        });
        let task = SupervisorTask::new(task);
        source._shutdown_guard.install_abort(task.abort_handle());
        source.inner.supervisor.set(task).unwrap();
        (source, release, destroyed)
    }

    fn restore(source: &Source, initial: &Arc<JwtSourceState>) {
        source
            .inner
            .apply_update(Arc::clone(&initial.bundles))
            .unwrap();
    }

    include!("../workload_api/source_lifecycle_tests.rs");
}

#[cfg(test)]
mod startup_tests {
    use super::{
        JwtSource as Source, JwtSourceError as SourceError, MetricsErrorKind, MetricsRecorder,
    };
    use crate::workload_api::lifecycle_test_support::Factory;
    const RPC: &str = "FetchJWTBundles";
    include!("../workload_api/source_startup_tests.rs");
    include!("../workload_api/source_env_endpoint_tests.rs");
    include!("../workload_api/source_observability_tests.rs");

    /// Rejects every initial bundle set at validation: one bundle is over the limit.
    fn reject_initial_material(
        builder: crate::jwt_source::JwtSourceBuilder,
    ) -> crate::jwt_source::JwtSourceBuilder {
        builder.resource_limits(crate::jwt_source::ResourceLimits::new(Some(0), None))
    }

    #[cfg(unix)]
    #[test]
    fn env_endpoint_resolved_at_build_is_used_for_lazy_jwt_svid_client() {
        after_env_endpoint_change(
            "env_endpoint_resolved_at_build_is_used_for_lazy_jwt_svid_client",
            vec![Step::Valid],
            async |source, mut a, mut b| {
                assert_eq!(
                    watchdog(a.calls.recv()).await.unwrap(),
                    "/SpiffeWorkloadAPI/FetchJWTBundles"
                );
                // The test server denies the request; only the endpoint it reached matters.
                let _denied = watchdog(source.fetch_jwt_svid(["audience"])).await;
                let mut saw_fetch = false;
                while let Ok(path) = a.calls.try_recv() {
                    saw_fetch |= path == "/SpiffeWorkloadAPI/FetchJWTSVID";
                }
                assert!(
                    saw_fetch,
                    "lazy JWT-SVID client must use the build-time endpoint"
                );
                assert!(
                    matches!(b.calls.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
                    "a later SPIFFE_ENDPOINT_SOCKET value must not be used"
                );
                watchdog(source.shutdown()).await.unwrap();
            },
        );
    }
}

#[cfg(test)]
#[path = "shutdown_release_tests.rs"]
mod shutdown_release_tests;
