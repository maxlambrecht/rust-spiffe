use super::builder::{JwtSourceBuilder, ReconnectConfig, ResourceLimits};
use super::errors::{JwtSourceError, JwtUpdateRejection, MetricsErrorKind};
use super::limits::{metric_kind_for_limit, validate_limits};
use super::metrics::{ContainedRecorder, MetricsRecorder};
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

/// Receives update notifications from a [`JwtSource`].
///
/// A clone is another receiver of the same updates. Each receiver sees the latest sequence
/// number, so a slow one can skip intermediate numbers.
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
    /// Waits for the next update and returns its sequence number.
    ///
    /// The initial sync isn't an update, and one published before [`JwtSource::updated`] was
    /// called counts as seen. If this receiver hasn't seen the latest update published before
    /// the source closed, that update is still returned, once, even after the last source
    /// handle is dropped. After that, every call returns the error.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::Closed`] once the source has closed, by shutdown or because
    /// its background task ended, for example after a panic.
    pub async fn changed(&mut self) -> Result<u64, JwtSourceError> {
        self.updates
            .changed()
            .await
            .map_err(|SourceClosed| JwtSourceError::Closed)
    }

    /// Returns the current sequence number without waiting.
    pub fn last(&self) -> u64 {
        self.updates.last()
    }

    /// Waits for a sequence number that satisfies `f`, starting with the current one.
    ///
    /// Every number passed to `f` counts as seen, even if the returned future is dropped
    /// before it completes, so a later [`changed`](Self::changed) doesn't return it.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::Closed`] if the source is closed, even if the current number
    /// satisfies `f`, or if it closes before a number does.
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
/// Construction retries failures with backoff, except the ones that
/// [`JwtSourceBuilder::build`] returns. [`JwtSourceBuilder::initial_sync_timeout`] bounds it.
///
/// During construction, `InvalidArgument` from the client factory or the material RPC
/// (`FetchJWTBundles`) and `Unimplemented` from the material RPC fail without retry.
/// `Unimplemented` from the client factory is retried.
///
/// After construction, the background task retries both statuses with backoff, and they
/// change neither the held bundles nor their permission. An earlier withdrawal still applies.
/// Retrying `InvalidArgument` then is a deliberate exception to [SPIFFE Workload Endpoint §6].
///
/// [SPIFFE Workload Endpoint §6]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#6-error-codes
///
/// # Updates, rejections and withdrawal
///
/// Each response is a complete update, and is applied atomically or rejected. What the source
/// holds changes as follows:
///
/// | Event | JWT bundles |
/// |-------|-------------|
/// | Valid complete response | Replaced |
/// | `PermissionDenied` or `NoIdentityIssued` on the bundle stream | Withdrawn until a valid complete response reauthorizes it |
/// | Malformed or over-limit response | Kept |
/// | Response with an empty bundle map, or a zero-length value in it | Rejected, and what the [empty value](#empty-values) replaces is removed. The rest is kept |
/// | Any other connection or stream failure | Kept, while the source reconnects with backoff |
///
/// JWT-SVID fetches are independent of the bundle stream: a denied fetch doesn't withdraw the
/// bundles, and a successful one doesn't reauthorize them.
///
/// [`JwtSource::state`] reports the withdrawal reason, the latest rejection, and the number of
/// rejections since the last accepted response, including when the bundle revision stays the
/// same.
///
/// ## Empty values
///
/// The Workload API requires the `bundles` map. A response in which it is empty, or holds a
/// zero-length value, is rejected (Workload API §4.5), and the bundles received before must
/// not be kept (§4.4). Until a valid complete response arrives:
///
/// - An empty map removes every held bundle.
/// - A zero-length value removes the held bundle of its trust domain, or every held bundle if
///   its key isn't a trust domain name or a SPIFFE ID without a path.
///
/// JWT-SVID validation then fails closed for those trust domains. Nothing else in the rejected
/// response is applied, and the other held bundles stay.
///
/// # Shutdown
///
/// [`JwtSource::shutdown`] stops the background task with the builder's grace period, and
/// [`JwtSource::shutdown_with_timeout`] with an explicit one. Both release the source's
/// Workload API clients.
///
/// Closure is final, however the source closes: an update it hasn't published by then, a
/// withdrawal included, is discarded, and [`JwtSource::state`] no longer changes.
///
/// # Runtime
///
/// Build and use the source under Tokio with the I/O and time drivers enabled
/// (`#[tokio::main]` and `Builder::enable_all()` do). `build()` panics in the caller if
/// there is no current runtime, or if it has no time driver, before contacting the
/// Workload API.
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

/// One coherent observation of a [`JwtSource`]'s bundles, including its final state after
/// closure.
///
/// The revision advances on an accepted change, a withdrawal, a recovery, and a rejected empty
/// bundle map or value that removes permitted bundles. Other rejections change only the
/// diagnostics, and any accepted response clears those. JWT-SVID fetches don't affect it.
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
    /// Revision of the bundles. The initial synchronization is revision zero.
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Whether the source has closed, or its shutdown was requested.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    /// The permission error that withdrew the bundles, if they are withdrawn.
    pub const fn withdrawal(&self) -> Option<&Arc<WorkloadApiError>> {
        self.withdrawal.as_ref()
    }
    /// Why the latest rejected response since the last accepted one was rejected, if any.
    ///
    /// Most rejections keep the held bundles; see [`JwtUpdateRejection`].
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
    /// The held bundles, whether or not the source is closed.
    ///
    /// # Errors
    /// Returns `Withdrawn` until a valid complete bundle response reauthorizes the RPC.
    pub fn bundle_set(&self) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
        if let Some(reason) = &self.withdrawal {
            return Err(JwtSourceError::Withdrawn(Arc::clone(reason)));
        }
        Ok(Arc::clone(&self.bundles))
    }
    /// Whether the bundles are permitted and at least one of them has a JWT authority.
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

    // Client for JWT-SVID fetches, created on the first one and replaced on failure. The mutex
    // serializes its creation.
    cached_client: ArcSwap<Option<Arc<WorkloadApiClient>>>,
    client_creation_mutex: Mutex<()>,
    // Orders storing a client against shutdown releasing it. Held only for the closed
    // check and the store, never across an await.
    client_slot: std::sync::Mutex<()>,

    // Supervisor configuration and dependencies.
    reconnect: ReconnectConfig,
    client: ClientConfig<ClientFactory>,
    metrics: Option<Arc<ContainedRecorder>>,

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
    pub(super) fn metrics(&self) -> Option<&ContainedRecorder> {
        self.metrics.as_deref()
    }
    pub(super) fn client_setup(&self) -> ClientSetup<'_, ClientFactory> {
        self.client.setup()
    }

    fn is_closed(&self) -> bool {
        self.published.lifecycle().is_closed()
    }

    /// Returns the cached client, or creates it. Concurrent callers share one creation.
    pub(super) async fn get_or_recreate_client(
        &self,
    ) -> Result<Arc<WorkloadApiClient>, JwtSourceError> {
        let cached = self.cached_client.load();
        if let Some(client) = cached.as_ref() {
            return Ok(Arc::clone(client));
        }

        let _guard = self.client_creation_mutex.lock().await;

        // Another task may have created it meanwhile.
        let cached = self.cached_client.load();
        if let Some(client) = cached.as_ref() {
            return Ok(Arc::clone(client));
        }

        self.recreate_client_inner().await
    }

    /// Replaces `failed`, which returned a retryable error, with a new cached client.
    ///
    /// If another task already replaced it, its replacement is returned.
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

    /// Creates and caches a client. The caller must hold `client_creation_mutex`.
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
    /// Creates a `JwtSource` with the default settings and the endpoint in
    /// `SPIFFE_ENDPOINT_SOCKET`.
    ///
    /// This waits for the first JWT bundles with no timeout. An agent that isn't running, a
    /// socket that doesn't exist, and a denied `FetchJWTBundles` are retried with backoff. To
    /// bound the wait, use [`JwtSourceBuilder::initial_sync_timeout`]:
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
    /// A ready source doesn't mean that the workload can be issued a JWT-SVID. The [module
    /// documentation](crate::jwt_source#startup) describes this, and startup in full.
    ///
    /// # Errors
    ///
    /// Returns only failures that retrying can't fix, listed in [`JwtSourceBuilder::build`].
    ///
    /// # Panics
    ///
    /// Panics like [`JwtSourceBuilder::build`].
    pub async fn new() -> Result<Self, JwtSourceError> {
        JwtSourceBuilder::new().build().await
    }

    /// Creates a builder, to configure the endpoint, backoff, limits, metrics and timeouts.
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
    /// The sequence number starts at 0 and advances on each change of the bundles, withdrawal
    /// and recovery, and when a rejected empty bundle map or value removes permitted bundles.
    /// After a withdrawal, a response with the same bundles is a recovery.
    ///
    /// The initial sync, a re-delivery of unchanged bundles (for example after a reconnect),
    /// and a rejection that removes nothing don't advance it. Read rejections from
    /// [`Self::state`].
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

    /// Returns `true` if the source is running and holds usable JWT bundles.
    ///
    /// All of these must hold:
    ///
    /// - The source isn't closed, and its background task is running.
    /// - The bundles aren't withdrawn.
    /// - At least one bundle has at least one JWT authority.
    ///
    /// This reads local state only: it doesn't probe the agent or the connection to it. A
    /// rejected update that keeps the bundles doesn't change the result; use
    /// [`JwtSourceState::last_rejection`] and [`JwtSourceState::consecutive_rejections`] to
    /// alert on those. An [empty value](JwtSource#empty-values) turns it `false` if no
    /// authority is left.
    ///
    /// Use this for monitoring, not for synchronization: the source can change before the next
    /// call, so handle the error of [`Self::bundle_set`] instead of checking first. It can
    /// briefly be `false` right after construction, until the background task is first polled.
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

    /// Returns one coherent observation of the source.
    ///
    /// The observation doesn't change; call this again for the current state. After closure,
    /// it returns the final state.
    pub fn state(&self) -> JwtSourceState {
        self.observe(|| self.inner.is_closed())
    }

    // Takes the closure check as an argument so tests can close the source between the
    // snapshot load and that check.
    fn observe(&self, is_closed: impl FnOnce() -> bool) -> JwtSourceState {
        let snapshot = self.inner.published.load();
        let closed = is_closed();
        // The source may have published a newer snapshot before closing. Nothing is published
        // after the closure, so the reloaded one is final.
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
    /// Returns [`JwtSourceError::Closed`], or [`JwtSourceError::Withdrawn`] while the bundles
    /// are withdrawn.
    pub fn bundle_set(&self) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
        self.assert_open()?;
        self.state().bundle_set()
    }

    /// Returns the current bundle for the trust domain, or `None` if there is none or the
    /// source can't provide it.
    ///
    /// This hides every error, closure included; [`JwtSource::bundle_for_trust_domain`]
    /// returns them.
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

    /// Fetches a JWT-SVID for the given audience, for the workload's default identity: the
    /// first one in the agent's response.
    ///
    /// To ask for one identity, use [`Self::fetch_jwt_svid_for`]. The token is parsed without
    /// verifying its signature.
    ///
    /// Each call is a request to the agent, with no timeout of its own. After a transient
    /// transport or status error, it is retried once with a new client.
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] if:
    /// - the source is closed
    /// - `audience` is empty, holds an empty value, or has more than
    ///   [`MAX_JWT_AUDIENCE_COUNT`](crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT) values (no
    ///   request is sent)
    /// - a client can't be created, or the request fails (after the retry)
    /// - the response is empty, or any token in it can't be parsed or has a value in its `aud`
    ///   that was not requested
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

    /// Fetches a JWT-SVID for the given audience, for the identity `spiffe_id`.
    ///
    /// The request names `spiffe_id`, and every token in the response must have it as its
    /// subject, also on the retry. Otherwise this works like [`Self::fetch_jwt_svid`].
    ///
    /// # Errors
    ///
    /// Returns a [`JwtSourceError`] for the same reasons as [`Self::fetch_jwt_svid`], or if a
    /// token's subject is not `spiffe_id`.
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

        // The caller's error is returned before a client is created.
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

    /// Stops the source and waits for its background task to end.
    ///
    /// The grace period is the builder's
    /// [`shutdown_timeout`](crate::JwtSourceBuilder::shutdown_timeout), 30 seconds by default.
    /// When it expires, this aborts the task and still waits for it to end, as
    /// [`JwtSource::shutdown_with_timeout`] describes. With `shutdown_timeout(None)`, it waits
    /// indefinitely and never aborts.
    ///
    /// It also releases the source's Workload API clients, even while other handles to the
    /// source are alive:
    ///
    /// - The connections of the clients the source created itself close. A client from a
    ///   custom [`client_factory`](crate::JwtSourceBuilder::client_factory) is only dropped,
    ///   so it stays usable if the caller keeps a clone.
    /// - A fetch in progress keeps its client until it returns, and shutdown doesn't wait for
    ///   it. A fetch that is creating a client returns [`JwtSourceError::Closed`], also if the
    ///   factory fails, and drops any client it created.
    /// - The source keeps its last bundles, the factory, and anything the factory captures
    ///   until the last handle drops.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::ShutdownTimeout`], once the task has ended, if the grace
    /// period expired. A panic in the task is not reported as an error.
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

    /// Stops the source like [`JwtSource::shutdown`], with an explicit grace period.
    ///
    /// - The first poll closes the source. Dropping the future afterwards doesn't undo that,
    ///   and another call can still wait for the task.
    /// - When `timeout` expires, this requests an abort and keeps waiting. An abort can't
    ///   interrupt a synchronous callback or destructor, so `timeout` is not a hard limit on
    ///   the call.
    /// - Each caller has its own `timeout`. One that sees the task end within it returns
    ///   `Ok(())`, even if another caller requested the abort. Once the task has ended, calls
    ///   return promptly.
    /// - The wait covers the background task and the futures it owns directly, not JWT-SVID
    ///   fetches or workers spawned by dependencies, such as the gRPC transport.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSourceError::ShutdownTimeout`], once the task has ended, if this caller's
    /// grace period expired. A panic in the task is not reported as an error.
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

    /// Shuts down with the builder's grace period: a deprecated alias for
    /// [`JwtSource::shutdown`].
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
    metrics: Option<Arc<ContainedRecorder>>,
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
        let metrics = metrics.map(|metrics| Arc::new(ContainedRecorder::new(metrics)));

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

    /// Creates a source that holds `initial_bundle_set`, without a supervisor or an initial
    /// sync.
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
        let reconnect = super::builder::normalize_reconnect(reconnect);
        let metrics = metrics.map(|metrics| Arc::new(ContainedRecorder::new(metrics)));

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
        // The Workload API re-delivers the current bundle set first on every new stream. That
        // is not a change, unless the bundles were withdrawn: consumers may flush caches on a
        // notification.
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

    /// Rejects a response with an empty `bundles` map (`trust_domains` is `None`), or with
    /// zero-length values for `trust_domains`, and drops the held bundles those replace. The
    /// `JwtSource` documentation says which (Workload API §4.4, §4.5).
    ///
    /// Dropping permitted bundles advances the revision and notifies. A withdrawal stays in
    /// place: an empty value does not reauthorize, and the bundles it hid are dropped
    /// silently.
    ///
    /// Returns whether held bundles were dropped: `false` when none was held for them, or when
    /// the source has closed.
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

    /// A bundle without JWT authorities, which is not enough for `is_healthy`.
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

        let result = updates.wait_for(|&seq| seq > 3).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 5);

        let _unused: Result<_, _> = tx.send(10);

        let result = updates.wait_for(|&seq| seq > 8).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 10);
    }

    #[tokio::test]
    async fn test_wait_for_waits_when_not_satisfied() {
        let (tx, rx) = watch::channel(1u64);
        let mut updates = updates_for_test(rx);

        let tx_clone = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _unused: Result<_, _> = tx_clone.send(5);
        });

        let result = tokio::time::timeout(Duration::from_secs(1), updates.wait_for(|&seq| seq > 3))
            .await
            .expect("Should complete within timeout");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 5);
    }

    #[tokio::test]
    async fn test_updated_only_notifies_on_rotations_after_initial_sync() {
        let (tx, rx) = watch::channel(0u64);
        let mut updates = updates_for_test(rx.clone());

        let tx_clone = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _unused: Result<_, _> = tx_clone.send(1);
        });

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("Should complete within timeout");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);
        assert_eq!(updates.last(), 1);
    }

    #[tokio::test]
    async fn test_updated_initial_sequence_is_zero() {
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
        // The Workload API re-delivers the current bundle set first on every new stream. That
        // is not a rotation.
        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = JwtSource::new_for_test(
            create_test_bundle_set(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
        );
        metrics.set_updates(source.updated());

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

        let result = source.inner.apply_update(create_test_bundle_set());

        assert_eq!(result.unwrap(), ApplyUpdateResult::Applied);
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.bundle_set().unwrap().iter().count(), 1);
    }

    #[test]
    fn test_metrics_recorded_exactly_once_per_rejected_update() {
        use super::super::builder::ResourceLimits;
        use crate::bundle::jwt::JwtBundle;

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_jwks_bytes: Some(1000),
        };

        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(jwk_with_kid("kid-1"));
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(bundle);

        let source = {
            let metrics = Arc::clone(&metrics);
            JwtSource::new_for_test(
                Arc::new(JwtBundleSet::new()),
                ReconnectConfig::default(),
                limits,
                Some(metrics),
            )
        };

        let result = source.inner.apply_update(Arc::new(bundle_set));

        assert!(matches!(
            result,
            Err(JwtSourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 1);
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleJwksBytes), 0);
    }

    #[test]
    fn test_new_with_normalizes_reconnect_config() {
        use super::super::builder::ResourceLimits;
        use std::time::Duration;

        let initial_bundle_set = create_test_bundle_set();

        let inverted_reconnect = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };

        let source = JwtSource::new_for_test(
            initial_bundle_set,
            inverted_reconnect,
            ResourceLimits::default(),
            None,
        );

        assert_eq!(source.inner.reconnect.min_backoff, Duration::from_secs(1));
        assert_eq!(source.inner.reconnect.max_backoff, Duration::from_secs(10));
    }

    #[test]
    fn test_initial_sync_validation_records_correct_metrics() {
        // Only `apply_update` records `UpdateRejected`.
        use super::super::builder::ResourceLimits;
        use super::super::limits::validate_bundle_set;

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_jwks_bytes: Some(1000),
        };

        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(jwk_with_kid("kid-1"));
        let mut bundle_set = JwtBundleSet::new();
        bundle_set.add_bundle(bundle);

        let recorder = ContainedRecorder::new(Arc::<TestMetricsRecorder>::clone(&metrics));
        let result = validate_bundle_set(&bundle_set, limits, Some(&recorder));

        assert!(matches!(
            result,
            Err(JwtSourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 0);
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleJwksBytes), 0);
    }

    #[test]
    fn test_resource_limits_unlimited() {
        use super::super::builder::ResourceLimits;

        let unlimited = ResourceLimits::unlimited();
        assert_eq!(unlimited.max_bundles, None);
        assert_eq!(unlimited.max_bundle_jwks_bytes, None);
    }

    #[test]
    fn test_resource_limits_default_limits() {
        use super::super::builder::ResourceLimits;

        let limits = ResourceLimits::default_limits();
        assert_eq!(limits.max_bundles, Some(200));
        assert_eq!(limits.max_bundle_jwks_bytes, Some(4 * 1024 * 1024)); // 4MB
    }

    #[test]
    fn test_resource_limits_mixed() {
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
mod backoff_tests {
    use super::JwtSource as Source;
    include!("../workload_api/source_backoff_tests.rs");
}

#[cfg(test)]
mod startup_tests {
    use super::{
        JwtSource as Source, JwtSourceError as SourceError, MetricsErrorKind, MetricsRecorder,
    };
    use crate::workload_api::lifecycle_test_support::Factory;
    const RPC: &str = "FetchJWTBundles";
    const SOURCE: &str = "JwtSource";
    type SourceBuilder = crate::jwt_source::JwtSourceBuilder;
    include!("../workload_api/source_startup_tests.rs");
    include!("../workload_api/source_env_endpoint_tests.rs");
    include!("../workload_api/source_observability_tests.rs");
    include!("../workload_api/source_recorder_panic_tests.rs");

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

#[cfg(test)]
#[path = "sequence_tests.rs"]
mod sequence_tests;
