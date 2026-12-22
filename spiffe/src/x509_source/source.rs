use super::builder::{ReconnectConfig, ResourceLimits};
use super::errors::{MetricsErrorKind, X509SourceError, X509UpdateRejection};
use super::limits::{log_unusable_identity, metric_kind_for_limit, select_svid, validate_limits};
use super::metrics::MetricsRecorder;
use super::supervisor::initial_sync_with_retry;
use crate::bundle::BundleSource;
use crate::cert::Certificate;
use crate::prelude::{info, warn};
use crate::svid::SvidSource;
use crate::workload_api::client::{EmptySvidBundleTargets, EmptyValueTargets};
use crate::workload_api::source_publication::{Lifecycle, Published, SourceClosed, UpdateReceiver};
use crate::workload_api::supervisor_common::{
    assert_time_driver, with_initial_deadline, ClientConfig, ClientSetup, SourceOwner,
    SupervisorTask,
};
use crate::workload_api::x509_context::X509Context;
use crate::x509_source::types::{ClientFactory, SvidPicker};
use crate::{TrustDomain, X509Bundle, X509BundleSet, X509SourceBuilder, X509Svid};
use std::cmp::Ordering as CmpOrdering;
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::WorkloadApiError;

/// Handle for receiving update notifications from an [`X509Source`].
///
/// This type wraps the underlying notification mechanism and provides a clean
/// API for detecting when the X.509 context has been updated.
///
/// Cloning this handle creates another receiver that shares the same update
/// stream. Each receiver observes the latest sequence number; if a receiver
/// is slow to consume updates, intermediate sequence numbers may be skipped
/// (this is the standard behavior of `watch` channels).
///
/// # Examples
///
/// ```no_run
/// # use spiffe::X509Source;
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::new().await?;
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
pub struct X509SourceUpdates {
    updates: UpdateReceiver,
}

impl X509SourceUpdates {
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
    /// Returns [`X509SourceError::Closed`] if the source has been shut down
    /// or the internal update task has terminated. This can occur due to:
    /// - Explicit shutdown via [`X509Source::shutdown`] or [`X509Source::shutdown_with_timeout`]
    /// - Internal task termination (e.g., supervisor task panic)
    pub async fn changed(&mut self) -> Result<u64, X509SourceError> {
        self.updates
            .changed()
            .await
            .map_err(|SourceClosed| X509SourceError::Closed)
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
    pub async fn wait_for<F>(&mut self, f: F) -> Result<u64, X509SourceError>
    where
        F: FnMut(&u64) -> bool,
    {
        self.updates
            .wait_for(f)
            .await
            .map_err(|SourceClosed| X509SourceError::Closed)
    }
}

/// X.509-SVIDs and bundles from the Workload API, kept current.
///
/// Construction waits for the first SVID. After that, a background task follows rotations
/// and reconnects with backoff, and the getters return the current material without
/// waiting. Clones share that task. When the agent returns several SVIDs, the source uses
/// the default one unless the builder sets a picker.
///
/// ```no_run
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe::X509Source;
/// use std::time::Duration;
///
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
/// let svid = source.svid()?;
/// println!("{}", svid.spiffe_id());
/// source.shutdown().await?;
/// # Ok(())
/// # }
/// ```
///
/// [`X509Source::updated`] signals material changes, and [`X509Source::state`] returns one
/// coherent revision with its withdrawal reason and the latest rejection.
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
/// [SPIFFE Workload Endpoint §6]: https://github.com/spiffe/spiffe/blob/88f6cddc4a6ab7998d9664f692fced0290d18f53/standards/SPIFFE_Workload_Endpoint.md#6-error-codes
///
/// # Updates, rejections and withdrawal
///
/// Updates are applied atomically. A valid complete response replaces the trust view even
/// when the picker selects no SVID or the selected SVID is expired; [`X509Source::svid`]
/// then returns `NoSuitableSvid` and never falls back. `PermissionDenied` and
/// `NoIdentityIssued` on the material RPC withdraw the material until a valid complete
/// response reauthorizes it.
///
/// Malformed and over-limit updates are rejected and retain the current material and
/// revision. A response whose SVID has an empty `bundle` is also rejected (Workload API
/// §4.5), but drops the held bundles it may replace (§4.4), federated or local: those of the
/// trust domain of that SVID's leaf certificate and of the one its `spiffe_id` names. The
/// source then holds empty bundles for them, so peers of those trust domains fail validation
/// until a valid complete response arrives. If the leaf is not one X.509-SVID parsing
/// accepts (the private key aside), the bundles of all held SVIDs' trust domains are dropped
/// too. A response whose SVID has an empty `x509_svid` or `x509_svid_key` is rejected the
/// same way and drops the held SVIDs it may replace: those with the SPIFFE ID of that SVID's
/// leaf certificate or the one its `spiffe_id` names, or every held SVID if neither can be
/// read. A configured picker then selects among the SVIDs left; without one,
/// [`X509Source::svid`] returns `NoSuitableSvid` if the selected SVID was dropped, until a
/// valid complete response arrives. [`X509Context::default_svid`] still names the first
/// remaining SVID, so present [`X509Source::svid`], not `context().default_svid()`. The rest of the response, including its
/// `federated_bundles`, is not applied, and the held bundles stay. Read
/// [`X509Source::state`] to see the latest rejection and count since the last accepted
/// response, including when the material revision stays the same.
///
/// A configured picker runs only after the source publishes what an accepted update or an
/// empty value removes, so a slow picker doesn't delay the removal. Until the picker
/// returns, the selected SVID stays selected only if the source still holds it, and
/// [`X509Source::svid`] otherwise returns `NoSuitableSvid`. A withdrawn source doesn't call
/// the picker, so a response that reauthorizes it keeps only the SVID selected before the
/// withdrawal. If the picker then selects another SVID, that selection is published as a
/// further revision.
///
/// # Shutdown
///
/// Use [`X509Source::shutdown`] to stop the supervisor within the builder's
/// shutdown deadline, or [`X509Source::shutdown_with_timeout`] for an explicit one.
///
/// Closure is final, however the source closes: an update it hasn't published by then,
/// a withdrawal included, is discarded, and [`X509Source::state`] no longer changes. If a
/// picker is still running, its selection is discarded and what was published before it
/// ran stays.
///
/// # Runtime
///
/// Build and use the source under Tokio with the I/O and time drivers enabled
/// (`#[tokio::main]` and `Builder::enable_all()` do). `build()` panics in the caller if
/// the current runtime has no time driver, before contacting the Workload API.
///
/// The supervisor is spawned onto the runtime that is current when `build()` runs. That
/// runtime must outlive the source and keep being polled: a current-thread runtime that
/// nothing drives leaves the source stale. If the runtime is dropped, the supervisor
/// stops and the source fails closed: getters return [`X509SourceError::Closed`] and
/// `is_healthy()` is `false`.
#[derive(Clone, Debug)]
pub struct X509Source {
    inner: Arc<Inner>,
    _shutdown_guard: Arc<SourceOwner>,
}

/// One coherent authoritative X.509 observation, including final state after closure.
///
/// The revision changes on accepted material changes, withdrawal, recovery, and a rejected
/// empty SVID bundle, certificate or key that drops permitted material. Other rejections change only the
/// diagnostics, at the same revision. Diagnostics clear on any accepted response. Closure
/// is separate: `context()` and `svid()` describe final permission, while source getters
/// additionally reject closure. Previously acquired credentials remain caller-owned.
#[derive(Clone, Debug)]
pub struct X509SourceState {
    ctx: Arc<X509Context>,
    selected: Option<Arc<X509Svid>>,
    expiry_unix: i64,
    revision: u64,
    withdrawal: Option<Arc<WorkloadApiError>>,
    last_rejection: Option<X509UpdateRejection>,
    consecutive_rejections: u64,
    closed: bool,
}

impl X509SourceState {
    /// Authoritative material revision (initial synchronization is revision zero).
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Whether refresh has permanently ended or shutdown was requested.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    /// Permission error that withdrew this material RPC, if any.
    pub const fn withdrawal(&self) -> Option<&Arc<WorkloadApiError>> {
        self.withdrawal.as_ref()
    }
    /// Reason for the latest rejected response since the last accepted response, if any.
    ///
    /// Most rejections keep the last accepted material. An empty SVID bundle
    /// ([`X509UpdateRejection::MissingRequiredField`] for `X509SVID.bundle`) also drops the
    /// bundle of that SVID's trust domain, and an empty SVID certificate or key (for
    /// `X509SVID.x509_svid` or `X509SVID.x509_svid_key`) drops the held SVID it replaces;
    /// see [`X509UpdateRejection`].
    pub const fn last_rejection(&self) -> Option<X509UpdateRejection> {
        self.last_rejection
    }
    /// Number of responses rejected since the last accepted response, saturating at `u64::MAX`.
    ///
    /// Transport failures and permission withdrawals leave this count unchanged. An accepted
    /// response resets it to zero, including a re-delivery of unchanged material.
    pub const fn consecutive_rejections(&self) -> u64 {
        self.consecutive_rejections
    }
    /// Current permitted context, independent of local identity selectability and closure.
    ///
    /// # Errors
    /// Returns `Withdrawn` until a valid complete response reauthorizes the RPC.
    pub fn context(&self) -> Result<Arc<X509Context>, X509SourceError> {
        self.assert_permitted()?;
        Ok(Arc::clone(&self.ctx))
    }
    /// Picker-selected identity, if permitted and unexpired at acquisition time.
    ///
    /// # Errors
    /// Returns `Withdrawn` or `NoSuitableSvid`. An unavailable wall clock fails closed.
    pub fn svid(&self) -> Result<Arc<X509Svid>, X509SourceError> {
        self.svid_at(unix_timestamp_now())
    }
    fn svid_at(&self, now: Option<i64>) -> Result<Arc<X509Svid>, X509SourceError> {
        self.assert_permitted()?;
        if now.is_none_or(|now| self.expiry_unix <= now) {
            return Err(X509SourceError::NoSuitableSvid);
        }
        self.selected.clone().ok_or(X509SourceError::NoSuitableSvid)
    }
    /// Whether this observation currently permits a usable local identity.
    pub fn is_usable(&self) -> bool {
        self.svid().is_ok()
    }
    fn select(&mut self, selected: Option<Arc<X509Svid>>) {
        self.expiry_unix = selected.as_ref().map_or(0, |svid| svid.expiry_unix());
        self.selected = selected;
    }
    fn assert_permitted(&self) -> Result<(), X509SourceError> {
        if let Some(reason) = &self.withdrawal {
            return Err(X509SourceError::Withdrawn(Arc::clone(reason)));
        }
        Ok(())
    }
}

type Snapshot = X509SourceState;

pub(super) struct Inner {
    // Atomically replaced context, cached selection, permission, revision, and rejection,
    // with the update notifications and the closure they are ordered against.
    published: Published<Snapshot>,

    // Policy for selecting an SVID when multiple are present.
    svid_picker: Option<Box<dyn SvidPicker>>,
    limits: ResourceLimits,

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
}

impl Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X509Source")
            .field("published", &"<Published<Snapshot>>")
            .field(
                "svid_picker",
                &self.svid_picker.as_ref().map(|_| "<SvidPicker>"),
            )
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

impl X509Source {
    #[cfg(test)]
    pub(super) const fn inner_for_test(&self) -> &Arc<Inner> {
        &self.inner
    }

    /// Creates an `X509Source` using the default Workload API endpoint.
    ///
    /// The endpoint is resolved from `SPIFFE_ENDPOINT_SOCKET`. The source selects the default
    /// X.509 SVID when multiple SVIDs are available.
    ///
    /// This waits until the first successful synchronization, with no timeout; go-spiffe's
    /// `NewX509Source` also waits for the first update unless its context is cancelled. An
    /// agent that is not running, a socket that does not exist, and a workload that is not
    /// registered yet are all retried with backoff, so `new()` does not return in those
    /// cases. To bound the wait, build the source with
    /// [`X509SourceBuilder::initial_sync_timeout`]:
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use spiffe::X509Source;
    /// use std::time::Duration;
    ///
    /// let source = X509Source::builder()
    ///     .initial_sync_timeout(Duration::from_secs(30))
    ///     .build()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// On success, the returned source is already synchronized with the agent and will keep
    /// updating in the background until it is closed. The
    /// [module documentation](crate::x509_source#startup) describes startup in full.
    ///
    /// # Errors
    ///
    /// Returns an [`X509SourceError`] only for failures that retrying can't fix:
    /// - `SPIFFE_ENDPOINT_SOCKET` is unset, not Unicode, or not a valid endpoint URI
    ///   ([`X509SourceError::Source`], before any connection attempt),
    /// - the agent answers `FetchX509SVID` with gRPC `INVALID_ARGUMENT`
    ///   ([`X509SourceError::Source`]),
    /// - or the agent doesn't implement `FetchX509SVID` ([`X509SourceError::UnsupportedRpc`]).
    ///
    /// Failing to connect to the endpoint, and receiving no usable SVID, are retried
    /// rather than returned.
    ///
    /// # Panics
    ///
    /// Panics if the current Tokio runtime has no time driver; see the `# Runtime` section
    /// of [`X509Source`].
    pub async fn new() -> Result<Self, X509SourceError> {
        X509SourceBuilder::new().build().await
    }

    /// Creates a builder for configuring an [`X509Source`].
    ///
    /// The builder allows customizing how the source connects to the SPIFFE
    /// Workload API and how X.509 material is managed (e.g. endpoint selection,
    /// reconnection behavior, resource limits).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509Source;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::builder()
    ///     .endpoint("unix:///tmp/spire-agent/public/api.sock")
    ///     .build()
    ///     .await?;
    ///
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> X509SourceBuilder {
        X509SourceBuilder::new()
    }

    /// Returns a handle for receiving update notifications.
    ///
    /// The handle yields a monotonically increasing sequence number on each
    /// authoritative material change, withdrawal, or recovery. This can be used to detect when
    /// the context has changed without polling.
    ///
    /// **Note:** The initial sequence number is 0. Notifications are sent when the selected
    /// SVID or the order-insensitive SVID/bundle material changes. Reordering non-selected
    /// SVIDs or bundle authorities does not notify. The initial sync does not trigger a
    /// notification, and neither do re-deliveries of unchanged material (e.g. on reconnect
    /// after a dropped stream or agent restart). A byte-identical valid response following
    /// withdrawal restores permission and advances the sequence. An empty SVID bundle,
    /// certificate or key that drops permitted material also advances it.
    /// Observe rejection diagnostics through [`Self::state`]. Diagnostic changes alone leave
    /// this sequence unchanged.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::X509Source;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::new().await?;
    /// let mut updates = source.updated();
    /// // Wait for the first update notification
    /// updates.changed().await?;
    /// println!("Update sequence: {}", updates.last());
    /// # Ok(())
    /// # }
    /// ```
    pub fn updated(&self) -> X509SourceUpdates {
        X509SourceUpdates {
            updates: self.inner.published.subscribe(),
        }
    }

    /// Returns `true` if the source appears healthy and can likely provide an SVID.
    ///
    /// This method checks that:
    /// - The source is not closed or cancelled
    /// - The update supervisor is still running
    /// - The most recently accepted update produced a selectable SVID
    /// - That selected SVID's leaf certificate `notAfter` is still in the future
    /// - The bundle for that SVID's trust domain has at least one authority
    ///
    /// As for `JwtSource::is_healthy`, rejected updates alone do not change the result: a
    /// malformed or over-limit update keeps the last accepted material. An empty SVID bundle
    /// for the selected SVID's trust domain drops that bundle, so this method then returns
    /// `false` until a valid complete response arrives; one for another trust domain doesn't
    /// change the result. An empty SVID certificate or key that drops the selected SVID
    /// also makes it return `false`. Use
    /// [`X509SourceState::last_rejection`] and [`X509SourceState::consecutive_rejections`] to
    /// alert on rejected updates.
    ///
    /// **Note:** This check is inherently racy. Between calling `is_healthy()` and
    /// `svid()`, the source may be shut down or the context may change. Use this
    /// for best-effort health checks (e.g., monitoring), not for synchronization.
    /// If you need a guaranteed check, call `svid()` directly and handle the error.
    /// `build()` / builder `build()` only indicates that initial sync completed successfully;
    /// `is_healthy()` is a runtime health signal, not a construction-success signal. There
    /// may be a brief scheduler-dependent window immediately after construction where this
    /// method returns `false` until the background supervisor task is first polled.
    ///
    /// If a [`MetricsRecorder`] or picker callback panics, the supervisor task terminates,
    /// update handles close, and this method reports `false` afterward. Rebuild the source
    /// to resume updates.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::X509Source;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::new().await?;
    ///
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

        let Some(now) = unix_timestamp_now() else {
            // If the wall clock is unavailable, health is reported conservatively as
            // unhealthy. Validation is more optimistic to avoid rejecting otherwise
            // usable initial sync data.
            return false;
        };

        {
            let snapshot = self.inner.published.load();
            snapshot.withdrawal.is_none()
                && snapshot.expiry_unix > now
                && snapshot.selected.as_ref().is_some_and(|svid| {
                    snapshot
                        .ctx
                        .bundle_set()
                        .get_ref(svid.spiffe_id().trust_domain())
                        .is_some_and(|bundle| !bundle.authorities().is_empty())
                })
        }
    }

    /// Returns the current X.509 context (SVID + bundles) as a single value.
    ///
    /// A change to the Workload API default SVID advances the material revision
    /// even if the configured picker still selects the same SVID for [`Self::svid`].
    /// A reorder that preserves both SVIDs and all other material is suppressed.
    ///
    /// # Errors
    ///
    /// Returns an [`X509SourceError`] if the X.509 context is not available or
    /// cannot be constructed.
    pub fn x509_context(&self) -> Result<Arc<X509Context>, X509SourceError> {
        self.assert_open()?;
        self.state().context()
    }

    /// Acquires one coherent security view. The atomic snapshot load is the material
    /// acquisition linearization point. On a closed source, the snapshot is loaded after
    /// the closure is observed, so it is the final one: nothing is published after the
    /// closure. This accessor also works after terminal closure
    /// so consumers can apply an explicit final-material policy without resurrecting trust.
    /// The returned observation is immutable; reacquire it for current authorization.
    pub fn state(&self) -> X509SourceState {
        self.observe(|| self.inner.is_closed())
    }

    // Takes the closure check as an argument so tests can close the source between the
    // snapshot load and that check.
    fn observe(&self, is_closed: impl FnOnce() -> bool) -> X509SourceState {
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

    /// Returns the current X.509 SVID selected by the picker (or default).
    ///
    /// # Errors
    ///
    /// Returns [`X509SourceError`] if the source is closed or no SVID is available.
    pub fn svid(&self) -> Result<Arc<X509Svid>, X509SourceError> {
        self.assert_open()?;
        self.state().svid()
    }

    /// Returns the current SVID, or `None` if unavailable.
    ///
    /// Returns `None` instead of an error
    /// when the SVID cannot be retrieved. Use this when `None` is an acceptable
    /// value for your use case.
    ///
    /// **Note:** This method swallows all errors, including `Closed`. If you need
    /// to detect shutdown, use [`X509Source::svid`] instead.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::X509Source;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::new().await?;
    ///
    /// if let Some(svid) = source.try_svid() {
    ///     println!("Got SVID: {}", svid.spiffe_id());
    /// } else {
    ///     println!("No SVID available");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn try_svid(&self) -> Option<Arc<X509Svid>> {
        self.svid().ok()
    }

    /// Returns the current X.509 bundle set.
    ///
    /// # Errors
    ///
    /// Returns [`X509SourceError`] if the source is closed.
    pub fn bundle_set(&self) -> Result<Arc<X509BundleSet>, X509SourceError> {
        self.assert_open()?;
        Ok(Arc::clone(self.state().context()?.bundle_set()))
    }

    /// Returns the current bundle for the trust domain, or `None` if unavailable.
    ///
    /// Returns `None` instead of an error
    /// when the bundle cannot be retrieved. Use this when `None` is an acceptable
    /// value for your use case.
    ///
    /// **Note:** This method swallows all errors, including `Closed`. If you need
    /// to detect shutdown, use [`X509Source::bundle_for_trust_domain`] instead.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use spiffe::{TrustDomain, X509Source};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::new().await?;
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
    pub fn try_bundle_for_trust_domain(&self, td: &TrustDomain) -> Option<Arc<X509Bundle>> {
        self.bundle_for_trust_domain(td).ok().flatten()
    }

    /// Requests cancellation and waits for the source supervisor to terminate,
    /// using the builder's graceful deadline.
    ///
    /// The deadline is set by
    /// [`X509SourceBuilder::shutdown_timeout`](crate::X509SourceBuilder::shutdown_timeout)
    /// and defaults to 30 seconds. When it expires, this requests supervisor
    /// abort and continues waiting for actual completion, with the same
    /// guarantees as [`X509Source::shutdown_with_timeout`]. With
    /// `shutdown_timeout(None)`, this waits indefinitely and never aborts.
    ///
    /// The first poll closes admission and requests cancellation. Dropping this
    /// shutdown future preserves that request and the source's join ownership.
    /// Concurrent and repeated callers all observe actual supervisor completion.
    ///
    /// Completion covers the source supervisor, including destruction of its
    /// directly owned futures. It does not join dependency-owned transport workers.
    ///
    /// # Errors
    ///
    /// Returns [`X509SourceError::ShutdownTimeout`] after joining if the configured
    /// grace period expired. Supervisor panic counts as termination under the
    /// existing error contract.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509Source;
    /// use std::time::Duration;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::builder()
    ///     .shutdown_timeout(Some(Duration::from_secs(5)))
    ///     .build()
    ///     .await?;
    /// // Graceful for up to 5 seconds, then abort and join.
    /// source.shutdown().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn shutdown(&self) -> Result<(), X509SourceError> {
        if self.join_supervisor(self.inner.shutdown_timeout).await {
            Err(X509SourceError::ShutdownTimeout)
        } else {
            Ok(())
        }
    }

    async fn join_supervisor(&self, timeout: Option<Duration>) -> bool {
        self.inner.published.lifecycle().close();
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
    /// Returns [`X509SourceError::ShutdownTimeout`] after joining if this caller's
    /// grace period expired. Supervisor panic counts as termination under the
    /// existing error contract.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509Source;
    /// use std::time::Duration;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = X509Source::new().await?;
    /// // Shutdown with 10 second timeout (graceful, then abort if needed)
    /// source.shutdown_with_timeout(Duration::from_secs(10)).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn shutdown_with_timeout(&self, timeout: Duration) -> Result<(), X509SourceError> {
        if self.join_supervisor(Some(timeout)).await {
            Err(X509SourceError::ShutdownTimeout)
        } else {
            Ok(())
        }
    }

    /// Shuts down the supervisor using the builder's graceful deadline.
    ///
    /// Deprecated alias for [`X509Source::shutdown`], which now honors the
    /// configured deadline.
    ///
    /// # Errors
    ///
    /// Same as [`X509Source::shutdown`].
    #[deprecated(since = "0.20.0", note = "use shutdown()")]
    pub async fn shutdown_configured(&self) -> Result<(), X509SourceError> {
        self.shutdown().await
    }
}

impl X509Source {
    pub(super) async fn build_with(
        client: ClientConfig<ClientFactory>,
        svid_picker: Option<Box<dyn SvidPicker>>,
        reconnect: ReconnectConfig,
        limits: ResourceLimits,
        metrics: Option<Arc<dyn MetricsRecorder>>,
        shutdown_timeout: Option<Duration>,
        initial_sync_timeout: Option<Duration>,
    ) -> Result<Self, X509SourceError> {
        assert_time_driver();
        let reconnect = super::builder::normalize_reconnect(reconnect);

        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown_guard = Arc::new(SourceOwner::new(Arc::clone(&lifecycle)));

        let mut last_error = None;
        let outcome = with_initial_deadline(
            initial_sync_with_retry(
                client.setup(),
                svid_picker.as_deref(),
                lifecycle.token(),
                reconnect,
                limits,
                metrics.as_deref(),
                &mut last_error,
            ),
            lifecycle.token(),
            initial_sync_timeout,
        )
        .await;
        // The initial sync future, and its borrow of `last_error`, has been dropped.
        let Some(result) = outcome else {
            return Err(X509SourceError::InitialSyncTimeout {
                last_error: last_error.map(Box::new),
            });
        };
        let (initial_ctx, selected_svid) = result?;
        let snapshot = Snapshot {
            ctx: initial_ctx,
            expiry_unix: selected_svid.expiry_unix(),
            selected: Some(selected_svid),
            revision: 0,
            withdrawal: None,
            last_rejection: None,
            consecutive_rejections: 0,
            closed: false,
        };

        let inner = Arc::new(Inner {
            published: Published::new(snapshot, lifecycle),
            svid_picker,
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

        Ok(Self {
            inner,
            _shutdown_guard: shutdown_guard,
        })
    }

    /// Test-only constructor that creates an `X509Source` with a provided initial context
    /// without spawning the supervisor task or performing initial sync.
    ///
    /// This allows deterministic unit tests without requiring a real Workload API client.
    #[cfg(test)]
    pub(super) fn new_for_test(
        initial_ctx: Arc<X509Context>,
        reconnect: ReconnectConfig,
        limits: ResourceLimits,
        metrics: Option<Arc<dyn MetricsRecorder>>,
        svid_picker: Option<Box<dyn SvidPicker>>,
    ) -> Self {
        // Normalize reconnect config at the boundary (same as new_with)
        let reconnect = super::builder::normalize_reconnect(reconnect);

        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown_guard = Arc::new(SourceOwner::new(Arc::clone(&lifecycle)));

        let make_client: ClientFactory =
            Arc::new(|| Box::pin(async move { Err(WorkloadApiError::EmptyResponse) }));
        let selected = select_svid(&initial_ctx, svid_picker.as_deref());
        let selected_svid_expires_at_unix = selected.as_ref().map_or(0, |svid| svid.expiry_unix());
        let snapshot = Snapshot {
            selected,
            ctx: initial_ctx,
            expiry_unix: selected_svid_expires_at_unix,
            revision: 0,
            withdrawal: None,
            last_rejection: None,
            consecutive_rejections: 0,
            closed: false,
        };

        let inner = Inner {
            published: Published::new(snapshot, lifecycle),
            svid_picker,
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

    fn assert_open(&self) -> Result<(), X509SourceError> {
        if self.inner.is_closed() {
            return Err(X509SourceError::Closed);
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

/// Outcome of a successfully validated update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ApplyUpdateResult {
    /// The incoming context differed and was stored, notified, and recorded.
    Applied,
    /// The incoming context matched the held material; no material notification was sent.
    Unchanged,
    /// The source closed before any of the update was published, so it was discarded.
    Discarded,
}

/// What a rejected response with empty required values dropped from the held material,
/// permitted or hidden by a withdrawal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct EmptyValueDrops {
    /// Whether held SVIDs were removed.
    svids: bool,
    /// Whether held bundle authorities were dropped.
    bundles: bool,
}

impl EmptyValueDrops {
    /// Whether held SVIDs were removed.
    pub(super) const fn svids(self) -> bool {
        self.svids
    }

    /// Whether held bundle authorities were dropped.
    pub(super) const fn bundles(self) -> bool {
        self.bundles
    }

    /// Whether held material was dropped.
    pub(super) const fn any(self) -> bool {
        self.svids || self.bundles
    }
}

/// `ctx`'s bundle set with the bundles `targets` names replaced by empty ones, or `None`
/// when none of them holds an authority.
fn emptied_bundles(ctx: &X509Context, targets: &EmptySvidBundleTargets) -> Option<X509BundleSet> {
    let held = ctx.bundle_set();
    let mut bundles = held.as_ref().clone();
    let mut dropped = false;
    let held_svid_domains = ctx
        .svids()
        .iter()
        .filter(|_| targets.includes_held_svids())
        .map(|svid| svid.spiffe_id().trust_domain());
    for trust_domain in targets.trust_domains().iter().chain(held_svid_domains) {
        if held
            .get_ref(trust_domain)
            .is_some_and(|bundle| !bundle.authorities().is_empty())
        {
            bundles.add_bundle(X509Bundle::new(trust_domain.clone()));
            dropped = true;
        }
    }
    dropped.then_some(bundles)
}

fn unix_timestamp_now() -> Option<i64> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(duration.as_secs()).ok()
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
        new_ctx: Arc<X509Context>,
    ) -> Result<ApplyUpdateResult, X509SourceError> {
        if let Err(e) = validate_limits(&new_ctx, self.limits) {
            if let X509SourceError::ResourceLimitExceeded { kind, .. } = &e {
                self.publish_rejection(X509UpdateRejection::ResourceLimitExceeded { kind: *kind });
                self.record_error(metric_kind_for_limit(*kind));
            }
            self.record_error(MetricsErrorKind::UpdateRejected);
            return Err(e);
        }
        // Empty mandatory SVID lists are rejected; an empty optional federation is removal.
        if new_ctx.svids().is_empty() {
            self.publish_rejection(X509UpdateRejection::MissingRequiredField {
                field: "X509SVIDResponse.svids",
            });
            self.record_error(MetricsErrorKind::UpdateRejected);
            return Err(X509SourceError::Source(WorkloadApiError::EmptyResponse));
        }
        let current = self.published.load();
        // Reauthorizing withdrawn material is a change too.
        let changed =
            current.withdrawal.is_some() || !same_context_material(&current.ctx, &new_ctx);
        let mut revision = current.revision;
        // The picker is caller code and may take any time. Changed material is published
        // before it runs, so readers stop seeing what the update drops; until it returns,
        // the selected SVID stays only if the update still holds it.
        let published = if self.svid_picker.is_some() && changed {
            let held = current
                .selected
                .as_ref()
                .and_then(|held| new_ctx.svids().iter().find(|svid| *svid == held))
                .cloned();
            revision += 1;
            if !self.publish_accepted(Arc::clone(&new_ctx), held.clone(), revision) {
                return Ok(ApplyUpdateResult::Discarded);
            }
            Some(held)
        } else {
            None
        };
        let selected = select_svid(&new_ctx, self.svid_picker.as_deref());
        if !changed && current.selected == selected {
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
        let selected = if published.as_ref() == Some(&selected)
            || self.publish_accepted(new_ctx, selected.clone(), revision + 1)
        {
            selected
        } else if let Some(held) = published {
            // The source closed while the picker ran, so its selection is discarded. The
            // update applied before that is final, and is reported like any other.
            held
        } else {
            return Ok(ApplyUpdateResult::Discarded);
        };
        let usable = selected
            .as_deref()
            .is_some_and(|svid| unix_timestamp_now().is_some_and(|now| svid.expiry_unix() > now));
        let unusable_svid = (!usable).then_some(selected);
        if let Some(reason) = &current.withdrawal {
            info!("X509 material reauthorized by a valid response; withdrawal ({reason}) cleared");
        }
        self.record_update();
        // The update is published (its trust is valid and complete), but `svid()` fails until
        // an update selects an unexpired SVID.
        if let Some(selected) = unusable_svid {
            if let Some(svid) = selected {
                log_unusable_identity("updated", &svid, true);
            } else {
                warn!(
                    "x509 source: updated context selects no SVID; svid() fails until an update \
                     provides one"
                );
            }
            self.record_error(MetricsErrorKind::NoSuitableSvid);
        }
        Ok(ApplyUpdateResult::Applied)
    }

    /// Publishes `ctx` as accepted material at `revision`, selecting `selected`, and
    /// notifies. An accepted update clears the withdrawal and the rejection diagnostics.
    /// Returns `false` if the source has closed and nothing was published.
    fn publish_accepted(
        &self,
        ctx: Arc<X509Context>,
        selected: Option<Arc<X509Svid>>,
        revision: u64,
    ) -> bool {
        let accepted = Snapshot {
            expiry_unix: selected.as_ref().map_or(0, |svid| svid.expiry_unix()),
            ctx,
            selected,
            revision,
            withdrawal: None,
            last_rejection: None,
            consecutive_rejections: 0,
            closed: false,
        };
        self.published.publish(accepted, true)
    }

    /// Rejects a response with an empty `X509SVID.bundle`, `X509SVID.x509_svid` or
    /// `X509SVID.x509_svid_key`, and drops the held SVIDs and bundles those values replace.
    ///
    /// The fields are required (Workload API §5.1), so the response is reported as rejected
    /// (§4.5: report an error and discard the message), with the field direct callers see.
    /// Previously received values must not be retained after an empty value (§4.4):
    ///
    /// - An empty `bundle` makes the held bundle of each trust domain in its targets an empty
    ///   bundle until a valid complete response, whether it is a held SVID's trust domain or
    ///   only a federated one. The targets are the trust domains of the leaf certificates of
    ///   the entries whose bundle arrived empty, which key the bundle on the accepted path,
    ///   and the ones their `spiffe_id` fields name. When a leaf is not valid, the trust
    ///   domains of all held SVIDs are targets too. A target the source holds no bundle for
    ///   gets none.
    /// - An empty `x509_svid` or `x509_svid_key` removes every held SVID whose SPIFFE ID is
    ///   in its targets: the SPIFFE IDs of the entries' leaf certificates, read as the
    ///   accepted path reads them, and of their `spiffe_id` fields. When an entry has neither,
    ///   every held SVID is removed. The selection stays only if the selected SVID is left,
    ///   since another SVID is not the agent's default. A picker then selects among the
    ///   SVIDs left.
    ///
    /// Both drops are computed from the held material and published together, before the
    /// picker runs. The rest of the response is not adopted: the other SVIDs and bundles
    /// stay. Dropping permitted material advances the revision and notifies; a picker
    /// selection that differs from the one kept advances it and notifies again. A
    /// withdrawal stays in place: an empty value does not reauthorize, and the material it
    /// hid is dropped without a new revision or a picker call.
    pub(super) fn reject_empty_values(&self, targets: &EmptyValueTargets) -> EmptyValueDrops {
        let current = self.published.load();
        let mut rejected = current.as_ref().clone();
        rejected.last_rejection = Some(X509UpdateRejection::MissingRequiredField {
            field: targets.field(),
        });
        rejected.consecutive_rejections = rejected.consecutive_rejections.saturating_add(1);

        let held_svids = current.ctx.svids();
        let svids: Vec<Arc<X509Svid>> = match targets.svids() {
            Some(dropped) => held_svids
                .iter()
                .filter(|svid| !dropped.contains(svid.spiffe_id()))
                .cloned()
                .collect(),
            None => held_svids.to_vec(),
        };
        let svids_dropped = svids.len() != held_svids.len();
        let emptied = targets
            .bundles()
            .and_then(|dropped| emptied_bundles(&current.ctx, dropped));
        let drops = EmptyValueDrops {
            svids: svids_dropped,
            bundles: emptied.is_some(),
        };
        if drops.any() {
            let bundles = emptied.map_or_else(|| Arc::clone(current.ctx.bundle_set()), Arc::new);
            rejected.ctx = Arc::new(X509Context::new(svids, bundles));
        }
        if svids_dropped {
            // Another SVID is not the agent's default, and the picker runs only once the
            // drop is published.
            let held = current
                .selected
                .clone()
                .filter(|selected| rejected.ctx.svids().contains(selected));
            rejected.select(held);
        }
        let notify = drops.any() && current.withdrawal.is_none();
        if !self.publish_drop(&mut rejected, notify) {
            return EmptyValueDrops::default();
        }
        // The picker is caller code and may take any time: it selects among the SVIDs left
        // after readers stop seeing the dropped ones. A withdrawn source doesn't select:
        // reauthorization keeps only a selection made before the withdrawal.
        let reselect = svids_dropped && current.withdrawal.is_none();
        if let Some(picker) = self.svid_picker.as_deref().filter(|_| reselect) {
            let selected = select_svid(&rejected.ctx, Some(picker));
            if selected != rejected.selected {
                rejected.select(selected);
                // Discarded if the source closed while the picker ran; the drop stays.
                let _stored = self.publish_drop(&mut rejected, notify);
            }
        }
        drops
    }

    /// Publishes `snapshot`, at a new revision and notified if `notify`. Returns `false` if
    /// the source has closed and nothing was published.
    fn publish_drop(&self, snapshot: &mut Snapshot, notify: bool) -> bool {
        if notify {
            snapshot.revision += 1;
        }
        self.published.publish(snapshot.clone(), notify)
    }

    pub(super) fn publish_rejection(&self, reason: X509UpdateRejection) {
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
            "X509 material withdrawn: {reason}; svid() and bundle getters fail until a valid \
             response reauthorizes FetchX509SVID"
        );
    }
}

/// Returns true when two contexts have the same default and selected SVIDs, SVID multiset,
/// and bundle set.
///
/// Exercises the update equality rules in tests: re-delivery that only reshuffles
/// non-selected SVIDs or bundle authority order is unchanged. A reorder that changes
/// the default or picker-selected SVID remains material.
///
/// SVID equality includes the full certificate chain: intermediate differences are treated as
/// material changes because TLS presentation uses the complete chain.
#[cfg(test)]
fn same_material_for_update(
    current: &X509Context,
    incoming: &X509Context,
    picker: Option<&dyn SvidPicker>,
    incoming_selected: &X509Svid,
) -> bool {
    if !select_svid(current, picker).is_some_and(|selected| selected.as_ref() == incoming_selected)
    {
        return false;
    }
    same_context_material(current, incoming)
}

fn same_context_material(current: &X509Context, incoming: &X509Context) -> bool {
    if current.default_svid() != incoming.default_svid() {
        return false;
    }
    if !bundle_set_equal_for_update(current.bundle_set(), incoming.bundle_set()) {
        return false;
    }
    if current.svids().len() != incoming.svids().len() {
        return false;
    }

    let mut left: Vec<&X509Svid> = current.svids().iter().map(AsRef::as_ref).collect();
    let mut right: Vec<&X509Svid> = incoming.svids().iter().map(AsRef::as_ref).collect();
    left.sort_unstable_by(|a, b| cmp_svid_for_update_dedupe(a, b));
    right.sort_unstable_by(|a, b| cmp_svid_for_update_dedupe(a, b));
    left == right
}

fn bundle_set_equal_for_update(a: &X509BundleSet, b: &X509BundleSet) -> bool {
    if a.len() != b.len() {
        return false;
    }

    a.iter().all(|(trust_domain, bundle)| {
        b.get_ref(trust_domain)
            .is_some_and(|other| bundle.has_same_authorities(other))
    })
}

/// Total order over SVIDs covering every field that [`X509Svid`] equality compares.
///
/// `cert_chain()` starts with the leaf, so comparing it also discriminates leaf differences,
/// and `expiry_unix` is derived from the leaf. Ordering must agree with equality: SVIDs that
/// compare `Equal` here are interchangeable when the sorted lists are compared element-wise.
fn cmp_svid_for_update_dedupe(a: &X509Svid, b: &X509Svid) -> CmpOrdering {
    a.spiffe_id()
        .cmp(b.spiffe_id())
        .then_with(|| a.hint().cmp(&b.hint()))
        .then_with(|| cmp_cert_chain_for_update(a.cert_chain(), b.cert_chain()))
        .then_with(|| a.private_key().as_ref().cmp(b.private_key().as_ref()))
}

fn cmp_cert_chain_for_update(a: &[Certificate], b: &[Certificate]) -> CmpOrdering {
    a.iter()
        .map(Certificate::as_bytes)
        .cmp(b.iter().map(Certificate::as_bytes))
}

impl SvidSource for X509Source {
    type Item = X509Svid;
    type Error = X509SourceError;

    fn svid(&self) -> Result<Arc<Self::Item>, Self::Error> {
        Self::svid(self)
    }
}

impl BundleSource for X509Source {
    type Item = X509Bundle;
    type Error = X509SourceError;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error> {
        self.assert_open()?;
        Ok(self.state().context()?.bundle_set().get(trust_domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload_api::client::EmptySvidTargets;
    use crate::SpiffeId;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::sync::watch;

    fn updates_for_test(rx: watch::Receiver<u64>) -> X509SourceUpdates {
        X509SourceUpdates {
            updates: UpdateReceiver::new(rx, Arc::new(Lifecycle::default())),
        }
    }

    /// Publishes the current state again, as a new update.
    fn publish_again(source: &X509Source) {
        let current = source.inner.published.load().as_ref().clone();
        assert!(source.inner.published.publish(current, true));
    }

    fn test_x509_context() -> Arc<X509Context> {
        let cert_bytes = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key_bytes = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert_bytes, key_bytes).unwrap());
        // The Workload API always sends the local bundle with an SVID.
        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let bundle = X509Bundle::from_x509_authorities(
            svid.spiffe_id().trust_domain().clone(),
            &[authority],
        )
        .unwrap();
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(bundle);
        Arc::new(X509Context::new([svid], Arc::new(bundle_set)))
    }

    struct HintPicker(&'static str);

    impl SvidPicker for HintPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            svids.iter().position(|svid| svid.hint() == Some(self.0))
        }
    }

    struct IndexPicker(usize);

    impl SvidPicker for IndexPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            (self.0 < svids.len()).then_some(self.0)
        }
    }

    /// Returns `(full_chain, leaf_only)` SVIDs that differ only by their intermediates.
    fn full_and_leaf_only_svids() -> (Arc<X509Svid>, Arc<X509Svid>) {
        use crate::cert::parsing::to_certificate_vec;

        let chain = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let certs = to_certificate_vec(chain).unwrap();
        let first_cert = certs
            .first()
            .expect("fixture must include leaf certificate");
        assert!(
            certs.len() > 1,
            "fixture must include intermediates to exercise chain-length differences"
        );

        let full = Arc::new(X509Svid::parse_from_der(chain, key).unwrap());
        let leaf_only = Arc::new(X509Svid::parse_from_der(first_cert.as_bytes(), key).unwrap());
        assert_ne!(
            full.as_ref(),
            leaf_only.as_ref(),
            "full-chain and leaf-only SVIDs must differ under structural equality"
        );
        (full, leaf_only)
    }

    #[track_caller]
    fn assert_apply_update_notifies_for_chain_change(initial: X509Context, incoming: X509Context) {
        let initial = Arc::new(initial);
        let incoming = Arc::new(incoming);
        assert!(!same_material_for_update(
            initial.as_ref(),
            incoming.as_ref(),
            None,
            incoming.default_svid().unwrap().as_ref(),
        ));

        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
            None,
        );
        metrics.set_updates(source.updated());

        let result = source
            .inner
            .apply_update(Arc::clone(&incoming))
            .expect("intermediate chain change should be accepted");
        assert_eq!(result, ApplyUpdateResult::Applied);
        assert_eq!(
            source.updated().last(),
            1,
            "intermediate chain changes must notify because TLS uses the full chain"
        );
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.x509_context().unwrap().as_ref(), incoming.as_ref());
    }

    fn supervisor_running_guard_for_test(source: &X509Source) -> SupervisorTerminationGuard {
        SupervisorTerminationGuard::new(Arc::clone(&source.inner))
    }

    async fn terminate_supervisor_for_test(terminate_guard: SupervisorTerminationGuard) {
        tokio::spawn(async move {
            let _terminate_on_drop = terminate_guard;
        })
        .await
        .expect("supervisor termination task should not panic");
    }

    fn set_selected_svid_expiry_for_test(source: &X509Source, expiry_unix: i64) {
        let snapshot = source.inner.published.load();
        let expiring = Snapshot {
            expiry_unix,
            ..snapshot.as_ref().clone()
        };
        assert!(source.inner.published.publish(expiring, false));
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
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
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
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        publish_again(&source);
        let updates = source.updated();
        assert_eq!(updates.last(), 1);
    }

    #[tokio::test]
    async fn test_updates_changed_returns_closed_after_shutdown() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let mut updates = source.updated();

        source.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return after shutdown");
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_wait_for_returns_closed_after_shutdown() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let mut updates = source.updated();

        source.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), updates.wait_for(|&seq| seq > 0))
            .await
            .expect("wait_for should return after shutdown");
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test]
    async fn wait_for_returns_closed_after_shutdown_even_when_predicate_matches_current() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let mut updates = source.updated();
        let current = updates.last();

        source.shutdown().await.unwrap();

        let result = updates.wait_for(|seq| *seq == current).await;
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_changed_delivers_pending_update_before_closed() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let mut updates = source.updated();

        publish_again(&source);
        source.inner.published.lifecycle().close();

        assert_eq!(updates.changed().await.unwrap(), 1);
        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return closed after pending update is observed");
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test]
    async fn test_updates_changed_returns_closed_after_last_source_drop() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let mut updates = source.updated();

        drop(source);

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed should return after last source handle is dropped");
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn changed_delivers_an_unseen_update_after_the_sender_drops() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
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
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn changed_delivers_an_update_published_just_before_closure() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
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
        assert!(matches!(result, Err(X509SourceError::Closed)));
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
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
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
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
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
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let running_guard = supervisor_running_guard_for_test(&source);
        let mut changed_updates = source.updated();
        let mut wait_updates = source.updated();

        assert!(
            source.is_healthy(),
            "cached SVID should be healthy while supervisor is running"
        );

        terminate_supervisor_for_test(running_guard).await;

        assert!(
            !source.is_healthy(),
            "source must be unhealthy after supervisor termination"
        );
        let changed = tokio::time::timeout(Duration::from_secs(1), changed_updates.changed())
            .await
            .expect("changed should stop waiting after supervisor termination");
        assert!(matches!(changed, Err(X509SourceError::Closed)));

        let waited = tokio::time::timeout(
            Duration::from_secs(1),
            wait_updates.wait_for(|&seq| seq > 0),
        )
        .await
        .expect("wait_for should stop waiting after supervisor termination");
        assert!(matches!(waited, Err(X509SourceError::Closed)));
    }

    #[tokio::test]
    async fn wait_for_returns_closed_after_supervisor_termination_even_when_predicate_matches_current(
    ) {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let running_guard = supervisor_running_guard_for_test(&source);
        let mut updates = source.updated();
        let current = updates.last();

        terminate_supervisor_for_test(running_guard).await;

        let result = updates.wait_for(|seq| *seq == current).await;
        assert!(matches!(result, Err(X509SourceError::Closed)));
    }

    #[test]
    fn test_is_healthy_returns_false_when_selected_svid_is_expired() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let _running_guard = supervisor_running_guard_for_test(&source);
        let now = unix_timestamp_now().expect("system time should be after UNIX epoch");

        assert!(
            source.is_healthy(),
            "source should be healthy while selected SVID expiry is in the future"
        );

        set_selected_svid_expiry_for_test(&source, now);
        assert!(
            !source.is_healthy(),
            "source should be unhealthy once selected SVID expiry is reached"
        );
    }

    #[tokio::test]
    async fn is_healthy_false_after_shutdown() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let _running_guard = supervisor_running_guard_for_test(&source);

        assert!(source.is_healthy());
        source.shutdown().await.unwrap();
        assert!(!source.is_healthy());
    }

    #[test]
    fn is_healthy_false_after_cancel() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let _running_guard = supervisor_running_guard_for_test(&source);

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
        updates: Mutex<Option<X509SourceUpdates>>,
        update_sequences: Mutex<Vec<Option<u64>>>,
    }

    impl OrderingMetricsRecorder {
        fn new() -> Self {
            Self {
                updates: Mutex::new(None),
                update_sequences: Mutex::new(Vec::new()),
            }
        }

        fn set_updates(&self, updates: X509SourceUpdates) {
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
                .map(X509SourceUpdates::last);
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

        fn set_updates(&self, updates: X509SourceUpdates) {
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
        let source = X509Source::new_for_test(
            Arc::new(X509Context::new([], Arc::new(X509BundleSet::new()))),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
            None,
        );
        metrics.set_updates(source.updated());

        let result = source.inner.apply_update(test_x509_context());

        assert_eq!(
            result.expect("valid X.509 update should be accepted"),
            ApplyUpdateResult::Applied
        );
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.x509_context().unwrap().svids().len(), 1);
    }

    #[test]
    fn test_apply_update_skips_notify_for_unchanged_context() {
        // The Workload API re-delivers the current context as the first item on every
        // new stream (initial sync, reconnect after a dropped stream, agent restart, etc.).
        // apply_update must not treat re-delivery of an identical context as a rotation.
        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
            None,
        );
        metrics.set_updates(source.updated());

        // Same context (by value) delivered again, e.g. on reconnect.
        let result = source.inner.apply_update(test_x509_context());

        assert_eq!(
            result.expect("re-delivery of an unchanged context should be accepted"),
            ApplyUpdateResult::Unchanged
        );
        assert_eq!(
            source.updated().last(),
            0,
            "no notification should be sent for an unchanged context"
        );
        assert!(
            metrics.update_sequences().is_empty(),
            "record_update should not be called for an unchanged context"
        );

        // A genuine rotation must still notify, even if it only changes the bundle set
        // (e.g. a new federated trust bundle) while keeping the same SVID.
        let mut rotated_bundle_set = X509BundleSet::new();
        rotated_bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let rotated_ctx = Arc::new(X509Context::new(
            test_x509_context().svids().to_vec(),
            Arc::new(rotated_bundle_set),
        ));

        let result = source
            .inner
            .apply_update(rotated_ctx)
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
    fn same_material_for_update_detects_default_svid_change() {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid_a = Arc::new(
            X509Svid::parse_from_der_with_hint(cert, key, Some("internal".into())).unwrap(),
        );
        let svid_b = Arc::new(
            X509Svid::parse_from_der_with_hint(cert, key, Some("external".into())).unwrap(),
        );
        assert_ne!(
            svid_a.as_ref(),
            svid_b.as_ref(),
            "fixture SVIDs must differ so order-sensitive equality would fail"
        );

        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let bundle_set = Arc::new(bundle_set);

        let ordered = X509Context::new(
            [Arc::clone(&svid_a), Arc::clone(&svid_b)],
            Arc::clone(&bundle_set),
        );
        let reversed = X509Context::new([svid_b, svid_a], bundle_set);

        assert_ne!(
            ordered, reversed,
            "public X509Context equality remains order-sensitive"
        );
        assert!(!same_material_for_update(
            &ordered,
            &reversed,
            None,
            reversed.default_svid().unwrap().as_ref(),
        ));
    }

    #[test]
    fn test_apply_update_notifies_for_intermediate_chain_change() {
        let (full, leaf_only) = full_and_leaf_only_svids();
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let bundle_set = Arc::new(bundle_set);

        let leaf_only_ctx = X509Context::new([leaf_only], Arc::clone(&bundle_set));
        let with_chain = X509Context::new([full], bundle_set);

        assert_apply_update_notifies_for_chain_change(leaf_only_ctx, with_chain);
    }

    #[test]
    fn test_apply_update_notifies_for_non_selected_svid_chain_change() {
        let chain = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let (full, leaf_only) = full_and_leaf_only_svids();
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let bundle_set = Arc::new(bundle_set);

        // The chain change is in a non-selected SVID so the selected-SVID check passes and
        // the multiset comparison is what must detect it.
        let selected = Arc::new(
            X509Svid::parse_from_der_with_hint(chain, key, Some("selected".into())).unwrap(),
        );
        let leaf_only_ctx =
            X509Context::new([Arc::clone(&selected), leaf_only], Arc::clone(&bundle_set));
        let with_chain = X509Context::new([selected, full], bundle_set);

        assert_apply_update_notifies_for_chain_change(leaf_only_ctx, with_chain);
    }

    #[test]
    fn same_material_for_update_ignores_tail_order_when_chain_differs() {
        use crate::cert::parsing::to_certificate_vec;

        let chain = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let certs = to_certificate_vec(chain).unwrap();
        let first_cert = certs
            .first()
            .expect("fixture must include leaf certificate");

        let full = Arc::new(X509Svid::parse_from_der(chain, key).unwrap());
        let leaf_only = Arc::new(X509Svid::parse_from_der(first_cert.as_bytes(), key).unwrap());
        assert_ne!(
            full.as_ref(),
            leaf_only.as_ref(),
            "fixtures must differ only by presented chain"
        );

        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let bundle_set = Arc::new(bundle_set);

        let selected = Arc::new(
            X509Svid::parse_from_der_with_hint(chain, key, Some("selected".into())).unwrap(),
        );
        let ordered = X509Context::new(
            [
                Arc::clone(&selected),
                Arc::clone(&full),
                Arc::clone(&leaf_only),
            ],
            Arc::clone(&bundle_set),
        );
        let reversed = X509Context::new([selected, leaf_only, full], bundle_set);

        assert_ne!(
            ordered, reversed,
            "public X509Context equality remains order-sensitive"
        );
        assert!(
            same_material_for_update(
                &ordered,
                &reversed,
                None,
                reversed.default_svid().unwrap().as_ref(),
            ),
            "equivalent SVID multisets should compare equal even when matching requires the chain"
        );
    }

    #[test]
    fn same_material_for_update_ignores_bundle_authority_order() {
        use crate::cert::parsing::to_certificate_vec;

        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert, key).unwrap());
        let certs = to_certificate_vec(cert).unwrap();
        let [first, second, ..] = certs.as_slice() else {
            panic!("fixture must include multiple certificates to exercise authority order");
        };

        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle_a = X509Bundle::new(trust_domain.clone());
        bundle_a
            .add_authority(first.as_bytes())
            .expect("authority should parse");
        bundle_a
            .add_authority(second.as_bytes())
            .expect("second authority should parse");

        let mut bundle_b = X509Bundle::new(trust_domain);
        bundle_b
            .add_authority(second.as_bytes())
            .expect("authority should parse");
        bundle_b
            .add_authority(first.as_bytes())
            .expect("second authority should parse");
        assert_ne!(bundle_a, bundle_b);

        let mut bundle_set_a = X509BundleSet::new();
        bundle_set_a.add_bundle(bundle_a);
        let mut bundle_set_b = X509BundleSet::new();
        bundle_set_b.add_bundle(bundle_b);

        let ctx_a = X509Context::new([Arc::clone(&svid)], Arc::new(bundle_set_a));
        let ctx_b = X509Context::new([svid], Arc::new(bundle_set_b));

        assert!(same_material_for_update(
            &ctx_a,
            &ctx_b,
            None,
            ctx_b.default_svid().unwrap().as_ref(),
        ));
    }

    #[test]
    fn test_apply_update_applies_reorder_that_changes_default_svid() {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid_a = Arc::new(
            X509Svid::parse_from_der_with_hint(cert, key, Some("internal".into())).unwrap(),
        );
        let svid_b = Arc::new(
            X509Svid::parse_from_der_with_hint(cert, key, Some("external".into())).unwrap(),
        );

        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));
        let bundle_set = Arc::new(bundle_set);

        let initial = Arc::new(X509Context::new(
            [Arc::clone(&svid_a), Arc::clone(&svid_b)],
            Arc::clone(&bundle_set),
        ));
        let reordered = Arc::new(X509Context::new([Arc::clone(&svid_b), svid_a], bundle_set));

        let metrics = Arc::new(OrderingMetricsRecorder::new());
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<OrderingMetricsRecorder>::clone(&metrics)),
            None,
        );
        metrics.set_updates(source.updated());

        let result = source
            .inner
            .apply_update(Arc::clone(&reordered))
            .expect("new default SVID should be accepted");
        assert_eq!(result, ApplyUpdateResult::Applied);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.x509_context().unwrap().as_ref(), reordered.as_ref());
        assert_eq!(source.svid().unwrap().as_ref(), svid_b.as_ref());
    }

    #[test]
    fn test_apply_update_suppresses_tail_only_svid_reorder() {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let make_svid = |hint: &str| {
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some(hint.into())).unwrap())
        };
        let selected = make_svid("selected");
        let tail_a = make_svid("tail-a");
        let tail_b = make_svid("tail-b");
        let bundle_set = Arc::new(X509BundleSet::new());
        let initial = Arc::new(X509Context::new(
            [
                Arc::clone(&selected),
                Arc::clone(&tail_a),
                Arc::clone(&tail_b),
            ],
            Arc::clone(&bundle_set),
        ));
        let reordered = Arc::new(X509Context::new([selected, tail_b, tail_a], bundle_set));
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );

        let result = source.inner.apply_update(reordered).unwrap();

        assert_eq!(result, ApplyUpdateResult::Unchanged);
        assert_eq!(source.updated().last(), 0);
        assert_eq!(source.x509_context().unwrap().as_ref(), initial.as_ref());
    }

    #[test]
    fn test_apply_update_publishes_default_reorder_with_stable_picker_for_hints() {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let selected = Arc::new(
            X509Svid::parse_from_der_with_hint(cert, key, Some("selected".into())).unwrap(),
        );
        let other =
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some("other".into())).unwrap());
        let bundle_set = Arc::new(X509BundleSet::new());
        let initial = Arc::new(X509Context::new(
            [Arc::clone(&selected), Arc::clone(&other)],
            Arc::clone(&bundle_set),
        ));
        let reordered = Arc::new(X509Context::new([other, selected], bundle_set));
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(HintPicker("selected"))),
        );

        let result = source.inner.apply_update(reordered).unwrap();

        assert_eq!(result, ApplyUpdateResult::Applied);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.state().revision(), 1);
        let context = source.x509_context().unwrap();
        assert_eq!(context.default_svid().unwrap().hint(), Some("other"));
        assert_eq!(source.svid().unwrap().hint(), Some("selected"));
    }

    #[test]
    fn test_apply_update_publishes_default_reorder_with_stable_picker_for_distinct_ids() {
        let selected = Arc::new(
            X509Svid::parse_from_der_with_hint(
                include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
                Some("selected".into()),
            )
            .unwrap(),
        );
        let other = Arc::new(
            X509Svid::parse_from_der(
                include_bytes!("../../tests/testdata/svid/x509/empty-subject-name.der"),
                include_bytes!("../../tests/testdata/svid/x509/empty-subject-name-key.der"),
            )
            .unwrap(),
        );
        assert_ne!(selected.spiffe_id(), other.spiffe_id());

        let bundle_set = Arc::new(X509BundleSet::new());
        let initial = Arc::new(X509Context::new(
            [Arc::clone(&selected), Arc::clone(&other)],
            Arc::clone(&bundle_set),
        ));
        let reordered = Arc::new(X509Context::new(
            [Arc::clone(&other), Arc::clone(&selected)],
            bundle_set,
        ));
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(HintPicker("selected"))),
        );
        let before = source.state();
        assert_eq!(before.revision(), 0);
        assert_eq!(before.context().unwrap().default_svid().unwrap(), &selected);
        assert_eq!(before.svid().unwrap(), selected);

        let result = source.inner.apply_update(reordered).unwrap();

        let context = source.x509_context().unwrap();
        assert_eq!(
            context.default_svid().unwrap().spiffe_id(),
            other.spiffe_id()
        );
        assert_eq!(source.svid().unwrap(), selected);
        assert_eq!(result, ApplyUpdateResult::Applied);
        assert_eq!(source.updated().last(), 1);

        let after = source.state();
        assert_eq!(after.revision(), 1);
        assert_eq!(after.context().unwrap(), context);
        assert_eq!(after.svid().unwrap(), selected);
        assert_eq!(before.context().unwrap().default_svid().unwrap(), &selected);
    }

    #[test]
    fn test_apply_update_applies_reorder_when_picker_selection_changes() {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid_a =
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some("a".into())).unwrap());
        let svid_b =
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some("b".into())).unwrap());
        let bundle_set = Arc::new(X509BundleSet::new());
        let initial = Arc::new(X509Context::new(
            [Arc::clone(&svid_a), Arc::clone(&svid_b)],
            Arc::clone(&bundle_set),
        ));
        let reordered = Arc::new(X509Context::new(
            [Arc::clone(&svid_b), Arc::clone(&svid_a)],
            bundle_set,
        ));
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(IndexPicker(1))),
        );

        let result = source.inner.apply_update(Arc::clone(&reordered)).unwrap();

        assert_eq!(result, ApplyUpdateResult::Applied);
        // The reorder is published before the picker runs, with `svid_b` still selected,
        // and the picker's selection after.
        assert_eq!(source.updated().last(), 2);
        assert_eq!(source.state().revision(), 2);
        assert_eq!(source.x509_context().unwrap().as_ref(), reordered.as_ref());
        assert_eq!(source.svid().unwrap().as_ref(), svid_a.as_ref());
    }

    // A picker chosen at runtime is a `Box<dyn SvidPicker>`. It, a boxed picker and a
    // `&'static` picker all pick what the inner picker picks.
    #[test]
    fn boxed_and_borrowed_pickers_forward_to_the_inner_picker() {
        static SECOND: IndexPicker = IndexPicker(1);
        let runtime: Box<dyn SvidPicker> = Box::new(IndexPicker(1));
        let chosen: Box<dyn SvidPicker> = Box::new(IndexPicker(1));
        let borrowed: &'static dyn SvidPicker = &SECOND;
        let _builder = X509Source::builder().picker(chosen).picker(borrowed);

        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid_a =
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some("a".into())).unwrap());
        let svid_b =
            Arc::new(X509Svid::parse_from_der_with_hint(cert, key, Some("b".into())).unwrap());
        let context = Arc::new(X509Context::new(
            [Arc::clone(&svid_a), Arc::clone(&svid_b)],
            Arc::new(X509BundleSet::new()),
        ));
        let pickers: [Box<dyn SvidPicker>; 3] = [
            Box::new(runtime),
            Box::new(Box::new(IndexPicker(1))),
            Box::new(&SECOND),
        ];

        for picker in pickers {
            let source = X509Source::new_for_test(
                Arc::clone(&context),
                ReconnectConfig::default(),
                ResourceLimits::default(),
                None,
                Some(picker),
            );
            assert_eq!(source.svid().unwrap().as_ref(), svid_b.as_ref());
        }
    }

    #[test]
    fn test_apply_update_publishes_and_notifies_before_panicking_success_metrics() {
        let metrics = Arc::new(PanickingOrderingMetricsRecorder::new());
        let source = X509Source::new_for_test(
            Arc::new(X509Context::new([], Arc::new(X509BundleSet::new()))),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(Arc::<PanickingOrderingMetricsRecorder>::clone(&metrics)),
            None,
        );
        metrics.set_updates(source.updated());

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source.inner.apply_update(test_x509_context())
        }));

        result.expect_err("metrics recorder should panic after notification");
        assert_eq!(metrics.update_sequences(), vec![Some(1)]);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.x509_context().unwrap().svids().len(), 1);
    }

    #[test]
    fn test_metrics_recorded_exactly_once_per_rejected_update() {
        // Verify that UpdateRejected and limit metrics are recorded exactly once
        // per rejected update, with no double-counting.
        use super::super::builder::{ReconnectConfig, ResourceLimits};
        use crate::workload_api::x509_context::X509Context;
        use crate::{TrustDomain, X509Bundle, X509BundleSet, X509Svid};
        use std::sync::Arc;

        // Load test fixture SVID
        let cert_bytes = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key_bytes = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert_bytes, key_bytes).unwrap());

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_svids: Some(100),
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_der_bytes: Some(1000),
        };

        // Create a context with 1 bundle (exceeds max_bundles=0)
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let bundle = X509Bundle::new(trust_domain);
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(bundle);

        let ctx = X509Context::new([svid], Arc::new(bundle_set));

        // Create source using test seam
        let source = {
            let metrics = Arc::clone(&metrics);
            X509Source::new_for_test(
                Arc::new(X509Context::new([], Arc::new(X509BundleSet::new()))),
                ReconnectConfig::default(),
                limits,
                Some(metrics),
                None,
            )
        };

        // Apply update that should be rejected due to max_bundles limit
        let result = source.inner.apply_update(Arc::new(ctx));

        // Should fail with ResourceLimitExceeded
        assert!(matches!(
            result,
            Err(X509SourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        // Verify metrics recorded exactly once
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 1);
        assert_eq!(
            source.state().last_rejection(),
            Some(X509UpdateRejection::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
            })
        );
        assert_eq!(source.state().consecutive_rejections(), 1);
        // Verify no other limit metrics were recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxSvids), 0);
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleDerBytes), 0);
    }

    #[test]
    fn test_apply_update_accepts_trust_removal_with_expired_selected_svid() {
        use super::super::builder::{ReconnectConfig, ResourceLimits};
        use crate::workload_api::x509_context::X509Context;
        use crate::{TrustDomain, X509Bundle, X509BundleSet, X509Svid};
        use std::sync::Arc;

        let good_trust_domain = TrustDomain::new("good.example.org").unwrap();
        let mut good_bundle_set = X509BundleSet::new();
        good_bundle_set.add_bundle(X509Bundle::new(good_trust_domain.clone()));
        let initial_ctx = Arc::new(X509Context::new(
            test_x509_context().svids().to_vec(),
            Arc::new(good_bundle_set),
        ));

        let source = X509Source::new_for_test(
            Arc::clone(&initial_ctx),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );

        // A rotated update carrying a fresh (different) bundle, but whose selected SVID
        // is already expired.
        let expired_cert_bytes =
            include_bytes!("../../tests/testdata/svid/x509/expired-svid-chain.der");
        let expired_key_bytes = include_bytes!("../../tests/testdata/svid/x509/expired-key.der");
        let expired_svid = Arc::new(
            X509Svid::parse_from_der(expired_cert_bytes, expired_key_bytes)
                .expect("expired fixture should parse as an X509-SVID"),
        );
        let new_trust_domain = TrustDomain::new("new.example.org").unwrap();
        let mut new_bundle_set = X509BundleSet::new();
        new_bundle_set.add_bundle(X509Bundle::new(new_trust_domain.clone()));
        let expired_ctx = Arc::new(X509Context::new([expired_svid], Arc::new(new_bundle_set)));

        let result = source.inner.apply_update(Arc::clone(&expired_ctx));
        assert_eq!(result.unwrap(), ApplyUpdateResult::Applied);
        assert!(matches!(
            source.svid(),
            Err(X509SourceError::NoSuitableSvid)
        ));
        assert_eq!(
            source.x509_context().unwrap().as_ref(),
            expired_ctx.as_ref()
        );
        let current_bundles = source.bundle_set().unwrap();
        assert!(current_bundles.get(&good_trust_domain).is_none());
        assert!(current_bundles.get(&new_trust_domain).is_some());
        assert_eq!(source.updated().last(), 1);
    }

    #[test]
    fn test_new_with_normalizes_reconnect_config() {
        // Verify that X509Source::new_with() normalizes reconnect config at the authoritative boundary.
        use super::super::builder::{ReconnectConfig, ResourceLimits};
        use crate::workload_api::x509_context::X509Context;
        use crate::{X509BundleSet, X509Svid};
        use std::sync::Arc;
        use std::time::Duration;

        // Load test fixture SVID
        let cert_bytes = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key_bytes = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert_bytes, key_bytes).unwrap());

        // Create a context with valid SVID and bundle
        let ctx = X509Context::new([svid], Arc::new(X509BundleSet::new()));

        // Create reconnect config with inverted min/max (min > max)
        let inverted_reconnect = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };

        // Create source using test seam with inverted reconnect config
        let source = X509Source::new_for_test(
            Arc::new(ctx),
            inverted_reconnect,
            ResourceLimits::default(),
            None,
            None,
        );

        // Verify that reconnect config was normalized (swapped)
        assert_eq!(source.inner.reconnect.min_backoff, Duration::from_secs(1));
        assert_eq!(source.inner.reconnect.max_backoff, Duration::from_secs(10));
    }

    #[test]
    fn test_initial_sync_validation_records_correct_metrics() {
        // Verify that validation records limit metrics and NoSuitableSvid,
        // but does NOT record UpdateRejected (that's recorded by apply_update).
        use super::super::builder::ResourceLimits;
        use super::super::limits::validate_context;
        use crate::workload_api::x509_context::X509Context;
        use crate::{TrustDomain, X509Bundle, X509BundleSet, X509Svid};
        use std::sync::Arc;

        // Load test fixture SVID
        let cert_bytes = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key_bytes = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert_bytes, key_bytes).unwrap());

        let metrics = Arc::new(TestMetricsRecorder::new());
        let limits = ResourceLimits {
            max_svids: Some(100),
            max_bundles: Some(0), // Limit that will be exceeded
            max_bundle_der_bytes: Some(1000),
        };

        // Create a context with 1 bundle (exceeds max_bundles=0)
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let bundle = X509Bundle::new(trust_domain);
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(bundle);

        let ctx = X509Context::new([svid], Arc::new(bundle_set));

        // Validate context (simulating validation used in both initial sync and updates)
        let result = validate_context(
            &ctx,
            None, // No picker
            limits,
            Some(metrics.as_ref()),
            true,
        );

        // Should fail with ResourceLimitExceeded
        assert!(matches!(
            result,
            Err(X509SourceError::ResourceLimitExceeded {
                kind: super::super::errors::LimitKind::MaxBundles,
                ..
            })
        ));

        // Verify limit metric was recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundles), 1);
        // Verify UpdateRejected was NOT recorded (that's recorded by apply_update, not validate_context)
        assert_eq!(metrics.count(MetricsErrorKind::UpdateRejected), 0);
        // Verify no other limit metrics were recorded
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxSvids), 0);
        assert_eq!(metrics.count(MetricsErrorKind::LimitMaxBundleDerBytes), 0);
    }

    #[test]
    fn test_resource_limits_unlimited() {
        // Verify that ResourceLimits::unlimited() creates limits with all fields set to None.
        use super::super::builder::ResourceLimits;

        let unlimited = ResourceLimits::unlimited();
        assert_eq!(unlimited.max_svids, None);
        assert_eq!(unlimited.max_bundles, None);
        assert_eq!(unlimited.max_bundle_der_bytes, None);
    }

    #[test]
    fn test_resource_limits_default_limits() {
        // Verify that ResourceLimits::default_limits() creates limits with conservative defaults.
        use super::super::builder::ResourceLimits;

        let limits = ResourceLimits::default_limits();
        assert_eq!(limits.max_svids, Some(100));
        assert_eq!(limits.max_bundles, Some(200));
        assert_eq!(limits.max_bundle_der_bytes, Some(4 * 1024 * 1024)); // 4MB
    }

    #[test]
    fn test_resource_limits_mixed() {
        // Verify that ResourceLimits can have mixed unlimited and limited fields.
        use super::super::builder::ResourceLimits;

        let mixed = ResourceLimits {
            max_svids: Some(50),
            max_bundles: None,                       // Unlimited
            max_bundle_der_bytes: Some(1024 * 1024), // 1MB
        };

        assert_eq!(mixed.max_svids, Some(50));
        assert_eq!(mixed.max_bundles, None);
        assert_eq!(mixed.max_bundle_der_bytes, Some(1024 * 1024));
    }
    fn authorities(state: &Snapshot, trust_domain: &str) -> usize {
        let trust_domain = TrustDomain::new(trust_domain).unwrap();
        state
            .ctx
            .bundle_set()
            .get_ref(&trust_domain)
            .unwrap()
            .authorities()
            .len()
    }

    fn local_authorities(state: &Snapshot) -> usize {
        authorities(state, "example.org")
    }

    /// The test SVID (example.org) with an example.org bundle and a federated other.org one.
    fn federated_x509_context() -> Arc<X509Context> {
        let local = test_x509_context();
        let mut bundles = local.bundle_set().as_ref().clone();
        let other = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        bundles.add_bundle(
            X509Bundle::from_x509_authorities(TrustDomain::new("other.org").unwrap(), &[other])
                .unwrap(),
        );
        Arc::new(X509Context::new(local.svids().iter().cloned(), bundles))
    }

    /// Rejects an empty `X509SVID.bundle` for `targets`; returns whether authorities dropped.
    fn reject_empty_bundle(source: &X509Source, targets: &EmptySvidBundleTargets) -> bool {
        let targets = EmptyValueTargets::new("X509SVID.bundle", Some(targets.clone()), None);
        let drops = source.inner.reject_empty_values(&targets);
        assert!(!drops.svids);
        drops.bundles
    }

    /// Rejects an empty `X509SVID.x509_svid_key` naming `spiffe_ids`, or every held SVID.
    fn reject_empty_key(source: &X509Source, spiffe_ids: Option<&[&str]>) -> EmptyValueDrops {
        let svids = spiffe_ids.map_or_else(EmptySvidTargets::held_svids_only, |ids| {
            EmptySvidTargets::new(
                ids.iter().map(|id| SpiffeId::new(id).unwrap()).collect(),
                false,
            )
        });
        source.inner.reject_empty_values(&EmptyValueTargets::new(
            "X509SVID.x509_svid_key",
            None,
            Some(svids),
        ))
    }

    #[test]
    fn empty_key_drops_the_named_svids_once() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let held = source.svid().unwrap().spiffe_id().to_string();

        // An identity the source doesn't hold drops nothing.
        let drops = reject_empty_key(&source, Some(&["spiffe://example.org/unheld"]));
        assert!(!drops.any());
        assert_eq!(source.state().revision(), 0);
        source.svid().unwrap();

        assert_eq!(
            reject_empty_key(&source, Some(&[&held])),
            EmptyValueDrops {
                svids: true,
                bundles: false
            }
        );
        let state = source.state();
        assert_eq!(state.revision(), 1);
        assert_eq!(source.updated().last(), 1);
        assert_eq!(state.context().unwrap().svids(), []);
        assert!(matches!(state.svid(), Err(X509SourceError::NoSuitableSvid)));
        assert_eq!(local_authorities(&source.inner.published.load()), 1);

        // A repeat finds nothing left to drop. Every rejection counts.
        assert!(!reject_empty_key(&source, None).any());
        let state = source.state();
        assert_eq!((state.revision(), state.consecutive_rejections()), (1, 3));
        assert_eq!(
            state.last_rejection(),
            Some(X509UpdateRejection::MissingRequiredField {
                field: "X509SVID.x509_svid_key"
            })
        );
    }

    #[test]
    fn empty_key_under_withdrawal_drops_the_hidden_svid_without_a_revision() {
        let initial = test_x509_context();
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);

        assert!(reject_empty_key(&source, None).svids);
        let held = source.inner.published.load();
        assert_eq!(held.ctx.svids(), []);
        assert!(held.selected.is_none());
        assert_eq!(held.revision, 1);
        assert!(held.withdrawal.is_some());
        source.svid().unwrap_err();

        // A valid complete response reauthorizes and restores it.
        assert_eq!(
            source.inner.apply_update(Arc::clone(&initial)).unwrap(),
            ApplyUpdateResult::Applied
        );
        let state = source.state();
        assert_eq!(state.revision(), 2);
        assert!(state.withdrawal().is_none());
        source.svid().unwrap();
    }

    #[test]
    fn empty_svid_bundle_reports_whether_authorities_were_dropped() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        assert!(reject_empty_bundle(
            &source,
            &EmptySvidBundleTargets::held_svids_only()
        ));
        assert_eq!(local_authorities(&source.inner.published.load()), 0);
        // A repeat finds the bundle already empty.
        assert!(!reject_empty_bundle(
            &source,
            &EmptySvidBundleTargets::held_svids_only()
        ));
        assert_eq!(source.state().revision(), 1);
        assert_eq!(source.state().consecutive_rejections(), 2);
    }

    #[test]
    fn empty_svid_bundle_under_withdrawal_drops_the_hidden_authorities() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        assert_eq!(local_authorities(&source.inner.published.load()), 1);

        // The hidden authorities are dropped (and reported), but nothing permitted changed,
        // so the revision stays.
        assert!(reject_empty_bundle(
            &source,
            &EmptySvidBundleTargets::held_svids_only()
        ));
        let held = source.inner.published.load();
        assert_eq!(local_authorities(&held), 0);
        assert_eq!(held.revision, 1);
        assert!(held.withdrawal.is_some());
        assert_eq!(held.consecutive_rejections, 1);
    }

    #[test]
    fn empty_svid_bundle_clears_exactly_the_named_trust_domain() {
        let other = TrustDomain::new("other.org").unwrap();
        let targets = |trust_domains: &[&TrustDomain], held_svids| {
            EmptySvidBundleTargets::new(
                trust_domains.iter().map(|&td| td.clone()).collect(),
                held_svids,
            )
        };
        let unknown = TrustDomain::new("unknown.org").unwrap();
        for (named, local_left, other_left) in [
            // A federated-only trust domain the SVID with the empty bundle is for.
            (targets(&[&other], false), 1, 0),
            // A trust domain no bundle is held for clears nothing else.
            (targets(&[&unknown], false), 1, 1),
            // An unreadable leaf: every held SVID's trust domain too.
            (targets(&[], true), 0, 1),
            (targets(&[&other], true), 0, 0),
        ] {
            let source = X509Source::new_for_test(
                federated_x509_context(),
                ReconnectConfig::default(),
                ResourceLimits::default(),
                None,
                None,
            );
            let dropped = reject_empty_bundle(&source, &named);
            let held = source.inner.published.load();
            assert_eq!(local_authorities(&held), local_left, "{named:?}");
            assert_eq!(authorities(&held, "other.org"), other_left, "{named:?}");
            let changed = local_left == 0 || other_left == 0;
            assert_eq!(dropped, changed, "{named:?}");
            assert_eq!(held.revision, u64::from(changed), "{named:?}");
            assert!(held.last_rejection.is_some());
        }
    }

    #[cfg(feature = "x509-verify")]
    #[test]
    fn verify_chain_rejects_peers_of_the_emptied_trust_domain() {
        use crate::svid::x509::{verify_chain, X509SvidError, X509VerifyOptions};
        let fixture = |name: &str| {
            let path = format!(
                "{}/tests/testdata/x509_verify/{name}.der",
                env!("CARGO_MANIFEST_DIR")
            );
            std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
        };
        let bundle = |trust_domain: &str, names: &[&str]| {
            let ders: Vec<Vec<u8>> = names.iter().map(|name| fixture(name)).collect();
            let refs: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
            X509Bundle::from_x509_authorities(TrustDomain::new(trust_domain).unwrap(), &refs)
                .unwrap()
        };
        let mut bundles = X509BundleSet::new();
        bundles.add_bundle(bundle("example.org", &["root-a"]));
        bundles.add_bundle(bundle("other.org", &["root-b"]));
        let held = test_x509_context();
        let source = X509Source::new_for_test(
            Arc::new(X509Context::new(held.svids().iter().cloned(), bundles)),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        // 2030-01-01, inside the fixtures' validity.
        let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS)
            .time(UNIX_EPOCH + Duration::from_secs(1_893_456_000));
        let local_peer = [fixture("leaf"), fixture("intermediate-a")];
        let other_peer = [fixture("leaf-other"), fixture("intermediate-b")];
        verify_chain(&other_peer, &source, &options).unwrap();

        assert!(reject_empty_bundle(
            &source,
            &EmptySvidBundleTargets::new(
                std::collections::BTreeSet::from([TrustDomain::new("other.org").unwrap()]),
                false,
            )
        ));
        let error = verify_chain(&other_peer, &source, &options).unwrap_err();
        assert!(matches!(error, X509SvidError::InvalidChain(_)), "{error:?}");
        verify_chain(&local_peer, &source, &options).unwrap();
    }

    #[test]
    fn identical_reauthorization_with_a_picker_publishes_one_revision() {
        let initial = test_x509_context();
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(IndexPicker(0))),
        );
        let selected = source.svid().unwrap();
        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        source.svid().unwrap_err();

        assert_eq!(
            source.inner.apply_update(Arc::clone(&initial)).unwrap(),
            ApplyUpdateResult::Applied
        );
        // Published before the picker runs, with the held SVID selected; the picker
        // selects it too, so nothing more is published.
        let state = source.state();
        assert!(state.withdrawal().is_none());
        assert_eq!(state.revision(), 2);
        assert_eq!(source.updated().last(), 2);
        assert_eq!(source.svid().unwrap(), selected);
    }

    /// An [`IndexPicker`] whose next call after `armed` is set blocks until released, for
    /// at most 10 seconds.
    struct PausingIndexPicker {
        index: usize,
        armed: Arc<AtomicBool>,
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl SvidPicker for PausingIndexPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let _sent = self.entered.send(());
                let _released = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
            IndexPicker(self.index).pick_svid(svids)
        }
    }

    #[test]
    fn reauthorization_does_not_select_an_svid_picked_while_withdrawn() {
        let svid =
            |chain: &[u8], key: &[u8]| Arc::new(X509Svid::parse_from_der(chain, key).unwrap());
        let a = svid(
            include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
            include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
        );
        let b = svid(
            include_bytes!("../../tests/testdata/svid/x509/key-match/p256-leaf.der"),
            include_bytes!("../../tests/testdata/svid/x509/key-match/p256-key.der"),
        );
        let c = svid(
            include_bytes!("../../tests/testdata/svid/x509/empty-subject-name.der"),
            include_bytes!("../../tests/testdata/svid/x509/empty-subject-name-key.der"),
        );
        let all = Arc::new(X509Context::new(
            [Arc::clone(&a), Arc::clone(&b), Arc::clone(&c)],
            Arc::clone(test_x509_context().bundle_set()),
        ));
        let armed = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let source = X509Source::new_for_test(
            Arc::clone(&all),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(PausingIndexPicker {
                index: 1,
                armed: Arc::clone(&armed),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })),
        );
        let selected = || source.inner.published.load().selected.clone();
        assert_eq!(selected(), Some(Arc::clone(&b)));

        source
            .inner
            .withdraw(&WorkloadApiError::PermissionDenied("denied".into()));
        // Drops A while withdrawn, leaving B and C.
        let drops = reject_empty_key(&source, Some(&[a.spiffe_id().to_string().as_str()]));
        assert!(drops.svids);
        assert!(source.state().withdrawal().is_some());

        // The agent reauthorizes all three, with the picker paused in that response.
        armed.store(true, Ordering::SeqCst);
        std::thread::scope(|scope| {
            let applied = scope.spawn(|| source.inner.apply_update(Arc::clone(&all)));
            entered
                .recv_timeout(Duration::from_secs(5))
                .expect("the armed picker runs");
            let during = selected();
            release.send(()).unwrap();
            assert_eq!(applied.join().unwrap().unwrap(), ApplyUpdateResult::Applied);
            assert!(
                during.as_ref().is_none_or(|selected| *selected == b),
                "selects {:?} while the picker runs",
                during.map(|selected| selected.spiffe_id().to_string())
            );
        });
        assert_eq!(selected(), Some(b));
        let state = source.state();
        assert!(state.withdrawal().is_none());
        // The withdrawal (1) and the reauthorization keeping B (2).
        assert_eq!(state.revision(), 2);
    }

    #[test]
    fn picker_failure_publishes_current_trust_without_identity_fallback() {
        let initial = test_x509_context();
        let mut initial_svids = initial.svids().to_vec();
        initial_svids.push(Arc::clone(initial.svids().first().unwrap()));
        let source = X509Source::new_for_test(
            Arc::new(X509Context::new(
                initial_svids,
                Arc::new(X509BundleSet::new()),
            )),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(IndexPicker(1))),
        );
        source.svid().unwrap();
        let incoming = initial;
        assert_eq!(
            source.inner.apply_update(Arc::clone(&incoming)).unwrap(),
            ApplyUpdateResult::Applied
        );
        source.svid().unwrap_err();
        assert_eq!(source.x509_context().unwrap().as_ref(), incoming.as_ref());
        // The update is published before the picker runs, with the held SVID still
        // selected, and the picker's failure after.
        assert_eq!(source.updated().last(), 2);
    }
    #[test]
    fn coherent_state_retains_its_identity_and_bundles_across_publications() {
        let (full, leaf) = full_and_leaf_only_svids();
        let mut bundles = X509BundleSet::new();
        bundles.add_bundle(
            X509Bundle::parse_from_der(
                TrustDomain::new("example.org").unwrap(),
                include_bytes!("../../tests/testdata/bundle/x509/cert1.der"),
            )
            .unwrap(),
        );
        let initial = Arc::new(X509Context::new(
            vec![Arc::clone(&full), Arc::clone(&leaf)],
            Arc::new(bundles),
        ));
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            Some(Box::new(IndexPicker(1))),
        );
        let before = source.state();
        let incoming = Arc::new(X509Context::new(
            vec![Arc::clone(&leaf), Arc::clone(&full)],
            Arc::new(X509BundleSet::new()),
        ));
        source.inner.apply_update(Arc::clone(&incoming)).unwrap();
        let after = source.state();
        // The update is published before the picker runs, with `leaf` still selected, and
        // the picker's selection after.
        for (state, expected, revision) in [(&before, &initial, 0), (&after, &incoming, 2)] {
            let context = state.context().unwrap();
            assert_eq!(context.as_ref(), expected.as_ref());
            assert_eq!(state.svid().unwrap(), *context.svids().get(1).unwrap());
            assert_eq!(state.revision(), revision);
        }
        assert!(!before.context().unwrap().bundle_set().is_empty());
        assert!(after.context().unwrap().bundle_set().is_empty());
    }

    #[tokio::test]
    async fn state_and_getters_follow_identity_availability() {
        let initial = test_x509_context();
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        set_selected_svid_expiry_for_test(&source, i64::MAX);
        let permitted = source.state();
        assert!(permitted.is_usable());
        assert_eq!(source.try_svid().unwrap(), permitted.svid().unwrap());

        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        let withdrawn = source.state();
        assert!(!withdrawn.is_usable());
        assert!(source.try_svid().is_none());
        assert!(matches!(
            withdrawn.svid(),
            Err(X509SourceError::Withdrawn(_))
        ));
        assert!(
            permitted.is_usable(),
            "an observation retains its permission"
        );

        source.inner.apply_update(initial).unwrap();
        set_selected_svid_expiry_for_test(&source, i64::MAX);
        assert!(source.state().is_usable());
        assert!(source.try_svid().is_some());
        assert!(
            !withdrawn.is_usable(),
            "reauthorization does not change an old observation"
        );

        set_selected_svid_expiry_for_test(&source, 0);
        let expired = source.state();
        assert!(!expired.is_usable());
        assert!(source.try_svid().is_none());
        assert!(matches!(
            expired.svid(),
            Err(X509SourceError::NoSuitableSvid)
        ));
        expired.context().unwrap();

        set_selected_svid_expiry_for_test(&source, i64::MAX);
        source.shutdown().await.unwrap();
        let closed = source.state();
        assert!(closed.is_closed());
        assert!(
            closed.is_usable(),
            "closure does not withdraw final permission"
        );
        assert!(matches!(source.svid(), Err(X509SourceError::Closed)));
        assert!(source.try_svid().is_none());
    }

    #[tokio::test]
    async fn try_bundle_preserves_domain_selection_and_permission() {
        let initial = federated_x509_context();
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let local = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();
        let unknown = TrustDomain::new("unknown.org").unwrap();
        for domain in [&local, &other] {
            let bundle = source.try_bundle_for_trust_domain(domain).unwrap();
            assert_eq!(bundle.trust_domain(), domain);
            assert_eq!(
                bundle.authorities(),
                initial.bundle_set().get(domain).unwrap().authorities()
            );
            assert_ne!(bundle.authorities(), []);
        }
        assert!(source.try_bundle_for_trust_domain(&unknown).is_none());

        source.inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        for domain in [&local, &other] {
            assert!(source.try_bundle_for_trust_domain(domain).is_none());
        }
        source.inner.apply_update(initial).unwrap();
        assert_ne!(
            source
                .try_bundle_for_trust_domain(&local)
                .unwrap()
                .authorities(),
            []
        );

        assert!(reject_empty_bundle(
            &source,
            &EmptySvidBundleTargets::held_svids_only()
        ));
        assert_eq!(
            source
                .try_bundle_for_trust_domain(&local)
                .unwrap()
                .authorities(),
            []
        );
        assert_ne!(
            source
                .try_bundle_for_trust_domain(&other)
                .unwrap()
                .authorities(),
            []
        );

        source.shutdown().await.unwrap();
        for domain in [&local, &other] {
            assert!(source.try_bundle_for_trust_domain(domain).is_none());
        }
    }

    #[test]
    fn state_expiry_and_unavailable_clock_affect_identity_without_reverting_trust() {
        let source = X509Source::new_for_test(
            test_x509_context(),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let state = source.state();
        state.svid_at(Some(state.expiry_unix - 1)).unwrap();
        assert!(matches!(
            state.svid_at(Some(state.expiry_unix)),
            Err(X509SourceError::NoSuitableSvid)
        ));
        assert!(matches!(
            state.svid_at(None),
            Err(X509SourceError::NoSuitableSvid)
        ));
        state.context().unwrap();
    }
}

#[cfg(test)]
mod closure_tests {
    use super::*;
    use crate::workload_api::client::EmptySvidTargets;
    use std::future::Future;

    type Source = X509Source;
    type SourceError = X509SourceError;
    type Updates = X509SourceUpdates;
    type Writer = fn(&Inner);

    fn svid() -> Arc<X509Svid> {
        static SVID: OnceLock<Arc<X509Svid>> = OnceLock::new();
        Arc::clone(SVID.get_or_init(|| {
            Arc::new(
                X509Svid::parse_from_der(
                    include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                    include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
                )
                .unwrap(),
            )
        }))
    }

    /// Another SVID than [`svid`]: the same leaf, without its intermediates.
    fn other_svid() -> Arc<X509Svid> {
        static SVID: OnceLock<Arc<X509Svid>> = OnceLock::new();
        Arc::clone(SVID.get_or_init(|| {
            Arc::new(
                X509Svid::parse_from_der(
                    svid().cert_chain().first().unwrap().as_bytes(),
                    include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
                )
                .unwrap(),
            )
        }))
    }

    /// An SVID with another SPIFFE ID than [`svid`].
    fn distinct_svid() -> Arc<X509Svid> {
        Arc::new(
            X509Svid::parse_from_der(
                include_bytes!("../../tests/testdata/svid/x509/empty-subject-name.der"),
                include_bytes!("../../tests/testdata/svid/x509/empty-subject-name-key.der"),
            )
            .unwrap(),
        )
    }

    fn context(svids: impl IntoIterator<Item = Arc<X509Svid>>) -> Arc<X509Context> {
        let mut bundles = X509BundleSet::new();
        bundles.add_bundle(
            X509Bundle::from_x509_authorities(
                svid().spiffe_id().trust_domain().clone(),
                &[include_bytes!("../../tests/testdata/bundle/x509/cert1.der")],
            )
            .unwrap(),
        );
        Arc::new(X509Context::new(svids, Arc::new(bundles)))
    }

    fn source_with(
        initial: Arc<X509Context>,
        metrics: Option<Arc<dyn MetricsRecorder>>,
        picker: Option<Box<dyn SvidPicker>>,
    ) -> Source {
        Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            metrics,
            picker,
        )
    }

    fn new_source(metrics: Option<Arc<dyn MetricsRecorder>>) -> Source {
        source_with(context([svid()]), metrics, None)
    }

    const ROTATE: Writer = |inner| {
        let _result = inner.apply_update(context([other_svid()])).unwrap();
    };

    const EMPTY_KEY: Writer = |inner| {
        let svids = EmptySvidTargets::new([svid().spiffe_id().clone()].into(), false);
        let drops = inner.reject_empty_values(&EmptyValueTargets::new(
            "X509SVID.x509_svid_key",
            None,
            Some(svids),
        ));
        let _dropped = drops.any();
    };

    /// What the supervisor writes. Each writer advances the revision by one, except the
    /// rejection, which changes only the diagnostics.
    const WRITERS: [(&str, Writer); 5] = [
        ("rotation", ROTATE),
        ("empty key", EMPTY_KEY),
        ("empty bundle", |inner| {
            let bundles = EmptySvidBundleTargets::held_svids_only();
            let _drops = inner.reject_empty_values(&EmptyValueTargets::new(
                "X509SVID.bundle",
                Some(bundles),
                None,
            ));
        }),
        ("withdrawal", |inner| {
            inner.withdraw(&WorkloadApiError::NoIdentityIssued);
        }),
        ("rejection", |inner| {
            inner.publish_rejection(X509UpdateRejection::InvalidSvid);
        }),
    ];

    /// Everything a state holds, except whether the source is closed.
    fn material(state: &Snapshot) -> impl PartialEq + Debug + use<> {
        (
            state.revision,
            Arc::as_ptr(&state.ctx) as usize,
            state
                .selected
                .as_ref()
                .map(|svid| Arc::as_ptr(svid) as usize),
            state.withdrawal.is_some(),
            state.last_rejection,
            state.consecutive_rejections,
        )
    }

    fn stored(inner: &Inner) -> Arc<Snapshot> {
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

    /// Selects the last SVID, until it holds a source: then it closes that source and
    /// returns `selection`.
    struct ClosingPicker {
        callback: Arc<CloseFromCallback>,
        selection: Option<usize>,
    }

    impl SvidPicker for ClosingPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            if self.callback.close() {
                self.selection
            } else {
                svids.len().checked_sub(1)
            }
        }
    }

    struct PickerCase {
        name: &'static str,
        initial: Arc<X509Context>,
        write: Writer,
        /// What the picker returns after the closure.
        selection: Option<usize>,
        /// The final state's revision and SVID, and the updates recorded.
        revision: u64,
        svid: Option<Arc<X509Svid>>,
        updates: usize,
    }

    /// A picker that closes the source, or that is still running when something else does:
    /// its selection is discarded. What was published before it ran stays, and counts as
    /// an update if the response was accepted.
    #[test]
    fn a_selection_made_after_the_closure_is_discarded() {
        const ADD_OTHER: Writer = |inner| {
            let _result = inner.apply_update(context([svid(), other_svid()])).unwrap();
        };
        let cases = || {
            [
                PickerCase {
                    name: "the selected SVID is gone from the update",
                    initial: context([svid()]),
                    write: ROTATE,
                    selection: Some(0),
                    revision: 1,
                    svid: None,
                    updates: 1,
                },
                PickerCase {
                    name: "the update still holds it, and the picker prefers another",
                    initial: context([svid()]),
                    write: ADD_OTHER,
                    selection: Some(1),
                    revision: 1,
                    svid: Some(svid()),
                    updates: 1,
                },
                PickerCase {
                    name: "the selected SVID is dropped, and another one is left",
                    initial: context([distinct_svid(), svid()]),
                    write: EMPTY_KEY,
                    selection: Some(0),
                    revision: 1,
                    svid: None,
                    updates: 0,
                },
                PickerCase {
                    name: "only the selection would change, so nothing was published",
                    initial: context([svid(), other_svid()]),
                    write: ADD_OTHER,
                    selection: Some(0),
                    revision: 0,
                    svid: Some(other_svid()),
                    updates: 0,
                },
            ]
        };
        for closer in CLOSERS {
            for case in cases() {
                without_deadlock("picker", move || {
                    let context = format!("{}, {closer:?}", case.name);
                    let metrics = Arc::new(UpdateCount::default());
                    let callback = CloseFromCallback::new(closer);
                    let source = source_with(
                        case.initial,
                        Some(Arc::<UpdateCount>::clone(&metrics)),
                        Some(Box::new(ClosingPicker {
                            callback: Arc::clone(&callback),
                            selection: case.selection,
                        })),
                    );
                    let inner = Arc::clone(&source.inner);
                    let mut updates = source.updated();
                    callback.hold(source);

                    (case.write)(&inner);

                    assert!(callback.closed(), "{context}");
                    let state = stored(&inner);
                    assert_eq!(state.revision(), case.revision, "{context}");
                    assert_eq!(state.svid().ok(), case.svid, "{context}");
                    if case.revision > 0 {
                        let changed = changed_now(&mut updates);
                        assert!(
                            matches!(changed, Some(Ok(seq)) if seq == case.revision),
                            "{context}: {changed:?}"
                        );
                    }
                    assert_closed(&mut updates, &context);
                    assert_eq!(metrics.get(), case.updates, "{context}: updates recorded");
                });
            }
        }
    }

    /// The final state is the same whatever the picker returns after the closure, and so
    /// is what the source reports about the update.
    #[test]
    fn a_reauthorization_cut_short_by_the_closure_is_reported_once() {
        use crate::observability::capture;

        for closer in CLOSERS {
            for selection in [Some(0), Some(1), None] {
                without_deadlock("picker", move || {
                    let context = format!("{closer:?}, {selection:?}");
                    let metrics = Arc::new(UpdateCount::default());
                    let callback = CloseFromCallback::new(closer);
                    let source = source_with(
                        self::context([svid()]),
                        Some(Arc::<UpdateCount>::clone(&metrics)),
                        Some(Box::new(ClosingPicker {
                            callback: Arc::clone(&callback),
                            selection,
                        })),
                    );
                    let inner = Arc::clone(&source.inner);
                    inner.withdraw(&WorkloadApiError::NoIdentityIssued);
                    callback.hold(source);
                    let logs = capture::start();

                    let result = inner
                        .apply_update(self::context([svid(), other_svid()]))
                        .unwrap();

                    assert!(callback.closed(), "{context}");
                    assert_eq!(result, ApplyUpdateResult::Applied, "{context}");
                    let state = stored(&inner);
                    assert_eq!(state.revision(), 2, "{context}");
                    assert_eq!(state.svid().unwrap(), svid(), "{context}");
                    assert_eq!(metrics.get(), 1, "{context}");
                    let reauthorized = logs.count(capture::Level::Info, "reauthorized");
                    assert_eq!(reauthorized, 1, "{context}: {:?}", logs.all(""));
                    // The final state has a usable SVID, whatever the picker returned.
                    assert_eq!(logs.count(capture::Level::Warn, ""), 0, "{context}");
                });
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::workload_api::lifecycle_test_support::*;
    use crate::WorkloadApiClient;
    use tokio::sync::oneshot;

    type Source = X509Source;
    type SourceError = X509SourceError;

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
        let svid = Arc::new(
            X509Svid::parse_from_der(
                include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
            )
            .unwrap(),
        );
        let mut source = Source::new_for_test(
            Arc::new(X509Context::new([svid], Arc::new(X509BundleSet::new()))),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            metrics,
            None,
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

    fn restore(source: &Source, initial: &Arc<Snapshot>) {
        source.inner.apply_update(Arc::clone(&initial.ctx)).unwrap();
    }

    include!("../workload_api/source_lifecycle_tests.rs");
}

#[cfg(test)]
mod startup_tests {
    use super::{
        MetricsErrorKind, MetricsRecorder, X509Source as Source, X509SourceError as SourceError,
    };
    use crate::workload_api::lifecycle_test_support::Factory;
    const RPC: &str = "FetchX509SVID";
    include!("../workload_api/source_startup_tests.rs");
    include!("../workload_api/source_env_endpoint_tests.rs");
    include!("../workload_api/source_observability_tests.rs");

    /// Rejects every initial context at validation: one bundle is over the limit.
    fn reject_initial_material(builder: crate::X509SourceBuilder) -> crate::X509SourceBuilder {
        builder.resource_limits(crate::x509_source::ResourceLimits::new(None, Some(0), None))
    }

    #[derive(Debug)]
    struct RejectAll;
    impl crate::x509_source::SvidPicker for RejectAll {
        fn pick_svid(&self, _svids: &[Arc<crate::X509Svid>]) -> Option<usize> {
            None
        }
    }

    #[tokio::test]
    async fn initial_timeout_reports_rejected_identity_material() {
        let server = support::server(vec![Step::Valid]).await;
        let error = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .picker(RejectAll)
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .initial_sync_timeout(Duration::from_secs(1))
                .build(),
        )
        .await
        .unwrap_err();
        let cause = assert_timeout_wraps_cause(&error);
        assert!(
            matches!(cause, SourceError::NoSuitableSvid),
            "unexpected cause: {cause:?}"
        );
    }
}
