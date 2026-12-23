use crate::error::{Error, Result};
use crate::material::{
    cert_chain_from_der_bytes, certified_key_from_chain_and_key, certs_from_der_bytes,
    roots_from_certs, Diagnostics, MaterialSnapshot,
};
use crate::prelude::{error, info};
use rustls::crypto::CryptoProvider;
use spiffe::x509_source::X509UpdateRejection;
use spiffe::X509Source;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Policy for new TLS acquisitions after source closure or watcher termination.
/// Authoritative withdrawal and pending/failed revisions always block under either policy.
///
/// The default is [`Self::FailClosed`]: once the source is shut down or fails
/// permanently, new handshakes fail. Established connections are not affected.
///
/// New policies may be added, so matches need a wildcard arm.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TerminalSourcePolicy {
    /// Opt-in: keep serving the final permitted, successfully converted source
    /// revision after refresh ends, while that identity remains usable.
    ///
    /// The retained SVID and bundles no longer receive rotations or bundle
    /// removals, so new handshakes may use trust that the Workload API has since
    /// changed, until the SVID expires. That includes a withdrawal: the source discards
    /// one that arrives after it closed, like any other update.
    RetainFinal,
    /// Deny new acquisitions when refresh permanently ends. This is the default.
    #[default]
    FailClosed,
}

#[derive(Debug)]
struct MaterialState {
    source_revision: u64,
    // Ok is Ready; Err is Blocked. Both belong exclusively to source_revision.
    material: std::result::Result<Arc<MaterialSnapshot>, Arc<Error>>,
}

type StateSender = watch::Sender<Arc<MaterialState>>;

/// Converts source revisions and publishes the results, for the watcher task and for
/// acquisitions that find the source ahead of the applied revision.
#[derive(Debug)]
struct Publisher {
    // `None` once the watcher has terminated: nothing is converted or published after.
    // Held while converting and storing, so one revision is converted once, and
    // publications only move forward. No caller code runs while it is held, since it
    // may drop the last watcher or call `TlsStatus::current`: subscribers are woken,
    // superseded material is dropped and conversion diagnostics are emitted after it is
    // released. The exceptions are the key provider, and the drop of a key it loaded
    // when the conversion then fails. Both may call into this publisher on the same
    // thread, so a converting thread never waits for it (see `Converting`).
    // The sender is shared only with a publication that is still to notify: the channel
    // closes once the watcher has terminated and that notification is done.
    tx: Mutex<Option<Arc<StateSender>>>,
    live: AtomicBool,
    crypto: Arc<CryptoProvider>,
}

thread_local! {
    static CONVERTING: Cell<*const Publisher> = const { Cell::new(std::ptr::null()) };
}

/// Marks the current thread as converting for a publisher, whose lock it holds,
/// until dropped, also on unwind. An acquisition on that thread, from the key
/// provider or a log subscriber, reports an unconverted revision as pending instead
/// of converting, and `terminate` leaves closing the channel to the conversion.
/// Neither waits for the lock this thread already holds.
struct Converting(*const Publisher);

impl Converting {
    fn enter(publisher: &Publisher) -> Self {
        Self(CONVERTING.replace(publisher))
    }

    /// Whether the current thread is converting for any publisher.
    fn on_this_thread() -> bool {
        !CONVERTING.get().is_null()
    }

    /// Whether the current thread is converting for `publisher`.
    fn holds(publisher: &Publisher) -> bool {
        std::ptr::eq(CONVERTING.get(), publisher)
    }
}

impl Drop for Converting {
    fn drop(&mut self) {
        CONVERTING.set(self.0);
    }
}

/// What is left to do for a stored state once the publisher lock is released, because
/// it runs caller code: wake the subscribers, and drop the superseded state, whose
/// signing key may come from the caller's key provider.
///
/// The field order matters: `tx` drops first, also when a waker panics. If the watcher
/// has terminated and this is the last pending notification, the channel closes before
/// the superseded state drops.
struct Unnotified {
    tx: Arc<StateSender>,
    _superseded: Arc<MaterialState>,
}

impl Unnotified {
    /// Marks the channel changed and wakes the subscribers, which then read the stored
    /// state or a newer one.
    fn notify(self) {
        self.tx.send_modify(|_| {});
    }
}

impl Publisher {
    fn lock(&self) -> MutexGuard<'_, Option<Arc<StateSender>>> {
        // A panic while converting leaves the sender and the published state intact.
        self.tx.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Converts `material` for `source_revision` and publishes it, unless the applied
    /// revision is already at least as new. Returns the applied state, or `None` once
    /// the watcher has terminated.
    fn publish(
        &self,
        source_revision: u64,
        material: SourceMaterial,
    ) -> Option<Arc<MaterialState>> {
        let mut diagnostics = Diagnostics::default();
        let (applied, unnotified) = self.store(source_revision, material, &mut diagnostics)?;
        let Some(unnotified) = unnotified else {
            return Some(applied);
        };
        unnotified.notify();
        diagnostics.emit();
        if let Err(cause) = &applied.material {
            error!("TLS material blocked at source revision {source_revision}: {cause}");
        }
        Some(applied)
    }

    /// The part of [`Self::publish`] that holds the lock. A state stored here is visible
    /// at once to anyone who reads it, including a subscriber woken by another
    /// publication. The caller's notification advances the version that
    /// [`TlsStatus::changed`] waits for.
    fn store(
        &self,
        source_revision: u64,
        material: SourceMaterial,
        diagnostics: &mut Diagnostics,
    ) -> Option<(Arc<MaterialState>, Option<Unnotified>)> {
        let mut guard = self.lock();
        // Not live with a sender only after a `terminate` during a conversion
        // that panicked.
        let tx = guard
            .as_ref()
            .filter(|_| self.live.load(Ordering::Acquire))?;
        let applied = Arc::clone(&tx.borrow());
        if applied.source_revision >= source_revision {
            return Some((applied, None));
        }
        let material = {
            let _converting = Converting::enter(self);
            build_material(material, source_revision + 1, &self.crypto, diagnostics)
        }
        .map(Arc::new)
        .map_err(Arc::new);
        let stored = Arc::new(MaterialState {
            source_revision,
            material,
        });
        // `false` wakes nobody. `applied` keeps the superseded state alive.
        tx.send_if_modified(|state| {
            *state = Arc::clone(&stored);
            false
        });
        let tx = if self.live.load(Ordering::Acquire) {
            Arc::clone(tx)
        } else {
            // A `terminate` during the conversion left the channel to close here. One
            // notification covers both.
            guard.take()?
        };
        let unnotified = Unnotified {
            tx,
            _superseded: applied,
        };
        Some((stored, Some(unnotified)))
    }

    /// Ends refresh: later acquisitions neither convert nor publish. Notifies
    /// subscribers, then closes the channel, unless a publication is still notifying:
    /// then the channel closes when that is done.
    fn terminate(&self) {
        if Converting::holds(self) {
            // This thread holds the lock: `publish` closes the channel once the
            // conversion is published.
            self.live.store(false, Ordering::Release);
            return;
        }
        let tx = {
            let mut tx = self.lock();
            self.live.store(false, Ordering::Release);
            tx.take()
        };
        if let Some(tx) = tx {
            tx.send_modify(|_| {});
        }
    }
}

/// TLS material and refresh status. Clone to subscribe independently.
/// Retains the source for revision checks, but does not keep the TLS watcher alive.
///
/// [`Self::current`] converts a source revision the watcher hasn't converted yet, as
/// a handshake would. `Debug` shows the last converted revision and the source's
/// current one without converting.
///
/// # Lifetime
///
/// Each clone holds a handle to the `X509Source` it was built from, so dropping the
/// configuration, verifier or resolver and every other source handle doesn't stop the
/// source: it stays subscribed to the Workload API while a status is kept. The handle
/// doesn't keep the source running otherwise: [`X509Source::shutdown`], the source's
/// runtime stopping or an agent outage still end or interrupt its stream. Dropping the
/// last handle, status clones included, requests the source to stop without waiting
/// for it.
///
/// The material watcher stops when its last owner is dropped: the configuration,
/// verifier or resolver, or a retained clone of one of them, such as a
/// `ServerConfig::cert_resolver`. A status kept after that reports
/// [`TlsStatusSnapshot::is_refreshing`] as `false` and, under
/// [`TerminalSourcePolicy::FailClosed`], unavailable, even while the source is still
/// subscribed. Drop the status together with what it was built with, for example when
/// a reload replaces a configuration.
#[derive(Clone)]
pub struct TlsStatus {
    rx: watch::Receiver<Arc<MaterialState>>,
    source: Arc<dyn X509MaterialSource>,
    publisher: Arc<Publisher>,
    policy: TerminalSourcePolicy,
}

impl std::fmt::Debug for TlsStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never converts or publishes: formatting must not change state or wait for
        // a conversion in progress.
        f.debug_struct("TlsStatus")
            .field("last_converted", &self.snapshot(false))
            .finish_non_exhaustive()
    }
}

/// One observation of current TLS availability and conversion progress.
///
/// Obtain it from [`TlsStatus::current`]. All values come from one source
/// observation, so they are consistent with each other. The exception is when a
/// concurrent acquisition converted a newer revision than that observation: then
/// [`Self::source_revision`] and [`Self::applied_revision`] report that newer
/// revision, which the source has reached too.
#[derive(Clone, Debug)]
pub struct TlsStatusSnapshot {
    source_revision: u64,
    applied_revision: u64,
    refreshing: bool,
    error: Option<Arc<Error>>,
    last_rejection: Option<X509UpdateRejection>,
    consecutive_rejections: u64,
}

impl TlsStatusSnapshot {
    /// Revision acquired from the authoritative source.
    pub const fn source_revision(&self) -> u64 {
        self.source_revision
    }

    /// Latest source revision converted to TLS material, or found unconvertible, by
    /// the material watcher or by an acquisition.
    pub const fn applied_revision(&self) -> u64 {
        self.applied_revision
    }

    /// Whether the source and the material watcher can still refresh.
    ///
    /// This does not claim transport connectivity or bounded response age.
    pub const fn is_refreshing(&self) -> bool {
        self.refreshing
    }

    /// Whether new material acquisition, and so a new handshake, is currently permitted.
    pub const fn is_available(&self) -> bool {
        self.error.is_none()
    }

    /// Why new material acquisition is blocked: withdrawal, a pending revision,
    /// a conversion or expiry failure, or terminal closure. `None` when available.
    pub fn error(&self) -> Option<&Error> {
        self.error.as_deref()
    }

    /// Reason the source rejected its latest Workload API response since the last
    /// accepted one, if any. Mirrors
    /// [`spiffe::x509_source::X509SourceState::last_rejection`].
    ///
    /// Diagnostic only: a rejected response leaves the accepted revision in use, so
    /// it does not change [`Self::is_available`]. The exception is an SVID with an
    /// empty `bundle`: the source then drops the bundle of that SVID's trust domain and
    /// publishes a new revision (see [`spiffe::x509_source::X509UpdateRejection`]).
    /// That material stays available, also without federated bundles: verifiers reject
    /// each peer of that trust domain with [`Error::NoBundle`], and the SVID is
    /// still presented. An SVID with an empty certificate or key drops that SVID
    /// instead; if it was the presented one, the material is unavailable until a valid
    /// response, as when it expires.
    pub const fn last_rejection(&self) -> Option<X509UpdateRejection> {
        self.last_rejection
    }

    /// Number of responses the source rejected since the last accepted one. Mirrors
    /// [`spiffe::x509_source::X509SourceState::consecutive_rejections`]; an accepted
    /// response resets it to zero. Diagnostic only, like [`Self::last_rejection`].
    pub const fn consecutive_rejections(&self) -> u64 {
        self.consecutive_rejections
    }
}

impl TlsStatus {
    /// Observes availability using the same revision gate as TLS callbacks.
    ///
    /// Like a TLS callback, it converts a source revision that the watcher has not
    /// converted yet, so the result is what a new handshake would get now. Such a
    /// conversion is published, so it notifies [`Self::changed`].
    ///
    /// A call made during a conversion on the same thread, for example from the
    /// crypto provider's key loading, doesn't convert: it reports the revision as
    /// pending.
    pub fn current(&self) -> TlsStatusSnapshot {
        self.snapshot(true)
    }

    fn snapshot(&self, convert: bool) -> TlsStatusSnapshot {
        let applied = self.rx.borrow().clone();
        let source = self.source.observe();
        let refreshing = self.publisher.live.load(Ordering::Acquire) && !source.closed;
        let source_revision = source.revision;
        let last_rejection = source.last_rejection;
        let consecutive_rejections = source.consecutive_rejections;
        let (applied, result) = self.acquire_from(applied, source, refreshing, convert);
        TlsStatusSnapshot {
            // A concurrent acquisition may have converted a revision newer than this
            // observation; the source has reached that revision too.
            source_revision: source_revision.max(applied.source_revision),
            applied_revision: applied.source_revision,
            refreshing,
            error: result.err().map(Arc::new),
            last_rejection,
            consecutive_rejections,
        }
    }

    /// Waits for a conversion publication or watcher termination acknowledgment.
    ///
    /// Notifications coalesce; always inspect [`Self::current`] afterward.
    /// Rejected source responses do not notify; read them with [`Self::current`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::SourceClosed`] when the watcher task has ended and no
    /// notification remains.
    pub async fn changed(&mut self) -> Result<()> {
        self.rx
            .changed()
            .await
            .map_err(|_closed| Error::SourceClosed)
    }

    fn acquire(&self) -> Result<Arc<MaterialSnapshot>> {
        // Load converted material first. The subsequent atomic source observation is
        // this acquisition's linearization point: N-1 cannot pass after publication N.
        // A source change after this observation may affect the next acquisition.
        let applied = self.rx.borrow().clone();
        let source = self.source.observe();
        let refreshing = self.publisher.live.load(Ordering::Acquire) && !source.closed;
        self.acquire_from(applied, source, refreshing, true).1
    }

    /// Returns the applied state this acquisition used, and its result. Without
    /// `convert`, a revision the watcher hasn't converted is reported as pending.
    fn acquire_from(
        &self,
        applied: Arc<MaterialState>,
        source: SourceObservation,
        refreshing: bool,
        convert: bool,
    ) -> (Arc<MaterialState>, Result<Arc<MaterialSnapshot>>) {
        // Permission/usability takes precedence over conversion and terminal retention.
        let material = match source.material {
            Ok(material) => material,
            Err(error) => return (applied, Err(error)),
        };
        let applied = if source.revision == applied.source_revision {
            applied
        } else {
            // The watcher has not converted this revision yet. Convert exactly the
            // observed revision here rather than fail. The result is never older than
            // the observation: a concurrent conversion can only have published it or
            // a newer revision. Like the watcher, this converts while the watcher
            // lives, also a final revision first seen after the source closed. After
            // the watcher terminates, or during a conversion on this thread, nothing
            // converts, and the revision stays pending unless it, or a newer one, was
            // published after `applied` was loaded.
            let published = if convert && !Converting::on_this_thread() {
                self.publisher.publish(source.revision, Ok(material))
            } else {
                None
            };
            let applied = published.unwrap_or_else(|| self.rx.borrow().clone());
            if applied.source_revision < source.revision {
                let pending = Error::PendingRevision {
                    source_revision: source.revision,
                    applied_revision: applied.source_revision,
                };
                return (applied, Err(pending));
            }
            applied
        };
        if !refreshing && self.policy == TerminalSourcePolicy::FailClosed {
            return (applied, Err(Error::SourceClosed));
        }
        let result = applied
            .material
            .as_ref()
            .map(Arc::clone)
            .map_err(|error| Error::MaterialUnavailable(Arc::clone(error)));
        (applied, result)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MaterialWatcher {
    status: TlsStatus,
    _guard: Arc<WatcherGuard>,
}

#[derive(Debug)]
struct WatcherGuard {
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    publisher: Arc<Publisher>,
}
impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
        // Also when the runtime never polls the task again: a retained `TlsStatus`
        // must not keep converting for a dropped configuration.
        self.publisher.terminate();
    }
}

// Captured before spawning: terminal status must survive task destruction without a poll.
struct TerminationGuard(Arc<Publisher>);
impl Drop for TerminationGuard {
    fn drop(&mut self) {
        self.0.terminate();
    }
}

impl MaterialWatcher {
    /// Converts the source's current material and watches it for updates.
    ///
    /// `crypto` loads every SVID private key for the life of the watcher.
    pub(crate) fn spawn(
        source: Arc<X509Source>,
        policy: TerminalSourcePolicy,
        crypto: Arc<CryptoProvider>,
    ) -> Result<Self> {
        Self::spawn_watching(source, policy, crypto)
    }

    fn spawn_watching<S>(
        source: Arc<S>,
        policy: TerminalSourcePolicy,
        crypto: Arc<CryptoProvider>,
    ) -> Result<Self>
    where
        S: X509WatchSource + Send + Sync + 'static,
        S::Updates: Send + 'static,
    {
        let handle =
            tokio::runtime::Handle::try_current().map_err(|_no_runtime| Error::NoTokioRuntime)?;
        let mut updates = source.updated();
        let initial_source = source.observe();
        if initial_source.closed {
            return Err(Error::SourceClosed);
        }
        let revision = initial_source.revision;
        let mut diagnostics = Diagnostics::default();
        let initial = build_material(
            initial_source.material,
            revision + 1,
            &crypto,
            &mut diagnostics,
        );
        diagnostics.emit();
        let initial = Arc::new(initial?);
        let (tx, rx) = watch::channel(Arc::new(MaterialState {
            source_revision: revision,
            material: Ok(initial),
        }));
        let publisher = Arc::new(Publisher {
            tx: Mutex::new(Some(Arc::new(tx))),
            live: AtomicBool::new(true),
            crypto,
        });
        let termination = TerminationGuard(Arc::clone(&publisher));
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let task_source = Arc::clone(&source);
        // Converts each new revision ahead of the next acquisition. Acquisitions convert
        // a revision themselves if they observe it first, so handshakes don't wait for
        // this task to be scheduled.
        let task = handle.spawn(async move {
            let termination = termination;
            loop {
                let closed = tokio::select! {
                    () = token.cancelled() => break,
                    result = updates.changed() => result.is_err(),
                };
                // Reread even on closure: the final notification may have coalesced.
                let observation = task_source.observe();
                if termination
                    .0
                    .publish(observation.revision, observation.material)
                    .is_none()
                {
                    break;
                }
                if closed {
                    info!("x509 source closed; material watcher stopped");
                    break;
                }
            }
        });
        Ok(Self {
            status: TlsStatus {
                rx,
                source,
                publisher: Arc::clone(&publisher),
                policy,
            },
            _guard: Arc::new(WatcherGuard {
                cancel,
                task,
                publisher,
            }),
        })
    }

    pub(crate) fn current(&self) -> Result<Arc<MaterialSnapshot>> {
        self.status.acquire()
    }
    pub(crate) fn status(&self) -> TlsStatus {
        self.status.clone()
    }
}

type SourceMaterial = Result<(Arc<spiffe::X509Svid>, Arc<spiffe::X509BundleSet>)>;

struct SourceObservation {
    revision: u64,
    closed: bool,
    last_rejection: Option<X509UpdateRejection>,
    consecutive_rejections: u64,
    material: SourceMaterial,
}

trait X509MaterialSource: Send + Sync {
    fn observe(&self) -> SourceObservation;
}
impl X509MaterialSource for X509Source {
    fn observe(&self) -> SourceObservation {
        let state = self.state();
        SourceObservation {
            revision: state.revision(),
            closed: state.is_closed(),
            last_rejection: state.last_rejection(),
            consecutive_rejections: state.consecutive_rejections(),
            material: state.svid().map_err(Error::from).and_then(|svid| {
                state
                    .context()
                    .map(|ctx| (svid, Arc::clone(ctx.bundle_set())))
                    .map_err(Error::from)
            }),
        }
    }
}

/// Converts source material. Log events go to `diagnostics`, for the caller to emit
/// once it no longer holds the publisher lock.
fn build_material(
    material: SourceMaterial,
    generation: u64,
    crypto: &CryptoProvider,
    diagnostics: &mut Diagnostics,
) -> Result<MaterialSnapshot> {
    let (svid, bundle_set) = material?;
    let cert_chain = cert_chain_from_der_bytes(
        svid.cert_chain()
            .iter()
            .map(spiffe::cert::Certificate::as_bytes),
    );
    let certified_key =
        certified_key_from_chain_and_key(cert_chain, svid.private_key().as_bytes(), crypto)?;
    let local_trust_domain = svid.spiffe_id().trust_domain().clone();
    let mut roots_by_td = BTreeMap::new();
    for (trust_domain, bundle) in bundle_set.iter() {
        if bundle.authorities().is_empty() {
            diagnostics.warn(format_args!("The bundle for trust domain {trust_domain} has no authorities; its peers are rejected"));
            continue;
        }
        let root_certs = certs_from_der_bytes(
            bundle
                .authorities()
                .iter()
                .map(spiffe::cert::Certificate::as_bytes),
        );
        if let Some(roots) = roots_from_certs(trust_domain, &root_certs, diagnostics) {
            roots_by_td.insert(trust_domain.clone(), roots);
        } else {
            diagnostics.warn(format_args!(
                "No authority in the bundle for trust domain {trust_domain} can anchor a path"
            ));
        }
    }
    // An empty local bundle is what `X509Source` holds after a response whose SVID had an
    // empty bundle. It trusts no peer of that trust domain, which the verifiers report per
    // peer as `NoBundle`, and the SVID can still be presented, as in go-spiffe. Without it,
    // no roots means no bundle has an authority that can anchor a path.
    let local_bundle_dropped = bundle_set
        .get_ref(&local_trust_domain)
        .is_some_and(|bundle| bundle.authorities().is_empty());
    if roots_by_td.is_empty() && !local_bundle_dropped {
        return Err(Error::NoUsableRootStores);
    }
    Ok(MaterialSnapshot {
        generation,
        certified_key,
        local_trust_domain,
        roots_by_td,
    })
}

trait SourceUpdates: Send {
    fn changed(&mut self) -> impl std::future::Future<Output = Result<()>> + Send;
}
impl SourceUpdates for spiffe::X509SourceUpdates {
    async fn changed(&mut self) -> Result<()> {
        Self::changed(self).await.map(|_| ()).map_err(Error::from)
    }
}
trait X509WatchSource: X509MaterialSource {
    type Updates: SourceUpdates;
    fn updated(&self) -> Self::Updates;
}
impl X509WatchSource for X509Source {
    type Updates = spiffe::X509SourceUpdates;
    fn updated(&self) -> Self::Updates {
        self.updated()
    }
}

#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
mod tests {
    use super::*;
    use crate::test_clock::FixedTime;
    use spiffe::{TrustDomain, X509BundleSet};

    #[path = "withdrawal_mid_handshake.rs"]
    mod withdrawal_mid_handshake;

    fn ensure_provider() {
        crate::crypto::install_test_default();
    }

    fn fixture_spiffe_leaf_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spiffe_leaf.der"
        ))
    }

    fn fixture_ca_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ca.der"
        ))
    }

    fn fixture_leaf_key_pkcs8_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/leaf.key.pkcs8"
        ))
    }

    /// An RSA private key unrelated to `spiffe_leaf.der`, used to exercise
    /// the key/certificate consistency check.
    fn fixture_mismatched_key_pkcs8_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mismatched.key.pkcs8"
        ))
    }

    fn make_svid() -> spiffe::X509Svid {
        spiffe::X509Svid::parse_from_der(fixture_spiffe_leaf_der(), fixture_leaf_key_pkcs8_der())
            .unwrap()
    }

    fn make_bundle(td: TrustDomain) -> spiffe::X509Bundle {
        spiffe::X509Bundle::parse_from_der(td, fixture_ca_der()).unwrap()
    }

    #[derive(Debug)]
    struct FakeSource {
        material: Mutex<(u64, Option<Arc<spiffe::X509Svid>>, X509BundleSet, bool)>,
        update_tx: Mutex<Option<watch::Sender<u64>>>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
    }
    impl FakeSource {
        fn new(
            svid: Option<Arc<spiffe::X509Svid>>,
            bundle: Option<Arc<spiffe::X509Bundle>>,
        ) -> Self {
            let mut bundles = X509BundleSet::new();
            if let Some(bundle) = bundle {
                bundles.add_bundle(bundle.as_ref().clone());
            }
            let (tx, _) = watch::channel(0);
            Self {
                material: Mutex::new((0, svid, bundles, false)),
                update_tx: Mutex::new(Some(tx)),
                gate: None,
            }
        }
        fn set_svid(&self, svid: Option<Arc<spiffe::X509Svid>>) {
            let mut material = self.material.lock().unwrap();
            material.1 = svid;
        }
        fn notify_update(&self) {
            let mut material = self.material.lock().unwrap();
            material.0 += 1;
            self.update_tx
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .send_replace(material.0);
        }
        fn close_updates(&self) {
            self.material.lock().unwrap().3 = true;
            *self.update_tx.lock().unwrap() = None;
        }
    }
    impl X509MaterialSource for FakeSource {
        fn observe(&self) -> SourceObservation {
            let material = self.material.lock().unwrap();
            SourceObservation {
                revision: material.0,
                closed: material.3,
                last_rejection: None,
                consecutive_rejections: 0,
                material: material
                    .1
                    .clone()
                    .ok_or(Error::Source(
                        spiffe::x509_source::X509SourceError::NoSuitableSvid,
                    ))
                    .map(|svid| (svid, Arc::new(material.2.clone()))),
            }
        }
    }

    /// Test double for [`SourceUpdates`], backed by a `watch` channel that
    /// [`FakeSource`] can drive directly instead of a real Workload API stream.
    #[derive(Debug)]
    struct FakeUpdates {
        rx: watch::Receiver<u64>,
        gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl SourceUpdates for FakeUpdates {
        async fn changed(&mut self) -> Result<()> {
            let result = self
                .rx
                .changed()
                .await
                .map_err(|_closed| Error::SourceClosed);
            if let Some(gate) = &self.gate {
                gate.acquire().await.unwrap().forget();
            }
            result
        }
    }

    impl X509WatchSource for FakeSource {
        type Updates = FakeUpdates;

        fn updated(&self) -> Self::Updates {
            let rx = self
                .update_tx
                .lock()
                .expect("FakeSource.update_tx mutex poisoned")
                .as_ref()
                .expect("FakeSource updates already closed")
                .subscribe();
            FakeUpdates {
                rx,
                gate: self.gate.clone(),
            }
        }
    }

    // ---- build_material tests ----

    #[test]
    fn build_material_ok() {
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let src = FakeSource::new(
            Some(Arc::new(make_svid())),
            Some(Arc::new(make_bundle(td.clone()))),
        );

        let mat = build_material(
            src.observe().material,
            1,
            &crate::crypto::test_provider(),
            &mut Diagnostics::default(),
        )
        .unwrap();

        assert_ne!(mat.certified_key.cert, []);
        assert!(!mat.roots_by_td.is_empty());
        assert!(mat.roots_by_td.contains_key(&td));
    }

    #[test]
    fn build_material_no_svid() {
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let src = FakeSource::new(None, Some(Arc::new(make_bundle(td))));

        let err = build_material(
            src.observe().material,
            1,
            &crate::crypto::test_provider(),
            &mut Diagnostics::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Source(spiffe::x509_source::X509SourceError::NoSuitableSvid)
        ));
    }

    #[test]
    fn build_material_no_bundle() {
        ensure_provider();

        let src = FakeSource::new(Some(Arc::new(make_svid())), None);

        let err = build_material(
            src.observe().material,
            1,
            &crate::crypto::test_provider(),
            &mut Diagnostics::default(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::NoUsableRootStores));
    }

    // ---- MaterialWatcher loop tests ----

    fn make_fake_source() -> FakeSource {
        let td = TrustDomain::new("example.org").unwrap();
        FakeSource::new(Some(Arc::new(make_svid())), Some(Arc::new(make_bundle(td))))
    }

    #[tokio::test]
    async fn spawn_watching_without_tokio_runtime_errors() {
        // Run the actual runtime-check + spawn on a plain OS thread with no
        // Tokio context, so `Handle::try_current()` fails as it would for a
        // caller of `MaterialWatcher::spawn` outside any runtime.
        ensure_provider();
        let src = Arc::new(make_fake_source());
        let err = std::thread::spawn(move || {
            MaterialWatcher::spawn_watching(
                src,
                TerminalSourcePolicy::RetainFinal,
                crate::crypto::test_provider(),
            )
        })
        .join()
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, Error::NoTokioRuntime));
    }

    #[tokio::test]
    async fn changed_reports_source_closed_once_the_watcher_has_ended() {
        ensure_provider();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::new(make_fake_source()),
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let mut status = watcher.status();
        drop(watcher);
        let wait = std::time::Duration::from_secs(5);
        tokio::time::timeout(wait, status.changed())
            .await
            .expect("termination acknowledgment")
            .unwrap();
        let current = status.current();
        assert!(!current.is_refreshing());
        assert!(!current.is_available());
        assert!(matches!(current.error(), Some(Error::SourceClosed)));
        let closed = tokio::time::timeout(wait, status.changed())
            .await
            .expect("closed watcher channel");
        assert!(matches!(closed, Err(Error::SourceClosed)), "got {closed:?}");
    }

    /// Characterizes current behavior, not a guarantee (see `TlsStatus`): once the
    /// watcher task is gone, a status is the only owner of the source, and dropping
    /// it releases the source.
    #[tokio::test]
    async fn retained_status_currently_holds_the_source() {
        ensure_provider();
        let src = Arc::new(make_fake_source());
        let source = Arc::downgrade(&src);
        let watcher = MaterialWatcher::spawn_watching(
            src,
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let status = watcher.status();
        drop(watcher);
        // The aborted watcher task releases its handle when the runtime next polls it.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while source.strong_count() > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("watcher task destroyed");
        assert_eq!(source.strong_count(), 1, "only the status holds the source");

        drop(status);

        assert_eq!(source.strong_count(), 0, "dropping the status releases it");
    }

    #[tokio::test]
    async fn spawn_watching_rebuilds_on_update() {
        ensure_provider();

        let src = Arc::new(make_fake_source());
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        assert_eq!(watcher.current().unwrap().generation, 1);

        let mut status = watcher.status();
        src.notify_update();
        status.changed().await.unwrap();
        assert_eq!(watcher.current().unwrap().generation, 2);
        assert!(status.current().is_available());
    }

    #[tokio::test]
    async fn spawn_watching_blocks_failed_revision_and_recovers() {
        ensure_provider();
        let src = Arc::new(make_fake_source());
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let mut status = watcher.status();
        src.set_svid(None);
        src.notify_update();
        assert!(
            watcher.current().is_err(),
            "publication blocks even before watcher acknowledgment"
        );
        status.changed().await.unwrap();
        assert_eq!(status.current().applied_revision, 1);
        assert!(!status.current().is_available());
        src.set_svid(Some(Arc::new(make_svid())));
        src.notify_update();
        status.changed().await.unwrap();
        assert_eq!(watcher.current().unwrap().generation, 3);
    }

    #[tokio::test]
    async fn terminal_policies_preserve_only_final_permitted_revision() {
        ensure_provider();
        for policy in [
            TerminalSourcePolicy::RetainFinal,
            TerminalSourcePolicy::FailClosed,
        ] {
            let src = Arc::new(make_fake_source());
            let watcher = MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                policy,
                crate::crypto::test_provider(),
            )
            .unwrap();
            let mut status = watcher.status();
            src.close_updates();
            assert_eq!(
                watcher.current().is_ok(),
                policy == TerminalSourcePolicy::RetainFinal
            );
            status.changed().await.unwrap();
            assert!(!status.current().refreshing);
            assert_eq!(
                watcher.current().is_ok(),
                policy == TerminalSourcePolicy::RetainFinal
            );
        }
        let src = Arc::new(make_fake_source());
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let mut status = watcher.status();
        src.set_svid(None);
        src.notify_update();
        src.close_updates();
        watcher.current().unwrap_err();
        status.changed().await.unwrap();
        watcher.current().unwrap_err();
    }

    // ---- helpers tests ----

    #[test]
    fn roots_from_bundle_der_builds_store() {
        let certs = certs_from_der_bytes([fixture_ca_der()]);
        let store = roots_from_certs(
            &TrustDomain::new("example.org").unwrap(),
            &certs,
            &mut Diagnostics::default(),
        )
        .unwrap();
        assert!(!store.all().is_empty());
    }

    #[test]
    fn certified_key_from_der_builds_key() {
        let chain = cert_chain_from_der_bytes([fixture_spiffe_leaf_der()]);
        let key = fixture_leaf_key_pkcs8_der();

        let ck =
            certified_key_from_chain_and_key(chain, key, &crate::crypto::test_provider()).unwrap();
        assert_ne!(ck.cert, []);
    }

    #[derive(Debug)]
    struct RejectingKeys;
    impl rustls::crypto::KeyProvider for RejectingKeys {
        fn load_private_key(
            &self,
            _key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            Err(rustls::Error::General(
                "rejected by the test key provider".into(),
            ))
        }
    }

    #[test]
    fn certified_key_and_watcher_load_keys_with_the_given_provider() {
        let provider = CryptoProvider {
            key_provider: &RejectingKeys,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        };
        let expected = rustls::Error::General("rejected by the test key provider".into());

        let chain = cert_chain_from_der_bytes([fixture_spiffe_leaf_der()]);
        let err = certified_key_from_chain_and_key(chain, fixture_leaf_key_pkcs8_der(), &provider)
            .unwrap_err();
        let Error::CertifiedKey(payload) = &err else {
            panic!("expected Error::CertifiedKey, got {err:?}");
        };
        let source = std::error::Error::source(payload)
            .and_then(|source| source.downcast_ref::<rustls::Error>());
        assert_eq!(source, Some(&expected));
    }

    /// Loads the first key with the backend's key provider and rejects later ones.
    #[derive(Debug)]
    struct FirstKeyOnly {
        loads: std::sync::atomic::AtomicUsize,
    }
    impl rustls::crypto::KeyProvider for FirstKeyOnly {
        fn load_private_key(
            &self,
            key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            if self.loads.fetch_add(1, Ordering::SeqCst) == 0 {
                crate::crypto::test_provider()
                    .key_provider
                    .load_private_key(key_der)
            } else {
                Err(rustls::Error::General(
                    "rejected by the test key provider".into(),
                ))
            }
        }
    }

    #[tokio::test]
    async fn watcher_rebuilds_material_with_the_given_provider() {
        static KEYS: FirstKeyOnly = FirstKeyOnly {
            loads: std::sync::atomic::AtomicUsize::new(0),
        };
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        let src = Arc::new(make_fake_source());
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::FailClosed,
            provider,
        )
        .unwrap();
        let mut status = watcher.status();
        assert!(status.current().is_available());

        src.notify_update();
        status.changed().await.unwrap();
        let snapshot = status.current();
        let Some(Error::MaterialUnavailable(cause)) = snapshot.error() else {
            panic!("expected blocked material, got {:?}", snapshot.error());
        };
        assert!(
            matches!(cause.as_ref(), Error::CertifiedKey(_)),
            "expected Error::CertifiedKey, got {cause:?}"
        );
        assert_eq!(KEYS.loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn certified_key_from_der_rejects_mismatched_key() {
        let provider = crate::crypto::test_provider();
        let chain = cert_chain_from_der_bytes([fixture_spiffe_leaf_der()]);
        let key = fixture_mismatched_key_pkcs8_der();

        let rustls_error = rustls::sign::CertifiedKey::from_der(
            chain.clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_vec().into()),
            &provider,
        )
        .unwrap_err();
        let err = certified_key_from_chain_and_key(chain, key, &provider).unwrap_err();
        let Error::CertifiedKey(payload) = &err else {
            panic!("expected Error::CertifiedKey, got {err:?}");
        };
        let source = std::error::Error::source(payload)
            .and_then(|source| source.downcast_ref::<rustls::Error>())
            .expect("the rustls error is the source");
        assert_eq!(source, &rustls_error);
        assert_eq!(
            err.to_string(),
            format!(
                "failed building rustls certified key: rustls rejected the certificate chain or \
                 private key: {rustls_error}"
            )
        );
        assert!(std::error::Error::source(&err).is_none());
    }
    fn configs_for_watcher(
        watcher: &MaterialWatcher,
    ) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        let provider = crate::crypto::test_provider();
        let mut client =
            rustls::ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(FixedTime))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    crate::verifier::SpiffeServerCertVerifier::for_test(
                        Arc::new(watcher.clone()),
                        crate::authorizer::any(),
                        crate::TrustDomainPolicy::default(),
                    ),
                ))
                .with_client_cert_resolver(Arc::new(
                    crate::client::resolve_client::SpiffeClientCertResolver::new(watcher.clone()),
                ));
        client.resumption = rustls::client::Resumption::disabled();
        let mut server = rustls::ServerConfig::builder_with_details(provider, Arc::new(FixedTime))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(
                crate::verifier::SpiffeClientCertVerifier::for_test(
                    Arc::new(watcher.clone()),
                    crate::authorizer::any(),
                    crate::TrustDomainPolicy::default(),
                ),
            ))
            .with_cert_resolver(Arc::new(
                crate::server::resolve_server::SpiffeServerCertResolver::new(watcher.clone()),
            ));
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        (Arc::new(client), Arc::new(server))
    }

    #[expect(
        clippy::unwrap_in_result,
        clippy::panic_in_result_fn,
        reason = "in-memory test I/O and fixed fixture name are infallible; protocol errors are returned"
    )]
    fn handshake(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> std::result::Result<(), rustls::Error> {
        use std::io::Cursor;
        let mut client = rustls::ClientConnection::new(client, "example.org".try_into().unwrap())?;
        let mut server = rustls::ServerConnection::new(server)?;
        for _ in 0..32 {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                server.read_tls(&mut Cursor::new(bytes)).unwrap();
                server.process_new_packets()?;
            }
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                client.read_tls(&mut Cursor::new(bytes)).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("handshake stalled");
    }

    #[tokio::test]
    #[expect(
        clippy::used_underscore_binding,
        reason = "test aborts the retained watcher task at the publication barrier"
    )]
    async fn stalled_watcher_coalesced_revisions_and_late_subscribers_cannot_use_old_cache() {
        ensure_provider();
        let (src, gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let (client, server) = configs_for_watcher(&watcher);
        let (_peer, peer_client, peer_server) = peer_configs();
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap(); // populate both verifier caches

        // The source withdraws the SVID while the watcher is stalled. Nothing converts
        // it, and the cached verifiers of revision 0 no longer authenticate.
        src.set_svid(None);
        src.notify_update();
        let mut late = watcher.status();
        assert_eq!(late.current().source_revision, 1);
        assert_eq!(late.current().applied_revision, 0);
        assert!(matches!(watcher.current(), Err(Error::Source(_))));
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap_err();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap_err();
        gate.add_permits(1);
        late.changed().await.unwrap(); // the watcher publishes the blocked revision
        assert_eq!(late.current().applied_revision, 1);
        assert!(!late.current().is_available());

        // The next revision is converted by the first acquisition, ahead of the watcher.
        src.set_svid(Some(Arc::new(make_svid())));
        src.notify_update();
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap();
        assert_eq!(late.current().applied_revision, 2);
        assert_eq!(watcher.current().unwrap().generation, 3);

        // A stopped watcher must not retain the superseded Ready revision forever, and
        // nothing converts after it stops.
        watcher._guard.task.abort();
        while late.current().refreshing {
            late.changed().await.unwrap(); // task-drop guard acknowledges termination
        }
        src.notify_update();
        let stopped = late.current();
        assert!(!stopped.refreshing);
        assert!(!stopped.is_available());
        assert!(matches!(
            stopped.error.as_deref(),
            Some(Error::PendingRevision {
                source_revision: 3,
                applied_revision: 2,
            })
        ));
        handshake(client, peer_server).unwrap_err();
        handshake(peer_client, server).unwrap_err();
    }

    /// A source whose watcher task stalls after each notification until the returned
    /// semaphore receives a permit.
    fn gated_fake_source() -> (Arc<FakeSource>, Arc<tokio::sync::Semaphore>) {
        let mut fake = make_fake_source();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        fake.gate = Some(Arc::clone(&gate));
        (Arc::new(fake), gate)
    }

    fn peer_configs() -> (
        MaterialWatcher,
        Arc<rustls::ClientConfig>,
        Arc<rustls::ServerConfig>,
    ) {
        let peer = MaterialWatcher::spawn_watching(
            Arc::new(make_fake_source()),
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let (client, server) = configs_for_watcher(&peer);
        (peer, client, server)
    }

    #[tokio::test]
    async fn pending_revision_converts_inline_while_the_watcher_is_stalled() {
        ensure_provider();
        let (src, _gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let status = watcher.status();
        let (client, server) = configs_for_watcher(&watcher);
        let (_peer, peer_client, peer_server) = peer_configs();
        src.notify_update();
        tokio::task::yield_now().await; // the watcher wakes and stalls at the gate

        handshake(client, peer_server).unwrap();
        handshake(peer_client, server).unwrap();
        assert_eq!(watcher.current().unwrap().generation, 2);
        let current = status.current();
        assert_eq!(current.source_revision(), 1);
        assert_eq!(current.applied_revision(), 1);
        assert!(current.is_available());
        assert!(current.is_refreshing());
        assert!(
            status.rx.has_changed().unwrap(),
            "an inline conversion notifies subscribers"
        );
    }

    #[tokio::test]
    async fn inline_conversion_failure_and_withdrawal_block_without_falling_back() {
        ensure_provider();
        let (src, _gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let status = watcher.status();
        let (client, server) = configs_for_watcher(&watcher);
        let (_peer, peer_client, peer_server) = peer_configs();
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap();
        let no_usable_roots = |result: Result<Arc<MaterialSnapshot>>| {
            matches!(result, Err(Error::MaterialUnavailable(cause))
                if matches!(cause.as_ref(), Error::NoUsableRootStores))
        };

        // Revision 1 cannot be converted: it is blocked, and revision 0 is not used.
        src.material.lock().unwrap().2 = X509BundleSet::new();
        src.notify_update();
        assert!(no_usable_roots(watcher.current()));
        assert!(no_usable_roots(watcher.current()), "still blocked");
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap_err();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap_err();
        let current = status.current();
        assert_eq!(current.applied_revision(), 1);
        assert!(!current.is_available());

        // Revision 2 withdraws the SVID: refused before conversion, nothing is published.
        let td = TrustDomain::new("example.org").unwrap();
        src.material.lock().unwrap().2.add_bundle(make_bundle(td));
        src.set_svid(None);
        src.notify_update();
        assert!(matches!(
            watcher.current(),
            Err(Error::Source(
                spiffe::x509_source::X509SourceError::NoSuitableSvid
            ))
        ));
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap_err();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap_err();
        let current = status.current();
        assert_eq!(current.source_revision(), 2);
        assert_eq!(current.applied_revision(), 1);
        assert!(!current.is_available());

        // Revision 3 is usable again.
        src.set_svid(Some(Arc::new(make_svid())));
        src.notify_update();
        handshake(client, peer_server).unwrap();
        handshake(peer_client, server).unwrap();
        assert_eq!(watcher.current().unwrap().generation, 4);
    }

    #[tokio::test]
    async fn debug_formatting_neither_converts_nor_notifies() {
        ensure_provider();
        let (src, _gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let status = watcher.status();
        src.notify_update();
        tokio::task::yield_now().await; // the watcher wakes and stalls at the gate

        let formatted = format!("{status:?}");
        assert!(formatted.contains("PendingRevision"), "{formatted}");
        assert!(!status.rx.has_changed().unwrap(), "Debug published");
        assert_eq!(status.rx.borrow().source_revision, 0);
        let current = status.current();
        assert_eq!(current.applied_revision(), 1);
        assert!(current.is_available());
        assert!(status.rx.has_changed().unwrap());
    }

    #[test]
    fn a_revision_first_seen_after_source_closure_converts_while_the_watcher_lives() {
        ensure_provider();
        for policy in [
            TerminalSourcePolicy::RetainFinal,
            TerminalSourcePolicy::FailClosed,
        ] {
            // The watcher never runs, so only the acquisition can convert the final
            // revision, which it first observes with the source already closed.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let src = Arc::new(make_fake_source());
            let watcher = {
                let _entered = runtime.enter();
                MaterialWatcher::spawn_watching(
                    Arc::clone(&src),
                    policy,
                    crate::crypto::test_provider(),
                )
                .unwrap()
            };
            src.notify_update();
            src.close_updates();
            let current = watcher.status().current();
            assert!(!current.is_refreshing());
            assert_eq!(current.source_revision(), 1);
            assert_eq!(current.applied_revision(), 1);
            if policy == TerminalSourcePolicy::RetainFinal {
                assert!(current.is_available());
                assert_eq!(watcher.current().unwrap().generation, 2);
            } else {
                assert!(matches!(current.error(), Some(Error::SourceClosed)));
                assert!(matches!(watcher.current(), Err(Error::SourceClosed)));
            }
        }
    }

    #[test]
    fn dropping_the_watcher_on_an_undriven_runtime_ends_refresh_for_retained_status() {
        ensure_provider();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let src = Arc::new(make_fake_source());
        let status = {
            let _entered = runtime.enter();
            let watcher = MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                TerminalSourcePolicy::RetainFinal,
                crate::crypto::test_provider(),
            )
            .unwrap();
            watcher.status()
            // The last watcher handle drops here; the runtime never polls the task.
        };
        assert!(!status.current().is_refreshing());
        src.notify_update();
        let current = status.current();
        assert!(!current.is_refreshing());
        assert_eq!(current.applied_revision(), 0, "converted after termination");
        assert!(matches!(
            current.error(),
            Some(Error::PendingRevision {
                source_revision: 1,
                applied_revision: 0,
                ..
            })
        ));
        // The channel closed without a poll of the watcher task.
        status.rx.has_changed().unwrap_err();
    }

    /// Counts key loads and delegates to the backend's key provider.
    #[derive(Debug)]
    struct CountingKeys {
        loads: std::sync::atomic::AtomicUsize,
    }
    impl rustls::crypto::KeyProvider for CountingKeys {
        fn load_private_key(
            &self,
            key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            crate::crypto::test_provider()
                .key_provider
                .load_private_key(key_der)
        }
    }

    #[tokio::test]
    async fn coalesced_updates_are_converted_once_at_the_latest_revision() {
        static KEYS: CountingKeys = CountingKeys {
            loads: std::sync::atomic::AtomicUsize::new(0),
        };
        ensure_provider();
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        let (src, gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::FailClosed,
            provider,
        )
        .unwrap();
        let mut status = watcher.status();
        assert_eq!(KEYS.loads.load(Ordering::SeqCst), 1);
        src.notify_update();
        src.notify_update();
        gate.add_permits(1); // one watcher wakeup for both updates
        status.changed().await.unwrap();
        assert_eq!(status.rx.borrow().source_revision, 2);
        assert_eq!(
            KEYS.loads.load(Ordering::SeqCst),
            2,
            "revision 1 was converted"
        );
        let current = status.current();
        assert_eq!(current.source_revision(), 2);
        assert_eq!(current.applied_revision(), 2);
        assert_eq!(watcher.current().unwrap().generation, 3);
        assert_eq!(KEYS.loads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_late_conversion_of_an_older_revision_publishes_nothing() {
        ensure_provider();
        let (src, _gate) = gated_fake_source();
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::FailClosed,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let stale = src.observe();
        src.notify_update();
        src.notify_update();
        assert_eq!(watcher.current().unwrap().generation, 3);
        let mut status = watcher.status();
        status.rx.mark_unchanged();

        // A conversion of revision 0 or 1 that loses the race to revision 2.
        for revision in [0, 1] {
            let applied = status
                .publisher
                .publish(revision, src.observe().material)
                .unwrap();
            assert_eq!(applied.source_revision, 2);
        }
        let applied = status.publisher.publish(1, stale.material).unwrap();
        assert_eq!(applied.source_revision, 2);
        assert!(!status.rx.has_changed().unwrap());
        assert_eq!(watcher.current().unwrap().generation, 3);
        assert_eq!(status.current().applied_revision(), 2);
    }

    #[test]
    fn concurrent_acquisitions_on_an_undriven_runtime_never_go_back_a_revision() {
        use std::sync::atomic::AtomicU64;
        const REVISIONS: u64 = 64;
        ensure_provider();
        // The watcher is spawned on a runtime that is never driven, so every new
        // revision is converted by the acquisitions themselves.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let src = Arc::new(make_fake_source());
        let watcher = {
            let _entered = runtime.enter();
            MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                TerminalSourcePolicy::FailClosed,
                crate::crypto::test_provider(),
            )
            .unwrap()
        };
        let published = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let status = watcher.status();
                    let mut last_generation = 0;
                    loop {
                        let floor = published.load(Ordering::Acquire);
                        let generation = watcher.current().unwrap().generation;
                        assert!(generation >= last_generation, "went back a revision");
                        assert!(generation > floor, "used a superseded revision");
                        last_generation = generation;
                        let current = status.current();
                        assert!(current.applied_revision() <= current.source_revision());
                        if floor == REVISIONS {
                            break;
                        }
                    }
                });
            }
            for revision in 1..=REVISIONS {
                src.notify_update();
                published.store(revision, Ordering::Release);
            }
        });
        let current = watcher.status().current();
        assert_eq!(current.source_revision(), REVISIONS);
        assert_eq!(current.applied_revision(), REVISIONS);
        assert!(current.is_available());
        assert!(current.is_refreshing());
        assert_eq!(watcher.current().unwrap().generation, REVISIONS + 1);
    }

    #[tokio::test]
    async fn unusable_roots_and_domain_removal_never_restore_prior_roots() {
        ensure_provider();
        let src = Arc::new(make_fake_source());
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let mut status = watcher.status();
        let (client, server) = configs_for_watcher(&watcher);
        let peer = MaterialWatcher::spawn_watching(
            Arc::new(make_fake_source()),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        let (peer_client, peer_server) = configs_for_watcher(&peer);
        handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap();
        handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap();
        let td = TrustDomain::new("example.org").unwrap();
        let foreign = TrustDomain::new("foreign.example").unwrap();
        // An empty local bundle (dropped by `X509Source`) still builds material that trusts
        // no peer. No bundle at all, or only an empty foreign bundle, has no usable roots.
        for (bundle, usable) in [
            (Some(spiffe::X509Bundle::new(td.clone())), true),
            (None, false),
            (Some(spiffe::X509Bundle::new(foreign.clone())), false),
        ] {
            {
                let mut material = src.material.lock().unwrap();
                material.2 = X509BundleSet::new();
                if let Some(bundle) = bundle {
                    material.2.add_bundle(bundle);
                }
            }
            src.notify_update();
            status.changed().await.unwrap();
            if usable {
                let current = watcher.current().unwrap();
                assert!(current.roots_by_td.is_empty());
            } else {
                assert!(
                    matches!(watcher.current(),Err(Error::MaterialUnavailable(cause)) if matches!(cause.as_ref(),Error::NoUsableRootStores))
                );
            }
            handshake(Arc::clone(&client), Arc::clone(&peer_server)).unwrap_err();
            handshake(Arc::clone(&peer_client), Arc::clone(&server)).unwrap_err();
        }
        {
            src.material.lock().unwrap().2.add_bundle(make_bundle(td));
        }
        src.notify_update();
        status.changed().await.unwrap();
        handshake(client, peer_server).unwrap();
        handshake(peer_client, server).unwrap();
    }

    #[tokio::test]
    async fn unusable_current_domain_is_removed_while_other_current_trust_remains_ready() {
        ensure_provider();
        let src = Arc::new(make_fake_source());
        let foreign = TrustDomain::new("foreign.example").unwrap();
        src.material
            .lock()
            .unwrap()
            .2
            .add_bundle(make_bundle(foreign.clone()));
        let watcher = MaterialWatcher::spawn_watching(
            Arc::clone(&src),
            TerminalSourcePolicy::RetainFinal,
            crate::crypto::test_provider(),
        )
        .unwrap();
        assert!(watcher
            .current()
            .unwrap()
            .roots_by_td
            .contains_key(&foreign));
        let mut status = watcher.status();
        src.material
            .lock()
            .unwrap()
            .2
            .add_bundle(spiffe::X509Bundle::new(foreign.clone()));
        src.notify_update();
        status.changed().await.unwrap();
        let current = watcher.current().unwrap();
        assert_eq!(current.generation, 2);
        assert!(!current.roots_by_td.contains_key(&foreign));
        assert!(current
            .roots_by_td
            .contains_key(&TrustDomain::new("example.org").unwrap()));
        assert!(status.current().is_available());
    }

    #[test]
    fn a_revision_published_before_the_watcher_terminated_serves_a_stale_acquisition() {
        ensure_provider();
        for policy in [
            TerminalSourcePolicy::RetainFinal,
            TerminalSourcePolicy::FailClosed,
        ] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let src = Arc::new(make_fake_source());
            let watcher = {
                let _entered = runtime.enter();
                MaterialWatcher::spawn_watching(
                    Arc::clone(&src),
                    policy,
                    crate::crypto::test_provider(),
                )
                .unwrap()
            };
            let status = watcher.status();
            // An acquisition loads applied revision 0. Before it observes the source,
            // the source closes at revision 1, and the watcher publishes revision 1
            // and terminates.
            let stale = status.rx.borrow().clone();
            src.notify_update();
            src.close_updates();
            let published = status.publisher.publish(1, src.observe().material);
            assert_eq!(published.unwrap().source_revision, 1);
            status.publisher.terminate();

            let source = src.observe();
            let refreshing = status.publisher.live.load(Ordering::Acquire) && !source.closed;
            let (applied, result) = status.acquire_from(stale, source, refreshing, true);
            assert_eq!(applied.source_revision, 1);
            if policy == TerminalSourcePolicy::RetainFinal {
                assert_eq!(result.unwrap().generation, 2);
            } else {
                assert!(matches!(result, Err(Error::SourceClosed)), "got {result:?}");
            }
        }
    }

    /// Runs `run` on its own thread, so a deadlock fails the test instead of
    /// hanging it, and returns its result with `runtime`.
    fn without_deadlock<T: Send + 'static>(
        runtime: tokio::runtime::Runtime,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> (T, tokio::runtime::Runtime) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(run()).unwrap());
        let Ok(result) = finished.recv_timeout(std::time::Duration::from_secs(10)) else {
            #[expect(
                clippy::mem_forget,
                reason = "dropping the runtime would terminate the watcher, which waits for \
                          the lock the deadlocked thread holds"
            )]
            std::mem::forget(runtime);
            panic!("deadlocked");
        };
        (result, runtime)
    }

    /// Reads the TLS status while loading a key, once the status is set.
    #[derive(Debug)]
    struct StatusReadingKeys {
        status: std::sync::OnceLock<TlsStatus>,
        snapshot: Mutex<Option<TlsStatusSnapshot>>,
    }
    impl rustls::crypto::KeyProvider for StatusReadingKeys {
        fn load_private_key(
            &self,
            key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            if let Some(status) = self.status.get() {
                let snapshot = status.current();
                *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
            }
            crate::crypto::test_provider()
                .key_provider
                .load_private_key(key_der)
        }
    }

    #[test]
    fn a_key_provider_reading_the_status_during_a_conversion_finds_it_pending() {
        static KEYS: StatusReadingKeys = StatusReadingKeys {
            status: std::sync::OnceLock::new(),
            snapshot: Mutex::new(None),
        };
        ensure_provider();
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        // The watcher never runs, so the acquisition below converts revision 1.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let src = Arc::new(make_fake_source());
        let watcher = {
            let _entered = runtime.enter();
            MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                TerminalSourcePolicy::FailClosed,
                provider,
            )
            .unwrap()
        };
        KEYS.status.set(watcher.status()).unwrap();
        src.notify_update();

        let acquiring = watcher.clone();
        let (generation, _runtime) =
            without_deadlock(runtime, move || acquiring.current().map(|m| m.generation));
        assert_eq!(generation.unwrap(), 2);
        let snapshot = KEYS.snapshot.lock().unwrap().take();
        let snapshot = snapshot.expect("the key provider read the status");
        assert!(snapshot.is_refreshing());
        assert!(
            matches!(
                snapshot.error(),
                Some(Error::PendingRevision {
                    source_revision: 1,
                    applied_revision: 0,
                    ..
                })
            ),
            "{snapshot:?}"
        );
        let current = watcher.status().current();
        assert_eq!(current.applied_revision(), 1);
        assert!(current.is_available());
    }

    /// Drops the watcher it holds while loading a key, ending refresh from inside
    /// the conversion.
    #[derive(Debug)]
    struct WatcherDroppingKeys {
        watcher: Mutex<Option<MaterialWatcher>>,
    }
    impl rustls::crypto::KeyProvider for WatcherDroppingKeys {
        fn load_private_key(
            &self,
            key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            let watcher = self
                .watcher
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            drop(watcher);
            crate::crypto::test_provider()
                .key_provider
                .load_private_key(key_der)
        }
    }

    #[test]
    fn terminating_during_a_conversion_publishes_it_then_ends_refresh() {
        static KEYS: WatcherDroppingKeys = WatcherDroppingKeys {
            watcher: Mutex::new(None),
        };
        ensure_provider();
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        // The watcher never runs, so the status read below converts revision 1.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let src = Arc::new(make_fake_source());
        let watcher = {
            let _entered = runtime.enter();
            MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                TerminalSourcePolicy::RetainFinal,
                provider,
            )
            .unwrap()
        };
        let status = watcher.status();
        // The key provider holds the last watcher handle and drops it while
        // converting revision 1.
        *KEYS.watcher.lock().unwrap() = Some(watcher);
        src.notify_update();

        let reading = status.clone();
        let (converted, _runtime) = without_deadlock(runtime, move || reading.current());
        assert_eq!(converted.applied_revision(), 1);
        assert!(converted.is_available());
        let current = status.current();
        assert!(!current.is_refreshing());
        assert_eq!(current.applied_revision(), 1);
        assert!(current.is_available());
        // The conversion closed the channel after publishing.
        status.rx.has_changed().unwrap_err();
        src.notify_update();
        assert!(matches!(
            status.current().error(),
            Some(Error::PendingRevision {
                source_revision: 2,
                applied_revision: 1,
                ..
            })
        ));
    }

    /// Drops the watcher it holds when woken, as a task that owns the last TLS
    /// configuration and ends on a status change does, then reports it.
    struct WatcherDroppingWaker {
        watcher: Mutex<Option<MaterialWatcher>>,
        dropped: std::sync::mpsc::Sender<()>,
    }
    impl std::task::Wake for WatcherDroppingWaker {
        fn wake(self: Arc<Self>) {
            let watcher = self.watcher.lock().unwrap().take();
            if let Some(watcher) = watcher {
                drop(watcher);
                self.dropped.send(()).unwrap();
            }
        }
    }

    /// Polls `future` once with `waker`.
    fn poll_with<F: std::future::Future>(
        future: std::pin::Pin<&mut F>,
        waker: &std::task::Waker,
    ) -> std::task::Poll<F::Output> {
        future.poll(&mut std::task::Context::from_waker(waker))
    }

    /// One worker thread, which runs the watcher task.
    fn driven_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap()
    }

    /// The watcher task never runs on it.
    fn undriven_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    fn spawn_on(
        runtime: &tokio::runtime::Runtime,
        src: &Arc<FakeSource>,
        crypto: Arc<CryptoProvider>,
    ) -> MaterialWatcher {
        let _entered = runtime.enter();
        MaterialWatcher::spawn_watching(Arc::clone(src), TerminalSourcePolicy::FailClosed, crypto)
            .unwrap()
    }

    /// Asserts that `status`, not notified yet, reports revision 1 and the end of
    /// refresh in one notification, then the closed channel.
    fn assert_revision_1_then_closed(runtime: &tokio::runtime::Runtime, mut status: TlsStatus) {
        let mut changed = || {
            runtime
                .block_on(async {
                    tokio::time::timeout(std::time::Duration::from_secs(10), status.changed()).await
                })
                .expect("a notification or the closed channel")
        };
        changed().unwrap();
        let closed = changed();
        assert!(matches!(closed, Err(Error::SourceClosed)), "got {closed:?}");
        let current = status.current();
        assert_eq!(current.applied_revision(), 1);
        assert!(!current.is_refreshing());
    }

    #[test]
    fn a_status_waker_can_drop_the_last_watcher_when_the_watcher_task_publishes() {
        ensure_provider();
        let runtime = driven_runtime();
        let src = Arc::new(make_fake_source());
        let watcher = spawn_on(&runtime, &src, crate::crypto::test_provider());
        let status = watcher.status();
        let mut waiting = status.clone();
        let (dropped, watcher_dropped) = std::sync::mpsc::channel();
        let waker = std::task::Waker::from(Arc::new(WatcherDroppingWaker {
            watcher: Mutex::new(Some(watcher)),
            dropped,
        }));
        let mut changed = Box::pin(waiting.changed());
        assert!(poll_with(changed.as_mut(), &waker).is_pending());

        let ((), runtime) = without_deadlock(runtime, move || {
            src.notify_update();
            watcher_dropped.recv().unwrap();
        });
        assert_revision_1_then_closed(&runtime, status);
    }

    #[test]
    fn a_status_waker_can_drop_the_last_watcher_when_an_acquisition_publishes() {
        ensure_provider();
        // The watcher never runs, so the status read below converts revision 1.
        let runtime = undriven_runtime();
        let src = Arc::new(make_fake_source());
        let watcher = spawn_on(&runtime, &src, crate::crypto::test_provider());
        let status = watcher.status();
        let mut waiting = status.clone();
        let (dropped, watcher_dropped) = std::sync::mpsc::channel();
        let waker = std::task::Waker::from(Arc::new(WatcherDroppingWaker {
            watcher: Mutex::new(Some(watcher)),
            dropped,
        }));
        let mut changed = Box::pin(waiting.changed());
        assert!(poll_with(changed.as_mut(), &waker).is_pending());
        src.notify_update();

        let reading = status.clone();
        let (converted, runtime) = without_deadlock(runtime, move || reading.current());
        watcher_dropped.try_recv().unwrap();
        assert_eq!(converted.applied_revision(), 1);
        assert!(converted.is_available());
        assert_revision_1_then_closed(&runtime, status);
    }

    /// Loads keys that run `on_drop`, once set, when the first of them is dropped.
    struct KeysWithDrop {
        on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl KeysWithDrop {
        const fn new() -> Self {
            Self {
                on_drop: Mutex::new(None),
            }
        }

        fn on_drop(&self, run: impl FnOnce() + Send + 'static) {
            *self.on_drop.lock().unwrap() = Some(Box::new(run));
        }
    }
    impl std::fmt::Debug for KeysWithDrop {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("KeysWithDrop").finish_non_exhaustive()
        }
    }
    #[derive(Debug)]
    struct KeyWithDrop {
        key: Arc<dyn rustls::sign::SigningKey>,
        keys: &'static KeysWithDrop,
    }
    impl Drop for KeyWithDrop {
        fn drop(&mut self) {
            let on_drop = self
                .keys
                .on_drop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(run) = on_drop {
                run();
            }
        }
    }
    impl rustls::sign::SigningKey for KeyWithDrop {
        fn choose_scheme(
            &self,
            offered: &[rustls::SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            self.key.choose_scheme(offered)
        }
        fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
            self.key.public_key()
        }
        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            self.key.algorithm()
        }
    }
    impl rustls::crypto::KeyProvider for &'static KeysWithDrop {
        fn load_private_key(
            &self,
            key_der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            let key = crate::crypto::test_provider()
                .key_provider
                .load_private_key(key_der)?;
            Ok(Arc::new(KeyWithDrop { key, keys: self }))
        }
    }

    #[test]
    fn dropping_a_superseded_key_can_drop_the_last_watcher() {
        static HELD: KeysWithDrop = KeysWithDrop::new();
        static KEYS: &KeysWithDrop = &HELD;
        ensure_provider();
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        let runtime = driven_runtime();
        let src = Arc::new(make_fake_source());
        let watcher = spawn_on(&runtime, &src, provider);
        let status = watcher.status();
        let (dropped, watcher_dropped) = std::sync::mpsc::channel();
        HELD.on_drop(move || {
            drop(watcher);
            let _sent = dropped.send(());
        });

        // The watcher task publishes revision 1 and drops the key of revision 0.
        let ((), runtime) = without_deadlock(runtime, move || {
            src.notify_update();
            watcher_dropped.recv().unwrap();
        });
        assert_revision_1_then_closed(&runtime, status);
    }

    /// Counts its wakeups.
    #[derive(Default)]
    struct CountingWaker {
        wakeups: std::sync::atomic::AtomicUsize,
    }
    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wakeups.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Stores `src`'s current revision as `Publisher::publish` does, and stops before
    /// the notification.
    fn store_without_notifying(status: &TlsStatus, src: &FakeSource) -> Unnotified {
        let source = src.observe();
        let (stored, unnotified) = status
            .publisher
            .store(
                source.revision,
                source.material,
                &mut Diagnostics::default(),
            )
            .unwrap();
        assert_eq!(stored.source_revision, source.revision);
        unnotified.unwrap()
    }

    #[test]
    fn a_termination_between_a_store_and_its_notification_loses_no_wakeup() {
        use std::task::Poll;
        ensure_provider();
        let runtime = undriven_runtime();
        let src = Arc::new(make_fake_source());
        let watcher = spawn_on(&runtime, &src, crate::crypto::test_provider());
        let status = watcher.status();
        let mut waiting = status.clone();
        let counter = Arc::new(CountingWaker::default());
        let waker = std::task::Waker::from(Arc::clone(&counter));
        let mut changed = Box::pin(waiting.changed());
        assert!(poll_with(changed.as_mut(), &waker).is_pending());

        src.notify_update();
        let unnotified = store_without_notifying(&status, &src);
        assert_eq!(counter.wakeups.load(Ordering::SeqCst), 0);
        drop(watcher);

        assert_eq!(counter.wakeups.load(Ordering::SeqCst), 1);
        assert!(matches!(
            poll_with(changed.as_mut(), &waker),
            Poll::Ready(Ok(()))
        ));
        drop(changed);
        let current = status.current();
        assert_eq!(current.applied_revision(), 1);
        assert!(!current.is_refreshing());

        // The late notification wakes the subscriber again, then closes the channel.
        let mut changed = Box::pin(waiting.changed());
        assert!(poll_with(changed.as_mut(), &waker).is_pending());
        unnotified.notify();
        assert_eq!(counter.wakeups.load(Ordering::SeqCst), 2);
        assert!(matches!(
            poll_with(changed.as_mut(), &waker),
            Poll::Ready(Ok(()))
        ));
        drop(changed);
        let mut changed = Box::pin(waiting.changed());
        assert!(matches!(
            poll_with(changed.as_mut(), &waker),
            Poll::Ready(Err(Error::SourceClosed))
        ));
    }

    struct PanickingWaker;
    impl std::task::Wake for PanickingWaker {
        fn wake(self: Arc<Self>) {
            panic!("the waker panics");
        }
    }

    #[test]
    fn a_panicking_waker_closes_the_channel_before_the_superseded_key_drops() {
        static HELD: KeysWithDrop = KeysWithDrop::new();
        static KEYS: &KeysWithDrop = &HELD;
        ensure_provider();
        let provider = Arc::new(CryptoProvider {
            key_provider: &KEYS,
            ..Arc::unwrap_or_clone(crate::crypto::test_provider())
        });
        let runtime = undriven_runtime();
        let src = Arc::new(make_fake_source());
        let watcher = spawn_on(&runtime, &src, provider);
        let status = watcher.status();
        let mut waiting = status.clone();
        src.notify_update();
        let unnotified = store_without_notifying(&status, &src);
        // The termination leaves the last sender to the late notification.
        drop(watcher);
        let mut acknowledged = Box::pin(waiting.changed());
        assert!(matches!(
            poll_with(acknowledged.as_mut(), std::task::Waker::noop()),
            std::task::Poll::Ready(Ok(()))
        ));
        drop(acknowledged);
        let waker = std::task::Waker::from(Arc::new(PanickingWaker));
        let mut changed = Box::pin(waiting.changed());
        assert!(poll_with(changed.as_mut(), &waker).is_pending());
        let (report, closed_at_drop) = std::sync::mpsc::channel();
        HELD.on_drop(move || {
            let _sent = report.send(status.rx.has_changed().is_err());
        });

        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unnotified.notify()))
            .expect_err("the waker panicked");
        assert!(
            closed_at_drop.try_recv().unwrap(),
            "the superseded key dropped while the channel was open"
        );
    }

    #[test]
    fn publications_notified_in_either_order_lose_no_wakeup() {
        use std::task::Poll;
        ensure_provider();
        for newest_first in [false, true] {
            let runtime = undriven_runtime();
            let src = Arc::new(make_fake_source());
            let watcher = spawn_on(&runtime, &src, crate::crypto::test_provider());
            let status = watcher.status();
            let mut waiting = status.clone();
            let counter = Arc::new(CountingWaker::default());
            let waker = std::task::Waker::from(Arc::clone(&counter));

            src.notify_update();
            let first = store_without_notifying(&status, &src);
            src.notify_update();
            let second = store_without_notifying(&status, &src);
            let notifications = if newest_first {
                [second, first]
            } else {
                [first, second]
            };
            for (earlier, unnotified) in notifications.into_iter().enumerate() {
                let mut changed = Box::pin(waiting.changed());
                assert!(poll_with(changed.as_mut(), &waker).is_pending());
                unnotified.notify();
                assert_eq!(counter.wakeups.load(Ordering::SeqCst), earlier + 1);
                assert!(matches!(
                    poll_with(changed.as_mut(), &waker),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(status.rx.borrow().source_revision, 2);
            }
            // The watcher is alive, so the channel stays open.
            let mut changed = Box::pin(waiting.changed());
            assert!(poll_with(changed.as_mut(), &waker).is_pending());
            assert!(status.current().is_available());
        }
    }

    /// Records every event and, at the first one, reads the TLS status on the
    /// emitting thread, as a subscriber that reports it would.
    #[cfg(feature = "tracing")]
    struct StatusReportingSubscriber {
        status: TlsStatus,
        read: AtomicBool,
        snapshot: Mutex<Option<TlsStatusSnapshot>>,
        events: Mutex<Vec<(tracing::Level, String)>>,
    }

    #[cfg(feature = "tracing")]
    impl tracing::Subscriber for StatusReportingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.events
                .lock()
                .unwrap()
                .push((*event.metadata().level(), message.0));
            if !self.read.swap(true, Ordering::SeqCst) {
                let snapshot = self.status.current();
                *self.snapshot.lock().unwrap() = Some(snapshot);
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[cfg(feature = "tracing")]
    #[test]
    fn a_log_subscriber_can_read_the_status_while_a_revision_converts() {
        ensure_provider();
        // The watcher never runs, so the acquisition below converts revision 1.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let src = Arc::new(make_fake_source());
        let watcher = {
            let _entered = runtime.enter();
            MaterialWatcher::spawn_watching(
                Arc::clone(&src),
                TerminalSourcePolicy::FailClosed,
                crate::crypto::test_provider(),
            )
            .unwrap()
        };
        // Revision 1 adds a bundle with no authorities, so its conversion also warns.
        let foreign = TrustDomain::new("foreign.example").unwrap();
        src.material
            .lock()
            .unwrap()
            .2
            .add_bundle(spiffe::X509Bundle::new(foreign));
        src.notify_update();
        let subscriber = Arc::new(StatusReportingSubscriber {
            status: watcher.status(),
            read: AtomicBool::new(false),
            snapshot: Mutex::new(None),
            events: Mutex::new(Vec::new()),
        });

        // With one registered dispatcher, tracing takes the interest of a callsite
        // first hit on another test's thread from that thread's default, which
        // disables it everywhere. With two, each event asks the current thread's.
        let _second_dispatcher =
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

        let acquiring = watcher.clone();
        let reporting = Arc::clone(&subscriber);
        let (generation, _runtime) = without_deadlock(runtime, move || {
            tracing::subscriber::with_default(reporting, || {
                acquiring.current().map(|material| material.generation)
            })
        });
        assert_eq!(generation.unwrap(), 2);

        let snapshot = subscriber.snapshot.lock().unwrap().take();
        let snapshot = snapshot.expect("the conversion logged");
        assert_eq!(snapshot.source_revision(), 1);
        assert_eq!(snapshot.applied_revision(), 1);
        assert!(snapshot.is_available());
        assert_eq!(watcher.status().current().applied_revision(), 1);
        let events = std::mem::take(&mut *subscriber.events.lock().unwrap());
        assert!(
            events.contains(&(
                tracing::Level::WARN,
                "The bundle for trust domain foreign.example has no authorities; its peers \
                 are rejected"
                    .to_owned()
            )),
            "{events:?}"
        );
        assert!(
            events.contains(&(
                tracing::Level::DEBUG,
                "trust domain example.org: loaded 1 bundle authorities as trust anchors, \
                 skipped 0"
                    .to_owned()
            )),
            "{events:?}"
        );
    }

    #[test]
    fn watcher_destruction_before_first_poll_reports_terminal_without_runtime() {
        ensure_provider();
        for policy in [
            TerminalSourcePolicy::RetainFinal,
            TerminalSourcePolicy::FailClosed,
        ] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let watcher = runtime.block_on(async {
                MaterialWatcher::spawn_watching(
                    Arc::new(make_fake_source()),
                    policy,
                    crate::crypto::test_provider(),
                )
                .unwrap()
            });
            drop(runtime);
            assert!(!watcher.status().current().refreshing);
            assert_eq!(
                watcher.current().is_ok(),
                policy == TerminalSourcePolicy::RetainFinal
            );
        }
    }
}
