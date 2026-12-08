use super::builder::{ReconnectConfig, ResourceLimits};
use super::errors::{JwtSourceError, JwtUpdateRejection, MetricsErrorKind};
use super::limits::validate_bundle_set;
use super::metrics::MetricsRecorder;
use super::source::{ApplyUpdateResult, Inner};
use super::types::ClientFactory;
use crate::bundle::jwt::JwtBundleSet;
use crate::observability::error_chain;
use crate::prelude::{debug, info, warn};
use crate::workload_api::client::JwtBundlesUpdateError;
use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::supervisor_common::{
    self, ErrorKey, ErrorTracker, StreamPhase, MAX_CONSECUTIVE_SAME_ERROR,
};
use crate::workload_api::WorkloadApiClient;
use futures::StreamExt as _;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Attempts to create a Workload API client.
///
/// Records metrics and logs errors.
///
/// On error, records `ClientCreation` metric. The caller should call `record_reconnect`
/// for steady-state reconnections (not for initial sync).
pub(super) async fn try_create_client(
    make_client: &ClientFactory,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
    metrics: Option<&dyn MetricsRecorder>,
) -> Result<WorkloadApiClient, WorkloadApiError> {
    match (make_client)().await {
        Ok(c) => {
            // Only log recovery if there were significant consecutive failures (>= 3) of the same type
            if error_tracker.last_error_kind() == Some(ErrorKey::ClientCreation)
                && error_tracker.consecutive_count() >= 3
            {
                debug!(
                    "Client creation recovered after {} consecutive failures",
                    error_tracker.consecutive_count()
                );
            }
            // Only reset tracker if the last error was client creation (actual recovery).
            // Don't reset if tracking stream connection errors (e.g., NoIdentityIssued).
            if error_tracker.last_error_kind() == Some(ErrorKey::ClientCreation) {
                error_tracker.reset();
            }
            Ok(c)
        }
        Err(e) => {
            let error_kind = ErrorKey::ClientCreation;
            let should_warn = error_tracker.record_error(error_kind);

            if should_warn {
                warn!(
                    "Failed to create WorkloadApiClient; retrying: error={}, backoff_ms={}",
                    error_chain(&e),
                    backoff.as_millis()
                );
            } else {
                debug!(
                    "Failed to create WorkloadApiClient (repeated); retrying: error={}, backoff_ms={}, consecutive_failures={}",
                    error_chain(&e),
                    backoff.as_millis(),
                    error_tracker.consecutive_count()
                );
            }

            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::ClientCreation);
            }
            Err(e)
        }
    }
}

/// Attempts to connect to the JWT bundle stream.
///
/// Records metrics and logs errors. Does not modify backoff (caller manages backoff progression).
///
/// On error, records `NoIdentityIssued` for that status and `StreamConnect` otherwise.
/// The caller should call `record_reconnect` for steady-state reconnections (not for
/// initial sync).
pub(super) async fn try_connect_stream(
    client: &WorkloadApiClient,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
    metrics: Option<&dyn MetricsRecorder>,
    phase: StreamPhase,
    supervisor_id: Option<u64>,
    source: Option<&Inner>,
) -> Result<
    impl futures::Stream<Item = Result<JwtBundleSet, JwtBundlesUpdateError>> + Send + 'static + use<>,
    WorkloadApiError,
> {
    match client.stream_jwt_bundle_updates().await {
        Ok(s) => {
            let id_suffix = supervisor_id.map_or_else(String::new, |id| format!(", id={id}"));

            // Only log recovery if the last error was a stream connection failure
            if error_tracker.last_error_kind() == Some(ErrorKey::StreamConnect)
                && error_tracker.consecutive_count() > 0
            {
                info!(
                    "Stream connection recovered after {} consecutive failures (phase={:?}{})",
                    error_tracker.consecutive_count(),
                    phase,
                    id_suffix
                );
            }
            error_tracker.reset();
            info!(
                "Connected to Workload API JWT bundle stream (phase={:?}{})",
                phase, id_suffix
            );
            Ok(s)
        }
        Err(e) => {
            // Publish permission before logging or invoking application metrics callbacks.
            if let Some(source) = source {
                source.withdraw(&e);
            }

            if phase == StreamPhase::InitialSync
                && (e.is_invalid_argument() || e.is_unimplemented())
            {
                warn!(
                    "Initial sync: FetchJWTBundles failed; not retrying: error={}",
                    error_chain(&e)
                );
                if let Some(m) = metrics {
                    m.record_error(MetricsErrorKind::StreamConnect);
                }
                return Err(e);
            }

            // Handle "no identity issued" as a distinct transient state
            if matches!(e, WorkloadApiError::NoIdentityIssued) {
                let error_kind = ErrorKey::NoIdentityIssued;
                let should_warn = error_tracker.record_error(error_kind);

                if should_warn {
                    warn!("No identity issued yet; waiting before retry");
                } else {
                    debug!(
                        "No identity issued yet (repeated); waiting before retry: consecutive_failures={}",
                        error_tracker.consecutive_count()
                    );
                }

                if let Some(m) = metrics {
                    m.record_error(MetricsErrorKind::NoIdentityIssued);
                }
                return Err(e);
            }

            let error_kind = ErrorKey::StreamConnect;
            let should_warn = error_tracker.record_error(error_kind);

            if should_warn {
                warn!(
                    "Failed to connect to Workload API stream; retrying: error={}, backoff_ms={}",
                    error_chain(&e),
                    backoff.as_millis()
                );
            } else {
                debug!(
                    "Failed to connect to Workload API stream (repeated); retrying: error={}, backoff_ms={}, consecutive_failures={}",
                    error_chain(&e),
                    backoff.as_millis(),
                    error_tracker.consecutive_count()
                );
            }

            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::StreamConnect);
            }
            Err(e)
        }
    }
}

pub(super) async fn initial_sync_with_retry(
    make_client: &ClientFactory,
    cancel: &CancellationToken,
    reconnect: ReconnectConfig,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
    last_error: &mut Option<JwtSourceError>,
) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
    let mut backoff = reconnect.min_backoff;
    let mut error_tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);

    loop {
        if cancel.is_cancelled() {
            return Err(JwtSourceError::Closed);
        }

        match try_sync_once(make_client, limits, metrics, backoff, &mut error_tracker).await {
            Ok(v) => return Ok(v),
            Err(e) => {
                // Record InitialSyncFailed as an umbrella metric for any failed attempt.
                // Specific metrics (ClientCreation, StreamConnect, StreamError, StreamEnded,
                // NoIdentityIssued, LimitMaxBundles, LimitMaxBundleJwksBytes) are already
                // recorded in try_sync_once().
                // Detailed logs are also produced by try_create_client/try_connect_stream/stream read,
                // so we avoid duplicate outer logs here to reduce noise.
                if let Some(m) = metrics {
                    m.record_error(MetricsErrorKind::InitialSyncFailed);
                }
                // Unsupported required RPCs fail only during construction. Steady-state
                // retries preserve the existing authorization and availability contract.
                if matches!(e, JwtSourceError::UnsupportedRpc(_)) {
                    return Err(e);
                }
                if let JwtSourceError::Source(inner) = &e {
                    if inner.is_invalid_argument() {
                        warn!(
                            "Initial sync: Workload API rejected the request as invalid \
                             (INVALID_ARGUMENT); not retrying: error={}",
                            error_chain(&e)
                        );
                        return Err(e);
                    }
                }
                let no_identity = matches!(
                    e,
                    JwtSourceError::Source(WorkloadApiError::NoIdentityIssued)
                );
                // Only recoverable errors reach this point. Keep the most recent one for
                // a construction timeout; the previous one is dropped.
                *last_error = Some(e);
                if sleep_or_cancel(cancel, backoff).await {
                    return Err(JwtSourceError::Closed);
                }
                // Choose backoff policy based on error type
                if no_identity {
                    // Use slower backoff for "no identity issued" (expected transient state)
                    backoff = next_backoff_for_no_identity(backoff, reconnect.max_backoff);
                    debug!(
                        "Initial sync: no identity issued, using backoff_ms={}",
                        backoff.as_millis()
                    );
                } else {
                    // Use standard exponential backoff for other errors
                    backoff = next_backoff(backoff, reconnect.max_backoff);
                }
            }
        }
    }
}

async fn try_sync_once(
    make_client: &ClientFactory,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
) -> Result<Arc<JwtBundleSet>, JwtSourceError> {
    // Use shared client creation logic (records ClientCreation metric on failure).
    // Initial sync does not record reconnect metrics (it's not a reconnect).
    let client = match try_create_client(make_client, backoff, error_tracker, metrics).await {
        Ok(c) => c,
        Err(e) => {
            return Err(JwtSourceError::Source(e));
        }
    };

    // Use shared stream connection logic (records StreamConnect metric on failure).
    let mut stream = match try_connect_stream(
        &client,
        backoff,
        error_tracker,
        metrics,
        StreamPhase::InitialSync,
        None,
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return Err(JwtSourceError::initial_rpc_error(e));
        }
    };

    match stream.next().await {
        Some(Ok(bundle_set)) => {
            validate_bundle_set(&bundle_set, limits, metrics).inspect_err(|e| {
                warn!(
                    "Initial JWT bundle set rejected; will retry: error={}",
                    error_chain(&e)
                );
            })?;

            Ok(Arc::new(bundle_set))
        }
        Some(Err(e)) => {
            // An empty bundle value has nothing to drop yet; it fails as direct callers see it.
            let e = WorkloadApiError::from(e);
            // Record StreamError (or NoIdentityIssued) for stream read errors.
            if e.is_invalid_argument() || e.is_unimplemented() {
                warn!(
                    "Initial sync: FetchJWTBundles stream error; not retrying: error={}",
                    error_chain(&e)
                );
            } else {
                warn!(
                    "Initial sync: Workload API stream error; will retry: error={}",
                    error_chain(&e)
                );
            }
            if let Some(m) = metrics {
                m.record_error(stream_error_kind(&e));
            }
            Err(JwtSourceError::initial_rpc_error(e))
        }
        None => {
            // Record StreamEnded for empty stream.
            warn!("Initial sync: Workload API stream ended immediately; will retry");
            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::StreamEnded);
            }
            Err(JwtSourceError::StreamEnded)
        }
    }
}

pub(super) use supervisor_common::{next_backoff, next_backoff_for_no_identity, sleep_or_cancel};

/// Metrics kind for an error read from an open material stream.
const fn stream_error_kind(error: &WorkloadApiError) -> MetricsErrorKind {
    if matches!(error, WorkloadApiError::NoIdentityIssued) {
        MetricsErrorKind::NoIdentityIssued
    } else {
        MetricsErrorKind::StreamError
    }
}

/// Classifies response parser errors from `stream_jwt_bundles` without retaining payload data.
const fn response_rejection(error: &WorkloadApiError) -> Option<JwtUpdateRejection> {
    let reason = match error {
        WorkloadApiError::MissingRequiredField { field } => {
            JwtUpdateRejection::MissingRequiredField { field }
        }
        WorkloadApiError::InvalidResponseField { field } => {
            JwtUpdateRejection::InvalidResponseField { field }
        }
        WorkloadApiError::JwtBundle(_) => JwtUpdateRejection::InvalidBundle,
        WorkloadApiError::SpiffeId(_) => JwtUpdateRejection::InvalidTrustDomain,
        _ => return None,
    };
    Some(reason)
}

/// Result of processing a stream of updates.
pub(super) struct StreamResult {
    /// Whether the cancellation token was triggered.
    cancelled: bool,
    /// Whether at least one valid item was received from the stream.
    had_valid_item: bool,
}

impl Inner {
    pub(super) async fn run_update_supervisor(&self, cancellation_token: CancellationToken) {
        // Generate a unique supervisor ID for diagnostics (detects duplicate supervisors/repeated constructions).
        let supervisor_id = fastrand::u64(..);
        info!("Starting update supervisor: id={}", supervisor_id);

        let mut backoff = self.reconnect().min_backoff;
        let mut error_tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);

        loop {
            if cancellation_token.is_cancelled() {
                debug!("Cancellation signal received; stopping updates");
                return;
            }

            let created = tokio::select! {
                biased;
                () = cancellation_token.cancelled() => return,
                result = try_create_client(
                    self.make_client(),
                    backoff,
                    &mut error_tracker,
                    self.metrics(),
                ) => result,
            };
            let Ok(client) = created else {
                if self
                    .backoff_and_maybe_cancel(&cancellation_token, backoff)
                    .await
                {
                    return;
                }
                backoff = next_backoff(backoff, self.reconnect().max_backoff);
                continue;
            };

            if cancellation_token.is_cancelled() {
                return;
            }
            let connected = tokio::select! {
                biased;
                () = cancellation_token.cancelled() => return,
                result = try_connect_stream(
                    &client,
                    backoff,
                    &mut error_tracker,
                    self.metrics(),
                    StreamPhase::Supervisor,
                    Some(supervisor_id),
                    Some(self),
                ) => result,
            };
            match connected {
                Ok(mut stream) => {
                    let result = self
                        .process_stream_updates(&mut stream, &cancellation_token, supervisor_id)
                        .await;
                    if result.cancelled {
                        return;
                    }

                    // Reset backoff only if the stream delivered valid data before failing.
                    if result.had_valid_item {
                        backoff = self.reconnect().min_backoff;
                    }

                    // Stream ended or errored. Sleep/backoff before retrying.
                    if self
                        .backoff_and_maybe_cancel(&cancellation_token, backoff)
                        .await
                    {
                        return;
                    }
                    if !result.had_valid_item {
                        backoff = next_backoff(backoff, self.reconnect().max_backoff);
                    }
                }
                Err(stream_err) => {
                    // Choose backoff policy based on error type
                    match stream_err {
                        WorkloadApiError::NoIdentityIssued => {
                            // Use slower backoff for "no identity issued" (expected transient state)
                            backoff =
                                next_backoff_for_no_identity(backoff, self.reconnect().max_backoff);
                            debug!(
                                "No identity issued: using backoff_ms={}",
                                backoff.as_millis()
                            );
                        }
                        _ => {
                            // Use standard exponential backoff for other errors
                            backoff = next_backoff(backoff, self.reconnect().max_backoff);
                        }
                    }

                    if self
                        .backoff_and_maybe_cancel(&cancellation_token, backoff)
                        .await
                    {
                        return;
                    }
                }
            }
        }
    }

    async fn backoff_and_maybe_cancel(&self, token: &CancellationToken, backoff: Duration) -> bool {
        if token.is_cancelled() {
            return true;
        }
        if let Some(metrics) = self.metrics() {
            metrics.record_reconnect();
        }
        sleep_or_cancel(token, backoff).await
    }

    /// Processes stream updates until the stream ends, errors, or cancellation is requested.
    pub(super) async fn process_stream_updates<E: Into<JwtBundlesUpdateError>>(
        &self,
        stream: &mut (impl futures::Stream<Item = Result<JwtBundleSet, E>> + Unpin + Send + 'static),
        cancellation_token: &CancellationToken,
        supervisor_id: u64,
    ) -> StreamResult {
        let mut update_rejection_tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);
        let mut had_valid_item = false;

        loop {
            let item = tokio::select! {
                biased;
                () = cancellation_token.cancelled() => {
                    debug!("Cancellation signal received; stopping update loop");
                    return StreamResult { cancelled: true, had_valid_item };
                }
                v = stream.next() => v.map(|item| item.map_err(Into::into)),
            };

            match item {
                Some(Ok(bundle_set)) => {
                    match self.apply_update(Arc::new(bundle_set)) {
                        Ok(ApplyUpdateResult::Applied) => {
                            had_valid_item = true;
                            if update_rejection_tracker.consecutive_count() > 0 {
                                info!(
                                    "Update validation recovered after {} consecutive failures",
                                    update_rejection_tracker.consecutive_count(),
                                );
                                update_rejection_tracker.reset();
                            }
                            info!("JWT bundle set updated");
                        }
                        Ok(ApplyUpdateResult::Unchanged) => {
                            had_valid_item = true;
                            if update_rejection_tracker.consecutive_count() > 0 {
                                debug!(
                                    "Update validation recovered with unchanged JWT bundle set after {} consecutive failures",
                                    update_rejection_tracker.consecutive_count(),
                                );
                                update_rejection_tracker.reset();
                            }
                            debug!("JWT bundle set unchanged; skipping update notification");
                        }
                        Err(e) => {
                            let should_warn =
                                update_rejection_tracker.record_error(ErrorKey::UpdateRejected);

                            if should_warn {
                                warn!("Rejected JWT bundle set update: error={}", error_chain(&e));
                            } else {
                                debug!(
                                    "Rejected JWT bundle set update (repeated): error={}, consecutive_rejections={}",
                                    error_chain(&e),
                                    update_rejection_tracker.consecutive_count()
                                );
                            }
                            // Metrics already recorded by apply_update(); do not double-count.
                        }
                    }
                }
                Some(Err(JwtBundlesUpdateError::EmptyBundles(trust_domains))) => {
                    // An empty bundle map or value is rejected but drops the held bundles it
                    // replaces; the stream stays open, as for other rejected updates. A drop is
                    // always logged: it needs a held bundle first, so it can't repeat without
                    // an accepted update.
                    let dropped = self.reject_empty_bundles(trust_domains.as_deref());
                    let should_warn =
                        update_rejection_tracker.record_error(ErrorKey::UpdateRejected);
                    match (dropped, should_warn) {
                        (true, _) => {
                            warn!(
                                "Rejected JWT bundle update: missing JWTBundlesResponse.bundles; \
                                 dropped the held JWT bundles it replaces"
                            );
                        }
                        (false, true) => {
                            warn!("Rejected JWT bundle update: missing JWTBundlesResponse.bundles");
                        }
                        (false, false) => {}
                    }
                    self.record_error(MetricsErrorKind::UpdateRejected);
                }
                Some(Err(JwtBundlesUpdateError::Other(e))) => {
                    if let Some(reason) = response_rejection(&e) {
                        self.publish_rejection(reason);
                    }
                    self.withdraw(&e);
                    warn!(
                        "Workload API stream error; reconnecting: id={supervisor_id}, error={}",
                        error_chain(&e)
                    );
                    self.record_error(stream_error_kind(&e));
                    return StreamResult {
                        cancelled: false,
                        had_valid_item,
                    };
                }
                None => {
                    warn!("Workload API stream ended; reconnecting: id={supervisor_id}");
                    self.record_error(MetricsErrorKind::StreamEnded);
                    return StreamResult {
                        cancelled: false,
                        had_valid_item,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn invalid_argument_error() -> WorkloadApiError {
        WorkloadApiError::from_status(tonic::Status::invalid_argument("bad request"))
    }

    #[tokio::test]
    async fn initial_sync_fails_fast_on_invalid_argument() {
        // A gRPC INVALID_ARGUMENT response indicates the Workload API rejected the
        // request itself (non-conforming server, metadata-mangling proxy, etc.), so
        // retrying with backoff would just repeat the same rejection. Initial sync must
        // return promptly instead of retrying indefinitely.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let make_client: ClientFactory = Arc::new(move || {
            attempts_clone.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(invalid_argument_error()) })
        });

        let cancel = CancellationToken::new();
        // Deliberately large backoff: if the fast-fail path regresses and the retry loop
        // sleeps before giving up, the outer timeout below will catch it rather than
        // hanging the test suite.
        let reconnect = ReconnectConfig::new(Duration::from_secs(30), Duration::from_secs(60));

        let mut last_error = None;
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            initial_sync_with_retry(
                &make_client,
                &cancel,
                reconnect,
                ResourceLimits::default(),
                None,
                &mut last_error,
            ),
        )
        .await
        .expect("initial sync should fail fast instead of retrying on INVALID_ARGUMENT");
        assert!(
            last_error.is_none(),
            "terminal errors are returned directly and never kept as a timeout cause"
        );

        assert!(
            matches!(
                &result,
                Err(JwtSourceError::Source(e)) if e.is_invalid_argument()
            ),
            "expected an invalid-argument Source error, got: {result:?}"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "must not retry client creation after an INVALID_ARGUMENT response"
        );
    }

    struct ErrorEvents(tokio::sync::mpsc::UnboundedSender<MetricsErrorKind>);

    impl MetricsRecorder for ErrorEvents {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            let _sent = self.0.send(kind);
        }
    }

    /// Builds a source against scripted responses, opening one RPC per added permit.
    async fn gated_source(
        steps: Vec<crate::workload_api::startup_test_support::Step>,
    ) -> (
        crate::JwtSource,
        Arc<tokio::sync::Semaphore>,
        tokio::sync::mpsc::UnboundedReceiver<MetricsErrorKind>,
        crate::workload_api::startup_test_support::Server,
    ) {
        use crate::workload_api::startup_test_support::{server, watchdog};

        let server = server(steps).await;
        let calls = Arc::new(tokio::sync::Semaphore::new(1));
        let factory: ClientFactory = {
            let calls = Arc::clone(&calls);
            let endpoint = server.endpoint.clone();
            Arc::new(move || {
                let calls = Arc::clone(&calls);
                let endpoint = endpoint.clone();
                Box::pin(async move {
                    calls.acquire().await.unwrap().forget();
                    WorkloadApiClient::connect_to(endpoint).await
                })
            })
        };
        let (tx, errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            crate::JwtSource::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        (source, calls, errors, server)
    }

    #[tokio::test]
    async fn empty_bundle_response_drops_bundles_and_is_reported_until_accepted() {
        use crate::jwt_source::JwtUpdateRejection;
        use crate::workload_api::startup_test_support::{watchdog, Step};
        use crate::{BundleSource as _, TrustDomain};
        use tonic::Code::Unavailable;

        // `Step::Malformed` answers with `JWTBundlesResponse { bundles: {} }`, then EOF.
        let (source, calls, mut errors, _server) = gated_source(vec![
            Step::Valid,
            Step::Malformed,
            Step::Malformed,
            Step::ValidThenTrailers(Unavailable),
        ])
        .await;
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let initial = source.state();
        assert_eq!(initial.last_rejection(), None);
        assert_eq!(initial.consecutive_rejections(), 0);
        let held = source.bundle_for_trust_domain(&trust_domain).unwrap();
        assert!(held.is_some());
        let updates = source.updated();
        let rejection = JwtUpdateRejection::MissingRequiredField {
            field: "JWTBundlesResponse.bundles",
        };

        // Workload API §4.4: the empty map must not leave the previous bundles in use.
        for count in [1, 2] {
            calls.add_permits(1);
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::UpdateRejected)
            );
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::StreamEnded)
            );
            let state = source.state();
            assert_eq!(state.last_rejection(), Some(rejection));
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(
                state.revision(),
                1,
                "only the first empty response drops material"
            );
            assert_eq!(updates.last(), 1);
            assert!(state.withdrawal().is_none());
            assert!(state.bundle_set().unwrap().is_empty());
            assert!(!state.is_usable());
            assert_eq!(source.bundle_for_trust_domain(&trust_domain).unwrap(), None);
            assert!(!source.is_healthy());
        }

        calls.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::StreamError)
        );
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.consecutive_rejections(), 0);
        assert_eq!(state.revision(), 2);
        assert_eq!(source.bundle_for_trust_domain(&trust_domain).unwrap(), held);
        assert!(source.is_healthy());
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn malformed_bundle_response_is_reported_and_retains_bundles() {
        use crate::jwt_source::JwtUpdateRejection;
        use crate::workload_api::startup_test_support::{watchdog, Step};

        // The second stream re-delivers the held set, then sends a path-bearing bundle key.
        let (source, calls, mut errors, _server) =
            gated_source(vec![Step::Valid, Step::ValidThenBundleKeyWithPath]).await;
        let initial = source.state().bundle_set().unwrap();
        let updates = source.updated();

        calls.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::StreamError)
        );
        let state = source.state();
        assert_eq!(
            state.last_rejection(),
            Some(JwtUpdateRejection::InvalidResponseField {
                field: "JWTBundlesResponse.bundles",
            })
        );
        assert_eq!(state.consecutive_rejections(), 1);
        assert_eq!(state.revision(), 0);
        assert_eq!(updates.last(), 0);
        assert!(Arc::ptr_eq(&state.bundle_set().unwrap(), &initial));
        assert!(
            source.is_healthy(),
            "a rejection alone does not affect health"
        );
        source.shutdown().await.unwrap();
    }

    /// A JWKS document with one key, `kid`.
    fn jwks(kid: &str) -> Vec<u8> {
        format!(
            r#"{{"keys":[{{"kid":"{kid}","kty":"EC","crv":"P-256","x":"unused","y":"unused"}}]}}"#
        )
        .into_bytes()
    }

    fn jwt_bundles(
        bundles: &[(&str, &[u8])],
    ) -> crate::workload_api::pb::workload::JwtBundlesResponse {
        crate::workload_api::pb::workload::JwtBundlesResponse {
            bundles: bundles
                .iter()
                .map(|&(trust_domain, bundle)| (trust_domain.to_owned(), bundle.to_vec().into()))
                .collect(),
        }
    }

    /// Builds a source against `FetchJWTBundles` streams over loopback TCP. The Nth call
    /// streams `responses[N]` and ends (the last response is repeated once exhausted); each
    /// call after the first waits for a permit.
    async fn source_with_jwt_bundles(
        responses: Vec<crate::workload_api::pb::workload::JwtBundlesResponse>,
    ) -> (
        crate::JwtSource,
        Arc<tokio::sync::Semaphore>,
        tokio::sync::mpsc::UnboundedReceiver<MetricsErrorKind>,
    ) {
        use crate::workload_api::pb::workload::JwtBundlesRequest;
        use crate::workload_api::startup_test_support::watchdog;
        use tonic::codegen::http;

        let calls = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(responses);
        let svc = tower::service_fn(move |req: http::Request<tonic::body::Body>| {
            let calls = Arc::clone(&calls);
            let responses = Arc::clone(&responses);
            async move {
                let handler =
                    tower::service_fn(move |_: tonic::Request<JwtBundlesRequest>| {
                        let call = calls.fetch_add(1, Ordering::SeqCst);
                        let response = responses
                            .get(call)
                            .or_else(|| responses.last())
                            .cloned()
                            .expect("at least one response");
                        async move {
                            Ok::<_, tonic::Status>(tonic::Response::new(futures::stream::iter([
                                Ok::<_, tonic::Status>(response),
                            ])))
                        }
                    });
                let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                Ok::<_, std::convert::Infallible>(grpc.server_streaming(handler, req).await)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(
            tonic::transport::Server::builder()
                .serve_with_incoming(svc, tonic::transport::server::TcpIncoming::from(listener)),
        );

        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let factory: ClientFactory = {
            let permits = Arc::clone(&permits);
            Arc::new(move || {
                let permits = Arc::clone(&permits);
                let endpoint = endpoint.clone();
                Box::pin(async move {
                    permits.acquire().await.unwrap().forget();
                    WorkloadApiClient::connect_to(endpoint).await
                })
            })
        };
        let (tx, errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            crate::JwtSource::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        (source, permits, errors)
    }

    #[tokio::test]
    async fn empty_bundle_value_drops_that_trust_domain_and_rejects_the_rest() {
        use crate::jwt_source::JwtUpdateRejection;
        use crate::workload_api::startup_test_support::watchdog;
        use crate::{BundleSource as _, TrustDomain};

        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.example").unwrap();
        let (source, permits, mut errors) = source_with_jwt_bundles(vec![
            jwt_bundles(&[("example.org", &jwks("a")), ("other.example", &jwks("b"))]),
            // A zero-length value for `example.org`; `other.example` changes.
            jwt_bundles(&[("example.org", b""), ("other.example", &jwks("c"))]),
            jwt_bundles(&[("example.org", b""), ("other.example", &jwks("c"))]),
            jwt_bundles(&[("example.org", &jwks("a")), ("other.example", &jwks("c"))]),
        ])
        .await;
        let held_other = source.bundle_for_trust_domain(&other).unwrap();
        assert!(held_other.is_some());
        let updates = source.updated();
        let rejection = JwtUpdateRejection::MissingRequiredField {
            field: "JWTBundlesResponse.bundles",
        };

        // Workload API §4.4: the empty value must not leave that trust domain's keys in use.
        for count in [1, 2] {
            permits.add_permits(1);
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::UpdateRejected)
            );
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::StreamEnded)
            );
            let state = source.state();
            assert_eq!(state.last_rejection(), Some(rejection));
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(
                state.revision(),
                1,
                "only the first empty value drops material"
            );
            assert_eq!(updates.last(), 1);
            assert_eq!(source.bundle_for_trust_domain(&example).unwrap(), None);
            // The rest of the rejected response is not adopted.
            assert_eq!(source.bundle_for_trust_domain(&other).unwrap(), held_other);
            assert!(state.is_usable(), "other.example keeps its keys");
        }

        // A valid complete response restores the trust domain.
        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::StreamEnded)
        );
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.revision(), 2);
        let restored = source.bundle_for_trust_domain(&example).unwrap().unwrap();
        assert!(restored.find_jwt_authority("a").is_some());
        let other_bundle = source.bundle_for_trust_domain(&other).unwrap().unwrap();
        assert!(other_bundle.find_jwt_authority("c").is_some());
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_values_for_two_held_trust_domains_drop_both() {
        use crate::workload_api::startup_test_support::watchdog;
        use crate::{BundleSource as _, TrustDomain};

        let (source, permits, mut errors) = source_with_jwt_bundles(vec![
            jwt_bundles(&[
                ("example.org", &jwks("a")),
                ("other.example", &jwks("b")),
                ("third.example", &jwks("c")),
            ]),
            jwt_bundles(&[
                ("example.org", b""),
                ("other.example", b""),
                ("third.example", &jwks("c")),
            ]),
        ])
        .await;
        let third = TrustDomain::new("third.example").unwrap();
        let held_third = source.bundle_for_trust_domain(&third).unwrap();

        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::UpdateRejected)
        );
        let state = source.state();
        assert_eq!(state.consecutive_rejections(), 1);
        assert_eq!(state.revision(), 1, "one revision for both drops");
        for dropped in ["example.org", "other.example"] {
            let trust_domain = TrustDomain::new(dropped).unwrap();
            assert_eq!(
                source.bundle_for_trust_domain(&trust_domain).unwrap(),
                None,
                "{dropped}"
            );
        }
        assert_eq!(source.bundle_for_trust_domain(&third).unwrap(), held_third);
        assert!(source.is_healthy(), "third.example keeps its keys");
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_value_for_an_unheld_trust_domain_drops_nothing() {
        use crate::jwt_source::JwtUpdateRejection;
        use crate::workload_api::startup_test_support::watchdog;

        let (source, permits, mut errors) = source_with_jwt_bundles(vec![
            jwt_bundles(&[("example.org", &jwks("a"))]),
            jwt_bundles(&[("example.org", &jwks("a")), ("unheld.example", b"")]),
        ])
        .await;
        let held = source.state().bundle_set().unwrap();

        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::UpdateRejected)
        );
        let state = source.state();
        assert_eq!(
            state.last_rejection(),
            Some(JwtUpdateRejection::MissingRequiredField {
                field: "JWTBundlesResponse.bundles",
            })
        );
        assert_eq!(state.consecutive_rejections(), 1);
        assert_eq!(state.revision(), 0);
        assert_eq!(source.updated().last(), 0);
        assert!(Arc::ptr_eq(&state.bundle_set().unwrap(), &held));
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_value_under_an_unreadable_key_drops_every_trust_domain() {
        use crate::jwt_source::JwtUpdateRejection;
        use crate::workload_api::startup_test_support::watchdog;
        use crate::{BundleSource as _, TrustDomain};

        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.example").unwrap();
        // Keys the accepted path rejects: not a trust domain, and a SPIFFE ID with a path.
        for key in ["Not A Trust Domain", "spiffe://example.org/path"] {
            let (source, permits, mut errors) = source_with_jwt_bundles(vec![
                jwt_bundles(&[("example.org", &jwks("a")), ("other.example", &jwks("b"))]),
                jwt_bundles(&[
                    ("example.org", &jwks("a")),
                    ("other.example", &jwks("b")),
                    (key, b""),
                ]),
            ])
            .await;

            permits.add_permits(1);
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::UpdateRejected),
                "{key}"
            );
            let state = source.state();
            assert_eq!(
                state.last_rejection(),
                Some(JwtUpdateRejection::MissingRequiredField {
                    field: "JWTBundlesResponse.bundles",
                }),
                "{key}"
            );
            assert_eq!(state.consecutive_rejections(), 1, "{key}");
            assert_eq!(state.revision(), 1, "{key}");
            // The value could be for any trust domain, as with an empty map.
            assert_eq!(
                source.bundle_for_trust_domain(&example).unwrap(),
                None,
                "{key}"
            );
            assert_eq!(
                source.bundle_for_trust_domain(&other).unwrap(),
                None,
                "{key}"
            );
            assert!(!state.is_usable(), "{key}");
            source.shutdown().await.unwrap();
        }
    }
}
