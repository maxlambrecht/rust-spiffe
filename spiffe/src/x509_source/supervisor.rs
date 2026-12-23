use super::builder::{ReconnectConfig, ResourceLimits};
use super::errors::{MetricsErrorKind, X509SourceError, X509UpdateRejection};
use super::limits::validate_context;
use super::metrics::MetricsRecorder;
use crate::observability::error_chain;
use crate::prelude::{debug, info, warn};
use crate::workload_api::client::X509ContextUpdateError;
use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::supervisor_common::{
    self, log_initial_connected, log_initial_stream_failure, ClientSetup, EndpointField, ErrorKey,
    ErrorTracker, StreamPhase, SupervisorLog, MAX_CONSECUTIVE_SAME_ERROR,
};
use crate::workload_api::x509_context::X509Context;
use crate::workload_api::WorkloadApiClient;
use crate::x509_source::source::{ApplyUpdateResult, Inner};
use crate::x509_source::types::{ClientFactory, SvidPicker};
use crate::X509Svid;
use futures::StreamExt as _;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Attempts to create a Workload API client.
///
/// Records metrics and logs errors. Does not modify backoff (caller manages backoff progression).
///
/// On error, records `ClientCreation` metric. The caller should call `record_reconnect`
/// for steady-state reconnections (not for initial sync).
pub(super) async fn try_create_client(
    client: ClientSetup<'_, ClientFactory>,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
    metrics: Option<&dyn MetricsRecorder>,
) -> Result<WorkloadApiClient, WorkloadApiError> {
    match (client.make_client)().await {
        Ok(c) => Ok(c),
        Err(e) => {
            if error_tracker.record_error(ErrorKey::ClientCreation) {
                warn!(
                    "Failed to create WorkloadApiClient; retrying: error={}, backoff_ms={}{}, {}",
                    error_chain(&e),
                    backoff.as_millis(),
                    EndpointField(client.endpoint),
                    error_tracker.failures()
                );
            } else {
                debug!(
                    "Failed to create WorkloadApiClient (repeated); retrying: error={}, backoff_ms={}{}, {}",
                    error_chain(&e),
                    backoff.as_millis(),
                    EndpointField(client.endpoint),
                    error_tracker.failures()
                );
            }

            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::ClientCreation);
            }
            Err(e)
        }
    }
}

/// Attempts to connect to the X.509 context stream.
///
/// Records metrics and logs errors. Does not modify backoff (caller manages backoff progression).
/// The caller logs the connection.
///
/// On error, records `NoIdentityIssued` or `PermissionDenied` for those statuses and
/// `StreamConnect` otherwise. The caller should call `record_reconnect` for steady-state
/// reconnections (not for initial sync).
pub(super) async fn try_connect_stream(
    client: &WorkloadApiClient,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
    metrics: Option<&dyn MetricsRecorder>,
    phase: StreamPhase,
    source: Option<&Inner>,
) -> Result<
    impl futures::Stream<Item = Result<X509Context, X509ContextUpdateError>> + Send + 'static + use<>,
    WorkloadApiError,
> {
    let e = match client.stream_x509_context_updates().await {
        Ok(s) => return Ok(s),
        Err(e) => e,
    };
    // Publish permission before logging or invoking application metrics callbacks.
    if let Some(source) = source {
        source.withdraw(&e);
    }

    if phase == StreamPhase::InitialSync && (e.is_invalid_argument() || e.is_unimplemented()) {
        warn!(
            "Initial sync: FetchX509SVID failed; not retrying: error={}",
            error_chain(&e)
        );
        if let Some(m) = metrics {
            m.record_error(MetricsErrorKind::StreamConnect);
        }
        return Err(e);
    }

    let kind = match &e {
        // An expected transient state: the workload may not be registered yet.
        WorkloadApiError::NoIdentityIssued => {
            if error_tracker.record_error(ErrorKey::NoIdentityIssued) {
                warn!(
                    "No identity issued yet; waiting before retry: {}",
                    error_tracker.failures()
                );
            } else {
                debug!(
                    "No identity issued yet (repeated); waiting before retry: {}",
                    error_tracker.failures()
                );
            }
            MetricsErrorKind::NoIdentityIssued
        }
        WorkloadApiError::PermissionDenied(_) => {
            if error_tracker.record_error(ErrorKey::PermissionDenied) {
                warn!(
                    "Workload API denied permission; retrying: backoff_ms={}, {}",
                    backoff.as_millis(),
                    error_tracker.failures()
                );
            } else {
                debug!(
                    "Workload API denied permission (repeated); retrying: backoff_ms={}, {}",
                    backoff.as_millis(),
                    error_tracker.failures()
                );
            }
            MetricsErrorKind::PermissionDenied
        }
        _ => {
            if error_tracker.record_error(ErrorKey::StreamConnect) {
                warn!(
                    "Failed to connect to Workload API stream; retrying: error={}, backoff_ms={}, {}",
                    error_chain(&e),
                    backoff.as_millis(),
                    error_tracker.failures()
                );
            } else {
                debug!(
                    "Failed to connect to Workload API stream (repeated); retrying: error={}, backoff_ms={}, {}",
                    error_chain(&e),
                    backoff.as_millis(),
                    error_tracker.failures()
                );
            }
            MetricsErrorKind::StreamConnect
        }
    };
    if let Some(m) = metrics {
        m.record_error(kind);
    }
    Err(e)
}

pub(super) async fn initial_sync_with_retry(
    client: ClientSetup<'_, ClientFactory>,
    picker: Option<&dyn SvidPicker>,
    cancel: &CancellationToken,
    reconnect: ReconnectConfig,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
    last_error: &mut Option<X509SourceError>,
) -> Result<(Arc<X509Context>, Arc<X509Svid>), X509SourceError> {
    let mut backoff = reconnect.min_backoff;
    let mut error_tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);

    loop {
        if cancel.is_cancelled() {
            return Err(X509SourceError::Closed);
        }

        match try_sync_once(client, picker, limits, metrics, backoff, &mut error_tracker).await {
            Ok(v) => {
                if let Some(recovery) = error_tracker.recover(Instant::now()) {
                    info!("Initial sync succeeded after {recovery}");
                }
                return Ok(v);
            }
            Err(e) => {
                // Record InitialSyncFailed as an umbrella metric for any failed attempt.
                // Specific metrics (ClientCreation, StreamConnect, StreamError, StreamEnded,
                // NoIdentityIssued, PermissionDenied, UpdateRejected, LimitMaxSvids,
                // LimitMaxBundles, LimitMaxBundleDerBytes, NoSuitableSvid) are already recorded
                // in try_sync_once(). Detailed logs are also produced by
                // try_create_client/try_connect_stream/stream read, so we avoid duplicate
                // outer logs here to reduce noise.
                if let Some(m) = metrics {
                    m.record_error(MetricsErrorKind::InitialSyncFailed);
                }
                // Unsupported required RPCs fail only during construction. Steady-state
                // retries preserve the existing authorization and availability contract.
                if matches!(e, X509SourceError::UnsupportedRpc(_)) {
                    return Err(e);
                }
                if let X509SourceError::Source(inner) = &e {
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
                    X509SourceError::Source(WorkloadApiError::NoIdentityIssued)
                );
                // Only recoverable errors reach this point. Keep the most recent one for
                // a construction timeout; the previous one is dropped.
                *last_error = Some(e);
                if sleep_or_cancel(cancel, backoff).await {
                    return Err(X509SourceError::Closed);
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
    client: ClientSetup<'_, ClientFactory>,
    picker: Option<&dyn SvidPicker>,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
    backoff: Duration,
    error_tracker: &mut ErrorTracker,
) -> Result<(Arc<X509Context>, Arc<X509Svid>), X509SourceError> {
    // Use shared client creation logic (records ClientCreation metric on failure).
    // Initial sync does not record reconnect metrics (it's not a reconnect).
    let client = match try_create_client(client, backoff, error_tracker, metrics).await {
        Ok(c) => c,
        Err(e) => {
            // Error already logged and metric recorded by try_create_client.
            return Err(X509SourceError::Source(e));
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
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            // Error already logged and metric recorded by try_connect_stream.
            return Err(X509SourceError::initial_rpc_error(e));
        }
    };
    log_initial_connected(error_tracker, "X509 context");

    // Failures of the first message go through the same tracker as connection failures:
    // three warnings, then debug, with a warning every five minutes.
    match stream.next().await {
        Some(Ok(ctx)) => {
            let warn = error_tracker.would_warn(ErrorKey::UpdateRejected);
            let selected_svid =
                validate_context(&ctx, picker, limits, metrics, warn).inspect_err(|e| {
                    if error_tracker.record_error(ErrorKey::UpdateRejected) {
                        warn!(
                            "Initial X509 context rejected; will retry: error={}, {}",
                            error_chain(&e),
                            error_tracker.failures()
                        );
                    } else {
                        debug!(
                            "Initial X509 context rejected (repeated); will retry: error={}, {}",
                            error_chain(&e),
                            error_tracker.failures()
                        );
                    }
                })?;

            Ok((Arc::new(ctx), selected_svid))
        }
        Some(Err(e)) => {
            // Initial sync retries any rejected response, so it needs only the client error.
            let e = WorkloadApiError::from(e);
            if e.is_invalid_argument() || e.is_unimplemented() {
                warn!(
                    "Initial sync: FetchX509SVID stream error; not retrying: error={}",
                    error_chain(&e)
                );
            } else {
                log_initial_stream_failure(
                    error_tracker,
                    Some((&e, response_rejection(&e).is_some())),
                );
            }
            if let Some(m) = metrics {
                m.record_error(stream_error_kind(&e));
            }
            Err(X509SourceError::initial_rpc_error(e))
        }
        None => {
            log_initial_stream_failure(error_tracker, None);
            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::StreamEnded);
            }
            Err(X509SourceError::StreamEnded)
        }
    }
}

pub(super) use supervisor_common::{next_backoff, next_backoff_for_no_identity, sleep_or_cancel};

/// Metrics kind for an error read from an open material stream: one kind per event.
///
/// A response the client could not parse is a rejected update, and a withdrawal has its own
/// kind; anything else is a stream error.
const fn stream_error_kind(error: &WorkloadApiError) -> MetricsErrorKind {
    if response_rejection(error).is_some() {
        return MetricsErrorKind::UpdateRejected;
    }
    match error {
        WorkloadApiError::NoIdentityIssued => MetricsErrorKind::NoIdentityIssued,
        WorkloadApiError::PermissionDenied(_) => MetricsErrorKind::PermissionDenied,
        _ => MetricsErrorKind::StreamError,
    }
}

/// Classifies response parser errors from `stream_x509_contexts` without retaining payload data.
const fn response_rejection(error: &WorkloadApiError) -> Option<X509UpdateRejection> {
    let reason = match error {
        WorkloadApiError::MissingRequiredField { field } => {
            X509UpdateRejection::MissingRequiredField { field }
        }
        WorkloadApiError::InvalidResponseField { field } => {
            X509UpdateRejection::InvalidResponseField { field }
        }
        WorkloadApiError::X509Svid(_) => X509UpdateRejection::InvalidSvid,
        WorkloadApiError::X509Bundle(_) => X509UpdateRejection::InvalidBundle,
        WorkloadApiError::SpiffeId(_) => X509UpdateRejection::InvalidTrustDomain,
        _ => return None,
    };
    Some(reason)
}

/// What the X.509 stream carries, in log lines.
const MATERIAL: &str = "X509 context";

/// Result of processing a stream of updates.
struct StreamResult {
    /// Whether the cancellation token was triggered.
    cancelled: bool,
    /// Whether the stream became stable: it delivered an applied update, or stayed open for
    /// the stability window (`max_backoff`).
    stable: bool,
}

impl Inner {
    pub(super) async fn run_update_supervisor(&self, cancellation_token: CancellationToken) {
        let supervisor_id = fastrand::u64(..);
        info!("Starting update supervisor: id={}", supervisor_id);

        let mut backoff = self.reconnect().min_backoff;
        let mut log = SupervisorLog::new(supervisor_id);

        loop {
            if cancellation_token.is_cancelled() {
                debug!("Cancellation signal received; stopping updates");
                return;
            }

            let created = tokio::select! {
                biased;
                () = cancellation_token.cancelled() => return,
                result = try_create_client(
                    self.client_setup(),
                    backoff,
                    &mut log.failures,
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
                    &mut log.failures,
                    self.metrics(),
                    StreamPhase::Supervisor,
                    Some(self),
                ) => result,
            };
            match connected {
                Ok(mut stream) => {
                    log.connected(MATERIAL);
                    let result = self
                        .process_stream(&mut stream, &cancellation_token, &mut log)
                        .await;
                    if result.cancelled {
                        return;
                    }

                    // Reset backoff only after a stable stream. A stream that re-delivers the
                    // held material and then fails keeps backing off.
                    log.stream_closed(result.stable);
                    if result.stable {
                        backoff = self.reconnect().min_backoff;
                    }

                    // Stream ended or errored. Sleep/backoff before retrying.
                    if self
                        .backoff_and_maybe_cancel(&cancellation_token, backoff)
                        .await
                    {
                        return;
                    }
                    if !result.stable {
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
        // Single place where we record reconnect for steady-state reconnect loops.
        if let Some(metrics) = self.metrics() {
            metrics.record_reconnect();
        }
        sleep_or_cancel(token, backoff).await
    }

    /// Processes one stream with fresh log state, as the supervisor's first stream would.
    #[cfg(test)]
    async fn process_stream_updates<E: Into<X509ContextUpdateError>>(
        &self,
        stream: &mut (impl futures::Stream<Item = Result<X509Context, E>> + Unpin + Send + 'static),
        cancellation_token: &CancellationToken,
        supervisor_id: u64,
    ) -> StreamResult {
        self.process_stream(
            stream,
            cancellation_token,
            &mut SupervisorLog::new(supervisor_id),
        )
        .await
    }

    /// Processes stream updates until the stream ends, errors, or cancellation is requested.
    ///
    /// The stream becomes stable when it applies an update or stays open for `max_backoff`;
    /// that ends the current outage in `log`.
    ///
    /// Tests may feed client errors directly; an `X509SVID.bundle`, `X509SVID.x509_svid` or
    /// `X509SVID.x509_svid_key` field error then names no trust domain or identity, so it
    /// targets every held SVID or its bundle.
    async fn process_stream<E: Into<X509ContextUpdateError>>(
        &self,
        stream: &mut (impl futures::Stream<Item = Result<X509Context, E>> + Unpin + Send + 'static),
        cancellation_token: &CancellationToken,
        log: &mut SupervisorLog,
    ) -> StreamResult {
        let opened_at = Instant::now();
        let stable_timer = tokio::time::sleep(self.reconnect().max_backoff);
        tokio::pin!(stable_timer);
        let mut stable = false;

        loop {
            let item = tokio::select! {
                biased;
                () = cancellation_token.cancelled() => {
                    debug!("Cancellation signal received; stopping update loop");
                    return StreamResult { cancelled: true, stable };
                }
                () = &mut stable_timer, if !stable => {
                    stable = true;
                    log.stream_stable(opened_at);
                    continue;
                }
                v = stream.next() => v,
            };

            match item.map(|item| item.map_err(Into::into)) {
                Some(Ok(ctx)) => match self.apply_update(Arc::new(ctx)) {
                    // The source has closed; the loop ends at its next iteration.
                    Ok(ApplyUpdateResult::Discarded) => {}
                    Ok(result) => {
                        let applied = result == ApplyUpdateResult::Applied;
                        log.update_accepted(MATERIAL, applied);
                        if applied && !stable {
                            stable = true;
                            log.stream_stable(opened_at);
                        }
                    }
                    // Metrics already recorded by apply_update(); do not double-count.
                    Err(e) => log.update_rejected(MATERIAL, &e),
                },
                Some(Err(X509ContextUpdateError::EmptyValue(targets))) => {
                    // An empty SVID bundle, certificate or key is rejected but drops the held
                    // material it replaces; the stream stays open, as for `JwtSource`'s empty
                    // bundle map.
                    let drops = self.reject_empty_values(&targets);
                    let drop_note = match (drops.svids(), drops.bundles()) {
                        (true, true) => "dropped the held SVIDs and bundles it replaces",
                        (true, false) => "dropped the held SVIDs it replaces",
                        _ => "dropped the held bundles of the trust domains it was for",
                    };
                    log.empty_value_rejected(MATERIAL, targets.field(), drops.any(), drop_note);
                    self.record_error(MetricsErrorKind::UpdateRejected);
                }
                Some(Err(X509ContextUpdateError::Other(e))) => {
                    let rejection = response_rejection(&e);
                    if let Some(reason) = rejection {
                        self.publish_rejection(reason);
                    }
                    self.withdraw(&e);
                    log.stream_failed(&e, rejection.is_some());
                    self.record_error(stream_error_kind(&e));
                    return StreamResult {
                        cancelled: false,
                        stable,
                    };
                }
                None => {
                    log.stream_ended();
                    self.record_error(MetricsErrorKind::StreamEnded);
                    return StreamResult {
                        cancelled: false,
                        stable,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload_api::pb::workload::{X509svid, X509svidRequest, X509svidResponse};
    use crate::workload_api::startup_test_support::{server, watchdog, Step};
    use crate::{TrustDomain, X509Bundle, X509BundleSet, X509Source};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tonic::codegen::http;

    #[derive(Default)]
    struct RecordedErrors(std::sync::Mutex<Vec<MetricsErrorKind>>);
    impl RecordedErrors {
        fn take(&self) -> Vec<MetricsErrorKind> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }
    impl MetricsRecorder for RecordedErrors {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            self.0.lock().unwrap().push(kind);
        }
    }

    struct ErrorEvents(tokio::sync::mpsc::UnboundedSender<MetricsErrorKind>);

    impl MetricsRecorder for ErrorEvents {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            let _sent = self.0.send(kind);
        }
    }

    fn invalid_argument_error() -> WorkloadApiError {
        WorkloadApiError::from_status(tonic::Status::invalid_argument("bad request"))
    }

    fn context_with_bundle(authority: &[u8]) -> Arc<X509Context> {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        let svid = Arc::new(X509Svid::parse_from_der(cert, key).unwrap());
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let bundle = X509Bundle::from_x509_authorities(trust_domain, &[authority]).unwrap();
        let mut bundle_set = X509BundleSet::new();
        bundle_set.add_bundle(bundle);
        Arc::new(X509Context::new([svid], Arc::new(bundle_set)))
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
                ClientSetup {
                    make_client: &make_client,
                    endpoint: None,
                },
                None,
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
                Err(X509SourceError::Source(e)) if e.is_invalid_argument()
            ),
            "expected an invalid-argument Source error, got: {result:?}"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "must not retry client creation after an INVALID_ARGUMENT response"
        );
    }

    fn x509_svid_response(bundle: &[u8]) -> X509svidResponse {
        let cert = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let key = include_bytes!("../../tests/testdata/svid/x509/1-key.der");
        X509svidResponse {
            svids: vec![X509svid {
                spiffe_id: "spiffe://example.org/service".into(),
                x509_svid: cert.to_vec().into(),
                x509_svid_key: key.to_vec().into(),
                bundle: bundle.to_vec().into(),
                hint: String::new(),
            }],
            ..X509svidResponse::default()
        }
    }

    /// Serves `FetchX509SVID` over loopback TCP. The Nth call streams `responses[N]`
    /// (the last response is repeated once exhausted). Returns the endpoint and call count.
    async fn spawn_fetch_x509_svid_server(
        responses: Vec<X509svidResponse>,
    ) -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let responses = Arc::new(responses);

        let svc = tower::service_fn(move |req: http::Request<tonic::body::Body>| {
            let calls = Arc::clone(&calls_clone);
            let responses = Arc::clone(&responses);
            async move {
                let handler =
                    tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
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
        let addr = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .serve_with_incoming(svc, tonic::transport::server::TcpIncoming::from(listener)),
        );

        (format!("tcp://{addr}"), calls)
    }

    #[tokio::test]
    async fn initial_sync_retries_malformed_response_until_valid() {
        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let (endpoint, calls) = spawn_fetch_x509_svid_server(vec![
            x509_svid_response(&[]),
            x509_svid_response(authority),
        ])
        .await;
        let make_client: ClientFactory = Arc::new(move || {
            let endpoint = endpoint.clone();
            Box::pin(async move { WorkloadApiClient::connect_to(endpoint).await })
        });
        let cancel = CancellationToken::new();
        let reconnect = ReconnectConfig::new(Duration::from_millis(10), Duration::from_millis(10));

        let (ctx, _) = tokio::time::timeout(
            Duration::from_secs(5),
            initial_sync_with_retry(
                ClientSetup {
                    make_client: &make_client,
                    endpoint: None,
                },
                None,
                &cancel,
                reconnect,
                ResourceLimits::default(),
                None,
                &mut None,
            ),
        )
        .await
        .expect("initial sync should reconnect after a malformed response")
        .expect("initial sync should accept the subsequent valid response");

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let bundle = ctx
            .bundle_set()
            .get(&TrustDomain::new("example.org").unwrap())
            .expect("local bundle from the valid response");
        let authorities: Vec<&[u8]> = bundle.authorities().iter().map(AsRef::as_ref).collect();
        assert_eq!(authorities, [authority.as_slice()]);
    }

    #[tokio::test]
    async fn rejected_updates_are_visible_until_an_accepted_update() {
        use crate::x509_source::X509UpdateRejection;
        use tokio::sync::Semaphore;
        use tonic::Code::Unavailable;

        let server = server(vec![
            Step::Valid,
            Step::Malformed,
            Step::Trailers(Unavailable),
            Step::Malformed,
            Step::ValidThenTrailers(Unavailable),
        ])
        .await;
        let calls = Arc::new(Semaphore::new(1));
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
        let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();

        let initial = source.state();
        assert_eq!(initial.last_rejection(), None);
        assert_eq!(initial.consecutive_rejections(), 0);
        let initial_ctx = initial.context().unwrap();
        let initial_svid = initial.svid().unwrap();
        let updates = source.updated();
        let rejection = X509UpdateRejection::MissingRequiredField {
            field: "X509SVIDResponse.svids",
        };

        // Allow one RPC at a time. One kind is recorded after each response is processed:
        // a response the client cannot parse is a rejection, not a stream error.
        for (reason, count, kind) in [
            (Some(rejection), 1, MetricsErrorKind::UpdateRejected),
            (Some(rejection), 1, MetricsErrorKind::StreamError),
            (Some(rejection), 2, MetricsErrorKind::UpdateRejected),
            (None, 0, MetricsErrorKind::StreamError),
        ] {
            calls.add_permits(1);
            assert_eq!(watchdog(errors.recv()).await, Some(kind));
            let state = source.state();
            assert_eq!(state.last_rejection(), reason);
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(state.revision(), initial.revision());
            assert_eq!(updates.last(), 0);
            assert!(state.withdrawal().is_none());
            assert!(Arc::ptr_eq(&state.context().unwrap(), &initial_ctx));
            assert!(Arc::ptr_eq(&state.svid().unwrap(), &initial_svid));
        }
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn update_with_an_svid_whose_key_does_not_match_is_rejected() {
        use crate::x509_source::X509UpdateRejection;
        use tokio::sync::Semaphore;

        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let mut mismatched = x509_svid_response(authority);
        for svid in &mut mismatched.svids {
            svid.x509_svid_key =
                include_bytes!("../../tests/testdata/svid/x509/svid-with-dns-key.der")
                    .to_vec()
                    .into();
        }
        let (endpoint, _calls) =
            spawn_fetch_x509_svid_server(vec![x509_svid_response(authority), mismatched]).await;
        let permits = Arc::new(Semaphore::new(1));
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
        let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        let initial = source.state();
        let held_ctx = initial.context().unwrap();
        let held_svid = initial.svid().unwrap();
        let updates = source.updated();

        for count in [1, 2] {
            permits.add_permits(1);
            assert_eq!(
                watchdog(errors.recv()).await,
                Some(MetricsErrorKind::UpdateRejected)
            );
            let state = source.state();
            assert_eq!(
                state.last_rejection(),
                Some(X509UpdateRejection::InvalidSvid)
            );
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(state.revision(), initial.revision());
            assert_eq!(updates.last(), 0);
            assert!(state.withdrawal().is_none());
            assert!(Arc::ptr_eq(&state.context().unwrap(), &held_ctx));
            assert!(Arc::ptr_eq(&state.svid().unwrap(), &held_svid));
        }
        source.shutdown().await.unwrap();
    }

    /// Starts a source on a valid response, then serves `rejected` on every later call, and
    /// checks that each one is recorded as a rejected update with `reason`, not a stream
    /// error, and leaves the held material in place.
    async fn assert_update_rejected(rejected: X509svidResponse, reason: X509UpdateRejection) {
        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let mut stepped = Stepped::start(vec![x509_svid_response(authority), rejected], None).await;
        let initial = stepped.source.state();
        let held_ctx = initial.context().unwrap();
        let held_svid = initial.svid().unwrap();
        let updates = stepped.source.updated();

        for count in [1, 2] {
            stepped.permits.add_permits(1);
            assert_eq!(
                watchdog(stepped.errors.recv()).await,
                Some(MetricsErrorKind::UpdateRejected)
            );
            let state = stepped.source.state();
            assert_eq!(state.last_rejection(), Some(reason));
            assert_eq!(state.consecutive_rejections(), count);
            assert_eq!(state.revision(), initial.revision());
            assert_eq!(updates.last(), 0);
            assert!(state.withdrawal().is_none());
            assert!(Arc::ptr_eq(&state.context().unwrap(), &held_ctx));
            assert!(Arc::ptr_eq(&state.svid().unwrap(), &held_svid));
        }
        stepped.source.shutdown().await.unwrap();
    }

    /// A valid response with one federated bundle, `value`, under `key`.
    fn with_federated_bundle(key: &str, value: &[u8]) -> X509svidResponse {
        let mut response =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        response
            .federated_bundles
            .insert(key.into(), value.to_vec().into());
        response
    }

    #[tokio::test]
    async fn update_with_a_federated_bundle_key_with_a_path_is_rejected() {
        let federated_authority = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        assert_update_rejected(
            with_federated_bundle("spiffe://federated.example.org/path", federated_authority),
            X509UpdateRejection::InvalidResponseField {
                field: "X509SVIDResponse.federated_bundles",
            },
        )
        .await;
    }

    #[tokio::test]
    async fn update_with_a_bundle_that_is_not_der_is_rejected() {
        assert_update_rejected(
            with_federated_bundle("federated.example.org", b"not DER"),
            X509UpdateRejection::InvalidBundle,
        )
        .await;
    }

    #[tokio::test]
    async fn update_with_a_bundle_key_that_is_not_a_trust_domain_is_rejected() {
        let federated_authority = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        assert_update_rejected(
            with_federated_bundle("federated example.org", federated_authority),
            X509UpdateRejection::InvalidTrustDomain,
        )
        .await;
    }

    #[tokio::test]
    async fn empty_local_bundle_response_drops_local_trust_until_accepted() {
        use crate::x509_source::X509UpdateRejection;
        use crate::BundleSource as _;
        use tokio::sync::Semaphore;

        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let federated_authority = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        let local = TrustDomain::new("example.org").unwrap();
        let federated = TrustDomain::new("federated.example.org").unwrap();
        let with_federation = |bundle: &[u8]| {
            let mut response = x509_svid_response(bundle);
            response
                .federated_bundles
                .insert(federated.to_string(), federated_authority.to_vec().into());
            response
        };
        let (endpoint, _calls) = spawn_fetch_x509_svid_server(vec![
            with_federation(authority),
            with_federation(&[]),
            with_federation(&[]),
            with_federation(authority),
        ])
        .await;
        let permits = Arc::new(Semaphore::new(1));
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
        let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        let initial = source.state();
        let held_svid = initial.svid().unwrap();
        let held_federated = source.bundle_for_trust_domain(&federated).unwrap();
        assert!(held_federated.is_some());
        let updates = source.updated();
        let rejection = X509UpdateRejection::MissingRequiredField {
            field: "X509SVID.bundle",
        };

        // Workload API §4.4: the empty value must not leave the previous local bundle in use.
        // The mock agent sends one response per call, then ends the stream.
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
                "only the first empty bundle drops material"
            );
            assert_eq!(updates.last(), 1);
            assert!(state.withdrawal().is_none());
            let bundle = source
                .bundle_for_trust_domain(&local)
                .unwrap()
                .expect("an empty bundle stays for the local trust domain");
            assert_eq!(bundle.authorities(), []);
            // The rejected response is not adopted: identity and federation are kept.
            assert!(Arc::ptr_eq(&state.svid().unwrap(), &held_svid));
            assert_eq!(
                source.bundle_for_trust_domain(&federated).unwrap(),
                held_federated
            );
            assert!(!source.is_healthy());
        }

        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::StreamEnded)
        );
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.consecutive_rejections(), 0);
        assert_eq!(state.revision(), 2);
        let bundle = source.bundle_for_trust_domain(&local).unwrap().unwrap();
        let authorities: Vec<&[u8]> = bundle.authorities().iter().map(AsRef::as_ref).collect();
        assert_eq!(authorities, [authority.as_slice()]);
        assert!(source.is_healthy());
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_on_a_federated_trust_domain_svid_drops_that_trust_domain() {
        use crate::BundleSource as _;
        use tokio::sync::Semaphore;

        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let federated_authority = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        let local = TrustDomain::new("example.org").unwrap();
        let federated = TrustDomain::new("other.org").unwrap();
        let mut initial = x509_svid_response(authority);
        initial
            .federated_bundles
            .insert(federated.to_string(), federated_authority.to_vec().into());
        // A second SVID in the federated trust domain arrives with an empty bundle, and the
        // response carries no `federated_bundles`.
        let mut rejected = x509_svid_response(authority);
        let mut federated_svid = rejected.svids.first().unwrap().clone();
        federated_svid.spiffe_id = "spiffe://other.org/peer".into();
        federated_svid.x509_svid = leaf_fixture("leaf-other").into();
        federated_svid.bundle = Vec::new().into();
        rejected.svids.push(federated_svid);
        let (endpoint, _calls) = spawn_fetch_x509_svid_server(vec![initial, rejected]).await;
        let permits = Arc::new(Semaphore::new(1));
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
        let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        let held_local = source.bundle_for_trust_domain(&local).unwrap();

        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::UpdateRejected)
        );
        let state = source.state();
        assert_eq!(state.revision(), 1);
        let bundle = source.bundle_for_trust_domain(&federated).unwrap().unwrap();
        assert_eq!(
            bundle.authorities(),
            [],
            "the empty value replaces the old one"
        );
        assert_eq!(source.bundle_for_trust_domain(&local).unwrap(), held_local);
        assert!(
            source.is_healthy(),
            "the selected SVID's trust domain is intact"
        );
        source.shutdown().await.unwrap();
    }

    /// A source fed by a mock agent that answers each `FetchX509SVID` call with the next
    /// response and then ends the stream. Each [`Stepped::next`] lets one more call through.
    struct Stepped {
        source: X509Source,
        permits: Arc<tokio::sync::Semaphore>,
        errors: tokio::sync::mpsc::UnboundedReceiver<MetricsErrorKind>,
    }

    impl Stepped {
        /// Starts a source on `responses`, the first of which is its initial sync.
        async fn start(
            responses: Vec<X509svidResponse>,
            picker: Option<Box<dyn SvidPicker>>,
        ) -> Self {
            Self::start_with_limits(responses, picker, ResourceLimits::default()).await
        }

        /// Like [`Self::start`], with `limits` in place of the default resource limits.
        async fn start_with_limits(
            responses: Vec<X509svidResponse>,
            picker: Option<Box<dyn SvidPicker>>,
            limits: ResourceLimits,
        ) -> Self {
            let (endpoint, _calls) = spawn_fetch_x509_svid_server(responses).await;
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
            let mut builder = X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .resource_limits(limits)
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10));
            if let Some(picker) = picker {
                builder = builder.picker(picker);
            }
            let source = watchdog(builder.build()).await.unwrap();
            Self {
                source,
                permits,
                errors,
            }
        }

        /// Serves the next response and returns the error kinds recorded until its stream
        /// ended.
        async fn next(&mut self) -> Vec<MetricsErrorKind> {
            self.permits.add_permits(1);
            self.next_ended().await
        }

        /// Returns the error kinds recorded until the stream of a served response ended.
        async fn next_ended(&mut self) -> Vec<MetricsErrorKind> {
            let mut kinds = Vec::new();
            while kinds.last() != Some(&MetricsErrorKind::StreamEnded) {
                kinds.push(watchdog(self.errors.recv()).await.unwrap());
            }
            kinds
        }
    }

    /// The SPIFFE IDs of the SVIDs `source` holds, in order.
    fn held_svids(source: &X509Source) -> Vec<String> {
        source
            .state()
            .context()
            .unwrap()
            .svids()
            .iter()
            .map(|svid| svid.spiffe_id().to_string())
            .collect()
    }

    /// `example.org/service` (bundle `[cert1]`, the default) and `other.org/peer` (bundle
    /// `[cert2]`).
    fn two_identities() -> X509svidResponse {
        let mut response =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let (leaf, key) = generated_svid("spiffe://other.org/peer");
        response.svids.push(X509svid {
            spiffe_id: "spiffe://other.org/peer".into(),
            x509_svid: leaf.into(),
            x509_svid_key: key.into(),
            bundle: include_bytes!("../../tests/testdata/bundle/x509/cert2.der")
                .to_vec()
                .into(),
            hint: String::new(),
        });
        response
    }

    /// `response` with only the entry for `spiffe_id`, whose `field` is emptied.
    fn emptied(response: &X509svidResponse, spiffe_id: &str, field: &str) -> X509svidResponse {
        let mut entry = response
            .svids
            .iter()
            .find(|entry| entry.spiffe_id == spiffe_id)
            .unwrap()
            .clone();
        match field {
            "key" => entry.x509_svid_key = Vec::new().into(),
            "certificate" => entry.x509_svid = Vec::new().into(),
            "bundle" => entry.bundle = Vec::new().into(),
            _ => panic!("unknown field {field}"),
        }
        X509svidResponse {
            svids: vec![entry],
            ..response.clone()
        }
    }

    const SERVICE: &str = "spiffe://example.org/service";
    const NONE: [&str; 0] = [];
    const PEER: &str = "spiffe://other.org/peer";

    #[tokio::test]
    async fn empty_key_or_certificate_drops_the_selected_svid_until_a_valid_response() {
        // Workload API section 4.4: the empty value must not leave the previous SVID in use.
        for (field, rejected_field) in [
            ("key", "X509SVID.x509_svid_key"),
            ("certificate", "X509SVID.x509_svid"),
        ] {
            let initial =
                x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
            let rejected = emptied(&initial, SERVICE, field);
            let mut stepped = Stepped::start(vec![initial, rejected.clone(), rejected], None).await;
            let updates = stepped.source.updated();
            let logs = crate::observability::capture::start();

            assert_eq!(
                stepped.next().await,
                [
                    MetricsErrorKind::UpdateRejected,
                    MetricsErrorKind::StreamEnded
                ],
                "{field}: one kind for the rejection, and the stream stays open until its end"
            );
            let state = stepped.source.state();
            assert_eq!(
                state.last_rejection(),
                Some(X509UpdateRejection::MissingRequiredField {
                    field: rejected_field
                }),
                "{field}"
            );
            assert_eq!(state.consecutive_rejections(), 1, "{field}");
            assert_eq!((state.revision(), updates.last()), (1, 1), "{field}");
            assert!(state.withdrawal().is_none(), "{field}");
            assert!(
                matches!(stepped.source.svid(), Err(X509SourceError::NoSuitableSvid)),
                "{field}"
            );
            assert_eq!(held_svids(&stepped.source), NONE, "{field}");
            assert!(!stepped.source.is_healthy(), "{field}");
            // The rejected response is not adopted: the held bundle stays.
            assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
            let warned = logs.lines(
                crate::observability::capture::Level::Warn,
                &format!("missing {rejected_field}"),
            );
            assert_eq!(warned.len(), 1, "{field}: {:?}", logs.all(""));

            // A repeat finds nothing left to drop.
            stepped.next().await;
            let state = stepped.source.state();
            assert_eq!((state.revision(), state.consecutive_rejections()), (1, 2));

            stepped.source.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn valid_response_after_a_dropped_svid_restores_it() {
        let initial =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let rejected = emptied(&initial, SERVICE, "key");
        let mut stepped = Stepped::start(vec![initial.clone(), rejected, initial], None).await;
        stepped.next().await;
        stepped.source.svid().unwrap_err();

        assert_eq!(stepped.next().await, [MetricsErrorKind::StreamEnded]);
        let state = stepped.source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!(state.consecutive_rejections(), 0);
        assert_eq!(state.revision(), 2);
        assert_eq!(
            stepped.source.svid().unwrap().spiffe_id().to_string(),
            SERVICE
        );
        assert!(stepped.source.is_healthy());
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_key_for_one_of_two_identities_keeps_the_other() {
        let initial = two_identities();
        let mut stepped =
            Stepped::start(vec![initial.clone(), emptied(&initial, PEER, "key")], None).await;
        let selected = stepped.source.svid().unwrap();

        stepped.next().await;
        assert_eq!(held_svids(&stepped.source), [SERVICE]);
        assert!(Arc::ptr_eq(&stepped.source.svid().unwrap(), &selected));
        assert_eq!(stepped.source.state().revision(), 1);
        // Only the SVID is dropped: the bundle of its trust domain stays.
        assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
        assert_eq!(authorities(&stepped.source, FOREIGN), Some(1));
        assert!(stepped.source.is_healthy());
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dropped_default_svid_is_not_replaced_by_another_identity() {
        let initial = two_identities();
        let mut stepped = Stepped::start(
            vec![initial.clone(), emptied(&initial, SERVICE, "key")],
            None,
        )
        .await;

        stepped.next().await;
        assert_eq!(held_svids(&stepped.source), [PEER]);
        assert!(
            matches!(stepped.source.svid(), Err(X509SourceError::NoSuitableSvid)),
            "the agent's default identity was dropped; another one isn't promoted"
        );
        // The context still lists the remaining SVID first, so its default names it:
        // present `svid()`, not `context().default_svid()`.
        let context = stepped.source.state().context().unwrap();
        assert_eq!(
            context.default_svid().unwrap().spiffe_id().to_string(),
            PEER
        );
        assert_eq!(stepped.source.state().revision(), 1);
        stepped.source.shutdown().await.unwrap();
    }

    #[derive(Debug)]
    struct PreferService;
    impl SvidPicker for PreferService {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            svids
                .iter()
                .position(|svid| svid.spiffe_id().path() == "/service")
                .or_else(|| (!svids.is_empty()).then_some(0))
        }
    }

    #[tokio::test]
    async fn picker_reselects_among_the_svids_left_after_a_drop() {
        let initial = two_identities();
        let mut stepped = Stepped::start(
            vec![initial.clone(), emptied(&initial, SERVICE, "key")],
            Some(Box::new(PreferService)),
        )
        .await;
        assert_eq!(
            stepped.source.svid().unwrap().spiffe_id().to_string(),
            SERVICE
        );

        stepped.next().await;
        assert_eq!(stepped.source.svid().unwrap().spiffe_id().to_string(), PEER);
        // The drop is published before the picker runs (revision 1, no SVID selected),
        // and its selection after (revision 2).
        assert_eq!(stepped.source.state().revision(), 2);
        stepped.source.shutdown().await.unwrap();
    }

    /// A [`PreferService`] picker whose next call after [`PickerPause::arm`] blocks until
    /// [`PickerPause::release`], for at most 10 seconds.
    #[derive(Debug)]
    struct PausingPicker {
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: tokio::sync::mpsc::UnboundedSender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl SvidPicker for PausingPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let _sent = self.entered.send(());
                // Returns early when the test drops its sender.
                let _released = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
            PreferService.pick_svid(svids)
        }
    }

    /// The test's side of a [`PausingPicker`].
    struct PickerPause {
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: tokio::sync::mpsc::UnboundedReceiver<()>,
        release: std::sync::mpsc::Sender<()>,
    }

    impl PickerPause {
        fn new() -> (Self, Box<dyn SvidPicker>) {
            let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (entered_tx, entered) = tokio::sync::mpsc::unbounded_channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            let picker = PausingPicker {
                armed: Arc::clone(&armed),
                entered: entered_tx,
                release: std::sync::Mutex::new(release_rx),
            };
            (
                Self {
                    armed,
                    entered,
                    release,
                },
                Box::new(picker),
            )
        }

        fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        /// Waits until the armed picker call has started.
        async fn entered(&mut self) {
            watchdog(self.entered.recv()).await.unwrap();
        }

        fn release(&self) {
            self.release.send(()).unwrap();
        }
    }

    /// Starts a source with a [`PausingPicker`] on `responses`, serves the next response
    /// with the picker armed, and returns once the picker is paused in that response.
    async fn paused_in_next_response(responses: Vec<X509svidResponse>) -> (Stepped, PickerPause) {
        let (mut pause, picker) = PickerPause::new();
        let stepped = Stepped::start(responses, Some(picker)).await;
        pause.arm();
        stepped.permits.add_permits(1);
        pause.entered().await;
        (stepped, pause)
    }

    // The picker blocks the worker running the supervisor; the test runs on another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_key_drop_is_published_before_the_picker_runs() {
        let initial = two_identities();
        let (mut stepped, pause) =
            paused_in_next_response(vec![initial.clone(), emptied(&initial, SERVICE, "key")]).await;
        let mut updates = stepped.source.updated();

        let state = stepped.source.state();
        assert!(matches!(state.svid(), Err(X509SourceError::NoSuitableSvid)));
        assert!(matches!(
            stepped.source.svid(),
            Err(X509SourceError::NoSuitableSvid)
        ));
        assert_eq!(held_svids(&stepped.source), [PEER]);
        assert_eq!(state.revision(), 1);
        assert_eq!(updates.last(), 1);

        pause.release();
        assert_eq!(watchdog(updates.changed()).await.unwrap(), 2);
        assert_eq!(stepped.source.svid().unwrap().spiffe_id().to_string(), PEER);
        assert_eq!(stepped.source.state().revision(), 2);
        assert_eq!(
            stepped.next_ended().await,
            [
                MetricsErrorKind::UpdateRejected,
                MetricsErrorKind::StreamEnded
            ]
        );
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_key_and_bundle_drop_is_published_before_the_picker_runs() {
        let initial = two_identities();
        let mut rejected = emptied(&initial, SERVICE, "key");
        rejected.svids.first_mut().unwrap().bundle = Vec::new().into();
        let (mut stepped, pause) = paused_in_next_response(vec![initial, rejected]).await;

        assert!(matches!(
            stepped.source.svid(),
            Err(X509SourceError::NoSuitableSvid)
        ));
        assert_eq!(held_svids(&stepped.source), [PEER]);
        assert_eq!(authorities(&stepped.source, "example.org"), Some(0));
        assert_eq!(authorities(&stepped.source, FOREIGN), Some(1));
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        stepped.next_ended().await;
        assert_eq!(stepped.source.svid().unwrap().spiffe_id().to_string(), PEER);
        assert_eq!(stepped.source.state().revision(), 2);
        assert_eq!(authorities(&stepped.source, "example.org"), Some(0));
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kept_selection_is_published_once_while_the_picker_runs() {
        // The selected SVID stays, so it stays selected while the picker runs, and the
        // picker's identical selection publishes nothing more.
        let initial = two_identities();
        let mut rejected = emptied(&initial, PEER, "key");
        rejected.svids.first_mut().unwrap().bundle = Vec::new().into();
        let (mut stepped, pause) = paused_in_next_response(vec![initial, rejected]).await;

        assert_eq!(
            stepped.source.svid().unwrap().spiffe_id().to_string(),
            SERVICE
        );
        assert_eq!(held_svids(&stepped.source), [SERVICE]);
        assert_eq!(authorities(&stepped.source, FOREIGN), Some(0));
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        stepped.next_ended().await;
        assert_eq!(stepped.source.state().revision(), 1);
        assert_eq!(stepped.source.updated().last(), 1);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_bundle_alone_does_not_run_the_picker() {
        let initial = two_identities();
        let (mut pause, picker) = PickerPause::new();
        let mut stepped = Stepped::start(
            vec![initial.clone(), emptied(&initial, PEER, "bundle")],
            Some(picker),
        )
        .await;
        pause.arm();

        stepped.next().await;
        assert!(
            pause.entered.try_recv().is_err(),
            "no SVID left to reselect"
        );
        assert_eq!(stepped.source.state().revision(), 1);
        assert_eq!(authorities(&stepped.source, FOREIGN), Some(0));
        assert_eq!(
            stepped.source.svid().unwrap().spiffe_id().to_string(),
            SERVICE
        );
        stepped.source.shutdown().await.unwrap();
    }

    /// `initial` with `example.org = [cert1]` and federated `other.org = [cert2]`.
    fn with_federation() -> X509svidResponse {
        let mut response =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        response.federated_bundles.insert(
            FOREIGN.into(),
            include_bytes!("../../tests/testdata/bundle/x509/cert2.der")
                .to_vec()
                .into(),
        );
        response
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_federation_removal_is_published_before_the_picker_runs() {
        let updated =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let (mut stepped, pause) = paused_in_next_response(vec![with_federation(), updated]).await;
        let selected = stepped.source.svid().unwrap();

        assert_eq!(authorities(&stepped.source, FOREIGN), None);
        assert_eq!(stepped.source.svid().unwrap(), selected);
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        assert_eq!(stepped.next_ended().await, [MetricsErrorKind::StreamEnded]);
        assert_eq!(stepped.source.state().revision(), 1);
        assert_eq!(authorities(&stepped.source, FOREIGN), None);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_authority_removal_is_published_before_the_picker_runs() {
        let both = [
            &include_bytes!("../../tests/testdata/bundle/x509/cert1.der")[..],
            &include_bytes!("../../tests/testdata/bundle/x509/cert2.der")[..],
        ]
        .concat();
        let initial = x509_svid_response(&both);
        let updated =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let (mut stepped, pause) = paused_in_next_response(vec![initial, updated]).await;

        assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
        assert_eq!(
            stepped.source.svid().unwrap().spiffe_id().to_string(),
            SERVICE
        );
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        stepped.next_ended().await;
        assert_eq!(stepped.source.state().revision(), 1);
        assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
        stepped.source.shutdown().await.unwrap();
    }

    /// `initial` with a new certificate and key for `spiffe_id`, the SVIDs in reverse order.
    fn rotated(initial: &X509svidResponse, spiffe_id: &str) -> X509svidResponse {
        let mut rotated = initial.clone();
        let (leaf, key) = generated_svid(spiffe_id);
        let entry = rotated
            .svids
            .iter_mut()
            .find(|entry| entry.spiffe_id == spiffe_id)
            .unwrap();
        entry.x509_svid = leaf.into();
        entry.x509_svid_key = key.into();
        rotated.svids.reverse();
        rotated
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_update_keeps_a_held_selection_while_the_picker_runs() {
        let initial = two_identities();
        let rotated = rotated(&initial, PEER);
        let (mut stepped, pause) = paused_in_next_response(vec![initial, rotated]).await;
        let selected = stepped.source.svid().unwrap();

        // `example.org/service` is still held, so it stays selected.
        assert_eq!(stepped.source.svid().unwrap(), selected);
        assert_eq!(held_svids(&stepped.source), [PEER, SERVICE]);
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        stepped.next_ended().await;
        assert_eq!(stepped.source.state().revision(), 1);
        assert_eq!(stepped.source.updated().last(), 1);
        assert_eq!(stepped.source.svid().unwrap(), selected);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_rotation_of_the_selected_svid_selects_nothing_until_the_picker_returns() {
        let initial = two_identities();
        let rotated = rotated(&initial, SERVICE);
        let (mut stepped, pause) = paused_in_next_response(vec![initial, rotated]).await;
        let held = stepped.source.svid();
        assert!(
            matches!(held, Err(X509SourceError::NoSuitableSvid)),
            "the replaced SVID is still selected: {:?}",
            held.map(|svid| svid.spiffe_id().to_string())
        );
        assert_eq!(held_svids(&stepped.source), [PEER, SERVICE]);
        assert_eq!(stepped.source.state().revision(), 1);

        pause.release();
        stepped.next_ended().await;
        assert_eq!(stepped.source.state().revision(), 2);
        assert_eq!(stepped.source.updated().last(), 2);
        let svid = stepped.source.svid().unwrap();
        assert_eq!(svid.spiffe_id().to_string(), SERVICE);
        assert_eq!(
            Some(svid),
            stepped
                .source
                .state()
                .context()
                .unwrap()
                .svids()
                .last()
                .cloned()
        );
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_certificate_with_a_readable_spiffe_id_drops_that_identity() {
        let initial = two_identities();
        let mut stepped = Stepped::start(
            vec![initial.clone(), emptied(&initial, PEER, "certificate")],
            None,
        )
        .await;

        stepped.next().await;
        assert_eq!(held_svids(&stepped.source), [SERVICE]);
        assert_eq!(stepped.source.state().revision(), 1);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_key_drops_the_identities_of_the_leaf_and_the_spiffe_id_field() {
        let initial = two_identities();
        // The leaf is `other.org/peer`'s, but `spiffe_id` names `example.org/service`.
        let mut rejected = emptied(&initial, PEER, "key");
        rejected.svids.first_mut().unwrap().spiffe_id = SERVICE.into();
        let mut stepped = Stepped::start(vec![initial, rejected], None).await;

        stepped.next().await;
        assert_eq!(held_svids(&stepped.source), NONE);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_value_whose_identity_cannot_be_read_drops_every_held_svid() {
        let initial = two_identities();
        for (spiffe_id, leaf) in [
            ("not a spiffe id", Vec::new()),
            ("", b"not a certificate".to_vec()),
            // A leaf the accepted path rejects names no identity.
            ("", leaf_fixture("leaf-ca")),
        ] {
            let mut rejected = emptied(&initial, PEER, "key");
            let entry = rejected.svids.first_mut().unwrap();
            entry.spiffe_id = spiffe_id.into();
            entry.x509_svid = leaf.into();
            let mut stepped = Stepped::start(vec![initial.clone(), rejected], None).await;

            stepped.next().await;
            assert_eq!(held_svids(&stepped.source), NONE, "{spiffe_id:?}");
            stepped.source.svid().unwrap_err();
            assert_eq!(stepped.source.state().revision(), 1);
            // The bundles stay.
            assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
            assert_eq!(authorities(&stepped.source, FOREIGN), Some(1));
            stepped.source.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn empty_bundle_and_key_on_one_entry_drop_both_in_one_revision() {
        let initial = two_identities();
        let mut rejected = emptied(&initial, PEER, "key");
        rejected.svids.first_mut().unwrap().bundle = Vec::new().into();
        let mut stepped = Stepped::start(vec![initial, rejected], None).await;
        let mut updates = stepped.source.updated();

        assert_eq!(
            stepped.next().await,
            [
                MetricsErrorKind::UpdateRejected,
                MetricsErrorKind::StreamEnded
            ]
        );
        assert_eq!(updates.changed().await.unwrap(), 1);
        let state = stepped.source.state();
        assert_eq!(state.revision(), 1);
        // The bundle comes first among the fields direct callers see.
        assert_eq!(
            state.last_rejection(),
            Some(X509UpdateRejection::MissingRequiredField {
                field: "X509SVID.bundle"
            })
        );
        assert_eq!(held_svids(&stepped.source), [SERVICE]);
        assert_eq!(authorities(&stepped.source, FOREIGN), Some(0));
        assert_eq!(authorities(&stepped.source, "example.org"), Some(1));
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_key_drops_its_identity_before_the_max_svids_limit_applies() {
        let initial = two_identities();
        // More entries than `max_svids`, the first with an empty key for a held identity.
        let mut rejected = initial.clone();
        rejected.svids.first_mut().unwrap().x509_svid_key = Vec::new().into();
        rejected.svids.push(initial.svids.last().unwrap().clone());
        let limits = ResourceLimits {
            max_svids: Some(initial.svids.len()),
            ..ResourceLimits::default()
        };
        let mut stepped = Stepped::start_with_limits(vec![initial, rejected], None, limits).await;
        let mut updates = stepped.source.updated();

        assert_eq!(
            stepped.next().await,
            [
                MetricsErrorKind::UpdateRejected,
                MetricsErrorKind::StreamEnded
            ],
            "the withdrawal is handled, not a limit rejection"
        );
        assert_eq!(updates.changed().await.unwrap(), 1);
        let state = stepped.source.state();
        assert_eq!(state.revision(), 1);
        assert_eq!(
            state.last_rejection(),
            Some(X509UpdateRejection::MissingRequiredField {
                field: "X509SVID.x509_svid_key"
            })
        );
        assert_eq!(held_svids(&stepped.source), [PEER]);
        stepped.source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn initial_sync_retries_a_response_with_an_empty_key_or_certificate() {
        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let valid = x509_svid_response(authority);
        for field in ["key", "certificate"] {
            let (endpoint, calls) =
                spawn_fetch_x509_svid_server(vec![emptied(&valid, SERVICE, field), valid.clone()])
                    .await;
            let make_client: ClientFactory = Arc::new(move || {
                let endpoint = endpoint.clone();
                Box::pin(async move { WorkloadApiClient::connect_to(endpoint).await })
            });
            let mut last_error = None;
            let result = watchdog(initial_sync_with_retry(
                ClientSetup {
                    make_client: &make_client,
                    endpoint: None,
                },
                None,
                &CancellationToken::new(),
                ReconnectConfig::new(Duration::from_millis(10), Duration::from_millis(10)),
                ResourceLimits::default(),
                None,
                &mut last_error,
            ))
            .await;
            result.expect("the valid response after the rejected one");
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{field}");
        }
    }

    /// A leaf certificate fixture (`spiffe/tests/testdata/x509_verify/<name>.der`). The
    /// empty-bundle path reads only the leaf's SPIFFE ID, so no matching key is needed.
    fn leaf_fixture(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/tests/testdata/x509_verify/{name}.der",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    /// The federated trust domain, and that of `leaf_fixture("leaf-other")`.
    const FOREIGN: &str = "other.org";

    /// An `X509SVID` entry with an empty `bundle`, the `x509_svid` chain `leaf` and the
    /// `spiffe_id` string `named`, which nothing compares with the leaf.
    fn empty_bundle_entry(leaf: &[u8], named: &str) -> X509svid {
        X509svid {
            spiffe_id: named.into(),
            x509_svid: leaf.to_vec().into(),
            x509_svid_key: include_bytes!("../../tests/testdata/svid/x509/1-key.der")
                .to_vec()
                .into(),
            bundle: Vec::new().into(),
            hint: String::new(),
        }
    }

    /// Starts a source holding `example.org = [cert1]` and federated
    /// `other.org = [cert2]`, sends a response whose `svids` are `entries` on the next
    /// stream, and returns the source once that response was rejected.
    async fn source_after_empty_bundle_entries(entries: Vec<X509svid>) -> X509Source {
        let mut initial =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        initial.federated_bundles.insert(
            FOREIGN.into(),
            include_bytes!("../../tests/testdata/bundle/x509/cert2.der")
                .to_vec()
                .into(),
        );
        source_after_rejecting(initial, entries).await
    }

    /// Starts a source holding the SVIDs of `example.org` (bundle `[cert1]`) and of
    /// `other.org` (bundle `[cert2]`), then rejects a response whose `svids` are `entries`.
    async fn source_with_two_svid_trust_domains_after(entries: Vec<X509svid>) -> X509Source {
        let mut initial =
            x509_svid_response(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let (leaf, key) = generated_svid("spiffe://other.org/peer");
        initial.svids.push(X509svid {
            spiffe_id: "spiffe://other.org/peer".into(),
            x509_svid: leaf.into(),
            x509_svid_key: key.into(),
            bundle: include_bytes!("../../tests/testdata/bundle/x509/cert2.der")
                .to_vec()
                .into(),
            hint: String::new(),
        });
        let source = source_after_rejecting(initial, entries).await;
        assert_eq!(source.state().context().unwrap().svids().len(), 2);
        source
    }

    /// A self-signed X509-SVID leaf for `spiffe_id` and its PKCS#8 key.
    fn generated_svid(spiffe_id: &str) -> (Vec<u8>, Vec<u8>) {
        use openssl::asn1::Asn1Time;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
        use openssl::x509::X509;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let constraints = BasicConstraints::new().critical().build().unwrap();
        builder.append_extension(constraints).unwrap();
        let usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .unwrap();
        builder.append_extension(usage).unwrap();
        let san = SubjectAlternativeName::new()
            .uri(spiffe_id)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (
            builder.build().to_der().unwrap(),
            key.private_key_to_pkcs8().unwrap(),
        )
    }

    /// `cert` with an OCTET STRING appended inside its outer SEQUENCE, after
    /// `signatureValue`: bytes the signature doesn't cover.
    #[expect(
        clippy::indexing_slicing,
        reason = "test helper operating on a known-valid DER fixture"
    )]
    fn with_unsigned_bytes(cert: &[u8]) -> Vec<u8> {
        // A long-form length: 0x80 | the number of length octets that follow.
        assert!(cert[1] & 0x80 != 0);
        let header = 2 + usize::from(cert[1] & 0x7f);
        let mut content = cert[header..].to_vec();
        content.extend_from_slice(b"\x04\x10UNSIGNED-GARBAGE");
        let length = u16::try_from(content.len()).unwrap();
        let length_octets = [
            u8::try_from(length >> 8).unwrap(),
            u8::try_from(length & 0xff).unwrap(),
        ];
        [&[0x30, 0x82][..], &length_octets, &content].concat()
    }

    /// Starts a source holding `initial`, sends a response whose `svids` are `entries` on the
    /// next stream, and returns the source once that response was rejected.
    async fn source_after_rejecting(
        initial: X509svidResponse,
        entries: Vec<X509svid>,
    ) -> X509Source {
        use tokio::sync::Semaphore;

        let rejected = X509svidResponse {
            svids: entries,
            ..X509svidResponse::default()
        };
        let (endpoint, _calls) = spawn_fetch_x509_svid_server(vec![initial, rejected]).await;
        let permits = Arc::new(Semaphore::new(1));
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
        let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
        let source = watchdog(
            X509Source::builder()
                .client_factory(factory)
                .metrics(Arc::new(ErrorEvents(tx)))
                .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                .build(),
        )
        .await
        .unwrap();
        permits.add_permits(1);
        assert_eq!(
            watchdog(errors.recv()).await,
            Some(MetricsErrorKind::UpdateRejected)
        );
        let state = source.state();
        assert_eq!(
            state.last_rejection(),
            Some(X509UpdateRejection::MissingRequiredField {
                field: "X509SVID.bundle"
            })
        );
        assert_eq!(state.consecutive_rejections(), 1);
        assert!(state.withdrawal().is_none());
        // The rejected response is not adopted: the held SVID stays for TLS servers.
        assert_eq!(state.svid().unwrap().spiffe_id().path(), "/service");
        source
    }

    /// The authorities `source` holds for `trust_domain`, or `None` when it holds no bundle.
    fn authorities(source: &X509Source, trust_domain: &str) -> Option<usize> {
        use crate::BundleSource as _;

        source
            .bundle_for_trust_domain(&TrustDomain::new(trust_domain).unwrap())
            .unwrap()
            .map(|bundle| bundle.authorities().len())
    }

    #[tokio::test]
    async fn empty_bundle_drops_the_leaf_trust_domain_and_the_one_its_spiffe_id_names() {
        // The leaf is `example.org`, as on the accepted path, but `spiffe_id` names the
        // federated trust domain.
        let leaf = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let source = source_after_empty_bundle_entries(vec![empty_bundle_entry(
            leaf,
            "spiffe://other.org/x",
        )])
        .await;

        assert_eq!(authorities(&source, "example.org"), Some(0));
        assert_eq!(authorities(&source, FOREIGN), Some(0));
        assert_eq!(source.state().revision(), 1);
        assert!(!source.is_healthy());
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_naming_an_unheld_trust_domain_drops_the_leaf_trust_domain() {
        let leaf = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        let source = source_after_empty_bundle_entries(vec![empty_bundle_entry(
            leaf,
            "spiffe://unheld.example/x",
        )])
        .await;

        assert_eq!(authorities(&source, "example.org"), Some(0));
        assert_eq!(
            authorities(&source, "unheld.example"),
            None,
            "no bundle is added for a trust domain the source didn't hold"
        );
        assert_eq!(authorities(&source, FOREIGN), Some(1));
        assert_eq!(source.state().revision(), 1);
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_with_an_unreadable_leaf_drops_the_named_and_held_svid_trust_domains() {
        // Not a certificate, no chain, a leaf without a SPIFFE ID, and one with two.
        for leaf in [
            b"not a certificate".to_vec(),
            Vec::new(),
            leaf_fixture("leaf-no-uri"),
            leaf_fixture("leaf-two-spiffe-ids"),
        ] {
            let source = source_after_empty_bundle_entries(vec![empty_bundle_entry(
                &leaf,
                "spiffe://other.org/x",
            )])
            .await;

            assert_eq!(authorities(&source, FOREIGN), Some(0));
            assert_eq!(
                authorities(&source, "example.org"),
                Some(0),
                "the leaf could be for any held SVID's trust domain"
            );
            assert_eq!(source.state().revision(), 1);
            source.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn empty_bundles_on_two_entries_drop_every_trust_domain_they_are_for() {
        let leaf = include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der");
        // Each entry is for one trust domain: an `example.org` leaf whose `spiffe_id` can't be
        // read, and a federated leaf that its `spiffe_id` names.
        let source = source_after_empty_bundle_entries(vec![
            empty_bundle_entry(leaf, "not a spiffe id"),
            empty_bundle_entry(&leaf_fixture("leaf-other"), "spiffe://other.org/x"),
        ])
        .await;

        assert_eq!(authorities(&source, "example.org"), Some(0));
        assert_eq!(authorities(&source, FOREIGN), Some(0));
        assert_eq!(source.state().revision(), 1);
        source.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn empty_bundle_with_a_leaf_the_accepted_path_rejects_drops_every_held_svid_trust_domain()
    {
        // Each leaf has an `example.org` SPIFFE ID that a raw read finds, but isn't a valid
        // X509-SVID leaf, so it can't tell which trust domain the bundle was for.
        for leaf in ["leaf-ca", "leaf-pathless", "leaf-no-digital-signature"] {
            let source = source_with_two_svid_trust_domains_after(vec![empty_bundle_entry(
                &leaf_fixture(leaf),
                "spiffe://example.org/workload",
            )])
            .await;

            assert_eq!(authorities(&source, "example.org"), Some(0), "{leaf}");
            assert_eq!(authorities(&source, FOREIGN), Some(0), "{leaf}");
            assert_eq!(source.state().revision(), 1, "{leaf}");
            source.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn empty_bundle_with_unsigned_bytes_in_the_leaf_drops_every_held_svid_trust_domain() {
        // An `other.org` leaf the accepted path rejects; the held SVID is `example.org`'s.
        let leaf = with_unsigned_bytes(&leaf_fixture("leaf-other"));
        let source = source_after_empty_bundle_entries(vec![empty_bundle_entry(
            &leaf,
            "spiffe://other.org/workload",
        )])
        .await;

        assert_eq!(authorities(&source, "example.org"), Some(0));
        assert_eq!(authorities(&source, FOREIGN), Some(0));
        assert_eq!(source.state().revision(), 1);
        source.shutdown().await.unwrap();
    }

    /// The client's error for an `X509SVID` with an empty `bundle`. It names no trust domain,
    /// so the source clears the held SVIDs' (local) trust domain.
    const fn empty_local_bundle() -> WorkloadApiError {
        WorkloadApiError::MissingRequiredField {
            field: crate::workload_api::client::X509_SVID_BUNDLE_FIELD,
        }
    }

    #[tokio::test]
    async fn empty_local_bundle_is_an_update_rejection_and_the_stream_stays_open() {
        let initial =
            context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let recorded = Arc::new(RecordedErrors::default());
        let metrics: Arc<dyn MetricsRecorder> = Arc::<RecordedErrors>::clone(&recorded);
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(metrics),
            None,
        );
        let cancel = CancellationToken::new();

        // As for `JwtSource`'s empty bundle map: an update rejection, not a stream error.
        let mut stream =
            futures::stream::iter([Err(empty_local_bundle()), Ok(initial.as_ref().clone())]);
        let result = source
            .inner_for_test()
            .process_stream_updates(&mut stream, &cancel, 1)
            .await;
        assert!(
            result.stable,
            "a later item on the same stream is read and applied"
        );
        assert_eq!(
            recorded.take(),
            [
                MetricsErrorKind::UpdateRejected,
                MetricsErrorKind::StreamEnded
            ]
        );
        let state = source.state();
        assert_eq!(state.last_rejection(), None);
        assert_eq!((state.revision(), source.updated().last()), (2, 2));
        assert_eq!(state.context().unwrap().as_ref(), initial.as_ref());
    }

    #[tokio::test]
    async fn empty_local_bundle_under_withdrawal_drops_trust_without_a_revision() {
        let initial =
            context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let cancel = CancellationToken::new();

        for (id, item) in [
            (1, Err(WorkloadApiError::NoIdentityIssued)),
            (2, Err(empty_local_bundle())),
        ] {
            let mut stream = futures::stream::iter([item]);
            source
                .inner_for_test()
                .process_stream_updates(&mut stream, &cancel, id)
                .await;
        }
        let state = source.state();
        assert_eq!((state.revision(), source.updated().last()), (1, 1));
        assert!(state.withdrawal().is_some());
        state.context().unwrap_err();
        assert_eq!(
            state.last_rejection(),
            Some(X509UpdateRejection::MissingRequiredField {
                field: "X509SVID.bundle"
            })
        );
        assert_eq!(state.consecutive_rejections(), 1);

        let mut recovery =
            futures::stream::iter([Ok::<_, WorkloadApiError>(initial.as_ref().clone())]);
        source
            .inner_for_test()
            .process_stream_updates(&mut recovery, &cancel, 3)
            .await;
        let state = source.state();
        assert_eq!((state.revision(), source.updated().last()), (2, 2));
        assert_eq!(state.context().unwrap().as_ref(), initial.as_ref());
        assert_eq!(state.last_rejection(), None);
    }

    #[tokio::test]
    async fn malformed_update_retains_snapshot_without_notification_and_next_update_recovers() {
        let old_authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let new_authority = include_bytes!("../../tests/testdata/bundle/x509/cert2.der");
        let initial = context_with_bundle(old_authority);
        let recovered = context_with_bundle(new_authority);
        let source = X509Source::new_for_test(
            Arc::clone(&initial),
            ReconnectConfig::default(),
            ResourceLimits::default(),
            None,
            None,
        );
        let cancel = CancellationToken::new();

        // Conflicting local bundles. An empty local bundle is the one rejection that
        // drops trust; see `empty_local_bundle_response_drops_local_trust_until_accepted`.
        let mut malformed_stream =
            futures::stream::iter([Err(WorkloadApiError::InvalidResponseField {
                field: "X509SVID.bundle",
            })]);
        source
            .inner_for_test()
            .process_stream_updates(&mut malformed_stream, &cancel, 1)
            .await;

        assert_eq!(source.x509_context().unwrap().as_ref(), initial.as_ref());
        assert_eq!(source.updated().last(), 0);
        assert_eq!(source.state().consecutive_rejections(), 1);

        let mut recovered_stream =
            futures::stream::iter([Ok::<_, WorkloadApiError>(recovered.as_ref().clone())]);
        source
            .inner_for_test()
            .process_stream_updates(&mut recovered_stream, &cancel, 2)
            .await;

        assert_eq!(source.x509_context().unwrap().as_ref(), recovered.as_ref());
        assert_eq!(source.updated().last(), 1);
        assert_eq!(source.state().last_rejection(), None);
        assert_eq!(source.state().consecutive_rejections(), 0);
    }
    #[tokio::test]
    async fn permission_denial_withdraws_until_valid_identical_reauthorization() {
        for (denial, kind) in [
            (
                WorkloadApiError::PermissionDenied("denied".into()),
                MetricsErrorKind::PermissionDenied,
            ),
            (
                WorkloadApiError::NoIdentityIssued,
                MetricsErrorKind::NoIdentityIssued,
            ),
        ] {
            let initial =
                context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
            let recorded = Arc::new(RecordedErrors::default());
            let metrics: Arc<dyn MetricsRecorder> = Arc::<RecordedErrors>::clone(&recorded);
            let source = X509Source::new_for_test(
                Arc::clone(&initial),
                ReconnectConfig::default(),
                ResourceLimits::default(),
                Some(metrics),
                None,
            );
            let mut updates = source.updated();
            let cancel = CancellationToken::new();
            let mut stream = futures::stream::iter([Err(denial)]);
            source
                .inner_for_test()
                .process_stream_updates(&mut stream, &cancel, 1)
                .await;
            assert!(
                source.svid().is_err(),
                "denial must withdraw cached identity"
            );
            assert!(
                source.bundle_set().is_err(),
                "denial must withdraw response trust"
            );
            assert_eq!(updates.changed().await.unwrap(), 1);
            assert_eq!(
                recorded.take(),
                [kind],
                "one classification per stream error"
            );
            let mut malformed = futures::stream::iter([Err(WorkloadApiError::EmptyResponse)]);
            source
                .inner_for_test()
                .process_stream_updates(&mut malformed, &cancel, 2)
                .await;
            source.svid().unwrap_err();
            let mut unavailable = futures::stream::iter([Err(WorkloadApiError::from_status(
                tonic::Status::unavailable("retry"),
            ))]);
            source
                .inner_for_test()
                .process_stream_updates(&mut unavailable, &cancel, 3)
                .await;
            source.svid().unwrap_err();
            let mut recovery =
                futures::stream::iter([Ok::<_, WorkloadApiError>(initial.as_ref().clone())]);
            source
                .inner_for_test()
                .process_stream_updates(&mut recovery, &cancel, 4)
                .await;
            assert_eq!(updates.changed().await.unwrap(), 2);
            assert_eq!(source.x509_context().unwrap().as_ref(), initial.as_ref());
        }
    }

    /// Records error kinds and counts updates.
    #[derive(Default)]
    struct Recorded {
        errors: std::sync::Mutex<Vec<MetricsErrorKind>>,
        updates: AtomicUsize,
    }
    impl Recorded {
        fn errors(&self) -> Vec<MetricsErrorKind> {
            std::mem::take(&mut *self.errors.lock().unwrap())
        }
    }
    impl MetricsRecorder for Recorded {
        fn record_update(&self) {
            self.updates.fetch_add(1, Ordering::SeqCst);
        }
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            self.errors.lock().unwrap().push(kind);
        }
    }

    fn source_with(
        initial: Arc<X509Context>,
        picker: Option<Box<dyn SvidPicker>>,
    ) -> (X509Source, Arc<Recorded>) {
        let recorded = Arc::new(Recorded::default());
        let metrics: Arc<dyn MetricsRecorder> = Arc::<Recorded>::clone(&recorded);
        let source = X509Source::new_for_test(
            initial,
            ReconnectConfig::default(),
            ResourceLimits::default(),
            Some(metrics),
            picker,
        );
        (source, recorded)
    }

    #[tokio::test]
    async fn parse_rejection_records_update_rejected_instead_of_stream_error() {
        for rejected in [
            // `X509SVIDResponse.svids` empty.
            WorkloadApiError::MissingRequiredField {
                field: "X509SVIDResponse.svids",
            },
            WorkloadApiError::InvalidResponseField {
                field: "X509SVIDResponse.federated_bundles",
            },
        ] {
            let initial =
                context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
            let (source, recorded) = source_with(initial, None);
            let mut stream = futures::stream::iter([Err(rejected)]);
            source
                .inner_for_test()
                .process_stream_updates(&mut stream, &CancellationToken::new(), 1)
                .await;
            assert_eq!(source.state().consecutive_rejections(), 1);
            assert_eq!(
                recorded.errors(),
                [MetricsErrorKind::UpdateRejected],
                "one kind per rejected response"
            );
        }
    }

    #[tokio::test]
    async fn repeated_empty_bundle_rejections_log_at_debug_after_three() {
        use crate::observability::capture::Level;
        let initial =
            context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let (source, _recorded) = source_with(initial, None);
        let logs = crate::observability::capture::start();
        let mut stream =
            futures::stream::iter(std::iter::repeat_with(|| Err(empty_local_bundle())).take(5));
        source
            .inner_for_test()
            .process_stream_updates(&mut stream, &CancellationToken::new(), 1)
            .await;
        assert_eq!(logs.count(Level::Warn, "missing X509SVID.bundle"), 3);
        let repeated = logs.lines(Level::Debug, "missing X509SVID.bundle");
        assert_eq!(repeated.len(), 2, "{:?}", logs.all("X509SVID.bundle"));
        assert!(
            repeated
                .last()
                .is_some_and(|line| line.contains("consecutive_rejections=5")),
            "{repeated:?}"
        );
    }

    #[tokio::test]
    async fn accepted_update_with_an_expired_svid_warns_and_records_no_suitable_svid() {
        use crate::observability::capture::Level;
        let authority = include_bytes!("../../tests/testdata/bundle/x509/cert1.der");
        let initial = context_with_bundle(authority);
        let expired = Arc::new(
            X509Svid::parse_from_der(
                include_bytes!("../../tests/testdata/svid/x509/expired-svid-chain.der"),
                include_bytes!("../../tests/testdata/svid/x509/expired-key.der"),
            )
            .unwrap(),
        );
        let update = X509Context::new([Arc::clone(&expired)], Arc::clone(initial.bundle_set()));
        let (source, recorded) = source_with(initial, None);
        source.svid().expect("the initial SVID is usable");
        let logs = crate::observability::capture::start();

        let mut stream = futures::stream::iter([Ok::<_, WorkloadApiError>(update)]);
        source
            .inner_for_test()
            .process_stream_updates(&mut stream, &CancellationToken::new(), 1)
            .await;

        assert_eq!(source.updated().last(), 1, "the update is still published");
        assert!(
            matches!(source.svid(), Err(X509SourceError::NoSuitableSvid)),
            "the published SVID is expired"
        );
        assert_eq!(recorded.updates.load(Ordering::SeqCst), 1);
        assert_eq!(
            recorded.errors(),
            [
                MetricsErrorKind::NoSuitableSvid,
                MetricsErrorKind::StreamEnded
            ]
        );
        let warned = logs.lines(Level::Warn, "unavailable per local clock");
        assert_eq!(warned.len(), 1, "{:?}", logs.all(""));
        for line in &warned {
            assert!(
                line.contains(&format!("spiffe_id={}", expired.spiffe_id()))
                    && line.contains(&format!("expiry_unix={}", expired.expiry_unix())),
                "{line}"
            );
        }
    }

    #[derive(Debug)]
    struct RejectAll;
    impl SvidPicker for RejectAll {
        fn pick_svid(&self, _svids: &[Arc<X509Svid>]) -> Option<usize> {
            None
        }
    }

    #[tokio::test]
    async fn accepted_update_without_a_selected_svid_warns_and_records_no_suitable_svid() {
        use crate::observability::capture::Level;
        let initial =
            context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert1.der"));
        let update =
            context_with_bundle(include_bytes!("../../tests/testdata/bundle/x509/cert2.der"));
        let (source, recorded) = source_with(initial, Some(Box::new(RejectAll)));
        let logs = crate::observability::capture::start();

        let mut stream =
            futures::stream::iter([Ok::<_, WorkloadApiError>(update.as_ref().clone())]);
        source
            .inner_for_test()
            .process_stream_updates(&mut stream, &CancellationToken::new(), 1)
            .await;

        assert_eq!(source.updated().last(), 1);
        assert_eq!(recorded.updates.load(Ordering::SeqCst), 1);
        assert_eq!(
            recorded.errors(),
            [
                MetricsErrorKind::NoSuitableSvid,
                MetricsErrorKind::StreamEnded
            ]
        );
        assert_eq!(
            logs.count(Level::Warn, "selects no SVID"),
            1,
            "{:?}",
            logs.all("")
        );
    }
}
