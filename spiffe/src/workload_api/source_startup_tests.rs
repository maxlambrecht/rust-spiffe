// Included for each source; exercises public builders and real wire statuses.
use crate::workload_api::lifecycle_test_support::{poll_once, OnDrop};
use crate::workload_api::startup_test_support::{self as support, watchdog, Step};
use crate::transport::{EndpointError, GrpcStatusCode, GrpcStatusError, TransportError};
use crate::WorkloadApiError;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

struct Metrics(mpsc::Sender<MetricsErrorKind>);
impl MetricsRecorder for Metrics {
    fn record_update(&self) {}
    fn record_reconnect(&self) {}
    fn record_error(&self, kind: MetricsErrorKind) {
        let _result = self.0.try_send(kind);
    }
}

/// The gRPC status carried by the first Workload API error in the cause chain.
fn grpc_status<'a>(error: &'a (dyn std::error::Error + 'static)) -> &'a GrpcStatusError {
    if let Some(WorkloadApiError::Transport(TransportError::Status(status))) =
        error.downcast_ref::<WorkloadApiError>()
    {
        return status;
    }
    grpc_status(
        error
            .source()
            .expect("gRPC status must remain in the cause chain"),
    )
}

/// Asserts that neither `error` nor any error in its source chain renders the
/// status message, details or metadata sent by the server.
fn assert_omits_server_text(error: &(dyn std::error::Error + 'static), message: &str) {
    let rendered = std::iter::successors(Some(error), |e| (*e).source())
        .map(|e| format!("{e}\n{e:?}\n{e:#?}\n"))
        .collect::<Vec<_>>()
        .concat();
    for canary in [message, "startup-probe", "failure-stage"] {
        assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
    }
}

/// The cause carried by an initial synchronization timeout.
fn timeout_last_error(error: &SourceError) -> Option<&SourceError> {
    match error {
        SourceError::InitialSyncTimeout { last_error, .. } => last_error.as_deref(),
        other => panic!("expected InitialSyncTimeout, got {other:?}"),
    }
}

fn chain(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    std::iter::successors(Some(error), |e| e.source())
        .map(ToString::to_string)
        .collect()
}

/// Asserts that a timeout only adds fixed text around its cause: Display, Debug and
/// the `source()` chain expose exactly what the wrapped error exposes, nothing more.
fn assert_timeout_wraps_cause(error: &SourceError) -> &SourceError {
    let cause = timeout_last_error(error).expect("a failed attempt preceded the deadline");
    assert_eq!(
        error.to_string(),
        format!("initial synchronization timed out; last error: {cause}")
    );
    assert_eq!(
        format!("{error:?}"),
        format!("InitialSyncTimeout {{ last_error: Some({cause:?}) }}")
    );
    let source = std::error::Error::source(error).expect("timeout cause is the error source");
    // The boxed field is the `source()` node, so downcasting goes through the box.
    let boxed = source
        .downcast_ref::<Box<SourceError>>()
        .expect("source is the boxed source error");
    assert!(std::ptr::eq(std::ptr::from_ref(&**boxed), cause));
    assert!(chain(error).into_iter().skip(1).eq(chain(cause)));
    cause
}

#[tokio::test]
async fn unsupported_rpc_headers_and_trailers_fail_once_with_original_status() {
    for trailers in [false, true] {
        let step = if trailers {
            Step::Trailers(tonic::Code::Unimplemented)
        } else {
            Step::Headers(tonic::Code::Unimplemented)
        };
        let mut server = support::server(vec![step]).await;
        let (tx, mut errors) = mpsc::channel(128);
        let result = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_secs(30), Duration::from_secs(30))
                .metrics(Arc::new(Metrics(tx)))
                .build(),
        )
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, SourceError::UnsupportedRpc(_)));
        assert!(
            error.to_string().contains(RPC),
            "RPC must be diagnosed: {error}"
        );
        let status = grpc_status(&error);
        assert_eq!(status.code(), GrpcStatusCode::Unimplemented);
        assert_eq!(status.message(), "required RPC unavailable");
        assert_omits_server_text(&error, "required RPC unavailable");
        assert_eq!(
            watchdog(server.calls.recv()).await.unwrap(),
            format!("/SpiffeWorkloadAPI/{RPC}")
        );
        assert!(matches!(
            server.calls.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            watchdog(errors.recv()).await.unwrap(),
            if trailers {
                MetricsErrorKind::StreamError
            } else {
                MetricsErrorKind::StreamConnect
            }
        );
        assert_eq!(
            watchdog(errors.recv()).await.unwrap(),
            MetricsErrorKind::InitialSyncFailed
        );
    }
}

#[tokio::test]
async fn unsupported_rpc_during_initial_reconnect_remains_terminal() {
    for step in [
        Step::Headers(tonic::Code::Unimplemented),
        Step::Trailers(tonic::Code::Unimplemented),
    ] {
        let mut server = support::server(vec![Step::Eof, step]).await;
        let error = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
                .build(),
        )
        .await
        .unwrap_err();
        assert_eq!(grpc_status(&error).code(), GrpcStatusCode::Unimplemented);
        assert!(error.to_string().contains(RPC));
        for _ in 0..2 {
            watchdog(server.calls.recv()).await.unwrap();
        }
        assert!(matches!(
            server.calls.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}
#[tokio::test]
async fn recoverable_rpc_statuses_and_no_identity_retry_until_valid() {
    for first in [
        Step::Headers(tonic::Code::Unavailable),
        Step::Trailers(tonic::Code::Unavailable),
        Step::Headers(tonic::Code::DeadlineExceeded),
        Step::Headers(tonic::Code::PermissionDenied),
        Step::NoIdentity,
        Step::Headers(tonic::Code::Unauthenticated),
        Step::Headers(tonic::Code::Internal),
        Step::Headers(tonic::Code::Unknown),
        Step::Headers(tonic::Code::Cancelled),
        Step::Malformed,
    ] {
        let mut server = support::server(vec![first, Step::Valid]).await;
        let source = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
                .build(),
        )
        .await
        .unwrap();
        source.bundle_set().unwrap();
        assert!(!source.state().is_closed());
        assert!(source.state().withdrawal().is_none());
        for _ in 0..2 {
            watchdog(server.calls.recv()).await.unwrap();
        }
        watchdog(source.shutdown()).await.unwrap();
    }
}

fn drain(errors: &mut mpsc::Receiver<MetricsErrorKind>) -> Vec<MetricsErrorKind> {
    std::iter::from_fn(|| errors.try_recv().ok()).collect()
}

#[tokio::test]
async fn initial_no_identity_records_its_own_kind_when_opening_or_reading_stream() {
    for step in [Step::NoIdentity, Step::NoIdentityTrailers] {
        let server = support::server(vec![step, Step::Valid]).await;
        let (tx, mut errors) = mpsc::channel(128);
        let source = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
                .metrics(Arc::new(Metrics(tx)))
                .build(),
        )
        .await
        .unwrap();
        // One specific kind and one aggregate per failed attempt; no StreamConnect or
        // StreamError for the same failure.
        assert_eq!(
            drain(&mut errors),
            [
                MetricsErrorKind::NoIdentityIssued,
                MetricsErrorKind::InitialSyncFailed
            ],
            "{step:?}"
        );
        watchdog(source.shutdown()).await.unwrap();
    }
}

#[tokio::test]
async fn steady_state_no_identity_records_its_own_kind_when_opening_or_reading_stream() {
    for step in [Step::NoIdentity, Step::NoIdentityTrailers] {
        let server = support::server(vec![Step::Valid, step, Step::Valid]).await;
        let (tx, mut errors) = mpsc::channel(128);
        let source = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
                .metrics(Arc::new(Metrics(tx)))
                .build(),
        )
        .await
        .unwrap();
        assert_eq!(drain(&mut errors), [], "construction succeeded first time");
        let mut updates = source.updated();
        assert_eq!(
            watchdog(errors.recv()).await.unwrap(),
            MetricsErrorKind::NoIdentityIssued,
            "{step:?}"
        );
        // Withdrawal (revision 1), then reauthorization by the next valid response.
        while watchdog(updates.changed()).await.unwrap() < 2 {}
        assert!(source.state().withdrawal().is_none());
        assert_eq!(drain(&mut errors), [], "no duplicate classification: {step:?}");
        watchdog(source.shutdown()).await.unwrap();
    }
}

#[tokio::test]
async fn invalid_argument_headers_and_trailers_keep_existing_fast_failure() {
    for step in [
        Step::Headers(tonic::Code::InvalidArgument),
        Step::Trailers(tonic::Code::InvalidArgument),
    ] {
        let mut server = support::server(vec![step]).await;
        let error = watchdog(
            Source::builder()
                .endpoint(&server.endpoint)
                .reconnect_backoff(Duration::from_secs(30), Duration::from_secs(30))
                .build(),
        )
        .await
        .unwrap_err();
        assert_eq!(grpc_status(&error).code(), GrpcStatusCode::InvalidArgument);
        watchdog(server.calls.recv()).await.unwrap();
        assert!(matches!(
            server.calls.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

#[tokio::test]
async fn invalid_fixed_endpoints_fail_before_retry_or_metrics() {
    for (raw, kind) in [
        ("not a URI", "parse"),
        ("tcp://[::1", "parse"),
        ("tcp://127.0.0.1:99999", "parse"),
        ("invalid://fixed", "scheme"),
        ("http://127.0.0.1:80", "scheme"),
        ("tcp://localhost:80", "host"),
        ("tcp://127.0.0.1", "port"),
        ("unix://host/socket", "authority"),
        ("unix:/", "path"),
        ("tcp://user:dummy@127.0.0.1:80", "userinfo"),
    ] {
        let (tx, mut errors) = mpsc::channel(128);
        let mut build = Box::pin(
            Source::builder()
                .endpoint(raw)
                .metrics(Arc::new(Metrics(tx)))
                .build(),
        );
        let result = poll_once(build.as_mut()).await;
        let std::task::Poll::Ready(Err(SourceError::Source(WorkloadApiError::Endpoint(error)))) =
            result
        else {
            panic!("fixed invalid endpoint must fail on first poll: {raw}, {result:?}");
        };
        match (kind, &error) {
            ("parse", EndpointError::Parse(cause)) => assert_ne!(cause.to_string(), ""),
            ("scheme", EndpointError::InvalidScheme)
            | ("host", EndpointError::TcpHostNotIp)
            | ("port", EndpointError::TcpMissingPort)
            | ("authority", EndpointError::UnixAuthorityNotAllowed)
            | ("path", EndpointError::UnixMissingPath)
            | ("userinfo", EndpointError::HasUserInfo) => {}
            _ => panic!("unexpected endpoint classification: {raw}: {error:?}"),
        }
        assert!(!error.to_string().contains("dummy"));
        assert!(
            errors.try_recv().is_err(),
            "no retry diagnostics or client attempts"
        );
    }
}

#[tokio::test]
async fn custom_factory_identical_endpoint_errors_remain_recoverable_and_last_setter_wins() {
    let server = support::server(vec![Step::Valid]).await;
    let endpoint = server.endpoint.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        let n = count.fetch_add(1, Ordering::SeqCst);
        let endpoint = endpoint.clone();
        Box::pin(async move {
            if n < 4 {
                Err(EndpointError::InvalidScheme.into())
            } else {
                crate::WorkloadApiClient::connect_to(endpoint).await
            }
        })
    });
    let source = watchdog(
        Source::builder()
            .endpoint("invalid://overridden")
            .client_factory(factory)
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .build(),
    )
    .await
    .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 5);
    watchdog(source.shutdown()).await.unwrap();
    let source = watchdog(
        Source::builder()
            .client_factory(Arc::new(|| Box::pin(std::future::pending())))
            .endpoint(&server.endpoint)
            .build(),
    )
    .await
    .unwrap();
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn recoverable_initial_timeout_and_construction_cancellation_drop_owned_future() {
    for timeout in [false, true] {
        let (entry, entered) = oneshot::channel();
        let (drop_tx, dropped) = oneshot::channel();
        let slot = std::sync::Mutex::new(Some((entry, OnDrop(Some(drop_tx)))));
        let factory: Factory = Arc::new(move || {
            let (entry, drop) = slot.lock().unwrap().take().unwrap();
            Box::pin(async move {
                let _drop = drop;
                entry.send(()).unwrap();
                std::future::pending().await
            })
        });
        let builder = Source::builder().client_factory(factory);
        let builder = if timeout {
            builder.initial_sync_timeout(Duration::from_secs(5))
        } else {
            builder
        };
        let mut build = Box::pin(builder.build());
        tokio::select! { _ = entered => {}, _ = &mut build => panic!("factory must remain pending") }
        if timeout {
            tokio::time::advance(Duration::from_secs(5)).await;
            let error = build.await.unwrap_err();
            assert!(
                timeout_last_error(&error).is_none(),
                "the first attempt was still pending at the deadline: {error:?}"
            );
            assert_eq!(
                error.to_string(),
                "initial synchronization timed out before the first attempt completed"
            );
            assert!(std::error::Error::source(&error).is_none());
            assert_eq!(
                format!("{error:?}"),
                "InitialSyncTimeout { last_error: None }"
            );
        } else {
            drop(build);
        }
        watchdog(dropped).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn repeated_recoverable_errors_respect_configured_initial_timeout() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(WorkloadApiError::NoIdentityIssued) })
    });
    let result = Source::builder()
        .client_factory(factory)
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await;
    let error = result.unwrap_err();
    let cause = assert_timeout_wraps_cause(&error);
    assert!(
        matches!(cause, SourceError::Source(WorkloadApiError::NoIdentityIssued)),
        "unexpected cause: {cause:?}"
    );
    assert!(error.to_string().contains("no identity issued"));
    assert!(attempts.load(Ordering::SeqCst) >= 2);
}

#[tokio::test(start_paused = true)]
async fn initial_timeout_reports_last_failure_not_first_while_later_attempt_is_pending() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        let n = count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match n {
                0 => Err(WorkloadApiError::EmptyResponse),
                1 => Err(WorkloadApiError::NoIdentityIssued),
                _ => std::future::pending().await,
            }
        })
    });
    let error = Source::builder()
        .client_factory(factory)
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await
        .unwrap_err();
    // The third attempt was pending at the deadline; the cause is the second failure.
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let cause = assert_timeout_wraps_cause(&error);
    assert!(
        matches!(cause, SourceError::Source(WorkloadApiError::NoIdentityIssued)),
        "the most recent failure replaces earlier ones: {cause:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn terminal_error_after_recoverable_failure_is_returned_instead_of_timeout() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        let n = count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if n == 0 {
                Err(WorkloadApiError::EmptyResponse)
            } else {
                Err(WorkloadApiError::from_status(tonic::Status::invalid_argument(
                    "bad request",
                )))
            }
        })
    });
    let error = Source::builder()
        .client_factory(factory)
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await
        .unwrap_err();
    assert!(
        matches!(&error, SourceError::Source(e) if e.is_invalid_argument()),
        "the terminal error is returned, not a timeout wrapping the earlier failure: {error:?}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn initial_timeout_cause_keeps_server_status_code_without_server_text() {
    let factory: Factory = Arc::new(|| {
        Box::pin(async {
            let mut status = tonic::Status::with_details(
                tonic::Code::Unavailable,
                "agent warming up",
                b"startup-probe".as_slice().into(),
            );
            status
                .metadata_mut()
                .insert("failure-stage", "connect".parse().unwrap());
            Err(WorkloadApiError::from_status(status))
        })
    });
    let error = Source::builder()
        .client_factory(factory)
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await
        .unwrap_err();
    let cause = assert_timeout_wraps_cause(&error);
    assert!(matches!(cause, SourceError::Source(WorkloadApiError::Transport(_))));
    assert!(
        error.to_string().ends_with("gRPC status unavailable"),
        "the status is reported as the wrapped error reports it: {error}"
    );
    assert_omits_server_text(&error, "agent warming up");
    let status = grpc_status(&error);
    assert_eq!(status.code(), GrpcStatusCode::Unavailable);
    assert_eq!(status.message(), "agent warming up");
}

#[tokio::test(start_paused = true)]
async fn initial_timeout_cause_does_not_expose_endpoint_user_info() {
    let factory: Factory = Arc::new(|| {
        Box::pin(crate::WorkloadApiClient::connect_to(
            "tcp://user:secret@127.0.0.1:1",
        ))
    });
    let error = Source::builder()
        .client_factory(factory)
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await
        .unwrap_err();
    let cause = assert_timeout_wraps_cause(&error);
    assert!(
        matches!(
            cause,
            SourceError::Source(WorkloadApiError::Endpoint(EndpointError::HasUserInfo))
        ),
        "custom factory endpoint errors remain recoverable: {cause:?}"
    );
    let rendered = [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
        chain(&error).join(" | "),
    ];
    for text in rendered {
        assert!(!text.contains("secret"), "user info leaked: {text}");
        assert!(!text.contains("user:"), "user info leaked: {text}");
    }
}

#[tokio::test]
async fn unavailable_tcp_endpoint_recovers_without_rebuilding() {
    let unavailable = support::UnavailableTcp::new().await;
    let addr = unavailable.addr();
    let (tx, mut errors) = mpsc::channel(128);
    let build = Source::builder()
        .endpoint(format!("tcp://{addr}"))
        .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
        .metrics(Arc::new(Metrics(tx)))
        .build();
    tokio::pin!(build);
    tokio::select! { kind = errors.recv() => assert_eq!(kind.unwrap(), MetricsErrorKind::ClientCreation), _ = &mut build => panic!("service is absent") }
    let _server = support::serve(
        tokio::net::TcpListener::bind(addr).await.unwrap(),
        vec![Step::Valid],
    );
    let source = watchdog(build).await.unwrap();
    source.bundle_set().unwrap();
    watchdog(source.shutdown()).await.unwrap();
    drop(unavailable);
}

#[tokio::test]
async fn valid_unavailable_endpoint_keeps_initial_timeout() {
    let unavailable = support::UnavailableTcp::new().await;
    let addr = unavailable.addr();
    let (tx, mut errors) = mpsc::channel(128);
    let result = watchdog(
        Source::builder()
            .endpoint(format!("tcp://{addr}"))
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .initial_sync_timeout(Duration::from_millis(50))
            .metrics(Arc::new(Metrics(tx)))
            .build(),
    )
    .await;
    let error = result.unwrap_err();
    let cause = assert_timeout_wraps_cause(&error);
    assert!(
        matches!(cause, SourceError::Source(WorkloadApiError::Transport(_))),
        "client creation failure is the cause: {cause:?}"
    );
    assert_eq!(
        watchdog(errors.recv()).await.unwrap(),
        MetricsErrorKind::ClientCreation
    );
    drop(unavailable);
}

#[tokio::test]
async fn steady_state_bundle_key_with_path_preserves_last_accepted_revision() {
    let server = support::server(vec![
        Step::Valid,
        Step::ValidThenBundleKeyWithPath,
        Step::Valid,
    ])
    .await;
    let (tx, mut errors) = mpsc::channel(128);
    let source = watchdog(
        Source::builder()
            .endpoint(&server.endpoint)
            .reconnect_backoff(Duration::from_secs(30), Duration::from_secs(30))
            .metrics(Arc::new(Metrics(tx)))
            .build(),
    )
    .await
    .unwrap();

    // The supervisor has processed the second item by the time it reports the
    // parse error or observes EOF. The reconnect is held off by the backoff.
    let error = watchdog(errors.recv()).await.unwrap();
    let state = source.state();
    assert_eq!(state.revision(), 0);
    assert_eq!(source.updated().last(), 0);
    assert!(state.withdrawal().is_none());
    let bundles = source.bundle_set().unwrap();
    assert_eq!(bundles.len(), 1);
    assert!(bundles.get(&crate::TrustDomain::new("example.org").unwrap()).is_some());
    assert!(bundles
        .get(&crate::TrustDomain::new("foreign.example").unwrap())
        .is_none());
    assert_eq!(error, MetricsErrorKind::UpdateRejected);
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test]
async fn steady_state_unimplemented_retries_and_does_not_resurrect_withdrawn_material() {
    Box::pin(assert_steady_state_retry_preserves_permission(tonic::Code::Unimplemented)).await;
}

#[tokio::test]
async fn steady_state_invalid_argument_retries_and_does_not_resurrect_withdrawn_material() {
    Box::pin(assert_steady_state_retry_preserves_permission(tonic::Code::InvalidArgument)).await;
}

async fn assert_steady_state_retry_preserves_permission(status: tonic::Code) {
    for denied in [false, true] {
        for (failure, trailers) in [
            (Step::Headers(status), false),
            (Step::Trailers(status), true),
            (Step::ValidThenTrailers(status), true),
        ] {
            if denied && matches!(failure, Step::ValidThenTrailers(_)) {
                continue;
            }
            let mut steps = vec![Step::Valid];
            if denied {
                steps.push(Step::Headers(tonic::Code::PermissionDenied));
            }
            steps.extend([failure, Step::Valid]);
            let mut server = support::server(steps).await;
            let (tx, mut errors) = mpsc::channel(128);
            let source = watchdog(
                Source::builder()
                    .endpoint(&server.endpoint)
                    .reconnect_backoff(Duration::from_secs(30), Duration::from_secs(30))
                    .metrics(Arc::new(Metrics(tx)))
                    .build(),
            )
            .await
            .unwrap();
            watchdog(server.calls.recv()).await.unwrap(); // constructor RPC
            if denied {
                assert_eq!(
                    watchdog(errors.recv()).await.unwrap(),
                    MetricsErrorKind::PermissionDenied
                );
                assert!(matches!(
                    source.bundle_set(),
                    Err(SourceError::Withdrawn(_))
                ));
                assert!(source.state().withdrawal().is_some());
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                tokio::time::resume();
            }
            assert_eq!(
                watchdog(errors.recv()).await.unwrap(),
                if trailers {
                    MetricsErrorKind::StreamError
                } else {
                    MetricsErrorKind::StreamConnect
                }
            );
            let state = source.state();
            assert!(!state.is_closed());
            assert_eq!(state.withdrawal().is_some(), denied);
            assert_eq!(source.bundle_set().is_ok(), !denied);
            assert_eq!(state.revision(), u64::from(denied));
            assert_eq!(source.is_healthy(), !denied);
            let mut updates = source.updated();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::time::resume();
            if denied {
                watchdog(updates.changed()).await.unwrap();
                assert!(source.state().withdrawal().is_none());
                assert_eq!(source.state().revision(), 2);
            } else {
                // A valid replay is accepted without a material revision.
                for _ in 0..2 {
                    watchdog(server.calls.recv()).await.unwrap();
                }
                assert_eq!(source.state().revision(), 0);
            }
            watchdog(source.shutdown()).await.unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn invalid_fixed_scheme_returns_cause_instead_of_configured_timeout() {
    let result = Source::builder()
        .endpoint("invalid://fixed")
        .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
        .initial_sync_timeout(Duration::from_secs(5))
        .build()
        .await;
    assert!(
        matches!(
            result,
            Err(SourceError::Source(WorkloadApiError::Endpoint(
                EndpointError::InvalidScheme
            )))
        ),
        "expected the fixed endpoint cause, got {result:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn missing_unix_socket_recovers_without_rebuilding() {
    let socket = support::UnixSocket::new();
    let (tx, mut errors) = mpsc::channel(128);
    let build = Source::builder()
        .endpoint(socket.endpoint())
        .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
        .metrics(Arc::new(Metrics(tx)))
        .build();
    tokio::pin!(build);
    tokio::select! { kind = errors.recv() => assert_eq!(kind.unwrap(), MetricsErrorKind::ClientCreation), _ = &mut build => panic!("socket is absent") }
    let _server = support::serve_unix(&socket);
    let source = watchdog(build).await.unwrap();
    source.bundle_set().unwrap();
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test]
async fn unsuccessful_http2_handshake_remains_recoverable() {
    use tokio::io::AsyncWriteExt as _;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let build = Source::builder()
        .endpoint(format!("tcp://{addr}"))
        .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
        .build();
    tokio::pin!(build);
    let (mut peer, _) = tokio::select! {
        accepted = listener.accept() => accepted.unwrap(),
        _ = &mut build => panic!("HTTP/2 handshake is pending"),
    };
    // An HTTP/1 response aborts this attempt. Tonic can open the replacement
    // connection before that failure is reported, so keep accepting before
    // waiting for startup.
    peer.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    drop(peer);
    assert!(
        poll_once(build.as_mut()).await.is_pending(),
        "handshake interruption must remain retryable"
    );
    let _server = support::serve(listener, vec![Step::Valid]);
    let source = watchdog(build).await.unwrap();
    source.bundle_set().unwrap();
    watchdog(source.shutdown()).await.unwrap();
}

#[tokio::test]
async fn custom_factory_unimplemented_is_not_misattributed_to_required_rpc() {
    let server = support::server(vec![Step::Valid]).await;
    let endpoint = server.endpoint.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        let n = count.fetch_add(1, Ordering::SeqCst);
        let endpoint = endpoint.clone();
        Box::pin(async move {
            if n < 2 {
                Err(WorkloadApiError::from_status(tonic::Status::unimplemented(
                    "custom setup operation",
                )))
            } else {
                crate::WorkloadApiClient::connect_to(endpoint).await
            }
        })
    });
    let source = watchdog(
        Source::builder()
            .client_factory(factory)
            .reconnect_backoff(Duration::from_millis(1), Duration::from_millis(1))
            .build(),
    )
    .await
    .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    watchdog(source.shutdown()).await.unwrap();
}

/// Without the time driver the supervisor would panic on its first reconnect and close
/// the source. `build()` must fail in the caller, before any connection attempt.
#[test]
fn build_without_time_driver_fails_in_the_caller() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    let server = runtime.block_on(support::server(vec![Step::Valid]));
    let endpoint = server.endpoint.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let factory: Factory = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        let endpoint = endpoint.clone();
        Box::pin(async move { crate::WorkloadApiClient::connect_to(endpoint).await })
    });

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(Source::builder().client_factory(factory).build())
    }));

    let payload = outcome.expect_err("build() must not return a source that cannot reconnect");
    let message = payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .expect("panic payload is a string");
    assert!(
        message.contains("timers are disabled"),
        "unexpected panic: {message}"
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        0,
        "the runtime check comes before the Workload API is contacted"
    );
}

#[test]
fn build_with_every_driver_enabled_succeeds() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = support::server(vec![Step::Valid]).await;
        let endpoint = server.endpoint.clone();
        let factory: Factory = Arc::new(move || {
            let endpoint = endpoint.clone();
            Box::pin(async move { crate::WorkloadApiClient::connect_to(endpoint).await })
        });
        let source = watchdog(Source::builder().client_factory(factory).build())
            .await
            .unwrap();
        watchdog(source.shutdown()).await.unwrap();
    });
}
