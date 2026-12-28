//! `JwtSource` against a running SPIRE agent, with the workloads that
//! `.github/workflows/scripts/run-spire.sh` registers.

#![allow(unused_crate_dependencies, reason = "used in the library target")]

#[cfg(feature = "jwt-source")]
#[expect(
    clippy::tests_outside_test_module,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11024"
)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11119"
)]
mod integration_tests_jwt_source {
    use spiffe::jwt_source::JwtSourceBuilder;
    use spiffe::jwt_source::{JwtSource, MetricsErrorKind, MetricsRecorder, ResourceLimits};
    use spiffe::workload_api::error::WorkloadApiError;
    use spiffe::BundleSource as _;
    use spiffe::{JwtBundle, SpiffeId, TrustDomain, WorkloadApiClient};
    use std::collections::HashMap;

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    fn spiffe_id_1() -> SpiffeId {
        SpiffeId::new("spiffe://example.org/myservice").unwrap()
    }

    fn spiffe_id_2() -> SpiffeId {
        SpiffeId::new("spiffe://example.org/myservice2").unwrap()
    }

    fn trust_domain() -> TrustDomain {
        TrustDomain::new("example.org").unwrap()
    }

    #[derive(Debug)]
    struct TestMetricsRecorder {
        updates: AtomicU64,
        reconnects: AtomicU64,
        errors: Mutex<HashMap<MetricsErrorKind, u64>>,
        update_notify: Arc<tokio::sync::Notify>,
    }

    impl MetricsRecorder for TestMetricsRecorder {
        fn record_update(&self) {
            self.updates.fetch_add(1, Ordering::Relaxed);
            self.update_notify.notify_one();
        }

        fn record_reconnect(&self) {
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }

        fn record_error(&self, kind: MetricsErrorKind) {
            *self.errors.lock().unwrap().entry(kind).or_insert(0) += 1;
        }
    }

    impl TestMetricsRecorder {
        fn new() -> Self {
            Self {
                updates: AtomicU64::new(0),
                reconnects: AtomicU64::new(0),
                errors: Mutex::new(HashMap::new()),
                update_notify: Arc::new(tokio::sync::Notify::new()),
            }
        }

        fn update_count(&self) -> u64 {
            self.updates.load(Ordering::Relaxed)
        }

        fn error_count(&self, kind: MetricsErrorKind) -> u64 {
            *self.errors.lock().unwrap().get(&kind).unwrap_or(&0)
        }

        fn errors(&self) -> HashMap<MetricsErrorKind, u64> {
            self.errors.lock().unwrap().clone()
        }

        fn update_notify(&self) -> Arc<tokio::sync::Notify> {
            Arc::clone(&self.update_notify)
        }
    }

    async fn get_source() -> JwtSource {
        JwtSource::new().await.expect("Failed to create JwtSource")
    }

    async fn wait_until_healthy(source: &JwtSource) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if source.is_healthy() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Source should become healthy after creation");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_get_bundle_for_trust_domain() {
        let source = get_source().await;
        let bundle: Arc<JwtBundle> = source
            .bundle_for_trust_domain(&trust_domain())
            .expect("Failed to get JwtBundle")
            .expect("No JwtBundle found");

        assert_eq!(bundle.trust_domain().as_ref(), trust_domain().as_ref());
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_try_bundle_for_trust_domain() {
        let source = get_source().await;

        let bundle = source
            .try_bundle_for_trust_domain(&trust_domain())
            .expect("try_bundle_for_trust_domain() should return Some when healthy");
        assert_eq!(bundle.trust_domain().as_ref(), trust_domain().as_ref());

        source.shutdown().await.unwrap();
        assert!(
            source
                .try_bundle_for_trust_domain(&trust_domain())
                .is_none(),
            "try_bundle_for_trust_domain() should return None after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_bundle_set() {
        let source = get_source().await;
        let bundle_set = source.bundle_set().expect("Failed to get bundle set");

        let bundle = bundle_set.get(&trust_domain());
        assert!(bundle.is_some(), "Bundle set should contain trust domain");
        assert_eq!(
            bundle.unwrap().trust_domain().as_ref(),
            trust_domain().as_ref()
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_fetch_jwt_svid() {
        let source = get_source().await;
        let audience = vec!["test-audience".to_string()];
        let svid = source
            .fetch_jwt_svid(&audience)
            .await
            .expect("Failed to get JWT SVID");

        let expected_ids = [spiffe_id_1(), spiffe_id_2()];
        assert!(
            expected_ids.contains(svid.spiffe_id()),
            "Unexpected SPIFFE ID: {:?}",
            svid.spiffe_id()
        );
        assert!(!svid.token().is_empty(), "JWT token should not be empty");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_fetch_jwt_svid_for() {
        let source = get_source().await;
        let audience = vec!["test-audience".to_string()];
        let svid = source
            .fetch_jwt_svid_for(&audience, &spiffe_id_1())
            .await
            .expect("Failed to get JWT SVID for ID");

        assert_eq!(svid.spiffe_id(), &spiffe_id_1());
        assert!(!svid.token().is_empty(), "JWT token should not be empty");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_is_healthy() {
        let source = get_source().await;

        // build() waits for initial sync, but the supervisor may need one scheduler poll
        // before is_healthy() reports runtime health.
        wait_until_healthy(&source).await;

        let bundle_result = source.bundle_for_trust_domain(&trust_domain());
        assert!(
            bundle_result.is_ok(),
            "If is_healthy() returns true, bundle_for_trust_domain() should succeed"
        );

        source.shutdown().await.unwrap();
        assert!(
            !source.is_healthy(),
            "Source should be unhealthy after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_source_updates() {
        let source = get_source().await;
        let mut updates = source.updated();

        // Construction completes after initial sync, which does not notify. The supervisor
        // then reconnects and may re-deliver the same bundle set; that must also not notify.
        assert_eq!(
            updates.last(),
            0,
            "sequence should remain 0 after initial sync"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), updates.changed())
                .await
                .is_err(),
            "unchanged material re-delivered on reconnect must not bump the sequence"
        );
        assert_eq!(updates.last(), 0);
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_jwt_source_with_custom_client() {
        type ClientFactory = Arc<
            dyn Fn() -> Pin<
                    Box<dyn Future<Output = Result<WorkloadApiClient, WorkloadApiError>> + Send>,
                > + Send
                + Sync,
        >;

        let factory: ClientFactory =
            Arc::new(|| Box::pin(async { WorkloadApiClient::connect_env().await }));

        let source = JwtSourceBuilder::new()
            .client_factory(factory)
            .build()
            .await
            .unwrap();

        let bundle = source
            .bundle_for_trust_domain(&trust_domain())
            .unwrap()
            .expect("No JwtBundle found");
        assert_eq!(bundle.trust_domain().as_ref(), trust_domain().as_ref());
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_resource_limits() {
        let limits = ResourceLimits::new(Some(10), Some(1024 * 1024));

        let source = JwtSourceBuilder::new()
            .resource_limits(limits)
            .build()
            .await
            .unwrap();

        let bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();
        assert!(
            bundle.is_some(),
            "Should get bundle when limits are not exceeded"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_unlimited_resource_limits() {
        let limits = ResourceLimits::unlimited();

        let source = JwtSourceBuilder::new()
            .resource_limits(limits)
            .build()
            .await
            .unwrap();

        let bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();
        assert!(bundle.is_some(), "Should get bundle with unlimited limits");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_metrics_recorder() {
        let metrics = Arc::new(TestMetricsRecorder::new());
        let update_notify = metrics.update_notify();

        let source = {
            let metrics = Arc::clone(&metrics);
            JwtSourceBuilder::new()
                .metrics(metrics)
                .build()
                .await
                .unwrap()
        };

        let _bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();

        // Initial sync does not record an update. The post-construction reconnect may
        // re-deliver identical material; that must also not record an update.
        // (Genuine rotations are covered by unit tests around apply_update.)
        assert_eq!(
            metrics.update_count(),
            0,
            "initial sync must not record an update"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), update_notify.notified())
                .await
                .is_err(),
            "unchanged material re-delivered on reconnect must not record an update"
        );
        assert_eq!(metrics.update_count(), 0);
        assert!(source.is_healthy());
        assert_eq!(
            metrics.errors(),
            HashMap::new(),
            "a healthy source must not record an error"
        );
    }

    /// Needs no agent: the client factory always fails. The clock is paused and the backoff has
    /// no room for jitter, so the attempts are at 0 s and 1 s.
    #[tokio::test(start_paused = true)]
    async fn test_metrics_recorder_counts_errors() {
        let metrics = Arc::new(TestMetricsRecorder::new());

        let result = JwtSourceBuilder::new()
            .client_factory(Arc::new(|| {
                Box::pin(async { Err(WorkloadApiError::EmptyResponse) })
            }))
            .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(1))
            .initial_sync_timeout(Duration::from_millis(1500))
            .metrics(Arc::<TestMetricsRecorder>::clone(&metrics))
            .build()
            .await;

        assert!(
            matches!(
                result,
                Err(spiffe::jwt_source::JwtSourceError::InitialSyncTimeout { .. })
            ),
            "unexpected result: {result:?}"
        );
        // Each failed attempt records its specific kind and the umbrella kind.
        assert_eq!(metrics.error_count(MetricsErrorKind::ClientCreation), 2);
        assert_eq!(metrics.error_count(MetricsErrorKind::InitialSyncFailed), 2);
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_shutdown_with_timeout() {
        let source = JwtSourceBuilder::new()
            .shutdown_timeout(Some(Duration::from_secs(5)))
            .build()
            .await
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), source.shutdown()).await;

        assert!(result.is_ok(), "Shutdown should complete");
        result.unwrap().expect("Shutdown should succeed");

        assert!(
            source.bundle_for_trust_domain(&trust_domain()).is_err(),
            "bundle_for_trust_domain() should fail after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_shutdown_idempotent() {
        let source = JwtSourceBuilder::new()
            .shutdown_timeout(Some(Duration::from_secs(5)))
            .build()
            .await
            .unwrap();

        source.shutdown().await.unwrap();

        let result = source.shutdown().await;
        assert!(result.is_ok(), "Shutdown should be idempotent");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_reconnect_backoff_config() {
        let source = JwtSourceBuilder::new()
            .reconnect_backoff(Duration::from_millis(100), Duration::from_secs(5))
            .build()
            .await
            .unwrap();

        let bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();
        assert!(
            bundle.is_some(),
            "Should get bundle with custom backoff config"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_custom_endpoint() {
        let source = JwtSourceBuilder::new()
            .endpoint("unix:/tmp/spire-agent/public/api.sock")
            .build()
            .await
            .unwrap();

        let bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();
        assert!(bundle.is_some(), "Should get bundle with custom endpoint");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_health_check_guarantees_bundle_success() {
        let source = get_source().await;

        if source.is_healthy() {
            let bundle_result = source.bundle_for_trust_domain(&trust_domain());
            assert!(
                bundle_result.is_ok(),
                "is_healthy() returning true must guarantee bundle_for_trust_domain() succeeds"
            );
        }

        for _ in 0..10 {
            if source.is_healthy() {
                assert!(
                    source.bundle_for_trust_domain(&trust_domain()).is_ok(),
                    "is_healthy() must consistently guarantee bundle_for_trust_domain() success"
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_update_notifications_sequence() {
        let source = get_source().await;
        let mut updates = source.updated();

        // Sequence starts at 0 and stays there until a genuine bundle rotation.
        // A live SPIRE agent typically re-delivers identical material after the
        // post-construction reconnect; that must not advance the sequence.
        assert_eq!(updates.last(), 0);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), updates.changed())
                .await
                .is_err(),
            "sequence must not advance without a genuine rotation"
        );
        assert_eq!(updates.last(), 0);
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_multiple_update_receivers() {
        let source = get_source().await;
        let mut updates1 = source.updated();
        let updates2 = source.updated();

        let initial_seq1 = updates1.last();
        let initial_seq2 = updates2.last();

        assert_eq!(
            initial_seq1, initial_seq2,
            "Receivers should start with same sequence"
        );
        assert_eq!(initial_seq1, 0);

        // No spurious reconnect notification should desynchronize them.
        assert!(
            tokio::time::timeout(Duration::from_secs(2), updates1.changed())
                .await
                .is_err(),
            "unchanged material must not notify either receiver"
        );
        assert_eq!(
            updates1.last(),
            updates2.last(),
            "All receivers should see the same sequence number"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_builder_defaults() {
        let source = JwtSourceBuilder::new().build().await.unwrap();

        let bundle = source.bundle_for_trust_domain(&trust_domain()).unwrap();
        assert!(
            bundle.is_some(),
            "Should work with default builder configuration"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_bundle_set_after_shutdown() {
        let source = get_source().await;
        source.shutdown().await.unwrap();

        assert!(
            source.bundle_set().is_err(),
            "bundle_set() should fail after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_updated_after_shutdown() {
        let source = get_source().await;
        let mut updates = source.updated();

        source.shutdown().await.unwrap();

        let seq_before = updates.last();

        let seq_immediate = updates.last();
        assert_eq!(
            seq_before, seq_immediate,
            "Sequence should not change immediately after shutdown"
        );

        let result = tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .expect("changed() should report closure after shutdown");
        match result {
            Ok(seq) => {
                assert_eq!(
                    seq, seq_before,
                    "Only an already-pending update may be observed after shutdown"
                );

                let closed = tokio::time::timeout(Duration::from_secs(1), updates.changed())
                    .await
                    .expect("changed() should report closure after pending update");
                assert!(matches!(
                    closed,
                    Err(spiffe::jwt_source::JwtSourceError::Closed)
                ));
            }
            Err(spiffe::jwt_source::JwtSourceError::Closed) => {}
            Err(err) => panic!("Unexpected update error after shutdown: {err}"),
        }

        let seq_after = updates.last();
        assert_eq!(
            seq_before, seq_after,
            "Sequence should not change after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_fetch_jwt_svid_after_shutdown() {
        let source = get_source().await;
        source.shutdown().await.unwrap();

        let audience = vec!["test-audience".to_string()];
        let result = source.fetch_jwt_svid(&audience).await;

        assert!(
            result.is_err(),
            "fetch_jwt_svid() should fail after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_fetch_jwt_svid_for_after_shutdown() {
        let source = get_source().await;
        source.shutdown().await.unwrap();

        let audience = vec!["test-audience".to_string()];
        let result = source.fetch_jwt_svid_for(&audience, &spiffe_id_1()).await;

        assert!(
            result.is_err(),
            "fetch_jwt_svid_for() should fail after shutdown"
        );
    }
}
