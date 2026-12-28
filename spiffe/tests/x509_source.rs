//! `X509Source` against a running SPIRE agent, with the workloads that
//! `.github/workflows/scripts/run-spire.sh` registers.

#![allow(unused_crate_dependencies, reason = "used in the library target")]

#[cfg(feature = "x509-source")]
#[expect(
    clippy::tests_outside_test_module,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11024"
)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11119"
)]
mod integration_tests_x509_source {
    use spiffe::workload_api::error::WorkloadApiError;
    use spiffe::x509_source::X509SourceBuilder;
    use spiffe::x509_source::{
        MetricsErrorKind, MetricsRecorder, ResourceLimits, SvidPicker, X509Source,
    };
    use spiffe::BundleSource as _;
    use spiffe::{SpiffeId, TrustDomain, WorkloadApiClient, X509Bundle, X509Svid};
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

    struct SecondSvidPicker;

    impl SvidPicker for SecondSvidPicker {
        fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
            (svids.len() > 1).then_some(1)
        }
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

    async fn get_source() -> X509Source {
        X509Source::new()
            .await
            .expect("Failed to create X509Source")
    }

    async fn wait_until_healthy(source: &X509Source) {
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
    async fn test_get_x509_svid() {
        let source = get_source().await;
        let svid = source.svid().expect("Failed to get X509Svid");

        let expected_ids = [spiffe_id_1(), spiffe_id_2()];
        assert!(
            expected_ids.contains(svid.spiffe_id()),
            "Unexpected SPIFFE ID: {:?}",
            svid.spiffe_id()
        );
        assert!(
            !svid.cert_chain().is_empty(),
            "Certificate chain should not be empty"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_try_svid() {
        let source = get_source().await;

        let svid = source
            .try_svid()
            .expect("try_svid() should return Some when healthy");
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Unexpected SPIFFE ID"
        );

        source.shutdown().await.unwrap();
        assert!(
            source.try_svid().is_none(),
            "try_svid() should return None after shutdown"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_get_bundle_for_trust_domain() {
        let source = get_source().await;
        let bundle: Arc<X509Bundle> = source
            .bundle_for_trust_domain(&trust_domain())
            .expect("Failed to get X509Bundle")
            .expect("No X509Bundle found");

        assert_eq!(bundle.trust_domain().as_ref(), trust_domain().as_ref());
        assert!(
            !bundle.authorities().is_empty(),
            "Bundle should have at least one authority"
        );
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
    async fn test_x509_context() {
        let source = get_source().await;
        let context = source.x509_context().expect("Failed to get X509Context");

        assert!(
            !context.svids().is_empty(),
            "Context should have at least one SVID"
        );

        let default_svid = context.default_svid();
        assert!(default_svid.is_some(), "Context should have a default SVID");

        assert!(
            !context.bundle_set().is_empty(),
            "Context should have bundles"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_is_healthy() {
        let source = get_source().await;

        // build() waits for initial sync, but the supervisor may need one scheduler poll
        // before is_healthy() reports runtime health.
        wait_until_healthy(&source).await;

        let svid_result = source.svid();
        assert!(
            svid_result.is_ok(),
            "If is_healthy() returns true, svid() should succeed"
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
        // then reconnects and may re-deliver the same X.509 material (possibly with SVIDs
        // reshuffled); that must also not notify.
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
    async fn test_x509_source_with_custom_picker_and_client() {
        type ClientFactory = Arc<
            dyn Fn() -> Pin<
                    Box<dyn Future<Output = Result<WorkloadApiClient, WorkloadApiError>> + Send>,
                > + Send
                + Sync,
        >;

        let factory: ClientFactory =
            Arc::new(|| Box::pin(async { WorkloadApiClient::connect_env().await }));

        let source = X509SourceBuilder::new()
            .client_factory(factory)
            .picker(SecondSvidPicker)
            .build()
            .await
            .unwrap();

        let svid = source.svid().expect("Failed to get X509Svid");

        let expected_ids = [spiffe_id_1(), spiffe_id_2()];
        assert!(
            expected_ids.contains(svid.spiffe_id()),
            "Unexpected SPIFFE ID"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_resource_limits() {
        let limits = ResourceLimits::new(Some(10), Some(10), Some(1024 * 1024));

        let source = X509SourceBuilder::new()
            .resource_limits(limits)
            .build()
            .await
            .unwrap();

        let svid = source.svid().unwrap();
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Should get SVID when limits are not exceeded"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_unlimited_resource_limits() {
        let limits = ResourceLimits::unlimited();

        let source = X509SourceBuilder::new()
            .resource_limits(limits)
            .build()
            .await
            .unwrap();

        let svid = source.svid().unwrap();
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Should get SVID with unlimited limits"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_metrics_recorder() {
        let metrics = Arc::new(TestMetricsRecorder::new());
        let update_notify = metrics.update_notify();

        let source = {
            let metrics = Arc::clone(&metrics);
            X509SourceBuilder::new()
                .metrics(metrics)
                .build()
                .await
                .unwrap()
        };

        let _svid = source.svid().unwrap();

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

        let result = X509SourceBuilder::new()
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
                Err(spiffe::x509_source::X509SourceError::InitialSyncTimeout { .. })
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
        let source = X509SourceBuilder::new()
            .shutdown_timeout(Some(Duration::from_secs(5)))
            .build()
            .await
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), source.shutdown()).await;

        assert!(result.is_ok(), "Shutdown should complete");
        result.unwrap().expect("Shutdown should succeed");

        assert!(source.svid().is_err(), "svid() should fail after shutdown");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_shutdown_idempotent() {
        let source = X509SourceBuilder::new()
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
        let source = X509SourceBuilder::new()
            .reconnect_backoff(Duration::from_millis(100), Duration::from_secs(5))
            .build()
            .await
            .unwrap();

        let svid = source.svid().unwrap();
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Should get SVID with custom backoff config"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_custom_endpoint() {
        let source = X509SourceBuilder::new()
            .endpoint("unix:/tmp/spire-agent/public/api.sock")
            .build()
            .await
            .unwrap();

        let svid = source.svid().unwrap();
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Should get SVID with custom endpoint"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_picker_selection() {
        let source = X509SourceBuilder::new()
            .picker(SecondSvidPicker)
            .build()
            .await
            .unwrap();

        let svid = source.svid().unwrap();
        // The agent decides the order, so the second SVID can have either ID.
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Picker should select a valid SVID"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_health_check_guarantees_svid_success() {
        let source = get_source().await;

        if source.is_healthy() {
            let svid_result = source.svid();
            assert!(
                svid_result.is_ok(),
                "is_healthy() returning true must guarantee svid() succeeds"
            );
        }

        for _ in 0..10 {
            if source.is_healthy() {
                assert!(
                    source.svid().is_ok(),
                    "is_healthy() must consistently guarantee svid() success"
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_update_notifications_sequence() {
        let source = get_source().await;
        let mut updates = source.updated();

        // Sequence starts at 0 and stays there until a genuine rotation.
        // A live SPIRE agent typically re-delivers equivalent material after the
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
        let source = X509SourceBuilder::new().build().await.unwrap();

        let svid = source.svid().unwrap();
        assert!(
            [spiffe_id_1(), spiffe_id_2()].contains(svid.spiffe_id()),
            "Should work with default builder configuration"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn test_context_after_shutdown() {
        let source = get_source().await;
        source.shutdown().await.unwrap();

        assert!(
            source.x509_context().is_err(),
            "x509_context() should fail after shutdown"
        );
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
                    Err(spiffe::x509_source::X509SourceError::Closed)
                ));
            }
            Err(spiffe::x509_source::X509SourceError::Closed) => {}
            Err(err) => panic!("Unexpected update error after shutdown: {err}"),
        }

        let seq_after = updates.last();
        assert_eq!(
            seq_before, seq_after,
            "Sequence should not change after shutdown"
        );
    }
}
