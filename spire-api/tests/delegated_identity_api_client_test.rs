//! `DelegatedIdentityClient` against a running SPIRE agent, with the workloads that
//! `.github/workflows/scripts/run-spire.sh` registers. It also needs the agent's admin
//! socket, and the user running the tests has to be an authorized delegate.

#![expect(
    clippy::tests_outside_test_module,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11024"
)]
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11119"
)]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

mod integration_tests_delegate_identity_api_client {
    use futures::StreamExt as _;
    use spiffe::bundle::BundleSource as _;
    use spiffe::{JwtBundleSet, TrustDomain};
    use spire_api::{selectors, DelegateAttestationRequest, DelegatedIdentityClient};
    use std::process::Command;
    use std::sync::LazyLock;

    static TRUST_DOMAIN: LazyLock<TrustDomain> =
        LazyLock::new(|| TrustDomain::new("example.org").unwrap());

    fn get_uid() -> u32 {
        let mut uid = String::from_utf8(
            Command::new("id")
                .arg("-u")
                .output()
                .expect("could not get UID")
                .stdout,
        )
        .expect("could not parse to string");
        uid.truncate(uid.len() - 1);
        uid.parse().expect("could not parse uid to number")
    }

    async fn get_client() -> DelegatedIdentityClient {
        DelegatedIdentityClient::connect_env()
            .await
            .expect("failed to create client")
    }

    fn request_for_test_uid() -> DelegateAttestationRequest {
        DelegateAttestationRequest::for_selectors(vec![selectors::Selector::Unix(
            selectors::Unix::Uid(selectors::UnixId::new(get_uid() + 1)),
        )])
        .expect("test selector list is non-empty")
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn fetch_delegate_jwt_svid() {
        let client = get_client().await;
        let svid = client
            .fetch_jwt_svids(&["my_audience"], request_for_test_uid())
            .await
            .expect("Failed to fetch JWT SVID");
        match svid.as_slice() {
            [svid] => {
                assert_eq!(svid.audience(), &["my_audience"]);
            }
            svid => {
                panic!("expected 1 SVID, got {svid:?}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn fetch_delegate_x509_svid() {
        let client = get_client().await;
        let response = client
            .fetch_x509_svids(request_for_test_uid())
            .await
            .expect("Failed to fetch delegate SVID");
        let [svid] = response.svids() else {
            panic!("expected 1 SVID, got {response:?}");
        };
        assert_eq!(svid.cert_chain().len(), 1);
        assert_eq!(
            svid.spiffe_id().to_string(),
            "spiffe://example.org/different-process"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    #[expect(deprecated, reason = "checks the deprecated forwarder against SPIRE")]
    async fn fetch_delegate_x509_svid_deprecated() {
        let client = get_client().await;
        let svid = client
            .fetch_x509_svid(request_for_test_uid())
            .await
            .expect("Failed to fetch delegate SVID");
        assert_eq!(
            svid.spiffe_id().to_string(),
            "spiffe://example.org/different-process"
        );
    }

    // SPIRE answers selectors that match no registration entry with an empty
    // response, not PermissionDenied.
    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn fetch_delegate_x509_svids_for_an_unregistered_workload_is_empty() {
        let client = get_client().await;
        let request = DelegateAttestationRequest::for_selectors(vec![selectors::Selector::Unix(
            selectors::Unix::Uid(selectors::UnixId::new(get_uid() + 1000)),
        )])
        .expect("test selector list is non-empty");
        let response = client
            .fetch_x509_svids(request)
            .await
            .expect("no identity is not an error");
        assert!(response.is_empty(), "{response:?}");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn connect_to_rejects_tcp() {
        let result = DelegatedIdentityClient::connect_to("tcp://127.0.0.1:1").await;
        assert!(
            matches!(
                result,
                Err(spire_api::DelegatedIdentityError::NonUnixEndpoint)
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn stream_delegate_x509_svid() {
        let test_duration = std::time::Duration::from_secs(60);
        let client = get_client().await;
        let mut stream = client
            .stream_x509_svids(request_for_test_uid())
            .await
            .expect("Failed to fetch delegate SVID");

        let result = tokio::time::timeout(test_duration, stream.next())
            .await
            .expect("Test did not complete in the expected duration");
        let response = result.expect("empty result").expect("error in stream");
        let [svid] = response.svids() else {
            panic!("expected 1 SVID, got {response:?}");
        };
        assert_eq!(svid.cert_chain().len(), 1);
        assert_eq!(
            svid.spiffe_id().to_string(),
            "spiffe://example.org/different-process"
        );
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn fetch_delegated_x509_trust_bundles() {
        let client = get_client().await;
        let response = client
            .fetch_x509_bundles()
            .await
            .expect("Failed to fetch trust bundles");
        let _bundle: std::sync::Arc<_> = response.get(&TRUST_DOMAIN).expect("Failed to get bundle");
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn stream_delegated_x509_trust_bundles() {
        let test_duration = std::time::Duration::from_secs(60);
        let client = get_client().await;
        let mut stream = client
            .stream_x509_bundles()
            .await
            .expect("Failed to fetch trust bundles");

        let result = tokio::time::timeout(test_duration, stream.next())
            .await
            .expect("Test did not complete in the expected duration");
        let response = result.expect("empty result").expect("error in stream");
        let _bundle: std::sync::Arc<_> = response.get(&TRUST_DOMAIN).expect("Failed to get bundle");
    }

    async fn verify_jwt(client: &DelegatedIdentityClient, bundles: JwtBundleSet) {
        let svids = client
            .fetch_jwt_svids(&["my_audience"], request_for_test_uid())
            .await
            .expect("Failed to fetch JWT SVID");
        let svid = svids.first().expect("no items in jwt bundle list");
        let key_id = svid.key_id();

        let bundle = bundles.bundle_for_trust_domain(&TRUST_DOMAIN);
        let bundle = bundle
            .expect("Bundle was None")
            .expect("Failed to unwrap bundle");
        assert_eq!(bundle.trust_domain().as_ref(), TRUST_DOMAIN.as_ref());
        assert_eq!(bundle.find_jwt_authority(key_id).unwrap().key_id(), key_id);
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn fetch_delegated_jwt_trust_bundles() {
        let client = get_client().await;
        let response = client
            .fetch_jwt_bundles()
            .await
            .expect("Failed to fetch trust bundles");

        verify_jwt(&client, response).await;
    }

    #[tokio::test]
    #[ignore = "requires running SPIFFE Workload API"]
    async fn stream_delegated_jwt_trust_bundles() {
        let client = get_client().await;
        let test_duration = std::time::Duration::from_secs(60);
        let mut stream = client
            .stream_jwt_bundles()
            .await
            .expect("Failed to fetch trust bundles");

        let result = tokio::time::timeout(test_duration, stream.next())
            .await
            .expect("Test did not complete in the expected duration");

        verify_jwt(
            &client,
            result.expect("empty result").expect("error in stream"),
        )
        .await;
    }
}
