//! Public RPC regressions against generated protobuf messages over tonic/HTTP2.
use super::WorkloadApiClient;
use crate::workload_api::pb::workload::*;
use crate::WorkloadApiError;
use futures::StreamExt as _;
use std::collections::HashMap;
use tonic::codegen::http;

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// Requests are decoded using the actual RPC request type, including unary fields.
async fn streaming<Q, R>(
    req: http::Request<tonic::body::Body>,
    response: R,
) -> http::Response<tonic::body::Body>
where
    Q: prost::Message + Default + Send + 'static,
    R: prost::Message + Default + Clone + Send + Sync + 'static,
{
    let handler = tower::service_fn(move |_: tonic::Request<Q>| {
        let response = response.clone();
        async move {
            Ok::<_, tonic::Status>(tonic::Response::new(futures::stream::iter([Ok(response)])))
        }
    });
    tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
        .server_streaming(handler, req)
        .await
}

async fn unary<Q, R>(
    req: http::Request<tonic::body::Body>,
    response: Result<R, tonic::Status>,
) -> http::Response<tonic::body::Body>
where
    Q: prost::Message + Default + Send + 'static,
    R: prost::Message + Default + Clone + Send + Sync + 'static,
{
    let handler = tower::service_fn(move |_: tonic::Request<Q>| {
        let response = response.clone();
        async move { response.map(tonic::Response::new) }
    });
    tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
        .unary(handler, req)
        .await
}

#[derive(Clone, Default)]
struct Responses {
    x509: X509svidResponse,
    x509_bundles: X509BundlesResponse,
    jwt: JwtsvidResponse,
    jwt_bundles: JwtBundlesResponse,
    validation: Option<Result<ValidateJwtsvidResponse, tonic::Status>>,
    jwt_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Each JWT-SVID request the server received, in order.
    jwt_request_log: std::sync::Arc<std::sync::Mutex<Vec<JwtsvidRequest>>>,
    validation_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

async fn client(responses: Responses) -> (WorkloadApiClient, Server) {
    let service = tower::service_fn(move |req: http::Request<tonic::body::Body>| {
        let responses = responses.clone();
        async move {
            let reply = match req.uri().path() {
                "/SpiffeWorkloadAPI/FetchX509SVID" => {
                    streaming::<X509svidRequest, _>(req, responses.x509).await
                }
                "/SpiffeWorkloadAPI/FetchX509Bundles" => {
                    streaming::<X509BundlesRequest, _>(req, responses.x509_bundles).await
                }
                "/SpiffeWorkloadAPI/FetchJWTSVID" => {
                    responses
                        .jwt_requests
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let log = responses.jwt_request_log;
                    let jwt = responses.jwt;
                    let handler =
                        tower::service_fn(move |request: tonic::Request<JwtsvidRequest>| {
                            log.lock().unwrap().push(request.into_inner());
                            let jwt = jwt.clone();
                            async move { Ok::<_, tonic::Status>(tonic::Response::new(jwt)) }
                        });
                    tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(handler, req)
                        .await
                }
                "/SpiffeWorkloadAPI/FetchJWTBundles" => {
                    streaming::<JwtBundlesRequest, _>(req, responses.jwt_bundles).await
                }
                "/SpiffeWorkloadAPI/ValidateJWTSVID" => {
                    responses
                        .validation_requests
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    unary::<ValidateJwtsvidRequest, _>(req, responses.validation.unwrap()).await
                }
                path => panic!("unexpected RPC {path}"),
            };
            Ok::<_, std::convert::Infallible>(reply)
        }
    });
    let (io_tx, io_rx) = tokio::sync::mpsc::unbounded_channel();
    let incoming = futures::stream::unfold(io_rx, async |mut rx| {
        rx.recv().await.map(|io| (Ok::<_, std::io::Error>(io), rx))
    });
    let server = Server(tokio::spawn(async move {
        tonic::transport::Server::builder()
            .serve_with_incoming(service, incoming)
            .await
            .unwrap();
    }));
    let channel = tonic::transport::Endpoint::from_static("http://localhost")
        .connect_with_connector(tower::service_fn(move |_| {
            let (a, b) = tokio::io::duplex(64 * 1024);
            io_tx.send(b).unwrap();
            async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(a)) }
        }))
        .await
        .unwrap();
    (
        WorkloadApiClient::from_channel("tcp://127.0.0.1:1".parse().unwrap(), channel, None),
        server,
    )
}

fn missing<T>(result: Result<T, WorkloadApiError>, field: &'static str) {
    let error = result.err().expect("required field must be rejected");
    assert!(
        matches!(error, WorkloadApiError::MissingRequiredField { field: actual } if actual == field),
        "expected missing {field}"
    );
}

fn invalid<T>(result: Result<T, WorkloadApiError>, field: &'static str) {
    let error = result.err().expect("invalid response must be rejected");
    assert!(
        matches!(error, WorkloadApiError::InvalidResponseField { field: actual } if actual == field),
        "expected invalid {field}, got {error}"
    );
}

#[cfg(feature = "x509")]
fn x509() -> X509svidResponse {
    X509svidResponse {
        svids: vec![X509svid {
            spiffe_id: "spiffe://example.org/service".into(),
            x509_svid: include_bytes!("../../../tests/testdata/svid/x509/1-svid-chain.der")
                .to_vec()
                .into(),
            x509_svid_key: include_bytes!("../../../tests/testdata/svid/x509/1-key.der")
                .to_vec()
                .into(),
            bundle: include_bytes!("../../../tests/testdata/bundle/x509/cert1.der")
                .to_vec()
                .into(),
            hint: String::new(),
        }],
        ..Default::default()
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_public_methods_reject_every_missing_required_field() {
    for second in [false, true] {
        for field in ["spiffe_id", "x509_svid", "x509_svid_key", "bundle"] {
            let mut response = x509();
            if second {
                response.svids.push(response.svids.first().unwrap().clone());
            }
            let entry = response.svids.last_mut().unwrap();
            match field {
                "spiffe_id" => entry.spiffe_id.clear(),
                "x509_svid" => entry.x509_svid = prost::bytes::Bytes::new(),
                "x509_svid_key" => entry.x509_svid_key = prost::bytes::Bytes::new(),
                "bundle" => entry.bundle = prost::bytes::Bytes::new(),
                _ => panic!("unexpected field"),
            }
            let field = match field {
                "spiffe_id" => "X509SVID.spiffe_id",
                "x509_svid" => "X509SVID.x509_svid",
                "x509_svid_key" => "X509SVID.x509_svid_key",
                _ => "X509SVID.bundle",
            };
            let (client, _server) = client(Responses {
                x509: response,
                ..Default::default()
            })
            .await;
            missing(client.fetch_x509_svid().await, field);
            missing(client.fetch_all_x509_svids().await, field);
            missing(client.fetch_x509_context().await, field);
            missing(
                client
                    .stream_x509_svids()
                    .await
                    .unwrap()
                    .next()
                    .await
                    .unwrap(),
                field,
            );
            missing(
                client
                    .stream_x509_contexts()
                    .await
                    .unwrap()
                    .next()
                    .await
                    .unwrap(),
                field,
            );
        }
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_public_methods_reject_empty_required_svid_list() {
    let (client, _server) = client(Responses::default()).await;
    missing(client.fetch_x509_svid().await, "X509SVIDResponse.svids");
    missing(
        client.fetch_all_x509_svids().await,
        "X509SVIDResponse.svids",
    );
    missing(client.fetch_x509_context().await, "X509SVIDResponse.svids");
    missing(
        client
            .stream_x509_svids()
            .await
            .unwrap()
            .next()
            .await
            .unwrap(),
        "X509SVIDResponse.svids",
    );
    missing(
        client
            .stream_x509_contexts()
            .await
            .unwrap()
            .next()
            .await
            .unwrap(),
        "X509SVIDResponse.svids",
    );
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_public_methods_accept_valid_entries_and_optional_federation_removal() {
    for multiple in [false, true] {
        let mut response = x509();
        if multiple {
            let mut second = response.svids.first().unwrap().clone();
            second.hint = "second".into();
            response.svids.push(second);
        }
        // Wire identity is metadata; the certificate remains the identity source.
        response.svids.first_mut().unwrap().spiffe_id = "spiffe://other.example/metadata".into();
        let (client, _server) = client(Responses {
            x509: response,
            ..Default::default()
        })
        .await;
        let svid = client.fetch_x509_svid().await.unwrap();
        assert_eq!(svid.spiffe_id().to_string(), "spiffe://example.org/service");
        assert_eq!(
            client.fetch_all_x509_svids().await.unwrap().len(),
            if multiple { 2 } else { 1 }
        );
        let context = client.fetch_x509_context().await.unwrap();
        assert_eq!(context.bundle_set().len(), 1);
        client
            .stream_x509_svids()
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
        client
            .stream_x509_contexts()
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_public_methods_reject_malformed_later_material() {
    for field in ["certificate", "key", "bundle"] {
        let mut response = x509();
        let mut second = response.svids.first().unwrap().clone();
        match field {
            "certificate" => second.x509_svid = b"invalid".to_vec().into(),
            "key" => second.x509_svid_key = b"invalid".to_vec().into(),
            _ => second.bundle = b"invalid".to_vec().into(),
        }
        response.svids.push(second);
        let (client, _server) = client(Responses {
            x509: response,
            ..Default::default()
        })
        .await;
        for error in [
            client.fetch_x509_svid().await.unwrap_err(),
            client.fetch_all_x509_svids().await.unwrap_err(),
            client.fetch_x509_context().await.unwrap_err(),
        ] {
            if field == "bundle" {
                assert!(matches!(error, WorkloadApiError::X509Bundle(_)));
            } else {
                assert!(matches!(error, WorkloadApiError::X509Svid(_)));
            }
        }
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_context_public_methods_reject_ambiguous_bundles() {
    let first_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der").as_slice();
    let second_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert2.der").as_slice();

    let mut conflicting_local = x509();
    let mut second = conflicting_local.svids.first().unwrap().clone();
    second.hint = "second".into();
    second.bundle = second_ca.to_vec().into();
    conflicting_local.svids.push(second);

    let mut local_federated_overlap = x509();
    local_federated_overlap
        .federated_bundles
        .insert("spiffe://EXAMPLE.org".into(), second_ca.to_vec().into());
    let mut overlap_with_malformed_value = local_federated_overlap.clone();
    overlap_with_malformed_value.federated_bundles.insert(
        "spiffe://foreign.example".into(),
        b"invalid".to_vec().into(),
    );

    let mut duplicate_federated = x509();
    duplicate_federated.federated_bundles = HashMap::from([
        ("spiffe://foreign.example".into(), first_ca.to_vec().into()),
        ("FOREIGN.example".into(), second_ca.to_vec().into()),
    ]);
    let mut duplicates_with_malformed_values = duplicate_federated.clone();
    for value in duplicates_with_malformed_values
        .federated_bundles
        .values_mut()
    {
        *value = b"invalid".to_vec().into();
    }

    for (response, field) in [
        (conflicting_local, "X509SVID.bundle"),
        (
            local_federated_overlap,
            "X509SVIDResponse.federated_bundles",
        ),
        (
            overlap_with_malformed_value,
            "X509SVIDResponse.federated_bundles",
        ),
        (duplicate_federated, "X509SVIDResponse.federated_bundles"),
        (
            duplicates_with_malformed_values,
            "X509SVIDResponse.federated_bundles",
        ),
    ] {
        let (client, _server) = client(Responses {
            x509: response,
            ..Default::default()
        })
        .await;
        invalid(client.fetch_x509_context().await, field);
        invalid(
            client
                .stream_x509_contexts()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
            field,
        );
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_context_public_methods_require_pathless_bundle_keys() {
    let domain = crate::TrustDomain::new("foreign.example").unwrap();
    for (key, valid) in [
        ("SpIfFe://FOREIGN.example", true),
        ("FOREIGN.example", true),
        ("spiffe://foreign.example/service", false),
        ("SpIfFe://FOREIGN.example/", false),
        ("spiffe://foreign.example/../service", false),
    ] {
        let mut response = x509();
        let bundle = response.svids.first().unwrap().bundle.clone();
        response.federated_bundles.insert(key.into(), bundle);
        let (client, _server) = client(Responses {
            x509: response,
            ..Default::default()
        })
        .await;
        for result in [
            client.fetch_x509_context().await,
            client
                .stream_x509_contexts()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
        ] {
            if valid {
                assert!(result.unwrap().bundle_set().get(&domain).is_some());
            } else {
                invalid(result, "X509SVIDResponse.federated_bundles");
            }
        }

        // SVID-only methods do not consume the federation map.
        client.fetch_x509_svid().await.unwrap();
        client.fetch_all_x509_svids().await.unwrap();
        client
            .stream_x509_svids()
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_context_accepts_reordered_local_bundle_authorities() {
    let first_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der").as_slice();
    let second_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert2.der").as_slice();
    let mut response = x509();
    let first = response.svids.first_mut().unwrap();
    first.bundle = [first_ca, second_ca].concat().into();
    let mut second = first.clone();
    second.hint = "second".into();
    second.bundle = [second_ca, first_ca].concat().into();
    response.svids.push(second);
    let (client, _server) = client(Responses {
        x509: response,
        ..Default::default()
    })
    .await;
    let context = client.fetch_x509_context().await.unwrap();
    assert_eq!(context.svids().len(), 2);
    assert_eq!(context.bundle_set().len(), 1);
    let (_, bundle) = context.bundle_set().iter().next().unwrap();
    assert_eq!(bundle.authorities().len(), 2);
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_bundle_public_methods_validate_required_map_and_all_entries() {
    let (client, _server) = client(Responses::default()).await;
    missing(
        client.fetch_x509_bundles().await,
        "X509BundlesResponse.bundles",
    );
    missing(
        client
            .stream_x509_bundles()
            .await
            .unwrap()
            .next()
            .await
            .unwrap(),
        "X509BundlesResponse.bundles",
    );
    for malformed in [false, true] {
        let bundle = x509().svids.remove(0).bundle;
        let response = X509BundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), bundle.clone()),
                (
                    "federated.example.org".into(),
                    if malformed {
                        b"invalid".to_vec().into()
                    } else {
                        bundle
                    },
                ),
            ]),
            ..Default::default()
        };
        let (client, _server) = self::client(Responses {
            x509_bundles: response,
            ..Default::default()
        })
        .await;
        let fetched = client.fetch_x509_bundles().await;
        let streamed = client
            .stream_x509_bundles()
            .await
            .unwrap()
            .next()
            .await
            .unwrap();
        for result in [fetched, streamed] {
            if malformed {
                assert!(matches!(result, Err(WorkloadApiError::X509Bundle(_))));
            } else {
                assert_eq!(result.unwrap().len(), 2);
            }
        }
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_bundle_public_methods_require_pathless_bundle_keys() {
    let domain = crate::TrustDomain::new("example.org").unwrap();
    for (key, valid) in [
        ("SpIfFe://EXAMPLE.org", true),
        ("EXAMPLE.org", true),
        ("spiffe://example.org/service", false),
        ("SpIfFe://EXAMPLE.org/", false),
        ("spiffe://example.org/../service", false),
    ] {
        let response = X509BundlesResponse {
            bundles: HashMap::from([(key.into(), x509().svids.remove(0).bundle)]),
            ..Default::default()
        };
        let (client, _server) = client(Responses {
            x509_bundles: response,
            ..Default::default()
        })
        .await;
        for result in [
            client.fetch_x509_bundles().await,
            client
                .stream_x509_bundles()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
        ] {
            if valid {
                assert!(result.unwrap().get(&domain).is_some());
            } else {
                invalid(result, "X509BundlesResponse.bundles");
            }
        }
    }
}

#[cfg(feature = "x509")]
#[tokio::test]
async fn x509_bundle_public_methods_reject_duplicate_normalized_keys() {
    let first_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert1.der").as_slice();
    let second_ca = include_bytes!("../../../tests/testdata/bundle/x509/cert2.der").as_slice();
    for (first, second) in [
        (first_ca, second_ca),
        (first_ca, b"invalid"),
        (b"invalid", b"invalid"),
    ] {
        let response = X509BundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), first.to_vec().into()),
                ("EXAMPLE.org".into(), second.to_vec().into()),
            ]),
            ..Default::default()
        };
        let (client, _server) = client(Responses {
            x509_bundles: response,
            ..Default::default()
        })
        .await;
        let field = "X509BundlesResponse.bundles";
        invalid(client.fetch_x509_bundles().await, field);
        invalid(
            client
                .stream_x509_bundles()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
            field,
        );
    }
}

#[cfg(feature = "jwt")]
fn token() -> String {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/testdata/jwt/authority-policy.json"
    ))
    .unwrap();
    fixtures
        .get(0)
        .unwrap()
        .get("token")
        .unwrap()
        .as_str()
        .unwrap()
        .into()
}

#[cfg(feature = "jwt")]
fn jwt() -> JwtsvidResponse {
    JwtsvidResponse {
        svids: vec![Jwtsvid {
            spiffe_id: "spiffe://example.org/workload".into(),
            svid: token(),
            hint: String::new(),
        }],
    }
}

/// The SPIFFE ID the `token()` fixture is issued to.
#[cfg(feature = "jwt")]
fn token_subject() -> crate::SpiffeId {
    crate::JwtSvid::parse_insecure(&token())
        .unwrap()
        .spiffe_id()
        .clone()
}

/// `fetch_jwt_svid` without an ID, `fetch_jwt_svid_for` with one.
#[cfg(feature = "jwt")]
async fn fetch_one(
    client: &WorkloadApiClient,
    audience: &[&str],
    id: Option<&crate::SpiffeId>,
) -> Result<crate::JwtSvid, WorkloadApiError> {
    match id {
        None => client.fetch_jwt_svid(audience).await,
        Some(id) => client.fetch_jwt_svid_for(audience, id).await,
    }
}

/// `fetch_all_jwt_svids` without an ID, `fetch_all_jwt_svids_for` with one.
#[cfg(feature = "jwt")]
async fn fetch_all(
    client: &WorkloadApiClient,
    audience: &[&str],
    id: Option<&crate::SpiffeId>,
) -> Result<Vec<crate::JwtSvid>, WorkloadApiError> {
    match id {
        None => client.fetch_all_jwt_svids(audience).await,
        Some(id) => client.fetch_all_jwt_svids_for(audience, id).await,
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_public_methods_reject_every_missing_required_field() {
    let id = token_subject();
    for second in [false, true] {
        for field in ["JWTSVID.spiffe_id", "JWTSVID.svid"] {
            let mut response = jwt();
            if second {
                response.svids.push(response.svids.first().unwrap().clone());
            }
            let entry = response.svids.last_mut().unwrap();
            if field == "JWTSVID.spiffe_id" {
                entry.spiffe_id.clear();
            } else {
                entry.svid.clear();
            }
            let (client, _server) = client(Responses {
                jwt: response,
                ..Default::default()
            })
            .await;
            for id in [None, Some(&id)] {
                missing(fetch_one(&client, &["receiver"], id).await, field);
                missing(fetch_all(&client, &["receiver"], id).await, field);
            }
            missing(
                client.fetch_jwt_svid_by_hint(["receiver"], "second").await,
                field,
            );
        }
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_public_methods_reject_empty_required_svid_list() {
    let (client, _server) = client(Responses::default()).await;
    let id = token_subject();
    for id in [None, Some(&id)] {
        missing(
            fetch_one(&client, &["receiver"], id).await,
            "JWTSVIDResponse.svids",
        );
        missing(
            fetch_all(&client, &["receiver"], id).await,
            "JWTSVIDResponse.svids",
        );
    }
    missing(
        client.fetch_jwt_svid_by_hint(["receiver"], "second").await,
        "JWTSVIDResponse.svids",
    );
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_public_methods_preserve_parse_only_selection_and_hints() {
    for multiple in [false, true] {
        let mut response = jwt();
        // A valid metadata ID need not be made equal to the parsed token subject.
        response.svids.first_mut().unwrap().spiffe_id = "spiffe://other.example/metadata".into();
        if multiple {
            let mut second = response.svids.first().unwrap().clone();
            second.hint = "second".into();
            response.svids.push(second);
        }
        let (client, _server) = client(Responses {
            jwt: response,
            ..Default::default()
        })
        .await;
        let expected = crate::JwtSvid::parse_insecure(&token()).unwrap();
        assert_eq!(client.fetch_jwt_svid(["receiver"]).await.unwrap(), expected);
        assert_eq!(
            client
                .fetch_all_jwt_svids(["receiver"])
                .await
                .unwrap()
                .len(),
            if multiple { 2 } else { 1 }
        );
        if multiple {
            assert_eq!(
                client
                    .fetch_jwt_svid_by_hint(["receiver"], "second")
                    .await
                    .unwrap()
                    .hint(),
                Some("second")
            );
        }
    }
}

#[cfg(feature = "jwt")]
fn jwt_with_distinct_subjects() -> JwtsvidResponse {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    let mut response = jwt();
    let first = response.svids.first_mut().unwrap();
    first.hint = "first".into();
    let header = first.svid.split('.').next().unwrap();
    let claims = Base64UrlUnpadded::encode_string(
        br#"{"sub":"spiffe://example.org/second","aud":"receiver","exp":4294967295}"#,
    );
    let svid = format!("{header}.{claims}.sig");
    response.svids.push(Jwtsvid {
        spiffe_id: "spiffe://example.org/second".into(),
        svid,
        hint: "second".into(),
    });
    response
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_public_methods_select_in_response_order_without_requested_id() {
    let mut response = jwt_with_distinct_subjects();
    let first_id = token_subject();
    let second_id = crate::SpiffeId::new("spiffe://example.org/second").unwrap();
    assert_ne!(first_id, second_id);

    let mut expected = [&first_id, &second_id];
    for _ in 0..2 {
        let (client, _server) = client(Responses {
            jwt: response.clone(),
            ..Default::default()
        })
        .await;
        let all = client.fetch_all_jwt_svids(["receiver"]).await.unwrap();
        assert_eq!(
            all.iter()
                .map(crate::JwtSvid::spiffe_id)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            client
                .fetch_jwt_svid(["receiver"])
                .await
                .unwrap()
                .spiffe_id(),
            expected[0]
        );
        assert_eq!(
            client
                .fetch_jwt_svid_by_hint(["receiver"], "second")
                .await
                .unwrap()
                .spiffe_id(),
            &second_id
        );
        response.svids.reverse();
        expected.reverse();
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_typed_methods_accept_matching_subjects_and_preserve_selection() {
    let mut response = jwt();
    let first = response.svids.first_mut().unwrap();
    let requested = token_subject();
    first.spiffe_id = "spiffe://other.example/metadata".into();
    first.hint = "first".into();
    let mut second = first.clone();
    second.hint = "second".into();
    response.svids.push(second);

    for expected in ["first", "second"] {
        let (client, _server) = client(Responses {
            jwt: response.clone(),
            ..Default::default()
        })
        .await;
        let audience = ["receiver"];
        let selected = client
            .fetch_jwt_svid_for(audience, &requested)
            .await
            .unwrap();
        assert_eq!(selected.spiffe_id(), &requested);
        assert_eq!(selected.hint(), Some(expected));
        let all = client
            .fetch_all_jwt_svids_for(audience, &requested)
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|svid| svid.spiffe_id() == &requested));
        response.svids.reverse();
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_typed_methods_reject_mismatched_subjects_in_any_position() {
    let mut response = jwt_with_distinct_subjects();
    let requested = token_subject();
    response.svids.last_mut().unwrap().spiffe_id = requested.to_string();
    response.svids.reverse();

    for _ in 0..2 {
        let (client, _server) = client(Responses {
            jwt: response.clone(),
            ..Default::default()
        })
        .await;
        let audience = ["receiver"];
        let errors = [
            client.fetch_jwt_svid_for(audience, &requested).await.err(),
            client
                .fetch_all_jwt_svids_for(audience, &requested)
                .await
                .err(),
        ];
        assert!(
            errors.iter().all(|error| matches!(
                error,
                Some(WorkloadApiError::InvalidResponseField {
                    field: "JWTSVID.svid.sub"
                })
            )),
            "{errors:?}"
        );
        response.svids.reverse();
    }
}

#[cfg(feature = "jwt")]
fn jwt_entry_with_claims(claims: &str, hint: &str) -> Jwtsvid {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    let token = token();
    let header = token.split('.').next().unwrap();
    let claims = Base64UrlUnpadded::encode_string(claims.as_bytes());
    Jwtsvid {
        spiffe_id: "spiffe://example.org/workload".into(),
        svid: format!("{header}.{claims}.sig"),
        hint: hint.into(),
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_typed_methods_accept_requested_audience_subsets() {
    let mut response = jwt();
    response.svids.push(jwt_entry_with_claims(
        r#"{"sub":"spiffe://example.org/workload","aud":["ledger","receiver","receiver"],"exp":4294967295}"#,
        "second",
    ));
    let (client, _server) = client(Responses {
        jwt: response,
        ..Default::default()
    })
    .await;
    let id = crate::SpiffeId::new("spiffe://example.org/workload").unwrap();
    // The first token has `aud` "receiver"; the second has "ledger" and "receiver".
    // Each is a subset of every request.
    for audience in [
        vec!["ledger", "receiver"],
        vec!["receiver", "payments", "ledger"],
    ] {
        for id in [None, Some(&id)] {
            fetch_one(&client, &audience, id).await.unwrap();
            assert_eq!(fetch_all(&client, &audience, id).await.unwrap().len(), 2);
        }
        client
            .fetch_jwt_svid_by_hint(&audience, "second")
            .await
            .unwrap();
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_typed_methods_reject_unrequested_audience_in_any_position() {
    // No requested value, a case-changed value, or a requested value next to an
    // unrequested one.
    for aud in [r#"["ledger","RECEIVER"]"#, r#"["receiver","ledger"]"#] {
        jwt_typed_methods_reject_unrequested_audience(aud).await;
    }
}

#[cfg(feature = "jwt")]
async fn jwt_typed_methods_reject_unrequested_audience(aud: &str) {
    let mut response = jwt();
    response.svids.first_mut().unwrap().hint = "first".into();
    response.svids.push(jwt_entry_with_claims(
        &format!(r#"{{"sub":"spiffe://example.org/workload","aud":{aud},"exp":4294967295}}"#),
        "second",
    ));
    let id = crate::SpiffeId::new("spiffe://example.org/workload").unwrap();

    for _ in 0..2 {
        let (client, _server) = client(Responses {
            jwt: response.clone(),
            ..Default::default()
        })
        .await;
        let audience = ["receiver"];
        for id in [None, Some(&id)] {
            let errors = [
                fetch_one(&client, &audience, id).await.err(),
                fetch_all(&client, &audience, id).await.map(|_| ()).err(),
            ];
            assert!(
                errors.iter().all(|error| matches!(
                    error,
                    Some(WorkloadApiError::InvalidResponseField {
                        field: "JWTSVID.svid.aud"
                    })
                )),
                "{errors:?}"
            );
        }
        let error = client.fetch_jwt_svid_by_hint(audience, "first").await.err();
        assert!(
            matches!(
                error,
                Some(WorkloadApiError::InvalidResponseField {
                    field: "JWTSVID.svid.aud"
                })
            ),
            "{error:?}"
        );
        response.svids.reverse();
    }
}

/// Requested audiences that are the caller's error: no value, an empty value,
/// and more values than a JWT-SVID's `aud` may hold.
#[cfg(feature = "jwt")]
type AudienceCase = (Vec<String>, fn(&WorkloadApiError) -> bool);

#[cfg(feature = "jwt")]
fn invalid_audiences() -> Vec<AudienceCase> {
    let too_many: Vec<String> = (0..=crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT)
        .map(|i| format!("receiver-{i}"))
        .collect();
    vec![
        (Vec::new(), |e| matches!(e, WorkloadApiError::EmptyAudience)),
        (vec![String::new()], |e| {
            matches!(e, WorkloadApiError::EmptyAudience)
        }),
        (vec!["receiver".into(), String::new()], |e| {
            matches!(e, WorkloadApiError::EmptyAudience)
        }),
        (too_many, |e| {
            matches!(e, WorkloadApiError::TooManyAudiences { count: 33, .. })
        }),
    ]
}

// An empty audience list or value, or one with more values than a JWT-SVID's
// `aud` may hold, is the caller's error: it is rejected before the RPC.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_fetches_reject_invalid_audience_before_the_rpc() {
    let responses = Responses {
        jwt: jwt(),
        ..Default::default()
    };
    let requests = std::sync::Arc::clone(&responses.jwt_requests);
    let (client, _server) = client(responses).await;
    let id = token_subject();
    for (audience, expected) in invalid_audiences() {
        let errors = [
            client.fetch_jwt_svid(&audience).await.err(),
            client.fetch_jwt_svid_for(&audience, &id).await.err(),
            client
                .fetch_all_jwt_svids(&audience)
                .await
                .map(|_| ())
                .err(),
            client
                .fetch_all_jwt_svids_for(&audience, &id)
                .await
                .map(|_| ())
                .err(),
            client.fetch_jwt_svid_by_hint(&audience, "hint").await.err(),
        ];
        assert!(
            errors
                .iter()
                .all(|error| error.as_ref().is_some_and(expected)),
            "{audience:?}: {errors:?}"
        );
    }
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
}

// The limit is the one the JWT-SVID parser applies to `aud`, so a full list is sent.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_fetches_send_the_maximum_audience_count() {
    let responses = Responses {
        jwt: jwt(),
        ..Default::default()
    };
    let log = std::sync::Arc::clone(&responses.jwt_request_log);
    let (client, _server) = client(responses).await;
    let mut audience: Vec<String> = (1..crate::svid::jwt::MAX_JWT_AUDIENCE_COUNT)
        .map(|i| format!("receiver-{i}"))
        .collect();
    audience.push("receiver".into());

    client.fetch_jwt_svid(&audience).await.unwrap();

    let log = std::mem::take(&mut *log.lock().unwrap());
    let [sent] = log.as_slice() else {
        panic!("expected one request, got {log:?}");
    };
    assert_eq!(sent.audience, audience);
}

#[cfg(feature = "jwt-source")]
#[tokio::test]
async fn jwt_source_rejects_invalid_audience_before_the_rpc() {
    use crate::jwt_source::JwtSourceError;

    let responses = Responses {
        jwt: jwt(),
        ..Default::default()
    };
    let requests = std::sync::Arc::clone(&responses.jwt_requests);
    let (client, _server) = client(responses).await;
    let source = source_over(client);
    let id = token_subject();

    for (audience, expected) in invalid_audiences() {
        let results = [
            source.fetch_jwt_svid(&audience).await,
            source.fetch_jwt_svid_for(&audience, &id).await,
        ];
        assert!(
            results.iter().all(|result| match result {
                Err(JwtSourceError::FetchJwtSvid(error)) => expected(error),
                _ => false,
            }),
            "{audience:?}: {results:?}"
        );
    }
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A source whose client factory hands out clones of `client`.
#[cfg(feature = "jwt-source")]
fn source_over(client: WorkloadApiClient) -> crate::JwtSource {
    use crate::jwt_source::{ReconnectConfig, ResourceLimits};
    use std::sync::Arc;

    crate::JwtSource::new_for_test_with_client_factory(
        Arc::new(crate::JwtBundleSet::new()),
        ReconnectConfig::default(),
        ResourceLimits::default(),
        None,
        Arc::new(move || {
            let client = client.clone();
            Box::pin(async move { Ok(client) })
        }),
    )
}

// The same call expressions work against `WorkloadApiClient` and `JwtSource`:
// one without an ID asks for the default identity, `_for` asks for one ID.
// Every fetch sends the requested audience as given: order and duplicates kept.
#[cfg(feature = "jwt-source")]
#[tokio::test]
async fn jwt_fetch_calls_are_the_same_on_client_and_source() {
    const AUDIENCE: [&str; 4] = ["zeta", "receiver", "alpha", "receiver"];

    macro_rules! fetch_default_and_for {
        ($fetcher:ident, $id:ident) => {
            (
                $fetcher.fetch_jwt_svid(AUDIENCE).await.unwrap(),
                $fetcher.fetch_jwt_svid_for(AUDIENCE, &$id).await.unwrap(),
            )
        };
    }

    let mut response = jwt();
    response.svids.first_mut().unwrap().hint = "hint".into();
    let responses = Responses {
        jwt: response,
        ..Default::default()
    };
    let log = std::sync::Arc::clone(&responses.jwt_request_log);
    let (client, _server) = client(responses).await;
    let source = source_over(client.clone());
    let id = token_subject();

    let from_client = fetch_default_and_for!(client, id);
    let from_source = fetch_default_and_for!(source, id);
    client.fetch_all_jwt_svids(AUDIENCE).await.unwrap();
    client.fetch_all_jwt_svids_for(AUDIENCE, &id).await.unwrap();
    client
        .fetch_jwt_svid_by_hint(AUDIENCE, "hint")
        .await
        .unwrap();

    let expected = crate::JwtSvid::parse_insecure(&token())
        .unwrap()
        .with_hint(std::sync::Arc::from("hint"));
    assert_eq!(from_client, (expected.clone(), expected));
    assert_eq!(from_source, from_client);
    let log = std::mem::take(&mut *log.lock().unwrap());
    assert_eq!(
        log.iter()
            .map(|request| request.spiffe_id.as_str())
            .collect::<Vec<_>>(),
        // client default and `_for`, source default and `_for`,
        // `fetch_all_jwt_svids`, `fetch_all_jwt_svids_for`, `fetch_jwt_svid_by_hint`
        [
            "",
            id.to_string().as_str(),
            "",
            &id.to_string(),
            "",
            &id.to_string(),
            ""
        ]
    );
    assert!(
        log.iter().all(|request| request.audience == AUDIENCE),
        "{log:?}"
    );
}

/// Every public JWT-SVID fetch future is `Send` for a `Send` audience, so it can
/// be passed to `tokio::spawn`. Never called; it only has to compile.
#[cfg(feature = "jwt-source")]
#[expect(dead_code, reason = "a compile-time check")]
fn jwt_fetch_futures_are_send(
    client: &WorkloadApiClient,
    source: &crate::JwtSource,
    id: &crate::SpiffeId,
) {
    fn send<T: Send>(_: T) {}
    let owned = vec!["receiver".to_owned()];
    let borrowed: &[&str] = &["receiver"];
    send(client.fetch_jwt_svid(owned.clone()));
    send(client.fetch_jwt_svid(borrowed));
    send(client.fetch_jwt_svid_for(owned.clone(), id));
    send(client.fetch_jwt_svid_for(borrowed, id));
    send(client.fetch_all_jwt_svids(owned.clone()));
    send(client.fetch_all_jwt_svids_for(borrowed, id));
    send(client.fetch_jwt_svid_by_hint(owned.iter().map(String::as_str), "hint"));
    send(source.fetch_jwt_svid(owned.clone()));
    send(source.fetch_jwt_svid_for(borrowed, id));
    #[expect(deprecated, reason = "the deprecated wrapper is still public")]
    send(source.fetch_jwt_svid_with_id(owned, Some(id)));
}

#[cfg(feature = "jwt-source")]
#[tokio::test]
#[expect(deprecated, reason = "checks the deprecated wrapper still forwards")]
async fn deprecated_jwt_source_fetch_with_id_forwards_to_the_new_methods() {
    let responses = Responses {
        jwt: jwt(),
        ..Default::default()
    };
    let log = std::sync::Arc::clone(&responses.jwt_request_log);
    let (client, _server) = client(responses).await;
    let source = source_over(client);
    let id = token_subject();

    assert_eq!(
        source
            .fetch_jwt_svid_with_id(["receiver"], None)
            .await
            .unwrap(),
        source.fetch_jwt_svid(["receiver"]).await.unwrap()
    );
    assert_eq!(
        source
            .fetch_jwt_svid_with_id(["receiver"], Some(&id))
            .await
            .unwrap(),
        source.fetch_jwt_svid_for(["receiver"], &id).await.unwrap()
    );
    assert_eq!(
        log.lock()
            .unwrap()
            .iter()
            .map(|request| request.spiffe_id.clone())
            .collect::<Vec<_>>(),
        [String::new(), String::new(), id.to_string(), id.to_string()]
    );
}

#[cfg(feature = "jwt-source")]
#[tokio::test]
async fn jwt_source_rejects_unrequested_audience() {
    use crate::jwt_source::JwtSourceError;

    let (client, _server) = client(Responses {
        jwt: jwt(),
        ..Default::default()
    })
    .await;
    let source = source_over(client);
    let id = token_subject();

    // The served token's `aud` is "receiver".
    let results = [
        source.fetch_jwt_svid(["ledger"]).await,
        source.fetch_jwt_svid_for(["ledger"], &id).await,
    ];
    assert!(
        results.iter().all(|result| matches!(
            result,
            Err(JwtSourceError::FetchJwtSvid(
                WorkloadApiError::InvalidResponseField {
                    field: "JWTSVID.svid.aud"
                }
            ))
        )),
        "{results:?}"
    );
}

#[cfg(feature = "jwt-source")]
async fn jwt_source_explicit_id_mismatch(retry: bool) {
    use crate::jwt_source::{JwtSourceError, ReconnectConfig, ResourceLimits};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    let mut response = jwt();
    let requested = crate::SpiffeId::new("spiffe://example.org/requested").unwrap();
    response.svids.first_mut().unwrap().spiffe_id = requested.to_string();
    let (client, _server) = client(Responses {
        jwt: response,
        ..Default::default()
    })
    .await;
    let mut clients = VecDeque::from([client]);
    if retry {
        clients.push_front(WorkloadApiClient::new_with_jwt_fetch_hook(
            "tcp://127.0.0.1:1".parse().unwrap(),
            Arc::new(|_, _| {
                Box::pin(async {
                    Err(WorkloadApiError::from_status(tonic::Status::unavailable(
                        "retry",
                    )))
                })
            }),
        ));
    }
    let clients = Arc::new(Mutex::new(clients));
    let remaining = Arc::clone(&clients);
    let source = crate::JwtSource::new_for_test_with_client_factory(
        Arc::new(crate::JwtBundleSet::new()),
        ReconnectConfig::default(),
        ResourceLimits::default(),
        None,
        Arc::new(move || {
            let client = clients
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected client recreation");
            Box::pin(async move { Ok(client) })
        }),
    );

    let result = source.fetch_jwt_svid_for(["receiver"], &requested).await;
    assert!(remaining.lock().unwrap().is_empty());
    assert!(matches!(
        result,
        Err(JwtSourceError::FetchJwtSvid(
            WorkloadApiError::InvalidResponseField {
                field: "JWTSVID.svid.sub"
            }
        ))
    ));
}

#[cfg(feature = "jwt-source")]
#[tokio::test]
async fn jwt_source_rejects_mismatched_subject() {
    jwt_source_explicit_id_mismatch(false).await;
}

#[cfg(feature = "jwt-source")]
#[tokio::test]
async fn jwt_source_rejects_mismatched_subject_after_retry() {
    jwt_source_explicit_id_mismatch(true).await;
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_public_svid_methods_reject_malformed_later_token() {
    let mut response = jwt();
    let mut second = response.svids.first().unwrap().clone();
    second.svid = "invalid".into();
    response.svids.push(second);
    let (client, _server) = client(Responses {
        jwt: response,
        ..Default::default()
    })
    .await;
    assert!(matches!(
        client.fetch_jwt_svid(["receiver"]).await,
        Err(WorkloadApiError::JwtSvid(_))
    ));
    assert!(matches!(
        client.fetch_all_jwt_svids(["receiver"]).await,
        Err(WorkloadApiError::JwtSvid(_))
    ));
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_bundle_public_methods_validate_required_map_and_all_entries() {
    let (client, _server) = client(Responses::default()).await;
    missing(
        client.fetch_jwt_bundles().await,
        "JWTBundlesResponse.bundles",
    );
    missing(
        client
            .stream_jwt_bundles()
            .await
            .unwrap()
            .next()
            .await
            .unwrap(),
        "JWTBundlesResponse.bundles",
    );
    for (malformed, empty_keys) in [(false, false), (true, false), (false, true)] {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/testdata/jwt/authority-policy.json"
        ))
        .unwrap();
        let bundle: prost::bytes::Bytes = serde_json::to_vec(&serde_json::json!({
            "keys": [fixtures.get(0).unwrap().get("jwk").unwrap()]
        }))
        .unwrap()
        .into();
        let response = JwtBundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), bundle.clone()),
                (
                    "federated.example.org".into(),
                    if malformed {
                        b"invalid".to_vec().into()
                    } else if empty_keys {
                        // A present bundle may completely remove its authorities.
                        br#"{"keys":[]}"#.to_vec().into()
                    } else {
                        bundle
                    },
                ),
            ]),
        };
        let (client, _server) = self::client(Responses {
            jwt_bundles: response,
            ..Default::default()
        })
        .await;
        for result in [
            client.fetch_jwt_bundles().await,
            client
                .stream_jwt_bundles()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
        ] {
            if malformed {
                assert!(matches!(result, Err(WorkloadApiError::JwtBundle(_))));
            } else {
                assert_eq!(result.unwrap().len(), 2);
            }
        }
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_bundle_public_methods_require_pathless_bundle_keys() {
    let domain = crate::TrustDomain::new("example.org").unwrap();
    for (key, valid) in [
        ("SpIfFe://EXAMPLE.org", true),
        ("EXAMPLE.org", true),
        ("spiffe://example.org/service", false),
        ("SpIfFe://EXAMPLE.org/", false),
        ("spiffe://example.org/../service", false),
    ] {
        let response = JwtBundlesResponse {
            bundles: HashMap::from([(key.into(), br#"{"keys":[]}"#.to_vec().into())]),
        };
        let (client, _server) = client(Responses {
            jwt_bundles: response,
            ..Default::default()
        })
        .await;
        for result in [
            client.fetch_jwt_bundles().await,
            client
                .stream_jwt_bundles()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
        ] {
            if valid {
                assert!(result.unwrap().get(&domain).is_some());
            } else {
                invalid(result, "JWTBundlesResponse.bundles");
            }
        }
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn jwt_bundle_public_methods_reject_duplicate_normalized_keys() {
    let empty = br#"{"keys":[]}"#.as_slice();
    let jwks =
        br#"{"keys":[{"kid":"fixture","kty":"EC","crv":"P-256","x":"unused","y":"unused"}]}"#
            .as_slice();
    for (first, second) in [(empty, jwks), (empty, b"invalid"), (b"invalid", b"invalid")] {
        let response = JwtBundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), first.to_vec().into()),
                ("EXAMPLE.org".into(), second.to_vec().into()),
            ]),
        };
        let (client, _server) = client(Responses {
            jwt_bundles: response,
            ..Default::default()
        })
        .await;
        let field = "JWTBundlesResponse.bundles";
        invalid(client.fetch_jwt_bundles().await, field);
        invalid(
            client
                .stream_jwt_bundles()
                .await
                .unwrap()
                .next()
                .await
                .unwrap(),
            field,
        );
    }
}

#[cfg(feature = "jwt")]
fn validation() -> ValidateJwtsvidResponse {
    use prost_types::{value::Kind, Struct, Value};
    ValidateJwtsvidResponse {
        spiffe_id: "spiffe://example.org/workload".into(),
        claims: Some(Struct {
            fields: [
                (
                    "sub".into(),
                    Value {
                        kind: Some(Kind::StringValue("spiffe://example.org/workload".into())),
                    },
                ),
                (
                    "aud".into(),
                    Value {
                        kind: Some(Kind::StringValue("receiver".into())),
                    },
                ),
                (
                    "exp".into(),
                    Value {
                        kind: Some(Kind::NumberValue(4_294_967_295.0)),
                    },
                ),
            ]
            .into(),
        }),
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_public_method_rejects_missing_required_response_fields() {
    for field in [
        "ValidateJWTSVIDResponse.spiffe_id",
        "ValidateJWTSVIDResponse.claims",
        "ValidateJWTSVIDResponse.claims.sub",
        "ValidateJWTSVIDResponse.claims.aud",
        "ValidateJWTSVIDResponse.claims.exp",
    ] {
        let mut response = validation();
        match field {
            "ValidateJWTSVIDResponse.spiffe_id" => response.spiffe_id.clear(),
            "ValidateJWTSVIDResponse.claims" => response.claims = None,
            _ => {
                response
                    .claims
                    .as_mut()
                    .unwrap()
                    .fields
                    .remove(field.rsplit('.').next().unwrap());
            }
        }
        let (client, _server) = client(Responses {
            validation: Some(Ok(response)),
            ..Default::default()
        })
        .await;
        missing(client.validate_jwt_token("receiver", &token()).await, field);
    }
    let (client, _server) = client(Responses {
        validation: Some(Ok(ValidateJwtsvidResponse::default())),
        ..Default::default()
    })
    .await;
    missing(
        client.validate_jwt_token("receiver", &token()).await,
        "ValidateJWTSVIDResponse.spiffe_id",
    );
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_public_method_preserves_agent_validation_and_optional_claims() {
    use prost_types::{value::Kind, ListValue, Struct, Value};
    for audience in [
        Kind::StringValue("receiver".into()),
        Kind::ListValue(ListValue {
            values: vec![Value {
                kind: Some(Kind::StringValue("receiver".into())),
            }],
        }),
    ] {
        let mut response = validation();
        let fields = &mut response.claims.as_mut().unwrap().fields;
        fields.get_mut("aud").unwrap().kind = Some(audience);
        fields.insert(
            "optional".into(),
            Value {
                kind: Some(Kind::StructValue(Struct::default())),
            },
        );
        // Response claims are checked for shape only. The expiry check reads the
        // token's `exp`, not this one.
        fields.get_mut("exp").unwrap().kind = Some(Kind::NumberValue(-0.5));
        let (client, _server) = client(Responses {
            validation: Some(Ok(response)),
            ..Default::default()
        })
        .await;
        assert_eq!(
            client
                .validate_jwt_token("receiver", &token())
                .await
                .unwrap(),
            crate::JwtSvid::parse_insecure(&token()).unwrap()
        );
    }
    let (client, _server) = client(Responses {
        validation: Some(Err(tonic::Status::permission_denied("denied"))),
        ..Default::default()
    })
    .await;
    assert!(
        matches!(client.validate_jwt_token("receiver", &token()).await, Err(WorkloadApiError::PermissionDenied(message)) if message == "denied")
    );
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn agent_validated_jwt_uses_local_parser_constraints() {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    for (alg, kid, exp, accepted) in [
        ("ES512", Some("k1"), "4294967295", true),
        ("ES256", None, "4294967295", false),
        ("ES256", Some("k1"), "4294967295.5", false),
        ("ML-DSA-44", Some("k1"), "4294967295", false),
        ("ML-DSA-65", Some("k1"), "4294967295", false),
        ("ML-DSA-87", Some("k1"), "4294967295", false),
    ] {
        let header = match kid {
            Some(kid) => serde_json::json!({ "alg": alg, "kid": kid }),
            None => serde_json::json!({ "alg": alg }),
        };
        let claims =
            format!(r#"{{"sub":"spiffe://example.org/workload","aud":"receiver","exp":{exp}}}"#);
        let token = format!(
            "{}.{}.sig",
            Base64UrlUnpadded::encode_string(header.to_string().as_bytes()),
            Base64UrlUnpadded::encode_string(claims.as_bytes())
        );
        let parsed = crate::JwtSvid::parse_insecure(&token);
        assert_eq!(parsed.is_ok(), accepted, "{alg}, {kid:?}, {exp}");

        let agent_validated = client.validate_jwt_token("receiver", &token).await;
        if accepted {
            assert_eq!(agent_validated.unwrap(), parsed.unwrap());
        } else {
            assert!(matches!(agent_validated, Err(WorkloadApiError::JwtSvid(_))));
        }
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_public_method_rejects_malformed_required_claims() {
    use prost_types::{value::Kind, ListValue, Struct, Value};
    for (name, kind) in [
        ("sub", Kind::StringValue(String::new())),
        ("sub", Kind::StringValue("invalid SPIFFE ID".into())),
        ("sub", Kind::NumberValue(1.0)),
        ("aud", Kind::ListValue(ListValue::default())),
        (
            "aud",
            Kind::ListValue(ListValue {
                values: vec![Value {
                    kind: Some(Kind::NumberValue(1.0)),
                }],
            }),
        ),
        ("aud", Kind::StructValue(Struct::default())),
        ("aud", Kind::NullValue(0)),
        ("exp", Kind::StringValue("4294967295".into())),
        ("exp", Kind::NumberValue(f64::NAN)),
        ("exp", Kind::NumberValue(f64::INFINITY)),
    ] {
        let mut response = validation();
        response
            .claims
            .as_mut()
            .unwrap()
            .fields
            .get_mut(name)
            .unwrap()
            .kind = Some(kind);
        let field = match name {
            "sub" => "ValidateJWTSVIDResponse.claims.sub",
            "aud" => "ValidateJWTSVIDResponse.claims.aud",
            _ => "ValidateJWTSVIDResponse.claims.exp",
        };
        let (client, _server) = client(Responses {
            validation: Some(Ok(response)),
            ..Default::default()
        })
        .await;
        assert!(
            matches!(client.validate_jwt_token("receiver", &token()).await, Err(WorkloadApiError::InvalidResponseField { field: actual }) if actual == field)
        );
    }
    let mut response = validation();
    response.claims = Some(Struct::default());
    let (client, _server) = client(Responses {
        validation: Some(Ok(response)),
        ..Default::default()
    })
    .await;
    missing(
        client.validate_jwt_token("receiver", &token()).await,
        "ValidateJWTSVIDResponse.claims.sub",
    );
}

// An unsigned token: `validate_jwt_token` leaves the signature to the agent.
#[cfg(feature = "jwt")]
fn agent_token(sub: &str, aud: &serde_json::Value, exp: u64) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    let header = serde_json::json!({ "alg": "ES256", "kid": "k1" });
    let claims = serde_json::json!({ "sub": sub, "aud": aud, "exp": exp });
    format!(
        "{}.{}.sig",
        Base64UrlUnpadded::encode_string(header.to_string().as_bytes()),
        Base64UrlUnpadded::encode_string(claims.to_string().as_bytes())
    )
}

#[cfg(feature = "jwt")]
const WORKLOAD: &str = "spiffe://example.org/workload";

// 2106-02-07, the `exp` of the fixture token.
#[cfg(feature = "jwt")]
const FAR_EXP: u64 = 0xFFFF_FFFF;

// The error must not carry the token, in either format.
#[cfg(feature = "jwt")]
fn assert_no_token<T: std::fmt::Debug>(result: &Result<T, WorkloadApiError>, token: &str) {
    let error = result.as_ref().unwrap_err();
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    for part in token.split('.') {
        assert!(!display.contains(part), "{display}");
        assert!(!debug.contains(part), "{debug}");
    }
}

// A buggy agent that accepts a token for another receiver must not make the
// method return Ok. The token must contain the requested audience; other values
// are allowed, as go-spiffe allows them.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_token_without_requested_audience() {
    use crate::JwtSvidError;
    use serde_json::json;
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    for (aud, values) in [
        (json!("other"), vec!["other"]),
        (json!(["other"]), vec!["other"]),
        (json!(["Receiver"]), vec!["Receiver"]),
        (json!(["receiver-2", "other"]), vec!["receiver-2", "other"]),
    ] {
        let token = agent_token(WORKLOAD, &aud, FAR_EXP);
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                &result,
                Err(WorkloadApiError::JwtSvid(JwtSvidError::InvalidAudience { expected, actual, .. }))
                    if expected == &["receiver"] && actual == &values
            ),
            "{aud}: {result:?}"
        );
    }
}

// A buggy agent that accepts an expired token must not make the method return Ok.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_expired_token() {
    use crate::JwtSvidError;
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for exp in [1, now - 1, now] {
        let token = agent_token(WORKLOAD, &serde_json::json!("receiver"), exp);
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                result,
                Err(WorkloadApiError::JwtSvid(JwtSvidError::Expired))
            ),
            "exp {exp}: {result:?}"
        );
    }
}

// The time checks use offline verification's clock policy: `exp` equal to the
// clock is expired, `nbf` equal to the clock is valid, no leeway, and a pre-epoch
// clock fails closed.
#[cfg(feature = "jwt")]
#[test]
fn validated_token_time_boundaries_and_clock() {
    use crate::JwtSvidError;
    use std::time::{Duration, UNIX_EPOCH};
    let exp = UNIX_EPOCH + Duration::from_secs(1_000_000);
    let nbf = UNIX_EPOCH + Duration::from_millis(500_000_500);
    let token = agent_token_with_claims(&format!(
        r#"{{"sub":"{WORKLOAD}","aud":"receiver","exp":1000000,"nbf":500000.5}}"#
    ));
    let (svid, not_before) = crate::JwtSvid::parse_insecure_with_not_before(&token).unwrap();
    assert!(not_before.is_some());
    let check = |now| {
        WorkloadApiClient::check_validated_token(&svid, not_before, &validation(), "receiver", now)
    };

    check(nbf).unwrap();
    check(exp - Duration::from_nanos(1)).unwrap();
    for now in [nbf - Duration::from_nanos(1), UNIX_EPOCH] {
        assert!(matches!(
            check(now),
            Err(WorkloadApiError::JwtSvid(JwtSvidError::NotYetValid))
        ));
    }

    check(exp - Duration::from_nanos(1)).unwrap();
    for now in [exp, exp + Duration::from_nanos(1)] {
        assert!(matches!(
            check(now),
            Err(WorkloadApiError::JwtSvid(JwtSvidError::Expired))
        ));
    }
    assert!(matches!(
        check(UNIX_EPOCH - Duration::from_nanos(1)),
        Err(WorkloadApiError::JwtSvid(
            JwtSvidError::InvalidVerificationTime
        ))
    ));
}

// The response's required `spiffe_id` must name the token's subject. SPIFFE IDs
// are compared parsed, so trust domain case does not matter.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_response_spiffe_id_other_than_token_subject() {
    for (spiffe_id, accepted) in [
        ("spiffe://example.org/other", false),
        ("spiffe://example.org/workload/", false),
        ("spiffe://other.org/workload", false),
        ("not a SPIFFE ID", false),
        (WORKLOAD, true),
        ("spiffe://EXAMPLE.org/workload", true),
    ] {
        let mut response = validation();
        response.spiffe_id = spiffe_id.into();
        let (client, _server) = client(Responses {
            validation: Some(Ok(response)),
            ..Default::default()
        })
        .await;
        let result = client.validate_jwt_token("receiver", &token()).await;
        if accepted {
            assert_eq!(
                result.unwrap(),
                crate::JwtSvid::parse_insecure(&token()).unwrap()
            );
        } else {
            assert_no_token(&result, &token());
            invalid(result, "ValidateJWTSVIDResponse.spiffe_id");
        }
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_accepts_token_containing_requested_audience() {
    use serde_json::json;
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    for aud in [
        json!("receiver"),
        json!(["receiver"]),
        json!(["other", "receiver"]),
    ] {
        let token = agent_token(WORKLOAD, &aud, FAR_EXP);
        assert_eq!(
            client.validate_jwt_token("receiver", &token).await.unwrap(),
            crate::JwtSvid::parse_insecure(&token).unwrap()
        );
    }
}

// An unsigned token with the claim set given as JSON text, so it can hold
// duplicate or malformed members.
#[cfg(feature = "jwt")]
fn agent_token_with_claims(claims: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    format!(
        "{}.{}.sig",
        Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","kid":"k1"}"#),
        Base64UrlUnpadded::encode_string(claims.as_bytes())
    )
}

#[cfg(feature = "jwt")]
fn claims_with(extra: &str) -> String {
    format!(r#"{{"sub":"{WORKLOAD}","aud":"receiver","exp":{FAR_EXP}{extra}}}"#)
}

// A buggy agent that accepts a token before its `nbf` must not make the method
// return Ok. go-spiffe's re-parse checks `nbf` too.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_token_not_yet_valid() {
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for nbf in [now + 3600, FAR_EXP - 1] {
        let token = agent_token_with_claims(&claims_with(&format!(r#","nbf":{nbf}"#)));
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                result,
                Err(WorkloadApiError::JwtSvid(crate::JwtSvidError::NotYetValid))
            ),
            "nbf {nbf}: {result:?}"
        );
    }
}

// A present `nbf` that offline verification would reject is rejected here too,
// even though `parse_insecure` accepts it and only `Claims::nbf` reports it.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_malformed_not_before() {
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    for nbf in [
        r#""1""#,
        "null",
        "true",
        "[1]",
        r#"{"x":1}"#,
        "1.0000000001",
        "1e400",
        "253402300800",
        r#"1,"nbf":2"#,
    ] {
        let token = agent_token_with_claims(&claims_with(&format!(r#","nbf":{nbf}"#)));
        crate::JwtSvid::parse_insecure(&token).unwrap();
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                result,
                Err(WorkloadApiError::JwtSvid(
                    crate::JwtSvidError::InvalidNotBefore
                ))
            ),
            "nbf {nbf}: {result:?}"
        );
    }
}

#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_accepts_token_already_valid_or_without_not_before() {
    let (client, _server) = client(Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    })
    .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for extra in [
        String::new(),
        format!(r#","nbf":{now}"#),
        r#","nbf":0"#.to_owned(),
        r#","nbf":-1.5"#.to_owned(),
        r#","nbf":1e9"#.to_owned(),
    ] {
        let token = agent_token_with_claims(&claims_with(&extra));
        assert_eq!(
            client.validate_jwt_token("receiver", &token).await.unwrap(),
            crate::JwtSvid::parse_insecure(&token).unwrap(),
            "{extra}"
        );
    }
}

// The agent would accept every token here, so only the client's own size check can
// keep an oversized one from being sent. The error is the parser's for the same token.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_rejects_oversized_token_before_the_request() {
    use crate::JwtSvidError;
    let responses = Responses {
        validation: Some(Ok(validation())),
        ..Default::default()
    };
    let requests = std::sync::Arc::clone(&responses.validation_requests);
    let (client, _server) = client(responses).await;

    let segment = |len: usize| "A".repeat(len);
    let small = token();
    let (signed, _) = small.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    for (name, token) in [
        ("200,000 bytes", segment(200_000)),
        (
            "compact token one byte over",
            format!("{}.{}.{}", segment(87_382), segment(87_381), segment(1_366)),
        ),
        ("signature", format!("{header}.{claims}.{}", segment(1_367))),
    ] {
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                result,
                Err(WorkloadApiError::JwtSvid(JwtSvidError::InvalidJwtFormat))
            ),
            "{name}: {result:?}"
        );
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{name}"
        );
    }
    for (name, token) in [
        ("header", format!("{}.{claims}.sig", segment(87_382))),
        ("claims", format!("{header}.{}.sig", segment(87_382))),
    ] {
        let result = client.validate_jwt_token("receiver", &token).await;
        assert_no_token(&result, &token);
        assert!(
            matches!(
                result,
                Err(WorkloadApiError::JwtSvid(JwtSvidError::InvalidBase64))
            ),
            "{name}: {result:?}"
        );
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{name}"
        );
    }
}

// Only size is checked before the request: a token at the limits reaches the agent,
// and so does a small malformed one, whose rejection stays the agent's.
#[cfg(feature = "jwt")]
#[tokio::test]
async fn validate_jwt_sends_token_within_size_limits() {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    let sent = async |validation, token: &str| {
        let responses = Responses {
            validation: Some(validation),
            ..Default::default()
        };
        let requests = std::sync::Arc::clone(&responses.validation_requests);
        let (client, _server) = client(responses).await;
        let result = client.validate_jwt_token("receiver", token).await;
        (result, requests.load(std::sync::atomic::Ordering::SeqCst))
    };

    // The largest header and claims that decode, and the largest signature.
    let segment =
        |json: &str| Base64UrlUnpadded::encode_string(format!("{json:<65535}").as_bytes());
    let largest = format!(
        "{}.{}.{}",
        segment(r#"{"alg":"ES256","kid":"k1"}"#),
        segment(&claims_with("")),
        "A".repeat(1_366)
    );
    let (result, requests) = sent(Ok(validation()), &largest).await;
    assert_eq!(
        result.unwrap(),
        crate::JwtSvid::parse_insecure(&largest).unwrap()
    );
    assert_eq!(requests, 1);

    // Every limit met exactly. A segment of 87,381 characters is not valid base64url,
    // so the parse after the request fails.
    let json_segment = "A".repeat(87_381);
    let at_limit = format!("{json_segment}.{json_segment}.{}", "A".repeat(1_366));
    assert_eq!(at_limit.len(), 176_130);
    let (result, requests) = sent(Ok(validation()), &at_limit).await;
    assert!(matches!(
        result,
        Err(WorkloadApiError::JwtSvid(
            crate::JwtSvidError::InvalidBase64
        ))
    ));
    assert_eq!(requests, 1);

    for malformed in ["", "not a token", "a.b", "a.b.c.d", "!.!.!"] {
        let denied = Err(tonic::Status::permission_denied("denied"));
        let (result, requests) = sent(denied, malformed).await;
        assert!(
            matches!(&result, Err(WorkloadApiError::PermissionDenied(message)) if message == "denied"),
            "{malformed:?}: {result:?}"
        );
        assert_eq!(requests, 1, "{malformed:?}");
    }
}

/// Every public stream is `Send + Unpin`, so it can be moved into `tokio::spawn` and
/// polled with `StreamExt::next` without pinning. Never called; it only has to compile.
#[expect(dead_code, reason = "a compile-time check")]
async fn streams_are_send_and_unpin(client: &WorkloadApiClient) {
    fn send_unpin<T: Send + Unpin>(_: &T) {}
    #[cfg(feature = "x509")]
    {
        if let Ok(stream) = client.stream_x509_contexts().await {
            send_unpin(&stream);
        }
        if let Ok(stream) = client.stream_x509_svids().await {
            send_unpin(&stream);
        }
        if let Ok(stream) = client.stream_x509_bundles().await {
            send_unpin(&stream);
        }
    }
    #[cfg(feature = "jwt")]
    if let Ok(stream) = client.stream_jwt_bundles().await {
        send_unpin(&stream);
    }
}
