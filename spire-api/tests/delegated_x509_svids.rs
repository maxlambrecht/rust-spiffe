//! Delegated X.509-SVID responses and admin endpoint checks through the public client over tonic/HTTP2.

#![allow(unused_crate_dependencies, reason = "used in the library target")]

#[cfg(test)]
mod tests {
    use futures::StreamExt as _;
    use prost::bytes::Bytes;
    use spiffe::transport::Endpoint;
    use spiffe::X509SvidError;
    use spire_api::pb::spire::api::agent::delegatedidentity::v1::{
        SubscribeToX509sviDsRequest, SubscribeToX509sviDsResponse, X509svidWithKey,
    };
    use spire_api::pb::spire::api::types::X509svid;
    use spire_api::{
        DelegateAttestationRequest, DelegatedIdentityClient, DelegatedIdentityError,
        DelegatedX509Svids,
    };
    use std::convert::Infallible;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tonic::codegen::{http, BoxFuture, BoxStream, Service};

    const CERT_1: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
    const KEY_1: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");
    const CERT_2: &[u8] = include_bytes!("testdata/svid/x509/2-svid-chain.der");
    const KEY_2: &[u8] = include_bytes!("testdata/svid/x509/2-key.der");

    const FEDERATES_WITH: &str = "SubscribeToX509SVIDsResponse.federates_with";

    fn entry(cert: &'static [u8], key: &'static [u8], hint: &str) -> X509svidWithKey {
        X509svidWithKey {
            x509_svid: Some(X509svid {
                cert_chain: vec![Bytes::from_static(cert)],
                hint: hint.to_owned(),
                ..Default::default()
            }),
            x509_svid_key: Bytes::from_static(key),
        }
    }

    fn response(
        svids: Vec<X509svidWithKey>,
        federates_with: &[&str],
    ) -> SubscribeToX509sviDsResponse {
        SubscribeToX509sviDsResponse {
            x509_svids: svids,
            federates_with: federates_with.iter().map(|&td| td.to_owned()).collect(),
        }
    }

    fn two_svids() -> SubscribeToX509sviDsResponse {
        response(
            vec![
                entry(CERT_1, KEY_1, "first"),
                entry(CERT_2, KEY_2, "second"),
            ],
            &["spiffe://partner.example", "other.example"],
        )
    }

    /// Sends `updates` on every `SubscribeToX509SVIDs` call, then ends the stream.
    #[derive(Clone, Default)]
    struct Agent {
        updates: Vec<SubscribeToX509sviDsResponse>,
        requests: Arc<Mutex<Vec<SubscribeToX509sviDsRequest>>>,
    }

    impl tonic::server::ServerStreamingService<SubscribeToX509sviDsRequest> for Agent {
        type Response = SubscribeToX509sviDsResponse;
        type ResponseStream = BoxStream<SubscribeToX509sviDsResponse>;
        type Future = BoxFuture<tonic::Response<Self::ResponseStream>, tonic::Status>;

        fn call(&mut self, request: tonic::Request<SubscribeToX509sviDsRequest>) -> Self::Future {
            self.requests.lock().unwrap().push(request.into_inner());
            let stream: BoxStream<_> = Box::pin(futures::stream::iter(
                self.updates.clone().into_iter().map(Ok),
            ));
            Box::pin(async move { Ok(tonic::Response::new(stream)) })
        }
    }

    impl Service<http::Request<tonic::body::Body>> for Agent {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let agent = self.clone();
            Box::pin(async move {
                let reply = match req.uri().path() {
                    "/spire.api.agent.delegatedidentity.v1.DelegatedIdentity/SubscribeToX509SVIDs" => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .server_streaming(agent, req)
                            .await
                    }
                    path => panic!("unexpected RPC {path}"),
                };
                Ok(reply)
            })
        }
    }

    struct Server(tokio::task::JoinHandle<()>);

    impl Drop for Server {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn client(agent: Agent) -> (DelegatedIdentityClient, Server) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, async |listener| {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        let server = Server(tokio::spawn(async move {
            tonic::transport::Server::builder()
                .serve_with_incoming(agent, incoming)
                .await
                .unwrap();
        }));
        // `new` is the documented escape hatch for a caller-built channel, which is
        // how a mock agent on loopback TCP is reached.
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        (DelegatedIdentityClient::new(channel), server)
    }

    async fn client_for(
        updates: Vec<SubscribeToX509sviDsResponse>,
    ) -> (DelegatedIdentityClient, Server) {
        client(Agent {
            updates,
            ..Default::default()
        })
        .await
    }

    fn request() -> DelegateAttestationRequest {
        DelegateAttestationRequest::for_pid(1234).unwrap()
    }

    /// The fetch and the first stream item for a single-response agent.
    async fn fetched_and_streamed(
        update: SubscribeToX509sviDsResponse,
    ) -> [Result<DelegatedX509Svids, DelegatedIdentityError>; 2] {
        let (client, _server) = client_for(vec![update]).await;
        let fetched = client.fetch_x509_svids(request()).await;
        let mut stream = client.stream_x509_svids(request()).await.unwrap();
        let streamed = stream.next().await.expect("one stream item");
        assert!(stream.next().await.is_none());
        [fetched, streamed]
    }

    /// The concatenated DER of an SVID's certificate chain, as the agent sends it.
    fn chain_der(svid: &spiffe::X509Svid) -> Vec<u8> {
        svid.cert_chain()
            .iter()
            .flat_map(|cert| cert.as_ref().iter().copied())
            .collect()
    }

    fn assert_two_svids_in_order(svids: &DelegatedX509Svids) {
        assert!(!svids.is_empty());
        let hints: Vec<_> = svids.svids().iter().map(|svid| svid.hint()).collect();
        assert_eq!(hints, [Some("first"), Some("second")]);
        let chains: Vec<_> = svids.svids().iter().map(chain_der).collect();
        assert!(
            chains == [CERT_1.to_vec(), CERT_2.to_vec()],
            "chains out of order"
        );
        let keys: Vec<_> = svids
            .svids()
            .iter()
            .map(|svid| svid.private_key().as_ref().to_vec())
            .collect();
        assert!(
            keys == [KEY_1.to_vec(), KEY_2.to_vec()],
            "keys out of order"
        );
        let federates_with: Vec<_> = svids
            .federates_with()
            .iter()
            .map(spiffe::TrustDomain::as_str)
            .collect();
        assert_eq!(federates_with, ["partner.example", "other.example"]);
    }

    // SPIRE sends one entry per matching registration entry. All of them are
    // returned, in agent order, with the trust domains the workload federates with.
    #[tokio::test]
    async fn returns_every_svid_in_agent_order_with_federates_with() {
        let agent = Agent {
            updates: vec![two_svids()],
            ..Default::default()
        };
        let requests = Arc::clone(&agent.requests);
        let (client, _server) = client(agent).await;

        let fetched = client.fetch_x509_svids(request()).await.unwrap();
        let mut stream = client.stream_x509_svids(request()).await.unwrap();
        let streamed = stream.next().await.unwrap().unwrap();

        assert_two_svids_in_order(&fetched);
        assert_two_svids_in_order(&streamed);
        assert_eq!(fetched, streamed);
        assert_eq!(fetched.clone().into_svids(), fetched.svids());
        let requests = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(requests.len(), 2);
        assert!(requests
            .iter()
            .all(|sent| sent.pid == 1234 && sent.selectors.is_empty()));
    }

    // SPIRE sends an update with no SVID when the workload's last entry is removed,
    // and keeps the stream open. That is an empty snapshot, not an error, so a
    // consumer that replaces its state with each item stops serving the old SVID.
    #[tokio::test]
    async fn an_empty_update_on_the_stream_is_a_withdrawal_not_an_error() {
        let (client, _server) = client_for(vec![
            two_svids(),
            response(Vec::new(), &[]),
            response(vec![entry(CERT_2, KEY_2, "again")], &[]),
        ])
        .await;
        let mut stream = client.stream_x509_svids(request()).await.unwrap();

        let first = stream.next().await.unwrap().unwrap();
        assert_two_svids_in_order(&first);

        let withdrawn = stream
            .next()
            .await
            .unwrap()
            .expect("withdrawal is not an error");
        assert!(withdrawn.is_empty());
        assert_eq!(withdrawn.svids(), []);
        assert_eq!(withdrawn.federates_with(), []);

        let reissued = stream.next().await.unwrap().unwrap();
        let hints: Vec<_> = reissued.svids().iter().map(|svid| svid.hint()).collect();
        assert_eq!(hints, [Some("again")]);

        assert!(stream.next().await.is_none());
    }

    // SPIRE answers selectors that match no entry with an empty first update, not
    // PermissionDenied. The fetch reports it as the stream would.
    #[tokio::test]
    async fn an_empty_first_update_is_an_empty_snapshot() {
        for result in
            fetched_and_streamed(response(Vec::new(), &["spiffe://partner.example"])).await
        {
            let svids = result.expect("no identity is not an error");
            assert!(svids.is_empty());
            let federates_with: Vec<_> = svids
                .federates_with()
                .iter()
                .map(spiffe::TrustDomain::as_str)
                .collect();
            assert_eq!(federates_with, ["partner.example"]);
        }
    }

    // A stream that ends before its first response is still `EmptyResponse`.
    #[tokio::test]
    async fn a_stream_that_ends_before_any_update_is_empty_response() {
        let (client, _server) = client_for(Vec::new()).await;

        let fetched = client.fetch_x509_svids(request()).await;
        assert!(
            matches!(fetched, Err(DelegatedIdentityError::EmptyResponse)),
            "{fetched:?}"
        );

        let mut stream = client.stream_x509_svids(request()).await.unwrap();
        assert!(stream.next().await.is_none());
    }

    // `federates_with` takes the X.509 bundle key forms: a bare name or a SPIFFE ID
    // with an empty path, compared case-insensitively.
    #[tokio::test]
    async fn federates_with_accepts_bare_names_and_root_ids() {
        for values in [
            vec!["partner.example"],
            vec!["spiffe://partner.example"],
            vec!["SPIFFE://PARTNER.EXAMPLE"],
            vec!["spiffe://partner.example", "other.example"],
        ] {
            for result in
                fetched_and_streamed(response(vec![entry(CERT_1, KEY_1, "")], &values)).await
            {
                let svids = result.unwrap_or_else(|err| panic!("{values:?}: {err:?}"));
                assert_eq!(
                    svids.federates_with().first().unwrap().as_str(),
                    "partner.example"
                );
                assert_eq!(svids.federates_with().len(), values.len());
            }
        }
    }

    // An invalid or repeated trust domain rejects the whole response, reporting
    // only the field path.
    #[tokio::test]
    async fn federates_with_rejects_invalid_and_duplicate_trust_domains() {
        for values in [
            vec![""],
            vec!["Not A Domain"],
            vec!["spiffe://partner.example/workload"],
            vec!["spiffe://partner.example/"],
            vec!["https://partner.example"],
            vec!["spiffe://user@partner.example"],
            vec!["spiffe://partner.example", "partner.example"],
            vec!["partner.example", "PARTNER.EXAMPLE"],
        ] {
            for result in
                fetched_and_streamed(response(vec![entry(CERT_1, KEY_1, "")], &values)).await
            {
                let err = result.expect_err("invalid federates_with must reject the response");
                assert!(
                    matches!(
                        err,
                        DelegatedIdentityError::InvalidResponseField {
                            field: FEDERATES_WITH,
                            ..
                        }
                    ),
                    "{values:?}: {err:?}"
                );
                assert_eq!(
                    err.to_string(),
                    format!("Delegated Identity API response has invalid field: {FEDERATES_WITH}")
                );
            }
        }
    }

    // Every entry is parsed and validated, not only the first: a second entry with
    // an undecodable key or chain rejects the whole response.
    #[tokio::test]
    async fn every_entry_is_validated() {
        let bad_key = response(
            vec![
                entry(CERT_1, KEY_1, "ok"),
                entry(CERT_2, b"not a key", "bad"),
            ],
            &[],
        );
        for result in fetched_and_streamed(bad_key).await {
            let err = result.expect_err("an undecodable key must reject the response");
            assert!(
                matches!(
                    err,
                    DelegatedIdentityError::X509Svid(X509SvidError::PrivateKey(_))
                ),
                "{err:?}"
            );
        }

        let malformed_chain = response(
            vec![entry(CERT_1, KEY_1, "ok"), entry(b"not der", KEY_2, "bad")],
            &[],
        );
        for result in fetched_and_streamed(malformed_chain).await {
            let err = result.expect_err("a malformed chain must reject the response");
            assert!(
                matches!(err, DelegatedIdentityError::X509Svid(_)),
                "{err:?}"
            );
        }

        let missing = response(
            vec![
                entry(CERT_1, KEY_1, "ok"),
                X509svidWithKey {
                    x509_svid: None,
                    x509_svid_key: Bytes::from_static(KEY_2),
                },
            ],
            &[],
        );
        for result in fetched_and_streamed(missing).await {
            let err = result.expect_err("a missing X509SVID must reject the response");
            assert!(
                matches!(
                    err,
                    DelegatedIdentityError::MissingRequiredField {
                        field: "X509SVIDWithKey.x509_svid",
                        ..
                    }
                ),
                "{err:?}"
            );
        }
    }

    // The deprecated single-SVID fetch keeps its 0.11 behavior: the first entry,
    // and `EmptyResponse` when there is none.
    #[tokio::test]
    #[expect(deprecated, reason = "checks the deprecated forwarder")]
    async fn deprecated_fetch_x509_svid_forwards_to_the_first_entry() {
        let (client, _server) = client_for(vec![two_svids()]).await;
        let svid = client.fetch_x509_svid(request()).await.unwrap();
        assert_eq!(svid.hint(), Some("first"));
        assert!(chain_der(&svid) == CERT_1, "not the first chain");

        let (client, _server) = client_for(vec![response(Vec::new(), &[])]).await;
        let result = client.fetch_x509_svid(request()).await;
        assert!(
            matches!(result, Err(DelegatedIdentityError::EmptyResponse)),
            "{result:?}"
        );

        let bad_second = response(
            vec![
                entry(CERT_1, KEY_1, "first"),
                entry(CERT_2, b"not a key", "second"),
            ],
            &[],
        );
        let (client, _server) = client_for(vec![bad_second]).await;
        let result = client.fetch_x509_svid(request()).await;
        assert!(
            matches!(result, Err(DelegatedIdentityError::X509Svid(_))),
            "{result:?}"
        );
    }

    /// Renders `bytes` as `Debug` prints a byte slice, without the brackets.
    fn decimal(bytes: &[u8]) -> String {
        let rendered = format!("{bytes:?}");
        rendered
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .unwrap()
            .to_owned()
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
    }

    // `Debug` prints certificates but no private key bytes.
    #[tokio::test]
    async fn debug_does_not_print_private_keys() {
        let (client, _server) = client_for(vec![two_svids()]).await;
        let svids = client.fetch_x509_svids(request()).await.unwrap();

        for rendered in [format!("{svids:?}"), format!("{svids:#?}")] {
            assert!(rendered.contains("DelegatedX509Svids"), "{rendered}");
            assert!(rendered.contains("PrivateKey"), "{rendered}");
            for (key, cert) in [(KEY_1, CERT_1), (KEY_2, CERT_2)] {
                // The PKCS#8 key shares its algorithm identifier and public key with
                // the certificate, which is printed. Every window of the key that is
                // not also in the certificate covers the private scalar.
                let mut checked = 0;
                for window in key.windows(12) {
                    if cert.windows(12).any(|c| c == window) {
                        continue;
                    }
                    checked += 1;
                    let flat = rendered.replace(['\n', ' '], "");
                    assert!(
                        !flat.contains(&decimal(window).replace(' ', "")),
                        "key bytes leaked: {rendered}"
                    );
                    assert!(
                        !rendered.contains(&hex(window)),
                        "key bytes leaked: {rendered}"
                    );
                }
                assert!(checked > 0);
            }
        }
    }

    // The admin API is served only on a Unix socket. A TCP endpoint is rejected
    // before any connection attempt: nothing listens on port 1, so a connection
    // attempt would fail with a transport error instead.
    #[tokio::test]
    async fn tcp_endpoints_are_rejected_without_connecting() {
        let result = DelegatedIdentityClient::connect_to("tcp://127.0.0.1:1").await;
        assert!(
            matches!(result, Err(DelegatedIdentityError::NonUnixEndpoint)),
            "{result:?}"
        );

        let result = DelegatedIdentityClient::connect(Endpoint::Tcp {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 1,
        })
        .await;
        assert!(
            matches!(result, Err(DelegatedIdentityError::NonUnixEndpoint)),
            "{result:?}"
        );

        // A listening port sees no connection either.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for result in [
            DelegatedIdentityClient::connect_to(format!("tcp://{address}")).await,
            DelegatedIdentityClient::connect(Endpoint::Tcp {
                host: address.ip(),
                port: address.port(),
            })
            .await,
        ] {
            assert!(
                matches!(result, Err(DelegatedIdentityError::NonUnixEndpoint)),
                "{result:?}"
            );
        }
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "the client connected: {accepted:?}");

        let err = DelegatedIdentityError::NonUnixEndpoint;
        assert_eq!(
            err.to_string(),
            "SPIRE admin endpoint must be a unix: socket"
        );
    }
}
