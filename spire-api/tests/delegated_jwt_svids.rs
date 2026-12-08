//! Delegated JWT-SVID requests and response checks through the public client over tonic/HTTP2.

#![allow(unused_crate_dependencies, reason = "used in the library target")]

#[cfg(test)]
mod tests {
    use spire_api::pb::spire::api::agent::delegatedidentity::v1::{
        FetchJwtsviDsRequest, FetchJwtsviDsResponse,
    };
    use spire_api::pb::spire::api::types::Jwtsvid;
    use spire_api::{
        DelegateAttestationRequest, DelegateAttestationRequestError, DelegatedIdentityClient,
        DelegatedIdentityError,
    };
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tonic::codegen::{http, BoxFuture, Service};

    // Header {"alg":"ES256","kid":"k1","typ":"JWT"}; subject spiffe://example.org/service;
    // the signature is not checked by a fetch.
    const AUD_PAYMENTS: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlLm9yZy9zZXJ2aWNlIiwiYXVkIjoicGF5bWVudHMiLCJleHAiOjQyOTQ5NjcyOTV9.sig";
    // `aud` is ["payments","ledger"].
    const AUD_PAYMENTS_LEDGER: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlLm9yZy9zZXJ2aWNlIiwiYXVkIjpbInBheW1lbnRzIiwibGVkZ2VyIl0sImV4cCI6NDI5NDk2NzI5NX0.sig";
    // `aud` is ["ledger","payments"].
    const AUD_LEDGER_PAYMENTS: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlLm9yZy9zZXJ2aWNlIiwiYXVkIjpbImxlZGdlciIsInBheW1lbnRzIl0sImV4cCI6NDI5NDk2NzI5NX0.sig";

    #[derive(Clone, Default)]
    struct Agent {
        tokens: Vec<&'static str>,
        requests: Arc<Mutex<Vec<FetchJwtsviDsRequest>>>,
        calls: Arc<AtomicUsize>,
    }

    impl tonic::server::UnaryService<FetchJwtsviDsRequest> for Agent {
        type Response = FetchJwtsviDsResponse;
        type Future = BoxFuture<tonic::Response<Self::Response>, tonic::Status>;

        fn call(&mut self, request: tonic::Request<FetchJwtsviDsRequest>) -> Self::Future {
            self.requests.lock().unwrap().push(request.into_inner());
            let svids = self
                .tokens
                .iter()
                .enumerate()
                .map(|(index, token)| Jwtsvid {
                    token: (*token).to_owned(),
                    hint: format!("hint-{index}"),
                    ..Default::default()
                })
                .collect();
            Box::pin(async move { Ok(tonic::Response::new(FetchJwtsviDsResponse { svids })) })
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
                    "/spire.api.agent.delegatedidentity.v1.DelegatedIdentity/FetchJWTSVIDs" => {
                        agent.calls.fetch_add(1, Ordering::SeqCst);
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary(agent, req)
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
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        (DelegatedIdentityClient::new(channel), server)
    }

    fn request() -> DelegateAttestationRequest {
        DelegateAttestationRequest::for_pid(1234).unwrap()
    }

    fn agent(tokens: &[&'static str]) -> Agent {
        Agent {
            tokens: tokens.to_vec(),
            ..Default::default()
        }
    }

    // Each token's `aud` is a subset of the request, as the Workload API client requires.
    #[tokio::test]
    async fn accepts_tokens_for_a_subset_of_the_requested_audience() {
        let agent = agent(&[AUD_PAYMENTS, AUD_LEDGER_PAYMENTS, AUD_PAYMENTS_LEDGER]);
        let requests = Arc::clone(&agent.requests);
        let (client, _server) = client(agent).await;

        let svids = client
            .fetch_jwt_svids(["payments", "ledger"], request())
            .await
            .unwrap();

        assert_eq!(svids.len(), 3);
        let hints: Vec<_> = svids.iter().map(|svid| svid.hint()).collect();
        assert_eq!(hints, [Some("hint-0"), Some("hint-1"), Some("hint-2")]);
        let requests = std::mem::take(&mut *requests.lock().unwrap());
        let [sent] = requests.as_slice() else {
            panic!("expected one request, got {requests:?}");
        };
        assert_eq!(sent.audience, ["payments", "ledger"]);
        assert_eq!(sent.pid, 1234);
    }

    // A token whose `aud` holds a value the caller did not request could be
    // replayed to that receiver. The whole response is rejected, wherever the
    // token is in it.
    #[tokio::test]
    async fn rejects_a_token_with_an_unrequested_audience_in_any_position() {
        for tokens in [
            [AUD_PAYMENTS_LEDGER, AUD_PAYMENTS],
            [AUD_PAYMENTS, AUD_LEDGER_PAYMENTS],
        ] {
            let (client, _server) = client(agent(&tokens)).await;

            let result = client.fetch_jwt_svids(["payments"], request()).await;

            assert!(
                matches!(
                    result,
                    Err(DelegatedIdentityError::InvalidResponseField {
                        field: "JWTSVID.token.aud",
                        ..
                    })
                ),
                "{result:?}"
            );
        }
    }

    // Audience values compare exactly, as in the Workload API client.
    #[tokio::test]
    async fn rejects_a_case_changed_audience() {
        let (client, _server) = client(agent(&[AUD_PAYMENTS])).await;

        let result = client.fetch_jwt_svids(["PAYMENTS"], request()).await;

        assert!(
            matches!(
                result,
                Err(DelegatedIdentityError::InvalidResponseField {
                    field: "JWTSVID.token.aud",
                    ..
                })
            ),
            "{result:?}"
        );
    }

    // An empty requested audience is the caller's error and is not sent.
    #[tokio::test]
    async fn rejects_an_empty_audience_before_the_request() {
        let agent = agent(&[AUD_PAYMENTS]);
        let calls = Arc::clone(&agent.calls);
        let (client, _server) = client(agent).await;

        let results = [
            client
                .fetch_jwt_svids(Vec::<String>::new(), request())
                .await,
            client.fetch_jwt_svids([""], request()).await,
            client.fetch_jwt_svids(["payments", ""], request()).await,
        ];

        assert!(
            results.iter().all(|result| matches!(
                result,
                Err(DelegatedIdentityError::InvalidRequest(
                    DelegateAttestationRequestError::EmptyAudience
                ))
            )),
            "{results:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // More values than a JWT-SVID's `aud` may hold can't succeed, so the request
    // is not sent, and the error names the limit. A full list is sent.
    #[tokio::test]
    async fn rejects_more_audiences_than_a_jwt_svid_holds_before_the_request() {
        let max = spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT;
        let agent = agent(&[AUD_PAYMENTS]);
        let calls = Arc::clone(&agent.calls);
        let requests = Arc::clone(&agent.requests);
        let (client, _server) = client(agent).await;
        let mut audience: Vec<String> = (0..=max).map(|i| format!("receiver-{i}")).collect();

        let result = client.fetch_jwt_svids(&audience, request()).await;

        assert!(
            matches!(
                result,
                Err(DelegatedIdentityError::InvalidRequest(
                    DelegateAttestationRequestError::TooManyAudiences { count: 33, .. }
                ))
            ),
            "{result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        audience.truncate(max - 1);
        audience.push("payments".to_owned());
        client.fetch_jwt_svids(&audience, request()).await.unwrap();
        let sent = std::mem::take(&mut *requests.lock().unwrap());
        let [sent] = sent.as_slice() else {
            panic!("expected one request, got {sent:?}");
        };
        assert_eq!(sent.audience, audience);
    }

    // A response with no JWT-SVID is malformed, as in `spiffe`'s Workload API client.
    #[tokio::test]
    async fn rejects_a_response_without_svids() {
        let (client, _server) = client(agent(&[])).await;

        let result = client.fetch_jwt_svids(["payments"], request()).await;

        assert!(
            matches!(
                result,
                Err(DelegatedIdentityError::MissingRequiredField {
                    field: "FetchJWTSVIDsResponse.svids",
                    ..
                })
            ),
            "{result:?}"
        );
    }

    /// The fetch future is `Send` for a `Send` audience, so it can be passed to
    /// `tokio::spawn`. Never called; it only has to compile.
    #[expect(dead_code, reason = "a compile-time check")]
    fn fetch_jwt_svids_future_is_send(client: &DelegatedIdentityClient) {
        fn send<T: Send>(_: T) {}
        let owned = vec!["payments".to_owned()];
        let borrowed: &[&str] = &["payments"];
        send(client.fetch_jwt_svids(owned.clone(), request()));
        send(client.fetch_jwt_svids(&owned, request()));
        send(client.fetch_jwt_svids(borrowed, request()));
        send(client.fetch_jwt_svids(owned.iter().map(String::as_str), request()));
    }

    /// Every stream is `Send + Unpin`, so it can be moved into `tokio::spawn` and polled
    /// with `StreamExt::next` without pinning. Never called; it only has to compile.
    #[expect(dead_code, reason = "a compile-time check")]
    async fn streams_are_send_and_unpin(client: &DelegatedIdentityClient) {
        fn send_unpin<T: Send + Unpin>(_: &T) {}
        if let Ok(stream) = client.stream_x509_svids(request()).await {
            send_unpin(&stream);
        }
        if let Ok(stream) = client.stream_x509_bundles().await {
            send_unpin(&stream);
        }
        if let Ok(stream) = client.stream_jwt_bundles().await {
            send_unpin(&stream);
        }
    }

    // The audience takes the same argument forms as `spiffe`'s JWT-SVID fetches.
    #[tokio::test]
    async fn audience_accepts_any_iterable_of_strings() {
        let (client, _server) = client(agent(&[AUD_PAYMENTS])).await;
        let owned = vec!["payments".to_owned()];

        client
            .fetch_jwt_svids(["payments"], request())
            .await
            .unwrap();
        client
            .fetch_jwt_svids(&["payments"], request())
            .await
            .unwrap();
        client.fetch_jwt_svids(&owned, request()).await.unwrap();
        client.fetch_jwt_svids(owned, request()).await.unwrap();
        client
            .fetch_jwt_svids(std::iter::once("payments"), request())
            .await
            .unwrap();
    }
}
