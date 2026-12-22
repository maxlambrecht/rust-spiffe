#![expect(missing_docs, reason = "integration test")]
#![allow(
    unused_crate_dependencies,
    reason = "used in library or generated wire module"
)]
// Builds configs without passing a provider, so it needs a backend feature.
#![cfg(any(feature = "ring", feature = "aws-lc-rs"))]
/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod probes {
    mod path_rotation {
        include!("support/integrated_path_rotation.rs");
    }
    mod resumption_defaults {
        include!("support/resumption_defaults.rs");
    }
    use futures::Stream;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::{
        collections::HashMap,
        io::{Cursor, Read as _, Write as _},
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::{mpsc, watch};
    mod wire {
        include!("support/workload_wire.rs");
    }
    use wire::{
        JwtBundlesRequest, JwtBundlesResponse, X509svid, X509svidRequest, X509svidResponse,
    };
    const A: &[u8] = include_bytes!("fixtures/withdrawal/a.der");
    const B: &[u8] = include_bytes!("fixtures/withdrawal/b.der");
    const OTHER: &[u8] = include_bytes!("fixtures/withdrawal/other.der");
    const FOREIGN: &[u8] = include_bytes!("fixtures/withdrawal/foreign.der");
    const KA: &[u8] = include_bytes!("fixtures/withdrawal/a.pkcs8");
    const KB: &[u8] = include_bytes!("fixtures/withdrawal/b.pkcs8");
    const UNSUPPORTED: &[u8] = include_bytes!("fixtures/withdrawal/unsupported.pkcs8");
    const UNSUPPORTED_LEAF: &[u8] = include_bytes!("fixtures/withdrawal/unsupported.der");
    const CA: &[u8] = include_bytes!("fixtures/withdrawal/a-ca.der");
    const CB: &[u8] = include_bytes!("fixtures/withdrawal/b-ca.der");
    const EXPIRED: &[u8] = include_bytes!("fixtures/withdrawal/expired-svid-chain.der");
    const EXPIRED_KEY: &[u8] = include_bytes!("fixtures/withdrawal/expired-key.der");
    fn ensure_provider() {
        #[cfg(feature = "aws-lc-rs")]
        let _previous = rustls::crypto::aws_lc_rs::default_provider().install_default();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        let _previous = crate::ring_provider().install_default();
    }
    /// The process-default provider, which the configs under test also use.
    fn default_provider() -> Arc<rustls::crypto::CryptoProvider> {
        ensure_provider();
        Arc::clone(rustls::crypto::CryptoProvider::get_default().unwrap())
    }
    struct Metrics(mpsc::UnboundedSender<&'static str>);
    impl spiffe::x509_source::MetricsRecorder for Metrics {
        fn record_update(&self) {
            let _previous = self.0.send("update");
        }
        fn record_reconnect(&self) {
            let _previous = self.0.send("reconnect");
        }
        fn record_error(&self, kind: spiffe::x509_source::MetricsErrorKind) {
            use spiffe::x509_source::MetricsErrorKind::*;
            let _previous = self.0.send(match kind {
                UpdateRejected => "rejected",
                StreamEnded => "ended",
                PermissionDenied => "denied",
                _ => "error",
            });
        }
    }
    impl spiffe::jwt_source::MetricsRecorder for Metrics {
        fn record_update(&self) {
            let _previous = self.0.send("update");
        }
        fn record_reconnect(&self) {
            let _previous = self.0.send("reconnect");
        }
        fn record_error(&self, _kind: spiffe::jwt_source::MetricsErrorKind) {
            let _previous = self.0.send("error");
        }
    }
    async fn metric(rx: &mut mpsc::UnboundedReceiver<&'static str>, wanted: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while rx.recv().await.unwrap() != wanted {}
        })
        .await
        .expect("source processing barrier");
    }
    #[derive(PartialEq)]
    enum MockEvent<R> {
        WaitingForHeaderDenial,
        Response(R),
    }
    async fn wait_for_event<R: PartialEq + Send + Sync>(
        rx: &mut mpsc::UnboundedReceiver<MockEvent<R>>,
        wanted: &MockEvent<R>,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while &rx.recv().await.unwrap() != wanted {}
        })
        .await
        .expect("mock server event must occur");
    }
    async fn serve<Q, R>(
        initial: R,
        header_error: bool,
    ) -> (
        String,
        watch::Sender<Result<R, tonic::Status>>,
        mpsc::UnboundedReceiver<MockEvent<R>>,
        tokio::task::JoinHandle<()>,
    )
    where
        Q: prost::Message + Default + Send + 'static,
        R: prost::Message + Default + Clone + Send + Sync + 'static,
    {
        let (tx, rx) = watch::channel(Ok::<R, tonic::Status>(initial));
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_error = Arc::new(Mutex::new(rx));
        let svc = tower::service_fn(
            move |req: tonic::codegen::http::Request<tonic::body::Body>| {
                let calls = Arc::clone(&calls);
                let last_error = Arc::clone(&last_error);
                let events_tx = events_tx.clone();
                async move {
                    let handler = tower::service_fn(move |_: tonic::Request<Q>| {
                        let mut rx = last_error.lock().unwrap().clone();
                        let last_error = Arc::clone(&last_error);
                        let events_tx = events_tx.clone();
                        let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        async move {
                            // A reconnect starts at the last status yielded by the server.
                            // Wait for a new publication when that status is still current.
                            let already_delivered = {
                                let current = rx.borrow_and_update();
                                current.is_err() && !current.has_changed()
                            };
                            if already_delivered {
                                rx.changed().await.map_err(|_closed| {
                                    tonic::Status::cancelled("test server closed")
                                })?;
                            }
                            if header_error && call == 1 {
                                while rx.borrow().is_ok() {
                                    let _sent = events_tx.send(MockEvent::WaitingForHeaderDenial);
                                    rx.changed().await.map_err(|_closed| {
                                        tonic::Status::cancelled("test server closed")
                                    })?;
                                }
                            }
                            let first = rx.borrow_and_update().clone();
                            if header_error {
                                if let Err(e) = &first {
                                    *last_error.lock().unwrap() = rx;
                                    return Err(e.clone());
                                }
                            }
                            // Initial sync consumes one response and opens a new stream.
                            if call == 0 {
                                let stream: std::pin::Pin<
                                    Box<dyn Stream<Item = Result<R, tonic::Status>> + Send>,
                                > = Box::pin(futures::stream::iter([first]));
                                return Ok(tonic::Response::new(stream));
                            }
                            let updates = futures::stream::unfold(
                                (rx, Some(first), last_error, events_tx),
                                async |(mut rx, first, last_error, events_tx)| {
                                    let item = if let Some(first) = first {
                                        first
                                    } else {
                                        rx.changed().await.ok()?;
                                        let next = rx.borrow_and_update().clone();
                                        next
                                    };
                                    match &item {
                                        Err(_) => *last_error.lock().unwrap() = rx.clone(),
                                        Ok(response) if !events_tx.is_closed() => {
                                            let _sent = events_tx
                                                .send(MockEvent::Response(response.clone()));
                                        }
                                        Ok(_) => {}
                                    }
                                    Some((item, (rx, None, last_error, events_tx)))
                                },
                            );
                            let updates: std::pin::Pin<
                                Box<dyn Stream<Item = Result<R, tonic::Status>> + Send>,
                            > = Box::pin(updates);
                            Ok::<_, tonic::Status>(tonic::Response::new(updates))
                        }
                    });
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    Ok::<_, std::convert::Infallible>(grpc.server_streaming(handler, req).await)
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .serve_with_incoming(svc, tonic::transport::server::TcpIncoming::from(listener))
                .await
                .unwrap();
        });
        (format!("tcp://{addr}"), tx, events_rx, task)
    }
    fn response(
        leaf: &[u8],
        key: &[u8],
        bundle: &[u8],
        hint: &str,
        foreign: bool,
    ) -> X509svidResponse {
        let identity = spiffe::X509Svid::parse_from_der(leaf, key).map_or_else(
            |_| "spiffe://example.org/service".into(),
            |s| s.spiffe_id().to_string(),
        );
        let mut r = X509svidResponse {
            svids: vec![X509svid {
                spiffe_id: identity,
                x509_svid: leaf.to_vec().into(),
                x509_svid_key: key.to_vec().into(),
                bundle: bundle.to_vec().into(),
                hint: hint.into(),
            }],
            ..Default::default()
        };
        if foreign {
            r.federated_bundles
                .insert("spiffe://foreign.example".into(), CB.to_vec().into());
        }
        r
    }
    async fn source(
        initial: X509svidResponse,
        picker: bool,
    ) -> (
        spiffe::X509Source,
        watch::Sender<Result<X509svidResponse, tonic::Status>>,
        mpsc::UnboundedReceiver<&'static str>,
        tokio::task::JoinHandle<()>,
    ) {
        let (source, tx, metrics, _events, server) = source_mode(initial, picker, false).await;
        (source, tx, metrics, server)
    }
    async fn source_mode(
        initial: X509svidResponse,
        picker: bool,
        headers: bool,
    ) -> (
        spiffe::X509Source,
        watch::Sender<Result<X509svidResponse, tonic::Status>>,
        mpsc::UnboundedReceiver<&'static str>,
        mpsc::UnboundedReceiver<MockEvent<X509svidResponse>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (endpoint, tx, events, server) = serve::<X509svidRequest, _>(initial, headers).await;
        let (mtx, mrx) = mpsc::unbounded_channel();
        let mut builder = spiffe::X509Source::builder()
            .endpoint(endpoint)
            .metrics(Arc::new(Metrics(mtx)))
            .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10));
        if picker {
            builder = builder.picker(Picker);
        }
        (builder.build().await.unwrap(), tx, mrx, events, server)
    }
    #[derive(Debug)]
    struct Picker;
    impl spiffe::x509_source::SvidPicker for Picker {
        fn pick_svid(&self, svids: &[Arc<spiffe::X509Svid>]) -> Option<usize> {
            svids.iter().position(|s| s.hint() == Some("wanted"))
        }
    }
    fn cert(der: &[u8]) -> CertificateDer<'static> {
        CertificateDer::from(der.to_vec())
    }
    fn key(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
    }
    fn roots() -> rustls::RootCertStore {
        let mut r = rustls::RootCertStore::empty();
        r.add(cert(CA)).unwrap();
        r.add(cert(CB)).unwrap();
        r
    }
    fn peer_client(leaf: &[u8], k: &[u8]) -> Arc<rustls::ClientConfig> {
        peer_client_version(leaf, k, &rustls::version::TLS13)
    }
    fn peer_client_version(
        leaf: &[u8],
        k: &[u8],
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(default_provider())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots())
                .with_client_auth_cert(vec![cert(leaf)], key(k))
                .unwrap(),
        )
    }
    fn peer_server(leaf: &[u8], k: &[u8]) -> Arc<rustls::ServerConfig> {
        peer_server_version(leaf, k, &rustls::version::TLS13)
    }
    fn peer_server_version(
        leaf: &[u8],
        k: &[u8],
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Arc<rustls::ServerConfig> {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots()),
            default_provider(),
        )
        .build()
        .unwrap();
        Arc::new(
            rustls::ServerConfig::builder_with_provider(default_provider())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![cert(leaf)], key(k))
                .unwrap(),
        )
    }
    #[expect(clippy::unwrap_in_result, reason = "fixed fixture name is valid")]
    fn handshake(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error> {
        let mut c =
            rustls::ClientConnection::new(client, ServerName::try_from("example.org").unwrap())?;
        let mut s = rustls::ServerConnection::new(server)?;
        drive_handshake(&mut c, &mut s)?;
        Ok((c, s))
    }
    #[expect(
        clippy::unwrap_in_result,
        clippy::panic_in_result_fn,
        reason = "in-memory test I/O is infallible; protocol failures are returned"
    )]
    fn drive_handshake(
        c: &mut rustls::ClientConnection,
        s: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        for _ in 0..32 {
            let mut bytes = Vec::new();
            c.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                s.read_tls(&mut Cursor::new(bytes)).unwrap();
                s.process_new_packets()?;
            }
            let mut bytes = Vec::new();
            s.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                c.read_tls(&mut Cursor::new(bytes)).unwrap();
                c.process_new_packets()?;
            }
            // Deliver any post-handshake records, including TLS 1.3 tickets.
            if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
                return Ok(());
            }
        }
        panic!("TLS handshake made no progress");
    }
    struct Configs {
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
        client_status: spiffe_rustls::TlsStatus,
        server_status: spiffe_rustls::TlsStatus,
    }
    impl Configs {
        fn new(source: &spiffe::X509Source, policy: spiffe_rustls::TerminalSourcePolicy) -> Self {
            ensure_provider();
            let (client, client_status) =
                spiffe_rustls::mtls_client(source.clone(), spiffe_rustls::authorizer::any())
                    .terminal_source_policy(policy)
                    .build_with_status()
                    .unwrap();
            let (server, server_status) =
                spiffe_rustls::mtls_server(source.clone(), spiffe_rustls::authorizer::any())
                    .terminal_source_policy(policy)
                    .build_with_status()
                    .unwrap();
            Self {
                client: Arc::new(client),
                server: Arc::new(server),
                client_status,
                server_status,
            }
        }
        fn accept(&self, leaf: &[u8], key: &[u8]) {
            both_accept(&self.client, &self.server, leaf, key);
        }
        fn reject(&self, leaf: &[u8], key: &[u8]) {
            both_reject(&self.client, &self.server, leaf, key);
        }
        async fn applied(&mut self, revision: u64) {
            for status in [&mut self.client_status, &mut self.server_status] {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while status.current().applied_revision() < revision {
                        status.changed().await.unwrap();
                    }
                })
                .await
                .expect("TLS revision acknowledgment");
                assert_eq!(status.current().applied_revision(), revision);
            }
        }
        /// Waits until the TLS material watchers have stopped. Doesn't call `current()`,
        /// which reports the closure on its own and converts what a watcher hasn't.
        async fn watchers_stopped(&mut self) {
            for status in [&mut self.client_status, &mut self.server_status] {
                let stopped = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        if let Err(error) = status.changed().await {
                            break error;
                        }
                    }
                })
                .await
                .expect("the TLS material watcher must stop");
                assert!(
                    matches!(stopped, spiffe_rustls::Error::SourceClosed),
                    "{stopped:?}"
                );
            }
        }
        async fn terminated(&mut self) {
            for status in [&mut self.client_status, &mut self.server_status] {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while status.current().is_refreshing() {
                        status.changed().await.unwrap();
                    }
                })
                .await
                .expect("TLS termination acknowledgment");
            }
        }
    }

    fn both_accept(
        c: &Arc<rustls::ClientConfig>,
        s: &Arc<rustls::ServerConfig>,
        leaf: &[u8],
        k: &[u8],
    ) {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let (client, _) = handshake(Arc::clone(c), peer_server_version(leaf, k, version))
                .expect("outbound peer rejected");
            assert_eq!(client.protocol_version(), Some(version.version));
            let (client, _) = handshake(peer_client_version(leaf, k, version), Arc::clone(s))
                .expect("inbound peer rejected");
            assert_eq!(client.protocol_version(), Some(version.version));
        }
    }

    fn both_reject(
        c: &Arc<rustls::ClientConfig>,
        s: &Arc<rustls::ServerConfig>,
        leaf: &[u8],
        k: &[u8],
    ) {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            handshake(Arc::clone(c), peer_server_version(leaf, k, version))
                .expect_err("outbound peer accepted");
            handshake(peer_client_version(leaf, k, version), Arc::clone(s))
                .expect_err("inbound peer accepted");
        }
    }

    #[tokio::test]
    async fn one_way_tls_authenticates_only_the_server() {
        use spiffe_rustls::{
            authorizer, mtls_server, tls_client, tls_server, TerminalSourcePolicy,
        };

        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        let server_id = spiffe::X509Svid::parse_from_der(A, KA)
            .unwrap()
            .spiffe_id()
            .clone();
        let client = Arc::new(
            tls_client(
                source.clone(),
                authorizer::exact([server_id.clone()]).unwrap(),
            )
            .alpn_protocols([b"h2"])
            .build()
            .unwrap(),
        );
        let (mut server, status) = tls_server(source.clone())
            .alpn_protocols([b"http/1.1"])
            .terminal_source_policy(TerminalSourcePolicy::FailClosed)
            .build_with_status()
            .unwrap();
        assert_eq!(server.alpn_protocols, [b"http/1.1".to_vec()]);
        server.alpn_protocols.insert(0, b"h2".to_vec());
        assert!(status.current().is_available());
        let server = Arc::new(server);

        let (client_conn, server_conn) =
            handshake(Arc::clone(&client), Arc::clone(&server)).unwrap();
        assert_eq!(client_conn.alpn_protocol(), Some(b"h2".as_slice()));
        assert_eq!(
            client_conn
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref(),
            A
        );
        assert!(server_conn.peer_certificates().is_none());
        assert_eq!(
            spiffe_rustls::peer_spiffe_id(client_conn.peer_certificates().unwrap()).unwrap(),
            server_id
        );

        let mutual_server = Arc::new(
            mtls_server(source.clone(), authorizer::any())
                .build()
                .unwrap(),
        );
        assert_eq!(
            handshake(Arc::clone(&client), mutual_server).unwrap_err(),
            rustls::Error::NoCertificatesPresented
        );

        source.shutdown().await.unwrap();
        assert!(!status.current().is_available());
        handshake(client, server).expect_err("closed source must stop serving its SVID");
        server_task.abort();
    }

    /// A plain rustls server presenting `A` that does not ask for a client certificate.
    fn one_way_peer_server() -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(default_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert(A)], key(KA))
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn default_terminal_policy_fails_new_handshakes_after_source_shutdown() {
        use spiffe_rustls::{authorizer, mtls_client, mtls_server, tls_client, Error};

        ensure_provider();
        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        let (client, client_status) = mtls_client(source.clone(), authorizer::any())
            .build_with_status()
            .unwrap();
        let (server, server_status) = mtls_server(source.clone(), authorizer::any())
            .build_with_status()
            .unwrap();
        let (one_way, one_way_status) = tls_client(source.clone(), authorizer::any())
            .build_with_status()
            .unwrap();
        let (client, server, one_way) = (Arc::new(client), Arc::new(server), Arc::new(one_way));
        both_accept(&client, &server, A, KA);
        handshake(Arc::clone(&one_way), one_way_peer_server()).unwrap();

        // shutdown() marks the source closed before it returns.
        source.shutdown().await.unwrap();
        for status in [&client_status, &server_status, &one_way_status] {
            let current = status.current();
            assert!(!current.is_refreshing());
            assert!(!current.is_available());
            assert!(matches!(current.error(), Some(Error::SourceClosed)));
        }
        both_reject(&client, &server, A, KA);
        handshake(one_way, one_way_peer_server())
            .expect_err("a one-way client must fail closed by default after shutdown");
        server_task.abort();
    }

    #[tokio::test]
    async fn explicit_retain_final_keeps_serving_after_source_shutdown() {
        use spiffe_rustls::{authorizer, mtls_client, mtls_server, TerminalSourcePolicy};

        ensure_provider();
        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        let (client, client_status) = mtls_client(source.clone(), authorizer::any())
            .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
            .build_with_status()
            .unwrap();
        let (server, server_status) = mtls_server(source.clone(), authorizer::any())
            .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
            .build_with_status()
            .unwrap();
        let (client, server) = (Arc::new(client), Arc::new(server));
        both_accept(&client, &server, A, KA);

        // shutdown() marks the source closed before it returns.
        source.shutdown().await.unwrap();
        for status in [&client_status, &server_status] {
            let current = status.current();
            assert!(!current.is_refreshing());
            assert!(current.is_available());
        }
        both_accept(&client, &server, A, KA);
        server_task.abort();
    }

    #[tokio::test]
    #[expect(deprecated, reason = "the deprecated setters must keep working")]
    async fn deprecated_setters_still_apply_on_the_released_builders() {
        use spiffe_rustls::{authorizer, mtls_client, mtls_server, tls_client};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        let ran = Arc::new(AtomicUsize::new(0));
        let counter = |ran: &Arc<AtomicUsize>| {
            let ran = Arc::clone(ran);
            move |alpn: &mut Vec<Vec<u8>>| {
                // Runs last: the builder's ALPN is already set, and a change here sticks.
                assert_eq!(*alpn, [b"h2".to_vec()]);
                alpn.push(b"custom".to_vec());
                ran.fetch_add(1, Ordering::SeqCst);
            }
        };

        let (hook, count) = (counter(&ran), Arc::clone(&ran));
        let mtls_client_cfg = mtls_client(source.clone(), authorizer::any())
            .with_alpn_protocols([b"h2"])
            .with_config_customizer(move |cfg| hook(&mut cfg.alpn_protocols))
            .build()
            .unwrap();
        assert_eq!(
            mtls_client_cfg.alpn_protocols,
            [b"h2".to_vec(), b"custom".to_vec()]
        );

        let hook = counter(&ran);
        let tls_client_cfg = tls_client(source.clone(), authorizer::any())
            .with_alpn_protocols([b"h2"])
            .with_config_customizer(move |cfg| hook(&mut cfg.alpn_protocols))
            .build()
            .unwrap();
        assert_eq!(
            tls_client_cfg.alpn_protocols,
            [b"h2".to_vec(), b"custom".to_vec()]
        );

        let hook = counter(&ran);
        let mtls_server_cfg = mtls_server(source, authorizer::any())
            .with_alpn_protocols([b"h2"])
            .with_config_customizer(move |cfg| hook(&mut cfg.alpn_protocols))
            .build()
            .unwrap();
        assert_eq!(
            mtls_server_cfg.alpn_protocols,
            [b"h2".to_vec(), b"custom".to_vec()]
        );

        assert_eq!(count.load(Ordering::SeqCst), 3);
        server_task.abort();
    }

    #[tokio::test]
    async fn own_trust_domain_policy_uses_the_source_svid_domain() {
        use spiffe_rustls::{
            authorizer, mtls_client, mtls_server, TerminalSourcePolicy, TrustDomainPolicy,
        };

        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        let client = Arc::new(
            mtls_client(source.clone(), authorizer::any())
                .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
                .build()
                .unwrap(),
        );
        let server = Arc::new(
            mtls_server(source.clone(), authorizer::any())
                .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
                .terminal_source_policy(TerminalSourcePolicy::FailClosed)
                .build()
                .unwrap(),
        );
        handshake(Arc::clone(&client), Arc::clone(&server)).unwrap();

        // With no usable SVID there is no material, so the policy fails closed.
        source.shutdown().await.unwrap();
        handshake(client, server).expect_err("closed source must fail closed");
        server_task.abort();
    }

    /// Peer SPIFFE ID, leaf DER and role seen by an authorizer.
    type SeenPeer = (spiffe::SpiffeId, Vec<u8>, spiffe_rustls::PeerRole);

    /// Records every context it sees and rejects the peer with a fixed reason.
    #[derive(Clone, Default)]
    struct RecordingAuthorizer(Arc<Mutex<Vec<SeenPeer>>>);

    impl spiffe_rustls::Authorizer for RecordingAuthorizer {
        #[expect(clippy::unwrap_in_result, reason = "test lock is never poisoned")]
        fn authorize(
            &self,
            peer: &spiffe_rustls::PeerContext<'_>,
        ) -> Result<(), spiffe_rustls::AuthorizationError> {
            self.0.lock().unwrap().push((
                peer.spiffe_id().clone(),
                peer.leaf().as_ref().to_vec(),
                peer.role(),
            ));
            Err(spiffe_rustls::AuthorizationError::new(
                "recording authorizer rejects every peer",
            ))
        }
    }

    /// Certificate lists a peer presents: the leaf alone, the leaf followed by its own
    /// issuer, and the leaf followed by an unrelated CA certificate and then its issuer.
    /// They cover zero, one and several certificates after the leaf.
    fn presented_lists() -> [Vec<&'static [u8]>; 3] {
        [vec![A], vec![A, CA], vec![A, CB, CA]]
    }

    fn assert_rejected_by_recording_authorizer(
        error: &rustls::Error,
        recorder: &RecordingAuthorizer,
        role: spiffe_rustls::PeerRole,
    ) {
        let peer_id = spiffe::X509Svid::parse_from_der(A, KA)
            .unwrap()
            .spiffe_id()
            .clone();
        assert!(
            error
                .to_string()
                .contains("recording authorizer rejects every peer"),
            "handshake error must carry the authorizer's reason: {error}"
        );
        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = error
        else {
            panic!("expected a SPIFFE authorization error, got {error:?}");
        };
        match other.0.downcast_ref::<spiffe_rustls::Error>() {
            Some(spiffe_rustls::Error::UnauthorizedSpiffeId {
                spiffe_id, error, ..
            }) => {
                assert_eq!(spiffe_id, &peer_id);
                assert_eq!(error.reason(), "recording authorizer rejects every peer");
            }
            other => panic!("expected UnauthorizedSpiffeId, got {other:?}"),
        }
        let seen = recorder.0.lock().unwrap();
        assert_eq!(
            *seen,
            [(peer_id, A.to_vec(), role)],
            "the authorizer must see the peer ID, the validated leaf and the role, \
             whatever else the peer presents"
        );
    }

    #[tokio::test]
    async fn client_authorizer_receives_server_context_and_its_reason_fails_the_handshake() {
        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        ensure_provider();
        for presented in presented_lists() {
            let recorder = RecordingAuthorizer::default();
            let client = spiffe_rustls::mtls_client(source.clone(), recorder.clone())
                .build()
                .unwrap();
            let peer = Arc::new(
                rustls::ServerConfig::builder_with_provider(default_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_client_cert_verifier(
                        rustls::server::WebPkiClientVerifier::builder_with_provider(
                            Arc::new(roots()),
                            default_provider(),
                        )
                        .build()
                        .unwrap(),
                    )
                    .with_single_cert(presented.iter().map(|der| cert(der)).collect(), key(KA))
                    .unwrap(),
            );

            let error = handshake(Arc::new(client), peer).unwrap_err();
            assert_rejected_by_recording_authorizer(
                &error,
                &recorder,
                spiffe_rustls::PeerRole::Server,
            );
        }
        source.shutdown().await.unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn server_authorizer_receives_client_context_and_its_reason_fails_the_handshake() {
        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        ensure_provider();
        for presented in presented_lists() {
            let recorder = RecordingAuthorizer::default();
            let server = spiffe_rustls::mtls_server(source.clone(), recorder.clone())
                .build()
                .unwrap();
            let peer = Arc::new(
                rustls::ClientConfig::builder_with_provider(default_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots())
                    .with_client_auth_cert(presented.iter().map(|der| cert(der)).collect(), key(KA))
                    .unwrap(),
            );

            let error = handshake(peer, Arc::new(server)).unwrap_err();
            assert_rejected_by_recording_authorizer(
                &error,
                &recorder,
                spiffe_rustls::PeerRole::Client,
            );
        }
        source.shutdown().await.unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn one_way_tls_client_enforces_authorization_and_trust_domain_policy() {
        use spiffe_rustls::{authorizer, mtls_client, tls_client, Error, TrustDomainPolicy};

        let (source, _tx, _metrics, server_task) =
            source(response(A, KA, CA, "", false), false).await;
        // The public constructor and tls_server build the same one-way server.
        let server = Arc::new(
            spiffe_rustls::TlsServerConfigBuilder::new(source.clone())
                .build()
                .unwrap(),
        );
        let denied_by_authorizer = tls_client(
            source.clone(),
            authorizer::exact(["spiffe://example.org/not-the-server"]).unwrap(),
        )
        .build()
        .unwrap();
        let denied_by_domain = tls_client(source.clone(), authorizer::any())
            .trust_domain_policy(TrustDomainPolicy::only("other.example".try_into().unwrap()))
            .build()
            .unwrap();

        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(error)) =
            handshake(Arc::new(denied_by_authorizer), Arc::clone(&server)).unwrap_err()
        else {
            panic!("expected a SPIFFE authorization error");
        };
        assert!(matches!(
            error.0.downcast_ref::<Error>(),
            Some(Error::UnauthorizedSpiffeId { .. })
        ));
        // An excluded trust domain leaves no signature schemes to advertise, so the
        // handshake fails before certificate verification, exactly as in mTLS.
        let mutual_denied_by_domain = mtls_client(source.clone(), authorizer::any())
            .trust_domain_policy(TrustDomainPolicy::only("other.example".try_into().unwrap()))
            .build()
            .unwrap();
        let one_way = handshake(Arc::new(denied_by_domain), Arc::clone(&server)).unwrap_err();
        assert_eq!(
            one_way,
            rustls::Error::InvalidMessage(rustls::InvalidMessage::NoSignatureSchemes)
        );
        assert_eq!(
            one_way,
            handshake(Arc::new(mutual_denied_by_domain), server).unwrap_err()
        );
        source.shutdown().await.unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn denial_at_headers_trailers_and_reconnect_with_identical_recovery() {
        ensure_provider();
        for headers in [true, false] {
            for msg in ["withdrawn", "no identity issued"] {
                let initial = response(A, KA, CA, "", false);
                let (source, tx, mut metrics, mut events, server) =
                    source_mode(initial.clone(), false, headers).await;
                let mut configs =
                    Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
                configs.accept(A, KA);
                let mut updates = source.updated();
                if headers {
                    wait_for_event(&mut events, &MockEvent::WaitingForHeaderDenial).await;
                }
                let _previous = tx.send_replace(Err(tonic::Status::permission_denied(msg)));
                let withdrawn = tokio::time::timeout(Duration::from_secs(5), updates.changed())
                    .await
                    .expect("source must process the denial")
                    .unwrap();
                assert_eq!(withdrawn, 1);
                assert!(matches!(
                    source.svid(),
                    Err(spiffe::x509_source::X509SourceError::Withdrawn(_))
                ));
                source.bundle_set().unwrap_err();
                assert!(!source.is_healthy());
                configs.reject(A, KA); // immediately after source publication
                configs.applied(1).await;
                configs.reject(A, KA);
                metric(&mut metrics, "reconnect").await;
                let _previous = tx.send_replace(Ok(initial));
                assert_eq!(updates.changed().await.unwrap(), 2);
                configs.applied(2).await;
                configs.accept(A, KA);
                source.shutdown().await.unwrap();
                server.abort();
            }
        }
    }

    struct PanickingMetrics;
    impl spiffe::x509_source::MetricsRecorder for PanickingMetrics {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: spiffe::x509_source::MetricsErrorKind) {
            use spiffe::x509_source::MetricsErrorKind::{
                PermissionDenied, StreamConnect, StreamError,
            };
            if matches!(kind, PermissionDenied | StreamConnect | StreamError) {
                panic!("test callback panic after RPC denial");
            }
        }
    }

    #[tokio::test]
    async fn denial_is_published_before_external_error_callbacks() {
        ensure_provider();
        for headers in [true, false] {
            let (endpoint, tx, mut events, server) =
                serve::<X509svidRequest, _>(response(A, KA, CA, "", false), headers).await;
            let source = spiffe::X509Source::builder()
                .endpoint(endpoint)
                .metrics(Arc::new(PanickingMetrics))
                .build()
                .await
                .unwrap();
            let configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            let mut updates = source.updated();
            if headers {
                wait_for_event(&mut events, &MockEvent::WaitingForHeaderDenial).await;
            }
            let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
            let _observed = tokio::time::timeout(Duration::from_secs(5), updates.changed())
                .await
                .unwrap();
            assert!(
                source.state().withdrawal().is_some(),
                "denial must publish even if diagnostic callbacks panic"
            );
            configs.reject(A, KA);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    #[tokio::test]
    async fn denial_followed_by_malformed_ambiguous_or_unavailable_cannot_reauthorize_tls() {
        ensure_provider();
        let mut ambiguous = response(B, KB, CB, "", false);
        ambiguous
            .federated_bundles
            .insert("spiffe://EXAMPLE.org".into(), CA.to_vec().into());
        // A transport error records `error`; a response the client cannot parse records
        // `rejected`.
        for (next, processed) in [
            (Err(tonic::Status::unavailable("temporary")), "error"),
            (Ok(response(B, &[0], CB, "", false)), "rejected"),
            (Ok(ambiguous), "rejected"),
        ] {
            let initial = response(A, KA, CA, "", false);
            let (source, tx, mut metrics, mut events, server) =
                source_mode(initial.clone(), false, false).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            configs.accept(A, KA);
            let mut updates = source.updated();
            let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
            assert_eq!(updates.changed().await.unwrap(), 1);
            metric(&mut metrics, "reconnect").await; // denial error has been recorded
            let _previous = tx.send_replace(next.clone());
            if let Ok(wanted) = next {
                wait_for_event(&mut events, &MockEvent::Response(wanted)).await;
            }
            metric(&mut metrics, processed).await; // the next response has been processed
            assert_eq!(source.state().revision(), 1);
            assert!(source.state().withdrawal().is_some());
            assert!(matches!(
                source.svid(),
                Err(spiffe::x509_source::X509SourceError::Withdrawn(_))
            ));
            assert!(matches!(
                source.bundle_set(),
                Err(spiffe::x509_source::X509SourceError::Withdrawn(_))
            ));
            configs.reject(A, KA);
            let _previous = tx.send_replace(Ok(initial));
            assert_eq!(updates.changed().await.unwrap(), 2);
            configs.applied(2).await;
            configs.accept(A, KA);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    #[tokio::test]
    async fn missing_required_fields_cannot_reauthorize_withdrawn_tls() {
        ensure_provider();
        let initial = response(A, KA, CA, "", false);
        for field in ["spiffe_id", "svids", "bundle", "key", "certificate"] {
            let mut malformed = initial.clone();
            match field {
                "spiffe_id" => malformed.svids.first_mut().unwrap().spiffe_id.clear(),
                "svids" => malformed.svids.clear(),
                "bundle" => {
                    malformed.svids.first_mut().unwrap().bundle = prost::bytes::Bytes::new();
                }
                "key" => {
                    malformed.svids.first_mut().unwrap().x509_svid_key = prost::bytes::Bytes::new();
                }
                _ => malformed.svids.first_mut().unwrap().x509_svid = prost::bytes::Bytes::new(),
            }
            let (source, tx, mut metrics, server) = source(initial.clone(), false).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            let mut updates = source.updated();
            configs.accept(A, KA);
            let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
            assert_eq!(updates.changed().await.unwrap(), 1);
            metric(&mut metrics, "reconnect").await;
            let _previous = tx.send_replace(Ok(malformed));
            // Every missing field is an update rejection: an empty local bundle on the
            // open stream, the other fields when the client parses the response.
            metric(&mut metrics, "rejected").await;
            assert_eq!(source.state().revision(), 1, "missing {field}");
            assert!(source.state().withdrawal().is_some());
            configs.reject(A, KA);
            let _previous = tx.send_replace(Ok(initial.clone()));
            assert_eq!(updates.changed().await.unwrap(), 2);
            configs.applied(2).await;
            configs.accept(A, KA);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    #[tokio::test]
    async fn missing_later_metadata_rejects_trust_replacement_atomically() {
        ensure_provider();
        let initial = response(A, KA, CA, "", false);
        let replacement = response(B, KB, CB, "", false);
        let mut malformed = replacement.clone();
        let mut second = initial.svids.first().unwrap().clone();
        second.spiffe_id.clear();
        malformed.svids.push(second);
        let (source, tx, mut metrics, server) = source(initial, false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let mut updates = source.updated();
        configs.accept(A, KA);
        let _previous = tx.send_replace(Ok(malformed));
        metric(&mut metrics, "rejected").await;
        assert_eq!(source.state().revision(), 0);
        configs.accept(A, KA);
        configs.reject(B, KB);
        let _previous = tx.send_replace(Ok(replacement));
        assert_eq!(updates.changed().await.unwrap(), 1);
        configs.applied(1).await;
        configs.reject(A, KA);
        configs.accept(B, KB);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn transient_and_malformed_updates_retain_authorized_material() {
        ensure_provider();
        // Use independent sources so no earlier transport error can satisfy a later
        // malformed-update processing barrier.
        for (update, processed) in [
            (Err(tonic::Status::unavailable("temporary")), "error"),
            (Ok(response(B, &[0], CB, "", false)), "rejected"),
        ] {
            let (source, tx, mut metrics, server) =
                source(response(A, KA, CA, "", false), false).await;
            let configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            configs.accept(A, KA);
            let _previous = tx.send_replace(update);
            metric(&mut metrics, processed).await;
            assert_eq!(source.state().revision(), 0);
            configs.accept(A, KA);
            source.shutdown().await.unwrap();
            server.abort();
        }
        let (source, tx, _metrics, server) = source(response(A, KA, CA, "", false), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let mut updates = source.updated();
        let _previous = tx.send_replace(Ok(response(B, KB, CB, "", false)));
        assert_eq!(updates.changed().await.unwrap(), 1);
        configs.applied(1).await;
        configs.reject(A, KA);
        configs.accept(B, KB);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn tls_status_reports_rejections_until_the_next_accepted_update() {
        ensure_provider();
        // A bundle-count limit rejects an update without breaking the stream, so
        // the mock server delivers each rejected response exactly once.
        let (endpoint, tx, _events, server) =
            serve::<X509svidRequest, _>(response(A, KA, CA, "", false), false).await;
        let (metrics_tx, mut metrics) = mpsc::unbounded_channel();
        let source = spiffe::X509Source::builder()
            .endpoint(endpoint)
            .metrics(Arc::new(Metrics(metrics_tx)))
            .resource_limits(spiffe::x509_source::ResourceLimits::new(
                None,
                Some(1),
                None,
            ))
            .build()
            .await
            .unwrap();
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let mut updates = source.updated();
        for status in [&configs.client_status, &configs.server_status] {
            let current = status.current();
            assert_eq!(current.last_rejection(), None);
            assert_eq!(current.consecutive_rejections(), 0);
        }

        for (count, over_limit) in [
            (1, response(B, KB, CB, "", true)),
            (2, response(A, KA, CA, "", true)),
        ] {
            let _previous = tx.send_replace(Ok(over_limit));
            metric(&mut metrics, "rejected").await;
            for status in [&configs.client_status, &configs.server_status] {
                let current = status.current();
                assert!(matches!(
                    current.last_rejection(),
                    Some(
                        spiffe::x509_source::X509UpdateRejection::ResourceLimitExceeded {
                            kind: spiffe::x509_source::LimitKind::MaxBundles,
                            ..
                        }
                    )
                ));
                assert_eq!(current.consecutive_rejections(), count);
                // Reported, not enforced: the accepted revision stays usable.
                assert_eq!(current.source_revision(), 0);
                assert!(current.is_available());
                assert!(current.error().is_none());
            }
            configs.accept(A, KA);
        }

        let _previous = tx.send_replace(Ok(response(B, KB, CB, "", false)));
        let revision = tokio::time::timeout(Duration::from_secs(5), updates.changed())
            .await
            .expect("accepted update after rejections");
        assert_eq!(revision.unwrap(), 1);
        configs.applied(1).await;
        for status in [&configs.client_status, &configs.server_status] {
            let current = status.current();
            assert_eq!(current.last_rejection(), None);
            assert_eq!(current.consecutive_rejections(), 0);
            assert!(current.is_available());
        }
        configs.accept(B, KB);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn ambiguous_x509_update_preserves_trust_until_valid_rotation() {
        ensure_provider();
        let (source, tx, mut metrics, server) = source(response(A, KA, CA, "", true), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let accepted_svid = source.svid().unwrap();
        let accepted_bundles = source.bundle_set().unwrap();
        let mut updates = source.updated();

        let replacement = response(B, KB, CB, "", false);
        let mut ambiguous = replacement.clone();
        ambiguous
            .federated_bundles
            .insert("spiffe://EXAMPLE.org".into(), CA.to_vec().into());
        let _previous = tx.send_replace(Ok(ambiguous));
        metric(&mut metrics, "rejected").await;
        assert_eq!(source.state().revision(), 0);
        assert_eq!(source.svid().unwrap(), accepted_svid);
        assert_eq!(source.bundle_set().unwrap(), accepted_bundles);
        configs.accept(A, KA);
        configs.reject(B, KB);

        let _previous = tx.send_replace(Ok(replacement));
        assert_eq!(updates.changed().await.unwrap(), 1);
        configs.applied(1).await;
        configs.reject(A, KA);
        configs.accept(B, KB);
        assert_eq!(source.bundle_set().unwrap().len(), 1);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn empty_local_bundle_stops_trusting_the_local_ca_until_a_valid_update() {
        ensure_provider();
        let initial = response(A, KA, CA, "", true);
        let (source, tx, _metrics, server) = source(initial.clone(), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let mut updates = source.updated();
        configs.accept(A, KA);
        configs.accept(FOREIGN, KB);

        // Workload API §4.4: an empty local bundle must not leave the old CA trusted.
        let mut empty = initial.clone();
        empty.svids.first_mut().unwrap().bundle = prost::bytes::Bytes::new();
        let _previous = tx.send_replace(Ok(empty));
        let revision = tokio::time::timeout(Duration::from_secs(5), updates.changed())
            .await
            .expect("dropping the local bundle publishes a revision");
        assert_eq!(revision.unwrap(), 1);
        configs.applied(1).await;
        configs.reject(A, KA);
        // Federated trust and the local identity come from the last accepted response.
        configs.accept(FOREIGN, KB);
        assert!(!source.is_healthy());
        for status in [&configs.client_status, &configs.server_status] {
            let current = status.current();
            assert!(matches!(
                current.last_rejection(),
                Some(
                    spiffe::x509_source::X509UpdateRejection::MissingRequiredField {
                        field: "X509SVID.bundle",
                        ..
                    }
                )
            ));
            assert!(current.is_available());
        }

        let _previous = tx.send_replace(Ok(initial));
        assert_eq!(updates.changed().await.unwrap(), 2);
        configs.applied(2).await;
        configs.accept(A, KA);
        assert!(source.is_healthy());
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn empty_key_stops_presenting_the_svid_until_a_valid_update() {
        ensure_provider();
        let initial = response(A, KA, CA, "", false);
        let (source, tx, _metrics, server) = source(initial.clone(), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let mut updates = source.updated();
        configs.accept(A, KA);

        // Workload API §4.4: an empty key must not leave the old SVID presented.
        let mut empty = initial.clone();
        empty.svids.first_mut().unwrap().x509_svid_key = prost::bytes::Bytes::new();
        let _previous = tx.send_replace(Ok(empty));
        let revision = tokio::time::timeout(Duration::from_secs(5), updates.changed())
            .await
            .expect("dropping the SVID publishes a revision");
        assert_eq!(revision.unwrap(), 1);
        configs.applied(1).await;
        assert!(matches!(
            source.svid(),
            Err(spiffe::X509SourceError::NoSuitableSvid)
        ));
        // Neither config has an identity to present, so no handshake completes.
        configs.reject(A, KA);
        for status in [&configs.client_status, &configs.server_status] {
            let current = status.current();
            assert!(!current.is_available());
            assert!(matches!(
                current.last_rejection(),
                Some(
                    spiffe::x509_source::X509UpdateRejection::MissingRequiredField {
                        field: "X509SVID.x509_svid_key",
                        ..
                    }
                )
            ));
        }

        let _previous = tx.send_replace(Ok(initial));
        assert_eq!(updates.changed().await.unwrap(), 2);
        configs.applied(2).await;
        configs.accept(A, KA);
        assert!(configs.server_status.current().is_available());
        source.shutdown().await.unwrap();
        server.abort();
    }

    /// Whether a handshake failed because the verifier holds no bundle for `example.org`.
    fn rejected_for_no_local_bundle(error: &rustls::Error) -> bool {
        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = error
        else {
            return false;
        };
        matches!(
            other.0.downcast_ref::<spiffe_rustls::Error>(),
            Some(spiffe_rustls::Error::NoBundle(trust_domain)) if trust_domain.to_string() == "example.org"
        )
    }

    #[tokio::test]
    async fn empty_local_bundle_without_federation_rejects_each_peer_and_keeps_serving() {
        use spiffe_rustls::{tls_server, TerminalSourcePolicy};

        ensure_provider();
        let initial = response(A, KA, CA, "", false);
        let (source, tx, _metrics, server) = source(initial.clone(), false).await;
        let mut configs = Configs::new(&source, TerminalSourcePolicy::RetainFinal);
        let (one_way, mut one_way_status) = tls_server(source.clone()).build_with_status().unwrap();
        let one_way = Arc::new(one_way);
        // A plain client that trusts CA and does not present a certificate.
        let plain_client = Arc::new(
            rustls::ClientConfig::builder_with_provider(default_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots())
                .with_no_client_auth(),
        );
        let mut updates = source.updated();
        configs.accept(A, KA);
        handshake(Arc::clone(&plain_client), Arc::clone(&one_way)).unwrap();

        let mut empty = initial.clone();
        empty.svids.first_mut().unwrap().bundle = prost::bytes::Bytes::new();
        let _previous = tx.send_replace(Ok(empty));
        let revision = tokio::time::timeout(Duration::from_secs(5), updates.changed())
            .await
            .expect("dropping the local bundle publishes a revision");
        assert_eq!(revision.unwrap(), 1);
        configs.applied(1).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while one_way_status.current().applied_revision() < 1 {
                one_way_status.changed().await.unwrap();
            }
        })
        .await
        .expect("TLS revision acknowledgment");

        // No trust domain has a root left, but the material still builds: each peer is
        // rejected the same way as with federation, and the SVID is still presented.
        for status in [
            &configs.client_status,
            &configs.server_status,
            &one_way_status,
        ] {
            let current = status.current();
            assert!(current.is_available(), "{:?}", current.error());
        }
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let outbound = handshake(
                Arc::clone(&configs.client),
                peer_server_version(A, KA, version),
            )
            .unwrap_err();
            assert!(rejected_for_no_local_bundle(&outbound), "{outbound:?}");
            let inbound = handshake(
                peer_client_version(A, KA, version),
                Arc::clone(&configs.server),
            )
            .unwrap_err();
            assert!(rejected_for_no_local_bundle(&inbound), "{inbound:?}");
        }
        let (client_conn, _) = handshake(Arc::clone(&plain_client), Arc::clone(&one_way)).unwrap();
        assert_eq!(
            client_conn
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref(),
            A
        );
        assert!(!source.is_healthy());

        let _previous = tx.send_replace(Ok(initial));
        assert_eq!(updates.changed().await.unwrap(), 2);
        configs.applied(2).await;
        configs.accept(A, KA);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn empty_bundle_clears_only_the_trust_domain_of_its_svid() {
        ensure_provider();
        // Two SVIDs: A in example.org (bundle CA) and FOREIGN in foreign.example (bundle CB).
        let mut initial = response(A, KA, CA, "", false);
        initial
            .svids
            .extend(response(FOREIGN, KB, CB, "", false).svids);
        // (FOREIGN's `spiffe_id` readable, FOREIGN's leaf readable, peer A accepted)
        for (id_readable, leaf_readable, local_accepted) in [
            (true, true, true),
            (false, true, true),
            (true, false, false),
        ] {
            let (source, tx, _metrics, server) = source(initial.clone(), false).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            let mut updates = source.updated();
            configs.accept(A, KA);
            configs.accept(FOREIGN, KB);

            let mut empty = initial.clone();
            let foreign = empty.svids.last_mut().unwrap();
            foreign.bundle = prost::bytes::Bytes::new();
            if !id_readable {
                // The leaf still names the trust domain the bundle was keyed by.
                foreign.spiffe_id.clear();
            }
            if !leaf_readable {
                // Without a readable leaf, every held SVID's trust domain is cleared.
                foreign.x509_svid = prost::bytes::Bytes::from_static(b"not a certificate");
            }
            let _previous = tx.send_replace(Ok(empty));
            let revision = tokio::time::timeout(Duration::from_secs(5), updates.changed())
                .await
                .expect("dropping a bundle publishes a revision");
            assert_eq!(revision.unwrap(), 1);
            configs.applied(1).await;
            configs.reject(FOREIGN, KB);
            if local_accepted {
                configs.accept(A, KA);
            } else {
                configs.reject(A, KA);
            }
            assert_eq!(source.is_healthy(), local_accepted);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    #[tokio::test]
    async fn temporary_eof_retains_accepted_permission() {
        ensure_provider();
        let (source, tx, mut metrics, server) = source(response(A, KA, CA, "", false), false).await;
        let configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        configs.accept(A, KA);
        drop(tx); // server stream closes, supervisor reconnects
        metric(&mut metrics, "ended").await;
        assert_eq!(source.state().revision(), 0);
        assert!(!source.state().is_closed());
        configs.accept(A, KA);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn picker_mismatch_and_identity_disappearance_publish_federation_removal() {
        ensure_provider();
        for leaf in [A, OTHER] {
            let (source, tx, _metrics, server) =
                source(response(A, KA, CA, "wanted", true), true).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            configs.accept(FOREIGN, KB);
            let mut updates = source.updated();
            let _previous = tx.send_replace(Ok(response(
                leaf,
                if leaf == A { KA } else { KB },
                CB,
                "other",
                false,
            )));
            assert_eq!(updates.changed().await.unwrap(), 1);
            assert!(matches!(
                source.svid(),
                Err(spiffe::x509_source::X509SourceError::NoSuitableSvid)
            ));
            assert!(source
                .bundle_set()
                .unwrap()
                .get(&spiffe::TrustDomain::new("foreign.example").unwrap())
                .is_none());
            configs.reject(FOREIGN, KB);
            configs.applied(1).await;
            configs.reject(FOREIGN, KB);
            let _previous = tx.send_replace(Ok(response(B, KB, CB, "wanted", false)));
            // The new trust is published before the picker runs (revision 2, nothing
            // selected), and the picker's selection after (revision 3).
            let revision = updates.wait_for(|revision| *revision >= 3);
            let revision = tokio::time::timeout(Duration::from_secs(5), revision).await;
            assert_eq!(
                revision
                    .expect("the picker's selection is published")
                    .unwrap(),
                3
            );
            configs.applied(3).await;
            configs.reject(FOREIGN, KB);
            configs.accept(B, KB);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    #[tokio::test]
    async fn expired_identity_does_not_retain_removed_roots() {
        ensure_provider();
        let (source, tx, _metrics, server) = source(response(A, KA, CA, "", false), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        configs.accept(A, KA);
        let mut updates = source.updated();
        let _previous = tx.send_replace(Ok(response(EXPIRED, EXPIRED_KEY, CB, "", false)));
        updates.changed().await.unwrap();
        source.svid().unwrap_err();
        assert_eq!(
            source
                .bundle_set()
                .unwrap()
                .get(&spiffe::TrustDomain::new("example.org").unwrap())
                .unwrap()
                .authorities()
                .first()
                .unwrap()
                .as_bytes(),
            CB
        );
        configs.applied(1).await;
        configs.reject(A, KA);
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn accepted_ca_rotation_with_key_conversion_failure_blocks_both_roles() {
        ensure_provider();
        // SPIFFE rejects a key that doesn't match its leaf, so a mismatch never reaches
        // rustls. A matching key that rustls can't use still fails key conversion.
        assert!(matches!(
            spiffe::X509Svid::parse_from_der(A, KB),
            Err(spiffe::X509SvidError::PrivateKeyMismatch)
        ));
        spiffe::X509Svid::parse_from_der(UNSUPPORTED_LEAF, UNSUPPORTED).unwrap();
        let err = rustls::sign::CertifiedKey::from_der(
            vec![cert(UNSUPPORTED_LEAF)],
            key(UNSUPPORTED),
            rustls::crypto::CryptoProvider::get_default().unwrap(),
        )
        .unwrap_err();
        assert!(!matches!(err, rustls::Error::InconsistentKeys(_)));
        let (source, tx, _metrics, server) = source(response(A, KA, CA, "", false), false).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        configs.accept(A, KA);
        let mut updates = source.updated();
        let _previous = tx.send_replace(Ok(response(UNSUPPORTED_LEAF, UNSUPPORTED, CB, "", false)));
        updates.changed().await.unwrap();
        configs.reject(A, KA);
        configs.applied(1).await;
        assert!(!configs.client_status.current().is_available());
        assert!(configs
            .client_status
            .current()
            .error()
            .unwrap()
            .to_string()
            .contains("certified key"));
        configs.reject(A, KA);
        let _previous = tx.send_replace(Ok(response(B, KB, CB, "", false)));
        updates.changed().await.unwrap();
        configs.applied(2).await;
        configs.reject(A, KA);
        configs.accept(B, KB);
        source.shutdown().await.unwrap();
        server.abort();
    }

    fn exchange(client: &mut rustls::ClientConnection, server: &mut rustls::ServerConnection) {
        client.writer().write_all(b"still connected").unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        server.read_tls(&mut Cursor::new(bytes)).unwrap();
        server.process_new_packets().unwrap();
        let mut payload = [0; 15];
        server.reader().read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"still connected");
    }

    #[tokio::test]
    async fn terminal_policies_and_existing_connections() {
        ensure_provider();
        for policy in [
            spiffe_rustls::TerminalSourcePolicy::RetainFinal,
            spiffe_rustls::TerminalSourcePolicy::FailClosed,
        ] {
            let (source, _tx, _metrics, server) =
                source(response(A, KA, CA, "", false), false).await;
            let mut configs = Configs::new(&source, policy);
            configs.accept(A, KA);
            let (mut outbound, mut peer_server) =
                handshake(Arc::clone(&configs.client), peer_server(A, KA)).unwrap();
            let (mut peer_client, mut inbound) =
                handshake(peer_client(A, KA), Arc::clone(&configs.server)).unwrap();
            source.shutdown().await.unwrap();
            configs.terminated().await;
            assert!(source.state().is_closed());
            if policy == spiffe_rustls::TerminalSourcePolicy::RetainFinal {
                configs.accept(A, KA);
            } else {
                configs.reject(A, KA);
            }
            exchange(&mut outbound, &mut peer_server);
            exchange(&mut peer_client, &mut inbound);
            server.abort();
        }
    }

    #[tokio::test]
    async fn runtime_teardown_closes_unpolled_source_and_tls_watchers() {
        ensure_provider();
        let (endpoint, _tx, _events, server) =
            serve::<X509svidRequest, _>(response(A, KA, CA, "", false), false).await;
        let (source, retain, closed) = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let material = runtime.block_on(async {
                let source = spiffe::X509Source::builder()
                    .endpoint(endpoint)
                    .build()
                    .await
                    .unwrap();
                let retain =
                    Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
                let closed = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::FailClosed);
                assert!(!source.is_healthy(), "supervisor has not been polled");
                (source, retain, closed) // no yield after spawning any watcher
            });
            drop(runtime);
            material
        })
        .await
        .unwrap();
        assert!(source.state().is_closed());
        source.svid().unwrap_err();
        assert!(!retain.client_status.current().is_refreshing());
        assert!(!closed.server_status.current().is_refreshing());
        retain.accept(A, KA);
        closed.reject(A, KA);
        server.abort();
    }

    #[tokio::test]
    async fn rotation_fails_no_handshake_that_runs_before_the_tls_watcher() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const TASKS: u32 = 32;
        ensure_provider();
        let (source, tx, _metrics, server) = source(response(A, KA, CA, "", false), false).await;
        // Each task waits for the next source revision and handshakes as soon as it
        // wakes. The tasks subscribe before the configurations exist, so on this
        // current_thread runtime they are woken before the TLS material watcher.
        let ready = Arc::new(tokio::sync::Semaphore::new(0));
        let failures = Arc::new(AtomicUsize::new(0));
        let configs = Arc::new(tokio::sync::OnceCell::new());
        let tasks: Vec<_> = std::iter::repeat_with(|| {
            let mut updates = source.updated();
            let (ready, failures, configs) = (
                Arc::clone(&ready),
                Arc::clone(&failures),
                Arc::clone(&configs),
            );
            tokio::spawn(async move {
                let changed = updates.changed();
                ready.add_permits(1);
                changed.await.unwrap();
                let configs: &Configs = configs.get().unwrap();
                for (client, server) in [
                    (Arc::clone(&configs.client), peer_server(A, KA)),
                    (peer_client(A, KA), Arc::clone(&configs.server)),
                ] {
                    if handshake(client, server).is_err() {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .take(TASKS as usize)
        .collect();
        let _permits = ready.acquire_many(TASKS).await.unwrap();
        let built = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::FailClosed);
        built.accept(A, KA);
        assert!(configs.set(built).is_ok());
        // Federation change: same identity and local CA, new revision.
        let _previous = tx.send_replace(Ok(response(A, KA, CA, "", true)));
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(failures.load(Ordering::Relaxed), 0);
        assert_eq!(source.state().revision(), 1);
        let configs = configs.get().unwrap();
        configs.accept(A, KA);
        for status in [&configs.client_status, &configs.server_status] {
            let current = status.current();
            assert_eq!(current.applied_revision(), 1);
            assert!(current.is_available());
        }
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn configs_built_on_an_undriven_runtime_follow_every_revision() {
        ensure_provider();
        let (source, tx, _metrics, server) = source(response(A, KA, CA, "", false), false).await;
        // A synchronous server that enters a runtime only to build its configurations.
        // That runtime is never driven, so the TLS material watcher never runs.
        let undriven = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let configs = {
            let _entered = undriven.enter();
            Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::FailClosed)
        };
        configs.accept(A, KA);
        let mut updates = source.updated();
        let mut revision = 0;
        for (update, usable) in [
            // CA rotation to a new identity.
            (Ok(response(B, KB, CB, "", false)), Some((B, KB))),
            // Withdrawal: refused before conversion.
            (Err(tonic::Status::permission_denied("withdrawn")), None),
            // Back to A, then a key the crypto provider cannot load: blocked.
            (Ok(response(A, KA, CA, "", false)), Some((A, KA))),
            (
                Ok(response(UNSUPPORTED_LEAF, UNSUPPORTED, CB, "", false)),
                None,
            ),
            (Ok(response(B, KB, CB, "", false)), Some((B, KB))),
        ] {
            let _previous = tx.send_replace(update);
            updates.changed().await.unwrap();
            revision += 1;
            assert_eq!(source.state().revision(), revision);
            if let Some((leaf, key)) = usable {
                configs.accept(leaf, key);
                let (other, other_key) = if leaf == A { (B, KB) } else { (A, KA) };
                configs.reject(other, other_key);
            } else {
                configs.reject(A, KA);
                configs.reject(B, KB);
            }
            for status in [&configs.client_status, &configs.server_status] {
                let current = status.current();
                assert_eq!(current.source_revision(), revision);
                assert!(current.is_refreshing());
                assert_eq!(current.is_available(), usable.is_some());
            }
        }
        source.shutdown().await.unwrap();
        server.abort();
        undriven.shutdown_background();
    }

    #[tokio::test]
    async fn retain_final_never_resurrects_withdrawal_or_failed_conversion() {
        ensure_provider();
        for deny in [true, false] {
            let (source, tx, _metrics, server) =
                source(response(A, KA, CA, "", false), false).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            configs.accept(A, KA);
            let mut updates = source.updated();
            let _previous = tx.send_replace(if deny {
                Err(tonic::Status::permission_denied("withdrawn"))
            } else {
                Ok(response(UNSUPPORTED_LEAF, UNSUPPORTED, CB, "", false))
            });
            updates.changed().await.unwrap();
            source.shutdown().await.unwrap();
            configs.terminated().await;
            configs.reject(A, KA);
            server.abort();
        }
    }

    #[tokio::test]
    async fn interrupted_concurrent_shutdown_preserves_final_tls_revision() {
        use std::future::Future as _;
        use std::task::Poll;

        for policy in [
            spiffe_rustls::TerminalSourcePolicy::RetainFinal,
            spiffe_rustls::TerminalSourcePolicy::FailClosed,
        ] {
            // Denial, failed conversion, recovery from that block, and transient outage.
            for event in 0..4 {
                let (source, tx, mut metrics, server) =
                    source(response(A, KA, CA, "", false), false).await;
                let mut configs = Configs::new(&source, policy);
                configs.accept(A, KA); // otherwise valid peers in both roles and TLS versions
                let mut updates = source.updated();
                let _previous = tx.send_replace(match event {
                    0 => Err(tonic::Status::permission_denied("withdrawn")),
                    3 => Err(tonic::Status::unavailable("temporary")),
                    _ => Ok(response(UNSUPPORTED_LEAF, UNSUPPORTED, CB, "", false)),
                });
                let revision = if event == 3 {
                    metric(&mut metrics, "reconnect").await;
                    configs.accept(A, KA); // outage retains current permission
                    0
                } else {
                    updates.changed().await.unwrap();
                    configs.reject(A, KA);
                    if event == 2 {
                        let _previous = tx.send_replace(Ok(response(B, KB, CB, "", false)));
                        updates.changed().await.unwrap();
                        2
                    } else {
                        1
                    }
                };

                // Poll both callers without scheduling the supervisor in between.
                // Discard the first join waiter, then drive the retained join from the second.
                let mut first = Box::pin(source.shutdown());
                assert!(
                    std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                        .await
                        .is_pending()
                );
                let mut second = Box::pin(source.shutdown_with_timeout(Duration::from_secs(5)));
                assert!(
                    std::future::poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
                        .await
                        .is_pending()
                );
                drop(first);
                second.await.unwrap();
                configs.applied(revision).await;
                assert!(source.state().is_closed());
                assert_eq!(source.state().revision(), revision);

                for status in [&configs.client_status, &configs.server_status] {
                    let final_state = status.current();
                    assert_eq!(final_state.source_revision(), revision);
                    assert!(!final_state.is_refreshing());
                    match event {
                        0 => assert!(matches!(
                            final_state.error(),
                            Some(spiffe_rustls::Error::Source(
                                spiffe::x509_source::X509SourceError::Withdrawn(_)
                            ))
                        )),
                        1 if policy == spiffe_rustls::TerminalSourcePolicy::RetainFinal => {
                            assert!(matches!(final_state.error(), Some(
                                spiffe_rustls::Error::MaterialUnavailable(cause)
                            ) if matches!(cause.as_ref(), spiffe_rustls::Error::CertifiedKey(_))));
                        }
                        _ if policy == spiffe_rustls::TerminalSourcePolicy::FailClosed => {
                            assert!(matches!(
                                final_state.error(),
                                Some(spiffe_rustls::Error::SourceClosed)
                            ));
                        }
                        _ => assert!(final_state.is_available()),
                    }
                }
                if event < 2 || policy == spiffe_rustls::TerminalSourcePolicy::FailClosed {
                    configs.reject(A, KA);
                } else if event == 2 {
                    configs.reject(A, KA);
                    configs.accept(B, KB); // RetainFinal uses recovered B, never old A
                } else {
                    configs.accept(A, KA);
                }
                source.shutdown().await.unwrap();
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn jwt_withdrawal_survives_interrupted_shutdown() {
        use std::future::Future as _;
        use std::task::Poll;
        let initial = JwtBundlesResponse {
            bundles: HashMap::from([(
                "spiffe://example.org".into(),
                br#"{"keys":[{"kid":"a","kty":"EC","crv":"P-256","x":"unused","y":"unused"}]}"#
                    .to_vec()
                    .into(),
            )]),
        };
        let (endpoint, tx, _events, server) = serve::<JwtBundlesRequest, _>(initial, false).await;
        let source = spiffe::JwtSource::builder()
            .endpoint(endpoint)
            .build()
            .await
            .unwrap();
        source.bundle_set().unwrap();
        let mut updates = source.updated();
        let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
        assert_eq!(updates.changed().await.unwrap(), 1);
        let mut first = Box::pin(source.shutdown());
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(first);
        source.shutdown().await.unwrap();
        let final_state = source.state();
        assert!(final_state.is_closed());
        assert_eq!(final_state.revision(), 1);
        assert!(matches!(
            final_state.bundle_set(),
            Err(spiffe::jwt_source::JwtSourceError::Withdrawn(_))
        ));
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn jwt_malformed_bundle_maps_preserve_withdrawal_and_allow_domain_removal() {
        // Public P-256 authority from the signed JWT policy corpus, kept local
        // so this integration target remains self-contained when packaged.
        let jwks = br#"{"keys":[{"crv":"P-256","kid":"probe","kty":"EC","x":"pf-F3qt3WiBQ2hPjVIp0W8C-ltc7VGCJqW-0sJgoKTI","y":"bsqDObxnMnAkXVbmLLlxinbSRyaLNL-28UWmN5rlg44"}]}"#;
        let initial = JwtBundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), jwks.to_vec().into()),
                ("spiffe://foreign.example".into(), jwks.to_vec().into()),
            ]),
        };
        let foreign = spiffe::TrustDomain::new("foreign.example").unwrap();
        let (endpoint, tx, mut events, server) =
            serve::<JwtBundlesRequest, _>(initial.clone(), false).await;
        let (metrics_tx, mut metrics) = mpsc::unbounded_channel();
        let source = spiffe::JwtSource::builder()
            .endpoint(endpoint)
            .metrics(Arc::new(Metrics(metrics_tx)))
            .reconnect_backoff(Duration::ZERO, Duration::ZERO)
            .build()
            .await
            .unwrap();
        let mut updates = source.updated();
        // An empty bundle map is rejected and drops the held bundles (Workload API §4.4).
        let _previous = tx.send_replace(Ok(JwtBundlesResponse::default()));
        assert_eq!(updates.changed().await.unwrap(), 1);
        metric(&mut metrics, "error").await;
        assert_eq!(source.state().revision(), 1);
        assert!(source.bundle_set().unwrap().is_empty());
        assert!(matches!(
            source.state().last_rejection(),
            Some(spiffe::jwt_source::JwtUpdateRejection::MissingRequiredField { .. })
        ));
        assert!(!source.is_healthy());
        let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
        assert_eq!(updates.changed().await.unwrap(), 2);
        metric(&mut metrics, "reconnect").await;
        let _previous = tx.send_replace(Ok(JwtBundlesResponse::default()));
        metric(&mut metrics, "error").await;
        assert_eq!(source.state().revision(), 2);
        assert!(source.state().withdrawal().is_some());
        let ambiguous = JwtBundlesResponse {
            bundles: HashMap::from([
                ("spiffe://example.org".into(), jwks.to_vec().into()),
                ("EXAMPLE.org".into(), br#"{"keys":[]}"#.to_vec().into()),
            ]),
        };
        let _previous = tx.send_replace(Ok(ambiguous.clone()));
        wait_for_event(&mut events, &MockEvent::Response(ambiguous.clone())).await;
        metric(&mut metrics, "error").await;
        assert_eq!(source.state().revision(), 2);
        assert!(matches!(
            source.bundle_set(),
            Err(spiffe::jwt_source::JwtSourceError::Withdrawn(_))
        ));

        let _previous = tx.send_replace(Ok(initial.clone()));
        assert_eq!(updates.changed().await.unwrap(), 3);
        metric(&mut metrics, "update").await;
        let accepted = source.bundle_set().unwrap();
        assert_eq!(accepted.len(), 2);
        let _previous = tx.send_replace(Ok(ambiguous));
        metric(&mut metrics, "error").await;
        assert_eq!(source.state().revision(), 3);
        assert_eq!(source.bundle_set().unwrap(), accepted);

        let mut removed = initial;
        removed.bundles.remove("spiffe://foreign.example");
        let _previous = tx.send_replace(Ok(removed));
        assert_eq!(updates.changed().await.unwrap(), 4);
        assert_eq!(source.bundle_set().unwrap().len(), 1);
        assert!(source.bundle_set().unwrap().get(&foreign).is_none());
        let empty_authorities = JwtBundlesResponse {
            bundles: HashMap::from([(
                "spiffe://example.org".into(),
                br#"{"keys":[]}"#.to_vec().into(),
            )]),
        };
        let _previous = tx.send_replace(Ok(empty_authorities));
        assert_eq!(updates.changed().await.unwrap(), 5);
        assert_eq!(source.bundle_set().unwrap().len(), 1);
        assert!(!source.is_healthy());
        assert!(source.state().withdrawal().is_none());
        source.shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn jwt_bundle_denial_is_scoped_and_identical_response_recovers() {
        for headers in [true, false] {
            for msg in ["denied", "no identity issued"] {
                let initial=JwtBundlesResponse { bundles: HashMap::from([("spiffe://example.org".into(),br#"{"keys":[{"kid":"a","kty":"EC","crv":"P-256","x":"unused","y":"unused"}]}"#.to_vec().into())]) };
                let (endpoint, tx, mut events, server) =
                    serve::<JwtBundlesRequest, _>(initial.clone(), headers).await;
                let source = spiffe::JwtSource::builder()
                    .endpoint(endpoint)
                    .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
                    .build()
                    .await
                    .unwrap();
                let mut updates = source.updated();
                if headers {
                    wait_for_event(&mut events, &MockEvent::WaitingForHeaderDenial).await;
                }
                let _previous = tx.send_replace(Err(tonic::Status::permission_denied(msg)));
                let withdrawn = tokio::time::timeout(Duration::from_secs(5), updates.changed())
                    .await
                    .expect("source must process the denial")
                    .unwrap();
                assert_eq!(withdrawn, 1);
                assert!(matches!(
                    source.bundle_set(),
                    Err(spiffe::jwt_source::JwtSourceError::Withdrawn(_))
                ));
                assert!(!source.is_healthy());
                let _previous = tx.send_replace(Ok(initial));
                assert_eq!(updates.changed().await.unwrap(), 2);
                assert_eq!(source.bundle_set().unwrap().len(), 1);
                source.shutdown().await.unwrap();
                server.abort();
            }
        }
    }
    #[tokio::test]
    async fn usable_identity_with_federation_removal_keeps_only_current_domains() {
        ensure_provider();
        for empty_bundle in [false, true] {
            let (source, tx, _metrics, server) = source(response(A, KA, CA, "", true), false).await;
            let mut configs =
                Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
            configs.accept(FOREIGN, KB);
            configs.accept(A, KA);
            let mut updates = source.updated();
            let mut replacement = response(A, KA, CA, "", empty_bundle);
            if empty_bundle {
                // Empty optional federation is a valid accepted root replacement.
                replacement
                    .federated_bundles
                    .insert("spiffe://foreign.example".into(), Vec::new().into());
            }
            let _previous = tx.send_replace(Ok(replacement));
            updates.changed().await.unwrap();
            configs.applied(1).await;
            assert!(configs.client_status.current().is_available());
            configs.reject(FOREIGN, KB);
            configs.accept(A, KA);
            source.shutdown().await.unwrap();
            server.abort();
        }
    }

    /// Picks with `pick`; its next call after [`PickerPause::arm`] blocks until
    /// [`PickerPause::release`], for at most 10 seconds.
    #[derive(Debug)]
    struct PausingPicker {
        pick: fn(&[Arc<spiffe::X509Svid>]) -> Option<usize>,
        calls: watch::Sender<usize>,
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: mpsc::UnboundedSender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl spiffe::x509_source::SvidPicker for PausingPicker {
        fn pick_svid(&self, svids: &[Arc<spiffe::X509Svid>]) -> Option<usize> {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                let _sent = self.entered.send(());
                // Lets other tasks run on this worker, also the ones the source just woke.
                // Returns early when the test drops its sender.
                let _released = tokio::task::block_in_place(|| {
                    self.release
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10))
                });
            }
            let picked = (self.pick)(svids);
            // Counted once the call can no longer pause.
            self.calls.send_modify(|calls| *calls += 1);
            picked
        }
    }
    struct PickerPause {
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: mpsc::UnboundedReceiver<()>,
        release: std::sync::mpsc::Sender<()>,
    }
    impl PickerPause {
        fn arm(&self) {
            self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        async fn entered(&mut self) {
            tokio::time::timeout(Duration::from_secs(5), self.entered.recv())
                .await
                .expect("the armed picker runs")
                .unwrap();
        }
        fn release(&self) {
            self.release.send(()).unwrap();
        }
    }
    /// Returns once the source has picked for both initial responses: the initial sync's
    /// and the same response again on the first update stream. An update published before
    /// the second would replace it, so the picker would run once less.
    async fn pausing_source(
        initial: X509svidResponse,
        pick: fn(&[Arc<spiffe::X509Svid>]) -> Option<usize>,
    ) -> (
        spiffe::X509Source,
        watch::Sender<Result<X509svidResponse, tonic::Status>>,
        mpsc::UnboundedReceiver<&'static str>,
        PickerPause,
        tokio::task::JoinHandle<()>,
    ) {
        let (endpoint, tx, _events, server) = serve::<X509svidRequest, _>(initial, false).await;
        let (calls_tx, mut calls) = watch::channel(0);
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (entered_tx, entered) = mpsc::unbounded_channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let (metrics_tx, metrics) = mpsc::unbounded_channel();
        let source = spiffe::X509Source::builder()
            .endpoint(endpoint)
            .metrics(Arc::new(Metrics(metrics_tx)))
            .reconnect_backoff(Duration::from_millis(10), Duration::from_millis(10))
            .picker(PausingPicker {
                pick,
                calls: calls_tx,
                armed: Arc::clone(&armed),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })
            .build()
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), calls.wait_for(|calls| *calls >= 2))
            .await
            .expect("the source picks for both initial responses")
            .unwrap();
        let pause = PickerPause {
            armed,
            entered,
            release,
        };
        (source, tx, metrics, pause, server)
    }

    /// Like [`Configs::reject`], but reports each TLS 1.2 and 1.3 handshake, in either
    /// direction, that completed.
    fn reject_each(configs: &Configs, leaf: &[u8], k: &[u8]) {
        let mut completed = Vec::new();
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let outbound = peer_server_version(leaf, k, version);
            if handshake(Arc::clone(&configs.client), outbound).is_ok() {
                completed.push(format!("outbound {:?}", version.version));
            }
            let inbound = peer_client_version(leaf, k, version);
            if handshake(inbound, Arc::clone(&configs.server)).is_ok() {
                completed.push(format!("inbound {:?}", version.version));
            }
        }
        assert!(completed.is_empty(), "handshakes completed: {completed:?}");
    }

    /// Sends `update` with the picker armed, runs `during` while the picker is paused in
    /// it, then releases the picker, waits for its revision `revision` to apply and runs
    /// `after`.
    async fn with_paused_picker(
        initial: X509svidResponse,
        update: X509svidResponse,
        revision: u64,
        during: impl Fn(&Configs),
        after: impl Fn(&Configs),
    ) {
        ensure_provider();
        let (source, tx, _metrics, mut pause, server) = pausing_source(initial, |svids| {
            spiffe::x509_source::SvidPicker::pick_svid(&Picker, svids)
        })
        .await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        pause.arm();
        let _previous = tx.send_replace(Ok(update));
        pause.entered().await;
        during(&configs);
        pause.release();
        configs.applied(revision).await;
        assert_eq!(source.state().revision(), revision);
        after(&configs);
        source.shutdown().await.unwrap();
        server.abort();
    }

    // The picker blocks the worker running the source supervisor; the test runs on
    // another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_key_stops_presenting_the_svid_before_the_picker_returns() {
        let initial = response(A, KA, CA, "wanted", false);
        let mut empty = initial.clone();
        empty.svids.first_mut().unwrap().x509_svid_key = prost::bytes::Bytes::new();
        // Neither config has an identity to present, so no handshake completes.
        let no_identity = |configs: &Configs| reject_each(configs, A, KA);
        with_paused_picker(initial, empty, 1, no_identity, no_identity).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn empty_key_and_bundle_stop_trusting_the_bundle_before_the_picker_returns() {
        // `example.org/service` (selected, bundle A's CA) and `foreign.example/service`
        // (bundle B's CA). The response empties the key and bundle of the second.
        let mut initial = response(A, KA, CA, "wanted", false);
        let foreign = response(FOREIGN, KB, CB, "", false).svids.remove(0);
        initial.svids.push(foreign.clone());
        let empty = X509svidResponse {
            svids: vec![X509svid {
                x509_svid_key: prost::bytes::Bytes::new(),
                bundle: prost::bytes::Bytes::new(),
                ..foreign
            }],
            ..Default::default()
        };
        let removed_trust = |configs: &Configs| {
            reject_each(configs, FOREIGN, KB);
            configs.accept(A, KA);
        };
        with_paused_picker(initial, empty, 1, removed_trust, removed_trust).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_federation_removal_applies_before_the_picker_returns() {
        let removed_trust = |configs: &Configs| {
            reject_each(configs, FOREIGN, KB);
            configs.accept(A, KA);
        };
        with_paused_picker(
            response(A, KA, CA, "wanted", true),
            response(A, KA, CA, "wanted", false),
            1,
            removed_trust,
            removed_trust,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_authority_removal_applies_before_the_picker_returns() {
        // `other` is issued by B's CA, which the update removes from `example.org`.
        let removed_authority = |configs: &Configs| {
            reject_each(configs, OTHER, KB);
            configs.accept(A, KA);
        };
        with_paused_picker(
            response(A, KA, &[CA, CB].concat(), "wanted", false),
            response(A, KA, CA, "wanted", false),
            1,
            removed_authority,
            removed_authority,
        )
        .await;
    }

    /// The leaf certificate `configs` present in each TLS 1.2 and 1.3 handshake, in either
    /// direction, with a peer holding `leaf` and `k`; `None` for one that fails.
    fn presented(configs: &Configs, leaf: &[u8], k: &[u8]) -> Vec<(String, Option<Vec<u8>>)> {
        let mut presented = Vec::new();
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let outbound = handshake(
                Arc::clone(&configs.client),
                peer_server_version(leaf, k, version),
            )
            .ok()
            .and_then(|(_, server)| Some(server.peer_certificates()?.first()?.to_vec()));
            presented.push((format!("outbound {:?}", version.version), outbound));
            let inbound = handshake(
                peer_client_version(leaf, k, version),
                Arc::clone(&configs.server),
            )
            .ok()
            .and_then(|(client, _)| Some(client.peer_certificates()?.first()?.to_vec()));
            presented.push((format!("inbound {:?}", version.version), inbound));
        }
        presented
    }

    /// Asserts that every handshake of [`presented`] completes presenting `wanted`.
    fn presents(configs: &Configs, wanted: &[u8]) {
        for (handshake, presented) in presented(configs, A, KA) {
            assert!(
                presented.as_deref() == Some(wanted),
                "{handshake}: did not present the wanted SVID"
            );
        }
    }

    // The picker blocks the worker running the source supervisor; the test runs on
    // another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reauthorization_does_not_present_an_svid_picked_while_withdrawn() {
        // `example.org/service` (A), `example.org/other` (B) and `foreign.example/service`
        // (C). The picker selects the second SVID, so B, and C once A is dropped.
        ensure_provider();
        let mut initial = response(A, KA, &[CA, CB].concat(), "", false);
        for (leaf, bundle) in [(OTHER, [CA, CB].concat()), (FOREIGN, CB.to_vec())] {
            initial
                .svids
                .push(response(leaf, KB, &bundle, "", false).svids.remove(0));
        }
        let mut empty_key = initial.clone();
        empty_key.svids.truncate(1);
        empty_key.svids.first_mut().unwrap().x509_svid_key = prost::bytes::Bytes::new();
        let (source, tx, mut metrics, mut pause, server) =
            pausing_source(initial.clone(), |svids| (svids.len() > 1).then_some(1)).await;
        let mut configs = Configs::new(&source, spiffe_rustls::TerminalSourcePolicy::RetainFinal);
        let svid_id = || source.svid().map(|svid| svid.spiffe_id().to_string());
        let state_svid_id = || {
            source
                .state()
                .svid()
                .map(|svid| svid.spiffe_id().to_string())
        };
        let other = "spiffe://example.org/other".to_owned();
        assert_eq!(svid_id().unwrap(), other);
        presents(&configs, OTHER);

        let mut updates = source.updated();
        let _previous = tx.send_replace(Err(tonic::Status::permission_denied("withdrawn")));
        assert_eq!(updates.changed().await.unwrap(), 1);
        metric(&mut metrics, "reconnect").await;
        // Drops A while withdrawn, leaving B and C.
        let _previous = tx.send_replace(Ok(empty_key));
        metric(&mut metrics, "rejected").await;
        assert!(source.state().withdrawal().is_some());

        // The agent reauthorizes all three, and the picker is paused in that response.
        pause.arm();
        let _previous = tx.send_replace(Ok(initial));
        pause.entered().await;
        // Nothing but B, or no SVID, while the picker runs.
        let mut violations = Vec::new();
        for (read, id) in [("svid()", svid_id()), ("state().svid()", state_svid_id())] {
            match id {
                Ok(id) if id != other => violations.push(format!("{read} returns {id}")),
                _ => {}
            }
        }
        for (handshake, presented) in presented(&configs, A, KA) {
            match presented {
                Some(leaf) if leaf == FOREIGN => {
                    violations.push(format!("{handshake} presents C"));
                }
                Some(leaf) if leaf != OTHER => violations.push(format!("{handshake} presents A")),
                _ => {}
            }
        }
        pause.release();
        assert!(violations.is_empty(), "{violations:#?}");
        // `update` is recorded once the source has published the picker's selection.
        metric(&mut metrics, "update").await;
        assert_eq!(svid_id().unwrap(), other);
        assert_eq!(state_svid_id().unwrap(), other);
        // The withdrawal (1) and the reauthorization keeping B (2); the picker selects B
        // too, so nothing more is published.
        assert_eq!(source.state().revision(), 2);
        configs.applied(2).await;
        presents(&configs, OTHER);
        source.shutdown().await.unwrap();
        server.abort();
    }

    /// Requests the source's closure without waiting for its supervisor, which may be
    /// paused in a picker.
    fn close(source: &spiffe::X509Source) {
        use std::future::Future as _;
        let shutdown = std::pin::pin!(source.shutdown());
        assert!(shutdown
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending());
        assert!(source.state().is_closed());
    }

    const POLICIES: [spiffe_rustls::TerminalSourcePolicy; 2] = [
        spiffe_rustls::TerminalSourcePolicy::RetainFinal,
        spiffe_rustls::TerminalSourcePolicy::FailClosed,
    ];

    // The picker blocks the worker running the source supervisor; the test runs on
    // another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_selection_made_after_the_source_closed_does_not_block_retained_material() {
        // Each update publishes revision 1 before the picker runs: with A still selected,
        // or with no selection if A is gone from it.
        let mut adds_other = response(A, KA, &[CA, CB].concat(), "", false);
        adds_other.svids.push(
            response(OTHER, KB, &[CA, CB].concat(), "", false)
                .svids
                .remove(0),
        );
        for policy in POLICIES {
            for (update, final_svid) in [
                (adds_other.clone(), Some(A)),
                (response(B, KB, CB, "", false), None),
            ] {
                let context = format!("{policy:?}, final SVID: {}", final_svid.is_some());
                let (source, tx, mut metrics, mut pause, server) =
                    pausing_source(response(A, KA, CA, "", false), |svids| {
                        svids.len().checked_sub(1)
                    })
                    .await;
                let mut configs = Configs::new(&source, policy);
                configs.accept(A, KA);
                let mut updates = source.updated();
                pause.arm();
                let _previous = tx.send_replace(Ok(update));
                pause.entered().await;
                assert_eq!(updates.changed().await.unwrap(), 1);
                close(&source);
                assert!(matches!(
                    updates.changed().await,
                    Err(spiffe::x509_source::X509SourceError::Closed)
                ));
                // The watchers stop at the closure, while the picker still runs.
                configs.watchers_stopped().await;
                pause.release();
                source.shutdown().await.unwrap();

                let mut violations = Vec::new();
                let state = source.state();
                if state.revision() != 1 {
                    violations.push(format!("the source is at revision {}", state.revision()));
                }
                if !matches!(
                    updates.changed().await,
                    Err(spiffe::x509_source::X509SourceError::Closed)
                ) {
                    violations.push("changed() returned an update after Closed".into());
                }
                // For the material published before the picker ran.
                let recorded = std::iter::from_fn(|| metrics.try_recv().ok())
                    .filter(|event| *event == "update")
                    .count();
                if recorded != 1 {
                    violations.push(format!("{recorded} updates were recorded"));
                }
                let retained = policy == spiffe_rustls::TerminalSourcePolicy::RetainFinal;
                for status in [&configs.client_status, &configs.server_status] {
                    let status = status.current();
                    let expected = match (status.error(), final_svid) {
                        (None, Some(_)) => retained,
                        (Some(spiffe_rustls::Error::SourceClosed), Some(_)) => !retained,
                        (
                            Some(spiffe_rustls::Error::Source(
                                spiffe::x509_source::X509SourceError::NoSuitableSvid,
                            )),
                            None,
                        ) => true,
                        _ => false,
                    };
                    if !expected {
                        violations.push(format!("unexpected status: {status:?}"));
                    }
                }
                assert!(violations.is_empty(), "{context}: {violations:#?}");
                match final_svid.filter(|_| retained) {
                    Some(svid) => presents(&configs, svid),
                    None => configs.reject(A, KA),
                }
                server.abort();
            }
        }
    }

    // The watchers don't run until the source has closed, so they find the rotation and
    // the closure together. An update in progress when the source closes can't be placed
    // from here without a picker: the unit tests of `spiffe` cover it.
    #[tokio::test]
    async fn watchers_behind_the_closure_settle_on_the_final_revision() {
        let rotation = || Ok(response(OTHER, KB, &[CA, CB].concat(), "", false));
        for rotation_first in [true, false] {
            for policy in POLICIES {
                let (source, tx, _metrics, server) =
                    source(response(A, KA, &[CA, CB].concat(), "", false), false).await;
                let watchers = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                let mut configs = {
                    let _entered = watchers.enter();
                    Configs::new(&source, policy)
                };
                let mut updates = source.updated();
                if rotation_first {
                    let _previous = tx.send_replace(rotation());
                    assert_eq!(updates.changed().await.unwrap(), 1);
                    source.shutdown().await.unwrap();
                } else {
                    source.shutdown().await.unwrap();
                    let _previous = tx.send_replace(rotation());
                }

                // A watcher that ignores the closure can keep its runtime from ever firing
                // the timeout in `watchers_stopped`, so this runtime bounds the wait too.
                // On a thread of its own: a runtime waits for its blocking tasks on drop.
                let (stopped_tx, stopped) = tokio::sync::oneshot::channel();
                let _detached = std::thread::spawn(move || {
                    watchers.block_on(configs.watchers_stopped());
                    let _sent = stopped_tx.send((configs, watchers));
                });
                let (configs, watchers) = tokio::time::timeout(Duration::from_secs(15), stopped)
                    .await
                    .expect("the TLS material watchers must stop, not occupy their runtime")
                    .expect("the TLS material watchers must stop");

                let context = format!("{policy:?}, rotation first: {rotation_first}");
                let (revision, svid) = if rotation_first { (1, OTHER) } else { (0, A) };
                assert_eq!(source.state().revision(), revision, "{context}");
                for status in [&configs.client_status, &configs.server_status] {
                    let status = status.current();
                    assert_eq!(status.source_revision(), revision, "{context}");
                    assert_eq!(status.applied_revision(), revision, "{context}");
                }
                match policy {
                    spiffe_rustls::TerminalSourcePolicy::RetainFinal => presents(&configs, svid),
                    _ => configs.reject(A, KA),
                }
                watchers.shutdown_background();
                server.abort();
            }
        }
    }
}
