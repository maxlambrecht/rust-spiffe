//! The public SPIFFE certificate verifiers and resolvers installed in configurations
//! the caller builds.
//!
//! No test here installs a process-default crypto provider: each passes its
//! provider explicitly and checks that none was installed.
#![allow(
    unused_crate_dependencies,
    reason = "used in library or generated wire module"
)]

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
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
mod caller_config {
    use futures::{stream, StreamExt as _};
    use rustls::client::danger::HandshakeSignatureValid;
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::time_provider::TimeProvider;
    use rustls::version::{TLS12, TLS13};
    use rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, HandshakeKind,
        ServerConfig, SignatureScheme, SupportedProtocolVersion,
    };
    use spiffe::{SpiffeId, TrustDomain, X509Source};
    use spiffe_rustls::{
        authorizer, client_cert_resolver, client_cert_verifier, disable_client_resumption,
        disable_server_resumption, mtls_client, mtls_server, peer_spiffe_id, server_cert_resolver,
        server_cert_verifier, Error, SpiffeClientCertResolver, SpiffeClientCertVerifier,
        SpiffeServerCertResolver, SpiffeServerCertVerifier, TerminalSourcePolicy, TlsStatus,
        TrustDomainPolicy,
    };
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::{convert::Infallible, future::ready, sync::Arc, time::Duration};
    use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

    #[expect(
        clippy::allow_attributes,
        reason = "dead_code fires here on stable but not on the 1.88 MSRV"
    )]
    #[allow(dead_code, reason = "the shared wire module also defines JWT messages")]
    mod wire {
        include!("support/workload_wire.rs");
    }
    use wire::{X509svid, X509svidRequest, X509svidResponse};

    const SERVICE: &str = "spiffe://example.org/service";
    const LEAF: &[u8] = include_bytes!("fixtures/withdrawal/a.der");
    const KEY: &[u8] = include_bytes!("fixtures/withdrawal/a.pkcs8");
    const CA: &[u8] = include_bytes!("fixtures/withdrawal/a-ca.der");
    /// A second SVID for `SERVICE`, with its own key and CA.
    const ROTATED_LEAF: &[u8] = include_bytes!("fixtures/withdrawal/b.der");
    const ROTATED_KEY: &[u8] = include_bytes!("fixtures/withdrawal/b.pkcs8");
    const ROTATED_CA: &[u8] = include_bytes!("fixtures/withdrawal/b-ca.der");

    /// An X.509-SVID response for `SERVICE`, with the SVID's CA as the bundle.
    fn response(leaf: &'static [u8], key: &'static [u8], ca: &'static [u8]) -> X509svidResponse {
        X509svidResponse {
            svids: vec![X509svid {
                spiffe_id: SERVICE.into(),
                x509_svid: leaf.into(),
                x509_svid_key: key.into(),
                bundle: ca.into(),
                hint: String::new(),
            }],
            ..Default::default()
        }
    }

    /// Serves the fixture SVID for `SERVICE` and keeps the stream open.
    async fn source() -> (X509Source, JoinHandle<()>) {
        let (source, _updates, api) = rotating_source().await;
        (source, api)
    }

    /// Serves the fixture SVID for `SERVICE`, then each response sent on the
    /// returned channel. Every stream starts with the latest response.
    async fn rotating_source() -> (X509Source, watch::Sender<X509svidResponse>, JoinHandle<()>) {
        let (updates, latest) = watch::channel(response(LEAF, KEY, CA));
        let service = tower::service_fn(
            move |request: tonic::codegen::http::Request<tonic::body::Body>| {
                let latest = latest.clone();
                async move {
                    let fetch = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                        let mut latest = latest.clone();
                        let first = latest.borrow_and_update().clone();
                        let changes = stream::unfold(latest, async |mut latest| {
                            // After the sender is dropped, keep the stream open.
                            if latest.changed().await.is_err() {
                                stream::pending::<()>().next().await;
                            }
                            let next = latest.borrow_and_update().clone();
                            Some((Ok(next), latest))
                        });
                        let replies = stream::iter([Ok(first)]).chain(changes);
                        ready(Ok::<_, tonic::Status>(tonic::Response::new(replies)))
                    });
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    Ok::<_, Infallible>(grpc.server_streaming(fetch, request).await)
                }
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .serve_with_incoming(
                    service,
                    tonic::transport::server::TcpIncoming::from(listener),
                )
                .await
                .unwrap();
        });
        let source = tokio::time::timeout(
            Duration::from_secs(5),
            X509Source::builder().endpoint(endpoint).build(),
        )
        .await
        .expect("source initialization")
        .unwrap();
        (source, updates, server)
    }

    /// The enabled backend's provider; `aws-lc-rs` when both are enabled.
    fn backend() -> CryptoProvider {
        #[cfg(feature = "aws-lc-rs")]
        return rustls::crypto::aws_lc_rs::default_provider();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        return crate::ring_provider();
    }

    /// The backend provider, verifying only Ed25519 handshake signatures. The
    /// SVID key is ECDSA P-256, so a verifier using it cannot accept the peer.
    fn ed25519_only() -> Arc<CryptoProvider> {
        let full = backend();
        let mapping = full.signature_verification_algorithms.mapping;
        let ed25519 = mapping
            .iter()
            .position(|(scheme, _)| *scheme == SignatureScheme::ED25519)
            .and_then(|at| mapping.get(at..=at))
            .expect("the backend verifies Ed25519");
        Arc::new(CryptoProvider {
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all: full.signature_verification_algorithms.all,
                mapping: ed25519,
            },
            ..full
        })
    }

    fn svid() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (
            vec![CertificateDer::from(LEAF.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
        )
    }

    /// A client configuration the caller builds, presenting the SVID from fixed files.
    fn client_config(
        provider: &Arc<CryptoProvider>,
        verifier: Arc<impl rustls::client::danger::ServerCertVerifier + 'static>,
        present_certificate: bool,
    ) -> Arc<ClientConfig> {
        let builder = ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = if present_certificate {
            let (chain, key) = svid();
            builder.with_client_auth_cert(chain, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };
        disable_client_resumption(&mut config);
        Arc::new(config)
    }

    /// A server configuration the caller builds, presenting the SVID from fixed files.
    fn server_config(
        provider: &Arc<CryptoProvider>,
        verifier: Arc<impl ClientCertVerifier + 'static>,
    ) -> Arc<ServerConfig> {
        let (chain, key) = svid();
        let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        disable_server_resumption(&mut config);
        Arc::new(config)
    }

    /// A handshake failure and the side that detected it.
    type Failed = (Side, rustls::Error);

    #[derive(Debug, Eq, PartialEq)]
    enum Side {
        Client,
        Server,
    }

    /// Runs an in-memory handshake. Returns the client SPIFFE ID the server saw.
    #[expect(
        clippy::unwrap_in_result,
        reason = "the server's verifier has accepted the client's SPIFFE ID"
    )]
    fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Result<SpiffeId, Failed> {
        let (client_leaf, _) = handshake_leaves(client, server)?;
        Ok(peer_spiffe_id(&[client_leaf]).unwrap())
    }

    /// Runs an in-memory handshake. Returns the leaf the client presented, then the
    /// leaf the server presented.
    ///
    /// The server name matches no SAN of the server's certificate: the server is
    /// identified by its SPIFFE ID.
    #[expect(
        clippy::unwrap_in_result,
        clippy::panic_in_result_fn,
        reason = "in-memory test I/O and the fixed name are infallible; TLS errors are returned"
    )]
    fn handshake_leaves(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(CertificateDer<'static>, CertificateDer<'static>), Failed> {
        let mut client =
            rustls::ClientConnection::new(client, "unrelated.invalid".try_into().unwrap())
                .map_err(|e| (Side::Client, e))?;
        let mut server = rustls::ServerConnection::new(server).map_err(|e| (Side::Server, e))?;
        for _ in 0..32 {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                server.read_tls(&mut Cursor::new(bytes)).unwrap();
                server
                    .process_new_packets()
                    .map_err(|e| (Side::Server, e))?;
            }
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                client.read_tls(&mut Cursor::new(bytes)).unwrap();
                client
                    .process_new_packets()
                    .map_err(|e| (Side::Client, e))?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                let leaf = |chain: Option<&[CertificateDer<'static>]>| {
                    chain
                        .and_then(<[_]>::first)
                        .expect("a peer certificate")
                        .clone()
                };
                return Ok((
                    leaf(server.peer_certificates()),
                    leaf(client.peer_certificates()),
                ));
            }
        }
        panic!("handshake made no progress");
    }

    /// Verifies the fixture SVID as a server certificate, outside a handshake.
    #[expect(
        clippy::unwrap_in_result,
        reason = "the fixed name is valid; the Result carries the verifier's decision"
    )]
    fn verify_server(verifier: &SpiffeServerCertVerifier) -> Result<(), rustls::Error> {
        let leaf = CertificateDer::from(LEAF);
        let name = rustls::pki_types::ServerName::DnsName(
            rustls::pki_types::DnsName::try_from_str("unrelated.invalid").expect("valid DNS name"),
        );
        verifier
            .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
            .map(drop)
    }

    /// Verifies the fixture SVID as a client certificate, outside a handshake.
    fn verify_client(verifier: &SpiffeClientCertVerifier) -> Result<(), rustls::Error> {
        verifier
            .verify_client_cert(&CertificateDer::from(LEAF), &[], UnixTime::now())
            .map(drop)
    }

    /// The crate error inside a rejection reported as a bad peer certificate.
    #[track_caller]
    fn peer_rejection(error: &rustls::Error) -> &Error {
        let rustls::Error::InvalidCertificate(CertificateError::Other(other)) = error else {
            panic!("expected InvalidCertificate(Other(_)), got {error:?}");
        };
        other
            .0
            .downcast_ref::<Error>()
            .expect("a spiffe-rustls error")
    }

    /// The crate error inside a failure on the verifying side.
    #[track_caller]
    fn local_failure(error: &rustls::Error) -> &Error {
        let rustls::Error::Other(other) = error else {
            panic!("expected Other(_), got {error:?}");
        };
        other
            .0
            .downcast_ref::<Error>()
            .expect("a spiffe-rustls error")
    }

    #[tokio::test]
    async fn verifiers_authenticate_peers_in_caller_built_configs() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());

        let server_verifier =
            server_cert_verifier(source.clone(), authorizer::exact([SERVICE]).unwrap())
                .crypto_provider(Arc::clone(&provider))
                .build()
                .unwrap();
        let client_verifier =
            client_cert_verifier(source.clone(), authorizer::exact([SERVICE]).unwrap())
                .crypto_provider(Arc::clone(&provider))
                .build()
                .unwrap();

        let client_id = handshake(
            client_config(&provider, server_verifier, true),
            server_config(&provider, client_verifier),
        )
        .unwrap();
        assert_eq!(client_id, SpiffeId::new(SERVICE).unwrap());
        assert!(CryptoProvider::get_default().is_none());

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn one_verifier_serves_several_configs() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let verifier = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let server_verifier = server_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();

        for _ in 0..2 {
            let server = server_config(&provider, Arc::clone(&verifier));
            handshake(
                client_config(&provider, Arc::clone(&server_verifier), true),
                server,
            )
            .unwrap();
        }

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn rejections_are_reported_as_peer_certificate_errors() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let accept_all = || {
            server_cert_verifier(source.clone(), authorizer::any())
                .crypto_provider(Arc::clone(&provider))
                .build()
                .unwrap()
        };

        // The authorizer rejects the client.
        let unauthorized = client_cert_verifier(
            source.clone(),
            authorizer::exact(["spiffe://example.org/other"]).unwrap(),
        )
        .crypto_provider(Arc::clone(&provider))
        .build()
        .unwrap();
        let Err((Side::Server, error)) = handshake(
            client_config(&provider, accept_all(), true),
            server_config(&provider, unauthorized),
        ) else {
            panic!("the server must reject the client");
        };
        assert!(
            matches!(peer_rejection(&error), Error::UnauthorizedSpiffeId { spiffe_id, .. } if spiffe_id.to_string() == SERVICE),
            "{error:?}"
        );

        // The trust domain policy rejects the server.
        let other_domain = server_cert_verifier(source.clone(), authorizer::any())
            .trust_domain_policy(TrustDomainPolicy::only(
                TrustDomain::new("other.org").unwrap(),
            ))
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let error = verify_server(&other_domain).unwrap_err();
        assert!(
            matches!(peer_rejection(&error), Error::TrustDomainNotAllowed(td) if td.as_str() == "example.org"),
            "{error:?}"
        );
        // In a handshake, the verifier advertises no signature schemes when its
        // policy excludes every trust domain, so rustls fails before verification.
        let client_verifier = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        handshake(
            client_config(&provider, other_domain, true),
            server_config(&provider, client_verifier),
        )
        .expect_err("the handshake must fail");

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn client_authentication_is_mandatory() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let server_verifier = server_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let client_verifier = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();

        let result = handshake(
            client_config(&provider, server_verifier, false),
            server_config(&provider, client_verifier),
        );
        assert!(
            matches!(
                result,
                Err((Side::Server, rustls::Error::NoCertificatesPresented))
            ),
            "{result:?}"
        );

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn verifiers_use_the_explicit_provider() {
        let (source, api) = source().await;
        let full = Arc::new(backend());
        let reduced = ed25519_only();
        let server_verifier = |provider: &Arc<CryptoProvider>| {
            server_cert_verifier(source.clone(), authorizer::any())
                .crypto_provider(Arc::clone(provider))
                .build()
                .unwrap()
        };
        let client_verifier = |provider: &Arc<CryptoProvider>| {
            client_cert_verifier(source.clone(), authorizer::any())
                .crypto_provider(Arc::clone(provider))
                .build()
                .unwrap()
        };

        handshake(
            client_config(&full, server_verifier(&full), true),
            server_config(&full, client_verifier(&full)),
        )
        .expect("control handshake");
        handshake(
            client_config(&full, server_verifier(&reduced), true),
            server_config(&full, client_verifier(&full)),
        )
        .expect_err("the server verifier must use its provider's algorithms");
        handshake(
            client_config(&full, server_verifier(&full), true),
            server_config(&full, client_verifier(&reduced)),
        )
        .expect_err("the client verifier must use its provider's algorithms");
        assert!(CryptoProvider::get_default().is_none());

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn verifiers_fail_closed_after_source_shutdown() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let (server_verifier, mut status) = server_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build_with_status()
            .unwrap();
        let (client_verifier, _) = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build_with_status()
            .unwrap();
        let retained = server_cert_verifier(source.clone(), authorizer::any())
            .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let retained_client = client_cert_verifier(source.clone(), authorizer::any())
            .terminal_source_policy(TerminalSourcePolicy::RetainFinal)
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        assert!(status.current().is_available());

        source.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while status.current().is_available() {
                let _changed: Result<(), Error> = status.changed().await;
            }
        })
        .await
        .expect("the verifier observes the shutdown");
        assert!(matches!(
            status.current().error(),
            Some(Error::SourceClosed)
        ));

        for error in [
            verify_server(&server_verifier).unwrap_err(),
            verify_client(&client_verifier).unwrap_err(),
        ] {
            assert!(
                matches!(local_failure(&error), Error::SourceClosed),
                "{error:?}"
            );
        }
        // Without material the verifiers advertise no signature schemes, so a
        // handshake fails before certificate verification.
        handshake(
            client_config(&provider, server_verifier, true),
            server_config(&provider, Arc::clone(&retained_client)),
        )
        .expect_err("the default server verifier must fail closed");
        handshake(
            client_config(&provider, Arc::clone(&retained), true),
            server_config(&provider, client_verifier),
        )
        .expect_err("the default client verifier must fail closed");

        verify_server(&retained).unwrap();
        verify_client(&retained_client).unwrap();

        handshake(
            client_config(&provider, retained, true),
            server_config(&provider, retained_client),
        )
        .expect("RetainFinal keeps verifying with the final material");

        api.abort();
    }

    #[tokio::test]
    async fn builder_debug_names_settings_only() {
        let (source, api) = source().await;
        let builder = server_cert_verifier(source.clone(), authorizer::any());
        let debug = format!("{builder:?}");
        assert!(debug.starts_with("ServerCertVerifierBuilder"), "{debug}");
        assert!(debug.contains("trust_domain_policy"), "{debug}");
        let verifier = builder
            .crypto_provider(Arc::new(backend()))
            .build()
            .unwrap();
        assert_eq!(format!("{verifier:?}"), "SpiffeServerCertVerifier");

        let builder = client_cert_resolver(source.clone());
        let debug = format!("{builder:?}");
        assert!(debug.starts_with("ClientCertResolverBuilder"), "{debug}");
        assert!(debug.contains("terminal_source_policy"), "{debug}");
        let provider = Arc::new(backend());
        let resolver = builder
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        assert_eq!(format!("{resolver:?}"), "SpiffeClientCertResolver");
        let resolver = server_cert_resolver(source.clone())
            .crypto_provider(provider)
            .build()
            .unwrap();
        assert_eq!(format!("{resolver:?}"), "SpiffeServerCertResolver");

        source.shutdown().await.unwrap();
        api.abort();
    }

    /// Configurations with rustls's resumption defaults, plus a server ticketer,
    /// so a second connection resumes unless resumption is disabled.
    fn resumable_configs(
        provider: &Arc<CryptoProvider>,
        version: &'static SupportedProtocolVersion,
        server_verifier: Arc<SpiffeServerCertVerifier>,
        client_verifier: Arc<SpiffeClientCertVerifier>,
    ) -> (ClientConfig, ServerConfig) {
        let (chain, key) = svid();
        let client = ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(server_verifier)
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .unwrap();
        let mut server = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(chain, key)
            .unwrap();
        #[cfg(feature = "aws-lc-rs")]
        let ticketer = rustls::crypto::aws_lc_rs::Ticketer::new();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        let ticketer = rustls::crypto::ring::Ticketer::new();
        server.ticketer = ticketer.unwrap();
        (client, server)
    }

    /// Connects once. Returns how the handshake completed and the client leaf the
    /// server holds for the connection.
    fn connect(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> (HandshakeKind, Option<CertificateDer<'static>>) {
        let mut client = rustls::ClientConnection::new(
            Arc::clone(client),
            "unrelated.invalid".try_into().unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        // Run past the handshake so TLS 1.3 tickets sent after it reach the client.
        for _ in 0..32 {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                server.read_tls(&mut Cursor::new(bytes)).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                client.read_tls(&mut Cursor::new(bytes)).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() && !server.wants_write() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let client_leaf = server
            .peer_certificates()
            .and_then(<[_]>::first)
            .map(|leaf| leaf.clone().into_owned());
        (client.handshake_kind().unwrap(), client_leaf)
    }

    /// Connects twice with the same configurations and returns how the second
    /// handshake completed.
    fn second_handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> HandshakeKind {
        let _first = connect(client, server);
        connect(client, server).0
    }

    #[tokio::test]
    async fn disabling_resumption_forces_full_handshakes() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let server_verifier = server_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let client_verifier = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();

        for version in [&TLS12, &TLS13] {
            for (disable_client, disable_server) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let (mut client, mut server) = resumable_configs(
                    &provider,
                    version,
                    Arc::clone(&server_verifier),
                    Arc::clone(&client_verifier),
                );
                if disable_client {
                    disable_client_resumption(&mut client);
                }
                if disable_server {
                    disable_server_resumption(&mut server);
                }
                let kind = second_handshake(&Arc::new(client), &Arc::new(server));
                // The control case shows the configurations would otherwise resume.
                let expected = if disable_client || disable_server {
                    HandshakeKind::Full
                } else {
                    HandshakeKind::Resumed
                };
                assert_eq!(
                    kind, expected,
                    "{:?}, client disabled: {disable_client}, server disabled: {disable_server}",
                    version.version
                );
            }
        }

        source.shutdown().await.unwrap();
        api.abort();
    }

    /// A rustls clock that the test moves forward.
    #[derive(Debug)]
    struct SteppedClock(AtomicU64);

    impl TimeProvider for SteppedClock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(
                self.0.load(Ordering::SeqCst),
            )))
        }
    }

    /// Counts the client certificates the wrapped SPIFFE verifier checks.
    #[derive(Debug)]
    struct CountingClientVerifier {
        inner: Arc<SpiffeClientCertVerifier>,
        calls: AtomicUsize,
    }

    impl ClientCertVerifier for CountingClientVerifier {
        fn client_auth_mandatory(&self) -> bool {
            self.inner.client_auth_mandatory()
        }

        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            self.inner.root_hint_subjects()
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            let _previous = self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .verify_client_cert(end_entity, intermediates, now)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// Pins why resumption stays disabled: with rustls's session defaults, a client
    /// isn't verified again while it keeps resuming. Every resumed TLS 1.3 handshake
    /// issues fresh tickets, and TLS 1.2 sessions in the default
    /// `ServerSessionMemoryCache` (no ticketer) have no lifetime, so the session of a
    /// client that reconnects within each ticket lifetime doesn't age out.
    #[tokio::test]
    async fn resumption_left_on_skips_verification_while_the_peer_keeps_reconnecting() {
        /// Mirrors rustls's lifetime for the TLS 1.3 tickets of its session cache,
        /// which is private: `stateful_lifetime` in `emit_ticket`, rustls 0.23
        /// `src/server/tls13.rs`. The TLS 1.3 assertions prove renewal only while
        /// `STEP * RECONNECTS` exceeds it: if rustls raised the lifetime above that
        /// span, the first ticket would cover every reconnect without renewal.
        const TICKET_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
        const STEP: Duration = Duration::from_secs(20 * 60 * 60);
        const RECONNECTS: u32 = 3;
        assert!(STEP < TICKET_LIFETIME && STEP * RECONNECTS > TICKET_LIFETIME * 2);

        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let server_verifier = server_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();
        let client_verifier = client_cert_verifier(source.clone(), authorizer::any())
            .crypto_provider(Arc::clone(&provider))
            .build()
            .unwrap();

        for version in [&TLS12, &TLS13] {
            let clock = Arc::new(SteppedClock(AtomicU64::new(UnixTime::now().as_secs())));
            let time: Arc<dyn TimeProvider> = Arc::<SteppedClock>::clone(&clock);
            let counting = Arc::new(CountingClientVerifier {
                inner: Arc::clone(&client_verifier),
                calls: AtomicUsize::new(0),
            });
            let client_verifier: Arc<dyn ClientCertVerifier> =
                Arc::<CountingClientVerifier>::clone(&counting);
            let server_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
                Arc::<SpiffeServerCertVerifier>::clone(&server_verifier);
            // rustls's session defaults on both sides: no resumption helper.
            let (chain, key) = svid();
            let client = Arc::new(
                ClientConfig::builder_with_details(Arc::clone(&provider), Arc::clone(&time))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(server_verifier)
                    .with_client_auth_cert(chain.clone(), key.clone_key())
                    .unwrap(),
            );
            let server = Arc::new(
                ServerConfig::builder_with_details(Arc::clone(&provider), time)
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_client_cert_verifier(client_verifier)
                    .with_single_cert(chain, key)
                    .unwrap(),
            );

            let (kind, leaf) = connect(&client, &server);
            assert_eq!(kind, HandshakeKind::Full, "{:?}", version.version);
            assert_eq!(leaf.as_ref(), Some(&CertificateDer::from(LEAF)));

            for reconnect in 1..=RECONNECTS {
                let _previous = clock.0.fetch_add(STEP.as_secs(), Ordering::SeqCst);
                let (kind, leaf) = connect(&client, &server);
                let elapsed = STEP * reconnect;
                assert_eq!(
                    kind,
                    HandshakeKind::Resumed,
                    "{:?} after {elapsed:?}",
                    version.version
                );
                // The server still holds the leaf from the first handshake.
                assert_eq!(leaf.as_ref(), Some(&CertificateDer::from(LEAF)));
            }
            assert_eq!(
                counting.calls.load(Ordering::SeqCst),
                1,
                "{:?}: only the first handshake verified the client",
                version.version
            );
        }

        source.shutdown().await.unwrap();
        api.abort();
    }

    /// A client configuration built only from the public resolver, verifier and
    /// resumption helper. Returns the resolver's status, then the verifier's.
    fn public_client(
        source: &X509Source,
        provider: &Arc<CryptoProvider>,
        resolver_policy: TerminalSourcePolicy,
        verifier_policy: TerminalSourcePolicy,
    ) -> (Arc<ClientConfig>, [TlsStatus; 2]) {
        let (resolver, resolver_status): (Arc<SpiffeClientCertResolver>, _) =
            client_cert_resolver(source.clone())
                .terminal_source_policy(resolver_policy)
                .crypto_provider(Arc::clone(provider))
                .build_with_status()
                .unwrap();
        let (verifier, verifier_status) = server_cert_verifier(source.clone(), authorizer::any())
            .terminal_source_policy(verifier_policy)
            .crypto_provider(Arc::clone(provider))
            .build_with_status()
            .unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(resolver);
        disable_client_resumption(&mut config);
        (Arc::new(config), [resolver_status, verifier_status])
    }

    /// A server configuration built only from the public resolver, verifier and
    /// resumption helper. Returns the resolver's status, then the verifier's.
    fn public_server(
        source: &X509Source,
        provider: &Arc<CryptoProvider>,
        resolver_policy: TerminalSourcePolicy,
        verifier_policy: TerminalSourcePolicy,
    ) -> (Arc<ServerConfig>, [TlsStatus; 2]) {
        let (resolver, resolver_status): (Arc<SpiffeServerCertResolver>, _) =
            server_cert_resolver(source.clone())
                .terminal_source_policy(resolver_policy)
                .crypto_provider(Arc::clone(provider))
                .build_with_status()
                .unwrap();
        let (verifier, verifier_status) = client_cert_verifier(source.clone(), authorizer::any())
            .terminal_source_policy(verifier_policy)
            .crypto_provider(Arc::clone(provider))
            .build_with_status()
            .unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver);
        disable_server_resumption(&mut config);
        (Arc::new(config), [resolver_status, verifier_status])
    }

    /// Waits until `status` is unavailable, or available at a revision after `after`.
    async fn wait_for(status: &mut TlsStatus, available: bool, after: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let current = status.current();
                if current.is_available() == available
                    && (!available || current.applied_revision() > after)
                {
                    return;
                }
                let _changed: Result<(), Error> = status.changed().await;
            }
        })
        .await
        .expect("the watcher observes the source change");
    }

    #[tokio::test]
    async fn public_resolvers_and_verifiers_complete_mtls() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let fail_closed = TerminalSourcePolicy::FailClosed;
        let (client, _) = public_client(&source, &provider, fail_closed, fail_closed);
        let (server, _) = public_server(&source, &provider, fail_closed, fail_closed);

        let (client_leaf, server_leaf) = handshake_leaves(client, server).unwrap();
        assert_eq!(client_leaf.as_ref(), LEAF);
        assert_eq!(server_leaf.as_ref(), LEAF);
        assert!(CryptoProvider::get_default().is_none());

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn resolvers_and_verifiers_follow_rotation() {
        let (source, updates, api) = rotating_source().await;
        let provider = Arc::new(backend());
        let fail_closed = TerminalSourcePolicy::FailClosed;
        let (client, client_status) = public_client(&source, &provider, fail_closed, fail_closed);
        let (server, server_status) = public_server(&source, &provider, fail_closed, fail_closed);
        assert_eq!(
            handshake_leaves(Arc::clone(&client), Arc::clone(&server)).unwrap(),
            (CertificateDer::from(LEAF), CertificateDer::from(LEAF))
        );

        let mut statuses: Vec<TlsStatus> = client_status.into_iter().chain(server_status).collect();
        let before: Vec<u64> = statuses
            .iter()
            .map(|status| status.current().applied_revision())
            .collect();
        updates
            .send(response(ROTATED_LEAF, ROTATED_KEY, ROTATED_CA))
            .unwrap();
        for (status, before) in statuses.iter_mut().zip(before) {
            wait_for(status, true, before).await;
        }

        // Both resolvers present the new SVID, and both verifiers trust only its CA.
        assert_eq!(
            handshake_leaves(client, server).unwrap(),
            (
                CertificateDer::from(ROTATED_LEAF),
                CertificateDer::from(ROTATED_LEAF)
            )
        );

        source.shutdown().await.unwrap();
        api.abort();
    }

    #[tokio::test]
    async fn resolvers_fail_closed_after_source_shutdown() {
        let (source, api) = source().await;
        let provider = Arc::new(backend());
        let fail_closed = TerminalSourcePolicy::FailClosed;
        let retain = TerminalSourcePolicy::RetainFinal;

        let (built_in_client, built_in_client_status) =
            mtls_client(source.clone(), authorizer::any())
                .crypto_provider(Arc::clone(&provider))
                .build_with_status()
                .unwrap();
        let (built_in_server, built_in_server_status) =
            mtls_server(source.clone(), authorizer::any())
                .crypto_provider(Arc::clone(&provider))
                .build_with_status()
                .unwrap();
        let (client, client_status) = public_client(&source, &provider, fail_closed, fail_closed);
        let (server, server_status) = public_server(&source, &provider, fail_closed, fail_closed);
        // Only the resolver fails closed, so the handshake reaches it.
        let (resolver_client, [resolver_client_status, _]) =
            public_client(&source, &provider, fail_closed, retain);
        let (resolver_server, [resolver_server_status, _]) =
            public_server(&source, &provider, fail_closed, retain);
        // Peers that keep the final material.
        let (retained_client, _) = public_client(&source, &provider, retain, retain);
        let (retained_server, _) = public_server(&source, &provider, retain, retain);

        source.shutdown().await.unwrap();
        let mut closing: Vec<TlsStatus> = [
            built_in_client_status,
            built_in_server_status,
            resolver_client_status,
            resolver_server_status,
        ]
        .into_iter()
        .chain(client_status)
        .chain(server_status)
        .collect();
        for status in &mut closing {
            wait_for(status, false, 0).await;
        }

        // The server resolver presents nothing: rustls fails the handshake on the
        // server, as it does for `mtls_server`.
        let failed = |client: &Arc<ClientConfig>, server: &Arc<ServerConfig>| {
            handshake(Arc::clone(client), Arc::clone(server))
                .expect_err("the handshake must fail closed")
        };
        let built_in = failed(&retained_client, &Arc::new(built_in_server));
        assert_eq!(built_in.0, Side::Server, "{built_in:?}");
        assert_eq!(failed(&retained_client, &resolver_server), built_in);
        assert_eq!(failed(&retained_client, &server), built_in);

        // The client resolver presents nothing: the server requires a certificate.
        assert_eq!(
            failed(&resolver_client, &retained_server),
            (Side::Server, rustls::Error::NoCertificatesPresented)
        );
        // With its verifier failing closed too, the client fails as `mtls_client` does.
        let built_in = failed(&Arc::new(built_in_client), &retained_server);
        assert_eq!(failed(&client, &retained_server), built_in);

        // RetainFinal resolvers keep presenting the final SVID.
        assert_eq!(
            handshake_leaves(retained_client, retained_server).unwrap(),
            (CertificateDer::from(LEAF), CertificateDer::from(LEAF))
        );

        api.abort();
    }
}
