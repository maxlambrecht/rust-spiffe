#![expect(missing_docs, reason = "integration test")]
#![allow(
    unused_crate_dependencies,
    reason = "other test and example targets use them"
)]

#[cfg(test)]
mod support;

#[cfg(test)]
mod tests {

    use crate::support::{
        handshake, handshake_error, server_name, tcp_pair, within, Credential, CA, CLIENT,
        CLIENT_ID, SERVER, SERVER_ID,
    };
    use rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_cert_signed_by_trust_anchor,
        },
        crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
        server::{ParsedCertificate, WebPkiClientVerifier},
        AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, ProtocolVersion,
        RootCertStore, ServerConfig, SignatureScheme, SupportedProtocolVersion,
    };
    use spiffe::SpiffeId;
    use spiffe_rustls_tokio::{Error, PeerIdentity, TlsAcceptor, TlsConnector};
    use std::{io::ErrorKind, sync::Arc};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    const VERSIONS: [&SupportedProtocolVersion; 2] =
        [&rustls::version::TLS12, &rustls::version::TLS13];
    const UNTRUSTED_CA: &[u8] = include_bytes!("fixtures/tls/untrusted-ca.der");
    const NON_SPIFFE_URI: Credential = Credential {
        cert: include_bytes!("fixtures/tls/non-spiffe-uri.der"),
        ..SERVER
    };
    const MULTIPLE_URIS: Credential = Credential {
        cert: include_bytes!("fixtures/tls/multiple-uri.der"),
        ..SERVER
    };
    const NO_SAN: Credential = Credential {
        cert: include_bytes!("fixtures/tls/no-san.der"),
        ..SERVER
    };

    // The fixture with no SAN cannot pass DNS name validation. Keep chain and
    // handshake signature verification so SAN extraction is tested after valid TLS.
    #[derive(Debug)]
    struct ChainVerifier {
        roots: RootCertStore,
        algorithms: WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for ChainVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            verify_server_cert_signed_by_trust_anchor(
                &ParsedCertificate::try_from(end_entity)?,
                &self.roots,
                intermediates,
                now,
                self.algorithms.all,
            )?;
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    fn roots(ca: &'static [u8]) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca)).unwrap();
        roots
    }

    fn private_key(credential: &Credential) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(credential.key).into()
    }

    fn client_config(
        version: &'static SupportedProtocolVersion,
        credential: Option<&Credential>,
        ca: &'static [u8],
    ) -> ClientConfig {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifier = ChainVerifier {
            roots: roots(ca),
            algorithms: provider.signature_verification_algorithms,
        };
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));

        match credential {
            Some(leaf) => builder
                .with_client_auth_cert(vec![CertificateDer::from(leaf.cert)], private_key(leaf))
                .unwrap(),
            None => builder.with_no_client_auth(),
        }
    }

    fn server_config(
        version: &'static SupportedProtocolVersion,
        credential: &Credential,
        client_ca: Option<&'static [u8]>,
    ) -> ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[version])
            .unwrap();
        let builder = match client_ca {
            Some(ca) => builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)), provider)
                    .build()
                    .unwrap(),
            ),
            None => builder.with_no_client_auth(),
        };
        builder
            .with_single_cert(
                vec![CertificateDer::from(credential.cert)],
                private_key(credential),
            )
            .unwrap()
    }

    fn assert_handshake_error<T: std::fmt::Debug>(
        result: Result<T, Error>,
        expected: &rustls::Error,
    ) {
        assert_eq!(&handshake_error(result), expected);
    }

    const UNKNOWN_ISSUER: rustls::Error =
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);
    const UNKNOWN_CA_ALERT: rustls::Error =
        rustls::Error::AlertReceived(AlertDescription::UnknownCA);

    #[tokio::test]
    async fn client_verifier_rejects_server() {
        for version in VERSIONS {
            let client = client_config(version, Some(&CLIENT), UNTRUSTED_CA);
            let server = server_config(version, &SERVER, Some(CA));
            let (accepted, connected) = handshake(
                &TlsAcceptor::new(Arc::new(server)),
                &TlsConnector::new(Arc::new(client)),
            )
            .await;
            assert_handshake_error(connected, &UNKNOWN_ISSUER);
            assert_handshake_error(accepted, &UNKNOWN_CA_ALERT);
        }
    }

    #[tokio::test]
    async fn server_verifier_rejects_client() {
        for version in VERSIONS {
            let client = client_config(version, Some(&CLIENT), CA);
            let server = server_config(version, &SERVER, Some(UNTRUSTED_CA));
            let (accepted, connected) = handshake(
                &TlsAcceptor::new(Arc::new(server)),
                &TlsConnector::new(Arc::new(client)),
            )
            .await;
            assert_handshake_error(accepted, &UNKNOWN_ISSUER);
            // TLS 1.2 waits for the server's response to the client certificate.
            if version.version == ProtocolVersion::TLSv1_2 {
                assert_handshake_error(connected, &UNKNOWN_CA_ALERT);
            }
        }
    }

    #[tokio::test]
    async fn connector_reports_early_peer_rejection_in_tls13() {
        // In TLS 1.3, the client can finish before the server checks the client
        // certificate. An ALPN mismatch makes the server reject the handshake earlier.
        let mut client = client_config(&rustls::version::TLS13, Some(&CLIENT), CA);
        client.alpn_protocols = vec![b"client".to_vec()];
        let mut server = server_config(&rustls::version::TLS13, &SERVER, Some(CA));
        server.alpn_protocols = vec![b"server".to_vec()];
        let (accepted, connected) = handshake(
            &TlsAcceptor::new(Arc::new(server)),
            &TlsConnector::new(Arc::new(client)),
        )
        .await;
        assert_handshake_error(accepted, &rustls::Error::NoApplicationProtocol);
        assert_handshake_error(
            connected,
            &rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol),
        );
    }

    #[derive(Clone, Copy)]
    enum ExpectedIdentity {
        Present(&'static str),
        Absent,
        ParseError,
    }

    fn assert_identity(result: Result<PeerIdentity, Error>, expected: ExpectedIdentity) {
        match expected {
            ExpectedIdentity::Present(expected) => {
                let identity = result.unwrap();
                let expected = SpiffeId::try_from(expected).unwrap();
                assert_eq!(identity.spiffe_id(), Some(&expected));
                assert_eq!(identity.require_spiffe_id().unwrap(), &expected);
            }
            ExpectedIdentity::Absent => {
                let identity = result.unwrap();
                assert!(identity.spiffe_id().is_none());
                assert!(matches!(
                    identity.require_spiffe_id(),
                    Err(Error::MissingSpiffeId)
                ));
            }
            ExpectedIdentity::ParseError => {
                assert!(matches!(result, Err(Error::CertParse(_))), "got {result:?}");
            }
        }
    }

    #[tokio::test]
    async fn peer_leaf_san_controls_identity_in_both_roles() {
        use ExpectedIdentity::{Absent, ParseError, Present};

        for version in VERSIONS {
            for (leaf, expected) in [
                (SERVER, Present(SERVER_ID)),
                (NON_SPIFFE_URI, Absent),
                (MULTIPLE_URIS, ParseError),
                (NO_SAN, Absent),
            ] {
                let (accepted, connected) = handshake(
                    &TlsAcceptor::new(Arc::new(server_config(version, &leaf, Some(CA)))),
                    &TlsConnector::new(Arc::new(client_config(version, Some(&CLIENT), CA))),
                )
                .await;
                assert_identity(
                    accepted.map(|(_stream, identity)| identity),
                    Present(CLIENT_ID),
                );
                assert_identity(connected.map(|(_stream, identity)| identity), expected);

                let (accepted, connected) = handshake(
                    &TlsAcceptor::new(Arc::new(server_config(version, &CLIENT, Some(CA)))),
                    &TlsConnector::new(Arc::new(client_config(version, Some(&leaf), CA))),
                )
                .await;
                assert_identity(
                    connected.map(|(_stream, identity)| identity),
                    Present(CLIENT_ID),
                );
                assert_identity(accepted.map(|(_stream, identity)| identity), expected);
            }
        }
    }

    #[tokio::test]
    async fn connect_addr_resolves_host_and_port_and_succeeds_with_server_only_tls() {
        for version in VERSIONS {
            let listener = within(
                "bind loopback TCP listener",
                TcpListener::bind("127.0.0.1:0"),
            )
            .await
            .unwrap();
            let acceptor = TlsAcceptor::new(Arc::new(server_config(version, &SERVER, None)));
            let connector = TlsConnector::new(Arc::new(client_config(version, None, CA)));
            let (accepted, connected) = tokio::join!(
                async {
                    let (server, _) = within("accept loopback TCP", listener.accept())
                        .await
                        .unwrap();
                    within("accept server-only TLS", acceptor.accept(server)).await
                },
                within(
                    "connect TLS by host and port",
                    connector.connect_addr(
                        server_name(),
                        ("127.0.0.1", listener.local_addr().unwrap().port())
                    )
                ),
            );
            assert_identity(
                accepted.map(|(_stream, identity)| identity),
                ExpectedIdentity::Absent,
            );
            assert_identity(
                connected.map(|(_stream, identity)| identity),
                ExpectedIdentity::Present(SERVER_ID),
            );
        }
    }

    #[tokio::test]
    async fn handshake_and_data_flow_over_non_tcp_transport() {
        for version in VERSIONS {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let acceptor = TlsAcceptor::new(Arc::new(server_config(version, &SERVER, Some(CA))));
            let connector = TlsConnector::new(Arc::new(client_config(version, Some(&CLIENT), CA)));
            let (accepted, connected) = tokio::join!(
                within("accept over duplex", acceptor.accept(server_io)),
                within(
                    "connect over duplex",
                    connector.connect(server_name(), client_io)
                ),
            );
            let (mut server_stream, client_identity) = accepted.unwrap();
            let (mut client_stream, server_identity) = connected.unwrap();
            assert_eq!(client_identity.spiffe_id().unwrap().to_string(), CLIENT_ID);
            assert_eq!(server_identity.spiffe_id().unwrap().to_string(), SERVER_ID);

            let (written, read) = tokio::join!(
                async {
                    client_stream.write_all(b"ping").await.unwrap();
                    client_stream.flush().await.unwrap();
                },
                async {
                    let mut buf = [0u8; 4];
                    server_stream.read_exact(&mut buf).await.unwrap();
                    buf
                },
            );
            let () = written;
            assert_eq!(&read, b"ping");
        }
    }

    #[tokio::test]
    async fn connect_addr_to_closed_port_returns_io_error() {
        let listener = within(
            "bind loopback TCP listener",
            TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let connector =
            TlsConnector::new(Arc::new(client_config(&rustls::version::TLS13, None, CA)));
        let result = within(
            "connect to closed port",
            connector.connect_addr(server_name(), addr),
        )
        .await;
        let error = result.unwrap_err();
        assert!(
            matches!(&error, Error::Io(io) if io.kind() == ErrorKind::ConnectionRefused),
            "expected a refused TCP connection, got {error:?}",
        );
    }

    #[tokio::test]
    async fn transport_eof_during_handshake_returns_io_error() {
        let acceptor = TlsAcceptor::new(Arc::new(server_config(
            &rustls::version::TLS13,
            &SERVER,
            None,
        )));
        let connector =
            TlsConnector::new(Arc::new(client_config(&rustls::version::TLS13, None, CA)));

        let (server, mut client) = tcp_pair().await;
        within("close client's TCP write half", client.shutdown())
            .await
            .unwrap();
        let error = within("accept from closed peer", acceptor.accept(server))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, Error::Io(io) if io.kind() == ErrorKind::UnexpectedEof),
            "got {error:?}"
        );

        let (mut server, client) = tcp_pair().await;
        within("close server's TCP write half", server.shutdown())
            .await
            .unwrap();
        let error = within(
            "connect to closed peer",
            connector.connect(server_name(), client),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, Error::Io(io) if io.kind() == ErrorKind::UnexpectedEof),
            "got {error:?}"
        );
    }
}
