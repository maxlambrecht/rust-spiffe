//! How verifier failures reach rustls: the caller's error, its downcast, and the peer's alert.

use super::*;
use std::sync::atomic::AtomicBool;

/// Serves the inner material until closed, then fails as a closed source would.
struct ClosableMaterial {
    inner: Arc<dyn MaterialProvider>,
    closed: AtomicBool,
}

impl MaterialProvider for ClosableMaterial {
    fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::SourceClosed);
        }
        self.inner.current_material()
    }
}

/// Runs a TLS 1.3 handshake in which the client verifier rejects the server.
///
/// `after_client_hello` runs once the client has advertised its signature
/// schemes. Returns the client's error and the error the server reports after
/// reading the client's alert.
fn client_rejects_server(
    verifier: SpiffeServerCertVerifier,
    after_client_hello: impl FnOnce(),
) -> (rustls::Error, rustls::Error) {
    crate::crypto::ensure_crypto_provider_installed();
    let crypto = Arc::clone(rustls::crypto::CryptoProvider::get_default().unwrap());
    let client_config =
        rustls::ClientConfig::builder_with_details(Arc::clone(&crypto), Arc::new(FixedTime))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
    let server_config = rustls::ServerConfig::builder_with_details(crypto, Arc::new(FixedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ServerKey(key(vec![fixture!("leaf-direct")]))));
    let mut client = rustls::ClientConnection::new(
        Arc::new(client_config),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();

    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    after_client_hello();
    server.read_tls(&mut bytes.as_slice()).unwrap();
    server.process_new_packets().unwrap();

    let mut bytes = Vec::new();
    server.write_tls(&mut bytes).unwrap();
    client.read_tls(&mut bytes.as_slice()).unwrap();
    let client_error = client.process_new_packets().unwrap_err();

    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    server.read_tls(&mut bytes.as_slice()).unwrap();
    let server_error = server.process_new_packets().unwrap_err();
    (client_error, server_error)
}

#[test]
fn peer_rejections_are_certificate_errors_and_send_certificate_unknown() {
    let verifier = SpiffeServerCertVerifier::for_test(
        material(&[fixture!("root")], "example.org"),
        crate::authorizer::exact(["spiffe://example.org/other"]).unwrap(),
        TrustDomainPolicy::any_in_bundle_set(),
    );
    let (client_error, server_error) = client_rejects_server(verifier, || {});

    let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = &client_error
    else {
        panic!("expected InvalidCertificate(CertificateError::Other(..)), got {client_error:?}");
    };
    assert!(
        matches!(
            other.0.downcast_ref::<Error>(),
            Some(Error::UnauthorizedSpiffeId { spiffe_id, .. })
                if spiffe_id.to_string() == "spiffe://example.org/workload"
        ),
        "got {other:?}"
    );
    assert_eq!(
        server_error,
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown)
    );
}

#[test]
fn local_failures_are_other_errors_and_send_handshake_failure() {
    let material = Arc::new(ClosableMaterial {
        inner: material(&[fixture!("root")], "example.org"),
        closed: AtomicBool::new(false),
    });
    let verifier = SpiffeServerCertVerifier::for_test(
        Arc::<ClosableMaterial>::clone(&material),
        crate::authorizer::any(),
        TrustDomainPolicy::any_in_bundle_set(),
    );
    let (client_error, server_error) = client_rejects_server(verifier, || {
        material.closed.store(true, Ordering::SeqCst);
    });

    let rustls::Error::Other(other) = &client_error else {
        panic!("expected rustls::Error::Other(..), got {client_error:?}");
    };
    assert!(
        matches!(other.0.downcast_ref::<Error>(), Some(Error::SourceClosed)),
        "got {other:?}"
    );
    assert_eq!(
        server_error,
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
    );
}

/// Characterization: an identity this side has no bundle for is a peer rejection.
#[test]
fn missing_bundle_is_a_certificate_error_and_sends_certificate_unknown() {
    let verifier = SpiffeServerCertVerifier::for_test(
        material(&[fixture!("root")], "other.org"),
        crate::authorizer::any(),
        TrustDomainPolicy::any_in_bundle_set(),
    );
    let (client_error, server_error) = client_rejects_server(verifier, || {});

    let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = &client_error
    else {
        panic!("expected InvalidCertificate(CertificateError::Other(..)), got {client_error:?}");
    };
    assert!(
        matches!(
            other.0.downcast_ref::<Error>(),
            Some(Error::NoBundle(domain)) if domain.to_string() == "example.org"
        ),
        "got {other:?}"
    );
    assert_eq!(
        server_error,
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown)
    );
}
