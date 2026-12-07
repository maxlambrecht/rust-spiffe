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
    client_rejects_server_chain(verifier, vec![fixture!("leaf-direct")], after_client_hello)
}

/// [`client_rejects_server`] with the server presenting `server_chain`.
fn client_rejects_server_chain(
    verifier: SpiffeServerCertVerifier,
    server_chain: Vec<CertificateDer<'static>>,
    after_client_hello: impl FnOnce(),
) -> (rustls::Error, rustls::Error) {
    crate::crypto::install_test_default();
    let crypto = Arc::clone(CryptoProvider::get_default().unwrap());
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
        .with_cert_resolver(Arc::new(ServerKey(key(server_chain))));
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

/// An anchor's path length rejects the chain as webpki rejects an
/// intermediate's: the `rustls-webpki` error in `CertificateError::Other`, and
/// `certificate_unknown`.
#[test]
fn anchor_path_length_is_a_certificate_error_and_sends_certificate_unknown() {
    let verifier = SpiffeServerCertVerifier::for_test(
        material(&[fixture!("root-pathlen0")], "example.org"),
        crate::authorizer::any(),
        TrustDomainPolicy::any_in_bundle_set(),
    );
    let (client_error, server_error) = client_rejects_server_chain(
        verifier,
        vec![fixture!("leaf"), fixture!("issuer-good")],
        || {},
    );

    let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = &client_error
    else {
        panic!("expected InvalidCertificate(CertificateError::Other(..)), got {client_error:?}");
    };
    assert!(
        matches!(
            other.0.downcast_ref::<webpki::Error>(),
            Some(webpki::Error::PathLenConstraintViolated)
        ),
        "got {other:?}"
    );
    assert_eq!(
        server_error,
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown)
    );
}

/// With an authority of the same subject and another key in the bundle, the
/// signature failure on the path to it outranks the path length failure:
/// `BadSignature`, and the peer gets `decrypt_error`.
#[test]
fn a_signature_failure_outranks_the_path_length_and_sends_decrypt_error() {
    let verifier = SpiffeServerCertVerifier::for_test(
        material(
            &[fixture!("root-pathlen0"), fixture!("root-rekeyed")],
            "example.org",
        ),
        crate::authorizer::any(),
        TrustDomainPolicy::any_in_bundle_set(),
    );
    let (client_error, server_error) = client_rejects_server_chain(
        verifier,
        vec![fixture!("leaf"), fixture!("issuer-good")],
        || {},
    );
    assert_eq!(
        client_error,
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
    );
    assert_eq!(
        server_error,
        rustls::Error::AlertReceived(rustls::AlertDescription::DecryptError)
    );
}

/// A leaf with bytes after its signature, inside its outer SEQUENCE, does not
/// parse: `spiffe` rejects it before path validation, which would report
/// `BadEncoding`.
#[test]
fn a_leaf_with_bytes_after_its_signature_is_a_parse_error() {
    let padded = CertificateDer::from(pad_inside_outer_sequence(fixture!("leaf").as_ref()));

    let provider = material(&[fixture!("root")], "example.org");
    for role in ROLES {
        let calls = Arc::new(AtomicUsize::new(0));
        let error = verify(
            role,
            &padded,
            &[fixture!("issuer-good")],
            Arc::clone(&provider),
            TrustDomainPolicy::any_in_bundle_set(),
            true,
            &calls,
        )
        .unwrap_err();
        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = &error
        else {
            panic!("{role:?}: {error:?}");
        };
        assert!(
            matches!(other.0.downcast_ref::<Error>(), Some(Error::CertParse(_))),
            "{role:?}: {other:?}"
        );
    }
}

/// Appends an OCTET STRING after `signatureValue`, inside the outer SEQUENCE of
/// a DER certificate, and fixes the SEQUENCE length. The signature still covers
/// the unchanged TBS.
#[expect(
    clippy::indexing_slicing,
    clippy::big_endian_bytes,
    reason = "test helper operating on known-valid DER data; DER lengths are big-endian"
)]
fn pad_inside_outer_sequence(cert: &[u8]) -> Vec<u8> {
    // A certificate is longer than 127 bytes, so its length is in long form.
    let length_octets = usize::from(cert[1] & 0x7f);
    let mut content = cert[2 + length_octets..].to_vec();
    content.extend_from_slice(b"\x04\x10UNSIGNED-GARBAGE");
    // The test certificates are shorter than 64 KiB.
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    [&[0x30, 0x82][..], &length, &content].concat()
}
