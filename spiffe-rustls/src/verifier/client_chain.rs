//! Client certificate chain verification against an explicit set of trust anchors.
//!
//! rustls verifies a client chain only through a `WebPkiClientVerifier`, which
//! it cannot build without anchors and which would have to be built for every
//! handshake whose time leaves some bundle authorities out. This helper makes
//! the same `rustls-webpki` call that verifier makes, against any anchor set,
//! including an empty one, and maps the error the way rustls does.

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use rustls::{CertificateError, ExtendedKeyPurpose, OtherError};
use std::sync::Arc;

/// Verifies a client certificate chain to `roots` for client authentication,
/// as `rustls::server::WebPkiClientVerifier::verify_client_cert` does without
/// revocation checking.
pub(super) fn verify_client_cert_chain(
    roots: &rustls::RootCertStore,
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
) -> Result<(), rustls::Error> {
    let cert = webpki::EndEntityCert::try_from(end_entity).map_err(pki_error)?;
    cert.verify_for_usage(
        algorithms,
        &roots.roots,
        intermediates,
        now,
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .map(drop)
    .map_err(pki_error)
}

/// Maps a `rustls-webpki` error as rustls does (`rustls::webpki::pki_error`,
/// which is private), for the errors a chain verification without revocation
/// or name checks can return.
///
/// Keep in sync with rustls; `client_chain_errors_match_rustls` compares the
/// two on the fixture corpus.
fn pki_error(error: webpki::Error) -> rustls::Error {
    #[expect(
        deprecated,
        reason = "webpki still returns the deprecated variants; rustls maps them too"
    )]
    match error {
        webpki::Error::BadDer | webpki::Error::BadDerTime | webpki::Error::TrailingData(_) => {
            CertificateError::BadEncoding.into()
        }
        webpki::Error::CertNotValidYet { time, not_before } => {
            CertificateError::NotValidYetContext { time, not_before }.into()
        }
        webpki::Error::CertExpired { time, not_after } => {
            CertificateError::ExpiredContext { time, not_after }.into()
        }
        webpki::Error::InvalidCertValidity => CertificateError::Expired.into(),
        webpki::Error::UnknownIssuer => CertificateError::UnknownIssuer.into(),
        webpki::Error::InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        webpki::Error::UnsupportedSignatureAlgorithm
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKey => {
            CertificateError::UnsupportedSignatureAlgorithm.into()
        }
        webpki::Error::UnsupportedSignatureAlgorithmContext(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }
        webpki::Error::RequiredEkuNotFound => CertificateError::InvalidPurpose.into(),
        webpki::Error::RequiredEkuNotFoundContext(webpki::RequiredEkuNotFoundContext {
            required,
            present,
        }) => CertificateError::InvalidPurposeContext {
            required: purpose(required.oid_values()),
            presented: present
                .into_iter()
                .map(|eku| purpose(eku.into_iter()))
                .collect(),
        }
        .into(),
        error => CertificateError::Other(OtherError(Arc::new(error))).into(),
    }
}

/// `ExtendedKeyPurpose::for_values`, which rustls keeps private.
fn purpose(values: impl Iterator<Item = usize>) -> ExtendedKeyPurpose {
    let values: Vec<usize> = values.collect();
    match values.as_slice() {
        webpki::KeyUsage::CLIENT_AUTH_REPR => ExtendedKeyPurpose::ClientAuth,
        webpki::KeyUsage::SERVER_AUTH_REPR => ExtendedKeyPurpose::ServerAuth,
        _ => ExtendedKeyPurpose::Other(values),
    }
}
