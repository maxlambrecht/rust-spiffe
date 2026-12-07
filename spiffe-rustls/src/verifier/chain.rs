//! Peer certificate chain verification against an explicit set of trust anchors.
//!
//! rustls verifies a chain only through calls that take a `RootCertStore`,
//! whose anchors carry no path length, and that accept no check of the path
//! they build. A client chain is verified only through a `WebPkiClientVerifier`,
//! which rustls cannot build without anchors. This helper makes the
//! `rustls-webpki` call those rustls functions make, for either role, against
//! any anchor set, including an empty one, checks every path webpki builds
//! against the anchor's path length and the intermediate `KeyUsage` rule, and
//! maps the error the way rustls does.

use super::issuer_allows_certificate_signing;
use crate::material::Anchors;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use rustls::{CertificateError, ExtendedKeyPurpose, OtherError};
use std::sync::Arc;

/// Verifies a peer certificate chain to `anchors` for `usage`, as
/// `rustls::client::verify_server_cert_signed_by_trust_anchor` (server
/// authentication) and `rustls::server::WebPkiClientVerifier::verify_client_cert`
/// (client authentication) do without revocation checking. In addition, a path
/// may not have more intermediates than its anchor's `pathLenConstraint`, and
/// may not use an intermediate that fails the `KeyUsage` rule.
///
/// webpki calls the path check for each path it builds and goes on searching
/// when it fails, so a path through another anchor or intermediate may still
/// verify. An ineligible intermediate stays a candidate, so the error from a
/// path through it is preserved. When no path verifies, webpki reports its most
/// specific error: `PathLenConstraintViolated` (which it also reports for an
/// intermediate's path length) ranks above `UnknownIssuer`. This is
/// `spiffe::svid::x509::verify_chain`'s check, in the same order.
pub(super) fn verify_peer_cert_chain(
    anchors: Anchors<'_>,
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    usage: webpki::KeyUsage,
) -> Result<(), rustls::Error> {
    // Each presented intermediate is checked once, not once per candidate path.
    let eligible: Vec<bool> = intermediates
        .iter()
        .map(issuer_allows_certificate_signing)
        .collect();
    let path_is_eligible = |path: &webpki::VerifiedPath<'_>| {
        let constraints = anchors
            .constraints_of(path.anchor())
            .ok_or(webpki::Error::UnknownIssuer)?;
        if !constraints.allows_intermediates(path.intermediate_certificates().count()) {
            return Err(webpki::Error::PathLenConstraintViolated);
        }
        if path
            .intermediate_certificates()
            .all(|cert| is_eligible(intermediates, &eligible, &cert.der()))
        {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    let cert = webpki::EndEntityCert::try_from(end_entity).map_err(pki_error)?;
    cert.verify_for_usage(
        algorithms,
        anchors.roots(),
        intermediates,
        now,
        usage,
        None,
        Some(&path_is_eligible),
    )
    .map(drop)
    .map_err(pki_error)
}

/// Whether a path element is eligible, matched to the presented intermediate
/// whose bytes webpki borrowed. An element that matches none is not.
fn is_eligible(
    intermediates: &[CertificateDer<'_>],
    eligible: &[bool],
    der: &CertificateDer<'_>,
) -> bool {
    intermediates
        .iter()
        .position(|candidate| std::ptr::eq(candidate.as_ref(), der.as_ref()))
        .and_then(|index| eligible.get(index).copied())
        .unwrap_or(false)
}

/// Maps a `rustls-webpki` error as rustls does (`rustls::webpki::pki_error`,
/// which is private), for the errors a chain verification without revocation
/// or name checks can return.
///
/// Keep in sync with rustls; `peer_chain_errors_match_rustls` compares the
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
