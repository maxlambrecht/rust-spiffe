//! Internal parsing and validation helpers.

use crate::cert::error::{CertificateError, X509ExtensionId, X509ParseError};
use crate::cert::Certificate;
use crate::spiffe_id::uri_has_spiffe_scheme;
use crate::SpiffeId;
use x509_parser::asn1_rs::{Any, FromDer as _};
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::oid::Oid;
use x509_parser::error::X509Error;
use x509_parser::extensions::ParsedExtension;
use x509_parser::nom::Err;
use x509_parser::oid_registry;
use x509_parser::prelude::GeneralName;

const MAX_URI_LENGTH: usize = 2048;

/// Maximum number of certificates allowed in a certificate chain.
///
/// This limit prevents `DoS` attacks through excessive memory allocation and processing time.
/// A typical SPIFFE X.509-SVID chain contains 1-3 certificates (leaf + intermediate(s) + optional root).
/// A limit of 16 certificates is conservative and sufficient for legitimate use cases while preventing
/// resource exhaustion attacks from adversarial or malformed inputs.
pub(crate) const MAX_CERT_CHAIN_LENGTH: usize = 16;

/// Takes a concatenated chain of DER-encoded certificates and parses it
/// into a `Vec<Certificate>`.
///
/// # Security
///
/// Enforces a maximum chain length to prevent `DoS` attacks through
/// excessive memory allocation. See [`MAX_CERT_CHAIN_LENGTH`] for details.
///
/// **Note**: Intended for parsing certificate chains (e.g., X.509-SVID chains).
/// For parsing X.509 bundles, use [`to_certificate_vec_unbounded`] instead, as bundles
/// may legitimately contain many certificates.
pub(crate) fn to_certificate_vec(
    cert_chain_der: &[u8],
) -> Result<Vec<Certificate>, CertificateError> {
    let mut rest = cert_chain_der;
    let mut certs = Vec::new();

    while !rest.is_empty() {
        // Enforce maximum chain length before parsing to prevent resource exhaustion.
        if certs.len() >= MAX_CERT_CHAIN_LENGTH {
            return Err(CertificateError::TooManyCertificates {
                max: MAX_CERT_CHAIN_LENGTH,
            });
        }

        let (new_rest, cert) = parse_x509_certificate(rest)?;

        // Validate and store the original DER bytes
        certs.push(Certificate::from_x509(&cert));

        rest = new_rest;
    }

    Ok(certs)
}

/// Takes a concatenated list of DER-encoded certificates and parses it
/// into a `Vec<Certificate>` without enforcing a maximum length limit.
///
/// Intended for parsing X.509 bundles, which may legitimately
/// contain many trust anchors. For certificate chains (e.g., X.509-SVID
/// chains), use [`to_certificate_vec`] instead, which enforces a length limit.
///
/// **Note**: Intentionally unbounded. Callers must enforce
/// input limits (e.g., via resource limits or size checks) if needed to prevent
/// resource exhaustion from adversarial inputs.
pub(crate) fn to_certificate_vec_unbounded(
    cert_list_der: &[u8],
) -> Result<Vec<Certificate>, CertificateError> {
    let mut rest = cert_list_der;
    let mut certs = Vec::new();

    while !rest.is_empty() {
        let (new_rest, cert) = parse_x509_certificate(rest)?;

        // Validate and store the original DER bytes
        certs.push(Certificate::from_x509(&cert));

        rest = new_rest;
    }

    Ok(certs)
}

/// Parses the given DER-encoded bytes as a single X.509 certificate.
///
/// The input must contain exactly one DER-encoded certificate with no trailing
/// bytes. Any data after the parsed certificate is rejected as invalid.
///
/// Returns a [`CertificateError`] if the input is not a parseable DER-encoded
/// X.509 certificate or contains trailing bytes.
pub(crate) fn parse_der_encoded_bytes_as_x509_certificate(
    der_bytes: &[u8],
) -> Result<X509Certificate<'_>, CertificateError> {
    let (rest, cert) = parse_x509_certificate(der_bytes)?;
    if !rest.is_empty() {
        return Err(invalid_certificate());
    }
    Ok(cert)
}

/// Parses the DER certificate at the start of `input` and returns the bytes
/// after it.
///
/// Only `tbsCertificate` is signed, so the rest of the certificate is checked
/// here (see [`unsigned_parts_are_exact`]): x509-parser accepts unsigned bytes
/// that Go's `crypto/x509` and webpki reject.
fn parse_x509_certificate(input: &[u8]) -> Result<(&[u8], X509Certificate<'_>), CertificateError> {
    let (rest, cert) = x509_parser::parse_x509_certificate(input).map_err(|e| match e {
        Err::Incomplete(_) => invalid_certificate(),
        Err::Error(err) | Err::Failure(err) => {
            CertificateError::ParseX509Certificate(X509ParseError::new(err))
        }
    })?;
    if !unsigned_parts_are_exact(cert.as_raw()) {
        return Err(invalid_certificate());
    }
    Ok((rest, cert))
}

/// Whether the parts of a DER certificate outside the signature are exact: the
/// outer SEQUENCE holds `tbsCertificate`, `signatureAlgorithm` and
/// `signatureValue` and nothing after them, each with a minimal DER length, and
/// `signatureAlgorithm` equals the TBS `signature` field, as Go's `crypto/x509`
/// and webpki require.
///
/// x509-parser discards bytes after `signatureValue` and after the algorithm
/// parameters, does not compare the two algorithm identifiers, and reads
/// non-minimal lengths. None of these bytes is covered by the signature.
fn unsigned_parts_are_exact(der: &[u8]) -> bool {
    let Some((SEQUENCE, content, [])) = der_tlv(der) else {
        return false;
    };
    let Some((SEQUENCE, tbs, rest)) = der_tlv(content) else {
        return false;
    };
    let Some((SEQUENCE, outer_algorithm, rest)) = der_tlv(rest) else {
        return false;
    };
    let Some((BIT_STRING, _, [])) = der_tlv(rest) else {
        return false;
    };
    // TBSCertificate ::= SEQUENCE { version [0] EXPLICIT DEFAULT v1,
    //     serialNumber, signature AlgorithmIdentifier, ... }
    let Some((tag, _, rest)) = der_tlv(tbs) else {
        return false;
    };
    let rest = if tag == VERSION {
        match der_tlv(rest) {
            Some((_, _, rest)) => rest,
            None => return false,
        }
    } else {
        rest
    };
    matches!(
        der_tlv(rest),
        Some((SEQUENCE, tbs_algorithm, _)) if tbs_algorithm == outer_algorithm
    )
}

const SEQUENCE: u8 = 0x30;
const BIT_STRING: u8 = 0x03;
const VERSION: u8 = 0xa0;

/// Splits the DER TLV at the start of `input` into its tag, its content and the
/// bytes after it. The tag must fit in one octet and the length must be
/// definite and minimal.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, input) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, input) = input.split_first()?;
    let (length, input) = if first < 0x80 {
        (usize::from(first), input)
    } else {
        let count = usize::from(first & 0x7f);
        if count > size_of::<usize>() {
            return None;
        }
        let (octets, input) = input.split_at_checked(count)?;
        // Long form needs at least one octet, no leading zero, and a length
        // that short form cannot encode. 0x80 (indefinite) fails here too.
        if octets.first().is_none_or(|octet| *octet == 0) {
            return None;
        }
        let length = octets
            .iter()
            .fold(0usize, |length, octet| (length << 8) | usize::from(*octet));
        if length < 0x80 {
            return None;
        }
        (length, input)
    };
    let (content, rest) = input.split_at_checked(length)?;
    Some((tag, content, rest))
}

const fn invalid_certificate() -> CertificateError {
    CertificateError::ParseX509Certificate(X509ParseError::new(X509Error::InvalidCertificate))
}

/// Returns the parsed X.509 extension for the provided OID.
///
/// # Errors
/// - [`CertificateError::MissingX509Extension`] if the extension is not present.
/// - [`CertificateError::ParseX509Certificate`] for underlying parsing issues.
pub(crate) fn get_x509_extension<'a>(
    cert: &'a X509Certificate<'_>,
    oid: &Oid<'static>,
) -> Result<&'a ParsedExtension<'a>, CertificateError> {
    match cert
        .tbs_certificate
        .get_extension_unique(oid)
        .map_err(|source| CertificateError::ParseX509Certificate(X509ParseError::new(source)))?
    {
        None => Err(CertificateError::MissingX509Extension(
            X509ExtensionId::new(oid),
        )),
        Some(ext) => {
            let parsed = ext.parsed_extension();
            // x509-parser discards the typed parser's remainder. Each of these
            // values is one DER object. Check its boundary without decoding the
            // contents again (in particular, without allocating a second SAN).
            if matches!(
                parsed,
                ParsedExtension::BasicConstraints(_)
                    | ParsedExtension::KeyUsage(_)
                    | ParsedExtension::SubjectAlternativeName(_)
            ) && !matches!(Any::from_der(ext.value), Ok(([], _)))
            {
                return Err(CertificateError::ParseX509Certificate(X509ParseError::new(
                    X509Error::InvalidExtensions,
                )));
            }
            Ok(parsed)
        }
    }
}

/// Returns the SPIFFE ID in the certificate's only URI SAN, or `None` if that URI isn't a
/// SPIFFE ID or there is no URI SAN. A second URI SAN of any scheme is an error.
pub(crate) fn extract_spiffe_id_from_uri_san(
    cert: &X509Certificate<'_>,
) -> Result<Option<SpiffeId>, CertificateError> {
    let ext = get_x509_extension(cert, &oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)?;

    let san = match ext {
        ParsedExtension::SubjectAlternativeName(s) => s,
        // The SAN value could not be decoded. Keep the parser's error as the
        // source; its Debug output is not a message for callers.
        ParsedExtension::ParseError { error } => {
            return Err(CertificateError::ParseX509Certificate(X509ParseError::new(
                X509Error::from(error.clone()),
            )));
        }
        _ => {
            return Err(CertificateError::UnexpectedExtension {
                oid: X509ExtensionId::new(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME),
            });
        }
    };

    let mut id = None;

    let mut uri_count = 0usize;
    for name in &san.general_names {
        let uri = match name {
            GeneralName::URI(u) => *u,
            // GeneralName uniformResourceIdentifier is context-specific tag 6.
            // A failed URI decode must not disappear from the single-URI check.
            GeneralName::Invalid(tag, _) if tag.0 == 6 => {
                return Err(CertificateError::ParseX509Certificate(X509ParseError::new(
                    X509Error::InvalidExtensions,
                )));
            }
            _ => continue,
        };

        uri_count += 1;
        // X.509-SVID leaf certificates must contain exactly one URI SAN entry.
        // Reject early as soon as a second URI SAN appears, regardless of scheme.
        if uri_count > 1 {
            return Err(CertificateError::MultipleUriSanEntries);
        }

        if uri.len() > MAX_URI_LENGTH {
            return Err(CertificateError::OversizedUriSan {
                max: MAX_URI_LENGTH,
            });
        }

        if !uri_has_spiffe_scheme(uri) {
            continue;
        }

        // Strict: any SPIFFE-scheme URI must parse as a valid SPIFFE ID.
        id = Some(SpiffeId::new(uri)?);
    }

    Ok(id)
}
