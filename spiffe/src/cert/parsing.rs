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

/// Maximum number of certificates in a certificate chain.
///
/// Bounds the memory and time that a malformed or adversarial chain can take. An X.509-SVID
/// chain typically has 1 to 3 certificates.
pub(crate) const MAX_CERT_CHAIN_LENGTH: usize = 16;

/// Parses a chain of concatenated DER certificates, of at most [`MAX_CERT_CHAIN_LENGTH`].
///
/// Bundles can hold more certificates: use [`to_certificate_vec_unbounded`] for them.
pub(crate) fn to_certificate_vec(
    cert_chain_der: &[u8],
) -> Result<Vec<Certificate>, CertificateError> {
    let mut rest = cert_chain_der;
    let mut certs = Vec::new();

    while !rest.is_empty() {
        if certs.len() >= MAX_CERT_CHAIN_LENGTH {
            return Err(CertificateError::TooManyCertificates {
                max: MAX_CERT_CHAIN_LENGTH,
            });
        }

        let (new_rest, cert) = parse_x509_certificate(rest)?;

        certs.push(Certificate::from_x509(&cert));

        rest = new_rest;
    }

    Ok(certs)
}

/// Parses the concatenated DER certificates of an X.509 bundle, with no limit on their number.
///
/// Callers must limit the input if it can be adversarial. For certificate chains, use
/// [`to_certificate_vec`].
pub(crate) fn to_certificate_vec_unbounded(
    cert_list_der: &[u8],
) -> Result<Vec<Certificate>, CertificateError> {
    let mut rest = cert_list_der;
    let mut certs = Vec::new();

    while !rest.is_empty() {
        let (new_rest, cert) = parse_x509_certificate(rest)?;

        certs.push(Certificate::from_x509(&cert));

        rest = new_rest;
    }

    Ok(certs)
}

/// Parses exactly one DER-encoded X.509 certificate. Trailing bytes are an error.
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
/// Only `tbsCertificate` is signed, and x509-parser accepts deviations in the rest of the
/// certificate, so [`unsigned_parts_are_exact`] checks it.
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
/// `signatureAlgorithm` equals the TBS `signature` field. webpki requires the same.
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

/// Returns the SPIFFE ID in the certificate's only URI SAN, or `None` if there is no URI SAN or
/// its scheme isn't `spiffe`. A second URI SAN of any scheme is an error, and so is a `spiffe`
/// URI that isn't a valid SPIFFE ID.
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

        id = Some(SpiffeId::new(uri)?);
    }

    Ok(id)
}
