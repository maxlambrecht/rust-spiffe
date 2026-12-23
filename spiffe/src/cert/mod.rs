//! X.509 certificates and private keys, held as DER.

use crate::cert::error::{CertificateError, Pkcs8DecodeError, PrivateKeyError};
use crate::cert::parsing::{
    extract_spiffe_id_from_uri_san, parse_der_encoded_bytes_as_x509_certificate,
};
use crate::SpiffeId;
use pkcs8::PrivateKeyInfoRef;
use zeroize::Zeroize;

pub mod error;
pub(crate) mod parsing;

/// A single DER-encoded X.509 certificate.
///
/// Construction checks that the bytes parse as one X.509 certificate.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Certificate(Vec<u8>);

impl Certificate {
    /// Returns the certificate bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the SPIFFE ID in the certificate's URI SAN.
    ///
    /// The certificate must contain **exactly one** URI SAN, and it must be a SPIFFE ID.
    ///
    /// # Errors
    ///
    /// - [`CertificateError::MissingX509Extension`] if there is no SAN extension.
    /// - [`CertificateError::MissingSpiffeId`] if there is no URI SAN, or its URI doesn't have the
    ///   `spiffe` scheme.
    /// - [`CertificateError::InvalidSpiffeId`] if a `spiffe` URI is not a valid SPIFFE ID.
    /// - [`CertificateError::MultipleUriSanEntries`] if there is more than one URI SAN.
    /// - [`CertificateError::OversizedUriSan`] if the URI SAN exceeds the maximum length.
    /// - [`CertificateError::ParseX509Certificate`] if parsing fails, malformed URI SANs included.
    pub fn spiffe_id(&self) -> Result<SpiffeId, CertificateError> {
        let x509 = parse_der_encoded_bytes_as_x509_certificate(self.as_bytes())?;
        extract_single_spiffe_id_from_uri_san(&x509)
    }
}

impl AsRef<[u8]> for Certificate {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Certificate {
    pub(crate) fn from_x509(cert: &x509_parser::certificate::X509Certificate<'_>) -> Self {
        Self(cert.as_raw().to_vec())
    }
}

impl TryFrom<&[u8]> for Certificate {
    type Error = CertificateError;

    fn try_from(der_bytes: &[u8]) -> Result<Self, Self::Error> {
        parse_der_encoded_bytes_as_x509_certificate(der_bytes)?;
        Ok(Self(Vec::from(der_bytes)))
    }
}

impl TryFrom<Vec<u8>> for Certificate {
    type Error = CertificateError;

    fn try_from(der_bytes: Vec<u8>) -> Result<Self, Self::Error> {
        parse_der_encoded_bytes_as_x509_certificate(&der_bytes)?;
        Ok(Self(der_bytes))
    }
}

/// A DER-encoded private key in PKCS#8 format.
///
/// Construction checks that the bytes parse as PKCS#8. The key is zeroized on drop.
#[derive(Clone, Eq, PartialEq, Zeroize)]
#[zeroize(drop)]
pub struct PrivateKey(Vec<u8>);

impl PrivateKey {
    /// Returns the private key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for PrivateKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = PrivateKeyError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        PrivateKeyInfoRef::try_from(bytes)
            .map_err(|source| PrivateKeyError::DecodePkcs8(Pkcs8DecodeError::new(source)))?;
        Ok(Self(Vec::from(bytes)))
    }
}

impl TryFrom<Vec<u8>> for PrivateKey {
    type Error = PrivateKeyError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        PrivateKeyInfoRef::try_from(bytes.as_slice())
            .map_err(|source| PrivateKeyError::DecodePkcs8(Pkcs8DecodeError::new(source)))?;
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Returns the SPIFFE ID in the URI SAN of a DER-encoded X.509 certificate.
///
/// Like [`Certificate::spiffe_id`], it requires exactly one URI SAN.
///
/// # Errors
///
/// Returns [`CertificateError::ParseX509Certificate`] if `der` is not one X.509 certificate, or
/// an error of [`Certificate::spiffe_id`].
pub fn spiffe_id_from_der(der: &[u8]) -> Result<SpiffeId, CertificateError> {
    let x509 = parse_der_encoded_bytes_as_x509_certificate(der)?;
    extract_single_spiffe_id_from_uri_san(&x509)
}

pub(crate) fn extract_single_spiffe_id_from_uri_san(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<SpiffeId, CertificateError> {
    extract_spiffe_id_from_uri_san(cert)?.ok_or(CertificateError::MissingSpiffeId)
}
