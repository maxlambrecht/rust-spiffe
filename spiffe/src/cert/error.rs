//! Error types for certificate and private key parsing/validation.

use crate::SpiffeIdError;
use x509_parser::error::X509Error;

/// An X.509 extension object identifier in dotted-decimal notation.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct X509ExtensionId(Box<str>);

impl X509ExtensionId {
    pub(crate) fn new(oid: &x509_parser::asn1_rs::Oid<'_>) -> Self {
        Self(oid.to_string().into_boxed_str())
    }

    /// Returns the dotted-decimal object identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for X509ExtensionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An error returned while parsing an X.509 certificate.
///
/// This wrapper is transparent. Formatting it formats the underlying parser
/// error, and [`std::error::Error::source`] returns that error's source. The
/// underlying error type is not part of this crate's public API and may change
/// between releases.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct X509ParseError {
    source: X509Error,
}

impl X509ParseError {
    pub(crate) const fn new(source: X509Error) -> Self {
        Self { source }
    }
}

/// An error returned when a private key cannot be decoded as PKCS#8.
///
/// This wrapper is transparent. Formatting it formats the underlying PKCS#8
/// error, and [`std::error::Error::source`] returns that error's source. The
/// underlying error type is not part of this crate's public API and may change
/// between releases.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct Pkcs8DecodeError {
    source: pkcs8::Error,
}

impl Pkcs8DecodeError {
    pub(crate) const fn new(source: pkcs8::Error) -> Self {
        Self { source }
    }
}

/// An error that may arise parsing and validating X.509 certificates.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateError {
    /// An X.509 extension cannot be found.
    #[error("X.509 extension is missing: {0}")]
    MissingX509Extension(X509ExtensionId),

    /// An X.509 extension decoded to an unexpected type.
    #[error("unexpected X.509 extension: {oid}")]
    #[non_exhaustive]
    UnexpectedExtension {
        /// Object identifier of the extension.
        oid: X509ExtensionId,
    },

    /// Error returned by the X.509 parsing library.
    #[error("failed parsing X.509 certificate")]
    ParseX509Certificate(#[source] X509ParseError),

    /// The certificate does not contain any URI SAN that is a SPIFFE ID.
    #[error("certificate is missing SPIFFE ID in URI SAN")]
    MissingSpiffeId,

    /// The certificate contains more than one URI SAN entry.
    ///
    /// X.509-SVID validation requires exactly one URI SAN entry that carries the
    /// SPIFFE ID.
    #[error("certificate contains multiple URI SAN entries")]
    MultipleUriSanEntries,

    /// A URI SAN exceeds the maximum length processed by this library.
    #[error("URI SAN exceeds maximum length ({max} bytes)")]
    #[non_exhaustive]
    OversizedUriSan {
        /// Maximum URI SAN length in bytes (inclusive).
        max: usize,
    },

    /// The certificate contains more than one URI SAN that parses as a SPIFFE ID.
    ///
    /// Never returned: a second URI SAN of any scheme returns
    /// [`MultipleUriSanEntries`](Self::MultipleUriSanEntries).
    #[deprecated(since = "0.20.0", note = "never returned; see `MultipleUriSanEntries`")]
    #[error("certificate contains multiple SPIFFE IDs in URI SAN")]
    MultipleSpiffeIds,

    /// Reported a URI SAN entry count over a limit. No such limit is applied any more.
    ///
    /// Never returned: a second URI SAN of any scheme returns
    /// [`MultipleUriSanEntries`](Self::MultipleUriSanEntries).
    #[deprecated(since = "0.20.0", note = "never returned; see `MultipleUriSanEntries`")]
    #[error("certificate has too many URI SAN entries (max {max})")]
    #[non_exhaustive]
    TooManyUriSanEntries {
        /// The URI SAN entry limit. Unused, because the variant is never returned.
        max: usize,
    },

    /// The certificate chain has too many certificates to process safely.
    #[error("certificate chain has too many certificates (max {max})")]
    #[non_exhaustive]
    TooManyCertificates {
        /// Maximum number of certificates that will be parsed before aborting.
        ///
        /// This bound exists to prevent excessive memory allocation and processing time
        /// when processing malformed or adversarial certificate chains.
        max: usize,
    },

    /// A URI SAN looked like a candidate but failed SPIFFE ID parsing.
    #[error("failed to parse SPIFFE ID from URI SAN: {0}")]
    InvalidSpiffeId(#[from] SpiffeIdError),
}

/// An error that may arise decoding private keys.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrivateKeyError {
    /// The private key could not be decoded as PKCS#8.
    #[error("failed decoding PKCS#8 private key")]
    DecodePkcs8(#[source] Pkcs8DecodeError),
}
