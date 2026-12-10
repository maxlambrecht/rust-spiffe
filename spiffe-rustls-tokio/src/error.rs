//! Error types for `spiffe-rustls-tokio`.

use spiffe::cert::error::CertificateError;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// Errors returned by `spiffe-rustls-tokio`.
#[expect(
    clippy::error_impl_error,
    reason = "the crate's error type is `Error`, used as `spiffe_rustls_tokio::Error` like `rustls::Error`"
)]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A rustls error occurred.
    ///
    /// This typically occurs during the TLS handshake, but can also occur
    /// during connection operations. When a `spiffe-rustls` verifier rejects
    /// the peer's certificate as an X.509-SVID or rejects its SPIFFE ID, the
    /// error is `rustls::Error::InvalidCertificate(rustls::CertificateError::Other(_))`
    /// wrapping a `spiffe_rustls::Error`. When the certificate path does not
    /// validate, it is the variant rustls gives that failure, for example
    /// `InvalidCertificate(CertificateError::UnknownIssuer)`, with no
    /// `spiffe_rustls::Error`. When the verifier cannot verify on this side,
    /// for example because its source is closed, the error is
    /// `rustls::Error::Other(_)` wrapping a `spiffe_rustls::Error`. The peer
    /// gets `rustls::Error::AlertReceived(_)` when it reads the resulting alert.
    /// The [`spiffe_rustls::Error` docs] map each cause to its error and alert.
    ///
    /// [`spiffe_rustls::Error` docs]: https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// Peer certificate or SPIFFE identity parsing failed after the handshake.
    ///
    /// This includes multiple URI SAN entries and certificates that cannot be parsed.
    /// A leaf without a SAN extension yields no identity instead of this error.
    /// See [`crate::PeerIdentity`] for the extraction outcomes.
    ///
    /// The `Display` text includes the payload and its cause. The payload is not
    /// chained as `source()`, which would print it twice; call `source()` on the
    /// payload to reach the [`CertificateError`].
    #[error("failed parsing peer certificate: {0}: {cause}", cause = .0.source)]
    CertParse(CertParseError),

    /// No SPIFFE ID was extracted.
    ///
    /// Returned by [`crate::PeerIdentity::require_spiffe_id`] when the extracted
    /// identity is absent.
    #[error("peer certificate missing SPIFFE ID in URI SAN")]
    MissingSpiffeId,

    /// An I/O error occurred.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    pub(crate) fn from_handshake_io(error: std::io::Error) -> Self {
        match error.downcast::<rustls::Error>() {
            Ok(error) => Self::Rustls(error),
            Err(error) => Self::Io(error),
        }
    }
}

/// Why the SPIFFE ID of a peer certificate could not be read.
///
/// Carried by [`Error::CertParse`]. [`source()`](StdError::source) returns the
/// [`CertificateError`], for example when the certificate cannot be parsed or
/// has several URI SAN entries.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertParseError {
    source: Arc<CertificateError>,
}

impl CertParseError {
    pub(crate) fn new(source: CertificateError) -> Self {
        Self {
            source: Arc::new(source),
        }
    }
}

impl fmt::Display for CertParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cannot read the SPIFFE ID")
    }
}

impl StdError for CertParseError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref())
    }
}
