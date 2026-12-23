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
    /// The TLS handshake failed with a rustls error.
    ///
    /// When a `spiffe-rustls` verifier rejects the peer's X.509-SVID or SPIFFE ID, or can't
    /// verify it because of a failure on this side, the `rustls::Error` wraps a
    /// `spiffe_rustls::Error`. When the certificate path does not validate, it doesn't. The
    /// [`spiffe_rustls::Error` docs] map each cause to its error and alert. The peer gets
    /// `rustls::Error::AlertReceived(_)` when it reads that alert.
    ///
    /// [`spiffe_rustls::Error` docs]: https://docs.rs/spiffe-rustls/0.12/spiffe_rustls/enum.Error.html#handshake-errors
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// The SPIFFE ID of the peer certificate could not be read after the handshake.
    ///
    /// This includes several URI SAN entries and certificates that cannot be parsed, but not a
    /// leaf without a SPIFFE ID; see [`crate::PeerIdentity`].
    ///
    /// The `Display` text includes the payload and its cause. The payload is not
    /// chained as `source()`, which would print it twice; call `source()` on the
    /// payload to reach the [`CertificateError`].
    #[error("failed parsing peer certificate: {0}: {cause}", cause = .0.source)]
    CertParse(CertParseError),

    /// The peer has no SPIFFE ID, from [`crate::PeerIdentity::require_spiffe_id`].
    #[error("peer certificate missing SPIFFE ID in URI SAN")]
    MissingSpiffeId,

    /// An I/O error occurred while connecting or during the handshake.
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
