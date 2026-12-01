//! Error types for `spiffe-rustls-tokio`.

use thiserror::Error;

/// Errors returned by `spiffe-rustls-tokio`.
#[expect(clippy::error_impl_error, reason = "unfortunate public API")]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A rustls error occurred.
    ///
    /// This typically occurs during the TLS handshake, but can also occur
    /// during connection operations.
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// Peer certificate or SPIFFE identity parsing failed after the handshake.
    ///
    /// This includes multiple URI SAN entries and certificates that cannot be parsed.
    /// A leaf without a SAN extension yields no identity instead of this error.
    /// See [`crate::PeerIdentity`] for the extraction outcomes.
    #[error("failed parsing peer certificate: {0}")]
    CertParse(String),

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
