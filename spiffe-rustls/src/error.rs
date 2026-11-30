use spiffe::SpiffeId;
use std::borrow::Cow;

/// Result type used by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `spiffe-rustls`.
#[expect(clippy::error_impl_error, reason = "unfortunate public API")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The `X509Source` currently has no SVID.
    #[error("x509 source has no current SVID")]
    NoSvid,

    /// The source or its TLS material watcher is closed or cancelled.
    #[error("x509 source or TLS material watcher is closed")]
    SourceClosed,

    /// The `X509Source` currently has no bundle for the requested trust domain.
    #[error("x509 source has no bundle for trust domain {0}")]
    NoBundle(spiffe::TrustDomain),

    /// The trust domain is not allowed by the trust domain policy.
    #[error("trust domain {0} is not allowed by policy")]
    TrustDomainNotAllowed(spiffe::TrustDomain),

    /// Failed to construct an authorizer due to invalid configuration.
    #[error("authorizer configuration error: {0}")]
    AuthorizerConfig(#[from] AuthorizerConfigError),

    /// Failed to create a `rustls::sign::CertifiedKey` from SVID material.
    #[error("failed building rustls certified key: {0}")]
    CertifiedKey(String),

    /// Failed to parse a peer certificate.
    #[error("failed parsing peer certificate: {0}")]
    CertParse(String),

    /// The peer certificate is missing a SPIFFE ID URI SAN.
    #[error("peer is missing SPIFFE ID URI SAN")]
    MissingSpiffeId,

    /// The peer certificate has multiple SPIFFE ID URI SANs (invalid).
    #[error("peer certificate has multiple SPIFFE ID URI SANs")]
    MultipleSpiffeIds,

    /// The peer certificate is not acceptable as an X509-SVID leaf.
    ///
    /// This includes signing-capable certificates (`cA=true`, `keyCertSign`, or
    /// `cRLSign`) and leaf certificates whose SPIFFE ID has no path component.
    #[error("peer leaf certificate is not a valid X509-SVID leaf: {0}")]
    InvalidLeaf(String),

    /// The authorizer rejected the authenticated peer.
    ///
    /// The display includes the peer SPIFFE ID and the authorizer's reason.
    #[error("peer SPIFFE ID {spiffe_id} is not authorized: {error}")]
    #[non_exhaustive]
    UnauthorizedSpiffeId {
        /// The authenticated peer SPIFFE ID.
        spiffe_id: SpiffeId,
        /// Why the authorizer rejected the peer.
        error: AuthorizationError,
    },

    /// Failed to build a rustls verifier.
    #[error("rustls verifier builder error: {0}")]
    VerifierBuilder(String),

    /// A rustls error occurred.
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    /// An error from the underlying `X509Source`.
    #[error("x509 source error: {0}")]
    Source(#[from] spiffe::x509_source::X509SourceError),

    /// An accepted source revision has not yet been converted. Old trust is blocked.
    #[error("source revision {source_revision} is pending (TLS applied {applied_revision})")]
    PendingRevision {
        /// Current authoritative revision.
        source_revision: u64,
        /// Latest converted revision.
        applied_revision: u64,
    },

    /// Current revision could not become usable TLS material; includes the conversion cause.
    #[error("TLS material blocked: {0}")]
    MaterialUnavailable(#[source] std::sync::Arc<Self>),

    /// Internal error.
    #[error("internal: {0}")]
    Internal(String),

    /// Tokio runtime is required but not available in the current context.
    #[error("tokio runtime is required but not available in the current context")]
    NoTokioRuntime,

    /// No root certificates were accepted into a root certificate store.
    ///
    /// This occurs when building a root certificate store from a trust bundle
    /// and none of the provided certificates are valid or accepted by rustls.
    #[error("no root certificates were accepted into root certificate store")]
    EmptyRootStore,

    /// No usable root certificate stores could be built from any trust domain bundle.
    ///
    /// This occurs when `build_material` iterates through all trust domain bundles
    /// in the bundle set and fails to build a valid root certificate store for any of them.
    /// This is distinct from `EmptyRootStore`, which indicates a failure for a single
    /// trust domain bundle.
    #[error("no usable root certificate stores could be built from any trust domain bundle")]
    NoUsableRootStores,
}

/// Errors that occur when constructing an authorizer with invalid configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizerConfigError {
    /// A SPIFFE ID in the configuration is invalid.
    #[error("invalid SPIFFE ID: {0}")]
    InvalidSpiffeId(String),

    /// A trust domain in the configuration is invalid.
    #[error("invalid trust domain: {0}")]
    InvalidTrustDomain(String),
}

/// Why an [`Authorizer`](crate::Authorizer) rejected a peer.
///
/// The reason is a human-readable explanation. It is reported in
/// [`Error::UnauthorizedSpiffeId`], in the rustls handshake error and in logs,
/// so it must not contain secrets or key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
#[non_exhaustive]
pub struct AuthorizationError {
    reason: Cow<'static, str>,
}

impl AuthorizationError {
    /// Creates an error with the given reason.
    pub fn new(reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// The reason the peer was rejected.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}
