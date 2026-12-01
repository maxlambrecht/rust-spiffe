use spiffe::SpiffeId;
use std::borrow::Cow;

/// Result type used by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `spiffe-rustls`.
#[expect(clippy::error_impl_error, reason = "unfortunate public API")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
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

    /// Failed to construct a trust domain policy due to invalid configuration.
    #[error("trust domain policy configuration error: {0}")]
    TrustDomainPolicy(#[from] TrustDomainPolicyError),

    /// Failed to create a `rustls::sign::CertifiedKey` from SVID material.
    #[error("failed building rustls certified key: {0}")]
    CertifiedKey(String),

    /// Failed to parse a peer certificate.
    #[error("failed parsing peer certificate: {0}")]
    CertParse(String),

    /// The peer certificate is missing a SPIFFE ID URI SAN.
    #[error("peer is missing SPIFFE ID URI SAN")]
    MissingSpiffeId,

    /// The peer certificate is not acceptable as an X509-SVID leaf.
    ///
    /// This includes signing-capable certificates (`cA=true`, `keyCertSign`, or
    /// `cRLSign`) and leaf certificates whose SPIFFE ID has no path component.
    #[error("peer leaf certificate is not a valid X509-SVID leaf: {0}")]
    InvalidLeaf(String),

    /// The authorizer rejected the authenticated peer.
    ///
    /// The `Display` text includes the peer SPIFFE ID and the authorizer's
    /// reason. That text is what rustls reports for a rejected handshake, so the
    /// reason is part of it rather than a separate `source()`, which would print it
    /// twice in error chains. To handle the reason in code, match the variant and
    /// read its `error` field.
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

    /// No usable root certificate stores could be built from any trust domain bundle.
    ///
    /// This occurs when no bundle in the source bundle set contains a root
    /// certificate that rustls accepts. Bundles without one are skipped and logged.
    #[error("no usable root certificate stores could be built from any trust domain bundle")]
    NoUsableRootStores,
}

/// Errors that occur when constructing a [`crate::TrustDomainPolicy`].
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum TrustDomainPolicyError {
    /// A trust domain in the configuration is invalid.
    #[error("invalid trust domain: {0}")]
    InvalidTrustDomain(String),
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
#[derive(Debug, Clone, thiserror::Error)]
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
