use spiffe::SpiffeId;
use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

/// Result type used by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `spiffe-rustls`.
///
/// During a handshake, the verifiers wrap this error in a `rustls::OtherError`.
/// Rejections caused by the peer's certificate ([`Error::MissingSpiffeId`],
/// [`Error::CertParse`], [`Error::InvalidLeaf`], [`Error::TrustDomainNotAllowed`],
/// [`Error::NoBundle`] and [`Error::UnauthorizedSpiffeId`]) are reported as
/// `rustls::Error::InvalidCertificate(rustls::CertificateError::Other(_))`, and
/// rustls sends the peer a `certificate_unknown` alert. Any other error means this
/// side cannot verify; it is reported as `rustls::Error::Other(_)`, and rustls
/// sends `handshake_failure`.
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
    ///
    /// The `Display` text includes the payload and its cause, because rustls
    /// reports only this text. The payload is not chained as `source()`, which
    /// would print it twice; call `source()` on the payload to reach the cause.
    #[error("failed building rustls certified key: {}", WithCause(.0))]
    CertifiedKey(CertifiedKeyError),

    /// Failed to parse a peer certificate.
    ///
    /// The `Display` text includes the payload and its cause, as for
    /// [`Error::CertifiedKey`].
    #[error("failed parsing peer certificate: {}", WithCause(.0))]
    CertParse(CertParseError),

    /// The peer certificate is missing a SPIFFE ID URI SAN.
    #[error("peer is missing SPIFFE ID URI SAN")]
    MissingSpiffeId,

    /// The peer certificate is not acceptable as an X509-SVID leaf.
    ///
    /// This includes signing-capable certificates (`cA=true`, `keyCertSign`, or
    /// `cRLSign`) and leaf certificates whose SPIFFE ID has no path component.
    ///
    /// The `Display` text includes the payload and its cause, as for
    /// [`Error::CertifiedKey`].
    #[error("peer leaf certificate is not a valid X509-SVID leaf: {}", WithCause(.0))]
    InvalidLeaf(InvalidLeafError),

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
    ///
    /// The `Display` text includes the payload and its cause, as for
    /// [`Error::CertifiedKey`].
    #[error("rustls verifier builder error: {}", WithCause(.0))]
    VerifierBuilder(VerifierBuilderError),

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
    MaterialUnavailable(#[source] Arc<Self>),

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
    ///
    /// The `Display` text includes the payload and its cause; the payload is not
    /// chained as `source()`.
    #[error("invalid trust domain: {}", WithCause(.0))]
    InvalidTrustDomain(TrustDomainEntryError),
}

/// Errors that occur when constructing an authorizer with invalid configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizerConfigError {
    /// A SPIFFE ID in the configuration is invalid.
    #[error("invalid SPIFFE ID: {0}")]
    InvalidSpiffeId(InvalidSpiffeIdError),

    /// A trust domain in the configuration is invalid.
    ///
    /// The `Display` text includes the payload and its cause; the payload is not
    /// chained as `source()`.
    #[error("invalid trust domain: {}", WithCause(.0))]
    InvalidTrustDomain(TrustDomainEntryError),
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

/// Writes an error's message followed by its direct cause, if it has one.
///
/// `Error` variants use this to keep their `Display` text complete without
/// chaining the payload as `source()`: rustls reports only the `Display` text of
/// a rejection, and its own error type has no `source()`.
struct WithCause<'a>(&'a dyn StdError);

impl fmt::Display for WithCause<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0, f)?;
        if let Some(cause) = self.0.source() {
            write!(f, ": {cause}")?;
        }
        Ok(())
    }
}

const NO_CRYPTO_PROVIDER: &str = "no rustls crypto provider is installed";

/// Why SVID material could not become a rustls `CertifiedKey`.
///
/// Carried by [`Error::CertifiedKey`]. [`source()`](StdError::source) returns
/// the `rustls::Error` when rustls rejected the certificate chain or private key,
/// for example because the key does not match the leaf certificate. The text
/// never contains key material.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertifiedKeyError {
    repr: CertifiedKeyRepr,
}

#[derive(Debug, Clone)]
enum CertifiedKeyRepr {
    NoCryptoProvider,
    Rustls(rustls::Error),
}

impl CertifiedKeyError {
    pub(crate) const fn no_crypto_provider() -> Self {
        Self {
            repr: CertifiedKeyRepr::NoCryptoProvider,
        }
    }

    pub(crate) const fn rustls(error: rustls::Error) -> Self {
        Self {
            repr: CertifiedKeyRepr::Rustls(error),
        }
    }
}

impl fmt::Display for CertifiedKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.repr {
            CertifiedKeyRepr::NoCryptoProvider => NO_CRYPTO_PROVIDER,
            CertifiedKeyRepr::Rustls(_) => "rustls rejected the certificate chain or private key",
        })
    }
}

impl StdError for CertifiedKeyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.repr {
            CertifiedKeyRepr::NoCryptoProvider => None,
            CertifiedKeyRepr::Rustls(error) => Some(error),
        }
    }
}

/// Why the SPIFFE ID of a peer certificate could not be read.
///
/// Carried by [`Error::CertParse`]. [`source()`](StdError::source) returns the
/// [`spiffe::cert::error::CertificateError`], for example when the certificate
/// cannot be parsed, has several URI SAN entries or has an invalid SPIFFE ID.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertParseError {
    source: Arc<spiffe::cert::error::CertificateError>,
}

impl CertParseError {
    pub(crate) fn new(source: spiffe::cert::error::CertificateError) -> Self {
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

/// Why a peer certificate is not acceptable as an X509-SVID leaf.
///
/// Carried by [`Error::InvalidLeaf`]. The `Display` text names the violated
/// constraint. When the certificate or one of its extensions cannot be parsed,
/// [`source()`](StdError::source) returns the parser error.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct InvalidLeafError {
    repr: InvalidLeafRepr,
}

#[derive(Debug, Clone)]
enum InvalidLeafRepr {
    Violation(&'static str),
    Parse(x509_parser::error::X509Error),
}

impl InvalidLeafError {
    pub(crate) const fn violation(reason: &'static str) -> Self {
        Self {
            repr: InvalidLeafRepr::Violation(reason),
        }
    }

    pub(crate) const fn parse(error: x509_parser::error::X509Error) -> Self {
        Self {
            repr: InvalidLeafRepr::Parse(error),
        }
    }
}

impl fmt::Display for InvalidLeafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.repr {
            InvalidLeafRepr::Violation(reason) => reason,
            InvalidLeafRepr::Parse(_) => {
                "the certificate or one of its extensions cannot be parsed"
            }
        })
    }
}

impl StdError for InvalidLeafError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.repr {
            InvalidLeafRepr::Violation(_) => None,
            InvalidLeafRepr::Parse(error) => Some(error),
        }
    }
}

/// Why a rustls `WebPki` verifier could not be built from a trust bundle.
///
/// Carried by [`Error::VerifierBuilder`]. [`source()`](StdError::source)
/// returns the `rustls::server::VerifierBuilderError` when rustls rejected the
/// verifier configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerifierBuilderError {
    repr: VerifierBuilderRepr,
}

#[derive(Debug, Clone)]
enum VerifierBuilderRepr {
    NoCryptoProvider,
    Rustls(rustls::server::VerifierBuilderError),
}

impl VerifierBuilderError {
    pub(crate) const fn no_crypto_provider() -> Self {
        Self {
            repr: VerifierBuilderRepr::NoCryptoProvider,
        }
    }

    pub(crate) const fn rustls(error: rustls::server::VerifierBuilderError) -> Self {
        Self {
            repr: VerifierBuilderRepr::Rustls(error),
        }
    }
}

impl fmt::Display for VerifierBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.repr {
            VerifierBuilderRepr::NoCryptoProvider => NO_CRYPTO_PROVIDER,
            VerifierBuilderRepr::Rustls(_) => "rustls cannot build the verifier",
        })
    }
}

impl StdError for VerifierBuilderError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.repr {
            VerifierBuilderRepr::NoCryptoProvider => None,
            VerifierBuilderRepr::Rustls(error) => Some(error),
        }
    }
}

/// Why an allow-list entry names no trust domain.
///
/// Carried by [`AuthorizerConfigError::InvalidTrustDomain`] and
/// [`TrustDomainPolicyError::InvalidTrustDomain`]. A SPIFFE ID with a path is
/// rejected without a cause. Otherwise [`source()`](StdError::source) returns
/// the [`spiffe::SpiffeIdError`] from parsing the entry.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TrustDomainEntryError {
    repr: TrustDomainEntryRepr,
}

#[derive(Debug, Clone)]
enum TrustDomainEntryRepr {
    SpiffeIdWithPath,
    Parse(spiffe::SpiffeIdError),
}

impl TrustDomainEntryError {
    pub(crate) const fn spiffe_id_with_path() -> Self {
        Self {
            repr: TrustDomainEntryRepr::SpiffeIdWithPath,
        }
    }

    pub(crate) const fn parse(error: spiffe::SpiffeIdError) -> Self {
        Self {
            repr: TrustDomainEntryRepr::Parse(error),
        }
    }
}

impl fmt::Display for TrustDomainEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.repr {
            TrustDomainEntryRepr::SpiffeIdWithPath => "SPIFFE ID contains a path",
            TrustDomainEntryRepr::Parse(_) => "not a trust domain name or pathless SPIFFE ID",
        })
    }
}

impl StdError for TrustDomainEntryError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.repr {
            TrustDomainEntryRepr::SpiffeIdWithPath => None,
            TrustDomainEntryRepr::Parse(error) => Some(error),
        }
    }
}

/// Why a SPIFFE ID in an authorizer configuration is invalid.
///
/// Carried by [`AuthorizerConfigError::InvalidSpiffeId`]. The `Display` text is
/// the conversion error's message, or why a valid SPIFFE ID is not accepted
/// there, such as an ID prefix without a path. It has no `source()`.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{reason}")]
#[non_exhaustive]
pub struct InvalidSpiffeIdError {
    reason: Cow<'static, str>,
}

impl InvalidSpiffeIdError {
    pub(crate) fn new(reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}
