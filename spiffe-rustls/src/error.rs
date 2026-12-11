use spiffe::SpiffeId;
use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

/// Result type used by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `spiffe-rustls`.
///
/// # Handshake errors
///
/// The verifiers report a failure to rustls as a `rustls::Error`. A failure of the
/// SPIFFE checks, or of this side, wraps this error in a `rustls::OtherError`. A
/// path validation failure does not: it is reported with the rustls certificate
/// error for it.
///
/// | Cause | `Error` variant | `rustls::Error` | Alert sent |
/// | --- | --- | --- | --- |
/// | The SPIFFE ID or X509-SVID leaf checks reject the peer's certificate | [`MissingSpiffeId`](Error::MissingSpiffeId), [`CertParse`](Error::CertParse), [`InvalidLeaf`](Error::InvalidLeaf) | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
/// | The peer's identity is not accepted | [`TrustDomainNotAllowed`](Error::TrustDomainNotAllowed), [`NoBundle`](Error::NoBundle), [`UnauthorizedSpiffeId`](Error::UnauthorizedSpiffeId) | `InvalidCertificate(CertificateError::Other(_))` | `certificate_unknown` |
/// | This side cannot verify the peer | [`SourceClosed`](Error::SourceClosed), [`PendingRevision`](Error::PendingRevision), [`MaterialUnavailable`](Error::MaterialUnavailable) and any other variant | `Other(_)` | `handshake_failure` |
/// | Path validation: a certificate is not correctly encoded | none | `InvalidCertificate(CertificateError::BadEncoding)` | `bad_certificate` |
/// | Path validation: a certificate is expired or not yet valid | none | `InvalidCertificate` with `Expired`, `ExpiredContext { .. }` or `NotValidYetContext { .. }` | `certificate_expired` |
/// | Path validation: no path to a bundle authority | none | `InvalidCertificate(CertificateError::UnknownIssuer)` | `unknown_ca` |
/// | Path validation: a bad signature or an unsupported signature algorithm | none | `InvalidCertificate` with `BadSignature` or an `UnsupportedSignatureAlgorithm` variant | `decrypt_error` |
/// | Path validation: an extended key usage does not allow the role | none | `InvalidCertificate` with `InvalidPurpose` or `InvalidPurposeContext { .. }` | `unsupported_certificate` |
/// | Path validation: any other failure, such as a path longer than a `pathLenConstraint` allows | none | `InvalidCertificate(CertificateError::Other(_))` with a `rustls-webpki` payload | `certificate_unknown` |
///
/// `CertificateError::Other` is the only certificate error that can carry this
/// error. The `rustls::Error` variant and the alert of the three rows that carry
/// this error are stable. The path validation rows show the current mapping with
/// `rustls` 0.23 and `rustls-webpki`. They are not covered by the stability policy
/// and can change with those crates. A certificate that fails more than one check
/// is reported by one of them; which one is not specified. To read why a peer was
/// rejected, downcast the payload. The example handles peer rejections only; a
/// failure on this side arrives as `rustls::Error::Other(_)`, whose payload
/// downcasts the same way.
///
/// ```
/// use rustls::{CertificateError, Error as TlsError};
///
/// /// Returns the `spiffe_rustls::Error` that rejected the peer, if any.
/// fn peer_rejection(handshake_error: &TlsError) -> Option<&spiffe_rustls::Error> {
///     let TlsError::InvalidCertificate(CertificateError::Other(other)) = handshake_error else {
///         return None;
///     };
///     other.0.downcast_ref::<spiffe_rustls::Error>()
/// }
///
/// fn log_rejection(handshake_error: &TlsError) {
///     if let Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id, error, .. }) =
///         peer_rejection(handshake_error)
///     {
///         eprintln!("{spiffe_id} rejected: {}", error.reason());
///     }
/// }
/// # use std::sync::Arc;
/// # let trust_domain = spiffe::TrustDomain::new("example.org").unwrap();
/// # let rejected = TlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(
/// #     Arc::new(spiffe_rustls::Error::TrustDomainNotAllowed(trust_domain)),
/// # )));
/// # assert!(matches!(
/// #     peer_rejection(&rejected),
/// #     Some(spiffe_rustls::Error::TrustDomainNotAllowed(_))
/// # ));
/// # log_rejection(&rejected);
/// # let not_ours = TlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(
/// #     Arc::new(std::io::Error::other("rustls-webpki error")),
/// # )));
/// # assert!(peer_rejection(&not_ours).is_none());
/// # let path = TlsError::InvalidCertificate(CertificateError::UnknownIssuer);
/// # assert!(peer_rejection(&path).is_none());
/// # let local = TlsError::Other(rustls::OtherError(Arc::new(spiffe_rustls::Error::SourceClosed)));
/// # assert!(peer_rejection(&local).is_none());
/// ```
///
/// A `CertificateError::Other` payload that is not an `Error`, such as a path
/// longer than a `pathLenConstraint` allows, is a `rustls-webpki` error whose type
/// follows the `rustls-webpki` version. It is not part of this crate's API.
///
/// A client whose own material is unavailable, for example while its source has
/// no SVID for it, fails before any verifier runs: it offers no signature schemes,
/// so the server rejects its `ClientHello` with
/// `rustls::Error::InvalidMessage(InvalidMessage::NoSignatureSchemes)`, and the
/// client gets `rustls::Error::AlertReceived(AlertDescription::DecodeError)`.
/// Neither carries this error. Read the cause from the [`TlsStatus`](crate::TlsStatus)
/// that `build_with_status` returns, with `status.current().error()`. This is the
/// current behavior with `rustls` 0.23; it is not covered by the stability policy.
///
/// With `spiffe-rustls-tokio`, the `rustls::Error` is the payload of its
/// `Error::Rustls`.
#[expect(
    clippy::error_impl_error,
    reason = "the crate's error type is `Error`, used as `spiffe_rustls::Error` like `rustls::Error`"
)]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The source or its TLS material watcher is closed or cancelled.
    #[error("x509 source or TLS material watcher is closed")]
    SourceClosed,

    /// The current TLS material has no bundle for the peer's trust domain.
    ///
    /// Either the `X509Source` has no bundle for it, or none of the bundle's
    /// authorities can ever anchor a path: each one fails to parse, is not a CA
    /// certificate, or has a `KeyUsage` without `keyCertSign`. A bundle whose
    /// authorities are only outside their validity period is kept, and its
    /// peers are rejected by path validation instead.
    ///
    /// This is also the error for peers of a trust domain whose bundle the source
    /// dropped (an SVID of that trust domain with an empty `bundle` in a Workload
    /// API response), whether or not another trust domain still has a bundle. The
    /// workload's own SVID is still presented.
    #[error(
        "x509 source has no bundle with an authority that can anchor a path for trust domain {0}"
    )]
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

    /// The authorizer rejected the SPIFFE ID from the peer's validated leaf
    /// certificate.
    ///
    /// The `Display` text includes the peer SPIFFE ID and the authorizer's
    /// reason. That text is what rustls reports for a rejected handshake, so the
    /// reason is part of it rather than a separate `source()`, which would print it
    /// twice in error chains. To handle the reason in code, match the variant and
    /// read its `error` field.
    #[error("peer SPIFFE ID {spiffe_id} is not authorized: {error}")]
    #[non_exhaustive]
    UnauthorizedSpiffeId {
        /// The SPIFFE ID from the peer's validated leaf certificate.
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

    /// An accepted source revision was published after the TLS material watcher
    /// stopped, so it was not converted. Old trust is blocked.
    #[error("source revision {source_revision} is pending (TLS applied {applied_revision})")]
    #[non_exhaustive]
    PendingRevision {
        /// Current authoritative revision.
        source_revision: u64,
        /// Latest converted revision.
        applied_revision: u64,
    },

    /// Current revision could not become usable TLS material; includes the conversion cause.
    #[error("TLS material blocked: {0}")]
    MaterialUnavailable(#[source] Arc<Self>),

    /// An internal failure of this crate, not caused by the peer or the
    /// configuration.
    ///
    /// Today the only cause is a verifier cache lock poisoned by a panic in
    /// another thread. The payload is opaque; its `Display` text is for logs and
    /// may change.
    #[error("internal: {0}")]
    Internal(InternalError),

    /// Tokio runtime is required but not available in the current context.
    #[error("tokio runtime is required but not available in the current context")]
    NoTokioRuntime,

    /// No bundle in the source has an authority that can anchor a path.
    ///
    /// Bundles whose authorities all fail to parse, are not CA certificates, or
    /// have a `KeyUsage` without `keyCertSign` are skipped and logged; this error
    /// means every bundle was skipped. The TLS material is then unavailable:
    /// `build()` fails, or, after a source update, every new handshake fails,
    /// including presenting this workload's own SVID.
    ///
    /// An empty bundle for the workload's own trust domain, which the source holds
    /// after dropping it, is not this error: the material still builds, each peer is rejected with
    /// [`Error::NoBundle`], and the SVID is still presented.
    #[error("no trust domain bundle has an authority that can anchor a path")]
    NoUsableRootStores,

    /// No rustls crypto provider is available for the configuration.
    ///
    /// A builder uses, in order, the provider passed to its `crypto_provider`
    /// method, the process default (`rustls::crypto::CryptoProvider::get_default`),
    /// then the provider of the single enabled `ring` or `aws-lc-rs` feature. This error
    /// means none of them is available because neither backend feature is enabled.
    /// With both enabled, the error is [`Error::AmbiguousCryptoProvider`].
    #[error(
        "no rustls crypto provider: pass one to the builder with `crypto_provider(...)`, \
         install a process default, or enable the `ring` or `aws-lc-rs` feature"
    )]
    NoCryptoProvider,

    /// Both the `ring` and `aws-lc-rs` features are enabled and nothing chose a
    /// provider.
    ///
    /// Feature unification usually causes this: another crate in the dependency
    /// graph enables the backend the application did not choose. `spiffe-rustls`
    /// does not pick one. Pass a provider with the builder's `crypto_provider`
    /// method, or install a process default with
    /// `rustls::crypto::CryptoProvider::install_default` at startup.
    #[error(
        "both the `ring` and `aws-lc-rs` crypto backends are compiled in, usually through \
         feature unification, and no provider was chosen: pass one with \
         `crypto_provider(...)` or call `CryptoProvider::install_default()` at startup"
    )]
    AmbiguousCryptoProvider,

    /// rustls cannot build a configuration with the chosen crypto provider.
    ///
    /// For example, the provider has no cipher suite for the default protocol
    /// versions or no key exchange group. The `Display` text includes the payload
    /// and its cause, as for [`Error::CertifiedKey`].
    #[error("unusable rustls crypto provider: {}", WithCause(.0))]
    CryptoProvider(CryptoProviderError),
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
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizerConfigError {
    /// A SPIFFE ID in the configuration is invalid.
    ///
    /// The `Display` text includes the payload and its cause; the payload is not
    /// chained as `source()`.
    #[error("invalid SPIFFE ID: {}", WithCause(.0))]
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

/// Why SVID material could not become a rustls `CertifiedKey`.
///
/// Carried by [`Error::CertifiedKey`]. [`source()`](StdError::source) returns
/// the `rustls::Error` with which rustls rejected the certificate chain or
/// private key, for example because the key does not match the leaf certificate
/// or the crypto provider cannot load it. The text never contains key material.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertifiedKeyError {
    source: rustls::Error,
}

impl CertifiedKeyError {
    pub(crate) const fn rustls(error: rustls::Error) -> Self {
        Self { source: error }
    }
}

impl fmt::Display for CertifiedKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rustls rejected the certificate chain or private key")
    }
}

impl StdError for CertifiedKeyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
    }
}

/// Why rustls cannot build a configuration with the chosen crypto provider.
///
/// Carried by [`Error::CryptoProvider`]. [`source()`](StdError::source) returns
/// the `rustls::Error` with which rustls rejected the provider.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CryptoProviderError {
    source: rustls::Error,
}

impl CryptoProviderError {
    pub(crate) const fn rustls(error: rustls::Error) -> Self {
        Self { source: error }
    }
}

impl fmt::Display for CryptoProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rustls rejected the crypto provider")
    }
}

impl StdError for CryptoProviderError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
    }
}

/// An internal failure of `spiffe-rustls`.
///
/// Carried by [`Error::Internal`]. The `Display` text says what failed, for
/// example which lock a panic in another thread poisoned, and may change. There
/// is no [`source()`](StdError::source).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct InternalError {
    lock: &'static str,
}

impl InternalError {
    /// A lock poisoned by a panic in a thread that held it. `lock` names the lock.
    pub(crate) const fn lock_poisoned(lock: &'static str) -> Self {
        Self { lock }
    }
}

impl fmt::Display for InternalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} mutex poisoned", self.lock)
    }
}

impl StdError for InternalError {}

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
/// Carried by [`Error::InvalidLeaf`]. Use [`Self::kind`] to tell the violated
/// constraint apart in code; the `Display` text describes it for logs and may
/// change. When the certificate or one of its extensions cannot be parsed,
/// [`source()`](StdError::source) returns the parser error.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct InvalidLeafError {
    repr: InvalidLeafRepr,
}

/// The X509-SVID leaf constraint a peer certificate violates.
///
/// Returned by [`InvalidLeafError::kind`]. The checks run in an unspecified
/// order and the first failure is reported, so a certificate may violate more
/// than the reported constraint.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum InvalidLeafErrorKind {
    /// The certificate, or one of the extensions checked here, cannot be
    /// parsed, or such an extension appears more than once.
    BadEncoding,
    /// The certificate has no basic constraints extension.
    MissingBasicConstraints,
    /// The basic constraints extension sets `cA=true`.
    CaUsedAsEndEntity,
    /// The certificate has no key usage extension.
    MissingKeyUsage,
    /// The key usage extension sets `keyCertSign`.
    KeyCertSign,
    /// The key usage extension sets `cRLSign`.
    CrlSign,
    /// The key usage extension does not set `digitalSignature`.
    MissingDigitalSignature,
    /// The SPIFFE ID has no path component.
    PathlessSpiffeId,
}

#[derive(Debug, Clone)]
enum InvalidLeafRepr {
    Violation(InvalidLeafErrorKind),
    Parse(x509_parser::error::X509Error),
}

impl InvalidLeafError {
    pub(crate) const fn violation(kind: InvalidLeafErrorKind) -> Self {
        Self {
            repr: InvalidLeafRepr::Violation(kind),
        }
    }

    pub(crate) const fn parse(error: x509_parser::error::X509Error) -> Self {
        Self {
            repr: InvalidLeafRepr::Parse(error),
        }
    }

    /// Returns the violated constraint.
    pub const fn kind(&self) -> InvalidLeafErrorKind {
        match self.repr {
            InvalidLeafRepr::Violation(kind) => kind,
            InvalidLeafRepr::Parse(_) => InvalidLeafErrorKind::BadEncoding,
        }
    }
}

impl fmt::Display for InvalidLeafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind() {
            InvalidLeafErrorKind::BadEncoding => {
                "the certificate or one of its extensions cannot be parsed"
            }
            InvalidLeafErrorKind::MissingBasicConstraints => {
                "basic constraints extension is missing"
            }
            InvalidLeafErrorKind::CaUsedAsEndEntity => {
                "basic constraints CA is set to true (signing certificate)"
            }
            InvalidLeafErrorKind::MissingKeyUsage => "key usage extension is missing",
            InvalidLeafErrorKind::KeyCertSign => "keyCertSign key usage is set",
            InvalidLeafErrorKind::CrlSign => "cRLSign key usage is set",
            InvalidLeafErrorKind::MissingDigitalSignature => {
                "digitalSignature key usage is not set"
            }
            InvalidLeafErrorKind::PathlessSpiffeId => {
                "leaf SPIFFE ID must have a non-root path component"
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
/// returns the `rustls::server::VerifierBuilderError` with which rustls
/// rejected the verifier configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerifierBuilderError {
    source: rustls::server::VerifierBuilderError,
}

impl VerifierBuilderError {
    pub(crate) const fn rustls(error: rustls::server::VerifierBuilderError) -> Self {
        Self { source: error }
    }
}

impl fmt::Display for VerifierBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rustls cannot build the verifier")
    }
}

impl StdError for VerifierBuilderError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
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
/// Carried by [`AuthorizerConfigError::InvalidSpiffeId`]. When the input could
/// not be converted to a [`SpiffeId`], [`source()`](StdError::source) returns the
/// conversion error, such as a [`spiffe::SpiffeIdError`]. When a valid SPIFFE ID
/// is not accepted there, such as an ID prefix without a path, the `Display`
/// text says why and there is no source.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct InvalidSpiffeIdError {
    repr: InvalidSpiffeIdRepr,
}

#[derive(Debug, Clone)]
enum InvalidSpiffeIdRepr {
    Conversion(Arc<dyn StdError + Send + Sync>),
    Rejected(&'static str),
}

impl InvalidSpiffeIdError {
    pub(crate) fn conversion(error: impl StdError + Send + Sync + 'static) -> Self {
        Self {
            repr: InvalidSpiffeIdRepr::Conversion(Arc::new(error)),
        }
    }

    pub(crate) const fn rejected(reason: &'static str) -> Self {
        Self {
            repr: InvalidSpiffeIdRepr::Rejected(reason),
        }
    }
}

impl fmt::Display for InvalidSpiffeIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.repr {
            InvalidSpiffeIdRepr::Conversion(_) => "conversion failed",
            InvalidSpiffeIdRepr::Rejected(reason) => reason,
        })
    }
}

// The conversion error is held behind an `Arc` and only read through
// `Display` and `source()`, so a panic cannot leave it observably broken. This
// keeps `InvalidSpiffeIdError` and `AuthorizerConfigError` unwind safe, as they
// were in 0.11, the same way `anyhow::Error` does.
impl std::panic::UnwindSafe for InvalidSpiffeIdError {}
impl std::panic::RefUnwindSafe for InvalidSpiffeIdError {}

impl StdError for InvalidSpiffeIdError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.repr {
            InvalidSpiffeIdRepr::Conversion(error) => Some(error.as_ref()),
            InvalidSpiffeIdRepr::Rejected(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{RefUnwindSafe, UnwindSafe};

    fn assert_payload<T: StdError + Clone + Send + Sync + 'static>() {}
    fn assert_unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}

    #[test]
    fn error_payloads_keep_their_auto_traits() {
        assert_payload::<AuthorizationError>();
        assert_payload::<AuthorizerConfigError>();
        assert_payload::<TrustDomainPolicyError>();
        assert_payload::<CertifiedKeyError>();
        assert_payload::<CertParseError>();
        assert_payload::<InvalidLeafError>();
        assert_payload::<InternalError>();
        assert_payload::<InvalidSpiffeIdError>();
        assert_payload::<TrustDomainEntryError>();
        assert_payload::<VerifierBuilderError>();

        // Unwind safe in 0.11; keep it. `CertifiedKeyError` and
        // `VerifierBuilderError` hold a `rustls::Error`, which is not.
        assert_unwind_safe::<AuthorizerConfigError>();
        assert_unwind_safe::<TrustDomainPolicyError>();
        assert_unwind_safe::<AuthorizationError>();
        assert_unwind_safe::<CertParseError>();
        assert_unwind_safe::<InvalidLeafError>();
        assert_unwind_safe::<InternalError>();
        assert_unwind_safe::<InvalidSpiffeIdError>();
        assert_unwind_safe::<TrustDomainEntryError>();
    }

    #[test]
    fn internal_error_is_opaque_and_names_the_poisoned_lock() {
        let error = Error::Internal(InternalError::lock_poisoned("server verifier cache"));
        assert_eq!(
            error.to_string(),
            "internal: server verifier cache mutex poisoned"
        );
        let Error::Internal(payload) = &error else {
            panic!("expected Error::Internal, got {error:?}");
        };
        assert!(payload.source().is_none());
        assert!(error.source().is_none());
    }
}
