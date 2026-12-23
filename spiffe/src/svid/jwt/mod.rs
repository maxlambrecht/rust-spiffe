#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!("`JwtSvid::parse_and_validate`", "struct.JwtSvid.html#method.parse_and_validate")
)]
#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!("`JwtSvid::parse_and_validate_with_verifier`", "struct.JwtSvid.html#method.parse_and_validate_with_verifier")
)]
#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!("`JwtSignatureVerifier`", "svid/jwt/trait.JwtSignatureVerifier.html")
)]
//! JWT SVID types.
//!
//! [`JwtSvid::parse_insecure`] and [`JwtSvid::from_workload_api_token`] parse
//! tokens for structured access. For token authentication, use the trusted
//! Workload API endpoint's validation RPC or enable the `jwt-verify` feature
//! for offline verification: [`JwtSvid::parse_and_validate`] with a compiled-in
//! backend (`jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs`), or
//! [`JwtSvid::parse_and_validate_with_verifier`] with a caller-supplied
//! [`JwtSignatureVerifier`].
//!
//! These authenticate a token; they don't authorize the caller. The example of
//! [`JwtSvid::parse_and_validate`] does both.
//!
//! ## Verification modes
//!
//! | | Parse only | Agent validation | Local validation |
//! | --- | --- | --- | --- |
//! | Entry point | [`JwtSvid::parse_insecure`], [`JwtSvid::from_workload_api_token`], the Workload API fetches | `WorkloadApiClient::validate_jwt_token` | `JwtSvid::parse_and_validate` |
//! | Authentication | None: structure only | The Workload API endpoint verifies the signature; the client parses the submitted token and checks its audience, validity times and subject | Signature, expected audience and validity times, against a trusted JWT bundle |
//! | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` | Parsed | Parsed after the agent accepts the token | Verified by both backend features |
//! | `ES512` | Parsed | Parsed after the agent accepts the token | Rejected by both backend features |
//! | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and every other algorithm name | Rejected | Rejected by the local parser | Rejected |
//! | `kid` | Required string | Required by the local parser | Required, and used to select the key |
//! | `exp` | Required integer Unix seconds in the parser's date range | The same, for the submitted token | The same, and enforced |
//!
//! The current JWT-SVID profile lists ES512 and the ML-DSA algorithms and makes `kid`
//! optional, and JWT `NumericDate` permits fractional seconds. The table describes this
//! crate's limits, so an agent can accept a token that the client then rejects. See
//! [JWT-SVID §§2–3] and [RFC 7519 §2].
//!
//! [JWT-SVID §§2–3]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/JWT-SVID.md#2-jose-header
//! [RFC 7519 §2]: https://www.rfc-editor.org/rfc/rfc7519.html#section-2
//!
//! ## Input-size limits
//!
//! The local parser applies these limits to every token it parses: the
//! parse-only APIs, the typed Workload API fetches and offline verification.
//! The compact token may contain at most 176,130 bytes, including both
//! separators. Its unpadded base64url signature segment may contain at most
//! 1,366 bytes, enough for an 8,192-bit RSA signature. Both limits are checked
//! before decoding the header or claims, copying the token, or looking up a
//! verification bundle. The header and claims each retain their 64 KiB decoded
//! limit and 87,381-byte encoded precheck.
//!
//! `WorkloadApiClient::validate_jwt_token` applies the encoded limits before it
//! sends the token to the agent, and parses the token locally only after the
//! agent accepts it.
//!
//! ## `kid` compatibility constraint
//!
//! Although the JWT-SVID specification makes the `kid` header optional, this
//! implementation deliberately requires it. Key selection and the public
//! [`JwtSvid::key_id`] API are `kid`-based; rejecting tokens without one is a
//! fail-closed policy that matches SPIRE-issued JWT-SVIDs and existing ecosystem
//! behavior. JWT-SVIDs from non-SPIRE issuers that omit `kid` are therefore
//! rejected, even if they otherwise satisfy the JWT-SVID profile.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::SystemTime;

use serde::{de, Deserialize, Deserializer};
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::Zeroize;

use crate::spiffe_id::{SpiffeId, SpiffeIdError, TrustDomain};
#[cfg(feature = "jwt-verify")]
use crate::JsonError;

#[cfg(feature = "jwt-verify")]
use crate::bundle::jwt::{JwtAuthority, JwtBundle};
#[cfg(feature = "jwt-verify")]
use crate::bundle::BundleSource;

#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
use jsonwebtoken::DecodingKey;

#[cfg(feature = "jwt-verify")]
mod authority;

mod claims;

use claims::ClaimSet;
pub use claims::JwtClaimError;

#[cfg(feature = "jwt-verify")]
mod verification;

#[cfg(any(
    feature = "jwt-verify",
    feature = "workload-api-x509",
    feature = "workload-api-jwt"
))]
mod temporal;

#[cfg(feature = "jwt-verify")]
mod verifier;

#[cfg(feature = "jwt-verify")]
pub use verifier::{JwtSignatureError, JwtSignatureErrorKind, JwtSignatureVerifier};

/// The kind of failure encountered during offline JWT verification.
///
/// Verification reports the first failure encountered. A token may have other
/// problems, and the order of validation checks is unspecified.
#[cfg(feature = "jwt-verify")]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum JwtVerificationErrorKind {
    /// The token has expired.
    Expired,
    /// The token's not-before time has not been reached.
    NotYetValid,
    /// The token audience does not match the expected audience.
    ///
    /// Deprecated: offline verification no longer returns this kind. Both
    /// entry points report a wrong audience as
    /// [`JwtSvidError::InvalidAudience`],
    /// like `WorkloadApiClient::validate_jwt_token`. The variant stays for
    /// this release so existing matches keep compiling.
    #[deprecated(
        since = "0.20.0",
        note = "offline verification returns JwtSvidError::InvalidAudience instead"
    )]
    AudienceMismatch,
    /// The signature does not verify with the selected authority.
    InvalidSignature,
    /// Another verification failure, including malformed signatures or
    /// unusable authority keys. The error source provides diagnostic details.
    Other,
}

/// An error encountered during offline JWT verification.
///
/// Use [`Self::kind`] to classify the failure. `Display` describes the failure
/// by kind only and never includes text derived from the token. When a
/// verification backend reported the failure, the backend's own error is kept
/// as the [`source`](std::error::Error::source) so callers can inspect it; its
/// type is not part of this crate's public API and may change between
/// releases.
#[cfg(feature = "jwt-verify")]
pub struct JwtVerificationError {
    kind: JwtVerificationErrorKind,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

#[cfg(feature = "jwt-verify")]
impl JwtVerificationError {
    fn from_kind(kind: JwtVerificationErrorKind) -> Self {
        Self { kind, source: None }
    }

    fn with_source(
        kind: JwtVerificationErrorKind,
        source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            kind,
            source: Some(source.into()),
        }
    }

    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    fn from_jsonwebtoken(source: jsonwebtoken::errors::Error) -> Self {
        use jsonwebtoken::errors::ErrorKind;

        // Claims validation is this crate's own, so the backend only reports
        // key and signature failures here.
        let kind = match source.kind() {
            ErrorKind::InvalidSignature => JwtVerificationErrorKind::InvalidSignature,
            _ => JwtVerificationErrorKind::Other,
        };
        Self::with_source(kind, source)
    }

    /// Returns the kind of verification failure.
    pub const fn kind(&self) -> JwtVerificationErrorKind {
        self.kind
    }
}

#[cfg(feature = "jwt-verify")]
impl fmt::Display for JwtVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `AudienceMismatch` is deprecated but still reachable on this
        // release's `Display`; it will drop out with the variant.
        #[expect(deprecated, reason = "the variant stays printable this release")]
        let what = match self.kind {
            JwtVerificationErrorKind::Expired => "token expired",
            JwtVerificationErrorKind::NotYetValid => "token not yet valid",
            JwtVerificationErrorKind::AudienceMismatch => "audience mismatch",
            JwtVerificationErrorKind::InvalidSignature => "invalid signature",
            JwtVerificationErrorKind::Other => "verification failed",
        };
        f.write_str(what)
    }
}

#[cfg(feature = "jwt-verify")]
impl std::error::Error for JwtVerificationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| {
            // Drop the auto-trait bounds; plain coercion, no cast.
            let source: &(dyn std::error::Error + 'static) = source.as_ref();
            source
        })
    }
}

// Written by hand so the backend's error text stays out of `Debug` output. The
// backend error, when there is one, remains available through `source`.
#[cfg(feature = "jwt-verify")]
impl fmt::Debug for JwtVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("JwtVerificationError")
            .field(&self.kind)
            .finish()
    }
}

/// The kind of JSON error in a JWT-SVID's header or claims.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum JwtSvidJsonErrorKind {
    /// The input is not syntactically valid JSON.
    Syntax,
    /// The input is valid JSON, but a field is missing, unknown, duplicated or
    /// has the wrong type or value.
    Data,
    /// The input ends before a complete JSON value.
    Eof,
}

/// An error decoding the JSON header or claims of a JWT-SVID.
///
/// The JSON comes from the token, which is untrusted until its signature
/// verifies. This error keeps only the kind of failure and where it occurred in
/// the decoded header or claims: `Display` and `Debug` contain no text from the
/// token, and [`std::error::Error::source`] returns `None`. To see the cause,
/// decode the token and look at [`Self::line`] and [`Self::column`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct JwtSvidJsonError {
    kind: JwtSvidJsonErrorKind,
    line: usize,
    column: usize,
}

impl JwtSvidJsonError {
    // Takes the error by reference so its message, which quotes the token,
    // cannot be kept.
    fn new(error: &serde_json::Error) -> Self {
        use serde_json::error::Category;

        let kind = match error.classify() {
            Category::Data => JwtSvidJsonErrorKind::Data,
            Category::Eof => JwtSvidJsonErrorKind::Eof,
            // Decoding from memory cannot fail with `Io`.
            Category::Syntax | Category::Io => JwtSvidJsonErrorKind::Syntax,
        };
        Self {
            kind,
            line: error.line(),
            column: error.column(),
        }
    }

    /// Returns the kind of JSON error.
    pub const fn kind(&self) -> JwtSvidJsonErrorKind {
        self.kind
    }

    /// Returns the 1-based line of the decoded JSON where the error occurred.
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Returns the 1-based column of the decoded JSON where the error occurred.
    pub const fn column(&self) -> usize {
        self.column
    }
}

impl fmt::Display for JwtSvidJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            JwtSvidJsonErrorKind::Syntax => "invalid JSON syntax",
            JwtSvidJsonErrorKind::Data => "unexpected JSON field, type or value",
            JwtSvidJsonErrorKind::Eof => "unexpected end of JSON input",
        };
        write!(f, "{what} at line {} column {}", self.line, self.column)
    }
}

impl std::error::Error for JwtSvidJsonError {}

/// Algorithms supported for JWT-SVIDs according to the SPIFFE JWT-SVID profile.
///
/// Represents the subset of JWT signature algorithms compliant with the SPIFFE JWT-SVID specification.
///
/// ES512 (P-521) JWT-SVIDs can be parsed, but cannot currently be verified:
/// the shared authority policy rejects P-521 keys, so every verification path
/// returns [`JwtSvidError::BackendUnsupportedAlgorithm`] for ES512 tokens.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum JwtAlg {
    /// RSASSA-PKCS1-v1_5 using SHA-256
    RS256,
    /// RSASSA-PKCS1-v1_5 using SHA-384
    RS384,
    /// RSASSA-PKCS1-v1_5 using SHA-512
    RS512,
    /// ECDSA using P-256 and SHA-256
    ES256,
    /// ECDSA using P-384 and SHA-384
    ES384,
    /// ECDSA using P-521 and SHA-512
    ES512,
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256
    PS256,
    /// RSASSA-PSS using SHA-384 and MGF1 with SHA-384
    PS384,
    /// RSASSA-PSS using SHA-512 and MGF1 with SHA-512
    PS512,
}

impl JwtAlg {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RS256" => Self::RS256,
            "RS384" => Self::RS384,
            "RS512" => Self::RS512,
            "ES256" => Self::ES256,
            "ES384" => Self::ES384,
            "ES512" => Self::ES512,
            "PS256" => Self::PS256,
            "PS384" => Self::PS384,
            "PS512" => Self::PS512,
            _ => return None,
        })
    }

    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    const fn to_jsonwebtoken(self) -> Option<jsonwebtoken::Algorithm> {
        match self {
            Self::RS256 => Some(jsonwebtoken::Algorithm::RS256),
            Self::RS384 => Some(jsonwebtoken::Algorithm::RS384),
            Self::RS512 => Some(jsonwebtoken::Algorithm::RS512),
            Self::ES256 => Some(jsonwebtoken::Algorithm::ES256),
            Self::ES384 => Some(jsonwebtoken::Algorithm::ES384),
            // Rejected earlier by the shared authority policy; see `JwtAlg`.
            Self::ES512 => None,
            Self::PS256 => Some(jsonwebtoken::Algorithm::PS256),
            Self::PS384 => Some(jsonwebtoken::Algorithm::PS384),
            Self::PS512 => Some(jsonwebtoken::Algorithm::PS512),
        }
    }
}

/// Represents a SPIFFE JWT-SVID.
///
/// The serialized token is zeroized on drop and omitted from `Debug` output
/// (only the token length is shown).
///
/// See the [module documentation](self) for parsing and verification options.
///
/// `JwtSvid` does not implement [`FromStr`](std::str::FromStr), so `str::parse` cannot produce
/// one. Name the trust decision instead: [`JwtSvid::parse_insecure`] for a
/// token from a trusted source, or `JwtSvid::parse_and_validate` to verify it.
///
/// ```compile_fail,E0277
/// let svid: spiffe::JwtSvid = "a.b.c".parse().unwrap();
/// ```
///
/// ## Invariants
///
/// - `spiffe_id` and `claims.sub` always represent the same SPIFFE ID
///   (the `sub` claim is validated to be a valid `SpiffeId` during parsing)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtSvid {
    spiffe_id: SpiffeId,
    hint: Option<Arc<str>>,
    expiry: OffsetDateTime,
    claims: Claims,
    kid: String,
    token: Token,
    alg: JwtAlg,
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize)]
struct Header {
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    alg: String,
}

/// Errors that can arise parsing a [`JwtSvid`] from a JWT token or validating
/// the token signature or audience.
#[derive(Error)]
#[non_exhaustive]
pub enum JwtSvidError {
    /// The 'sub' claim is not a valid SPIFFE ID.
    #[error("invalid spiffe_id in token 'sub' claim")]
    InvalidSubject(#[from] SpiffeIdError),

    /// The header 'kid' is not present.
    #[error("token header 'kid' not found")]
    MissingKeyId,

    /// The header 'typ' contains a value other than 'JWT' or 'JOSE'.
    #[error("token header 'typ' should be 'JWT' or 'JOSE'")]
    InvalidTyp,

    /// Invalid 'exp' claim value, or one that `SystemTime` cannot represent on
    /// this platform.
    #[error("invalid token expiration ('exp') claim")]
    InvalidExpiration,

    /// The token algorithm is not supported by this crate.
    #[error("algorithm in 'alg' header is not supported")]
    UnsupportedAlgorithm,

    /// The token algorithm is valid for JWT-SVID but unsupported by the
    /// configured offline verification backend.
    #[error("algorithm in 'alg' header is unsupported by offline verification backend: {0:?}")]
    BackendUnsupportedAlgorithm(JwtAlg),

    /// The token does not have 3 dot-separated parts or exceeds the compact
    /// token or signature-segment size limit.
    #[error("malformed jwt token: expected 3 dot-separated parts within size limits")]
    InvalidJwtFormat,

    /// Invalid base64url encoding in JWT header/claims.
    #[error("malformed jwt token: invalid base64url encoding")]
    InvalidBase64,

    /// Invalid JSON in JWT header or claims.
    ///
    /// The error holds no text from the token. See [`JwtSvidJsonError`].
    #[error("malformed jwt token: invalid json")]
    InvalidJson(#[source] JwtSvidJsonError),

    /// The offline JOSE header contains unsupported fields or invalid field types.
    ///
    /// The error holds no text from the token. See [`JwtSvidJsonError`].
    #[cfg(feature = "jwt-verify")]
    #[error("invalid JWT-SVID JOSE header")]
    InvalidJoseHeader(#[source] JwtSvidJsonError),

    /// A present `nbf` is not a supported `NumericDate`.
    ///
    /// Returned by offline verification and by the Workload API client's
    /// `validate_jwt_token`.
    #[error("invalid token not-before ('nbf') claim")]
    InvalidNotBefore,

    /// The verification clock is before the Unix epoch or outside the supported range.
    ///
    /// Returned by offline verification and by the expiry check of the Workload
    /// API client's `validate_jwt_token`.
    #[error("JWT verification clock is outside the supported range")]
    InvalidVerificationTime,

    /// The token's `exp` is at or before the current time.
    ///
    /// Returned by the Workload API client's `validate_jwt_token` when the agent
    /// accepts a token that has expired by the local clock. Offline verification
    /// reports expiry as `InvalidToken` with the kind
    /// `JwtVerificationErrorKind::Expired`.
    #[error("token has expired")]
    Expired,

    /// The token's `nbf` is after the current time.
    ///
    /// Returned by the Workload API client's `validate_jwt_token` when the agent
    /// accepts a token that is not yet valid by the local clock. Offline
    /// verification reports it as `InvalidToken` with the kind
    /// `JwtVerificationErrorKind::NotYetValid`.
    #[error("token is not yet valid")]
    NotYetValid,

    /// Cannot find a JWT bundle for the trust domain, to validate the token signature.
    ///
    /// Also returned when the bundle source answers with a bundle labeled for another
    /// trust domain.
    #[error("cannot find JWT bundle for trust domain: {0}")]
    BundleNotFound(TrustDomain),

    /// Cannot find the JWT authority with `key_id`, to validate the token signature.
    ///
    /// The key ID comes from the token's unverified header, so it is untrusted
    /// input. `Display` and `Debug` omit it.
    #[error("cannot find JWT authority for the token's key ID")]
    AuthorityNotFound(String),

    /// The token doesn't have the expected audience.
    #[error("expected audience in {expected:?} (audience={actual:?})")]
    #[non_exhaustive]
    InvalidAudience {
        /// Audiences the caller accepts; the token must name at least one.
        expected: Vec<String>,
        /// Audiences the token names (its `aud` claim).
        actual: Vec<String>,
    },

    /// Error returned by the bundle source while fetching the bundle.
    #[error("bundle source error")]
    BundleSourceError(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),

    /// Offline verification has no signature backend: no built-in backend
    /// feature is enabled.
    ///
    /// Pass a `JwtSignatureVerifier` to `parse_and_validate_with_verifier`, or
    /// enable `jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs`.
    #[cfg(feature = "jwt-verify")]
    #[error("jwt offline verification has no signature backend (enable jwt-verify-rust-crypto or jwt-verify-aws-lc-rs, or verify with a JwtSignatureVerifier)")]
    NoCryptoProvider,

    /// Offline verification cannot run because its JWT library has more than
    /// one crypto backend enabled and none selected.
    ///
    /// Both `jwt-verify-rust-crypto` and `jwt-verify-aws-lc-rs` are compiled
    /// in, either directly or through another crate in the build, and no
    /// `jsonwebtoken` process default is installed. Every verification call
    /// through `parse_and_validate` then returns this error, whatever the
    /// token. Enable only one backend feature, or verify through
    /// `parse_and_validate_with_verifier` with a caller-supplied verifier.
    /// Find the crate enabling the other backend with
    /// `cargo tree -e features -i jsonwebtoken`.
    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    #[error(
        "jwt offline verification backend is ambiguous: both crypto backends of the JWT \
         library are compiled in and none selected"
    )]
    AmbiguousCryptoProvider,

    /// The authority JWK JSON could not be parsed.
    #[cfg(feature = "jwt-verify")]
    #[error("cannot parse authority JWK JSON: {0}")]
    InvalidAuthorityJwk(#[source] JsonError),

    /// A required JWK field is absent, incorrectly typed, unsupported, or inconsistent.
    #[cfg(feature = "jwt-verify")]
    #[error("invalid authority JWK metadata: {0}")]
    InvalidAuthorityMetadata(&'static str),

    /// The selected authority explicitly restricts verification to another algorithm.
    #[cfg(feature = "jwt-verify")]
    #[error("authority JWK algorithm {authority:?} does not match token algorithm {token:?}")]
    #[non_exhaustive]
    AuthorityAlgorithmMismatch {
        /// Algorithm declared by the trusted authority.
        authority: JwtAlg,
        /// Algorithm requested by the token.
        token: JwtAlg,
    },

    /// The explicit JWK purpose does not authorize JWT signature verification.
    #[cfg(feature = "jwt-verify")]
    #[error("authority JWK purpose does not authorize JWT verification")]
    UnsupportedAuthorityPurpose,

    /// The explicit JWK operations do not include verification permission.
    #[cfg(feature = "jwt-verify")]
    #[error("authority JWK key_ops does not permit verification")]
    AuthorityVerificationNotPermitted,

    /// The declared EC curve does not match the token's verification algorithm.
    #[cfg(feature = "jwt-verify")]
    #[error("authority JWK curve does not match token algorithm {0:?}")]
    AuthorityCurveMismatch(JwtAlg),

    /// A public component has invalid encoding or shape; no component bytes are included.
    #[cfg(feature = "jwt-verify")]
    #[error("invalid authority JWK public component: {0}")]
    InvalidAuthorityKeyComponent(&'static str),

    /// An RSA component contains unnecessary leading zero octets.
    #[cfg(feature = "jwt-verify")]
    #[error("noncanonical authority RSA component: {0}")]
    NonCanonicalRsaComponent(&'static str),

    /// The significant RSA modulus size is below the 2048-bit minimum.
    #[cfg(feature = "jwt-verify")]
    #[error("authority RSA modulus is too weak: {0} bits (minimum 2048)")]
    WeakRsaAuthority(usize),

    /// Offline JWT verification failed.
    #[cfg(feature = "jwt-verify")]
    #[error("cannot decode token")]
    InvalidToken(#[source] JwtVerificationError),
}

// Written by hand so that `AuthorityNotFound` can omit the token's key ID. Every
// other variant is formatted as `#[derive(Debug)]` would format it.
impl fmt::Debug for JwtSvidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubject(inner) => f.debug_tuple("InvalidSubject").field(inner).finish(),
            Self::MissingKeyId => f.write_str("MissingKeyId"),
            Self::InvalidTyp => f.write_str("InvalidTyp"),
            Self::InvalidExpiration => f.write_str("InvalidExpiration"),
            Self::UnsupportedAlgorithm => f.write_str("UnsupportedAlgorithm"),
            Self::BackendUnsupportedAlgorithm(alg) => f
                .debug_tuple("BackendUnsupportedAlgorithm")
                .field(alg)
                .finish(),
            Self::InvalidJwtFormat => f.write_str("InvalidJwtFormat"),
            Self::InvalidBase64 => f.write_str("InvalidBase64"),
            Self::InvalidJson(inner) => f.debug_tuple("InvalidJson").field(inner).finish(),
            #[cfg(feature = "jwt-verify")]
            Self::InvalidJoseHeader(inner) => {
                f.debug_tuple("InvalidJoseHeader").field(inner).finish()
            }
            Self::InvalidNotBefore => f.write_str("InvalidNotBefore"),
            Self::InvalidVerificationTime => f.write_str("InvalidVerificationTime"),
            Self::Expired => f.write_str("Expired"),
            Self::NotYetValid => f.write_str("NotYetValid"),
            Self::BundleNotFound(td) => f.debug_tuple("BundleNotFound").field(td).finish(),
            // The key ID comes from the unverified token header.
            Self::AuthorityNotFound(_) => f
                .debug_tuple("AuthorityNotFound")
                .field(&format_args!("<redacted>"))
                .finish(),
            Self::InvalidAudience { expected, actual } => f
                .debug_struct("InvalidAudience")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::BundleSourceError(inner) => {
                f.debug_tuple("BundleSourceError").field(inner).finish()
            }
            #[cfg(feature = "jwt-verify")]
            Self::NoCryptoProvider => f.write_str("NoCryptoProvider"),
            #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
            Self::AmbiguousCryptoProvider => f.write_str("AmbiguousCryptoProvider"),
            #[cfg(feature = "jwt-verify")]
            Self::InvalidAuthorityJwk(inner) => {
                f.debug_tuple("InvalidAuthorityJwk").field(inner).finish()
            }
            #[cfg(feature = "jwt-verify")]
            Self::InvalidAuthorityMetadata(field) => f
                .debug_tuple("InvalidAuthorityMetadata")
                .field(field)
                .finish(),
            #[cfg(feature = "jwt-verify")]
            Self::AuthorityAlgorithmMismatch { authority, token } => f
                .debug_struct("AuthorityAlgorithmMismatch")
                .field("authority", authority)
                .field("token", token)
                .finish(),
            #[cfg(feature = "jwt-verify")]
            Self::UnsupportedAuthorityPurpose => f.write_str("UnsupportedAuthorityPurpose"),
            #[cfg(feature = "jwt-verify")]
            Self::AuthorityVerificationNotPermitted => {
                f.write_str("AuthorityVerificationNotPermitted")
            }
            #[cfg(feature = "jwt-verify")]
            Self::AuthorityCurveMismatch(alg) => {
                f.debug_tuple("AuthorityCurveMismatch").field(alg).finish()
            }
            #[cfg(feature = "jwt-verify")]
            Self::InvalidAuthorityKeyComponent(component) => f
                .debug_tuple("InvalidAuthorityKeyComponent")
                .field(component)
                .finish(),
            #[cfg(feature = "jwt-verify")]
            Self::NonCanonicalRsaComponent(component) => f
                .debug_tuple("NonCanonicalRsaComponent")
                .field(component)
                .finish(),
            #[cfg(feature = "jwt-verify")]
            Self::WeakRsaAuthority(bits) => f.debug_tuple("WeakRsaAuthority").field(bits).finish(),
            #[cfg(feature = "jwt-verify")]
            Self::InvalidToken(inner) => f.debug_tuple("InvalidToken").field(inner).finish(),
        }
    }
}

impl From<std::convert::Infallible> for JwtSvidError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

#[derive(Clone, Eq, PartialEq, Zeroize)]
#[zeroize(drop)]
struct Token {
    inner: String,
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("len", &self.inner.len())
            .finish()
    }
}

impl From<&str> for Token {
    fn from(token: &str) -> Self {
        Self {
            inner: token.to_owned(),
        }
    }
}

impl AsRef<str> for Token {
    fn as_ref(&self) -> &str {
        self.inner.as_ref()
    }
}

/// The claims of a JWT-SVID: typed access to the required `sub`, `aud` and `exp`
/// claims, to the registered `nbf`, `iat`, `iss` and `jti` claims, and read-only
/// access to every other claim as a [`serde_json::Value`].
///
/// ## Trust
///
/// The claims are only as trustworthy as the token they came from. Trust them
/// after `JwtSvid::parse_and_validate` or the Workload API's
/// `validate_jwt_token` succeeds, or when the token was fetched from a trusted
/// Workload API endpoint ([`JwtSvid::from_workload_api_token`]). Claims of a
/// token parsed with [`JwtSvid::parse_insecure`] from any other source are
/// attacker-controlled.
///
/// Offline verification checks only `sub`, `aud`, `exp` and a present `nbf`. It
/// does not check `iat`, `iss`, `jti` or any other claim: the `iss` value is
/// never validated (any single JSON value is accepted, including a non-string),
/// but a duplicate `iss` key rejects the token during claims parsing, like a
/// duplicate `sub` or `exp`. Applications that rely on these claims must apply
/// their own policy.
///
/// ## Reading claims
///
/// Each accessor other than [`Self::sub`], [`Self::aud`] and [`Self::exp`]
/// returns `Ok(None)` when the claim is absent, and [`JwtClaimError`] when it is
/// present but cannot be read reliably. Reading a claim never changes whether
/// the token was accepted: a token with a malformed optional claim still parses,
/// and only that claim's accessor reports the error.
///
/// `Debug` output shows `sub`, `aud` and `exp`, and the names but not the values
/// of the other claims.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Claims {
    sub: String,
    aud: Vec<String>,
    exp: SystemTime,
    set: ClaimSet,
}

/// Decodes `json` as `T`, accepting only a JSON object.
///
/// RFC 7519 §7.2 requires the JOSE header and the claim set to be objects. A
/// derived struct would otherwise also accept an array and fill its fields by
/// position.
fn from_json_object<'de, T: Deserialize<'de>>(json: &'de [u8]) -> serde_json::Result<T> {
    struct ObjectOnly<T>(T);

    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer
                .deserialize_map(ObjectVisitor(PhantomData))
                .map(ObjectOnly)
        }
    }

    serde_json::from_slice::<ObjectOnly<T>>(json).map(|ObjectOnly(value)| value)
}

// Required JWT-SVID claims. These decide whether a token is accepted, for both
// parse-only and offline verification. The serde name keeps error messages unchanged.
#[derive(Deserialize)]
#[serde(rename = "Claims")]
struct RequiredClaims {
    sub: String,
    #[serde(deserialize_with = "string_or_seq_string")]
    aud: Vec<String>,
    exp: i64,
    // Present only so a duplicate `iss` rejects during shared claims parsing,
    // like a duplicate `sub` or `exp`, before any signature verification. The
    // value itself is not validated and never read: `IgnoredAny` accepts any
    // JSON value, and `default` keeps an absent `iss` accepted.
    #[serde(default, rename = "iss")]
    _iss: Option<de::IgnoredAny>,
}

impl Claims {
    /// Returns the SPIFFE ID (from the `sub` claim).
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the audience (from the `aud` claim).
    pub fn aud(&self) -> &[String] {
        &self.aud
    }

    /// Returns the expiration time (from the `exp` claim).
    ///
    /// Parsing rejects an `exp` that `SystemTime` cannot represent on this
    /// platform, so this is the same instant as [`JwtSvid::expiry`].
    pub const fn exp(&self) -> SystemTime {
        self.exp
    }

    /// Returns the not-before time (from the `nbf` claim), if present.
    ///
    /// The `NumericDate` is converted as offline verification converts `nbf`, then
    /// to `SystemTime`. On a token accepted by `JwtSvid::parse_and_validate`, this is
    /// the instant that was checked whenever `SystemTime` can represent it exactly.
    /// On Windows, `SystemTime` has 100-nanosecond resolution, so finer values are
    /// truncated, and an `nbf` before 1601 can verify but returns an error here.
    ///
    /// # Errors
    ///
    /// [`JwtClaimError::InvalidValue`] if the value is not a supported
    /// `NumericDate` or `SystemTime` cannot represent it on this platform (on
    /// Windows, anything before 1601), or any other error [`Self::claim`]
    /// returns for `nbf`.
    pub fn nbf(&self) -> Result<Option<SystemTime>, JwtClaimError> {
        self.set.not_before()
    }

    /// Returns the issued-at time (from the `iat` claim), if present.
    ///
    /// Converted like [`Self::nbf`].
    ///
    /// # Errors
    ///
    /// [`JwtClaimError::InvalidValue`] if the value is not a supported
    /// `NumericDate` or `SystemTime` cannot represent it on this platform, or
    /// any other error [`Self::claim`] returns for `iat`.
    pub fn iat(&self) -> Result<Option<SystemTime>, JwtClaimError> {
        self.set.issued_at()
    }

    /// Returns the issuer (from the `iss` claim), if present.
    ///
    /// The verification key is selected by the trust domain of `sub`, not by `iss`.
    ///
    /// # Errors
    ///
    /// [`JwtClaimError::InvalidValue`] if the value is not a string, or any other
    /// error [`Self::claim`] returns for `iss`.
    pub fn iss(&self) -> Result<Option<&str>, JwtClaimError> {
        self.set.string("iss")
    }

    /// Returns the JWT ID (from the `jti` claim), if present.
    ///
    /// This crate does not detect replay.
    ///
    /// # Errors
    ///
    /// [`JwtClaimError::InvalidValue`] if the value is not a string, or any other
    /// error [`Self::claim`] returns for `jti`.
    pub fn jti(&self) -> Result<Option<&str>, JwtClaimError> {
        self.set.string("jti")
    }

    /// Returns the JSON value of the claim `name`, if present.
    ///
    /// Any claim can be read, including registered claims such as `sub` or `nbf`
    /// and nested objects such as `act`. Names match after JSON unescaping and are
    /// case-sensitive. Fractional numbers, and integers outside the `i64` and `u64`
    /// ranges, are held as `f64`, as [`serde_json::Value`] does, so use
    /// [`Self::nbf`] and [`Self::iat`] for exact times.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`JwtClaimError::Duplicate`] if the name appears more than once,
    /// - [`JwtClaimError::DuplicateMember`] if the value contains an object with a
    ///   repeated member name,
    /// - [`JwtClaimError::Unrepresentable`] if [`serde_json::Value`] cannot hold
    ///   the value,
    /// - [`JwtClaimError::UnreadableClaimSet`] if the claim set is not a JSON
    ///   object of valid UTF-8.
    pub fn claim(&self, name: &str) -> Result<Option<&serde_json::Value>, JwtClaimError> {
        self.set.get(name)
    }
}

impl JwtSvid {
    /// Parses a JWT-SVID obtained from the SPIFFE Workload API.
    ///
    /// This is an alias for [`Self::parse_insecure`]. The caller establishes
    /// that the token came from a trusted Workload API endpoint.
    ///
    /// # Errors
    ///
    /// See [`JwtSvid::parse_insecure`].
    pub fn from_workload_api_token(token: &str) -> Result<Self, JwtSvidError> {
        Self::parse_insecure(token)
    }

    /// Parses a JWT-SVID without performing signature verification.
    ///
    /// This checks token structure and required headers and claims. To
    /// authenticate an untrusted token, use the Workload API validation RPC
    /// or `JwtSvid::parse_and_validate` with an offline verification backend.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSvidError`] if:
    /// - the token is not a 3-part JWT (`header.payload.signature`) or exceeds
    ///   the [input-size limits](self#input-size-limits),
    /// - header/claims are not valid base64url or JSON,
    /// - required headers/claims are missing or invalid (`kid`, `sub`, `aud`, `exp`),
    /// - the `sub` claim is not a valid SPIFFE ID,
    /// - the `alg` header is not supported,
    /// - a non-null `typ` header is present but not `JWT` or `JOSE`.
    ///
    /// This parse-only path treats `typ: null` as omission and ignores additional
    /// headers and optional claims. Offline verification applies a stricter policy.
    /// `iss` is not validated, but a duplicate `iss` key rejects with
    /// [`JwtSvidError::InvalidJson`], like a duplicate `sub` or `exp`, here and in
    /// offline verification alike.
    /// Optional claims are still retained for [`Self::claims`], and a malformed
    /// optional claim is reported by its accessor, not here.
    pub fn parse_insecure(token: &str) -> Result<Self, JwtSvidError> {
        Self::parse_insecure_with_claims(token).map(|(svid, _)| svid)
    }

    fn parse_insecure_with_claims(token: &str) -> Result<(Self, Vec<u8>), JwtSvidError> {
        Self::parse_with_header(token, |json| {
            from_json_object(json)
                .map_err(|source| JwtSvidError::InvalidJson(JwtSvidJsonError::new(&source)))
        })
    }

    /// Parses like [`Self::parse_insecure`], and reads a present `nbf` as offline
    /// verification does, failing closed on a value it would reject.
    #[cfg(any(feature = "workload-api-x509", feature = "workload-api-jwt"))]
    pub(crate) fn parse_insecure_with_not_before(
        token: &str,
    ) -> Result<(Self, Option<OffsetDateTime>), JwtSvidError> {
        let (svid, claims_json) = Self::parse_insecure_with_claims(token)?;
        let not_before = temporal::parse_not_before(&claims_json)?;
        Ok((svid, not_before))
    }

    /// Parses and validates `token` offline, checking its signature with
    /// `verifier`:
    /// - looks up the JWT authority for the token's `kid` in the provided
    ///   bundle source and checks that authority against this crate's JWK
    ///   policy,
    /// - delegates the signature check to `verifier`
    ///   ([`JwtSignatureVerifier`] documents what an implementation receives
    ///   and what is already checked on its behalf),
    /// - validates the audience against `expected_audience`,
    /// - validates expiration (`exp`) and a present not-before claim (`nbf`),
    /// - rejects unsupported JOSE header fields and semantics.
    ///
    /// Requires the `jwt-verify` feature. This path compiles no signature
    /// backend into the crate; use it to verify with the embedder's own crypto
    /// stack, for example the system OpenSSL module.
    ///
    /// ## Validation Policy
    ///
    /// This method validates:
    /// - **Signature**: Verified by `verifier` using the JWT authority from the
    ///   bundle
    /// - **Expiration (`exp`)**: Requires `now < exp`; equality is expired
    /// - **Not before (`nbf`)**: Optional; when present, requires `now >= nbf`
    /// - **JOSE header**: Only `alg`, required `kid`, and optional `typ` are allowed.
    ///   Present `typ` must be the string `JWT` or `JOSE`; null and duplicates reject
    /// - **Audience (`aud`)**: At least one value must exactly match an
    ///   `expected_audience` value, including case
    /// - **Required claims**: `sub`, `aud`, `exp` must be present and valid
    /// - **Algorithm**: Must be supported by the SPIFFE JWT-SVID profile and by
    ///   the verifier
    /// - **Trusted authority**: An explicit JWK `alg` must match the token. EC
    ///   curves and coordinate widths must match ES256/P-256 or ES384/P-384.
    ///   Explicit `use` must be `sig` or `jwt-svid`; explicit `key_ops` must be
    ///   a non-null string array without duplicates and include `verify`.
    ///   Known encryption/derivation operations conflict with an explicit
    ///   signature purpose. Other operations do not grant verification.
    /// - **RSA strength**: Canonical unpadded `Base64urlUInt` `n` and `e`, without
    ///   leading zero octets, an odd modulus with a significant size of at least
    ///   2048 bits, and an odd exponent in `[3, 2^33 - 1]`
    ///
    /// JWK `alg`, `use`, and `key_ops` may be omitted. In particular, an RSA key
    /// without `alg` is not bound to a single algorithm; provision explicit
    /// trusted `alg` metadata when that restriction is required. The verifier's
    /// own key validity and capacity checks still apply; it receives the
    /// signature under the same token signature limit of 8192 bits.
    ///
    /// Both temporal checks use one observation of [`std::time::SystemTime`] with
    /// nanosecond precision and no clock-skew leeway. A pre-epoch or out-of-range
    /// clock fails closed. `exp` retains its required integer-seconds representation.
    /// A present `nbf` must be a JSON number exactly representable as nanoseconds
    /// in the inclusive range -377705116800 through 253402300799.999999999 seconds
    /// since the Unix epoch (years -9999 through 9999). Negative dates, decimals,
    /// and exponent notation are supported; nonzero sub-nanosecond precision and
    /// exponents outside the signed 32-bit range reject rather than round.
    ///
    /// This method does **not** validate:
    /// - **Issued at (`iat`)**: Not checked
    /// - **Issuer (`iss`)**: Claim format and ownership of the verification key
    ///   are unchecked. The bundle is selected from the trust domain in `sub`.
    /// - **Authorization**: Whether the SPIFFE ID may call you is your decision;
    ///   see [`parse_and_validate`](Self::parse_and_validate) for an example
    ///
    /// Applications relying on `iss` must establish the issuer's binding to
    /// the verification key. Additional private payload claims remain permitted.
    ///
    /// # Errors
    ///
    /// Returns [`JwtSvidError`] if:
    /// - the token is malformed, exceeds the [input-size limits](self#input-size-limits),
    ///   or cannot be decoded,
    /// - required headers/claims are missing or invalid (e.g. `kid`, `sub`, `exp`),
    /// - the token uses an unsupported signature algorithm,
    /// - the trust domain bundle or authority (`kid`) cannot be found; a bundle
    ///   labeled for another trust domain counts as not found,
    /// - the selected authority has invalid or incompatible metadata, malformed
    ///   public components, noncanonical RSA integers, or a weak RSA modulus,
    /// - `verifier` rejects the signature or cannot use the authority key,
    /// - the token is expired or not yet active, or its audience does not match,
    /// - a present `nbf` is malformed or outside the supported precision/range,
    /// - the JOSE header contains unsupported fields or invalid field types,
    /// - the verification clock cannot be represented safely,
    /// - the bundle source returns an error while fetching bundles.
    #[cfg(feature = "jwt-verify")]
    pub fn parse_and_validate_with_verifier<B, T>(
        token: &str,
        bundle_source: &B,
        expected_audience: &[T],
        verifier: &dyn JwtSignatureVerifier,
    ) -> Result<Self, JwtSvidError>
    where
        B: BundleSource<Item = JwtBundle>,
        B::Error: std::error::Error + Send + Sync + 'static,
        T: AsRef<str> + fmt::Debug,
    {
        Self::parse_and_validate_verified(
            token,
            bundle_source,
            expected_audience,
            SystemTime::now,
            Some(verifier),
        )
    }

    #[cfg_attr(
        not(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs")),
        doc = crate::doc_links::docs_rs_link!("`JwtSvidError::AmbiguousCryptoProvider`", "enum.JwtSvidError.html#variant.AmbiguousCryptoProvider")
    )]
    /// Parses and validates `token` offline:
    /// - verifies the signature using the compiled-in jsonwebtoken backend,
    /// - validates the audience against `expected_audience`,
    /// - validates expiration (`exp`) and a present not-before claim (`nbf`),
    /// - rejects unsupported JOSE header fields and semantics.
    ///
    /// Requires a compiled-in JWT verification backend feature
    /// (`jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs`); without one,
    /// returns [`JwtSvidError::NoCryptoProvider`] for every token, and a
    /// verifier can be supplied through
    /// [`parse_and_validate_with_verifier`](Self::parse_and_validate_with_verifier)
    /// instead.
    ///
    /// Applies the same policy as
    /// [`parse_and_validate_with_verifier`](Self::parse_and_validate_with_verifier),
    /// with the signature check run by the compiled-in backend instead of a
    /// caller-supplied verifier. When both backend features are compiled in
    /// and no `jsonwebtoken` process default is installed, every call returns
    /// [`JwtSvidError::AmbiguousCryptoProvider`]: enable
    /// only one backend, or use
    /// [`parse_and_validate_with_verifier`](Self::parse_and_validate_with_verifier).
    ///
    /// # Security
    ///
    /// This authenticates the token; it doesn't authorize the caller. It accepts
    /// a token from every trust domain `bundle_source` has a bundle for, federated
    /// ones included, so compare [`spiffe_id`](Self::spiffe_id) with the IDs you
    /// allow. Accept tokens only over TLS: whoever holds one can use it until it
    /// expires.
    ///
    /// # Examples
    ///
    /// `bundles` is usually a `JwtSource` (feature `jwt-source`):
    ///
    /// ```
    /// // Cargo features: "jwt-source", "jwt-verify-rust-crypto"
    /// use spiffe::{BundleSource, JwtBundle, JwtSvid, SpiffeId};
    /// use std::error::Error;
    ///
    /// /// Accepts `token` only if it is valid for `audience` and its SPIFFE ID is `allowed`.
    /// fn authorize_caller(
    ///     token: &str,
    ///     audience: &str,
    ///     allowed: &SpiffeId,
    ///     bundles: &impl BundleSource<Item = JwtBundle>,
    /// ) -> Result<(), Box<dyn Error + Send + Sync>> {
    ///     // Authenticate: check the signature, the audience and the validity times.
    ///     let caller = JwtSvid::parse_and_validate(token, bundles, &[audience])?;
    ///
    ///     // Authorize: a valid token can come from any trust domain in `bundles`.
    ///     if caller.spiffe_id() != allowed {
    ///         return Err(format!("{} is not allowed", caller.spiffe_id()).into());
    ///     }
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`JwtSvidError`] under the same conditions as
    /// [`parse_and_validate_with_verifier`](Self::parse_and_validate_with_verifier).
    #[cfg(feature = "jwt-verify")]
    pub fn parse_and_validate<B, T>(
        token: &str,
        bundle_source: &B,
        expected_audience: &[T],
    ) -> Result<Self, JwtSvidError>
    where
        B: BundleSource<Item = JwtBundle>,
        B::Error: std::error::Error + Send + Sync + 'static,
        T: AsRef<str> + fmt::Debug,
    {
        Self::parse_and_validate_with_clock(
            token,
            bundle_source,
            expected_audience,
            SystemTime::now,
        )
    }

    #[cfg(feature = "jwt-verify")]
    fn parse_and_validate_with_clock<B, T>(
        token: &str,
        bundle_source: &B,
        expected_audience: &[T],
        clock: impl FnOnce() -> SystemTime,
    ) -> Result<Self, JwtSvidError>
    where
        B: BundleSource<Item = JwtBundle>,
        B::Error: std::error::Error + Send + Sync + 'static,
        T: AsRef<str> + fmt::Debug,
    {
        Self::builtin_backend()?;

        Self::parse_and_validate_verified(token, bundle_source, expected_audience, clock, None)
    }

    /// Resolves the signature backend `parse_and_validate` uses, before any
    /// token parsing, so the result does not depend on the token.
    ///
    /// In order: the process-default provider of the JWT library, then the
    /// one enabled backend feature. With no backend feature enabled there is
    /// no built-in verifier, and with both enabled there is no single one, so
    /// the caller must choose (a `JwtSignatureVerifier`, or exactly one
    /// backend feature). Mirrors spiffe-rustls's crypto provider resolution.
    ///
    /// jsonwebtoken panics on every call when its crate features leave it
    /// without a provider, so check before parsing. With exactly one backend
    /// compiled in and no default installed, `try_get_default` installs that
    /// backend as jsonwebtoken's process default, as `decode` did before; it
    /// now does so even when verification then fails early, for example on a
    /// malformed token. With both backends enabled and no installed default,
    /// it selects none.
    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    fn builtin_backend() -> Result<(), JwtSvidError> {
        if jsonwebtoken::crypto::CryptoProvider::try_get_default().is_none() {
            return Err(JwtSvidError::AmbiguousCryptoProvider);
        }
        Ok(())
    }

    /// No backend feature is compiled in: `parse_and_validate` has no
    /// built-in signature check. Unreachable without `jwt-verify`, where the
    /// machinery (and this error variant) does not exist at all.
    #[cfg(all(
        feature = "jwt-verify",
        not(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))
    ))]
    const fn builtin_backend() -> Result<(), JwtSvidError> {
        Err(JwtSvidError::NoCryptoProvider)
    }

    /// Shared offline-verification pipeline. `verifier` selects the signature
    /// check: `Some` delegates to the caller's implementation, `None` uses the
    /// compiled-in jsonwebtoken backend.
    #[cfg(feature = "jwt-verify")]
    fn parse_and_validate_verified<B, T>(
        token: &str,
        bundle_source: &B,
        expected_audience: &[T],
        clock: impl FnOnce() -> SystemTime,
        verifier: Option<&dyn JwtSignatureVerifier>,
    ) -> Result<Self, JwtSvidError>
    where
        B: BundleSource<Item = JwtBundle>,
        B::Error: std::error::Error + Send + Sync + 'static,
        T: AsRef<str> + fmt::Debug,
    {
        // Parse untrusted token to extract trust domain, kid, and alg.
        // Note: The `aud` claim size limit is enforced during Claims deserialization,
        // rejecting oversized arrays before signature verification and other expensive processing.
        let (untrusted, claims_json) = Self::parse_with_header(token, verification::parse_header)?;
        let not_before = temporal::parse_not_before(&claims_json)?;
        drop(claims_json);

        // Reject ES512 before the bundle lookup, so the result does not depend
        // on bundle state. The shared authority policy rejects P-521 keys; see
        // `JwtAlg`.
        if untrusted.alg == JwtAlg::ES512 {
            return Err(JwtSvidError::BackendUnsupportedAlgorithm(untrusted.alg));
        }

        let jwt_authority = Self::find_jwt_authority(
            bundle_source,
            untrusted.spiffe_id.trust_domain(),
            &untrusted.kid,
        )?;

        let expected: Vec<&str> = expected_audience.iter().map(AsRef::as_ref).collect();

        // Check the exact selected authority before backend conversion discards metadata.
        let jwk_json: serde_json::Value = serde_json::from_slice(jwt_authority.jwk_json())
            .map_err(|source| JwtSvidError::InvalidAuthorityJwk(JsonError::new(source)))?;
        authority::validate(&jwk_json, untrusted.alg)?;

        // Decode the signature and check its length in shared code, before
        // either verification path runs, so both entry points classify the
        // same token the same way: an undecodable signature segment is
        // `InvalidBase64`, a decodable one of the wrong length for the
        // algorithm and key (64 bytes for ES256, 96 for ES384, the modulus
        // size for RSA) is `InvalidToken(Other)`.
        let (signed_bytes, signature) = Self::split_signature(token)?;
        let expected_length = authority::signature_length(&jwk_json, untrusted.alg)?;
        if signature.len() != expected_length {
            return Err(JwtSvidError::InvalidToken(JwtVerificationError::from_kind(
                JwtVerificationErrorKind::Other,
            )));
        }

        match verifier {
            Some(verifier) => {
                verifier
                    .verify_signature(
                        untrusted.alg,
                        &jwt_authority,
                        signed_bytes.as_bytes(),
                        &signature,
                    )
                    .map_err(|source| {
                        // Only a failed signature check is an invalid
                        // signature: a verifier that rejects the algorithm or
                        // the key has not seen a forged signature.
                        let kind = match source.kind() {
                            JwtSignatureErrorKind::InvalidSignature => {
                                JwtVerificationErrorKind::InvalidSignature
                            }
                            JwtSignatureErrorKind::UnsupportedAlgorithm
                            | JwtSignatureErrorKind::InvalidKey => JwtVerificationErrorKind::Other,
                        };
                        JwtSvidError::InvalidToken(JwtVerificationError::with_source(kind, source))
                    })?;
            }
            None => {
                // Only reachable through `parse_and_validate*`, which resolves
                // the built-in provider first; without a backend it fails
                // before any parsing.
                #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
                Self::verify_with_builtin(
                    signed_bytes.as_bytes(),
                    &signature,
                    jwk_json,
                    untrusted.alg,
                )?;

                #[cfg(not(any(
                    feature = "jwt-verify-rust-crypto",
                    feature = "jwt-verify-aws-lc-rs"
                )))]
                return Err(JwtSvidError::NoCryptoProvider);
            }
        }

        // Read the clock only now, after signature verification: a
        // caller-supplied verifier may take much longer than the built-in
        // backends (for example a busy HSM), and a token must not be accepted
        // after its `exp` because the clock was read before that call. This is
        // the single clock observation.
        let now = temporal::clock_timestamp(clock())?;

        // Enforce the audience independently of the backend's claim parsing.
        verification::validate_audience(&expected, untrusted.audience())?;
        verification::validate_times(untrusted.expiry, not_before, now)?;
        Ok(untrusted)
    }

    /// Splits a compact token whose format `parse_with_header` already accepted
    /// into the bytes covered by the signature and the decoded signature.
    #[cfg(feature = "jwt-verify")]
    fn split_signature(token: &str) -> Result<(&str, Vec<u8>), JwtSvidError> {
        // The last separator precedes the signature segment; earlier
        // separators belong to the signed bytes.
        let (signed_bytes, signature_b64) = token
            .rsplit_once('.')
            .ok_or(JwtSvidError::InvalidJwtFormat)?;
        let signature = decode_b64url_to_vec(signature_b64)?;
        Ok((signed_bytes, signature))
    }

    /// Runs the signature check through the resolved jsonwebtoken crypto
    /// provider.
    ///
    /// `jwk_json` is the authority key after the shared JWK policy check, and
    /// `signature` the signature already decoded and length-checked in shared
    /// code. Only the signature is checked here, so every claim decision
    /// stays in this crate and the built-in path reports the same errors as a
    /// caller-supplied verifier for the same token.
    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    fn verify_with_builtin(
        signed_bytes: &[u8],
        signature: &Vec<u8>,
        jwk_json: serde_json::Value,
        algorithm: JwtAlg,
    ) -> Result<(), JwtSvidError> {
        use jsonwebtoken::crypto::CryptoProvider;
        use jsonwebtoken::jwk::Jwk;

        let jw_alg = algorithm
            .to_jsonwebtoken()
            .ok_or(JwtSvidError::BackendUnsupportedAlgorithm(algorithm))?;

        let jwk: Jwk = serde_json::from_value(jwk_json)
            .map_err(|source| JwtSvidError::InvalidAuthorityJwk(JsonError::new(source)))?;
        let dec_key = DecodingKey::from_jwk(&jwk).map_err(|source| {
            JwtSvidError::InvalidToken(JwtVerificationError::from_jsonwebtoken(source))
        })?;

        // `builtin_backend` already resolved the provider; once resolved, the
        // process default does not change.
        let provider =
            CryptoProvider::try_get_default().ok_or(JwtSvidError::AmbiguousCryptoProvider)?;
        let verifier = (provider.verifier_factory)(&jw_alg, &dec_key).map_err(|source| {
            JwtSvidError::InvalidToken(JwtVerificationError::from_jsonwebtoken(source))
        })?;
        // A provider may return a verifier for another algorithm, for example
        // a custom one installed as the process default. Its verdict says
        // nothing about this token's algorithm.
        if verifier.algorithm() != jw_alg {
            return Err(JwtSvidError::InvalidToken(JwtVerificationError::from_kind(
                JwtVerificationErrorKind::Other,
            )));
        }

        // Authenticate the original bytes.
        verifier.verify(signed_bytes, signature).map_err(|source| {
            JwtSvidError::InvalidToken(JwtVerificationError::with_source(
                JwtVerificationErrorKind::InvalidSignature,
                source,
            ))
        })
    }

    /// Returns a copy of this JWT-SVID with the given usage hint attached.
    ///
    /// This hint is not part of the JWT; it is metadata returned by the SPIFFE Workload
    /// API or SPIRE Delegated Identity API.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<Arc<str>>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Returns the serialized token.
    pub fn token(&self) -> &str {
        self.token.as_ref()
    }

    /// Returns the SPIFFE ID (from the `sub` claim).
    pub const fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// Returns the audience (from the `aud` claim).
    pub fn audience(&self) -> &[String] {
        &self.claims.aud
    }

    /// Returns the token expiration time (from the `exp` claim).
    pub const fn expiry(&self) -> SystemTime {
        self.claims.exp
    }

    /// Returns the `kid` header.
    ///
    /// The key ID identifies which public key should be used to verify the token's signature.
    /// It corresponds to the `kid` field in the JWT bundle.
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// Returns the parsed claims, including every claim in the token.
    ///
    /// Whether to trust them depends on how the token was obtained or validated.
    /// See [`Claims`].
    pub const fn claims(&self) -> &Claims {
        &self.claims
    }

    /// Returns the usage hint (if any).
    ///
    /// This hint is not part of the JWT; it is metadata returned by the SPIFFE Workload
    /// API or SPIRE Delegated Identity API when more than one SVID is available.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Rejects the token unless `now` is in its validity window, under the
    /// temporal policy of offline verification: `now < exp` and, when `nbf` is
    /// present, `now >= nbf`, from one clock reading with no leeway.
    ///
    /// For a token the Workload API validated: the agent checked the signature,
    /// and this is the local time check of `validate_jwt_token`.
    #[cfg(any(feature = "workload-api-x509", feature = "workload-api-jwt"))]
    pub(crate) fn ensure_valid_at(
        &self,
        not_before: Option<OffsetDateTime>,
        now: SystemTime,
    ) -> Result<(), JwtSvidError> {
        let now = temporal::clock_timestamp(now)?;
        if now >= self.expiry {
            return Err(JwtSvidError::Expired);
        }
        if not_before.is_some_and(|activation| now < activation) {
            return Err(JwtSvidError::NotYetValid);
        }
        Ok(())
    }

    #[cfg(feature = "jwt-verify")]
    fn find_jwt_authority<B>(
        bundle_source: &B,
        trust_domain: &TrustDomain,
        key_id: &str,
    ) -> Result<Arc<JwtAuthority>, JwtSvidError>
    where
        B: BundleSource<Item = JwtBundle>,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let bundle = bundle_source
            .bundle_for_trust_domain(trust_domain)
            .map_err(|e| JwtSvidError::BundleSourceError(Box::new(e)))?
            .ok_or_else(|| JwtSvidError::BundleNotFound(trust_domain.clone()))?;
        // A bundle labeled for another trust domain must not supply the key.
        if bundle.trust_domain() != trust_domain {
            return Err(JwtSvidError::BundleNotFound(trust_domain.clone()));
        }

        bundle
            .find_jwt_authority(key_id) // Option<&Arc<Jwk>>
            .cloned() // Option<Arc<Jwk>>
            .ok_or_else(|| JwtSvidError::AuthorityNotFound(key_id.to_owned()))
    }
}

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod verification_tests;

impl JwtSvid {
    /// Checks `token` against the encoded input-size limits, without decoding it.
    ///
    /// `Ok` says nothing about the format: a token without exactly three segments
    /// is only checked against the limit for the whole token.
    pub(crate) fn check_encoded_size(token: &str) -> Result<(), JwtSvidError> {
        if token.len() > MAX_ENCODED_JWT_SIZE {
            return Err(JwtSvidError::InvalidJwtFormat);
        }
        let Some((header, claims, signature)) = split_segments(token) else {
            return Ok(());
        };
        if signature.len() > MAX_ENCODED_JWT_SIGNATURE_SIZE {
            return Err(JwtSvidError::InvalidJwtFormat);
        }
        check_encoded_segment_size(header)?;
        check_encoded_segment_size(claims)
    }

    // Retain the bounded decoded claims for the verification-only nbf parser.
    fn parse_with_header(
        token: &str,
        parse_header: impl FnOnce(&[u8]) -> Result<Header, JwtSvidError>,
    ) -> Result<(Self, Vec<u8>), JwtSvidError> {
        Self::check_encoded_size(token)?;
        let (header_b64, claims_b64, _) =
            split_segments(token).ok_or(JwtSvidError::InvalidJwtFormat)?;

        let header_json = decode_b64url_to_vec(header_b64)?;
        let claims_json = decode_b64url_to_vec(claims_b64)?;

        let header = parse_header(&header_json)?;
        let required: RequiredClaims = from_json_object(&claims_json)
            .map_err(|source| JwtSvidError::InvalidJson(JwtSvidJsonError::new(&source)))?;

        // Validate typ if present.
        if let Some(t) = header.typ.as_deref() {
            match t {
                "JWT" | "JOSE" => {}
                _ => return Err(JwtSvidError::InvalidTyp),
            }
        }

        // Validate alg.
        let alg = JwtAlg::parse(header.alg.as_str()).ok_or(JwtSvidError::UnsupportedAlgorithm)?;

        let kid = header.kid.ok_or(JwtSvidError::MissingKeyId)?;

        // Parse SPIFFE ID.
        let spiffe_id = SpiffeId::from_str(&required.sub)?;

        // Parse exp.
        let expiry = OffsetDateTime::from_unix_timestamp(required.exp)
            .map_err(|time::error::ComponentRange { .. }| JwtSvidError::InvalidExpiration)?;
        // Fail closed if this platform's `SystemTime` cannot represent it.
        let exp = claims::system_time(expiry).ok_or(JwtSvidError::InvalidExpiration)?;

        // The token is accepted; retaining the claim set cannot reject it.
        let claims = Claims {
            sub: required.sub,
            aud: required.aud,
            exp,
            set: ClaimSet::from_json(&claims_json),
        };

        Ok((
            Self {
                spiffe_id,
                hint: None,
                expiry,
                claims,
                kid,
                alg,
                token: Token::from(token),
            },
            claims_json,
        ))
    }
}

/// Maximum number of audience values allowed in a JWT `aud` claim.
///
/// This limit prevents `DoS` attacks through excessive memory allocation when processing
/// JWT tokens with large audience arrays. A typical JWT-SVID has 1-3 audience values.
/// A limit of 32 is conservative and sufficient for legitimate use cases while preventing
/// resource exhaustion from adversarial or malformed tokens.
///
/// Parsing rejects a token whose `aud` has more values. JWT-SVID fetches reject a
/// request for more audiences before sending it, since the token could not be parsed.
pub const MAX_JWT_AUDIENCE_COUNT: usize = 32;

// Deserialize 'aud' claim being either a String or a sequence of strings.
// Enforces MAX_JWT_AUDIENCE_COUNT during deserialization to prevent DoS attacks.
fn string_or_seq_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrVec(PhantomData<Vec<String>>);

    impl<'de> de::Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("string or sequence of strings")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![v.to_owned()])
        }

        fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
        where
            S: de::SeqAccess<'de>,
        {
            // Enforce a hard upper bound during deserialization to cap allocations and prevent DoS attacks.
            let mut result = Vec::new();
            while let Some(elem) = seq.next_element::<String>()? {
                if result.len() >= MAX_JWT_AUDIENCE_COUNT {
                    // Exceeded limit during deserialization - return error to prevent further allocation.
                    // This error will surface as InvalidJson (deserialization errors map to InvalidJson),
                    // which is appropriate since the token's JSON structure violates size constraints.
                    return Err(de::Error::custom(format!(
                        "JWT `aud` claim has too many entries (max {MAX_JWT_AUDIENCE_COUNT})"
                    )));
                }
                result.push(elem);
            }

            // JWT-SVID §3.2 requires `aud` to contain one or more values.
            // An empty JSON array does not satisfy that invariant.
            if result.is_empty() {
                return Err(de::Error::custom(
                    "JWT `aud` claim must contain at least one value",
                ));
            }
            Ok(result)
        }
    }

    deserializer.deserialize_any(StringOrVec(PhantomData))
}

/// Maximum size for a JWT segment (header or claims) after base64url decoding.
///
/// This limit prevents excessive memory allocation from malicious or malformed tokens.
/// 64KB is more than sufficient for any valid JWT-SVID.
const MAX_JWT_SEGMENT_SIZE: usize = 64 * 1024;
const MAX_ENCODED_JWT_JSON_SEGMENT_SIZE: usize = MAX_JWT_SEGMENT_SIZE * 4 / 3;

// RSA PKCS#1 v1.5 and RSA-PSS signatures are as wide as the modulus. The limit
// accommodates 8192-bit RSA signatures (1024 bytes) on both backends.
const MAX_ENCODED_JWT_SIGNATURE_SIZE: usize = (8_192usize / 8 * 4).div_ceil(3);
const MAX_ENCODED_JWT_SIZE: usize =
    2 * MAX_ENCODED_JWT_JSON_SEGMENT_SIZE + MAX_ENCODED_JWT_SIGNATURE_SIZE + 2; // Two dots.

/// Splits a compact token into its header, claims and signature segments, or
/// returns `None` if it doesn't have exactly three.
fn split_segments(token: &str) -> Option<(&str, &str, &str)> {
    let mut it = token.split('.');
    let segments = (it.next()?, it.next()?, it.next()?);
    it.next().is_none().then_some(segments)
}

/// Rejects a segment too long to decode within `MAX_JWT_SEGMENT_SIZE`.
const fn check_encoded_segment_size(segment: &str) -> Result<(), JwtSvidError> {
    // Base64url encoding expands data by ~33%, so the encoded size gives us an upper bound.
    if segment.len() > MAX_ENCODED_JWT_JSON_SEGMENT_SIZE {
        return Err(JwtSvidError::InvalidBase64);
    }
    Ok(())
}

/// Decode base64url (no padding) into bytes.
///
/// Applies size limits to prevent excessive memory allocation from malicious input.
fn decode_b64url_to_vec(input: &str) -> Result<Vec<u8>, JwtSvidError> {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    // Reject obviously oversized inputs before attempting to decode.
    check_encoded_segment_size(input)?;

    let mut buf = vec![0u8; input.len()];

    let len = Base64UrlUnpadded::decode(input, &mut buf)
        .map_err(|err| {
            match err {
                base64ct::Error::InvalidLength | base64ct::Error::InvalidEncoding => {}
            }
            JwtSvidError::InvalidBase64
        })?
        .len();

    // Defensive check: decoded size should not exceed our limit.
    if len > MAX_JWT_SEGMENT_SIZE {
        return Err(JwtSvidError::InvalidBase64);
    }

    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
fn mk_token(header_json: &str, claims_json: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding as _};

    let h = Base64UrlUnpadded::encode_string(header_json.as_bytes());
    let c = Base64UrlUnpadded::encode_string(claims_json.as_bytes());

    // Signature bytes are irrelevant for parsing tests; only token shape matters.
    format!("{h}.{c}.sig")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_input_size_signature_boundary_parse_only() {
        let mut token = mk_token(
            r#"{"alg":"RS256","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );
        token.truncate(token.len() - "sig".len());
        token.push_str(&"A".repeat(1_366));

        JwtSvid::parse_insecure(&token).unwrap();
        JwtSvid::from_workload_api_token(&token).unwrap();

        token.push('A');
        for result in [
            JwtSvid::parse_insecure(&token),
            JwtSvid::from_workload_api_token(&token),
        ] {
            assert!(matches!(result, Err(JwtSvidError::InvalidJwtFormat)));
        }
    }

    #[test]
    fn jwt_input_size_compact_boundary_precedes_decoding() {
        // The legacy encoded precheck allows 87,381 bytes per JSON segment.
        // That length is invalid base64url, so exactly 176,130 bytes should
        // reach the decoder and return its usual error.
        let invalid_base64 = "A".repeat(87_381);
        let mut token = format!("{invalid_base64}.{invalid_base64}.{}", "A".repeat(1_366));
        assert_eq!(token.len(), 176_130);
        assert!(matches!(
            JwtSvid::parse_insecure(&token),
            Err(JwtSvidError::InvalidBase64)
        ));

        token.insert(0, 'A');
        assert!(matches!(
            JwtSvid::parse_insecure(&token),
            Err(JwtSvidError::InvalidJwtFormat)
        ));
    }

    #[test]
    fn jwt_input_size_preserves_header_and_claims_boundaries() {
        fn pad_json(json: &str, len: usize) -> String {
            let mut padded = String::with_capacity(len);
            padded.push_str(json);
            padded.extend(std::iter::repeat_n(' ', len - json.len()));
            padded
        }

        let header = r#"{"alg":"ES256","kid":"k1"}"#;
        let claims = r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#;
        // The existing encoded precheck admits at most 65,535 decoded bytes.
        let first_rejected_len = 64 * 1024;
        let max_decoded_len = first_rejected_len - 1;
        let header_at_limit = pad_json(header, max_decoded_len);
        let claims_at_limit = pad_json(claims, max_decoded_len);
        JwtSvid::parse_insecure(&mk_token(&header_at_limit, &claims_at_limit)).unwrap();

        for token in [
            mk_token(&pad_json(header, first_rejected_len), claims),
            mk_token(header, &pad_json(claims, first_rejected_len)),
        ] {
            assert!(matches!(
                JwtSvid::parse_insecure(&token),
                Err(JwtSvidError::InvalidBase64)
            ));
        }
    }

    #[test]
    fn parse_only_entry_points_reject_duplicate_iss() {
        // `iss` is part of the shared required-claims parse, so a duplicate
        // rejects without any verification feature, like a duplicate `sub`.
        // The value itself is not validated.
        let header = r#"{"alg":"ES256","kid":"k1"}"#;
        let base = r#""sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295"#;
        let single = mk_token(header, &format!(r#"{{{base},"iss":7}}"#));
        JwtSvid::parse_insecure(&single).unwrap();
        JwtSvid::from_workload_api_token(&single).unwrap();

        let duplicate = mk_token(header, &format!(r#"{{{base},"iss":"a","iss":"a"}}"#));
        for result in [
            JwtSvid::parse_insecure(&duplicate),
            JwtSvid::from_workload_api_token(&duplicate),
        ] {
            assert!(matches!(result, Err(JwtSvidError::InvalidJson(_))));
        }
    }

    #[test]
    fn parse_insecure_ok_with_aud_string() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );

        let svid = JwtSvid::parse_insecure(&token).unwrap();
        assert_eq!(svid.spiffe_id().to_string(), "spiffe://example.org/service");
        assert_eq!(svid.key_id(), "k1");
        assert_eq!(svid.audience(), &["aud1".to_string()]);
        assert_eq!(svid.token(), token);
    }

    #[test]
    fn debug_redacts_compact_jwt() {
        use base64ct::{Base64UrlUnpadded, Encoding as _};

        // Use a distinctive signature segment so the redaction assertion cannot
        // collide with unrelated Debug text (unlike mk_token's short ".sig").
        let header = Base64UrlUnpadded::encode_string(
            br#"{"alg":"ES256","kid":"redaction-key-id","typ":"JWT"}"#,
        );
        let claims = Base64UrlUnpadded::encode_string(
            br#"{"sub":"spiffe://example.org/redaction-service","aud":"aud1","exp":4294967295}"#,
        );
        let token = format!("{header}.{claims}.signature-segment-must-not-leak");
        let svid = JwtSvid::parse_insecure(&token).unwrap();

        let debug = format!("{svid:?}");
        assert!(!debug.contains(&token));
        for segment in token.split('.') {
            assert!(!debug.contains(segment));
        }
        assert!(debug.contains("spiffe://example.org/redaction-service"));
        assert!(debug.contains("redaction-key-id"));
    }

    #[test]
    fn token_debug_redacts_inner_value() {
        let token = Token::from("header-segment.claims-segment.signature-segment");

        let debug = format!("{token:?}");
        assert_eq!(debug, "Token { len: 47 }");
        for segment in token.as_ref().split('.') {
            assert!(!debug.contains(segment));
        }
    }

    #[test]
    fn parse_insecure_ok_with_aud_array() {
        let token = mk_token(
            r#"{"alg":"RS256","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":["a","b"],"exp":4294967295}"#,
        );

        let svid = JwtSvid::parse_insecure(&token).unwrap();
        assert_eq!(svid.audience(), &["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn parse_only_preserves_optional_claim_and_header_handling() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1","typ":null,"b64":true,"private":{}}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295,"nbf":null,"private":{"roles":["reader"]}}"#,
        );
        JwtSvid::parse_insecure(&token).unwrap();
        JwtSvid::from_workload_api_token(&token).unwrap();
    }

    const REQUIRED: &str = r#""sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295"#;

    fn claims_of(extra: &str) -> Claims {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            &format!("{{{REQUIRED}{extra}}}"),
        );
        JwtSvid::parse_insecure(&token).unwrap().claims().clone()
    }

    fn at(nanos: i128) -> SystemTime {
        claims::system_time(OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap()).unwrap()
    }

    #[test]
    fn system_time_conversion_edges() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(at(0), UNIX_EPOCH);
        assert_eq!(at(1), UNIX_EPOCH + Duration::from_nanos(1));
        assert_eq!(at(-1), UNIX_EPOCH - Duration::from_nanos(1));
        assert_eq!(at(-1_500_000_000), UNIX_EPOCH - Duration::from_millis(1500));
        assert_eq!(
            at(1_700_000_000_123_456_789),
            UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)
        );
        assert_eq!(
            at(253_402_300_799_999_999_999),
            UNIX_EPOCH + Duration::new(253_402_300_799, 999_999_999)
        );
    }

    #[test]
    fn exp_and_expiry_are_the_same_system_time() {
        use std::time::{Duration, UNIX_EPOCH};
        for (exp, expected) in [
            ("4294967295", UNIX_EPOCH + Duration::from_secs(0xFFFF_FFFF)),
            ("0", UNIX_EPOCH),
            ("-1", UNIX_EPOCH - Duration::from_secs(1)),
        ] {
            let svid = JwtSvid::parse_insecure(&mk_token(
                r#"{"alg":"ES256","kid":"k1"}"#,
                &format!(r#"{{"sub":"spiffe://example.org/service","aud":"aud1","exp":{exp}}}"#),
            ))
            .unwrap();
            assert_eq!(svid.expiry(), expected, "exp={exp}");
            assert_eq!(svid.claims().exp(), expected, "exp={exp}");
        }
    }

    // `SystemTime` on Windows starts in 1601, so instants the `NumericDate`
    // grammar accepts before then are not representable there. Unix platforms
    // represent the whole range.
    #[test]
    fn pre_1601_times_follow_system_time_range() {
        // 1600-01-01T00:00:00Z.
        let before_1601 = "-11676096000";
        let claims = claims_of(&format!(r#","nbf":{before_1601},"iat":{before_1601}"#));
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            &format!(
                r#"{{"sub":"spiffe://example.org/service","aud":"aud1","exp":{before_1601}}}"#
            ),
        );
        if cfg!(windows) {
            assert_eq!(
                claims.nbf(),
                Err(JwtClaimError::InvalidValue("nbf".to_owned()))
            );
            assert_eq!(
                claims.iat(),
                Err(JwtClaimError::InvalidValue("iat".to_owned()))
            );
            assert!(matches!(
                JwtSvid::parse_insecure(&token),
                Err(JwtSvidError::InvalidExpiration)
            ));
        } else {
            assert_eq!(claims.nbf(), Ok(Some(at(-11_676_096_000_000_000_000))));
            assert_eq!(claims.iat(), Ok(Some(at(-11_676_096_000_000_000_000))));
            assert_eq!(
                JwtSvid::parse_insecure(&token).unwrap().expiry(),
                at(-11_676_096_000_000_000_000)
            );
        }
    }

    #[test]
    fn claims_present_registered_and_custom() {
        let claims = claims_of(
            r#","nbf":1700000000,"iat":1700000000.123456789,"iss":"https://issuer.example","jti":"id-1","act":{"sub":"spiffe://example.org/actor","act":{"sub":"spiffe://example.org/root"}},"roles":["reader"],"name":"svc""#,
        );
        assert_eq!(claims.nbf(), Ok(Some(at(1_700_000_000_000_000_000))));
        assert_eq!(claims.iat(), Ok(Some(at(1_700_000_000_123_456_789))));
        assert_eq!(claims.iss(), Ok(Some("https://issuer.example")));
        assert_eq!(claims.jti(), Ok(Some("id-1")));

        let act = claims.claim("act").unwrap().unwrap();
        assert_eq!(act.pointer("/sub").unwrap(), "spiffe://example.org/actor");
        assert_eq!(
            act.pointer("/act/sub").unwrap(),
            "spiffe://example.org/root"
        );
        assert_eq!(
            claims.claim("roles"),
            Ok(Some(&serde_json::json!(["reader"])))
        );
        // Names match after JSON unescaping, case-sensitively.
        assert_eq!(claims.claim("name"), Ok(Some(&serde_json::json!("svc"))));
        assert_eq!(claims.claim("Name"), Ok(None));

        // The required claims are readable both ways and agree.
        assert_eq!(claims.sub(), "spiffe://example.org/service");
        assert_eq!(
            claims.claim("sub"),
            Ok(Some(&serde_json::json!("spiffe://example.org/service")))
        );
        assert_eq!(claims.claim("aud"), Ok(Some(&serde_json::json!("aud1"))));
        assert_eq!(claims.claim("exp"), Ok(Some(&serde_json::json!(u32::MAX))));
    }

    #[test]
    fn claims_absent_return_none() {
        let claims = claims_of("");
        assert_eq!(claims.nbf(), Ok(None));
        assert_eq!(claims.iat(), Ok(None));
        assert_eq!(claims.iss(), Ok(None));
        assert_eq!(claims.jti(), Ok(None));
        assert_eq!(claims.claim("act"), Ok(None));
    }

    #[test]
    fn claims_numeric_date_range_and_precision() {
        for (value, expected) in [
            ("0", Some(0)),
            ("-1.5", Some(-1_500_000_000)),
            ("2e9", Some(2_000_000_000_000_000_000)),
            ("1.000000001", Some(1_000_000_001)),
            ("253402300799.999999999", Some(253_402_300_799_999_999_999)),
            ("-377705116800", Some(-377_705_116_800_000_000_000)),
            // Outside years -9999..=9999, or finer than a nanosecond.
            ("253402300800", None),
            ("-377705116801", None),
            ("1.0000000001", None),
            ("1e400", None),
        ] {
            let claims = claims_of(&format!(r#","nbf":{value},"iat":{value}"#));
            for (name, result) in [("nbf", claims.nbf()), ("iat", claims.iat())] {
                match expected {
                    Some(nanos) => assert_eq!(result, Ok(Some(at(nanos))), "{name}={value}"),
                    None => assert!(result.is_err(), "{name}={value}"),
                }
            }
        }
    }

    #[test]
    fn claims_wrongly_typed_registered_claims_error() {
        for value in ["null", r#""1700000000""#, "true", "[]", "{}"] {
            let claims = claims_of(&format!(
                r#","nbf":{value},"iat":{value},"iss":{value},"jti":{value}"#
            ));
            for (name, error) in [
                ("nbf", claims.nbf().unwrap_err()),
                ("iat", claims.iat().unwrap_err()),
            ] {
                assert_eq!(
                    error,
                    JwtClaimError::InvalidValue(name.to_owned()),
                    "{value}"
                );
            }
            if value.starts_with('"') {
                assert_eq!(claims.iss(), Ok(Some("1700000000")));
            } else {
                for (name, result) in [("iss", claims.iss()), ("jti", claims.jti())] {
                    assert_eq!(
                        result,
                        Err(JwtClaimError::InvalidValue(name.to_owned())),
                        "{value}"
                    );
                }
            }
            // The raw value stays readable.
            assert!(claims.claim("nbf").unwrap().is_some());
        }
        let claims = claims_of(r#","iss":1,"jti":["id"]"#);
        assert_eq!(claims.iss(), Err(JwtClaimError::InvalidValue("iss".into())));
        assert_eq!(claims.jti(), Err(JwtClaimError::InvalidValue("jti".into())));
        let claims = claims_of(r#","nbf":"later""#);
        assert_eq!(claims.nbf(), Err(JwtClaimError::InvalidValue("nbf".into())));
    }

    #[test]
    fn claims_duplicates_are_not_resolved() {
        let claims = claims_of(r#","x":1,"iat":1,"x":2,"iat":2,"jti":"a","jti":"b""#);
        assert_eq!(claims.claim("x"), Err(JwtClaimError::Duplicate("x".into())));
        assert_eq!(claims.iat(), Err(JwtClaimError::Duplicate("iat".into())));
        assert_eq!(claims.jti(), Err(JwtClaimError::Duplicate("jti".into())));
        assert_eq!(
            claims.claim("sub").unwrap().unwrap(),
            "spiffe://example.org/service"
        );
    }

    #[test]
    fn claims_nested_duplicate_members_are_not_resolved() {
        let claims = claims_of(
            r#","act":{"sub":"spiffe://example.org/admin","sub":"spiffe://example.org/user"},"groups":[{"role":"a-canary","role":"b-canary"}],"deep":{"a":{"b":1,"b":2}},"ok":{"a":{"x":1},"b":{"x":2}},"jti":"id-1""#,
        );
        for name in ["act", "groups", "deep"] {
            let err = claims.claim(name).unwrap_err();
            assert_eq!(err, JwtClaimError::DuplicateMember(name.into()));
            let text = format!("{err} {err:?}");
            for leaked in ["admin", "user", "role", "canary", "\"b\""] {
                assert!(!text.contains(leaked), "{leaked} in {text}");
            }
        }
        // The same name in different objects is not a duplicate, and sibling
        // claims stay readable.
        let ok = claims.claim("ok").unwrap().unwrap();
        assert_eq!(ok.pointer("/b/x").unwrap(), 2);
        assert_eq!(claims.jti(), Ok(Some("id-1")));
        assert_eq!(
            claims.claim("sub").unwrap().unwrap(),
            "spiffe://example.org/service"
        );
    }

    #[test]
    fn claims_unrepresentable_values_are_isolated() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        for value in ["1e400", "-1e400", r#""\ud800""#, deep.as_str()] {
            let claims = claims_of(&format!(r#","x":{value},"iat":{value},"jti":"id-1""#));
            assert_eq!(
                claims.claim("x"),
                Err(JwtClaimError::Unrepresentable("x".into()))
            );
            assert_eq!(
                claims.iat(),
                Err(JwtClaimError::Unrepresentable("iat".into()))
            );
            assert_eq!(claims.jti(), Ok(Some("id-1")));
        }
    }

    #[test]
    fn claims_unreadable_claim_set() {
        let header = r#"{"alg":"ES256","kid":"k1"}"#;
        let array = mk_token(
            header,
            r#"["spiffe://example.org/service","aud1",4294967295]"#,
        );

        let claims_bytes = [format!("{{{REQUIRED},\"x\":\"").as_bytes(), &[0xff], b"\"}"].concat();
        let invalid_utf8 = {
            use base64ct::{Base64UrlUnpadded, Encoding as _};
            format!(
                "{}.{}.sig",
                Base64UrlUnpadded::encode_string(header.as_bytes()),
                Base64UrlUnpadded::encode_string(&claims_bytes)
            )
        };

        // An array claim set is rejected (RFC 7519 §7.2).
        assert!(matches!(
            JwtSvid::parse_insecure(&array),
            Err(JwtSvidError::InvalidJson(_))
        ));

        {
            let svid = JwtSvid::parse_insecure(&invalid_utf8).unwrap();
            let claims = svid.claims();
            assert_eq!(claims.sub(), "spiffe://example.org/service");
            assert_eq!(claims.aud(), &["aud1".to_owned()]);
            assert_eq!(claims.claim("sub"), Err(JwtClaimError::UnreadableClaimSet));
            assert_eq!(claims.nbf(), Err(JwtClaimError::UnreadableClaimSet));
            assert_eq!(claims.iss(), Err(JwtClaimError::UnreadableClaimSet));
        }
    }

    #[test]
    fn claims_debug_lists_names_not_values() {
        let svid = JwtSvid::parse_insecure(&mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            &format!(r#"{{{REQUIRED},"jti":"jti-value-must-not-leak","private":{{"note":"value-must-not-leak"}}}}"#),
        ))
        .unwrap();
        for debug in [format!("{:?}", svid.claims()), format!("{svid:?}")] {
            assert!(debug.contains("\"jti\""), "{debug}");
            assert!(debug.contains("\"private\""), "{debug}");
            assert!(!debug.contains("must-not-leak"), "{debug}");
        }
    }

    #[test]
    fn claim_error_display_names_claim_only() {
        assert_eq!(
            JwtClaimError::InvalidValue("iat".into()).to_string(),
            "JWT claim 'iat' has an invalid type or value"
        );
    }

    #[test]
    fn parse_insecure_rejects_empty_audience_array() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":[],"exp":4294967295}"#,
        );

        let error = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(error, JwtSvidError::InvalidJson(_)));
    }

    #[test]
    fn parse_insecure_rejects_missing_kid() {
        let token = mk_token(
            r#"{"alg":"ES256"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(err, JwtSvidError::MissingKeyId));
    }

    #[test]
    fn parse_insecure_rejects_invalid_typ() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1","typ":"NOPE"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidTyp));
    }

    #[test]
    fn parse_insecure_rejects_unsupported_alg() {
        let token = mk_token(
            r#"{"alg":"HS256","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(err, JwtSvidError::UnsupportedAlgorithm));
    }

    #[test]
    fn parse_insecure_accepts_es512_alg() {
        let token = mk_token(
            r#"{"alg":"ES512","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":4294967295}"#,
        );

        let svid = JwtSvid::parse_insecure(&token).unwrap();
        assert_eq!(svid.alg, JwtAlg::ES512);
    }

    #[test]
    fn parse_insecure_rejects_bad_format() {
        let err = JwtSvid::parse_insecure("a.b").unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidJwtFormat));
    }

    #[test]
    fn parse_insecure_rejects_bad_base64() {
        let err = JwtSvid::parse_insecure("!!!.!!!.sig").unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidBase64));
    }

    #[test]
    fn parse_insecure_rejects_invalid_json() {
        let claims = r#"{"sub":,"aud":"aud1","exp":4294967295}"#; // invalid JSON
        let token = mk_token(r#"{"alg":"ES256","kid":"k1"}"#, claims);

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        let JwtSvidError::InvalidJson(error) = err else {
            panic!("invalid claims JSON should return a JSON error");
        };

        // The kind is this crate's; the exact position is the JSON parser's.
        assert_eq!(error.kind(), JwtSvidJsonErrorKind::Syntax);
        assert_eq!(error.line(), 1);
        assert!(error.column() <= claims.len(), "{error:?}");
        assert_eq!(
            error.to_string(),
            format!(
                "invalid JSON syntax at line {} column {}",
                error.line(),
                error.column()
            )
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    // RFC 7519 §7.2: the header and the claim set must be JSON objects. A derived
    // struct would otherwise be filled from an array by position.
    #[test]
    fn parse_insecure_rejects_json_arrays() {
        let header = r#"{"alg":"ES256","kid":"k1"}"#;
        let claims = r#"{"sub":"spiffe://example.org/w","aud":"a","exp":4102444800}"#;
        for token in [
            mk_token(r#"["k1","JWT","ES256"]"#, claims),
            mk_token(header, r#"["spiffe://example.org/w","a",4102444800]"#),
        ] {
            for result in [
                JwtSvid::parse_insecure(&token),
                JwtSvid::from_workload_api_token(&token),
            ] {
                let err = result.unwrap_err();
                let JwtSvidError::InvalidJson(error) = err else {
                    panic!("expected a JSON error, got {err:?}");
                };
                assert_eq!(error.kind(), JwtSvidJsonErrorKind::Data);
            }
        }
    }

    #[test]
    fn parse_insecure_json_error_kinds() {
        for (claims, kind, line) in [
            (
                r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":"x"}"#,
                JwtSvidJsonErrorKind::Data,
                1,
            ),
            (
                r#"{"sub":"spiffe://example.org/service","aud":"aud1""#,
                JwtSvidJsonErrorKind::Eof,
                1,
            ),
            (
                "{\n\"sub\":\"spiffe://example.org/service\",\n\"aud\":\"aud1\",\n\"exp\":\"x\"}",
                JwtSvidJsonErrorKind::Data,
                4,
            ),
        ] {
            let token = mk_token(r#"{"alg":"ES256","kid":"k1"}"#, claims);
            let err = JwtSvid::parse_insecure(&token).unwrap_err();
            let JwtSvidError::InvalidJson(error) = err else {
                panic!("expected a JSON error, got {err:?}");
            };
            assert_eq!((error.kind(), error.line()), (kind, line));
            assert!(error.column() <= claims.len(), "{error:?}");
        }
    }

    #[test]
    fn parse_insecure_rejects_invalid_sub() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            r#"{"sub":"not-a-spiffe-id","aud":"aud1","exp":4294967295}"#,
        );

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidSubject(_)));
    }

    #[test]
    fn parse_insecure_rejects_invalid_exp() {
        let token = mk_token(
            r#"{"alg":"ES256","kid":"k1"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"aud1","exp":"nope"}"#,
        );

        let err = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidJson(_)));
    }
}

#[expect(
    clippy::expect_used,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "https://github.com/rust-lang/rust-clippy/issues/16476"
)]
#[cfg(all(
    test,
    any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs")
))]
mod test {
    use super::*;
    use crate::bundle::jwt::JwtBundleSet;

    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::pkcs8::EncodePrivateKey as _;
    use p256::elliptic_curve::Generate as _;
    use std::time::UNIX_EPOCH;

    fn b64u(data: &[u8]) -> String {
        Base64UrlUnpadded::encode_string(data)
    }

    /// Build a minimal ES256 public JWK JSON with `kid`.
    ///
    /// Shape matches what `jsonwebtoken::jwk::Jwk` expects:
    /// { "kty":"EC", "crv":"P-256", "x":"...", "y":"...", "alg":"ES256", "use":"sig", "kid":"..." }
    fn make_es256_public_jwk_json(signing_key: &SigningKey, kid: &str) -> Vec<u8> {
        let verifying_key = signing_key.verifying_key();
        let point = verifying_key.to_sec1_point(false); // uncompressed form

        let x = point.x().expect("x coordinate missing");
        let y = point.y().expect("y coordinate missing");

        serde_json::to_vec(&serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64u(x),
            "y": b64u(y),
            "alg": "ES256",
            "use": "sig",
            "kid": kid,
        }))
        .expect("JWK should serialize")
    }

    fn new_es256_authority_and_encoding_key(kid: &str) -> (JwtAuthority, EncodingKey) {
        // Stable ES256 keypair
        let signing_key = SigningKey::generate();

        // jsonwebtoken expects a DER-encoded EC private key for signing (PKCS#8 works well here).
        let pkcs8_der = signing_key
            .to_pkcs8_der()
            .expect("pkcs8 der should serialize");
        let encoding_key = EncodingKey::from_ec_der(pkcs8_der.as_bytes());

        // Public JWK JSON for verification side
        let jwk_json = make_es256_public_jwk_json(&signing_key, kid);
        let authority =
            JwtAuthority::from_jwk_json(&jwk_json).expect("authority should parse from JWK JSON");

        (authority, encoding_key)
    }

    #[test]
    fn test_parse_and_validate_jwt_svid() {
        let test_key_id = "test-key-id";

        let (authority, encoding_key) = new_es256_authority_and_encoding_key(test_key_id);

        let target_audience = vec!["audience".to_owned()];

        // generate signed token
        let token = generate_token(
            target_audience.clone(),
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some(test_key_id.to_string()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );

        // create a new source of JWT bundles
        let mut bundle_source = JwtBundleSet::default();
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);

        bundle.add_jwt_authority(authority);
        bundle_source.add_bundle(bundle);

        // parse and validate JWT-SVID from signed token
        let jwt_svid = JwtSvid::parse_and_validate(&token, &bundle_source, &["audience"]).unwrap();

        assert_eq!(
            jwt_svid.spiffe_id,
            SpiffeId::new("spiffe://example.org/service").unwrap()
        );
        assert_eq!(jwt_svid.audience(), &target_audience);
        assert_eq!(jwt_svid.token(), token);
    }

    #[test]
    fn test_parse_jwt_svid_with_unsupported_algorithm() {
        let target_audience = vec!["audience".to_owned()];

        // HS256 is not in your SUPPORTED_ALGORITHMS => should error
        let token = generate_token(
            target_audience,
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some("some_key_id".to_string()),
            0xFFFF_FFFF,
            Algorithm::HS256,
            &EncodingKey::from_secret("secret".as_ref()).unwrap(),
        );

        let result = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(result, JwtSvidError::UnsupportedAlgorithm));
    }

    #[test]
    fn test_parse_and_validate_es512_fails_before_bundle_lookup() {
        // ES512 is accepted by parse_insecure but is currently unsupported by
        // offline verification with jsonwebtoken.
        let token = mk_token(
            r#"{"alg":"ES512","kid":"some_key_id"}"#,
            r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":4294967295}"#,
        );

        // Unsupported algorithm should be reported before bundle lookup errors.
        let bundle_source = JwtBundleSet::default();
        let result =
            JwtSvid::parse_and_validate(&token, &bundle_source, &["audience"]).unwrap_err();
        assert!(matches!(
            result,
            JwtSvidError::BackendUnsupportedAlgorithm(JwtAlg::ES512)
        ));
    }

    #[test]
    fn test_parse_invalid_jwt_svid_without_key_id() {
        // kid is missing, but we still need a valid ES256 token for parse_insecure
        let (_authority, encoding_key) = new_es256_authority_and_encoding_key("ignored-kid");

        let target_audience = vec!["audience".to_owned()];

        let token = generate_token(
            target_audience,
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            None, // no kid
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );

        let result = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(result, JwtSvidError::MissingKeyId));
    }

    #[test]
    fn test_parse_invalid_jwt_svid_with_invalid_header_typ() {
        let (_authority, encoding_key) = new_es256_authority_and_encoding_key("ignored-kid");

        let target_audience = vec!["audience".to_owned()];

        let token = generate_token(
            target_audience,
            "spiffe://example.org/service".to_string(),
            Some("OTHER".to_string()), // invalid typ
            Some("kid".to_string()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );

        let result = JwtSvid::parse_insecure(&token).unwrap_err();
        assert!(matches!(result, JwtSvidError::InvalidTyp));
    }

    #[test]
    fn test_parse_and_validate_jwt_svid_from_expired_token() {
        let test_key_id = "test-key-id";

        let (authority, encoding_key) = new_es256_authority_and_encoding_key(test_key_id);

        let target_audience = vec!["audience".to_owned()];

        // expired token
        let token = generate_token(
            target_audience,
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some(test_key_id.to_string()),
            1, // exp in the past
            Algorithm::ES256,
            &encoding_key,
        );

        let mut bundle_source = JwtBundleSet::default();
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let mut bundle = JwtBundle::new(trust_domain);

        bundle.add_jwt_authority(authority);
        bundle_source.add_bundle(bundle);

        let result =
            JwtSvid::parse_and_validate(&token, &bundle_source, &["audience"]).unwrap_err();

        let JwtSvidError::InvalidToken(error) = result else {
            panic!("expired token should return a verification error");
        };

        assert_eq!(error.kind(), JwtVerificationErrorKind::Expired);
        assert_ne!(error.to_string(), "");
    }

    #[test]
    fn verification_classifies_audience_and_signature_failures() {
        let kid = "classification-key";
        let (authority, encoding_key) = new_es256_authority_and_encoding_key(kid);
        let bundle_source = bundle_source_with(authority);
        let token = generate_token(
            vec!["audience".to_owned()],
            "spiffe://example.org/service".to_owned(),
            Some("JWT".to_owned()),
            Some(kid.to_owned()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );
        // Both entry points report a wrong audience as `InvalidAudience`, like
        // `validate_jwt_token`, not as a verification kind.
        let err = JwtSvid::parse_and_validate(&token, &bundle_source, &["other"]).unwrap_err();
        assert!(matches!(err, JwtSvidError::InvalidAudience { .. }));

        // Replace the signature with a correctly encoded, invalid ES256 signature.
        let (unsigned, _) = token.rsplit_once('.').unwrap();
        let invalid = format!("{unsigned}.{}", b64u(&[0; 64]));
        let err = JwtSvid::parse_and_validate(&invalid, &bundle_source, &["audience"]).unwrap_err();
        let JwtSvidError::InvalidToken(error) = err else {
            panic!("signature mismatch should return a verification error");
        };
        assert_eq!(error.kind(), JwtVerificationErrorKind::InvalidSignature);
        assert_ne!(error.to_string(), "");
    }

    #[test]
    fn unusable_authority_classifies_invalid_public_component() {
        let kid = "unusable-authority";
        let (_, encoding_key) = new_es256_authority_and_encoding_key(kid);
        let token = generate_token(
            vec!["audience".to_owned()],
            "spiffe://example.org/service".to_owned(),
            None,
            Some(kid.to_owned()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );
        // Bundle parsing accepts JWK JSON; decoding its invalid base64 coordinate fails.
        let authority = JwtAuthority::from_jwk_json(
            br#"{"kty":"EC","kid":"unusable-authority","crv":"P-256","x":"!","y":"!"}"#,
        )
        .unwrap();
        let err =
            JwtSvid::parse_and_validate(&token, &bundle_source_with(authority), &["audience"])
                .unwrap_err();
        assert!(matches!(
            err,
            JwtSvidError::InvalidAuthorityKeyComponent("x")
        ));
        let displayed = err.to_string();
        assert_ne!(displayed, "");
        assert!(displayed.contains('x'));
        assert!(
            !displayed.contains('!'),
            "component contents must not enter diagnostics"
        );
    }

    fn generate_token(
        aud: Vec<String>,
        sub: String,
        typ: Option<String>,
        kid: Option<String>,
        exp: i64,
        alg: Algorithm,
        encoding_key: &EncodingKey,
    ) -> String {
        let claims = serde_json::Map::from_iter([
            ("sub".to_owned(), sub.into()),
            ("aud".to_owned(), aud.into()),
            ("exp".to_owned(), exp.into()),
        ]);

        let mut header = Header::new(alg);
        header.typ = typ;
        header.kid = kid;

        encode(&header, &claims, encoding_key).unwrap()
    }

    /// Build an ES256 public JWK JSON with `use = "jwt-svid"` (SPIFFE-compliant).
    ///
    /// Per SPIFFE spec §4.2.2, the `use` field for JWT bundle keys is `"jwt-svid"`
    /// or `"x509-svid"` (not `"sig"` / `"enc"`).
    fn make_es256_public_jwk_json_with_use_jwt_svid(
        signing_key: &SigningKey,
        kid: &str,
    ) -> Vec<u8> {
        let verifying_key = signing_key.verifying_key();
        let point = verifying_key.to_sec1_point(false);

        let x = point.x().expect("x coordinate missing");
        let y = point.y().expect("y coordinate missing");

        serde_json::to_vec(&serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64u(x),
            "y": b64u(y),
            "alg": "ES256",
            "use": "jwt-svid",
            "kid": kid,
        }))
        .expect("JWK should serialize")
    }

    /// Regression test: accept SPIFFE-compliant JWKs with `use = "jwt-svid"`.
    ///
    /// This test protects against rejecting valid SPIFFE JWT bundle keys due to
    /// non-SPIFFE expectations around the JWK `use` field.
    #[test]
    fn test_accepts_jwk_with_use_jwt_svid() {
        let kid = "test-key-id-jwt-svid";

        let signing_key = SigningKey::generate();

        let pkcs8_der = signing_key
            .to_pkcs8_der()
            .expect("PKCS#8 DER serialization should succeed");
        let encoding_key = EncodingKey::from_ec_der(pkcs8_der.as_bytes());

        // Create JWK with SPIFFE-compliant `use`
        let jwk_json = make_es256_public_jwk_json_with_use_jwt_svid(&signing_key, kid);
        let authority = JwtAuthority::from_jwk_json(&jwk_json)
            .expect("issue regression: should accept JWK with use=jwt-svid");

        // Bundle set for trust domain
        let trust_domain = TrustDomain::new("example.org").expect("valid trust domain");
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(authority);

        let mut bundle_set = JwtBundleSet::default();
        bundle_set.add_bundle(bundle);

        let target_audience = vec!["audience".to_owned()];

        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_secs()
            + 300;

        let token = generate_token(
            target_audience.clone(),
            "spiffe://example.org/workload".to_string(),
            None,                  // typ
            Some(kid.to_string()), // kid
            exp.try_into().unwrap(),
            Algorithm::ES256,
            &encoding_key,
        );

        let svid = JwtSvid::parse_and_validate(&token, &bundle_set, &["audience"])
            .expect("issue regression: JWT-SVID signed by use=jwt-svid key should validate");

        assert_eq!(
            svid.spiffe_id().to_string(),
            "spiffe://example.org/workload"
        );
        assert_eq!(svid.audience(), &target_audience);
    }

    /// Security test: JWT `aud` claim array size must be bounded to prevent `DoS` attacks.
    ///
    /// This test verifies that tokens with excessive `aud` claim values are rejected,
    /// preventing `DoS` attacks through excessive memory allocation. The limit applies
    /// to the token's `aud` claim content, not the caller's `expected_audience` parameter.
    #[test]
    fn test_jwt_audience_claim_size_limit() {
        let kid = "test-key-id";
        let signing_key = SigningKey::generate();
        let pkcs8_der = signing_key
            .to_pkcs8_der()
            .expect("PKCS#8 DER serialization should succeed");
        let encoding_key = EncodingKey::from_ec_der(pkcs8_der.as_bytes());

        let jwk_json = make_es256_public_jwk_json_with_use_jwt_svid(&signing_key, kid);
        let authority = JwtAuthority::from_jwk_json(&jwk_json).expect("valid JWK JSON");

        let trust_domain = TrustDomain::new("example.org").expect("valid trust domain");
        let mut bundle = JwtBundle::new(trust_domain);
        bundle.add_jwt_authority(authority);

        let mut bundle_set = JwtBundleSet::default();
        bundle_set.add_bundle(bundle);

        // Use a near-future expiration to avoid boundary flakiness around "now".
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_secs()
            .saturating_add(60)
            .try_into()
            .unwrap();

        // Test with excessive `aud` claim values in token (MAX_JWT_AUDIENCE_COUNT is 32, so 33 should trigger)
        let excessive_audiences: Vec<String> = (0..33).map(|i| format!("aud{i}")).collect();
        let oversized_token = generate_token(
            excessive_audiences,
            "spiffe://example.org/workload".to_string(),
            None,
            Some(kid.to_string()),
            exp,
            Algorithm::ES256,
            &encoding_key,
        );

        // Should reject token with excessive `aud` claim values during parsing
        // (before expensive signature verification)
        let result = JwtSvid::parse_and_validate(&oversized_token, &bundle_set, &["aud0"]);
        assert!(
            matches!(result, Err(JwtSvidError::InvalidJson(_))),
            "should reject token with excessive `aud` claim array size during deserialization"
        );

        // Also verify parse_insecure rejects it early
        let result_insecure = JwtSvid::parse_insecure(&oversized_token);
        assert!(
            matches!(result_insecure, Err(JwtSvidError::InvalidJson(_))),
            "parse_insecure should reject oversized `aud` claim during deserialization"
        );

        // Verify that large expected_audience arrays from caller are still accepted (not rejected due to size)
        // Create a token with an audience that matches one in the large expected_audience list
        let matching_audience = "expected50".to_string();
        let matching_token_audiences = vec![matching_audience];
        let matching_token = generate_token(
            matching_token_audiences,
            "spiffe://example.org/workload".to_string(),
            None,
            Some(kid.to_string()),
            exp,
            Algorithm::ES256,
            &encoding_key,
        );

        // Large expected_audience parameter should not cause rejection - validation should succeed
        let large_expected_audiences: Vec<String> =
            (0..100).map(|i| format!("expected{i}")).collect();
        let result =
            JwtSvid::parse_and_validate(&matching_token, &bundle_set, &large_expected_audiences);
        assert!(
            result.is_ok(),
            "large expected_audience array should be accepted when audiences match"
        );
    }

    fn bundle_source_with(authority: JwtAuthority) -> JwtBundleSet {
        let mut bundle = JwtBundle::new(TrustDomain::new("example.org").unwrap());
        bundle.add_jwt_authority(authority);
        let mut bundle_source = JwtBundleSet::default();
        bundle_source.add_bundle(bundle);
        bundle_source
    }

    /// Algorithm-confusion: a symmetric `HS256` token must never be accepted
    /// against an asymmetric (EC) bundle key, even when the attacker uses the
    /// public key bytes as the HMAC secret (the classic JWT alg-confusion attack).
    ///
    /// `HS256` is not part of the SPIFFE JWT-SVID profile, so it is rejected
    /// outright before any bundle lookup or signature verification.
    #[test]
    fn parse_and_validate_rejects_hs256_token_against_asymmetric_bundle() {
        let kid = "k1";
        let (authority, _ec_key) = new_es256_authority_and_encoding_key(kid);

        // Forge an HS256 token whose HMAC secret is the bundle's public JWK bytes.
        let hs_token = generate_token(
            vec!["audience".to_owned()],
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some(kid.to_string()),
            0xFFFF_FFFF,
            Algorithm::HS256,
            &EncodingKey::from_secret(authority.jwk_json()).unwrap(),
        );

        let bundle_source = bundle_source_with(authority);

        let err =
            JwtSvid::parse_and_validate(&hs_token, &bundle_source, &["audience"]).unwrap_err();
        assert!(
            matches!(err, JwtSvidError::UnsupportedAlgorithm),
            "HS256 must be rejected outright, never verified against an asymmetric key; got {err:?}"
        );
    }

    /// Key-family mismatch: an `ES256` token referencing a `kid` whose bundle
    /// authority is an RSA key must fail. The declared algorithm comes from the
    /// token header; verification must not silently succeed across key families.
    #[test]
    fn parse_and_validate_rejects_ec_token_against_rsa_bundle_key() {
        let kid = "rsa-mismatch-kid";

        // Genuine ES256 token (header alg = ES256).
        let (_ec_authority, encoding_key) = new_es256_authority_and_encoding_key(kid);
        let token = generate_token(
            vec!["audience".to_owned()],
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some(kid.to_string()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );

        // Bundle authority under the same kid is an RSA public key (RFC 7517 A.1).
        let rsa_jwk = format!(
            r#"{{"kty":"RSA","kid":"{kid}","use":"jwt-svid","alg":"RS256","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}}"#
        );
        let authority =
            JwtAuthority::from_jwk_json(rsa_jwk.as_bytes()).expect("valid RSA JWK JSON");

        let bundle_source = bundle_source_with(authority);

        let err = JwtSvid::parse_and_validate(&token, &bundle_source, &["audience"]).unwrap_err();
        assert!(
            matches!(
                err,
                JwtSvidError::AuthorityAlgorithmMismatch {
                    authority: JwtAlg::RS256,
                    token: JwtAlg::ES256,
                }
            ),
            "ES256 token must not verify against an RSA bundle key; got {err:?}"
        );
    }

    /// A symmetric `oct` JWK present in the bundle must not create an acceptance
    /// path for an asymmetric (`ES256`) token. Even if such a key is configured
    /// under the token's `kid`, verification must fail.
    #[test]
    fn parse_and_validate_rejects_asymmetric_token_against_symmetric_oct_bundle_key() {
        let kid = "oct-kid";

        // Genuine ES256 token.
        let (_ec_authority, encoding_key) = new_es256_authority_and_encoding_key(kid);
        let token = generate_token(
            vec!["audience".to_owned()],
            "spiffe://example.org/service".to_string(),
            Some("JWT".to_string()),
            Some(kid.to_string()),
            0xFFFF_FFFF,
            Algorithm::ES256,
            &encoding_key,
        );

        // Bundle authority under the same kid is a symmetric `oct` key.
        let oct_jwk = format!(
            r#"{{"kty":"oct","kid":"{kid}","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}}"#
        );
        let authority =
            JwtAuthority::from_jwk_json(oct_jwk.as_bytes()).expect("valid oct JWK JSON");

        let bundle_source = bundle_source_with(authority);

        let result = JwtSvid::parse_and_validate(&token, &bundle_source, &["audience"]);
        assert!(
            result.is_err(),
            "symmetric oct key must not validate an asymmetric ES256 token"
        );
    }
}
