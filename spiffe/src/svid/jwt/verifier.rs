//! Caller-supplied JWT-SVID signature verification.

use std::error::Error as StdError;
use std::fmt;

use super::JwtAlg;
use crate::bundle::jwt::JwtAuthority;

/// Verifies JWT-SVID signatures with a crypto implementation of your choice, for example the
/// system OpenSSL module in a FIPS deployment.
///
/// Pass it to
/// [`JwtSvid::parse_and_validate_with_verifier`](super::JwtSvid::parse_and_validate_with_verifier),
/// which checks everything except the signature (header, claims, authority and validity times),
/// identically for every verifier.
///
/// # Example
///
/// The outline of a verifier on the system OpenSSL module:
///
/// ```
/// # use spiffe::svid::jwt::{JwtAlg, JwtSignatureError, JwtSignatureVerifier};
/// # use spiffe::bundle::jwt::JwtAuthority;
/// struct SystemOpenSslVerifier;
///
/// impl JwtSignatureVerifier for SystemOpenSslVerifier {
///     fn verify_signature(
///         &self,
///         algorithm: JwtAlg,
///         authority: &JwtAuthority,
///         signed_bytes: &[u8],
///         signature: &[u8],
///     ) -> Result<(), JwtSignatureError> {
///         match algorithm {
///             JwtAlg::ES256 => {
///                 // parse authority.jwk_json(), build the P-256 key, convert
///                 // the raw R || S signature to DER, which EVP expects,
///                 // and run the algorithm's EVP verify over signed_bytes
/// #               let _ = (authority, signed_bytes, signature);
/// #               Err(JwtSignatureError::invalid_signature("not implemented"))
///             }
///             // Reject every other algorithm instead of accepting the
///             // token: a verifier must fail closed.
///             _ => Err(JwtSignatureError::unsupported_algorithm("unsupported algorithm")),
///         }
///     }
/// }
/// ```
pub trait JwtSignatureVerifier {
    /// Verifies `signature` over `signed_bytes` with the authority key.
    ///
    /// - `algorithm` is the token's `alg` header, already checked against the algorithms that the
    ///   SPIFFE JWT-SVID specification permits.
    /// - `authority` has already passed this crate's JWK policy (curve, RSA modulus size and
    ///   exponent, purpose).
    /// - `signed_bytes` is the ASCII `base64url(header).base64url(claims)` text of the compact JWS,
    ///   exactly the bytes covered by the signature.
    /// - `signature` is the decoded signature segment. Its length has already been checked against
    ///   the algorithm and key.
    ///
    /// # Contract
    ///
    /// - `Ok` means the signature was verified with exactly the given
    ///   algorithm and authority key. Anything else, including an unsupported
    ///   algorithm or an unusable key, must return `Err`.
    /// - ECDSA signatures (`ES256`, `ES384`) are raw `R || S`, each component
    ///   zero-padded to the coordinate width, not DER. Validate the point on
    ///   the curve.
    /// - `RS256`, `RS384` and `RS512` use RSASSA-PKCS1-v1_5. `PS256`, `PS384`
    ///   and `PS512` use RSASSA-PSS with MGF1 over the same hash and a salt
    ///   length equal to the hash length.
    /// - Bind the hash to the algorithm: the token must not be able to select
    ///   it.
    /// - Reject algorithms the implementation does not support (`JwtAlg` is
    ///   non-exhaustive) rather than accept the token.
    /// - Never panic: return `Err` for malformed keys or signatures.
    ///
    /// # Errors
    ///
    /// Return a [`JwtSignatureError`] when the signature does not verify, the algorithm is
    /// unsupported, or the authority key cannot be used. Every kind rejects the token.
    fn verify_signature(
        &self,
        algorithm: JwtAlg,
        authority: &JwtAuthority,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError>;
}

/// What made a [`JwtSignatureVerifier`] fail.
///
/// Every kind rejects the token; the distinction is diagnostic.
/// [`JwtSvid::parse_and_validate_with_verifier`](super::JwtSvid::parse_and_validate_with_verifier)
/// returns [`InvalidToken`](super::JwtSvidError::InvalidToken), whose kind is
/// [`InvalidSignature`](super::JwtVerificationErrorKind::InvalidSignature) only for
/// [`InvalidSignature`](JwtSignatureErrorKind::InvalidSignature), and
/// [`Other`](super::JwtVerificationErrorKind::Other) for the rest: a verifier that rejects the
/// algorithm or the key has not seen a forged signature.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum JwtSignatureErrorKind {
    /// The signature does not verify with the authority key.
    InvalidSignature,
    /// The verifier does not support the token's algorithm.
    UnsupportedAlgorithm,
    /// The authority key cannot be used.
    InvalidKey,
}

/// The failure reported by a [`JwtSignatureVerifier`].
///
/// Wrap the backend's own error with the constructor that matches the failure. Callers get this
/// type as the [`source`](std::error::Error::source) of the
/// [`JwtVerificationError`](super::JwtVerificationError) in
/// [`InvalidToken`](super::JwtSvidError::InvalidToken), and the backend's error as the `source` of
/// this type. `Display` and `Debug` leave the backend's error out, because its text may quote token
/// bytes.
pub struct JwtSignatureError {
    kind: JwtSignatureErrorKind,
    source: Box<dyn StdError + Send + Sync + 'static>,
}

impl JwtSignatureError {
    /// Wraps the backend error for a signature that does not verify.
    pub fn invalid_signature(source: impl Into<Box<dyn StdError + Send + Sync + 'static>>) -> Self {
        Self::new_kind(JwtSignatureErrorKind::InvalidSignature, source)
    }

    /// Wraps the backend error for an algorithm the verifier does not support.
    pub fn unsupported_algorithm(
        source: impl Into<Box<dyn StdError + Send + Sync + 'static>>,
    ) -> Self {
        Self::new_kind(JwtSignatureErrorKind::UnsupportedAlgorithm, source)
    }

    /// Wraps the backend error for an authority key that cannot be used.
    pub fn invalid_key(source: impl Into<Box<dyn StdError + Send + Sync + 'static>>) -> Self {
        Self::new_kind(JwtSignatureErrorKind::InvalidKey, source)
    }

    fn new_kind(
        kind: JwtSignatureErrorKind,
        source: impl Into<Box<dyn StdError + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }

    /// The failure category.
    pub const fn kind(&self) -> JwtSignatureErrorKind {
        self.kind
    }
}

impl fmt::Display for JwtSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("jwt signature verification failed")
    }
}

impl fmt::Debug for JwtSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtSignatureError")
    }
}

impl StdError for JwtSignatureError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.source.as_ref())
    }
}
