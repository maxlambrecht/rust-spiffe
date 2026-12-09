//! Caller-supplied JWT-SVID signature verification.
//!
//! The [`JwtSignatureVerifier`] trait lets an embedder run the signature check
//! of [`JwtSvid::parse_and_validate_with_verifier`](super::JwtSvid::parse_and_validate_with_verifier)
//! with its own crypto implementation (for example the system OpenSSL module in
//! a FIPS deployment), instead of compiling in a backend through spiffe's
//! `jwt-verify-rust-crypto` or `jwt-verify-aws-lc-rs` features.

use std::error::Error as StdError;
use std::fmt;

use super::JwtAlg;
use crate::bundle::jwt::JwtAuthority;

/// Verifies JWT-SVID signatures with a caller-chosen crypto implementation.
///
/// Implement this trait to verify tokens through
/// [`JwtSvid::parse_and_validate_with_verifier`](super::JwtSvid::parse_and_validate_with_verifier).
/// Everything except the signature check (header, claims, authority, and
/// temporal policy) stays enforced by this crate and is identical across
/// verification backends.
///
/// The trait is deliberately small: an implementation receives the algorithm,
/// the trusted authority key, and the two byte strings of the compact JWS, and
/// answers whether the signature verifies. It holds no state of its own and may
/// be a zero-sized type.
///
/// # Example
///
/// An embedder that already routes every signature operation through the
/// system OpenSSL module implements the trait roughly as:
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
///                 // parse authority.jwk_json(), build the P-256 key, and run
///                 // the algorithm's EVP verify over signed_bytes and the raw
///                 // R || S signature
/// #               let _ = (authority, signed_bytes, signature);
/// #               Err(JwtSignatureError::new("not implemented"))
///             }
///             // Reject every other algorithm instead of accepting the
///             // token: a verifier must fail closed.
///             _ => Err(JwtSignatureError::new("unsupported algorithm")),
///         }
///     }
/// }
/// ```
pub trait JwtSignatureVerifier {
    /// Verify `signature` over `signed_bytes` with the authority key.
    ///
    /// `signed_bytes` is the ASCII `base64url(header).base64url(claims)` text
    /// of the compact JWS, exactly the bytes covered by the signature.
    /// `signature` is the decoded signature segment, and its length has
    /// already been checked against the algorithm and key.
    ///
    /// `algorithm` is the token's `alg` header, already checked against the
    /// algorithms the SPIFFE JWT-SVID specification permits, and the authority
    /// key has already passed this crate's JWK policy (curve, RSA modulus
    /// size and exponent, purpose).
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
    /// Return [`JwtSignatureError`] when the signature does not verify or the
    /// authority key cannot be used. Both reject the token; the distinction is
    /// diagnostic only.
    fn verify_signature(
        &self,
        algorithm: JwtAlg,
        authority: &JwtAuthority,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError>;
}

/// The failure reported by a [`JwtSignatureVerifier`].
///
/// Wrap the backend's own error with [`Self::new`]; spiffe keeps it as the
/// [`source`](std::error::Error::source) of the
/// [`InvalidToken`](super::JwtSvidError::InvalidToken) error reported by
/// [`JwtSvid::parse_and_validate_with_verifier`](super::JwtSvid::parse_and_validate_with_verifier),
/// classified as [`InvalidSignature`](super::JwtVerificationErrorKind::InvalidSignature),
/// so callers can inspect it. `Display` and `Debug` print nothing beyond the
/// failure itself: the backend error text is not written by this crate and may
/// quote token bytes.
pub struct JwtSignatureError {
    source: Box<dyn StdError + Send + Sync + 'static>,
}

impl JwtSignatureError {
    /// Wraps the backend error that made the signature check fail.
    pub fn new(source: impl Into<Box<dyn StdError + Send + Sync + 'static>>) -> Self {
        Self {
            source: source.into(),
        }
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
