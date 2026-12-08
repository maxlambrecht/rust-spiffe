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
///         // parse authority.jwk_json(), build the key, run the
///         // algorithm's EVP verify over signed_bytes and signature
/// #       let _ = (algorithm, authority, signed_bytes, signature);
/// #       Ok(())
///     }
/// }
/// ```
pub trait JwtSignatureVerifier {
    /// Verify `signature` over `signed_bytes` with the authority key.
    ///
    /// `signed_bytes` is the ASCII `base64url(header).base64url(claims)` text
    /// of the compact JWS, exactly the bytes covered by the signature.
    /// `signature` is the decoded signature segment.
    ///
    /// `algorithm` is the token's `alg` header, already checked against the
    /// algorithms the SPIFFE JWT-SVID specification permits, and the authority
    /// key has already passed this crate's JWK policy (curve, RSA modulus
    /// size, purpose). An implementation should reject algorithms it does not
    /// support rather than accept the token.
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
