//! Verification policy for the exact selected trusted authority.

use super::{JwtAlg, JwtSvidError};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) fn validate(jwk: &Value, algorithm: JwtAlg) -> Result<(), JwtSvidError> {
    if jwk.get("alg").is_some() {
        let declared = JwtAlg::parse(string(jwk, "alg")?)
            // ES512 is rejected by the shared policy for every verification
            // path; a declared ES512 `alg` is invalid authority metadata.
            .filter(|alg| !matches!(alg, JwtAlg::ES512))
            .ok_or(JwtSvidError::InvalidAuthorityMetadata("alg"))?;
        if declared != algorithm {
            return Err(JwtSvidError::AuthorityAlgorithmMismatch {
                authority: declared,
                token: algorithm,
            });
        }
    }

    let explicit_use = jwk.get("use").is_some();
    if explicit_use && !matches!(string(jwk, "use")?, "sig" | "jwt-svid") {
        return Err(JwtSvidError::UnsupportedAuthorityPurpose);
    }
    if let Some(operations) = jwk.get("key_ops") {
        let operations = operations
            .as_array()
            .ok_or(JwtSvidError::InvalidAuthorityMetadata("key_ops"))?;
        let mut seen = BTreeSet::new();
        for operation in operations {
            let operation = operation
                .as_str()
                .ok_or(JwtSvidError::InvalidAuthorityMetadata("key_ops"))?;
            if !seen.insert(operation) {
                return Err(JwtSvidError::InvalidAuthorityMetadata("key_ops"));
            }
            // Unknown extension operations remain compatible. Known encryption
            // or derivation operations contradict an explicit signature purpose.
            if explicit_use
                && matches!(
                    operation,
                    "encrypt" | "decrypt" | "wrapKey" | "unwrapKey" | "deriveKey" | "deriveBits"
                )
            {
                return Err(JwtSvidError::InvalidAuthorityMetadata("key_ops"));
            }
        }
        if !seen.contains("verify") {
            return Err(JwtSvidError::AuthorityVerificationNotPermitted);
        }
    }

    match algorithm {
        JwtAlg::ES256 => validate_ec::<32>(jwk, algorithm, "P-256"),
        JwtAlg::ES384 => validate_ec::<48>(jwk, algorithm, "P-384"),
        JwtAlg::ES512 => Err(JwtSvidError::BackendUnsupportedAlgorithm(algorithm)),
        JwtAlg::RS256
        | JwtAlg::RS384
        | JwtAlg::RS512
        | JwtAlg::PS256
        | JwtAlg::PS384
        | JwtAlg::PS512 => validate_rsa(jwk),
    }
}

fn string<'a>(jwk: &'a Value, field: &'static str) -> Result<&'a str, JwtSvidError> {
    jwk.get(field)
        .and_then(Value::as_str)
        .ok_or(JwtSvidError::InvalidAuthorityMetadata(field))
}

fn validate_ec<const WIDTH: usize>(
    jwk: &Value,
    algorithm: JwtAlg,
    expected_curve: &str,
) -> Result<(), JwtSvidError> {
    if string(jwk, "kty")? != "EC" {
        return Err(JwtSvidError::InvalidAuthorityMetadata("kty"));
    }
    let curve = string(jwk, "crv")?;
    if !matches!(curve, "P-256" | "P-384" | "P-521" | "Ed25519") {
        return Err(JwtSvidError::InvalidAuthorityMetadata("crv"));
    }
    if curve != expected_curve {
        return Err(JwtSvidError::AuthorityCurveMismatch(algorithm));
    }
    for field in ["x", "y"] {
        // Fixed buffers reject oversized coordinates before allocating for them.
        let mut coordinate = [0; WIDTH];
        let bytes = Base64UrlUnpadded::decode(string(jwk, field)?, &mut coordinate)
            .map_err(|_encoding| JwtSvidError::InvalidAuthorityKeyComponent(field))?;
        if bytes.len() != WIDTH {
            return Err(JwtSvidError::InvalidAuthorityKeyComponent(field));
        }
    }
    // The backend still validates the actual point and signature.
    Ok(())
}

fn rsa_component(jwk: &Value, field: &'static str) -> Result<Vec<u8>, JwtSvidError> {
    let bytes = Base64UrlUnpadded::decode_vec(string(jwk, field)?)
        .map_err(|_encoding| JwtSvidError::InvalidAuthorityKeyComponent(field))?;
    match bytes.first() {
        Some(0) if bytes.len() > 1 => Err(JwtSvidError::NonCanonicalRsaComponent(field)),
        None | Some(0) => Err(JwtSvidError::InvalidAuthorityKeyComponent(field)),
        Some(_) => Ok(bytes),
    }
}

fn validate_rsa(jwk: &Value) -> Result<(), JwtSvidError> {
    if string(jwk, "kty")? != "RSA" {
        return Err(JwtSvidError::InvalidAuthorityMetadata("kty"));
    }
    let modulus = rsa_component(jwk, "n")?;
    // The exponent must be an odd integer in [3, 2^33 - 1], the range the
    // `rsa` and `aws-lc-rs` backends accept (exponent 3 stays supported).
    // Shared policy, checked before any verifier runs: an exponent of 1
    // makes every signature trivially forgeable, and a test verifier built
    // on raw OpenSSL would otherwise accept it.
    let exponent = rsa_component(jwk, "e")?;
    if exponent.len() > 5 {
        return Err(JwtSvidError::InvalidAuthorityKeyComponent("e"));
    }
    let value = exponent
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    if value % 2 == 0 || !(3..=0x1_FFFF_FFFF).contains(&value) {
        return Err(JwtSvidError::InvalidAuthorityKeyComponent("e"));
    }
    // An RSA modulus is a product of two odd primes. The `rsa` backend
    // rejects an even one; a caller-supplied verifier might not.
    if modulus.last().is_none_or(|last| last % 2 == 0) {
        return Err(JwtSvidError::InvalidAuthorityKeyComponent("n"));
    }
    let significant_first_bits = modulus
        .first()
        .and_then(|first| usize::try_from(8 - first.leading_zeros()).ok())
        .ok_or(JwtSvidError::InvalidAuthorityKeyComponent("n"))?;
    let bits = modulus
        .len()
        .checked_sub(1)
        .and_then(|bytes| bytes.checked_mul(8))
        .and_then(|bits| bits.checked_add(significant_first_bits))
        .ok_or(JwtSvidError::InvalidAuthorityKeyComponent("n"))?;
    if bits < 2048 {
        return Err(JwtSvidError::WeakRsaAuthority(bits));
    }
    // No shared upper bound: retain the backend's existing capacity limits.
    Ok(())
}

/// The exact decoded signature length the algorithm and authority key require:
/// 64 bytes for ES256, 96 for ES384, and the modulus size in bytes for RSA.
/// Checked in shared code before either verification path runs.
///
/// Only called on a JWK that `validate` already accepted, so its errors are
/// unreachable in practice; they keep the function total.
pub(super) fn signature_length(jwk: &Value, algorithm: JwtAlg) -> Result<usize, JwtSvidError> {
    match algorithm {
        // Raw R || S, each component padded to the coordinate width.
        JwtAlg::ES256 => Ok(64),
        JwtAlg::ES384 => Ok(96),
        JwtAlg::ES512 => Err(JwtSvidError::BackendUnsupportedAlgorithm(algorithm)),
        // PKCS#1 v1.5 and PSS signatures are always exactly the modulus size.
        JwtAlg::RS256
        | JwtAlg::RS384
        | JwtAlg::RS512
        | JwtAlg::PS256
        | JwtAlg::PS384
        | JwtAlg::PS512 => Ok(rsa_component(jwk, "n")?.len()),
    }
}
