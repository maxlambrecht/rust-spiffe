// Cargo features: "jwt-source", "jwt-verify-rust-crypto"
use spiffe::{BundleSource, JwtBundle, JwtSvid, SpiffeId};
use std::error::Error;

/// Accepts `token` only if it is valid for `audience` and its SPIFFE ID is `allowed`.
fn authorize_caller(
    token: &str,
    audience: &str,
    allowed: &SpiffeId,
    bundles: &impl BundleSource<Item = JwtBundle>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    // Authenticate: check the signature, the audience and the validity times.
    let caller = JwtSvid::parse_and_validate(token, bundles, &[audience])?;

    // Authorize: a valid token can come from any trust domain in `bundles`.
    if caller.spiffe_id() != allowed {
        return Err(format!("{} is not allowed", caller.spiffe_id()).into());
    }
    Ok(())
}
