use crate::error::Result;
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// Chooses the one crypto provider a built configuration uses, in the order that the crate
/// docs describe. Never installs a process default.
///
/// ## Errors
///
/// Returns [`crate::Error::NoCryptoProvider`] when no backend feature is enabled and
/// [`crate::Error::AmbiguousCryptoProvider`] when both are, if nothing chose a provider.
pub(crate) fn resolve_provider(
    explicit: Option<Arc<CryptoProvider>>,
) -> Result<Arc<CryptoProvider>> {
    if let Some(provider) = explicit {
        return Ok(provider);
    }
    if let Some(provider) = CryptoProvider::get_default() {
        return Ok(Arc::clone(provider));
    }
    backend_provider().map(Arc::new)
}

/// The provider of the one enabled backend feature.
///
/// Fails unless exactly one is enabled. With both, feature unification may have turned on
/// the one the application didn't choose, and picking one silently would hide that.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Result<CryptoProvider> {
    Ok(ring_backend::provider())
}

/// The rustls `ring` provider, in one place so the deprecation is scoped to it.
///
/// rustls 0.23.48 deprecates `rustls::crypto::ring::default_provider` for lacking
/// post-quantum key exchange and offers no replacement: the provider's random source and key
/// loader are private, so a `CryptoProvider` can't be built from the public parts. This is
/// `allow`, not `expect`, because the manifest admits older rustls versions, which don't
/// warn.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub(crate) mod ring_backend {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates the ring provider and has no replacement"
    )]

    use rustls::crypto::CryptoProvider;

    pub(crate) fn provider() -> CryptoProvider {
        rustls::crypto::ring::default_provider()
    }
}

#[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Result<CryptoProvider> {
    Ok(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(all(feature = "ring", feature = "aws-lc-rs"))]
const fn backend_provider() -> Result<CryptoProvider> {
    Err(crate::Error::AmbiguousCryptoProvider)
}

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
const fn backend_provider() -> Result<CryptoProvider> {
    Err(crate::Error::NoCryptoProvider)
}

/// A backend provider for unit tests: `aws-lc-rs` when enabled, else `ring`.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
fn test_backend() -> CryptoProvider {
    #[cfg(feature = "aws-lc-rs")]
    return rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    return ring_backend::provider();
}

/// [`test_backend`] in an `Arc`.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn test_provider() -> Arc<CryptoProvider> {
    Arc::new(test_backend())
}

/// Installs an enabled backend's provider as the process default, for unit tests
/// that build peers through rustls's process-default entry points.
///
/// The library itself never installs one; the `crypto_provider` integration
/// test binary checks that in a process this helper does not run in.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn install_test_default() {
    let _already_installed = test_backend().install_default();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    /// Checks the backend step directly, because the process default may be set in this
    /// test process.
    #[test]
    fn backend_step_needs_exactly_one_backend() {
        let result = backend_provider();
        match (cfg!(feature = "ring"), cfg!(feature = "aws-lc-rs")) {
            (true, true) => assert!(matches!(result, Err(Error::AmbiguousCryptoProvider))),
            (false, false) => assert!(matches!(result, Err(Error::NoCryptoProvider))),
            _ => drop(result.unwrap()),
        }
    }

    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    #[test]
    fn explicit_provider_wins() {
        let explicit = test_provider();
        let resolved = resolve_provider(Some(Arc::clone(&explicit))).unwrap();
        assert!(Arc::ptr_eq(&resolved, &explicit));
    }
}
