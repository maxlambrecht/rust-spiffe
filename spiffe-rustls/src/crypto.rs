use crate::error::Result;
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// Chooses the one crypto provider a built configuration uses.
///
/// In order: the provider set on the builder, the process default
/// ([`CryptoProvider::get_default`]), then the provider of the one enabled backend
/// feature, used for this configuration only. With both `ring` and `aws-lc-rs`
/// enabled there is no single backend, so the caller must choose. Never installs a
/// process default.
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
/// Fails with neither or both enabled: feature unification can turn on both (for
/// example a dependency on the `ring` feature next to the application's
/// `aws-lc-rs`), and picking one silently would hide that from the application.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Result<CryptoProvider> {
    Ok(ring_backend::provider())
}

/// The rustls `ring` provider, in one place so the deprecation is scoped to it.
///
/// rustls 0.23.48 deprecates `rustls::crypto::ring::default_provider` because the
/// provider has no post-quantum key exchange. It offers no replacement: the
/// provider's random source and key loader are private, so a `CryptoProvider`
/// cannot be built from the public parts. The `ring` feature therefore keeps
/// calling it. This is `allow`, not `expect`, because rustls versions before
/// 0.23.48, which the manifest still admits, do not warn.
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

/// An enabled backend's provider, for unit tests that need one.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn test_provider() -> Arc<CryptoProvider> {
    Arc::new(test_backend())
}

/// Installs an enabled backend's provider as the process default for unit tests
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

    /// With no explicit provider and no process default, only a single enabled
    /// backend is used; none is `NoCryptoProvider`, both `AmbiguousCryptoProvider`. Unit tests in this
    /// crate do not rely on the process default being unset, so this checks the
    /// backend step directly.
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
