use crate::error::{Error, Result};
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
/// Returns [`Error::NoCryptoProvider`] when none of these is available, including
/// when both backend features are enabled and nothing chose a provider.
pub(crate) fn resolve_provider(
    explicit: Option<Arc<CryptoProvider>>,
) -> Result<Arc<CryptoProvider>> {
    if let Some(provider) = explicit {
        return Ok(provider);
    }
    if let Some(provider) = CryptoProvider::get_default() {
        return Ok(Arc::clone(provider));
    }
    backend_provider()
        .map(Arc::new)
        .ok_or(Error::NoCryptoProvider)
}

/// The provider of the one enabled backend feature.
///
/// `None` with neither or both enabled: feature unification can turn on both
/// (for example a dependency on the `ring` default next to the application's
/// `aws-lc-rs`), and picking one silently would hide that from the application.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Option<CryptoProvider> {
    Some(rustls::crypto::ring::default_provider())
}

#[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Option<CryptoProvider> {
    Some(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(not(any(
    all(feature = "ring", not(feature = "aws-lc-rs")),
    all(feature = "aws-lc-rs", not(feature = "ring"))
)))]
const fn backend_provider() -> Option<CryptoProvider> {
    None
}

/// A backend provider for unit tests: `aws-lc-rs` when enabled, else `ring`.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
fn test_backend() -> CryptoProvider {
    #[cfg(feature = "aws-lc-rs")]
    return rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    return rustls::crypto::ring::default_provider();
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

    /// With no explicit provider and no process default, only a single enabled
    /// backend is used; none or both is `NoCryptoProvider`. Unit tests in this
    /// crate do not rely on the process default being unset, so this checks the
    /// backend step directly.
    #[test]
    fn backend_step_needs_exactly_one_backend() {
        let single = cfg!(feature = "ring") != cfg!(feature = "aws-lc-rs");
        assert_eq!(backend_provider().is_some(), single);
    }

    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    #[test]
    fn explicit_provider_wins() {
        let explicit = test_provider();
        let resolved = resolve_provider(Some(Arc::clone(&explicit))).unwrap();
        assert!(Arc::ptr_eq(&resolved, &explicit));
    }
}
