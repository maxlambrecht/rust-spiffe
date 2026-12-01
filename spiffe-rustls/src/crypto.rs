use crate::error::{Error, Result};
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// Chooses the one crypto provider a built configuration uses.
///
/// In order: the provider set on the builder, the process default
/// ([`CryptoProvider::get_default`]), then the provider of the enabled backend
/// feature, used for this configuration only. Never installs a process default.
///
/// ## Errors
///
/// Returns [`Error::NoCryptoProvider`] when none of these is available.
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

#[cfg(feature = "ring")]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Option<CryptoProvider> {
    Some(rustls::crypto::ring::default_provider())
}

#[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
#[expect(clippy::unnecessary_wraps, reason = "matches the other backend lanes")]
fn backend_provider() -> Option<CryptoProvider> {
    Some(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
const fn backend_provider() -> Option<CryptoProvider> {
    None
}

/// The enabled backend's provider, for unit tests that need one.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn test_provider() -> Arc<CryptoProvider> {
    Arc::new(backend_provider().expect("a backend feature is enabled"))
}

/// Installs the backend's provider as the process default for unit tests that
/// build peers through rustls's process-default entry points.
///
/// The library itself never installs one; the `crypto_provider` integration
/// test binary checks that in a process this helper does not run in.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn install_test_default() {
    let _already_installed = backend_provider()
        .expect("a backend feature is enabled")
        .install_default();
}
