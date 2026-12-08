//! X.509 bundle and JWT bundle types.

use crate::spiffe_id::TrustDomain;
use std::error::Error;
use std::sync::Arc;

#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "x509")]
pub mod x509;

/// Represents a source of bundles queryable by [`TrustDomain`].
pub trait BundleSource {
    /// The bundle type provided by the source.
    type Item: Send + Sync + 'static;

    /// The error type returned by the source.
    type Error: Error + Send + Sync + 'static;

    /// Returns the bundle associated with the given [`TrustDomain`].
    ///
    /// If no bundle is associated with the trust domain, returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns `Err(Self::Error)` if the bundle cannot be retrieved from the underlying source.
    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error>;
}

impl<T: BundleSource + ?Sized> BundleSource for &T {
    type Item = T::Item;
    type Error = T::Error;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error> {
        (**self).bundle_for_trust_domain(trust_domain)
    }
}

impl<T: BundleSource + ?Sized> BundleSource for Box<T> {
    type Item = T::Item;
    type Error = T::Error;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error> {
        (**self).bundle_for_trust_domain(trust_domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    struct OneBundle(TrustDomain, Arc<u8>);

    impl BundleSource for OneBundle {
        type Item = u8;
        type Error = Infallible;

        fn bundle_for_trust_domain(
            &self,
            trust_domain: &TrustDomain,
        ) -> Result<Option<Arc<u8>>, Infallible> {
            Ok((*trust_domain == self.0).then(|| Arc::clone(&self.1)))
        }
    }

    fn lookup<B: BundleSource>(source: B, trust_domain: &TrustDomain) -> Option<Arc<B::Item>> {
        source.bundle_for_trust_domain(trust_domain).ok().flatten()
    }

    // `&T`, `Box<T>` and `Box<dyn BundleSource>` can be passed where a source is taken by
    // value, and return what the inner source returns.
    #[test]
    fn borrowed_and_boxed_sources_forward_to_the_inner_source() {
        let example = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();
        let source = OneBundle(example.clone(), Arc::new(7));
        let boxed: Box<dyn BundleSource<Item = u8, Error = Infallible>> =
            Box::new(OneBundle(example.clone(), Arc::new(7)));

        assert_eq!(lookup(&source, &example).as_deref(), Some(&7));
        assert_eq!(lookup(&source, &other), None);
        assert_eq!(lookup(&boxed, &example).as_deref(), Some(&7));
        assert_eq!(lookup(boxed, &other), None);
        assert_eq!(lookup(Box::new(source), &example).as_deref(), Some(&7));
    }
}
