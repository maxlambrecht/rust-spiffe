//! Trust domain policy for federation control.
//!
//! Provides [`TrustDomainPolicy`], which allows you to restrict which
//! trust domains from the bundle set are actually used during certificate verification.
//!
//! The default policy is [`TrustDomainPolicy::AnyInBundleSet`], which accepts any
//! trust domain present in the source bundle set. For non-federated deployments,
//! prefer [`TrustDomainPolicy::LocalOnly`] to restrict verification to the local
//! trust domain.
//!
//! # Examples
//!
//! ```rust
//! use spiffe_rustls::{AllowList, AnyInBundleSet, LocalOnly, TrustDomainPolicy};
//! use std::collections::BTreeSet;
//!
//! // Default: use all bundles from the Workload API (using re-exported variant)
//! let policy = AnyInBundleSet;
//!
//! // Restrict to specific trust domains (using re-exported variant)
//! let mut allowed = BTreeSet::new();
//! allowed.insert("broker.example".try_into().unwrap());
//! allowed.insert("stockmarket.example".try_into().unwrap());
//! let policy = AllowList(allowed);
//!
//! // Only trust a single trust domain (using re-exported variant)
//! let policy = LocalOnly("example.org".try_into().unwrap());
//!
//! // You can also use the full path if preferred
//! let policy = TrustDomainPolicy::AnyInBundleSet;
//! ```

use crate::authorizer::TryIntoAllowListTrustDomain;
use spiffe::TrustDomain;
use std::collections::BTreeSet;

/// Policy for selecting which trust domains to trust during certificate verification.
///
/// When SPIFFE federation is configured, the Workload API delivers trust bundles
/// for multiple trust domains. This policy allows you to restrict which of those
/// bundles are actually used during certificate verification.
///
/// This is a **defense-in-depth** mechanism. The primary trust model comes from
/// the bundle set delivered by the SPIFFE Workload API. This policy provides an
/// additional layer of control over which trust domains are accepted.
///
/// **Default**: `AnyInBundleSet` - use all bundles provided by the Workload API.
/// This accepts any trust domain present in the source bundle set. For non-federated
/// deployments, prefer `LocalOnly(...)`.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::{AllowList, AnyInBundleSet, TrustDomainPolicy};
/// use std::collections::BTreeSet;
///
/// // Default: trust any domain in the bundle set
/// let policy = AnyInBundleSet;
///
/// // Restrict to specific trust domains (using re-exported variant)
/// let mut allowed = BTreeSet::new();
/// allowed.insert("broker.example".try_into().unwrap());
/// let policy = AllowList(allowed);
///
/// // You can also use the full path if preferred
/// let policy = TrustDomainPolicy::default();
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum TrustDomainPolicy {
    /// Default: use all trust domain bundles provided by the Workload API.
    ///
    /// When SPIFFE federation is configured, the Workload API delivers bundles
    /// for multiple trust domains. This policy accepts all of them, allowing
    /// the verifier to automatically select the correct bundle based on the
    /// peer's SPIFFE ID. No additional configuration is needed for federation
    /// to work.
    ///
    /// For non-federated deployments, prefer [`TrustDomainPolicy::LocalOnly`] to
    /// restrict verification to the local trust domain.
    #[default]
    AnyInBundleSet,

    /// Restrict to these trust domains only.
    ///
    /// Only bundles for these trust domains will be used, even if other bundles
    /// are present in the bundle set.
    AllowList(BTreeSet<TrustDomain>),

    /// Only trust the specified trust domain.
    ///
    /// Only bundles for this trust domain will be used, even if the Workload API
    /// provides bundles for other trust domains. This restricts certificate
    /// verification to a single trust domain.
    LocalOnly(TrustDomain),

    /// Only trust the trust domain of the workload's own X509-SVID.
    ///
    /// The trust domain is read from the SVID of the source's current accepted
    /// revision, so callers need not repeat it and it follows source updates.
    /// Like [`TrustDomainPolicy::LocalOnly`], bundles for other trust domains
    /// are ignored.
    ///
    /// Fails closed: when the source has no usable SVID, no material is
    /// available and every handshake fails, exactly as for the other policies.
    /// [`TrustDomainPolicy::allows`] cannot see the source and always returns
    /// `false` for this variant.
    OwnTrustDomain,
}

impl TrustDomainPolicy {
    /// Creates an [`TrustDomainPolicy::AllowList`] from trust domain names.
    ///
    /// Accepts the same inputs as [`crate::authorizer::trust_domains`]: bare
    /// trust-domain names, pathless SPIFFE ID strings, and [`TrustDomain`]
    /// values. An empty iterator yields a policy that allows no trust domain.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::AuthorizerConfig`] if an entry is invalid,
    /// including a SPIFFE ID with a path.
    pub fn allow_list<I>(domains: I) -> crate::Result<Self>
    where
        I: IntoIterator,
        I::Item: TryIntoAllowListTrustDomain,
    {
        let mut allowed = BTreeSet::new();
        for domain in domains {
            allowed.insert(domain.try_into_allow_list_trust_domain()?);
        }
        Ok(Self::AllowList(allowed))
    }

    /// Checks if a trust domain is allowed by this policy.
    ///
    /// Returns `false` for [`TrustDomainPolicy::OwnTrustDomain`], which depends
    /// on the source's current SVID and is resolved only during verification.
    pub fn allows(&self, trust_domain: &TrustDomain) -> bool {
        match self {
            Self::AnyInBundleSet => true,
            Self::AllowList(allowed) => allowed.contains(trust_domain),
            Self::LocalOnly(local) => trust_domain == local,
            Self::OwnTrustDomain => false,
        }
    }

    /// Like [`Self::allows`], resolving `OwnTrustDomain` against the trust
    /// domain of the SVID in the material snapshot being used.
    pub(crate) fn allows_for(&self, trust_domain: &TrustDomain, svid_domain: &TrustDomain) -> bool {
        match self {
            Self::OwnTrustDomain => trust_domain == svid_domain,
            _ => self.allows(trust_domain),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_any_in_bundle_set() {
        let policy = TrustDomainPolicy::AnyInBundleSet;
        let td1 = TrustDomain::new("example.org").unwrap();
        let td2 = TrustDomain::new("other.org").unwrap();

        assert!(policy.allows(&td1));
        assert!(policy.allows(&td2));
    }

    #[test]
    fn test_allow_list() {
        let td1 = TrustDomain::new("example.org").unwrap();
        let td2 = TrustDomain::new("other.org").unwrap();
        let td3 = TrustDomain::new("third.org").unwrap();

        let mut allowed = BTreeSet::new();
        allowed.insert(td1.clone());
        allowed.insert(td2.clone());

        let policy = TrustDomainPolicy::AllowList(allowed);
        assert!(policy.allows(&td1));
        assert!(policy.allows(&td2));
        assert!(!policy.allows(&td3));
    }

    #[test]
    fn allow_list_constructor_matches_trust_domains_inputs() {
        let td = |s| TrustDomain::new(s).unwrap();
        let policy =
            TrustDomainPolicy::allow_list(["example.org", "spiffe://other.org", "third.org"])
                .unwrap();
        assert!(policy.allows(&td("example.org")));
        assert!(policy.allows(&td("other.org")));
        assert!(policy.allows(&td("third.org")));
        assert!(!policy.allows(&td("fourth.org")));
        assert!(TrustDomainPolicy::allow_list([td("example.org")])
            .unwrap()
            .allows(&td("example.org")));
        assert!(!TrustDomainPolicy::allow_list(Vec::<String>::new())
            .unwrap()
            .allows(&td("example.org")));
    }

    #[test]
    fn allow_list_constructor_rejects_what_trust_domains_rejects() {
        for bad in [
            "spiffe://example.org/workload",
            "spiffe://example.org/",
            "not a td",
        ] {
            assert!(matches!(
                TrustDomainPolicy::allow_list([bad]),
                Err(crate::Error::AuthorizerConfig(_))
            ));
            crate::authorizer::trust_domains([bad]).unwrap_err();
        }
    }

    #[test]
    fn own_trust_domain_resolves_only_against_the_svid_domain() {
        let own = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();
        let policy = TrustDomainPolicy::OwnTrustDomain;
        assert!(policy.allows_for(&own, &own));
        assert!(!policy.allows_for(&other, &own));
        assert!(!policy.allows(&own));
    }

    #[test]
    fn test_local_only() {
        let local = TrustDomain::new("example.org").unwrap();
        let other = TrustDomain::new("other.org").unwrap();

        let policy = TrustDomainPolicy::LocalOnly(local.clone());
        assert!(policy.allows(&local));
        assert!(!policy.allows(&other));
    }
}
