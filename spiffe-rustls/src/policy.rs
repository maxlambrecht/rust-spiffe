//! Trust domain policy for federation control.
//!
//! Provides [`TrustDomainPolicy`], which allows you to restrict which
//! trust domains from the bundle set are actually used during certificate verification.
//!
//! The default policy is [`TrustDomainPolicy::any_in_bundle_set`], which accepts any
//! trust domain present in the source bundle set. For non-federated deployments,
//! prefer [`TrustDomainPolicy::own_trust_domain`] to restrict verification to the
//! workload's own trust domain, or [`TrustDomainPolicy::only`] to pin a named one.
//!
//! # Examples
//!
//! ```rust
//! use spiffe_rustls::TrustDomainPolicy;
//!
//! // Default: use all bundles from the Workload API
//! let policy = TrustDomainPolicy::any_in_bundle_set();
//!
//! // Restrict to specific trust domains
//! let policy = TrustDomainPolicy::allow_list(["broker.example", "stockmarket.example"])?;
//!
//! // Only trust the trust domain of the workload's own SVID
//! let policy = TrustDomainPolicy::own_trust_domain();
//!
//! // Pin a single named trust domain
//! let policy = TrustDomainPolicy::only("example.org".try_into()?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::error::TrustDomainPolicyError;
use crate::trust_domain_entry::{parse_entry, TrustDomainEntry};
use spiffe::TrustDomain;
use std::collections::BTreeSet;
use std::fmt;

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
/// Create a policy with one of the constructors. The representation is private,
/// so new kinds of policy can be added without breaking callers.
///
/// **Default**: [`Self::any_in_bundle_set`] - use all bundles provided by the
/// Workload API. This accepts any trust domain present in the source bundle set.
/// For non-federated deployments, prefer [`Self::own_trust_domain`], or
/// [`Self::only`] to pin a named trust domain.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::TrustDomainPolicy;
///
/// // Default: trust any domain in the bundle set
/// let policy = TrustDomainPolicy::default();
///
/// // Restrict to specific trust domains
/// let policy = TrustDomainPolicy::allow_list(["broker.example"])?;
/// # Ok::<(), spiffe_rustls::TrustDomainPolicyError>(())
/// ```
///
/// A policy cannot be queried on its own, because [`Self::own_trust_domain`]
/// depends on the source's current SVID. The verifiers apply it:
///
/// ```compile_fail,E0624
/// use spiffe_rustls::{TrustDomain, TrustDomainPolicy};
///
/// let td = TrustDomain::new("example.org").unwrap();
/// TrustDomainPolicy::default().allows(&td);
/// ```
#[derive(Clone, Default)]
pub struct TrustDomainPolicy {
    kind: PolicyKind,
}

#[derive(Clone, Default)]
enum PolicyKind {
    #[default]
    AnyInBundleSet,
    AllowList(BTreeSet<TrustDomain>),
    Only(TrustDomain),
    OwnTrustDomain,
}

impl TrustDomainPolicy {
    /// Uses all trust domain bundles provided by the Workload API. This is the default.
    ///
    /// When SPIFFE federation is configured, the Workload API delivers bundles
    /// for multiple trust domains. This policy accepts all of them, allowing
    /// the verifier to automatically select the correct bundle based on the
    /// peer's SPIFFE ID. No additional configuration is needed for federation
    /// to work.
    ///
    /// For non-federated deployments, prefer [`Self::own_trust_domain`] to restrict
    /// verification to the workload's own trust domain, or [`Self::only`] to pin a
    /// named one.
    pub const fn any_in_bundle_set() -> Self {
        Self {
            kind: PolicyKind::AnyInBundleSet,
        }
    }

    /// Trusts only the given trust domain.
    ///
    /// Peers from any other trust domain are rejected, and only this trust
    /// domain's bundle is used, even when the Workload API provides bundles for
    /// others. To trust the workload's own trust domain, prefer
    /// [`Self::own_trust_domain`], which follows the source's SVID instead of a
    /// fixed name.
    pub const fn only(trust_domain: TrustDomain) -> Self {
        Self {
            kind: PolicyKind::Only(trust_domain),
        }
    }

    /// Only trusts the trust domain of the workload's own X509-SVID.
    ///
    /// The trust domain is read from the SVID of the source's current accepted
    /// revision, so callers need not repeat it and it follows source updates.
    /// Like [`Self::only`], bundles for other trust domains are ignored.
    ///
    /// Fails closed: when the source has no usable SVID, no material is
    /// available and every handshake fails, exactly as for the other policies.
    pub const fn own_trust_domain() -> Self {
        Self {
            kind: PolicyKind::OwnTrustDomain,
        }
    }

    /// Only trusts the given trust domains.
    ///
    /// Only bundles for these trust domains are used, even if other bundles are
    /// present in the bundle set. Accepts the same inputs as
    /// [`crate::authorizer::trust_domains`]: bare trust-domain names, pathless
    /// SPIFFE ID strings, and [`TrustDomain`] values. An empty iterator yields a
    /// policy that allows no trust domain.
    ///
    /// # Errors
    ///
    /// Returns [`TrustDomainPolicyError::InvalidTrustDomain`] if an entry is
    /// invalid, including a SPIFFE ID with a path.
    pub fn allow_list<I>(domains: I) -> Result<Self, TrustDomainPolicyError>
    where
        I: IntoIterator,
        I::Item: TrustDomainEntry,
    {
        let mut allowed = BTreeSet::new();
        for domain in domains {
            allowed
                .insert(parse_entry(domain).map_err(TrustDomainPolicyError::InvalidTrustDomain)?);
        }
        Ok(Self {
            kind: PolicyKind::AllowList(allowed),
        })
    }

    /// Checks if a trust domain is allowed by this policy.
    ///
    /// Returns `false` for [`Self::own_trust_domain`], which depends on the
    /// source's current SVID; verification uses [`Self::allows_for`].
    pub(crate) fn allows(&self, trust_domain: &TrustDomain) -> bool {
        match &self.kind {
            PolicyKind::AnyInBundleSet => true,
            PolicyKind::AllowList(allowed) => allowed.contains(trust_domain),
            PolicyKind::Only(local) => trust_domain == local,
            PolicyKind::OwnTrustDomain => false,
        }
    }

    /// Like [`Self::allows`], resolving `own_trust_domain` against the trust
    /// domain of the SVID in the material snapshot being used.
    pub(crate) fn allows_for(&self, trust_domain: &TrustDomain, svid_domain: &TrustDomain) -> bool {
        match &self.kind {
            PolicyKind::OwnTrustDomain => trust_domain == svid_domain,
            _ => self.allows(trust_domain),
        }
    }
}

impl fmt::Debug for TrustDomainPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            PolicyKind::AnyInBundleSet => f.write_str("AnyInBundleSet"),
            PolicyKind::AllowList(allowed) => f
                .debug_tuple("AllowList")
                .field(&DomainNames(allowed))
                .finish(),
            PolicyKind::Only(local) => f.debug_tuple("Only").field(&local.as_str()).finish(),
            PolicyKind::OwnTrustDomain => f.write_str("OwnTrustDomain"),
        }
    }
}

/// Formats trust domains as a set of names.
struct DomainNames<'a>(&'a BTreeSet<TrustDomain>);

impl fmt::Debug for DomainNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(self.0.iter().map(TrustDomain::as_str))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn td(name: &str) -> TrustDomain {
        TrustDomain::new(name).unwrap()
    }

    #[test]
    fn test_any_in_bundle_set() {
        for policy in [
            TrustDomainPolicy::any_in_bundle_set(),
            TrustDomainPolicy::default(),
        ] {
            assert!(policy.allows(&td("example.org")));
            assert!(policy.allows(&td("other.org")));
        }
    }

    #[test]
    fn test_allow_list() {
        let policy = TrustDomainPolicy::allow_list([td("example.org"), td("other.org")]).unwrap();
        assert!(policy.allows(&td("example.org")));
        assert!(policy.allows(&td("other.org")));
        assert!(!policy.allows(&td("third.org")));
    }

    #[test]
    fn allow_list_constructor_matches_trust_domains_inputs() {
        let policy =
            TrustDomainPolicy::allow_list(["example.org", "spiffe://other.org", "third.org"])
                .unwrap();
        assert!(policy.allows(&td("example.org")));
        assert!(policy.allows(&td("other.org")));
        assert!(policy.allows(&td("third.org")));
        assert!(!policy.allows(&td("fourth.org")));
        assert!(!TrustDomainPolicy::allow_list(Vec::<String>::new())
            .unwrap()
            .allows(&td("example.org")));
    }

    #[test]
    fn allow_list_accepts_borrowed_collections() {
        let names = vec![String::from("example.org"), String::from("other.org")];
        let domains = vec![td("example.org"), td("other.org")];
        let strs: &[&str] = &["example.org", "other.org"];
        for policy in [
            TrustDomainPolicy::allow_list(&names).unwrap(),
            TrustDomainPolicy::allow_list(&domains).unwrap(),
            TrustDomainPolicy::allow_list(strs).unwrap(),
        ] {
            assert!(policy.allows(&td("example.org")));
            assert!(policy.allows(&td("other.org")));
            assert!(!policy.allows(&td("third.org")));
        }
        let any = |td: &str| spiffe::SpiffeId::new(format!("spiffe://{td}/w")).unwrap();
        for auth in [
            crate::authorizer::trust_domains(&names).unwrap(),
            crate::authorizer::trust_domains(&domains).unwrap(),
            crate::authorizer::trust_domains(strs).unwrap(),
        ] {
            let leaf = rustls::pki_types::CertificateDer::from(&b"leaf"[..]);
            let peer = any("other.org");
            let context = crate::PeerContext::new(&peer, &leaf, crate::PeerRole::Client);
            crate::Authorizer::authorize(&auth, &context).unwrap();
        }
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
                Err(TrustDomainPolicyError::InvalidTrustDomain(_))
            ));
            crate::authorizer::trust_domains([bad]).unwrap_err();
        }
    }

    #[test]
    fn allow_list_errors_convert_into_the_crate_error() {
        fn build(domain: &str) -> crate::Result<TrustDomainPolicy> {
            Ok(TrustDomainPolicy::allow_list([domain])?)
        }

        build("example.org").unwrap();
        assert!(matches!(
            build("not a td"),
            Err(crate::Error::TrustDomainPolicy(
                TrustDomainPolicyError::InvalidTrustDomain(_)
            ))
        ));
    }

    #[test]
    fn invalid_entry_text_includes_its_cause() {
        let cause = TrustDomain::new("not a td").unwrap_err();
        let error = TrustDomainPolicy::allow_list(["not a td"]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("invalid trust domain: not a trust domain name or pathless SPIFFE ID: {cause}")
        );
        let TrustDomainPolicyError::InvalidTrustDomain(entry) = &error;
        let source = std::error::Error::source(entry)
            .and_then(|source| source.downcast_ref::<spiffe::SpiffeIdError>());
        assert_eq!(source, Some(&cause));
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn own_trust_domain_resolves_only_against_the_svid_domain() {
        let own = td("example.org");
        let other = td("other.org");
        let policy = TrustDomainPolicy::own_trust_domain();
        assert!(policy.allows_for(&own, &own));
        assert!(!policy.allows_for(&other, &own));
        assert!(!policy.allows(&own));
    }

    #[test]
    fn other_policies_ignore_the_svid_domain() {
        let own = td("example.org");
        let other = td("other.org");
        assert!(TrustDomainPolicy::any_in_bundle_set().allows_for(&other, &own));
        assert!(!TrustDomainPolicy::only(other.clone()).allows_for(&own, &own));
        assert!(TrustDomainPolicy::only(other.clone()).allows_for(&other, &own));
        assert!(!TrustDomainPolicy::allow_list([other])
            .unwrap()
            .allows_for(&own, &own));
    }

    #[test]
    fn test_only_policy() {
        let policy = TrustDomainPolicy::only(td("example.org"));
        assert!(policy.allows(&td("example.org")));
        assert!(!policy.allows(&td("other.org")));
    }

    #[test]
    fn debug_names_the_policy_and_its_trust_domains() {
        assert_eq!(
            format!("{:?}", TrustDomainPolicy::default()),
            "AnyInBundleSet"
        );
        assert_eq!(
            format!(
                "{:?}",
                TrustDomainPolicy::allow_list(["stockmarket.example", "broker.example"]).unwrap()
            ),
            r#"AllowList({"broker.example", "stockmarket.example"})"#
        );
        assert_eq!(
            format!("{:?}", TrustDomainPolicy::only(td("example.org"))),
            r#"Only("example.org")"#
        );
        assert_eq!(
            format!("{:?}", TrustDomainPolicy::own_trust_domain()),
            "OwnTrustDomain"
        );
    }
}
