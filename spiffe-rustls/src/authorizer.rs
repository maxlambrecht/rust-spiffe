//! Authorization abstractions for SPIFFE ID-based access control.

use crate::error::{AuthorizationError, AuthorizerConfigError, Result};
use rustls::pki_types::CertificateDer;
use spiffe::{spiffe_id::SPIFFE_SCHEME, SpiffeId, TrustDomain};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

/// Authorization policy for authenticated peers.
///
/// The verifiers call [`Authorizer::authorize`] **after** the peer certificate
/// chain has been validated against the bundle of the peer's trust domain, the
/// trust-domain policy has accepted that trust domain, and the SPIFFE leaf
/// constraints have passed. Returning an error fails the handshake.
///
/// The call runs inside the TLS handshake, so it should be fast and must not
/// block. Implementations must be thread-safe.
///
/// Closures and functions of type `Fn(&SpiffeId) -> bool` implement this trait;
/// `false` rejects the peer with a generic [`AuthorizationError`].
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::{AuthorizationError, Authorizer, PeerContext};
///
/// /// Accepts only peers that present no intermediate certificates.
/// struct LeafOnly;
///
/// impl Authorizer for LeafOnly {
///     fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
///         if peer.cert_chain().len() == 1 {
///             Ok(())
///         } else {
///             Err(AuthorizationError::new("peer presented intermediate certificates"))
///         }
///     }
/// }
/// ```
pub trait Authorizer: Send + Sync + 'static {
    /// Accepts or rejects the authenticated peer.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorizationError`] whose reason explains the rejection.
    /// The reason is reported in [`crate::Error::UnauthorizedSpiffeId`], in the
    /// rustls handshake error and in logs, so it must not contain secrets.
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError>;
}

/// The side of the TLS connection the authorized peer is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerRole {
    /// The peer is the TLS server; the local side is the client verifying it.
    Server,
    /// The peer is the TLS client; the local side is the server verifying it.
    Client,
}

/// The authenticated peer that an [`Authorizer`] decides on.
///
/// A context is created only by the `spiffe-rustls` verifiers, after the peer
/// has been authenticated.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PeerContext<'a> {
    spiffe_id: &'a SpiffeId,
    cert_chain: &'a [CertificateDer<'a>],
    role: PeerRole,
}

impl<'a> PeerContext<'a> {
    pub(crate) const fn new(
        spiffe_id: &'a SpiffeId,
        cert_chain: &'a [CertificateDer<'a>],
        role: PeerRole,
    ) -> Self {
        Self {
            spiffe_id,
            cert_chain,
            role,
        }
    }

    /// The SPIFFE ID from the URI SAN of the peer's leaf certificate.
    pub const fn spiffe_id(&self) -> &'a SpiffeId {
        self.spiffe_id
    }

    /// The certificate chain as the peer presented it, leaf first.
    ///
    /// When the authorizer runs, the leaf has already been validated against
    /// the bundle of the peer's trust domain, using the presented certificates
    /// as candidate intermediates. The chain is never empty. Certificates after
    /// the leaf that were not needed to build the validated path are included
    /// unchanged; do not assume every entry is part of that path.
    pub const fn cert_chain(&self) -> &'a [CertificateDer<'a>] {
        self.cert_chain
    }

    /// Whether the peer is the TLS server or the TLS client.
    pub const fn role(&self) -> PeerRole {
        self.role
    }
}

impl fmt::Debug for PeerContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerContext")
            .field("spiffe_id", self.spiffe_id)
            .field("cert_chain_len", &self.cert_chain.len())
            .field("role", &self.role)
            .finish()
    }
}

// ---- ergonomic blanket impl (closures / function pointers) ----

impl<F> Authorizer for F
where
    F: Fn(&SpiffeId) -> bool + Send + Sync + 'static,
{
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        if self(peer.spiffe_id()) {
            Ok(())
        } else {
            Err(AuthorizationError::new("rejected by the authorizer"))
        }
    }
}

impl Authorizer for Arc<dyn Authorizer> {
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        (**self).authorize(peer)
    }
}

impl Authorizer for Box<dyn Authorizer> {
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        (**self).authorize(peer)
    }
}

/// Authorizes any authenticated SPIFFE ID under the active trust-domain policy.
///
/// By default (`TrustDomainPolicy::any_in_bundle_set()`), every trust domain in the source
/// bundle set is accepted.
///
/// Builders require an explicit authorizer, so this is chosen deliberately.
/// Production deployments should usually pass a more specific authorizer, such
/// as [`exact`] or [`trust_domains`].
#[must_use]
#[derive(Debug, Clone, Copy, Default)]
pub struct Any;

impl Authorizer for Any {
    fn authorize(&self, _peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        Ok(())
    }
}

/// Authorizes only the exact SPIFFE IDs in the allow list.
#[must_use]
#[derive(Debug, Clone)]
pub struct Exact {
    allowed: BTreeSet<SpiffeId>,
}

impl Exact {
    /// Creates a new `Exact` authorizer.
    ///
    /// If the iterator is empty, the authorizer authorizes nothing.
    ///
    /// # Errors
    ///
    /// Returns `Error::AuthorizerConfig` if any ID cannot be parsed.
    pub fn new<I>(ids: I) -> Result<Self>
    where
        I: IntoIterator,
        I::Item: TryInto<SpiffeId>,
        <I::Item as TryInto<SpiffeId>>::Error: fmt::Display,
    {
        let mut allowed = BTreeSet::new();

        for id in ids {
            let spiffe_id = id
                .try_into()
                .map_err(|e| AuthorizerConfigError::InvalidSpiffeId(e.to_string()))?;
            allowed.insert(spiffe_id);
        }

        Ok(Self { allowed })
    }
}

impl Authorizer for Exact {
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        if self.allowed.contains(peer.spiffe_id()) {
            Ok(())
        } else {
            Err(AuthorizationError::new(
                "SPIFFE ID is not in the exact-match allow list",
            ))
        }
    }
}

/// Authorizes a SPIFFE ID and every SPIFFE ID under its path.
///
/// Matching is on whole path segments within the prefix's trust domain:
/// with the prefix `spiffe://example.org/api`, the IDs
/// `spiffe://example.org/api` and `spiffe://example.org/api/v1` are accepted,
/// while `spiffe://example.org/apiary` and `spiffe://other.org/api` are not.
#[must_use]
#[derive(Debug, Clone)]
pub struct IdPrefix {
    prefix: SpiffeId,
}

impl IdPrefix {
    /// Creates a new `IdPrefix` authorizer.
    ///
    /// # Errors
    ///
    /// Returns `Error::AuthorizerConfig` if the prefix is not a valid SPIFFE ID
    /// or has no path. To accept every SPIFFE ID of a trust domain, use
    /// [`trust_domains`].
    pub fn new<T>(prefix: T) -> Result<Self>
    where
        T: TryInto<SpiffeId>,
        T::Error: fmt::Display,
    {
        let prefix = prefix
            .try_into()
            .map_err(|e| AuthorizerConfigError::InvalidSpiffeId(e.to_string()))?;
        if prefix.path().is_empty() {
            return Err(AuthorizerConfigError::InvalidSpiffeId(
                "ID prefix has no path; use trust_domains to accept a whole trust domain".into(),
            )
            .into());
        }
        Ok(Self { prefix })
    }

    fn matches(&self, id: &SpiffeId) -> bool {
        id.trust_domain() == self.prefix.trust_domain()
            && id
                .path()
                .strip_prefix(self.prefix.path())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

impl Authorizer for IdPrefix {
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        if self.matches(peer.spiffe_id()) {
            Ok(())
        } else {
            Err(AuthorizationError::new(format!(
                "SPIFFE ID is not {} or under its path",
                self.prefix
            )))
        }
    }
}

/// Converts an entry for a [`TrustDomainAllowList`] into a trust domain.
///
/// Implementations for `&str` and `String` accept bare trust-domain names and
/// pathless SPIFFE IDs. A [`TrustDomain`] is accepted directly.
pub trait TryIntoAllowListTrustDomain {
    /// Converts the entry to a validated trust domain for the allow-list.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorizerConfigError`] if the entry is invalid.
    fn try_into_allow_list_trust_domain(
        self,
    ) -> std::result::Result<TrustDomain, AuthorizerConfigError>;
}

impl TryIntoAllowListTrustDomain for &str {
    fn try_into_allow_list_trust_domain(
        self,
    ) -> std::result::Result<TrustDomain, AuthorizerConfigError> {
        if self
            .split_once("://")
            .is_some_and(|(scheme, authority_and_path)| {
                scheme.eq_ignore_ascii_case(SPIFFE_SCHEME) && authority_and_path.contains('/')
            })
        {
            return Err(AuthorizerConfigError::InvalidTrustDomain(
                "SPIFFE ID contains a path".into(),
            ));
        }

        TrustDomain::new(self).map_err(|e| AuthorizerConfigError::InvalidTrustDomain(e.to_string()))
    }
}

impl TryIntoAllowListTrustDomain for String {
    fn try_into_allow_list_trust_domain(
        self,
    ) -> std::result::Result<TrustDomain, AuthorizerConfigError> {
        self.as_str().try_into_allow_list_trust_domain()
    }
}

impl TryIntoAllowListTrustDomain for TrustDomain {
    fn try_into_allow_list_trust_domain(
        self,
    ) -> std::result::Result<TrustDomain, AuthorizerConfigError> {
        Ok(self)
    }
}

/// Authorizes any SPIFFE ID whose trust domain is in the allow-list.
#[must_use]
#[derive(Debug, Clone)]
pub struct TrustDomainAllowList {
    allowed: BTreeSet<TrustDomain>,
}

/// Compatibility alias for [`TrustDomainAllowList`].
///
/// This type was renamed for clarity. New code should use
/// [`TrustDomainAllowList`] directly.
#[deprecated(
    since = "0.4.1",
    note = "Renamed to TrustDomainAllowList; TrustDomains remains as a compatibility alias."
)]
pub type TrustDomains = TrustDomainAllowList;

impl TrustDomainAllowList {
    /// Creates a new `TrustDomainAllowList` authorizer.
    ///
    /// Pass bare trust-domain names, pathless SPIFFE IDs, or [`TrustDomain`] values.
    /// To intentionally extract a domain from a workload SPIFFE ID, pass the result
    /// of [`TrustDomain::new`]. Callers with a custom `TryInto<TrustDomain>` converter
    /// can convert their entries to `TrustDomain` before calling this constructor.
    ///
    /// If the iterator is empty, the authorizer authorizes nothing.
    ///
    /// # Errors
    ///
    /// Returns `Error::AuthorizerConfig` if any entry is invalid or a SPIFFE ID
    /// string contains a path, including a trailing slash.
    pub fn new<I>(domains: I) -> Result<Self>
    where
        I: IntoIterator,
        I::Item: TryIntoAllowListTrustDomain,
    {
        let mut allowed = BTreeSet::new();

        for domain in domains {
            allowed.insert(domain.try_into_allow_list_trust_domain()?);
        }

        Ok(Self { allowed })
    }
}

impl Authorizer for TrustDomainAllowList {
    fn authorize(&self, peer: &PeerContext<'_>) -> std::result::Result<(), AuthorizationError> {
        let trust_domain = peer.spiffe_id().trust_domain();
        if self.allowed.contains(trust_domain) {
            Ok(())
        } else {
            Err(AuthorizationError::new(format!(
                "trust domain {trust_domain} is not in the trust-domain allow list"
            )))
        }
    }
}

/// Returns an authorizer that accepts any authenticated SPIFFE ID.
///
/// The peer's trust domain must be accepted by the configured trust-domain policy.
/// By default (`TrustDomainPolicy::any_in_bundle_set()`), every trust domain in the source
/// bundle set is accepted.
///
/// This is useful when authorization is performed at another layer
/// (e.g., application-level RBAC). Authentication (certificate verification)
/// still applies.
///
/// Builders require an explicit authorizer, so this is chosen deliberately.
/// Production deployments should usually pass a more specific authorizer.
///
/// Returns a zero-sized `Any` value that can be used directly.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::authorizer;
///
/// let auth = authorizer::any();
/// ```
pub const fn any() -> Any {
    Any
}

/// Returns an authorizer that only accepts the exact SPIFFE IDs.
///
/// # Arguments
///
/// * `ids` - An iterator of SPIFFE IDs (or types that can be converted to `SpiffeId`)
///
/// If the iterator is empty, the resulting authorizer will authorize no SPIFFE IDs
/// (every peer is rejected).
///
/// # Errors
///
/// Returns `Error::AuthorizerConfig` if any SPIFFE ID is invalid.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::authorizer;
///
/// // Pass string literals directly - exact() will convert them
/// let auth = authorizer::exact([
///     "spiffe://example.org/payment",
///     "spiffe://example.org/checkout",
/// ])?;
/// # Ok::<(), spiffe_rustls::Error>(())
/// ```
pub fn exact<I>(ids: I) -> Result<Exact>
where
    I: IntoIterator,
    I::Item: TryInto<SpiffeId>,
    <I::Item as TryInto<SpiffeId>>::Error: fmt::Display,
{
    Exact::new(ids)
}

/// Returns an authorizer that accepts the given SPIFFE ID and every SPIFFE ID under its path.
///
/// Matching is on whole path segments within the same trust domain, so the
/// prefix `spiffe://example.org/api` accepts `spiffe://example.org/api` and
/// `spiffe://example.org/api/v1`, but not `spiffe://example.org/apiary` or
/// `spiffe://other.org/api`.
///
/// # Errors
///
/// Returns `Error::AuthorizerConfig` if the prefix is not a valid SPIFFE ID or
/// has no path. To accept every SPIFFE ID of a trust domain, use [`trust_domains`].
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::authorizer;
///
/// let auth = authorizer::id_prefix("spiffe://example.org/payments")?;
/// # Ok::<(), spiffe_rustls::Error>(())
/// ```
pub fn id_prefix<T>(prefix: T) -> Result<IdPrefix>
where
    T: TryInto<SpiffeId>,
    T::Error: fmt::Display,
{
    IdPrefix::new(prefix)
}

/// Returns an authorizer that accepts any SPIFFE ID from the given trust domains.
///
/// Pass bare trust-domain names, pathless SPIFFE IDs, or [`TrustDomain`] values.
/// For intentional domain extraction or migration from a custom `TryInto<TrustDomain>`
/// converter, see [`TrustDomainAllowList::new`].
///
/// If the iterator is empty, the resulting authorizer will authorize no trust domains
/// (every peer is rejected).
///
/// # Errors
///
/// Returns `Error::AuthorizerConfig` if any entry is invalid or a SPIFFE ID string
/// contains a path, including a trailing slash.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::authorizer;
///
/// // Pass string literals directly - trust_domains() will convert them
/// let auth = authorizer::trust_domains([
///     "broker.example",
///     "spiffe://stockmarket.example",
/// ])?;
/// # Ok::<(), spiffe_rustls::Error>(())
/// ```
pub fn trust_domains<I>(domains: I) -> Result<TrustDomainAllowList>
where
    I: IntoIterator,
    I::Item: TryIntoAllowListTrustDomain,
{
    TrustDomainAllowList::new(domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(
        auth: &impl Authorizer,
        id: &SpiffeId,
    ) -> std::result::Result<(), AuthorizationError> {
        let chain = [CertificateDer::from(&b"leaf"[..])];
        auth.authorize(&PeerContext::new(id, &chain, PeerRole::Client))
    }

    fn allows(auth: &impl Authorizer, id: &SpiffeId) -> bool {
        decide(auth, id).is_ok()
    }

    fn id(s: &str) -> SpiffeId {
        SpiffeId::new(s).unwrap()
    }

    #[test]
    fn closure_rejection_maps_to_a_generic_reason() {
        let deny = |_: &SpiffeId| false;
        let error = decide(&deny, &id("spiffe://example.org/a")).unwrap_err();
        assert_eq!(error.reason(), "rejected by the authorizer");
        decide(&|_: &SpiffeId| true, &id("spiffe://example.org/a")).unwrap();
    }

    #[test]
    fn built_in_authorizers_explain_rejections() {
        let exact = exact(["spiffe://example.org/a"]).unwrap();
        let error = decide(&exact, &id("spiffe://example.org/b")).unwrap_err();
        assert_eq!(
            error.reason(),
            "SPIFFE ID is not in the exact-match allow list"
        );

        let domains = trust_domains(["example.org"]).unwrap();
        let error = decide(&domains, &id("spiffe://other.org/a")).unwrap_err();
        assert_eq!(
            error.reason(),
            "trust domain other.org is not in the trust-domain allow list"
        );
    }

    #[test]
    fn boxed_and_shared_authorizers_forward_the_decision() {
        let boxed: Box<dyn Authorizer> = Box::new(exact(["spiffe://example.org/a"]).unwrap());
        let shared: Arc<dyn Authorizer> = Arc::new(exact(["spiffe://example.org/a"]).unwrap());
        let both: [&dyn Authorizer; 2] = [&boxed, &shared];
        for auth in both {
            let chain = [CertificateDer::from(&b"leaf"[..])];
            let allowed = id("spiffe://example.org/a");
            let denied = id("spiffe://example.org/b");
            auth.authorize(&PeerContext::new(&allowed, &chain, PeerRole::Server))
                .unwrap();
            auth.authorize(&PeerContext::new(&denied, &chain, PeerRole::Server))
                .unwrap_err();
        }
    }

    #[test]
    fn test_exact_authorizer() {
        let id1 = SpiffeId::new("spiffe://example.org/service1").unwrap();
        let id2 = SpiffeId::new("spiffe://example.org/service2").unwrap();
        let id3 = SpiffeId::new("spiffe://other.org/service1").unwrap();

        let auth = Exact::new([id1.clone(), id2.clone()]).unwrap();
        assert!(allows(&auth, &id1));
        assert!(allows(&auth, &id2));
        assert!(!allows(&auth, &id3));
    }

    #[test]
    fn id_prefix_accepts_the_prefix_and_ids_under_its_path() {
        let auth = id_prefix("spiffe://example.org/api").unwrap();
        assert!(allows(&auth, &id("spiffe://example.org/api")));
        assert!(allows(&auth, &id("spiffe://example.org/api/v1")));
        assert!(allows(&auth, &id("spiffe://example.org/api/v1/orders")));
    }

    #[test]
    fn id_prefix_matches_whole_path_segments_only() {
        let auth = id_prefix("spiffe://example.org/api").unwrap();
        for denied in [
            "spiffe://example.org/apiary",
            "spiffe://example.org/ap",
            "spiffe://example.org/other/api",
            "spiffe://example.org/API",
        ] {
            assert!(!allows(&auth, &id(denied)), "{denied} must be rejected");
        }
        let error = decide(&auth, &id("spiffe://example.org/apiary")).unwrap_err();
        assert_eq!(
            error.reason(),
            "SPIFFE ID is not spiffe://example.org/api or under its path"
        );
    }

    #[test]
    fn id_prefix_rejects_other_trust_domains() {
        let auth = id_prefix("spiffe://example.org/api").unwrap();
        assert!(!allows(&auth, &id("spiffe://other.org/api")));
        assert!(!allows(&auth, &id("spiffe://other.org/api/v1")));
        assert!(!allows(&auth, &id("spiffe://example.org.evil/api")));
    }

    #[test]
    fn id_prefix_rejects_invalid_and_pathless_prefixes() {
        for bad in [
            "not-a-spiffe-id",
            "spiffe://example.org",
            "spiffe://example.org/api/",
        ] {
            assert!(
                matches!(
                    id_prefix(bad),
                    Err(crate::Error::AuthorizerConfig(
                        AuthorizerConfigError::InvalidSpiffeId(_)
                    ))
                ),
                "{bad} must be rejected"
            );
        }
        let auth = IdPrefix::new(id("spiffe://EXAMPLE.org/api")).unwrap();
        assert!(allows(&auth, &id("spiffe://example.org/api/v1")));
    }

    #[test]
    fn test_exact_authorizer_rejects_invalid() {
        let result = Exact::new(["invalid-spiffe-id", "also-invalid"]);
        result.unwrap_err();
    }

    #[test]
    fn test_trust_domains_authorizer() {
        let td1 = TrustDomain::new("example.org").unwrap();
        let td2 = TrustDomain::new("other.org").unwrap();

        let id1 = SpiffeId::new("spiffe://example.org/service1").unwrap();
        let id2 = SpiffeId::new("spiffe://example.org/service2").unwrap();
        let id3 = SpiffeId::new("spiffe://other.org/service1").unwrap();
        let id4 = SpiffeId::new("spiffe://third.org/service1").unwrap();

        let auth = TrustDomainAllowList::new([td1, td2]).unwrap();
        assert!(allows(&auth, &id1));
        assert!(allows(&auth, &id2));
        assert!(allows(&auth, &id3));
        assert!(!allows(&auth, &id4));
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_invalid() {
        // Use a string with invalid characters (uppercase and special chars not allowed)
        // TrustDomain::new explicitly validates the format, so this should fail
        let result = TrustDomainAllowList::new(["Invalid@Trust#Domain"]);
        result.unwrap_err();

        // Verify that valid trust domains are accepted
        let valid = TrustDomainAllowList::new(["example.org", "other.org"]).unwrap();
        let id1 = SpiffeId::new("spiffe://example.org/service").unwrap();
        let id2 = SpiffeId::new("spiffe://other.org/service").unwrap();
        let id3 = SpiffeId::new("spiffe://rejected.org/service").unwrap();
        assert!(allows(&valid, &id1));
        assert!(allows(&valid, &id2));
        assert!(!allows(&valid, &id3));
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_borrowed_path() {
        for input in [
            "spiffe://example.org/workload",
            "SpIfFe://EXAMPLE.ORG/workload",
            "spiffe://example.org/",
        ] {
            let result = TrustDomainAllowList::new([input]);
            assert!(
                matches!(
                    result,
                    Err(crate::Error::AuthorizerConfig(
                        AuthorizerConfigError::InvalidTrustDomain(_)
                    ))
                ),
                "expected an authorizer configuration error for {input}, got {result:?}"
            );
        }
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_owned_path() {
        let result = trust_domains([String::from("spiffe://example.org/workload")]);
        assert!(
            matches!(
                result,
                Err(crate::Error::AuthorizerConfig(
                    AuthorizerConfigError::InvalidTrustDomain(_)
                ))
            ),
            "expected an authorizer configuration error, got {result:?}"
        );
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_path_even_with_matching_bare_domain() {
        let result = TrustDomainAllowList::new(["example.org", "spiffe://example.org/workload"]);
        assert!(matches!(
            result,
            Err(crate::Error::AuthorizerConfig(
                AuthorizerConfigError::InvalidTrustDomain(message)
            )) if message.contains("contains a path")
        ));
    }

    #[test]
    fn test_trust_domains_authorizer_accepts_canonical_duplicates() {
        let domains = ["EXAMPLE.ORG", "SpIfFe://example.org"];
        let allowed = SpiffeId::new("spiffe://example.org/workload").unwrap();
        let denied = SpiffeId::new("spiffe://other.org/workload").unwrap();
        for auth in [
            TrustDomainAllowList::new(domains).unwrap(),
            trust_domains(domains.map(String::from)).unwrap(),
        ] {
            assert_eq!(auth.allowed.len(), 1);
            assert_eq!(auth.allowed.first().unwrap().as_str(), "example.org");
            assert!(allows(&auth, &allowed));
            assert!(!allows(&auth, &denied));
        }
    }

    #[test]
    fn test_trust_domains_authorizer_accepts_explicit_domain_extracted_from_path() {
        let domain = TrustDomain::new("spiffe://EXAMPLE.ORG/workload").unwrap();
        assert_eq!(domain.as_str(), "example.org");
        let auth = TrustDomainAllowList::new([domain]).unwrap();
        assert!(allows(
            &auth,
            &SpiffeId::new("spiffe://example.org/another").unwrap()
        ));
    }

    #[test]
    fn test_trust_domains_authorizer_accepts_explicitly_converted_custom_entry() {
        struct ConfigDomain<'a>(&'a str);

        impl TryFrom<ConfigDomain<'_>> for TrustDomain {
            type Error = spiffe::SpiffeIdError;

            fn try_from(domain: ConfigDomain<'_>) -> std::result::Result<Self, Self::Error> {
                Self::new(domain.0)
            }
        }

        let config = String::from("example.org");
        let domain = TrustDomain::try_from(ConfigDomain(&config)).unwrap();
        let auth = TrustDomainAllowList::new([domain]).unwrap();
        assert!(allows(
            &auth,
            &SpiffeId::new("spiffe://example.org/workload").unwrap()
        ));
    }

    #[test]
    fn test_local_only_still_accepts_domain_converted_from_path() {
        let policy = crate::TrustDomainPolicy::local_only(
            "spiffe://example.org/workload".try_into().unwrap(),
        );
        assert!(policy.allows(&TrustDomain::new("example.org").unwrap()));
        assert!(!policy.allows(&TrustDomain::new("other.org").unwrap()));
    }

    #[test]
    fn test_any_authorizer_always_authorizes() {
        // Verify that `Any` authorizer accepts all valid SPIFFE IDs regardless of trust domain
        let auth = any();
        let id1 = SpiffeId::new("spiffe://example.org/service").unwrap();
        let id2 = SpiffeId::new("spiffe://other.org/another").unwrap();
        let id3 = SpiffeId::new("spiffe://test.domain/path/to/resource").unwrap();

        // Any authorizer should accept all SPIFFE IDs
        assert!(allows(&auth, &id1));
        assert!(allows(&auth, &id2));
        assert!(allows(&auth, &id3));
    }
}
