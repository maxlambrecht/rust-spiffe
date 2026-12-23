//! Authorization abstractions for SPIFFE ID-based access control.

use crate::error::{AuthorizationError, AuthorizerConfigError, InvalidSpiffeIdError};
use crate::trust_domain_entry::{parse_entry, TrustDomainEntry};
use rustls::pki_types::CertificateDer;
use spiffe::{SpiffeId, TrustDomain};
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
/// It runs before the peer has proven possession of the leaf's private key: the
/// handshake checks that signature afterwards and can still fail. A call is a
/// decision about the peer's certificate, not a completed connection. Record
/// successful connections after the handshake completes, not in the authorizer.
///
/// Closures and functions of type `Fn(&SpiffeId) -> bool` implement this trait;
/// `false` rejects the peer with a generic [`AuthorizationError`]. Annotate the
/// closure's parameter, as in
/// `|id: &SpiffeId| id.trust_domain_name() == "example.org" && id.path().starts_with("/api/")`:
/// passed straight to a builder without it, the closure's type can't be inferred
/// (E0282). For a closure that takes the whole [`PeerContext`] and returns its own
/// reason, use [`from_fn`].
///
/// A rule that checks only the path accepts matching IDs from every trust domain
/// the [`TrustDomainPolicy`](crate::TrustDomainPolicy) allows. Under the default
/// policy that includes trust domains federated later, so check the trust domain
/// too, as in the example below, or narrow the policy.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::{AuthorizationError, Authorizer, PeerContext, PeerRole};
///
/// /// Accepts only `example.org` workloads whose path starts with `/api/`, and
/// /// only as servers.
/// struct ApiServers;
///
/// impl Authorizer for ApiServers {
///     fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
///         if peer.role() != PeerRole::Server {
///             return Err(AuthorizationError::new("only servers are accepted"));
///         }
///         let id = peer.spiffe_id();
///         if id.trust_domain_name() == "example.org" && id.path().starts_with("/api/") {
///             Ok(())
///         } else {
///             Err(AuthorizationError::new("peer is not an API workload"))
///         }
///     }
/// }
/// ```
pub trait Authorizer: Send + Sync + 'static {
    /// Accepts or rejects the SPIFFE ID from the peer's validated leaf certificate.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorizationError`] whose reason explains the rejection.
    /// The reason is reported in [`crate::Error::UnauthorizedSpiffeId`], in the
    /// rustls handshake error and in logs, so it must not contain secrets.
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError>;
}

/// The side of the TLS connection the authorized peer is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerRole {
    /// The peer is the TLS server; the local side is the client verifying it.
    Server,
    /// The peer is the TLS client; the local side is the server verifying it.
    Client,
}

/// The peer that an [`Authorizer`] decides on.
///
/// The `spiffe-rustls` verifiers create a context only after the peer's
/// certificate chain and SPIFFE leaf constraints have been validated. The peer
/// has not yet proven possession of the leaf's private key; the handshake checks
/// that afterwards. [`PeerContext::new`] lets callers build one, for example to
/// test an authorizer; it verifies nothing.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PeerContext<'a> {
    spiffe_id: &'a SpiffeId,
    leaf: &'a CertificateDer<'a>,
    role: PeerRole,
}

impl<'a> PeerContext<'a> {
    /// Creates a context from a SPIFFE ID, the peer's leaf certificate and the
    /// peer's role.
    ///
    /// This performs no verification: it does not check that the leaf chains to
    /// a trust bundle, that it carries `spiffe_id`, or anything else. A context
    /// built this way is only as trustworthy as its inputs. Use it to unit-test
    /// authorizers or to evaluate one on a connection that a `spiffe-rustls`
    /// verifier already accepted.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use spiffe_rustls::{authorizer, Authorizer, PeerContext, PeerRole, SpiffeId};
    /// use rustls::pki_types::CertificateDer;
    ///
    /// let id = SpiffeId::new("spiffe://example.org/api")?;
    /// let leaf = CertificateDer::from(&b"leaf DER"[..]);
    /// let peer = PeerContext::new(&id, &leaf, PeerRole::Server);
    /// assert!(authorizer::id_prefix("spiffe://example.org/api")?.authorize(&peer).is_ok());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn new(
        spiffe_id: &'a SpiffeId,
        leaf: &'a CertificateDer<'a>,
        role: PeerRole,
    ) -> Self {
        Self {
            spiffe_id,
            leaf,
            role,
        }
    }

    /// The SPIFFE ID from the URI SAN of the peer's leaf certificate.
    pub const fn spiffe_id(&self) -> &'a SpiffeId {
        self.spiffe_id
    }

    /// The peer's leaf certificate.
    ///
    /// In a context created by a verifier, this is the leaf that was validated
    /// against the bundle of the peer's trust domain. The peer's other
    /// certificates are not exposed: the peer controls them, and they are not
    /// necessarily on the validated path.
    pub const fn leaf(&self) -> &'a CertificateDer<'a> {
        self.leaf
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
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Authorizer built from a closure that takes a [`PeerContext`]. See [`from_fn`].
#[must_use]
#[derive(Clone, Copy)]
pub struct FromFn<F> {
    f: F,
}

impl<F> fmt::Debug for FromFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FromFn").finish_non_exhaustive()
    }
}

impl<F> Authorizer for FromFn<F>
where
    F: Fn(&PeerContext<'_>) -> Result<(), AuthorizationError> + Send + Sync + 'static,
{
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
        (self.f)(peer)
    }
}

/// Returns an authorizer that calls `f` with the full [`PeerContext`].
///
/// Use it instead of a `Fn(&SpiffeId) -> bool` closure when the decision needs
/// the peer's role or leaf certificate, or should report its own reason.
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::{authorizer, AuthorizationError, PeerRole};
///
/// let auth = authorizer::from_fn(|peer| {
///     let id = peer.spiffe_id();
///     if peer.role() == PeerRole::Server
///         && id.trust_domain_name() == "example.org"
///         && id.path().starts_with("/api/")
///     {
///         Ok(())
///     } else {
///         Err(AuthorizationError::new("only API servers are accepted"))
///     }
/// });
/// ```
pub const fn from_fn<F>(f: F) -> FromFn<F>
where
    F: Fn(&PeerContext<'_>) -> Result<(), AuthorizationError> + Send + Sync + 'static,
{
    FromFn { f }
}

// ---- ergonomic blanket impl (closures / function pointers) ----

impl<F> Authorizer for F
where
    F: Fn(&SpiffeId) -> bool + Send + Sync + 'static,
{
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
        if self(peer.spiffe_id()) {
            Ok(())
        } else {
            Err(AuthorizationError::new("rejected by the authorizer"))
        }
    }
}

impl Authorizer for Arc<dyn Authorizer> {
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
        (**self).authorize(peer)
    }
}

impl Authorizer for Box<dyn Authorizer> {
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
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
    fn authorize(&self, _peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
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
    /// Returns [`AuthorizerConfigError::InvalidSpiffeId`] if any ID cannot be
    /// converted to a SPIFFE ID.
    pub fn new<I>(ids: I) -> Result<Self, AuthorizerConfigError>
    where
        I: IntoIterator,
        I::Item: TryInto<SpiffeId>,
        <I::Item as TryInto<SpiffeId>>::Error: std::error::Error + Send + Sync + 'static,
    {
        let mut allowed = BTreeSet::new();

        for id in ids {
            let spiffe_id = id.try_into().map_err(|e| {
                AuthorizerConfigError::InvalidSpiffeId(InvalidSpiffeIdError::conversion(e))
            })?;
            allowed.insert(spiffe_id);
        }

        Ok(Self { allowed })
    }
}

impl Authorizer for Exact {
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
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
    /// Returns [`AuthorizerConfigError::InvalidSpiffeId`] if the prefix is not a
    /// valid SPIFFE ID or has no path. To accept every SPIFFE ID of a trust
    /// domain, use [`trust_domains`].
    pub fn new<T>(prefix: T) -> Result<Self, AuthorizerConfigError>
    where
        T: TryInto<SpiffeId>,
        T::Error: std::error::Error + Send + Sync + 'static,
    {
        let prefix = prefix.try_into().map_err(|e| {
            AuthorizerConfigError::InvalidSpiffeId(InvalidSpiffeIdError::conversion(e))
        })?;
        if prefix.path().is_empty() {
            return Err(AuthorizerConfigError::InvalidSpiffeId(
                InvalidSpiffeIdError::rejected(
                    "ID prefix has no path; use trust_domains to accept a whole trust domain",
                ),
            ));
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
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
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

/// Authorizes any SPIFFE ID whose trust domain is in the allow-list.
#[must_use]
#[derive(Debug, Clone)]
pub struct TrustDomainAllowList {
    allowed: BTreeSet<TrustDomain>,
}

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
    /// Returns [`AuthorizerConfigError::InvalidTrustDomain`] if any entry is
    /// invalid or a SPIFFE ID string contains a path, including a trailing slash.
    pub fn new<I>(domains: I) -> Result<Self, AuthorizerConfigError>
    where
        I: IntoIterator,
        I::Item: TrustDomainEntry,
    {
        let mut allowed = BTreeSet::new();

        for domain in domains {
            allowed.insert(parse_entry(domain).map_err(AuthorizerConfigError::InvalidTrustDomain)?);
        }

        Ok(Self { allowed })
    }
}

impl Authorizer for TrustDomainAllowList {
    fn authorize(&self, peer: &PeerContext<'_>) -> Result<(), AuthorizationError> {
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
/// Returns [`AuthorizerConfigError::InvalidSpiffeId`] if any SPIFFE ID is invalid.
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
pub fn exact<I>(ids: I) -> Result<Exact, AuthorizerConfigError>
where
    I: IntoIterator,
    I::Item: TryInto<SpiffeId>,
    <I::Item as TryInto<SpiffeId>>::Error: std::error::Error + Send + Sync + 'static,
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
/// Returns [`AuthorizerConfigError::InvalidSpiffeId`] if the prefix is not a
/// valid SPIFFE ID or has no path. To accept every SPIFFE ID of a trust domain,
/// use [`trust_domains`].
///
/// # Examples
///
/// ```rust
/// use spiffe_rustls::authorizer;
///
/// let auth = authorizer::id_prefix("spiffe://example.org/payments")?;
/// # Ok::<(), spiffe_rustls::Error>(())
/// ```
pub fn id_prefix<T>(prefix: T) -> Result<IdPrefix, AuthorizerConfigError>
where
    T: TryInto<SpiffeId>,
    T::Error: std::error::Error + Send + Sync + 'static,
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
/// Returns [`AuthorizerConfigError::InvalidTrustDomain`] if any entry is invalid
/// or a SPIFFE ID string contains a path, including a trailing slash.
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
pub fn trust_domains<I>(domains: I) -> Result<TrustDomainAllowList, AuthorizerConfigError>
where
    I: IntoIterator,
    I::Item: TrustDomainEntry,
{
    TrustDomainAllowList::new(domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(auth: &impl Authorizer, id: &SpiffeId) -> Result<(), AuthorizationError> {
        let leaf = CertificateDer::from(&b"leaf"[..]);
        auth.authorize(&PeerContext::new(id, &leaf, PeerRole::Client))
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
    fn peer_context_new_exposes_its_parts() {
        let peer_id = id("spiffe://example.org/a");
        let leaf = CertificateDer::from(&b"leaf"[..]);
        let peer = PeerContext::new(&peer_id, &leaf, PeerRole::Client);
        assert_eq!(peer.leaf().as_ref(), b"leaf");
        assert_eq!(peer.spiffe_id(), &peer_id);
        assert_eq!(peer.role(), PeerRole::Client);
    }

    #[test]
    fn from_fn_sees_the_context_and_returns_its_reason() {
        let auth = from_fn(|peer| {
            if peer.role() == PeerRole::Server {
                Ok(())
            } else {
                Err(AuthorizationError::new("custom reason"))
            }
        });
        let peer_id = id("spiffe://example.org/a");
        let leaf = CertificateDer::from(&b"leaf"[..]);
        auth.authorize(&PeerContext::new(&peer_id, &leaf, PeerRole::Server))
            .unwrap();
        let error = auth
            .authorize(&PeerContext::new(&peer_id, &leaf, PeerRole::Client))
            .unwrap_err();
        assert_eq!(error.reason(), "custom reason");
    }

    #[test]
    fn boxed_and_shared_authorizers_forward_the_decision() {
        let boxed: Box<dyn Authorizer> = Box::new(exact(["spiffe://example.org/a"]).unwrap());
        let shared: Arc<dyn Authorizer> = Arc::new(exact(["spiffe://example.org/a"]).unwrap());
        let both: [&dyn Authorizer; 2] = [&boxed, &shared];
        for auth in both {
            let leaf = CertificateDer::from(&b"leaf"[..]);
            let allowed = id("spiffe://example.org/a");
            let denied = id("spiffe://example.org/b");
            auth.authorize(&PeerContext::new(&allowed, &leaf, PeerRole::Server))
                .unwrap();
            let error = auth
                .authorize(&PeerContext::new(&denied, &leaf, PeerRole::Server))
                .unwrap_err();
            assert_eq!(
                error.reason(),
                "SPIFFE ID is not in the exact-match allow list"
            );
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
                    Err(AuthorizerConfigError::InvalidSpiffeId(_))
                ),
                "{bad} must be rejected"
            );
        }
        let auth = IdPrefix::new(id("spiffe://EXAMPLE.org/api")).unwrap();
        assert!(allows(&auth, &id("spiffe://example.org/api/v1")));
    }

    #[test]
    fn spiffe_id_inputs_of_every_supported_type_build_authorizers() {
        // `&str` and `String` convert with `SpiffeIdError`, and `SpiffeId` with
        // `Infallible`; all satisfy the `Error + Send + Sync + 'static` bound.
        let id = SpiffeId::new("spiffe://example.org/api").unwrap();
        let exacts = [
            exact(["spiffe://example.org/api"]).unwrap(),
            exact([String::from("spiffe://example.org/api")]).unwrap(),
            exact([id.clone()]).unwrap(),
            Exact::new(vec![id.clone()]).unwrap(),
        ];
        let prefixes = [
            id_prefix("spiffe://example.org/api").unwrap(),
            id_prefix(String::from("spiffe://example.org/api")).unwrap(),
            id_prefix(id.clone()).unwrap(),
            IdPrefix::new(id.clone()).unwrap(),
        ];
        for auth in &exacts {
            assert!(allows(auth, &id));
        }
        for auth in &prefixes {
            assert!(allows(auth, &id));
        }
    }

    #[test]
    fn invalid_spiffe_id_errors_carry_the_reason() {
        let cause = SpiffeId::new("not-a-spiffe-id").unwrap_err();
        let Err(error) = exact(["not-a-spiffe-id"]) else {
            panic!("expected an authorizer configuration error");
        };
        let AuthorizerConfigError::InvalidSpiffeId(reason) = &error else {
            panic!("expected InvalidSpiffeId, got {error:?}");
        };
        let source = std::error::Error::source(reason)
            .and_then(|source| source.downcast_ref::<spiffe::SpiffeIdError>());
        assert_eq!(source, Some(&cause));
        assert_eq!(
            error.to_string(),
            format!("invalid SPIFFE ID: conversion failed: {cause}")
        );
        assert!(std::error::Error::source(&error).is_none());

        let Err(AuthorizerConfigError::InvalidSpiffeId(reason)) = id_prefix("spiffe://example.org")
        else {
            panic!("expected a pathless prefix to be rejected");
        };
        assert_eq!(
            reason.to_string(),
            "ID prefix has no path; use trust_domains to accept a whole trust domain"
        );
        assert!(std::error::Error::source(&reason).is_none());
    }

    #[test]
    fn constructors_return_authorizer_config_error() {
        let exact_result: Result<Exact, AuthorizerConfigError> = exact(["nope"]);
        assert!(matches!(
            exact_result,
            Err(AuthorizerConfigError::InvalidSpiffeId(_))
        ));
        let prefix_result: Result<IdPrefix, AuthorizerConfigError> =
            id_prefix("spiffe://example.org");
        assert!(matches!(
            prefix_result,
            Err(AuthorizerConfigError::InvalidSpiffeId(_))
        ));
        let domains_result: Result<TrustDomainAllowList, AuthorizerConfigError> =
            trust_domains(["spiffe://example.org/workload"]);
        assert!(matches!(
            domains_result,
            Err(AuthorizerConfigError::InvalidTrustDomain(_))
        ));
        let exact_new: Result<Exact, AuthorizerConfigError> = Exact::new(["nope"]);
        exact_new.unwrap_err();
        let prefix_new: Result<IdPrefix, AuthorizerConfigError> = IdPrefix::new("nope");
        prefix_new.unwrap_err();
        let domains_new: Result<TrustDomainAllowList, AuthorizerConfigError> =
            TrustDomainAllowList::new(["nope!"]);
        domains_new.unwrap_err();
    }

    #[test]
    fn constructor_errors_convert_into_the_crate_error_with_question_mark() {
        fn build(id: &str) -> crate::Result<()> {
            let _exact: Exact = exact([id])?;
            let _prefix: IdPrefix = id_prefix(id)?;
            let _domains: TrustDomainAllowList = trust_domains(["example.org"])?;
            Ok(())
        }
        build("spiffe://example.org/api").unwrap();
        assert!(matches!(
            build("nope"),
            Err(crate::Error::AuthorizerConfig(
                AuthorizerConfigError::InvalidSpiffeId(_)
            ))
        ));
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
                matches!(result, Err(AuthorizerConfigError::InvalidTrustDomain(_))),
                "expected an authorizer configuration error for {input}, got {result:?}"
            );
        }
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_owned_path() {
        let result = trust_domains([String::from("spiffe://example.org/workload")]);
        assert!(
            matches!(result, Err(AuthorizerConfigError::InvalidTrustDomain(_))),
            "expected an authorizer configuration error, got {result:?}"
        );
    }

    #[test]
    fn test_trust_domains_authorizer_rejects_path_even_with_matching_bare_domain() {
        let result = TrustDomainAllowList::new(["example.org", "spiffe://example.org/workload"]);
        assert!(matches!(
            result,
            Err(AuthorizerConfigError::InvalidTrustDomain(message)) if message.to_string() == "SPIFFE ID contains a path"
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

            fn try_from(domain: ConfigDomain<'_>) -> Result<Self, Self::Error> {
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
    fn test_only_still_accepts_domain_converted_from_path() {
        let policy =
            crate::TrustDomainPolicy::only("spiffe://example.org/workload".try_into().unwrap());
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
