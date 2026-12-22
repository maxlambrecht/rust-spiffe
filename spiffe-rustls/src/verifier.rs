//! rustls verifiers that authenticate with SPIFFE trust bundles and authorize by SPIFFE ID.
//!
//! For outbound TLS (client), the server certificate verifier validates the certificate chain
//! against the SPIFFE trust bundle and authorizes the peer by SPIFFE ID. It does **not** require
//! the TLS `server_name` to match DNS or IP subjectAltNames; peer identity comes from the SPIFFE ID
//! (URI SAN).
//!
//! The verifier types are public so callers can install them in their own rustls
//! configurations; see [`crate::server_cert_verifier`] and
//! [`crate::client_cert_verifier`]. Their fields and constructors stay internal.

use crate::authorizer::{Authorizer, PeerContext, PeerRole};
use crate::error::{
    CertParseError, Error, InternalError, InvalidLeafError, Result, VerifierBuilderError,
};
use crate::material::{MaterialSnapshot, TrustAnchors, ValidAnchors};
use crate::policy::TrustDomainPolicy;
use crate::prelude::{debug, error};
use crate::resolve::MaterialWatcher;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use spiffe::SpiffeId;
use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Debug};
use std::sync::Arc;
use x509_parser::extensions::KeyUsage;
use x509_parser::prelude::FromDer as _;

#[path = "verifier/chain.rs"]
mod chain;

use std::sync::{Condvar, Mutex, MutexGuard};

// Lock and wait, mapping a poisoned lock to Err(()).
fn lock_mutex<T>(m: &Mutex<T>) -> std::result::Result<MutexGuard<'_, T>, ()> {
    m.lock().map_err(|std::sync::PoisonError { .. }| ())
}

fn condvar_wait<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
) -> std::result::Result<MutexGuard<'a, T>, ()> {
    cv.wait(guard).map_err(|std::sync::PoisonError { .. }| ())
}

/// Cached result of parsing a peer certificate.
///
/// Both fields are pure functions of the certificate bytes, so cache hits avoid
/// re-parsing during the TLS handshake.
///
/// `leaf_check` is `Err(reason)` when the certificate does not satisfy the
/// peer X509-SVID leaf requirements enforced by this crate.
#[derive(Clone, Debug)]
struct CachedLeaf {
    spiffe_id: SpiffeId,
    leaf_check: std::result::Result<(), InvalidLeafError>,
}

/// Bounded certificate parse cache with simple LRU eviction.
///
/// The cache is keyed by full certificate DER so cache matches are exact. Capacity
/// is small (64), so storing the DER is bounded and keeps the implementation simple.
///
/// Touch operations are O(capacity) which is acceptable at this size.
struct CertParseCache {
    entries: HashMap<Box<[u8]>, CachedLeaf>,
    order: VecDeque<Box<[u8]>>,
    capacity: usize,
}

impl CertParseCache {
    const CAPACITY: u8 = 64;

    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(Self::CAPACITY.into()),
            order: VecDeque::with_capacity(Self::CAPACITY.into()),
            capacity: Self::CAPACITY.into(),
        }
    }

    fn get(&mut self, key: &[u8]) -> Option<CachedLeaf> {
        let value = self.entries.get(key).cloned()?;

        // (O(n) remove; acceptable for small capacity)
        if let Some(pos) = self.order.iter().position(|k| k.as_ref() == key) {
            if let Some(k) = self.order.remove(pos) {
                self.order.push_back(k);
            }
        }

        Some(value)
    }

    fn insert(&mut self, key: &[u8], value: CachedLeaf) {
        if let Some(existing) = self.entries.get_mut(key) {
            *existing = value;
            self.touch(key);
            return;
        }

        if self.entries.len() >= self.capacity {
            self.evict_lru();
        }

        let owned: Box<[u8]> = Box::from(key);
        self.entries.insert(owned.clone(), value);
        self.order.push_back(owned);
    }

    fn touch(&mut self, key: &[u8]) {
        if let Some(pos) = self.order.iter().position(|k| k.as_ref() == key) {
            if let Some(k) = self.order.remove(pos) {
                self.order.push_back(k);
            }
        }
    }

    fn evict_lru(&mut self) {
        if let Some(oldest) = self.order.pop_front() {
            self.entries.remove(&oldest);
        }
    }
}

/// Extract the SPIFFE ID from the leaf certificate.
///
/// Does not use caching. For high-throughput scenarios, use the verifier's internal caching mechanism.
///
/// # Errors
///
/// Returns an error if:
/// - No SPIFFE ID is present (`Error::MissingSpiffeId`)
/// - The leaf has more than one URI SAN entry, of any scheme (`Error::CertParse`)
/// - A URI SAN entry is longer than 2048 bytes (`Error::CertParse`)
/// - The certificate cannot be parsed (`Error::CertParse`)
/// - The SPIFFE ID string is invalid (`Error::CertParse`)
///
/// This is a convenience wrapper around `extract_spiffe_id_with_cache` for use in tests.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub(crate) fn extract_spiffe_id(leaf: &CertificateDer<'_>) -> Result<SpiffeId> {
    extract_spiffe_id_with_cache(leaf, None)
}

/// Returns the SPIFFE ID of the leaf (first) certificate in a peer chain.
///
/// Intended for code that already holds the peer certificates of an established
/// connection, such as `rustls::CommonState::peer_certificates` or a gRPC
/// request's connection info.
///
/// This function verifies nothing: it does not check the certificate chain,
/// signatures, validity period, trust domain, leaf constraints or authorization.
/// Use it only on a connection that a `spiffe-rustls` verifier accepted. A chain
/// taken from any other source, or from a connection configured without such a
/// verifier, yields an unauthenticated identity.
///
/// # Errors
///
/// Returns an error if:
/// - `peer_certs` is empty (`Error::MissingSpiffeId`)
/// - the leaf has no SPIFFE ID URI SAN (`Error::MissingSpiffeId`)
/// - the leaf cannot be parsed, its SPIFFE ID is invalid, or it has more than one
///   URI SAN entry (`Error::CertParse`)
pub fn peer_spiffe_id(peer_certs: &[CertificateDer<'_>]) -> Result<SpiffeId> {
    let [leaf, ..] = peer_certs else {
        return Err(Error::MissingSpiffeId);
    };
    spiffe_id_from_leaf(leaf)
}

/// Reads the SPIFFE ID from a leaf certificate, without the leaf check.
fn spiffe_id_from_leaf(leaf: &CertificateDer<'_>) -> Result<SpiffeId> {
    spiffe::cert::spiffe_id_from_der(leaf.as_ref()).map_err(|e| {
        use spiffe::cert::error::CertificateError as CE;
        match e {
            CE::MissingX509Extension(oid)
                if oid.as_str() == oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME.to_id_string() =>
            {
                Error::MissingSpiffeId
            }
            CE::MissingSpiffeId => Error::MissingSpiffeId,
            _ => Error::CertParse(CertParseError::new(e)),
        }
    })
}

/// Looks up, or parses and caches, the SPIFFE ID and leaf check for a certificate.
///
/// The cached result is keyed by full DER. On a cache hit, neither SPIFFE ID
/// extraction nor the leaf check re-parses the certificate.
fn lookup_or_parse_leaf(
    leaf: &CertificateDer<'_>,
    cache: Option<&Mutex<CertParseCache>>,
) -> Result<CachedLeaf> {
    let key = leaf.as_ref();

    if let Some(cache) = cache {
        if let Ok(mut guard) = lock_mutex(cache) {
            if let Some(cached) = guard.get(key) {
                return Ok(cached);
            }
        }
    }

    let spiffe_id = spiffe_id_from_leaf(leaf)?;

    let leaf_check = leaf_constraint_check(leaf, &spiffe_id);
    let cached = CachedLeaf {
        spiffe_id,
        leaf_check,
    };

    if let Some(cache) = cache {
        if let Ok(mut guard) = lock_mutex(cache) {
            guard.insert(key, cached.clone());
        }
    }

    Ok(cached)
}

/// Extracts the SPIFFE ID from the leaf certificate, using the parse cache when provided.
///
/// This helper is for TLS signature-verification callbacks, which only need the
/// trust domain and run after `verify_*_cert` has enforced the leaf check.
fn extract_spiffe_id_with_cache(
    leaf: &CertificateDer<'_>,
    cache: Option<&Mutex<CertParseCache>>,
) -> Result<SpiffeId> {
    Ok(lookup_or_parse_leaf(leaf, cache)?.spiffe_id)
}

/// Rejects certificates that must not be used as X509-SVID leaf identities.
///
/// **Specification:** X509-SVID section 3.1 requires leaf SPIFFE IDs to have a
/// non-root path component. Section 5.2 requires leaf validation to ensure
/// a basic constraints extension with `cA=false`, and reject signing-capable
/// certificates (`cA=true`, `keyCertSign`, or `cRLSign`). Section
/// 4.3 requires leaf SVIDs to carry a key usage extension with `digitalSignature`
/// set (and marked critical at issuance); section 5.2 does not restate that
/// requirement as a validation MUST.
///
/// **Enforced here:** leaf SPIFFE IDs must have a non-root path component, and
/// basic constraints must be present and signing-capable certificates are
/// rejected. The key usage extension must be present and must set
/// `digitalSignature`; this aligns peer acceptance with
/// section 4.3 certificate constraints even though section 5.2 does not explicitly
/// require checking them at validation time. The critical bit on the extension is
/// not checked here.
///
/// Returns `Ok(())` for a valid leaf, or an error describing the violation
/// (or a parse failure, which fails closed).
fn leaf_constraint_check(
    leaf: &CertificateDer<'_>,
    spiffe_id: &SpiffeId,
) -> std::result::Result<(), InvalidLeafError> {
    use crate::error::InvalidLeafErrorKind as Kind;
    use x509_parser::error::X509Error;

    let violation = InvalidLeafError::violation;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| {
        InvalidLeafError::parse(match e {
            x509_parser::nom::Err::Error(e) | x509_parser::nom::Err::Failure(e) => e,
            // Stand-in source: x509-parser reports truncated input as `Incomplete`, not an X509Error.
            x509_parser::nom::Err::Incomplete(_) => X509Error::InvalidCertificate,
        })
    })?;

    // basic_constraints() also returns None for malformed values. Check presence
    // separately so malformed extensions retain rustls's path-validation error.
    if cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(InvalidLeafError::parse)?
        .is_none()
    {
        return Err(violation(Kind::MissingBasicConstraints));
    }

    if let Some(bc) = cert.basic_constraints().map_err(InvalidLeafError::parse)? {
        if bc.value.ca {
            return Err(violation(Kind::CaUsedAsEndEntity));
        }
    }

    let extension = cert
        .get_extension_unique(&oid_registry::OID_X509_EXT_KEY_USAGE)
        .map_err(InvalidLeafError::parse)?
        .ok_or_else(|| violation(Kind::MissingKeyUsage))?;
    let Ok(([], ku)) = KeyUsage::from_der(extension.value) else {
        // Stand-in source: the KeyUsage decoder's own error is not an X509Error.
        return Err(InvalidLeafError::parse(X509Error::InvalidExtensions));
    };
    if ku.key_cert_sign() {
        return Err(violation(Kind::KeyCertSign));
    }
    if ku.crl_sign() {
        return Err(violation(Kind::CrlSign));
    }
    if !ku.digital_signature() {
        return Err(violation(Kind::MissingDigitalSignature));
    }

    if spiffe_id.path().is_empty() {
        return Err(violation(Kind::PathlessSpiffeId));
    }

    Ok(())
}

/// Whether an issuer candidate's `KeyUsage` permits certificate signing.
/// Missing KU remains eligible under RFC 5280 section 6.1.4(n). Parsing failures
/// and duplicate extensions must never be interpreted as missing KU.
///
/// Keep the functions from here to `key_usage_allows_certificate_signing` in
/// sync with their counterparts in `spiffe/src/svid/x509/verify.rs`
/// (`x509-verify`), which applies the same rules in `verify_chain`.
fn issuer_allows_certificate_signing(issuer: &CertificateDer<'_>) -> bool {
    parse_issuer(issuer).is_some_and(|cert| key_usage_permits_signing(&cert))
}

/// The constraints under which a bundle authority may anchor a path, or why it
/// may never anchor one.
///
/// A rustls trust anchor is only a subject, a key and name constraints, so the
/// authority's own certificate is checked here: `BasicConstraints` must be
/// present with `cA=true`, except in a version 1 certificate, which cannot carry
/// extensions; a `KeyUsage` must permit certificate signing, by the strict
/// intermediate rule; the validity period must cover the handshake time; and a
/// path may have no more intermediates than its `pathLenConstraint`. An
/// authority that fails to parse may not anchor a path. This is how Go's
/// `crypto/x509` (used by go-spiffe) checks a root, except that Go treats a
/// `KeyUsage` with no bits as absent and accepts a non-minimal encoding.
pub(crate) fn trust_anchor_constraints(
    authority: &CertificateDer<'_>,
) -> std::result::Result<AnchorConstraints, IneligibleAuthority> {
    let cert = parse_issuer(authority).ok_or(IneligibleAuthority::Unparsable)?;
    let max_intermediates = ca_path_length(&cert)?;
    if !key_usage_permits_signing(&cert) {
        return Err(IneligibleAuthority::NoKeyCertSign);
    }
    let validity = cert.validity();
    Ok(AnchorConstraints {
        validity: Validity {
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
        },
        max_intermediates,
    })
}

/// Why a bundle authority can never anchor a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IneligibleAuthority {
    /// It does not parse as one DER certificate with DER extension OIDs.
    Unparsable,
    /// Its `BasicConstraints` does not permit certificate signing.
    NotCa,
    /// Its `KeyUsage` does not permit certificate signing.
    NoKeyCertSign,
    /// Its `BasicConstraints` has `cA=true` and a `pathLenConstraint` that
    /// cannot be read, so the paths it may anchor are unknown.
    UnreadablePathLength,
}

impl fmt::Display for IneligibleAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unparsable => "it cannot be parsed as one DER certificate",
            Self::NotCa => "its BasicConstraints does not permit certificate signing",
            Self::NoKeyCertSign => "its KeyUsage does not permit certificate signing",
            Self::UnreadablePathLength => "its BasicConstraints path length cannot be read",
        })
    }
}

/// The constraints under which a bundle authority anchors a path.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AnchorConstraints {
    validity: Validity,
    /// The `pathLenConstraint`, if any.
    max_intermediates: Option<u32>,
}

impl AnchorConstraints {
    /// Whether the authority is in its validity period at `time`.
    pub(crate) fn valid_at(self, time: UnixTime) -> bool {
        self.validity.contains(time)
    }

    /// Whether a path with `count` intermediates below the authority satisfies
    /// its `pathLenConstraint`. Every intermediate counts, self-issued ones
    /// included, as in Go's `crypto/x509` and in webpki's check of
    /// intermediates.
    pub(crate) fn allows_intermediates(self, count: usize) -> bool {
        self.max_intermediates
            .is_none_or(|max| u64::try_from(count).is_ok_and(|count| count <= u64::from(max)))
    }
}

/// A certificate validity period, in Unix seconds, both ends inclusive.
#[derive(Clone, Copy, Debug)]
struct Validity {
    not_before: i64,
    not_after: i64,
}

impl Validity {
    /// Whether `time` is in the period, compared as webpki compares path
    /// certificates.
    fn contains(self, time: UnixTime) -> bool {
        i64::try_from(time.as_secs())
            .is_ok_and(|time| self.not_before <= time && time <= self.not_after)
    }
}

/// Parses an issuer candidate completely, with DER extension OIDs.
fn parse_issuer<'a>(
    issuer: &'a CertificateDer<'_>,
) -> Option<x509_parser::certificate::X509Certificate<'a>> {
    use x509_parser::nom::Parser as _;

    // Only decode the extension envelopes: the deep parser discards inner DER
    // remainders and parses unrelated extensions we do not need here.
    let Ok((remaining, cert)) = x509_parser::certificate::X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(issuer.as_ref())
    else {
        return None;
    };
    if !remaining.is_empty() {
        return None;
    }
    // OIDs are compared as raw bytes by x509-parser. Validate their DER before
    // lookup so a nonminimal encoding of an extension OID cannot masquerade as absent.
    if cert
        .extensions()
        .iter()
        .any(|extension| !extension_oid_is_der(extension.oid.as_bytes()))
    {
        return None;
    }
    Some(cert)
}

fn key_usage_permits_signing(cert: &x509_parser::certificate::X509Certificate<'_>) -> bool {
    match cert.get_extension_unique(&oid_registry::OID_X509_EXT_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(extension)) => key_usage_allows_certificate_signing(extension.value),
        Err(_) => false,
    }
}

/// The `pathLenConstraint` of a `BasicConstraints` that permits certificate
/// signing.
///
/// `BasicConstraints` permits signing when present with a DER `cA=true`, or
/// absent from a version 1 certificate, which has no path length. Malformed or
/// duplicate extensions do not ([`IneligibleAuthority::NotCa`]). A `cA=true`
/// whose `pathLenConstraint` x509-parser cannot read, such as one over
/// `u32::MAX`, which Go reads, is [`IneligibleAuthority::UnreadablePathLength`].
fn ca_path_length(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> std::result::Result<Option<u32>, IneligibleAuthority> {
    match cert.get_extension_unique(&oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS) {
        // Version 1 cannot carry extensions, and Go accepts such a root. Go
        // also accepts version 2, but webpki and rustls cannot use it as an anchor.
        Ok(None) if cert.version() == x509_parser::x509::X509Version::V1 => Ok(None),
        Ok(Some(extension)) => {
            // cA must be the DER BOOLEAN TRUE (0xff), the first element of a
            // short-form SEQUENCE; the parser alone accepts any nonzero byte.
            let der_ca = matches!(
                extension.value,
                [0x30, length, 0x01, 0x01, 0xff, rest @ ..] if usize::from(*length) == rest.len() + 3
            );
            if !der_ca {
                return Err(IneligibleAuthority::NotCa);
            }
            match x509_parser::extensions::BasicConstraints::from_der(extension.value) {
                Ok(([], constraints)) if constraints.ca => Ok(constraints.path_len_constraint),
                _ => Err(IneligibleAuthority::UnreadablePathLength),
            }
        }
        Ok(None) | Err(_) => Err(IneligibleAuthority::NotCa),
    }
}

/// OID subidentifiers must use minimal, terminated base-128 encoding.
fn extension_oid_is_der(value: &[u8]) -> bool {
    let mut at_start = true;
    for octet in value {
        if at_start && *octet == 0x80 {
            return false;
        }
        at_start = octet & 0x80 == 0;
    }
    !value.is_empty() && at_start
}

/// Complete DER decoding of the RFC 5280 `KeyUsage` named BIT STRING (bits 0..8).
/// DER omits trailing zero named bits, leaving exactly one or two data octets.
/// Matching the complete encoding also rejects constructed/indefinite encodings,
/// nonminimal lengths, invalid unused bits/padding, undefined bits, and trailing DER.
fn key_usage_allows_certificate_signing(value: &[u8]) -> bool {
    let flags = match value {
        [0x03, 0x02, unused, flags]
            if *unused < 8 && flags.trailing_zeros() == u32::from(*unused) =>
        {
            *flags
        }
        // Only decipherOnly (bit 8) can occupy the second data octet.
        [0x03, 0x03, 0x07, flags, 0x80] => *flags,
        _ => return false,
    };
    flags & 0x04 != 0 // keyCertSign is bit 5, counted from the high bit.
}

/// Runs the authorizer on a peer whose certificate has been validated.
///
/// Callers invoke this only after chain validation and leaf checks succeed.
/// The context borrows the validated leaf and allocates nothing.
fn authorize_peer(
    authorizer: &dyn Authorizer,
    spiffe_id: SpiffeId,
    end_entity: &CertificateDer<'_>,
    role: PeerRole,
) -> std::result::Result<(), rustls::Error> {
    let peer = PeerContext::new(&spiffe_id, end_entity, role);
    let decision = authorizer.authorize(&peer);
    decision.map_err(|error| rustls_error(Error::UnauthorizedSpiffeId { spiffe_id, error }))
}

/// Converts a verifier failure into the `rustls::Error` returned to rustls.
///
/// This mapping is part of the public contract. A defective peer certificate or
/// an unacceptable peer identity becomes `InvalidCertificate(CertificateError::Other(..))`,
/// so rustls sends the peer a `certificate_unknown` alert; that is the only
/// certificate error that can carry the crate [`Error`]. Failures on this side,
/// such as unavailable TLS material, become `rustls::Error::Other(..)`, so rustls
/// sends `handshake_failure`. Both wrap the crate [`Error`] in a `rustls::OtherError`
/// for callers to downcast.
fn rustls_error(error: Error) -> rustls::Error {
    // Exhaustive on purpose: a new variant must choose a side.
    let peer_caused = match &error {
        Error::MissingSpiffeId
        | Error::CertParse(_)
        | Error::InvalidLeaf(_)
        | Error::TrustDomainNotAllowed(_)
        | Error::NoBundle(_)
        | Error::UnauthorizedSpiffeId { .. } => true,
        Error::SourceClosed
        | Error::AuthorizerConfig(_)
        | Error::TrustDomainPolicy(_)
        | Error::CertifiedKey(_)
        | Error::VerifierBuilder(_)
        | Error::Source(_)
        | Error::PendingRevision { .. }
        | Error::MaterialUnavailable(_)
        | Error::Internal(_)
        | Error::NoTokioRuntime
        | Error::NoUsableRootStores
        | Error::NoCryptoProvider
        | Error::AmbiguousCryptoProvider
        | Error::CryptoProvider(_) => false,
    };
    let other = rustls::OtherError(Arc::new(error));
    if peer_caused {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))
    } else {
        rustls::Error::Other(other)
    }
}

/// Provides access to the current material snapshot.
///
/// This is crate-private so we can:
/// - keep verifiers testable without spawning a watcher/task
/// - decouple verifiers from a specific watcher implementation
pub(crate) trait MaterialProvider: Send + Sync {
    fn current_material(&self) -> Result<Arc<MaterialSnapshot>>;
}

impl MaterialProvider for MaterialWatcher {
    fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
        self.current()
    }
}

// ---- cache helpers ----

/// Maximum number of entries in the verifier cache.
///
/// Federated environments typically involve 2-5 trust domains. A capacity of 8
/// accommodates common deployments while bounding memory usage. When the cache
/// is full, the oldest entry (FIFO) is evicted.
const VERIFIER_CACHE_CAPACITY: usize = 8;

/// Cache key for verifiers: (generation, `trust_domain`)
type VerifierCacheKey = (u64, spiffe::TrustDomain);

#[derive(Clone)]
struct ServerVerifierCacheValue {
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    anchors: Arc<TrustAnchors>,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
    schemes: Vec<SignatureScheme>,
}

enum ServerBuildState {
    Empty,
    Building,
    Ready(ServerVerifierCacheValue),
}

struct ServerBuildCell {
    state: Mutex<ServerBuildState>,
    cv: Condvar,
}

impl ServerBuildCell {
    const fn new() -> Self {
        Self {
            state: Mutex::new(ServerBuildState::Empty),
            cv: Condvar::new(),
        }
    }
}

/// RAII guard held by the single builder for a [`ServerBuildCell`] while it
/// runs the (lock-free) build.
///
/// Unless [`disarm`](Self::disarm) is called after publishing `Ready`,
/// dropping this guard reverts the cell to `Empty` and wakes any waiters.
/// This covers both an early `Err` return *and* a panic unwinding out of the
/// build call, so a single failed or panicking build can never leave the
/// cell wedged in `Building` with other threads blocked on the condvar
/// forever.
struct ServerBuildGuard<'a> {
    cell: &'a ServerBuildCell,
    armed: bool,
}

impl<'a> ServerBuildGuard<'a> {
    const fn new(cell: &'a ServerBuildCell) -> Self {
        Self { cell, armed: true }
    }

    /// Call after successfully publishing `Ready`, so drop does not revert it.
    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ServerBuildGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Best-effort: if the state mutex is poisoned we can't safely reset
        // it, but still notify so waiters re-check and observe the poison
        // (fail fast) instead of blocking on the condvar forever.
        if let Ok(mut g) = lock_mutex(&self.cell.state) {
            *g = ServerBuildState::Empty;
        }
        self.cell.cv.notify_all();
    }
}

#[derive(Clone)]
struct ServerVerifierCache {
    key: VerifierCacheKey,
    cell: Arc<ServerBuildCell>,
}

#[derive(Clone)]
struct ClientVerifierCacheValue {
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    anchors: Arc<TrustAnchors>,
    schemes: Vec<SignatureScheme>,
}

enum ClientBuildState {
    Empty,
    Building,
    Ready(ClientVerifierCacheValue),
}

struct ClientBuildCell {
    state: Mutex<ClientBuildState>,
    cv: Condvar,
}

impl ClientBuildCell {
    const fn new() -> Self {
        Self {
            state: Mutex::new(ClientBuildState::Empty),
            cv: Condvar::new(),
        }
    }
}

/// RAII guard held by the single builder for a [`ClientBuildCell`]; see
/// [`ServerBuildGuard`] for the rationale (panic/early-return safety).
struct ClientBuildGuard<'a> {
    cell: &'a ClientBuildCell,
    armed: bool,
}

impl<'a> ClientBuildGuard<'a> {
    const fn new(cell: &'a ClientBuildCell) -> Self {
        Self { cell, armed: true }
    }

    /// Call after successfully publishing `Ready`, so drop does not revert it.
    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ClientBuildGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut g) = lock_mutex(&self.cell.state) {
            *g = ClientBuildState::Empty;
        }
        self.cell.cv.notify_all();
    }
}

/// A cached client verifier and the trust anchors it was built from.
struct ClientVerifier {
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    anchors: Arc<TrustAnchors>,
}

#[derive(Clone)]
struct ClientVerifierCache {
    key: VerifierCacheKey,
    cell: Arc<ClientBuildCell>,
}

fn build_server_verifier(
    roots: Arc<rustls::RootCertStore>,
    crypto: &Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(crypto))
        .build()
        .map_err(|e| Error::VerifierBuilder(VerifierBuilderError::rustls(e)))?;

    let v: Arc<dyn rustls::client::danger::ServerCertVerifier> = v;

    Ok(v)
}

fn build_server_cache_value(
    anchors: Arc<TrustAnchors>,
    crypto: &Arc<CryptoProvider>,
) -> Result<ServerVerifierCacheValue> {
    let verifier = build_server_verifier(Arc::clone(anchors.all()), crypto)?;
    let schemes = verifier.supported_verify_schemes();
    let supported_algs = crypto.signature_verification_algorithms;

    Ok(ServerVerifierCacheValue {
        verifier,
        anchors,
        supported_algs,
        schemes,
    })
}

fn build_client_verifier(
    roots: Arc<rustls::RootCertStore>,
    crypto: &Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let v = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, Arc::clone(crypto))
        .build()
        .map_err(|e| Error::VerifierBuilder(VerifierBuilderError::rustls(e)))?;

    let v: Arc<dyn rustls::server::danger::ClientCertVerifier> = v;

    Ok(v)
}

/// Returns `true` if `err` is a TLS server-name mismatch from the webpki name check.
///
/// Kept for regression tests around the old fail-open risk: SPIFFE server verification must not
/// decide whether chain validation succeeded by classifying the error from a combined
/// chain-and-name verifier. SPIFFE peer authentication uses the configured trust bundle and the
/// SPIFFE ID (URI SAN), not DNS/IP SAN matching to the dial target.
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
const fn webpki_tls_hostname_mismatch(err: &rustls::Error) -> bool {
    matches!(
        err,
        rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. }
        )
    )
}

// ------------ Server verifier (client side) ------------

/// A rustls [`ServerCertVerifier`](rustls::client::danger::ServerCertVerifier)
/// that authenticates servers by SPIFFE ID.
///
/// This is the verifier [`crate::mtls_client`] and [`crate::tls_client`] install.
/// Build one with [`crate::server_cert_verifier`] to install it in a
/// [`rustls::ClientConfig`] you build yourself.
///
/// For each server certificate it:
///
/// 1. reads the SPIFFE ID from the leaf's single URI SAN;
/// 2. applies the [`TrustDomainPolicy`] and selects the bundle of the ID's trust
///    domain from the current source material, failing with
///    [`Error::NoBundle`] if none exists or none of its authorities can ever
///    anchor a path;
/// 3. checks the X509-SVID leaf constraints;
/// 4. validates the chain against that bundle only, using as trust anchors
///    the authorities that may issue certificates at the handshake time: valid
///    then, CA certificates, and with `keyCertSign` if they have a `KeyUsage`;
///    a path may have no more intermediates than its anchor's
///    `pathLenConstraint`;
/// 5. runs the [`Authorizer`] with [`PeerRole::Server`].
///
/// It does not match the TLS server name against DNS or IP SANs: the SPIFFE ID
/// is the server's identity. Rejections are reported as described in the crate
/// [`Error`] documentation.
///
/// Clones share their caches and their source material.
///
/// # Adding a check
///
/// To check something SPIFFE authentication does not, wrap the verifier in your
/// own [`ServerCertVerifier`](rustls::client::danger::ServerCertVerifier). Run your
/// check only after `verify_server_cert` succeeds, and delegate the other methods,
/// so the handshake signatures are still checked with this verifier's provider. The
/// same works for [`SpiffeClientCertVerifier`] and
/// [`ClientCertVerifier`](rustls::server::danger::ClientCertVerifier).
///
/// This example also rejects servers whose leaf serial number is on a revocation
/// list the application keeps, using `x509-parser` to read the serial number:
///
/// ```no_run
/// use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
/// use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
/// use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
/// use spiffe_rustls::{authorizer, server_cert_verifier, SpiffeServerCertVerifier};
/// use std::collections::HashSet;
/// use std::sync::{Arc, RwLock};
///
/// #[derive(Debug)]
/// struct WithRevocationList {
///     spiffe: Arc<SpiffeServerCertVerifier>,
///     revoked_serials: Arc<RwLock<HashSet<Vec<u8>>>>,
/// }
///
/// impl ServerCertVerifier for WithRevocationList {
///     fn verify_server_cert(
///         &self,
///         end_entity: &CertificateDer<'_>,
///         intermediates: &[CertificateDer<'_>],
///         server_name: &ServerName<'_>,
///         ocsp_response: &[u8],
///         now: UnixTime,
///     ) -> Result<ServerCertVerified, Error> {
///         // SPIFFE authentication and authorization come first.
///         let verified = self.spiffe.verify_server_cert(
///             end_entity,
///             intermediates,
///             server_name,
///             ocsp_response,
///             now,
///         )?;
///         let (_, leaf) = x509_parser::parse_x509_certificate(end_entity)
///             .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
///         let revoked = self
///             .revoked_serials
///             .read()
///             .map_err(|_| Error::General("revocation list unavailable".into()))?
///             .contains(leaf.raw_serial());
///         if revoked {
///             return Err(Error::InvalidCertificate(CertificateError::Revoked));
///         }
///         Ok(verified)
///     }
///
///     fn verify_tls12_signature(
///         &self,
///         message: &[u8],
///         cert: &CertificateDer<'_>,
///         dss: &DigitallySignedStruct,
///     ) -> Result<HandshakeSignatureValid, Error> {
///         self.spiffe.verify_tls12_signature(message, cert, dss)
///     }
///
///     fn verify_tls13_signature(
///         &self,
///         message: &[u8],
///         cert: &CertificateDer<'_>,
///         dss: &DigitallySignedStruct,
///     ) -> Result<HandshakeSignatureValid, Error> {
///         self.spiffe.verify_tls13_signature(message, cert, dss)
///     }
///
///     fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
///         self.spiffe.supported_verify_schemes()
///     }
/// }
///
/// # #[cfg(feature = "aws-lc-rs")]
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
/// let spiffe = server_cert_verifier(source, authorizer::exact(["spiffe://example.org/api"])?)
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
/// let verifier = WithRevocationList {
///     spiffe,
///     revoked_serials: Arc::new(RwLock::new(HashSet::new())),
/// };
///
/// let mut config = rustls::ClientConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .dangerous()
///     .with_custom_certificate_verifier(Arc::new(verifier))
///     .with_no_client_auth();
/// spiffe_rustls::disable_client_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct SpiffeServerCertVerifier {
    provider: Arc<dyn MaterialProvider>,
    /// Builds the per-trust-domain `WebPki` verifiers and checks signatures.
    crypto: Arc<CryptoProvider>,
    authorizer: Arc<dyn Authorizer>,
    policy: TrustDomainPolicy,
    cache: Arc<Mutex<VecDeque<ServerVerifierCache>>>,
    parse_cache: Arc<Mutex<CertParseCache>>,
    last_logged_gen: Arc<Mutex<Option<u64>>>,
}

impl SpiffeServerCertVerifier {
    pub(crate) fn new(
        provider: Arc<dyn MaterialProvider>,
        crypto: Arc<CryptoProvider>,
        authorizer: Arc<dyn Authorizer>,
        policy: TrustDomainPolicy,
    ) -> Self {
        Self {
            provider,
            crypto,
            authorizer,
            policy,
            cache: Arc::new(Mutex::new(VecDeque::with_capacity(VERIFIER_CACHE_CAPACITY))),
            parse_cache: Arc::new(Mutex::new(CertParseCache::new())),
            last_logged_gen: Arc::new(Mutex::new(None)),
        }
    }

    /// Wraps `authorizer` once and uses the backend's provider, for tests that
    /// pass a concrete authorizer.
    #[cfg(test)]
    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    pub(crate) fn for_test(
        provider: Arc<dyn MaterialProvider>,
        authorizer: impl Authorizer,
        policy: TrustDomainPolicy,
    ) -> Self {
        Self::new(
            provider,
            crate::crypto::test_provider(),
            Arc::new(authorizer),
            policy,
        )
    }

    /// Gets or builds a verifier for the given trust domain.
    fn get_or_build_inner(
        &self,
        trust_domain: &spiffe::TrustDomain,
    ) -> Result<ServerVerifierCacheValue> {
        let snap = self.provider.current_material()?;
        let r#gen = snap.generation;

        let td = trust_domain.clone();

        if !self.policy.allows_for(&td, &snap.local_trust_domain) {
            return Err(Error::TrustDomainNotAllowed(td));
        }

        let roots = match snap.roots_by_td.get(&td) {
            Some(roots) => Arc::clone(roots),
            None => return Err(Error::NoBundle(td)),
        };

        let cache_key = (r#gen, td);

        // Select (or create) the per-key single-flight cell under the outer cache mutex.
        let cell: Arc<ServerBuildCell> = {
            let mut guard = lock_mutex(&self.cache).map_err(|()| {
                Error::Internal(InternalError::lock_poisoned("server verifier cache"))
            })?;

            if let Some(entry) = guard.iter().find(|e| e.key == cache_key) {
                Arc::clone(&entry.cell)
            } else {
                let cell = Arc::new(ServerBuildCell::new());
                if guard.len() >= VERIFIER_CACHE_CAPACITY {
                    guard.pop_front(); // FIFO eviction of oldest entry
                }
                guard.push_back(ServerVerifierCache {
                    key: cache_key,
                    cell: Arc::clone(&cell),
                });
                cell
            }
        };

        loop {
            let mut guard = lock_mutex(&cell.state).map_err(|()| {
                Error::Internal(InternalError::lock_poisoned("server verifier cache"))
            })?;

            match &*guard {
                ServerBuildState::Ready(v) => return Ok(v.clone()),

                ServerBuildState::Empty => {
                    // Become the single builder (no race window).
                    *guard = ServerBuildState::Building;
                    drop(guard);

                    // Reverts the cell to `Empty` and wakes waiters unless disarmed
                    // below; covers both `?` below and an unexpected panic from the
                    // (lock-free) build call.
                    let mut build_guard = ServerBuildGuard::new(&cell);

                    // Build without holding any locks.
                    let value = build_server_cache_value(Arc::clone(&roots), &self.crypto)?;

                    // Publish success and wake waiters.
                    let mut g = lock_mutex(&cell.state).map_err(|()| {
                        Error::Internal(InternalError::lock_poisoned("server verifier cache"))
                    })?;
                    let cached = value.clone();
                    *g = ServerBuildState::Ready(value);
                    drop(g);
                    build_guard.disarm();
                    cell.cv.notify_all();
                    return Ok(cached);
                }

                ServerBuildState::Building => {
                    // Wait for builder to publish Ready or revert to Empty on failure.
                    let g = condvar_wait(&cell.cv, guard).map_err(|()| {
                        Error::Internal(InternalError::lock_poisoned("server verifier cache"))
                    })?;
                    drop(g);
                }
            }
        }
    }

    fn supported_schemes_cached(&self, trust_domain: &spiffe::TrustDomain) -> Vec<SignatureScheme> {
        let cell = match lock_mutex(&self.cache) {
            Ok(guard) => guard
                .iter()
                .find(|e| e.key.1 == *trust_domain)
                .map(|e| Arc::clone(&e.cell)),
            Err(_e) => {
                error!("server verifier cache mutex poisoned; returning empty schemes (handshake will fail)");
                return Vec::new();
            }
        };

        if let Some(cell) = cell {
            if let Ok(guard) = lock_mutex(&cell.state) {
                if let ServerBuildState::Ready(v) = &*guard {
                    return v.schemes.clone();
                }
            }
        }

        match self.get_or_build_inner(trust_domain) {
            Ok(v) => v.schemes,
            Err(e) => {
                debug!(
                "failed to build server verifier for trust domain {trust_domain}: {e}; returning empty schemes (handshake will fail)");
                Vec::new()
            }
        }
    }
}

/// Verifies a peer chain to the bundle authorities valid at `now`, applying the
/// anchor constraints and the intermediate `KeyUsage` rule.
fn verify_peer_chain(
    anchors: &TrustAnchors,
    trust_domain: &spiffe::TrustDomain,
    algorithms: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    usage: webpki::KeyUsage,
) -> std::result::Result<(), rustls::Error> {
    // Only the bundle authorities valid at `now` anchor a path.
    let valid = anchors.valid_at(trust_domain, now);
    let anchors = valid
        .as_ref()
        .map_or_else(|| anchors.anchors(), ValidAnchors::anchors);
    chain::verify_peer_cert_chain(anchors, algorithms, end_entity, intermediates, now, usage)
}

impl Debug for SpiffeServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeServerCertVerifier").finish()
    }
}

impl rustls::client::danger::ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Step 1: Extract SPIFFE ID and leaf-constraint check from the certificate (using cache).
        // Extraction is safe because the SPIFFE ID is only used to select the trust domain's root
        // certificate bundle. Cryptographic verification (signature, chain, expiration) is still
        // enforced by rustls-webpki using the selected roots. Policy can further restrict which trust
        // domains are allowed.
        let CachedLeaf {
            spiffe_id,
            leaf_check,
        } = lookup_or_parse_leaf(end_entity, Some(&self.parse_cache)).map_err(rustls_error)?;

        // Step 2: Derive trust domain from SPIFFE ID
        let trust_domain = spiffe_id.trust_domain();

        // Step 3: Get or build verifier for this trust domain
        let verifier = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;

        // Step 4: Enforce SPIFFE-specific peer leaf constraints.
        if let Err(reason) = leaf_check {
            return Err(rustls_error(Error::InvalidLeaf(reason)));
        }

        // Step 5: Verify certificate chain.
        //
        // For SPIFFE server authentication, DNS/IP SAN matching is intentionally not part of the
        // identity check. Verify the chain only, with the webpki call rustls's chain-only helper
        // makes, so path validation is explicit and cannot be masked by any future change in
        // rustls name-check error ordering.
        verify_peer_chain(
            &verifier.anchors,
            trust_domain,
            verifier.supported_algs.all,
            end_entity,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
        )?;

        // Step 6: Apply authorization (only after cryptographic verification succeeds)
        authorize_peer(
            self.authorizer.as_ref(),
            spiffe_id,
            end_entity,
            PeerRole::Server,
        )?;

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // Extract trust domain from cert for signature verification
        let spiffe_id =
            extract_spiffe_id_with_cache(cert, Some(&self.parse_cache)).map_err(rustls_error)?;
        let trust_domain = spiffe_id.trust_domain();
        let inner = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;
        inner.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // Extract trust domain from cert for signature verification
        let spiffe_id =
            extract_spiffe_id_with_cache(cert, Some(&self.parse_cache)).map_err(rustls_error)?;
        let trust_domain = spiffe_id.trust_domain();
        let inner = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;
        inner.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let Ok(snap) = self.provider.current_material() else {
            return Vec::new();
        };
        if snap.roots_by_td.is_empty() {
            return schemes_without_roots(&self.crypto);
        }

        advertised_verify_schemes(
            "server verifier",
            snap.generation,
            &self.last_logged_gen,
            &snap,
            &self.policy,
            |td| self.supported_schemes_cached(td),
        )
    }
}

// ------------ Client verifier (server side) ------------

/// A rustls [`ClientCertVerifier`](rustls::server::danger::ClientCertVerifier)
/// that authenticates clients by SPIFFE ID.
///
/// This is the verifier [`crate::mtls_server`] installs. Build one with
/// [`crate::client_cert_verifier`] to install it in a [`rustls::ServerConfig`]
/// you build yourself.
///
/// Client authentication is mandatory: a client that presents no certificate
/// fails the handshake. Each client certificate goes through the same steps as
/// in [`SpiffeServerCertVerifier`], and the [`Authorizer`] runs with
/// [`PeerRole::Client`]. Rejections are reported as described in the crate
/// [`Error`] documentation.
///
/// Clones share their caches and their source material.
#[derive(Clone)]
pub struct SpiffeClientCertVerifier {
    provider: Arc<dyn MaterialProvider>,
    /// Builds the per-trust-domain `WebPki` verifiers and checks signatures.
    crypto: Arc<CryptoProvider>,
    authorizer: Arc<dyn Authorizer>,
    policy: TrustDomainPolicy,
    cache: Arc<Mutex<VecDeque<ClientVerifierCache>>>,
    parse_cache: Arc<Mutex<CertParseCache>>,
    last_logged_gen: Arc<Mutex<Option<u64>>>,
}

impl SpiffeClientCertVerifier {
    pub(crate) fn new(
        provider: Arc<dyn MaterialProvider>,
        crypto: Arc<CryptoProvider>,
        authorizer: Arc<dyn Authorizer>,
        policy: TrustDomainPolicy,
    ) -> Self {
        Self {
            provider,
            crypto,
            authorizer,
            policy,
            cache: Arc::new(Mutex::new(VecDeque::with_capacity(VERIFIER_CACHE_CAPACITY))),
            parse_cache: Arc::new(Mutex::new(CertParseCache::new())),
            last_logged_gen: Arc::new(Mutex::new(None)),
        }
    }

    /// Wraps `authorizer` once and uses the backend's provider, for tests that
    /// pass a concrete authorizer.
    #[cfg(test)]
    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    pub(crate) fn for_test(
        provider: Arc<dyn MaterialProvider>,
        authorizer: impl Authorizer,
        policy: TrustDomainPolicy,
    ) -> Self {
        Self::new(
            provider,
            crate::crypto::test_provider(),
            Arc::new(authorizer),
            policy,
        )
    }

    /// Gets or builds a verifier for the given trust domain, with the trust
    /// anchors it was built from.
    fn get_or_build_inner(&self, trust_domain: &spiffe::TrustDomain) -> Result<ClientVerifier> {
        let snap = self.provider.current_material()?;
        let r#gen = snap.generation;

        let td = trust_domain.clone();

        if !self.policy.allows_for(&td, &snap.local_trust_domain) {
            return Err(Error::TrustDomainNotAllowed(td));
        }

        let roots = match snap.roots_by_td.get(&td) {
            Some(roots) => Arc::clone(roots),
            None => return Err(Error::NoBundle(td)),
        };

        let cache_key = (r#gen, td);

        let cell: Arc<ClientBuildCell> = {
            let mut guard = lock_mutex(&self.cache).map_err(|()| {
                Error::Internal(InternalError::lock_poisoned("client verifier cache"))
            })?;

            if let Some(entry) = guard.iter().find(|e| e.key == cache_key) {
                Arc::clone(&entry.cell)
            } else {
                let cell = Arc::new(ClientBuildCell::new());
                if guard.len() >= VERIFIER_CACHE_CAPACITY {
                    guard.pop_front(); // FIFO eviction of oldest entry
                }
                guard.push_back(ClientVerifierCache {
                    key: cache_key,
                    cell: Arc::clone(&cell),
                });
                cell
            }
        };

        loop {
            let mut guard = lock_mutex(&cell.state).map_err(|()| {
                Error::Internal(InternalError::lock_poisoned("client verifier cache"))
            })?;

            match &*guard {
                ClientBuildState::Ready(v) => {
                    return Ok(ClientVerifier {
                        verifier: Arc::clone(&v.verifier),
                        anchors: Arc::clone(&v.anchors),
                    });
                }

                ClientBuildState::Empty => {
                    // Become the single builder (no race window).
                    *guard = ClientBuildState::Building;
                    drop(guard);

                    // Reverts the cell to `Empty` and wakes waiters unless disarmed
                    // below; covers both `?` below and an unexpected panic from the
                    // (lock-free) build call.
                    let mut build_guard = ClientBuildGuard::new(&cell);

                    let verifier = build_client_verifier(Arc::clone(roots.all()), &self.crypto)?;

                    let schemes = verifier.supported_verify_schemes();
                    let value = ClientVerifierCacheValue {
                        verifier,
                        anchors: roots,
                        schemes,
                    };

                    let mut g = lock_mutex(&cell.state).map_err(|()| {
                        Error::Internal(InternalError::lock_poisoned("client verifier cache"))
                    })?;
                    let built = ClientVerifier {
                        verifier: Arc::clone(&value.verifier),
                        anchors: Arc::clone(&value.anchors),
                    };
                    *g = ClientBuildState::Ready(value);
                    drop(g);
                    build_guard.disarm();
                    cell.cv.notify_all();
                    return Ok(built);
                }

                ClientBuildState::Building => {
                    let g = condvar_wait(&cell.cv, guard).map_err(|()| {
                        Error::Internal(InternalError::lock_poisoned("client verifier cache"))
                    })?;
                    drop(g);
                }
            }
        }
    }

    fn supported_schemes_cached(&self, trust_domain: &spiffe::TrustDomain) -> Vec<SignatureScheme> {
        let cell = match lock_mutex(&self.cache) {
            Ok(guard) => guard
                .iter()
                .find(|e| e.key.1 == *trust_domain)
                .map(|e| Arc::clone(&e.cell)),
            Err(_e) => {
                error!("client verifier cache mutex poisoned; returning empty schemes (handshake will fail)");
                return Vec::new();
            }
        };

        if let Some(cell) = cell {
            if let Ok(guard) = lock_mutex(&cell.state) {
                if let ClientBuildState::Ready(v) = &*guard {
                    return v.schemes.clone();
                }
            }
        }

        match self.get_or_build_inner(trust_domain) {
            Ok(v) => v.verifier.supported_verify_schemes(),
            Err(e) => {
                debug!(
                "failed to build client verifier for trust domain {trust_domain}: {e}; returning empty schemes (handshake will fail)");
                Vec::new()
            }
        }
    }
}

impl Debug for SpiffeClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeClientCertVerifier").finish()
    }
}

impl rustls::server::danger::ClientCertVerifier for SpiffeClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // Returning an empty hint list is correct (it does not weaken verification);
        // it only affects what the peer *might* send. Keeping this simple avoids
        // lifetime/locking complexity.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // Step 1: Extract SPIFFE ID and leaf-constraint check from the certificate (using cache).
        // Extraction is safe because the SPIFFE ID is only used to select the trust domain's root
        // certificate bundle. Cryptographic verification (signature, chain, expiration) is still
        // enforced by rustls-webpki using the selected roots. Policy can further restrict which trust
        // domains are allowed.
        let CachedLeaf {
            spiffe_id,
            leaf_check,
        } = lookup_or_parse_leaf(end_entity, Some(&self.parse_cache)).map_err(rustls_error)?;

        // Step 2: Derive trust domain from SPIFFE ID
        let trust_domain = spiffe_id.trust_domain();

        // Step 3: Get or build verifier for this trust domain
        let inner = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;

        // Step 4: Enforce SPIFFE-specific peer leaf constraints.
        if let Err(reason) = leaf_check {
            return Err(rustls_error(Error::InvalidLeaf(reason)));
        }

        // Step 5: Verify certificate chain cryptographically, with the webpki
        // call rustls's client verifier makes and the anchor constraints, which
        // rustls cannot apply.
        verify_peer_chain(
            &inner.anchors,
            trust_domain,
            self.crypto.signature_verification_algorithms.all,
            end_entity,
            intermediates,
            now,
            webpki::KeyUsage::client_auth(),
        )?;

        // Step 6: Apply authorization (only after cryptographic verification succeeds)
        authorize_peer(
            self.authorizer.as_ref(),
            spiffe_id,
            end_entity,
            PeerRole::Client,
        )?;

        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // Extract trust domain from cert for signature verification
        let spiffe_id =
            extract_spiffe_id_with_cache(cert, Some(&self.parse_cache)).map_err(rustls_error)?;
        let trust_domain = spiffe_id.trust_domain();
        let inner = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;
        inner.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // Extract trust domain from cert for signature verification
        let spiffe_id =
            extract_spiffe_id_with_cache(cert, Some(&self.parse_cache)).map_err(rustls_error)?;
        let trust_domain = spiffe_id.trust_domain();
        let inner = self
            .get_or_build_inner(trust_domain)
            .map_err(rustls_error)?;
        inner.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let Ok(snap) = self.provider.current_material() else {
            return Vec::new();
        };
        if snap.roots_by_td.is_empty() {
            return schemes_without_roots(&self.crypto);
        }

        advertised_verify_schemes(
            "client verifier",
            snap.generation,
            &self.last_logged_gen,
            &snap,
            &self.policy,
            |td| self.supported_schemes_cached(td),
        )
    }
}

/// Signature schemes to advertise when no trust domain has roots.
///
/// That happens only after `X509Source` drops its local bundle (an SVID with an empty
/// `bundle`). Every per-trust-domain verifier would advertise the provider's schemes, so
/// advertise those: the handshake then reaches certificate verification, which rejects the
/// peer with `NoBundle`, the same as when another trust domain still has roots.
fn schemes_without_roots(crypto: &CryptoProvider) -> Vec<SignatureScheme> {
    crypto.signature_verification_algorithms.supported_schemes()
}

/// Computes the signature schemes to advertise during TLS handshake.
///
/// # Normal case
/// Returns the intersection of schemes across all trust domains allowed by policy.
/// This ensures compatibility: only schemes supported by all allowed trust domains
/// are advertised, reducing the risk of handshake failures.
///
/// # Empty-policy case
/// If policy excludes every trust domain in the snapshot, this returns an empty
/// scheme list instead of advertising schemes from disallowed trust domains. This
/// preserves fail-closed semantics, but it also means the TLS layer may fail
/// before certificate verification can report `TrustDomainNotAllowed`.
fn advertised_verify_schemes(
    label: &str,
    r#gen: u64,
    last_logged_gen: &Mutex<Option<u64>>,
    snap: &MaterialSnapshot,
    policy: &TrustDomainPolicy,
    mut per_td_schemes: impl FnMut(&spiffe::TrustDomain) -> Vec<SignatureScheme>,
) -> Vec<SignatureScheme> {
    // Collect schemes for trust domains allowed by policy.
    let mut scheme_sets: Vec<Vec<SignatureScheme>> = Vec::new();
    let mut allowed_count = 0usize;

    for td in snap.roots_by_td.keys() {
        if !policy.allows_for(td, &snap.local_trust_domain) {
            continue;
        }

        allowed_count += 1;
        let schemes = per_td_schemes(td);
        if !schemes.is_empty() {
            scheme_sets.push(schemes);
        }
    }

    // Normal case: intersection across allowed trust domains.
    if let Some(first) = scheme_sets.first() {
        return first
            .iter()
            .filter(|scheme| scheme_sets.iter().skip(1).all(|set| set.contains(scheme)))
            .copied()
            .collect();
    }

    if allowed_count > 0 {
        return Vec::new();
    }

    // Policy excluded all trust domains: return empty schemes rather than exposing
    // schemes from disallowed trust domains.
    let should_log = match lock_mutex(last_logged_gen) {
        Ok(mut guard) => {
            if guard.as_ref() == Some(&r#gen) {
                false
            } else {
                *guard = Some(r#gen);
                true
            }
        }
        Err(_e) => true, // poisoned mutex: skip "log once" optimization
    };

    if should_log {
        let snapshot_tds = join_trust_domains(snap.roots_by_td.keys());
        error!(
            "{label}: trust domain policy excludes all trust domains in current bundle set \
            (snapshot trust domains: {snapshot_tds}); returning empty schemes (handshake will fail closed)");
    }

    Vec::new()
}

fn join_trust_domains<'a, I: Iterator<Item = &'a spiffe::TrustDomain>>(tds: I) -> String {
    tds.map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
#[path = "verifier/issuer_key_usage_tests.rs"]
mod issuer_key_usage_tests;

#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
mod tests {
    use super::*;
    use crate::test_clock::fixture_time;
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::danger::ClientCertVerifier as _;
    use rustls::RootCertStore;
    use spiffe::TrustDomain;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::OnceLock;

    const PATHLESS_LEAF_REASON: &str = "must have a non-root path";

    fn ensure_provider() {
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(crate::crypto::install_test_default);
    }

    fn fixture_spiffe_leaf_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spiffe_leaf.der"
        ))
    }

    /// Leaf certificate with only a SPIFFE URI in SAN (typical SPIRE default; no DNS SAN).
    fn fixture_spiffe_leaf_uri_only_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spiffe_leaf_uri_only.der"
        ))
    }

    fn fixture_no_spiffe_leaf_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/no_spiffe_leaf.der"
        ))
    }

    /// Self-signed signing (CA) certificate that carries a SPIFFE URI SAN
    /// (`cA=true`, `keyCertSign`/`cRLSign` set). Such a certificate must never be
    /// accepted as a peer leaf identity, per X509-SVID spec section 5.2.
    fn fixture_ca_with_spiffe_signing_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ca_with_spiffe_signing.der"
        ))
    }

    fn cert_ca_with_spiffe_signing() -> CertificateDer<'static> {
        CertificateDer::from(fixture_ca_with_spiffe_signing_der().to_vec())
    }

    fn fixture_ca_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ca.der"
        ))
    }

    /// CA-signed leaf with a bare trust-domain SPIFFE ID (`spiffe://example.org`).
    fn fixture_pathless_leaf_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pathless_leaf.der"
        ))
    }

    fn fixture_pathless_ca_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pathless_ca.der"
        ))
    }

    fn fixture_leaf_key_pkcs8_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/leaf.key.pkcs8"
        ))
    }

    fn cert_with_spiffe() -> CertificateDer<'static> {
        CertificateDer::from(fixture_spiffe_leaf_der().to_vec())
    }

    fn cert_with_pathless_spiffe_id() -> CertificateDer<'static> {
        CertificateDer::from(fixture_pathless_leaf_der().to_vec())
    }

    fn cert_with_spiffe_uri_only() -> CertificateDer<'static> {
        CertificateDer::from(fixture_spiffe_leaf_uri_only_der().to_vec())
    }

    fn cert_without_spiffe() -> CertificateDer<'static> {
        CertificateDer::from(fixture_no_spiffe_leaf_der().to_vec())
    }

    /// Leaf with a SPIFFE URI SAN but no key usage extension at all.
    fn fixture_spiffe_leaf_no_key_usage_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spiffe_leaf_no_key_usage.der"
        ))
    }

    /// Leaf with a SPIFFE URI SAN and a key usage extension that does not set
    /// `digitalSignature` (only `keyEncipherment`).
    fn fixture_spiffe_leaf_no_digital_signature_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spiffe_leaf_no_digital_signature.der"
        ))
    }

    fn cert_with_spiffe_no_key_usage() -> CertificateDer<'static> {
        CertificateDer::from(fixture_spiffe_leaf_no_key_usage_der().to_vec())
    }

    fn cert_with_spiffe_no_digital_signature() -> CertificateDer<'static> {
        CertificateDer::from(fixture_spiffe_leaf_no_digital_signature_der().to_vec())
    }

    fn roots_with_ca() -> Arc<TrustAnchors> {
        crate::material::roots_from_certs(
            &TrustDomain::new("example.org").unwrap(),
            &[CertificateDer::from(fixture_ca_der().to_vec())],
            &mut crate::material::Diagnostics::default(),
        )
        .expect("fixture CA must parse")
    }

    fn roots_with_pathless_ca() -> Arc<TrustAnchors> {
        crate::material::roots_from_certs(
            &TrustDomain::new("example.org").unwrap(),
            &[CertificateDer::from(fixture_pathless_ca_der().to_vec())],
            &mut crate::material::Diagnostics::default(),
        )
        .expect("pathless fixture CA must parse")
    }

    fn fixture_ca_uri_only_der() -> &'static [u8] {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ca_uri_only.der"
        ))
    }

    fn roots_with_ca_uri_only() -> Arc<TrustAnchors> {
        crate::material::roots_from_certs(
            &TrustDomain::new("example.org").unwrap(),
            &[CertificateDer::from(fixture_ca_uri_only_der().to_vec())],
            &mut crate::material::Diagnostics::default(),
        )
        .expect("fixture CA must parse")
    }

    fn certified_key_from_fixtures() -> Arc<rustls::sign::CertifiedKey> {
        ensure_provider();

        let certs = vec![CertificateDer::from(fixture_spiffe_leaf_der().to_vec())];

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            fixture_leaf_key_pkcs8_der().to_vec(),
        ));

        let provider = crate::crypto::test_provider();

        let signing_key = provider
            .key_provider
            .load_private_key(key_der)
            .expect("fixture private key must load");

        Arc::new(rustls::sign::CertifiedKey::new(certs, signing_key))
    }

    #[derive(Clone)]
    struct StaticMaterial(Arc<MaterialSnapshot>);

    impl MaterialProvider for StaticMaterial {
        fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
            Ok(Arc::clone(&self.0))
        }
    }

    fn static_provider_single_td(generation: u64, td: &str) -> Arc<dyn MaterialProvider> {
        let mut roots_by_td = BTreeMap::new();
        let td = TrustDomain::new(td).expect("valid trust domain");
        roots_by_td.insert(td, roots_with_ca());

        Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })))
    }

    fn static_provider_example_org(generation: u64) -> Arc<dyn MaterialProvider> {
        static_provider_single_td(generation, "example.org")
    }

    fn static_provider_pathless_example_org(generation: u64) -> Arc<dyn MaterialProvider> {
        let mut roots_by_td = BTreeMap::new();
        roots_by_td.insert(
            TrustDomain::new("example.org").expect("valid trust domain"),
            roots_with_pathless_ca(),
        );

        Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })))
    }

    fn server_name_example_org() -> ServerName<'static> {
        ServerName::try_from("example.org").unwrap()
    }

    fn server_name_localhost() -> ServerName<'static> {
        ServerName::try_from("localhost").unwrap()
    }

    fn static_provider_uri_only_example_org(generation: u64) -> Arc<dyn MaterialProvider> {
        let mut roots_by_td = BTreeMap::new();
        let td = TrustDomain::new("example.org").expect("valid trust domain");
        roots_by_td.insert(td, roots_with_ca_uri_only());

        Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })))
    }

    /// Returns the crate error inside a peer rejection, which rustls reports to
    /// the peer as `certificate_unknown`.
    fn assert_other_downcasts_to_error(err: &rustls::Error) -> &Error {
        match err {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) => other
                .0
                .downcast_ref::<Error>()
                .expect("a peer rejection must wrap crate::Error"),
            _ => panic!("expected InvalidCertificate(CertificateError::Other(..)), got: {err:?}"),
        }
    }

    fn assert_pathless_leaf_error(error: &Error) {
        match error {
            Error::InvalidLeaf(reason) => assert!(
                reason.to_string().contains(PATHLESS_LEAF_REASON),
                "expected pathless leaf reason, got {reason:?}"
            ),
            other => panic!("expected Error::InvalidLeaf, got {other:?}"),
        }
    }

    #[test]
    fn verifiers_keep_the_builder_authorizer_without_rewrapping_it() {
        ensure_provider();
        let shared: Arc<dyn Authorizer> = Arc::new(crate::authorizer::any());
        let server = SpiffeServerCertVerifier::new(
            static_provider_example_org(1),
            crate::crypto::test_provider(),
            Arc::clone(&shared),
            TrustDomainPolicy::default(),
        );
        let client = SpiffeClientCertVerifier::new(
            static_provider_example_org(1),
            crate::crypto::test_provider(),
            Arc::clone(&shared),
            TrustDomainPolicy::default(),
        );
        assert!(Arc::ptr_eq(&server.authorizer, &shared));
        assert!(Arc::ptr_eq(&client.authorizer, &shared));
    }

    #[test]
    fn verifier_builder_errors_keep_the_rustls_error_as_source() {
        ensure_provider();
        let expected = rustls::server::VerifierBuilderError::NoRootAnchors;
        let empty = || Arc::new(RootCertStore::empty());
        for error in [
            build_server_verifier(empty(), &crate::crypto::test_provider()).err(),
            build_client_verifier(empty(), &crate::crypto::test_provider()).err(),
        ] {
            let Some(error @ Error::VerifierBuilder(payload)) = &error else {
                panic!("expected VerifierBuilder, got {error:?}");
            };
            let source = std::error::Error::source(payload)
                .and_then(|source| source.downcast_ref::<rustls::server::VerifierBuilderError>());
            assert!(
                matches!(
                    source,
                    Some(rustls::server::VerifierBuilderError::NoRootAnchors)
                ),
                "got {source:?}"
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "rustls verifier builder error: rustls cannot build the verifier: {expected}"
                )
            );
        }
    }

    #[test]
    fn extract_spiffe_id_ok() {
        let id = extract_spiffe_id(&cert_with_spiffe()).unwrap();
        assert_eq!(id.to_string(), "spiffe://example.org/service");
    }

    #[test]
    fn extract_spiffe_id_missing() {
        let err = extract_spiffe_id(&cert_without_spiffe()).unwrap_err();
        assert!(matches!(err, Error::MissingSpiffeId));
    }

    #[test]
    fn peer_spiffe_id_reports_missing_identity_when_san_has_only_dns() {
        let mut leaf = fixture_spiffe_leaf_uri_only_der().to_vec();
        let uri = b"spiffe://example.org/service";
        let start = leaf
            .windows(uri.len())
            .position(|window| window == uri)
            .expect("fixture contains the SPIFFE URI SAN");
        let tag = leaf
            .get_mut(start.checked_sub(2).expect("URI tag before its value"))
            .expect("URI tag in fixture");
        assert_eq!(*tag, 0x86);
        *tag = 0x82;
        let leaf = CertificateDer::from(leaf);

        assert!(matches!(
            spiffe::cert::spiffe_id_from_der(leaf.as_ref()),
            Err(spiffe::cert::error::CertificateError::MissingSpiffeId)
        ));
        assert!(matches!(
            peer_spiffe_id(&[leaf]),
            Err(Error::MissingSpiffeId)
        ));
    }

    #[test]
    fn peer_spiffe_id_reads_only_the_leaf() {
        let chain = [cert_with_spiffe(), cert_without_spiffe()];
        assert_eq!(
            peer_spiffe_id(&chain).unwrap().to_string(),
            "spiffe://example.org/service"
        );
        assert!(matches!(
            peer_spiffe_id(&[cert_without_spiffe(), cert_with_spiffe()]),
            Err(Error::MissingSpiffeId)
        ));
    }

    #[test]
    fn peer_spiffe_id_rejects_leaf_with_multiple_uri_sans() {
        let leaf = CertificateDer::from(
            include_bytes!("../tests/fixtures/multiple_uri_leaf.der").as_slice(),
        );
        let error = peer_spiffe_id(&[leaf]).unwrap_err();
        let Error::CertParse(payload) = &error else {
            panic!("expected Error::CertParse, got {error:?}");
        };
        let source = std::error::Error::source(payload)
            .and_then(|source| source.downcast_ref::<spiffe::cert::error::CertificateError>());
        assert!(
            matches!(
                source,
                Some(spiffe::cert::error::CertificateError::MultipleUriSanEntries)
            ),
            "got {source:?}"
        );
        assert_eq!(
            error.to_string(),
            "failed parsing peer certificate: cannot read the SPIFFE ID: certificate contains \
             multiple URI SAN entries"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn invalid_leaf_kind_names_the_violated_constraint() {
        use crate::InvalidLeafErrorKind as Kind;

        let kind = |cert: CertificateDer<'static>| {
            let id = extract_spiffe_id(&cert)
                .unwrap_or_else(|_| SpiffeId::new("spiffe://example.org/service").unwrap());
            leaf_constraint_check(&cert, &id).unwrap_err().kind()
        };
        assert_eq!(kind(cert_with_pathless_spiffe_id()), Kind::PathlessSpiffeId);
        assert_eq!(
            kind(CertificateDer::from(fixture_ca_der().to_vec())),
            Kind::CaUsedAsEndEntity
        );
        assert_eq!(kind(cert_with_spiffe_no_key_usage()), Kind::MissingKeyUsage);
        assert_eq!(
            kind(cert_with_spiffe_no_digital_signature()),
            Kind::MissingDigitalSignature
        );
        assert_eq!(
            kind(CertificateDer::from(vec![0x30, 0x03, 0x01, 0x01, 0x00])),
            Kind::BadEncoding
        );
    }

    #[test]
    fn leaf_constraint_check_keeps_the_parser_error_as_source() {
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x01, 0x01, 0x00]);
        let id = SpiffeId::new("spiffe://example.org/service").unwrap();
        let reason = leaf_constraint_check(&garbage, &id).unwrap_err();
        let source = std::error::Error::source(&reason)
            .and_then(|source| source.downcast_ref::<x509_parser::error::X509Error>())
            .expect("the parser error is the source");
        assert_eq!(
            Error::InvalidLeaf(reason.clone()).to_string(),
            format!(
                "peer leaf certificate is not a valid X509-SVID leaf: the certificate or one of \
                 its extensions cannot be parsed: {source}"
            )
        );
    }

    #[test]
    fn peer_spiffe_id_rejects_empty_chain_and_unparsable_leaf() {
        assert!(matches!(peer_spiffe_id(&[]), Err(Error::MissingSpiffeId)));
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x01, 0x01, 0x00]);
        assert!(matches!(
            peer_spiffe_id(&[garbage]),
            Err(Error::CertParse(_))
        ));
    }

    #[test]
    fn peer_spiffe_id_does_not_check_leaf_constraints() {
        // Each leaf fails `leaf_constraint_check` but carries a valid SPIFFE ID.
        for (leaf, expected) in [
            (cert_ca_with_spiffe_signing(), "spiffe://example.org/signer"),
            (cert_with_pathless_spiffe_id(), "spiffe://example.org"),
            (
                cert_with_spiffe_no_key_usage(),
                "spiffe://example.org/service",
            ),
            (
                cert_with_spiffe_no_digital_signature(),
                "spiffe://example.org/service",
            ),
        ] {
            let id = SpiffeId::new(expected).unwrap();
            leaf_constraint_check(&leaf, &id).unwrap_err();
            assert_eq!(peer_spiffe_id(&[leaf]).unwrap(), id);
        }
    }

    #[test]
    fn leaf_constraint_check_accepts_leaf_certificate() {
        let cert = cert_with_spiffe();
        let id = extract_spiffe_id(&cert).unwrap();
        leaf_constraint_check(&cert, &id).unwrap();

        let cert = cert_with_spiffe_uri_only();
        let id = extract_spiffe_id(&cert).unwrap();
        leaf_constraint_check(&cert, &id).unwrap();
    }

    #[test]
    fn leaf_constraint_check_rejects_pathless_spiffe_id() {
        let cert = cert_with_pathless_spiffe_id();
        let id = extract_spiffe_id(&cert).unwrap();
        let reason = leaf_constraint_check(&cert, &id).unwrap_err();
        assert_eq!(
            reason.to_string(),
            "leaf SPIFFE ID must have a non-root path component"
        );
        assert!(std::error::Error::source(&reason).is_none());
    }

    #[test]
    fn leaf_constraint_check_rejects_ca_certificate() {
        // ca.der has CA:TRUE and keyCertSign/cRLSign set.
        leaf_constraint_check(
            &CertificateDer::from(fixture_ca_der().to_vec()),
            &SpiffeId::new("spiffe://example.org/service").unwrap(),
        )
        .unwrap_err();
    }

    #[test]
    fn leaf_constraint_check_rejects_signing_cert_with_spiffe_id() {
        let cert = cert_ca_with_spiffe_signing();
        let id = extract_spiffe_id(&cert).unwrap();
        leaf_constraint_check(&cert, &id).unwrap_err();
    }

    #[test]
    fn leaf_constraint_check_rejects_leaf_without_key_usage() {
        // A leaf SVID must carry a key usage extension with digitalSignature set;
        // a leaf with no key usage extension must be rejected.
        let cert = cert_with_spiffe_no_key_usage();
        let id = extract_spiffe_id(&cert).unwrap();
        leaf_constraint_check(&cert, &id).unwrap_err();
    }

    #[test]
    fn leaf_constraint_check_rejects_leaf_without_digital_signature() {
        // A leaf with key usage present but digitalSignature unset must be rejected.
        let cert = cert_with_spiffe_no_digital_signature();
        let id = extract_spiffe_id(&cert).unwrap();
        leaf_constraint_check(&cert, &id).unwrap_err();
    }

    #[test]
    fn server_verifier_rejects_ca_signed_pathless_leaf_with_any_authorizer() {
        ensure_provider();

        // Accepts every peer, like `authorizer::any()`, and counts its calls: the leaf
        // check must reject before the authorizer runs.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_pathless_example_org(1),
            move |_peer: &SpiffeId| {
                counter.fetch_add(1, Ordering::SeqCst);
                true
            },
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_pathless_spiffe_id(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert_pathless_leaf_error(e);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn client_verifier_rejects_ca_signed_pathless_leaf_with_any_authorizer() {
        ensure_provider();

        // Accepts every peer, like `authorizer::any()`, and counts its calls: the leaf
        // check must reject before the authorizer runs.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let verifier = SpiffeClientCertVerifier::for_test(
            static_provider_pathless_example_org(1),
            move |_peer: &SpiffeId| {
                counter.fetch_add(1, Ordering::SeqCst);
                true
            },
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_client_cert(&cert_with_pathless_spiffe_id(), &[], fixture_time())
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert_pathless_leaf_error(e);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// A signing-capable certificate that carries a SPIFFE ID must be rejected
    /// before chain validation or authorization can accept it as a peer identity.
    #[test]
    fn server_verifier_rejects_signing_cert_presented_as_leaf() {
        ensure_provider();

        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_ca_with_spiffe_signing(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::InvalidLeaf(_)), "got {e:?}");
    }

    #[test]
    fn client_verifier_rejects_signing_cert_presented_as_leaf() {
        ensure_provider();

        let verifier = SpiffeClientCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_client_cert(&cert_ca_with_spiffe_signing(), &[], fixture_time())
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::InvalidLeaf(_)), "got {e:?}");
    }

    #[test]
    fn server_verifier_rejects_unauthorized_spiffe_id() {
        ensure_provider();

        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| false,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::UnauthorizedSpiffeId { .. }));
    }

    #[test]
    fn client_verifier_rejects_unauthorized_spiffe_id() {
        ensure_provider();

        let verifier = SpiffeClientCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| false,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_client_cert(&cert_with_spiffe(), &[], fixture_time())
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::UnauthorizedSpiffeId { .. }));
    }

    #[test]
    fn server_verifier_accepts_authorized_spiffe_id() {
        ensure_provider();

        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            |id: &SpiffeId| id.to_string() == "spiffe://example.org/service",
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let _: rustls::client::danger::ServerCertVerified = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap();
    }

    /// URI-only SVID (no DNS SAN) with `server_name` `localhost`, as when dialing a SPIRE workload
    /// on loopback. Chain validation must succeed; TLS hostname checks must not apply.
    #[test]
    fn server_verifier_accepts_uri_only_svid_when_server_name_is_localhost() {
        ensure_provider();

        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_uri_only_example_org(1),
            |id: &SpiffeId| id.to_string() == "spiffe://example.org/service",
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let _: rustls::client::danger::ServerCertVerified = verifier
            .verify_server_cert(
                &cert_with_spiffe_uri_only(),
                &[],
                &server_name_localhost(),
                &[],
                fixture_time(),
            )
            .unwrap();
    }

    #[test]
    fn webpki_combined_verifier_reports_name_mismatch_for_valid_uri_only_svid() {
        ensure_provider();

        let verifier = build_server_verifier(
            Arc::clone(roots_with_ca_uri_only().all()),
            &crate::crypto::test_provider(),
        )
        .unwrap();
        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe_uri_only(),
                &[],
                &server_name_localhost(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        assert!(
            webpki_tls_hostname_mismatch(&err),
            "fixture must exercise rustls DNS/IP name mismatch handling: {err:?}"
        );
    }

    /// Wrong trust anchor: chain validation fails inside rustls before hostname checks. We must not
    /// treat that as a hostname-only case or accept the certificate.
    #[test]
    fn server_verifier_rejects_mismatched_trust_anchor_with_uri_only_leaf_and_localhost() {
        ensure_provider();

        // `cert_with_spiffe_uri_only` chains to `ca_uri_only.der`; provider supplies `ca.der` only.
        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe_uri_only(),
                &[],
                &server_name_localhost(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        assert!(
            !webpki_tls_hostname_mismatch(&err),
            "unknown issuer must not be classified as hostname mismatch: {err:?}"
        );
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "expected UnknownIssuer, got {err:?}"
        );
    }

    /// Trust-domain confusion: a peer leaf whose SPIFFE ID claims trust domain A
    /// must be verified against trust domain A's roots, not against any root that
    /// happens to be present in the bundle set.
    ///
    /// Here `cert_with_spiffe` claims `spiffe://example.org/service` and is signed
    /// by `ca.der`. The bundle set maps `example.org` to an unrelated CA
    /// (`ca_uri_only.der`) and maps a second trust domain (`other.org`) to the real
    /// signer (`ca.der`). If the verifier selected roots by trust domain, chain
    /// validation must fail with `UnknownIssuer`; if it instead tried every trusted
    /// root, it would wrongly succeed.
    #[test]
    fn server_verifier_rejects_trust_domain_confusion_across_bundle_set() {
        ensure_provider();

        // example.org -> wrong CA (did not sign the leaf); other.org -> real signer.
        let mut roots_by_td = BTreeMap::new();
        roots_by_td.insert(
            TrustDomain::new("example.org").unwrap(),
            roots_with_ca_uri_only(),
        );
        roots_by_td.insert(TrustDomain::new("other.org").unwrap(), roots_with_ca());

        let provider: Arc<dyn MaterialProvider> =
            Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
                generation: 1,
                certified_key: certified_key_from_fixtures(),
                local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
                roots_by_td,
            })));

        // Authorizer accepts the claimed ID so the only possible rejection comes
        // from trust-domain-scoped root selection / chain validation.
        let verifier = SpiffeServerCertVerifier::for_test(
            provider,
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "leaf signed by other.org's CA must not validate against example.org's roots, \
             even though that CA is present in the bundle set; got {err:?}"
        );
    }

    #[test]
    fn server_verifier_does_not_authorize_when_chain_invalid_even_if_name_mismatch() {
        ensure_provider();

        // `cert_with_spiffe_uri_only` has no DNS/IP SAN for localhost and chains to
        // `ca_uri_only.der`; provider supplies `ca.der` only. Even if a combined verifier ever
        // reported the name mismatch first, SPIFFE authorization must not run for this chain.
        let authorize_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&authorize_calls);
        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            move |_peer: &SpiffeId| {
                calls.fetch_add(1, Ordering::SeqCst);
                true
            },
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe_uri_only(),
                &[],
                &server_name_localhost(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "expected UnknownIssuer, got {err:?}"
        );
        assert_eq!(
            authorize_calls.load(Ordering::SeqCst),
            0,
            "authorization must run only after chain validation succeeds"
        );
    }

    /// Same scenario as `server_verifier_rejects_mismatched_trust_anchor_with_uri_only_leaf_and_localhost`,
    /// but with a leaf that includes a DNS SAN: chain failure must still be fatal.
    #[test]
    fn server_verifier_rejects_mismatched_trust_anchor_with_dns_san_leaf() {
        ensure_provider();

        // `cert_with_spiffe` chains to `ca.der`; provider supplies `ca_uri_only.der` only.
        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_uri_only_example_org(1),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        assert!(!webpki_tls_hostname_mismatch(&err));
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ),
            "expected UnknownIssuer, got {err:?}"
        );
    }

    #[test]
    fn client_verifier_accepts_authorized_spiffe_id() {
        ensure_provider();

        let verifier = SpiffeClientCertVerifier::for_test(
            static_provider_example_org(1),
            |id: &SpiffeId| id.to_string() == "spiffe://example.org/service",
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let _: rustls::server::danger::ClientCertVerified = verifier
            .verify_client_cert(&cert_with_spiffe(), &[], fixture_time())
            .unwrap();
    }

    fn static_provider_with_svid_domain(svid_domain: &str) -> Arc<dyn MaterialProvider> {
        let roots_by_td = BTreeMap::from([(
            TrustDomain::new("example.org").expect("valid trust domain"),
            roots_with_ca(),
        )]);
        Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new(svid_domain).expect("valid trust domain"),
            roots_by_td,
        })))
    }

    #[test]
    fn own_trust_domain_policy_follows_the_snapshot_svid_domain() {
        ensure_provider();

        // Peer is in example.org; the bundle set also holds example.org.
        let accepting = static_provider_with_svid_domain("example.org");
        let rejecting = static_provider_with_svid_domain("other.org");

        let server = |provider| {
            SpiffeServerCertVerifier::for_test(
                provider,
                |_peer: &SpiffeId| true,
                TrustDomainPolicy::own_trust_domain(),
            )
        };
        let verify = |v: &SpiffeServerCertVerifier| {
            v.verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
        };
        let _: rustls::client::danger::ServerCertVerified =
            verify(&server(Arc::clone(&accepting))).unwrap();
        let err = verify(&server(Arc::clone(&rejecting))).unwrap_err();
        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::TrustDomainNotAllowed(td) if td.to_string() == "example.org"));
        assert_eq!(
            server(Arc::clone(&rejecting)).supported_verify_schemes(),
            Vec::<SignatureScheme>::new()
        );
        assert_ne!(
            server(accepting).supported_verify_schemes(),
            Vec::<SignatureScheme>::new()
        );

        let client = |provider| {
            SpiffeClientCertVerifier::for_test(
                provider,
                |_peer: &SpiffeId| true,
                TrustDomainPolicy::own_trust_domain(),
            )
        };
        let err = client(rejecting)
            .verify_client_cert(&cert_with_spiffe(), &[], fixture_time())
            .unwrap_err();
        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::TrustDomainNotAllowed(_)));
    }

    #[test]
    fn server_verifier_rejects_trust_domain_not_allowed() {
        ensure_provider();

        let policy =
            TrustDomainPolicy::only(TrustDomain::new("other.org").expect("valid trust domain"));

        let verifier = SpiffeServerCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| true,
            policy,
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::TrustDomainNotAllowed(td) if td.to_string() == "example.org"));
    }

    #[test]
    fn client_verifier_rejects_trust_domain_not_allowed() {
        ensure_provider();

        let policy =
            TrustDomainPolicy::only(TrustDomain::new("other.org").expect("valid trust domain"));

        let verifier = SpiffeClientCertVerifier::for_test(
            static_provider_example_org(1),
            |_peer: &SpiffeId| true,
            policy,
        );

        let err = verifier
            .verify_client_cert(&cert_with_spiffe(), &[], fixture_time())
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::TrustDomainNotAllowed(td) if td.to_string() == "example.org"));
    }

    #[test]
    fn server_verifier_rejects_missing_bundle() {
        ensure_provider();

        // Provider contains roots for "other.org" only, but cert is for example.org
        let provider = static_provider_single_td(1, "other.org");

        let verifier = SpiffeServerCertVerifier::for_test(
            provider,
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_server_cert(
                &cert_with_spiffe(),
                &[],
                &server_name_example_org(),
                &[],
                fixture_time(),
            )
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::NoBundle(td) if td.to_string() == "example.org"));
    }

    #[test]
    fn client_verifier_rejects_missing_bundle() {
        ensure_provider();

        let provider = static_provider_single_td(1, "other.org");

        let verifier = SpiffeClientCertVerifier::for_test(
            provider,
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let err = verifier
            .verify_client_cert(&cert_with_spiffe(), &[], fixture_time())
            .unwrap_err();

        let e = assert_other_downcasts_to_error(&err);
        assert!(matches!(e, Error::NoBundle(td) if td.to_string() == "example.org"));
    }

    #[test]
    fn supported_verify_schemes_intersection_is_subset_of_each_td() {
        ensure_provider();

        // Provider with multiple trust domains
        let mut roots_by_td = BTreeMap::new();
        let td1 = TrustDomain::new("example.org").expect("valid trust domain");
        let td2 = TrustDomain::new("other.org").expect("valid trust domain");
        roots_by_td.insert(td1.clone(), roots_with_ca());
        roots_by_td.insert(td2.clone(), roots_with_ca());

        let provider = Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })));

        let verifier = SpiffeServerCertVerifier::for_test(
            provider,
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        let schemes_td1 = verifier.supported_schemes_cached(&td1);
        let schemes_td2 = verifier.supported_schemes_cached(&td2);

        let intersection = verifier.supported_verify_schemes();
        assert_ne!(intersection, []);

        for scheme in &intersection {
            assert!(
                schemes_td1.contains(scheme),
                "intersection scheme not in td1"
            );
            assert!(
                schemes_td2.contains(scheme),
                "intersection scheme not in td2"
            );
        }
    }

    #[test]
    fn advertised_verify_schemes_allow_list_uses_only_allowed_trust_domains() {
        ensure_provider();

        let td1 = TrustDomain::new("example.org").expect("valid trust domain");
        let td2 = TrustDomain::new("other.org").expect("valid trust domain");

        let mut roots_by_td = BTreeMap::new();
        roots_by_td.insert(td1.clone(), roots_with_ca());
        roots_by_td.insert(td2, roots_with_ca());

        let snap = MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        };

        let policy = TrustDomainPolicy::allow_list([td1.clone()]).unwrap();
        let last_logged_gen = Mutex::new(None);

        let schemes = advertised_verify_schemes(
            "test verifier",
            snap.generation,
            &last_logged_gen,
            &snap,
            &policy,
            |td| {
                if td == &td1 {
                    vec![
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                        SignatureScheme::RSA_PSS_SHA256,
                    ]
                } else {
                    vec![SignatureScheme::ED25519]
                }
            },
        );

        assert_eq!(
            schemes,
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256
            ]
        );
    }

    #[test]
    fn server_supported_verify_schemes_policy_excludes_all_returns_empty() {
        ensure_provider();

        let mut roots_by_td = BTreeMap::new();
        let td1 = TrustDomain::new("example.org").expect("valid trust domain");
        let td2 = TrustDomain::new("other.org").expect("valid trust domain");
        roots_by_td.insert(td1, roots_with_ca());
        roots_by_td.insert(td2, roots_with_ca());

        let provider = Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })));

        let policy = TrustDomainPolicy::allow_list(Vec::<TrustDomain>::new()).unwrap();

        let verifier =
            SpiffeServerCertVerifier::for_test(provider, |_peer: &SpiffeId| true, policy);

        let schemes = verifier.supported_verify_schemes();
        assert!(
            schemes.is_empty(),
            "policy excluding all trust domains must not advertise schemes from disallowed bundles"
        );
    }

    #[test]
    fn client_supported_verify_schemes_policy_excludes_all_returns_empty() {
        ensure_provider();

        let mut roots_by_td = BTreeMap::new();
        let td1 = TrustDomain::new("example.org").expect("valid trust domain");
        let td2 = TrustDomain::new("other.org").expect("valid trust domain");
        roots_by_td.insert(td1, roots_with_ca());
        roots_by_td.insert(td2, roots_with_ca());

        let provider = Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })));

        let policy = TrustDomainPolicy::allow_list(Vec::<TrustDomain>::new()).unwrap();

        let verifier =
            SpiffeClientCertVerifier::for_test(provider, |_peer: &SpiffeId| true, policy);

        let schemes = verifier.supported_verify_schemes();
        assert!(
            schemes.is_empty(),
            "policy excluding all trust domains must not advertise schemes from disallowed bundles"
        );
    }

    #[test]
    fn cert_parse_cache_lru_eviction_sanity() {
        // This test exercises CertParseCache deterministically without depending on real cert parsing.
        // Keys are distinct byte strings standing in for full DER encodings.
        fn key(i: u8) -> Vec<u8> {
            vec![i; 40]
        }

        let mut cache = CertParseCache::new();

        // Fill to capacity.
        for i in 0..CertParseCache::CAPACITY {
            cache.insert(
                &key(i),
                CachedLeaf {
                    spiffe_id: SpiffeId::new("spiffe://example.org/service").unwrap(),
                    leaf_check: Ok(()),
                },
            );
        }

        // Touch a middle key so it should not be evicted next.
        let touched = key(10);
        assert!(cache.get(&touched).is_some());

        // Insert one more -> evict LRU (which should be key(0), not key(10)).
        cache.insert(
            &key(u8::MAX),
            CachedLeaf {
                spiffe_id: SpiffeId::new("spiffe://example.org/service").unwrap(),
                leaf_check: Ok(()),
            },
        );

        assert!(
            !cache.entries.contains_key(key(0).as_slice()),
            "expected LRU entry to be evicted"
        );
        assert!(
            cache.entries.contains_key(touched.as_slice()),
            "expected touched entry to remain"
        );
    }

    #[test]
    fn cert_parse_cache_refreshes_an_existing_entry_on_insert() {
        fn key(i: u8) -> Vec<u8> {
            vec![i; 40]
        }

        let mut cache = CertParseCache::new();
        let cached = CachedLeaf {
            spiffe_id: SpiffeId::new("spiffe://example.org/service").unwrap(),
            leaf_check: Ok(()),
        };
        for i in 0..CertParseCache::CAPACITY {
            cache.insert(&key(i), cached.clone());
        }
        cache.insert(&key(0), cached.clone());
        cache.insert(&key(u8::MAX), cached);

        assert!(cache.entries.contains_key(key(0).as_slice()));
        assert!(!cache.entries.contains_key(key(1).as_slice()));
    }

    #[test]
    fn lookup_or_parse_leaf_caches_pathless_leaf_result() {
        // A pathless leaf must be reported invalid on both the cache-miss (first) and
        // cache-hit (second) paths, so caching never turns a rejection into acceptance.
        let cache: Mutex<CertParseCache> = Mutex::new(CertParseCache::new());
        let cert = cert_with_pathless_spiffe_id();

        let first = lookup_or_parse_leaf(&cert, Some(&cache)).unwrap();
        let first_reason = first.leaf_check.unwrap_err();
        assert!(
            first_reason.to_string().contains(PATHLESS_LEAF_REASON),
            "first (miss) must report a pathless leaf: {first_reason:?}"
        );

        let second = lookup_or_parse_leaf(&cert, Some(&cache)).unwrap();
        let second_reason = second.leaf_check.unwrap_err();
        assert!(
            second_reason.to_string().contains(PATHLESS_LEAF_REASON),
            "second (hit) must report a pathless leaf: {second_reason:?}"
        );
        assert_eq!(first.spiffe_id, second.spiffe_id);
    }

    #[test]
    fn extract_spiffe_id_with_cache_hits_best_effort() {
        // This test validates the cache wiring (hit path) without requiring timing/alloc assertions.
        let cache: Mutex<CertParseCache> = Mutex::new(CertParseCache::new());
        let cert = cert_with_spiffe();

        // First call populates (best effort).
        let id1 = extract_spiffe_id_with_cache(&cert, Some(&cache)).unwrap();
        // Second call should hit and return the same result.
        let id2 = extract_spiffe_id_with_cache(&cert, Some(&cache)).unwrap();

        assert_eq!(id1, id2);
    }

    #[test]
    fn verifier_cache_does_not_panic_across_generations() {
        // This is a pragmatic regression test: the cache key includes generation; ensure
        // supported_verify_schemes() remains stable when material generation changes.

        #[derive(Clone)]
        struct MutableMaterial(Arc<Mutex<Arc<MaterialSnapshot>>>);
        impl MaterialProvider for MutableMaterial {
            fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
                let material = lock_mutex(&self.0)
                    .map_err(|()| Error::Internal(InternalError::lock_poisoned("test")))?;
                Ok(Arc::clone(&material))
            }
        }

        ensure_provider();

        let mut roots_by_td = BTreeMap::new();
        let td = TrustDomain::new("example.org").unwrap();
        roots_by_td.insert(td, roots_with_ca());

        let snap1 = Arc::new(MaterialSnapshot {
            generation: 1,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td: roots_by_td.clone(),
        });

        let snap2 = Arc::new(MaterialSnapshot {
            generation: 2,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        });

        let provider = Arc::new(MutableMaterial(Arc::new(Mutex::new(snap1))));

        let verifier = {
            let provider = Arc::clone(&provider);
            SpiffeServerCertVerifier::for_test(
                provider,
                |_peer: &SpiffeId| true,
                TrustDomainPolicy::any_in_bundle_set(),
            )
        };

        let s1 = verifier.supported_verify_schemes();
        assert_ne!(s1, []);

        // Swap snapshot generation.
        *lock_mutex(&provider.0).unwrap() = snap2;

        let s2 = verifier.supported_verify_schemes();
        assert_ne!(s2, []);
    }

    /// [`MaterialProvider`] whose snapshot can be swapped after construction,
    /// used to simulate a build failure (empty root store) followed by a
    /// recovery (valid root store) for the *same* cache key.
    #[derive(Clone)]
    struct MutableMaterial(Arc<Mutex<Arc<MaterialSnapshot>>>);

    impl MaterialProvider for MutableMaterial {
        fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
            let material = lock_mutex(&self.0)
                .map_err(|()| Error::Internal(InternalError::lock_poisoned("test")))?;
            Ok(Arc::clone(&material))
        }
    }

    fn snapshot_with_roots(
        generation: u64,
        td: &TrustDomain,
        roots: Arc<TrustAnchors>,
    ) -> Arc<MaterialSnapshot> {
        let mut roots_by_td = BTreeMap::new();
        roots_by_td.insert(td.clone(), roots);
        Arc::new(MaterialSnapshot {
            generation,
            certified_key: certified_key_from_fixtures(),
            local_trust_domain: TrustDomain::new("example.org").expect("valid trust domain"),
            roots_by_td,
        })
    }

    #[test]
    fn server_build_cell_recovers_after_build_failure() {
        // Regression test for the single-flight build cell: a failed build
        // (here, an empty root store rejected by rustls at `build()` time)
        // must leave the cell able to build again for the same cache key
        // (same generation + trust domain), not wedged in `Building`.
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let provider = Arc::new(MutableMaterial(Arc::new(Mutex::new(snapshot_with_roots(
            1,
            &td,
            TrustAnchors::empty(),
        )))));

        let verifier = SpiffeServerCertVerifier::for_test(
            Arc::<MutableMaterial>::clone(&provider),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        match verifier.get_or_build_inner(&td) {
            Ok(_) => panic!("expected build to fail with an empty root store"),
            Err(Error::VerifierBuilder(_)) => {}
            Err(other) => panic!("expected Error::VerifierBuilder, got {other:?}"),
        }

        // Same generation and trust domain (same cache key), but now with a
        // usable root store: the cell must have reverted to `Empty` and allow
        // a fresh build attempt to succeed.
        *lock_mutex(&provider.0).unwrap() = snapshot_with_roots(1, &td, roots_with_ca());

        let value = verifier
            .get_or_build_inner(&td)
            .expect("build must succeed once the root store is valid");
        assert_ne!(value.schemes, []);
        let cell = Arc::clone(&lock_mutex(&verifier.cache).unwrap().front().unwrap().cell);
        assert!(matches!(
            &*lock_mutex(&cell.state).unwrap(),
            ServerBuildState::Ready(_)
        ));
    }

    #[test]
    fn client_build_cell_recovers_after_build_failure() {
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let provider = Arc::new(MutableMaterial(Arc::new(Mutex::new(snapshot_with_roots(
            1,
            &td,
            TrustAnchors::empty(),
        )))));
        let verifier = SpiffeClientCertVerifier::for_test(
            Arc::<MutableMaterial>::clone(&provider),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        );

        assert!(matches!(
            verifier.get_or_build_inner(&td),
            Err(Error::VerifierBuilder(_))
        ));
        let cell = Arc::clone(&lock_mutex(&verifier.cache).unwrap().front().unwrap().cell);
        assert!(matches!(
            &*lock_mutex(&cell.state).unwrap(),
            ClientBuildState::Empty
        ));

        *lock_mutex(&provider.0).unwrap() = snapshot_with_roots(1, &td, roots_with_ca());
        verifier
            .get_or_build_inner(&td)
            .expect("build must succeed once the root store is valid");
        assert!(matches!(
            &*lock_mutex(&cell.state).unwrap(),
            ClientBuildState::Ready(_)
        ));
    }

    #[test]
    fn verifier_build_caches_keep_eight_recent_generations() {
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let roots = roots_with_ca();
        let provider = Arc::new(MutableMaterial(Arc::new(Mutex::new(snapshot_with_roots(
            1,
            &td,
            Arc::clone(&roots),
        )))));
        let policy = TrustDomainPolicy::any_in_bundle_set();
        let server = SpiffeServerCertVerifier::for_test(
            Arc::<MutableMaterial>::clone(&provider),
            |_peer: &SpiffeId| true,
            policy.clone(),
        );
        let client = SpiffeClientCertVerifier::for_test(
            Arc::<MutableMaterial>::clone(&provider),
            |_peer: &SpiffeId| true,
            policy,
        );

        for generation in 1..=9 {
            *lock_mutex(&provider.0).unwrap() =
                snapshot_with_roots(generation, &td, Arc::clone(&roots));
            server.get_or_build_inner(&td).unwrap();
            client.get_or_build_inner(&td).unwrap();
        }

        for keys in [
            lock_mutex(&server.cache)
                .unwrap()
                .iter()
                .map(|entry| entry.key.0)
                .collect::<Vec<_>>(),
            lock_mutex(&client.cache)
                .unwrap()
                .iter()
                .map(|entry| entry.key.0)
                .collect(),
        ] {
            assert_eq!(keys, (2..=9).collect::<Vec<_>>());
        }
    }

    #[test]
    fn server_build_cell_concurrent_waiters_recover_after_build_failure() {
        // Several threads race to build for the same key while the build
        // fails; all must observe the failure (none may hang on the condvar),
        // and a subsequent build with valid roots must still succeed. Bounded
        // by `thread::Builder` join with no external timeout: if the fix
        // regresses, this test hangs rather than silently passing.
        ensure_provider();

        let td = TrustDomain::new("example.org").unwrap();
        let provider = Arc::new(MutableMaterial(Arc::new(Mutex::new(snapshot_with_roots(
            1,
            &td,
            TrustAnchors::empty(),
        )))));

        let verifier = Arc::new(SpiffeServerCertVerifier::for_test(
            Arc::<MutableMaterial>::clone(&provider),
            |_peer: &SpiffeId| true,
            TrustDomainPolicy::any_in_bundle_set(),
        ));

        let handles: Vec<_> = std::iter::repeat_with(|| {
            let verifier = Arc::clone(&verifier);
            let td = td.clone();
            std::thread::spawn(move || {
                matches!(
                    verifier.get_or_build_inner(&td),
                    Err(Error::VerifierBuilder(_))
                )
            })
        })
        .take(8)
        .collect();

        for h in handles {
            assert!(
                h.join().expect("waiter thread must not panic"),
                "every waiter must observe Error::VerifierBuilder, not hang or panic"
            );
        }

        *lock_mutex(&provider.0).unwrap() = snapshot_with_roots(1, &td, roots_with_ca());

        let value = verifier
            .get_or_build_inner(&td)
            .expect("build must succeed once the root store is valid");
        assert_ne!(value.schemes, []);
    }
}
