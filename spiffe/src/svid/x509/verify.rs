//! Verification of peer X509-SVID chains against a bundle source.

use crate::bundle::x509::X509Bundle;
use crate::bundle::BundleSource;
use crate::cert::error::CertificateError;
use crate::cert::parsing::MAX_CERT_CHAIN_LENGTH;
use crate::cert::Certificate;
use crate::spiffe_id::SpiffeId;
use crate::svid::x509::chain::CertificateChain;
use crate::svid::x509::validations::validate_leaf_certificate;
use crate::svid::x509::X509SvidError;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use std::time::{SystemTime, UNIX_EPOCH};
use webpki::{ExtendedKeyUsageValidator, KeyPurposeIdIter};

/// Options for [`verify_chain`].
///
/// # Examples
///
/// ```
/// use spiffe::svid::x509::{X509KeyPurpose, X509VerifyOptions};
///
/// # fn example(algorithms: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm]) {
/// // With rustls: `provider.signature_verification_algorithms.all`.
/// let options = X509VerifyOptions::new(algorithms).key_purpose(X509KeyPurpose::ServerAuth);
/// # let _ = options;
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct X509VerifyOptions<'a> {
    algorithms: &'a [&'a dyn SignatureVerificationAlgorithm],
    time: Option<SystemTime>,
    key_purpose: X509KeyPurpose,
}

impl<'a> X509VerifyOptions<'a> {
    /// Creates options that allow `algorithms` for signatures on the path.
    ///
    /// With rustls, pass the `signature_verification_algorithms.all` of the `CryptoProvider` that
    /// the TLS configuration uses; this also covers FIPS and other third-party providers. For
    /// OpenSSL, use `rustls_openssl::default_provider().signature_verification_algorithms.all`.
    /// Without rustls, the `ring` or `aws-lc-rs` features of `rustls-webpki` provide lists such as
    /// `webpki::ALL_VERIFICATION_ALGS`.
    ///
    /// Signatures made with any other algorithm fail verification.
    pub const fn new(algorithms: &'a [&'a dyn SignatureVerificationAlgorithm]) -> Self {
        Self {
            algorithms,
            time: None,
            key_purpose: X509KeyPurpose::Any,
        }
    }

    /// Sets a fixed time at which to check certificate validity periods.
    ///
    /// By default, each [`verify_chain`] call reads [`SystemTime::now`] once. A time set here
    /// applies to every call with these options: if you set the current time and keep them, they
    /// go on accepting certificates that have expired since. Set it only to verify at a chosen
    /// moment, for example in a test, for a stored chain, or at the handshake time that rustls
    /// passes to a verifier.
    ///
    /// The time applies to the validity periods of the leaf, the intermediates and the bundle
    /// authority. It doesn't select the bundle of that moment: `verify_chain` uses the one that
    /// the bundle source returns during the call. Revocation is never checked.
    #[must_use]
    pub const fn time(mut self, time: SystemTime) -> Self {
        self.time = Some(time);
        self
    }

    /// Sets the extended key usage that every certificate on the path must permit.
    ///
    /// Defaults to [`X509KeyPurpose::Any`].
    #[must_use]
    pub const fn key_purpose(mut self, purpose: X509KeyPurpose) -> Self {
        self.key_purpose = purpose;
        self
    }
}

/// The extended key usage (EKU) a verified chain must permit.
///
/// [X509-SVID §4.4] asks issuers to set both `id-kp-serverAuth` and `id-kp-clientAuth` when a
/// leaf has an EKU extension, and validation requires no EKU check. To check it as rustls does,
/// pass the TLS role of the peer.
///
/// New purposes may be added, so matches need a wildcard arm.
///
/// [X509-SVID §4.4]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#44-extended-key-usage
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum X509KeyPurpose {
    /// Accept any extended key usage, or none. A present EKU extension must still be well formed.
    #[default]
    Any,
    /// Require `id-kp-serverAuth` in every EKU extension on the path, to verify a TLS server. A
    /// certificate without the extension is accepted.
    ServerAuth,
    /// Require `id-kp-clientAuth` in every EKU extension on the path, to verify a TLS client. A
    /// certificate without the extension is accepted.
    ClientAuth,
}

/// A peer X509-SVID whose certificate chain verified.
///
/// Returned by [`verify_chain`]. It holds no private key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedX509Svid {
    spiffe_id: SpiffeId,
    chain: CertificateChain,
}

impl VerifiedX509Svid {
    /// Returns the SPIFFE ID of the peer, from the leaf's URI SAN.
    pub const fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// Returns the leaf certificate.
    pub const fn leaf(&self) -> &Certificate {
        self.chain.leaf()
    }

    /// Returns the path that verified, in order: the leaf, the intermediates it
    /// used, and the authority from the bundle.
    ///
    /// Presented certificates that are not on this path are left out.
    pub fn verified_chain(&self) -> &[Certificate] {
        self.chain.as_slice()
    }
}

/// An error returned when an X.509 certificate path does not verify.
///
/// Use [`Self::kind`] to classify the failure. `Display` and
/// [`source`](std::error::Error::source) are those of the underlying error, whose type is not
/// part of this crate's public API and may change between releases.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct X509VerificationError {
    source: webpki::Error,
}

impl X509VerificationError {
    const fn new(source: webpki::Error) -> Self {
        Self { source }
    }

    /// Returns the kind of verification failure.
    #[expect(
        deprecated,
        reason = "webpki emits the *Context variants with `alloc`; the unit variants stay classified"
    )]
    pub const fn kind(&self) -> X509VerificationErrorKind {
        use webpki::Error as E;

        match self.source {
            E::CertExpired { .. } => X509VerificationErrorKind::Expired,
            E::CertNotValidYet { .. } => X509VerificationErrorKind::NotYetValid,
            E::UnknownIssuer => X509VerificationErrorKind::UnknownIssuer,
            E::InvalidSignatureForPublicKey => X509VerificationErrorKind::InvalidSignature,
            E::UnsupportedSignatureAlgorithm
            | E::UnsupportedSignatureAlgorithmContext(_)
            | E::UnsupportedSignatureAlgorithmForPublicKey
            | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                X509VerificationErrorKind::UnsupportedSignatureAlgorithm
            }
            E::RequiredEkuNotFound | E::RequiredEkuNotFoundContext(_) => {
                X509VerificationErrorKind::KeyPurposeNotAllowed
            }
            E::EndEntityUsedAsCa => X509VerificationErrorKind::IssuerNotCa,
            E::NameConstraintViolation | E::UnsupportedNameType => {
                X509VerificationErrorKind::NameConstraintViolated
            }
            E::PathLenConstraintViolated | E::MaximumPathDepthExceeded => {
                X509VerificationErrorKind::PathTooLong
            }
            E::UnsupportedCriticalExtension => {
                X509VerificationErrorKind::UnsupportedCriticalExtension
            }
            _ => X509VerificationErrorKind::Other,
        }
    }
}

/// The kind of failure encountered during X.509 path verification.
///
/// Verification reports one failure, and a chain may have others. When several paths are
/// possible, it is the most specific failure that webpki finds among them. A search that exceeds
/// webpki's limit on signature checks, path building steps or name constraint comparisons stops
/// there and is reported as [`Self::Other`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum X509VerificationErrorKind {
    /// A certificate on the path has expired.
    Expired,
    /// A certificate on the path is not valid yet.
    NotYetValid,
    /// No path leads to an authority in the bundle of the leaf's trust domain
    /// that may anchor a path at the verification time.
    UnknownIssuer,
    /// A signature on the path does not verify.
    InvalidSignature,
    /// A signature on the path uses an algorithm that was not allowed.
    UnsupportedSignatureAlgorithm,
    /// A certificate on the path does not permit the requested [`X509KeyPurpose`].
    KeyPurposeNotAllowed,
    /// A certificate used as an issuer on the path is not a CA certificate.
    IssuerNotCa,
    /// The leaf violates a name constraint on the path, or the path has a name
    /// constraint that cannot be evaluated, such as a URI constraint. Both fail
    /// closed.
    NameConstraintViolated,
    /// The path is longer than a `pathLenConstraint` on it allows, the bundle authority's included,
    /// or has more intermediates than the verifier supports.
    ///
    /// These failures of another candidate path are reported instead of a violated
    /// `pathLenConstraint`: a certificate that is expired or not yet valid, a bad signature, a key
    /// purpose that isn't allowed, a violated name constraint, or an empty extended key usage
    /// extension. So is a presented intermediate whose two signature algorithm fields differ, on a
    /// candidate path or not. The last two are reported as [`Self::Other`].
    PathTooLong,
    /// A certificate on the path has a critical extension the verifier does not
    /// understand.
    UnsupportedCriticalExtension,
    /// Another verification failure. The error source provides details.
    ///
    /// This is still a rejection. Do not treat it as recoverable: future releases may classify
    /// some of these failures under a more specific kind.
    Other,
}

/// Verifies a peer's X509-SVID certificate chain against a bundle source.
///
/// `chain` is the chain the peer presented, leaf first, as DER. The function checks:
///
/// 1. **Size**: the chain has between 1 and 16 certificates. This is checked before parsing any.
/// 2. **Leaf** ([X509-SVID §5.2], and [§4.3] for `digitalSignature`): exactly one URI SAN,
///    holding a SPIFFE ID with a non-root path; a `BasicConstraints` extension with `cA=false`;
///    and a `KeyUsage` extension with `digitalSignature` and without `keyCertSign` or `cRLSign`.
/// 3. **Bundle**: `bundle_source` has a bundle for the leaf's trust domain. No other bundle is
///    used. One whose own [`X509Bundle::trust_domain`] differs from the one requested is
///    rejected as if it were missing, so a source that answers with the wrong bundle cannot
///    anchor the leaf.
/// 4. **Path**: a path that is valid under RFC 5280 leads from the leaf to an authority in that
///    bundle, through the presented intermediates. This covers validity periods at the
///    configured time, signatures with the allowed algorithms, CA basic constraints, path length
///    and name constraints, and the configured [`X509KeyPurpose`]. URI name constraints are not
///    supported and fail closed.
///
/// An intermediate is not used if this crate cannot parse it, or if its `KeyUsage` extension is
/// present but does not include `keyCertSign`, is malformed, or is duplicated.
///
/// A bundle authority is skipped, and anchors no path, unless it may issue certificates at the
/// verification time:
///
/// - it parses, and its validity period covers that time;
/// - its `BasicConstraints` extension has `cA=true` and a readable path length; only a version 1
///   certificate may omit the extension;
/// - its `KeyUsage` extension, if present, includes `keyCertSign`, under the rule for
///   intermediates. An extension with no bits set or with a non-minimal DER encoding fails it,
///   although go-spiffe accepts both in a root.
///
/// An authority with a `pathLenConstraint` of `n` anchors only paths with at most `n`
/// intermediates. Every intermediate counts, self-issued ones included.
///
/// A path that verifies without the unused intermediates and the skipped authorities is accepted.
/// One that only reaches a skipped authority fails with
/// [`X509VerificationErrorKind::UnknownIssuer`].
///
/// # Security
///
/// - **This does not authorize the peer.** A bundle source that holds federated bundles
///   authenticates SPIFFE IDs from those trust domains too, so check
///   [`VerifiedX509Svid::spiffe_id`], including its trust domain.
/// - **It does not prove that the peer holds the leaf's private key.** A chain is public data. In
///   TLS the handshake proves possession of the key; any other protocol must do so itself before
///   treating the peer as that SPIFFE ID.
/// - It does not check revocation, and it does not match DNS names or IP addresses.
///
/// [X509-SVID §5.2]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#52-leaf-validation
/// [§4.3]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#43-key-usage
///
/// # Examples
///
/// ```
/// use spiffe::svid::x509::{verify_chain, X509KeyPurpose, X509VerifyOptions};
/// use spiffe::{BundleSource, X509Bundle};
///
/// fn authenticate<S>(
///     peer_chain: &[Vec<u8>],
///     bundles: &S,
///     algorithms: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm],
/// ) -> Result<spiffe::SpiffeId, Box<dyn std::error::Error>>
/// where
///     S: BundleSource<Item = X509Bundle>,
/// {
///     let options = X509VerifyOptions::new(algorithms).key_purpose(X509KeyPurpose::ClientAuth);
///     let peer = verify_chain(peer_chain, bundles, &options)?;
///     // Authorize the peer before trusting it.
///     Ok(peer.spiffe_id().clone())
/// }
/// ```
///
/// # Errors
///
/// Returns [`X509SvidError`]:
/// - [`X509SvidError::EmptyChain`] for an empty chain;
/// - [`X509SvidError::Certificate`] for a chain that is too long, or a leaf that does not parse
///   as one DER certificate, has no `BasicConstraints` or `KeyUsage` extension, or does not have
///   exactly one URI SAN holding a valid SPIFFE ID;
/// - a `Leaf*` variant or [`X509SvidError::UnparseableExtension`] for a leaf that breaks another
///   rule of step 2;
/// - [`X509SvidError::InvalidVerificationTime`] if the time is before the Unix
///   epoch;
/// - [`X509SvidError::BundleSourceError`] if the bundle source fails;
/// - [`X509SvidError::BundleNotFound`] if it has no bundle for the leaf's
///   trust domain, or returns one labeled for another trust domain;
/// - [`X509SvidError::InvalidChain`] if no valid path leads to an authority of
///   that bundle.
pub fn verify_chain<C, S>(
    chain: &[C],
    bundle_source: &S,
    options: &X509VerifyOptions<'_>,
) -> Result<VerifiedX509Svid, X509SvidError>
where
    C: AsRef<[u8]>,
    S: BundleSource<Item = X509Bundle> + ?Sized,
{
    verify_chain_with_clock(chain, bundle_source, options, SystemTime::now)
}

/// [`verify_chain`], with `clock` read only if `options` has no time.
pub(super) fn verify_chain_with_clock<C, S>(
    chain: &[C],
    bundle_source: &S,
    options: &X509VerifyOptions<'_>,
    clock: impl FnOnce() -> SystemTime,
) -> Result<VerifiedX509Svid, X509SvidError>
where
    C: AsRef<[u8]>,
    S: BundleSource<Item = X509Bundle> + ?Sized,
{
    let Some((leaf_der, presented)) = chain.split_first() else {
        return Err(X509SvidError::EmptyChain);
    };
    if chain.len() > MAX_CERT_CHAIN_LENGTH {
        return Err(CertificateError::TooManyCertificates {
            max: MAX_CERT_CHAIN_LENGTH,
        }
        .into());
    }
    let time = unix_time(options.time.unwrap_or_else(clock))?;

    let leaf = Certificate::try_from(leaf_der.as_ref())?;
    let (spiffe_id, _expiry, _spki) = validate_leaf_certificate(&leaf)?;

    let trust_domain = spiffe_id.trust_domain();
    let bundle = bundle_source
        .bundle_for_trust_domain(trust_domain)
        .map_err(|source| X509SvidError::BundleSourceError(Box::new(source)))?
        .ok_or_else(|| X509SvidError::BundleNotFound(trust_domain.clone()))?;
    // Fail closed on another trust domain's bundle: its authorities must never anchor this leaf.
    if bundle.trust_domain() != trust_domain {
        return Err(X509SvidError::BundleNotFound(trust_domain.clone()));
    }

    let authorities: Vec<CertificateDer<'_>> = bundle
        .authorities()
        .iter()
        .map(|authority| CertificateDer::from(authority.as_bytes()))
        .collect();
    let (anchors, anchor_authorities): (Vec<_>, Vec<_>) = authorities
        .iter()
        .zip(bundle.authorities())
        .filter_map(|(der, authority)| {
            let constraints = trust_anchor_constraints(der.as_ref())
                .ok()
                .filter(|constraints| constraints.valid_at(time))?;
            let anchor = webpki::anchor_from_trusted_cert(der).ok()?;
            Some((anchor, (authority, constraints)))
        })
        .unzip();

    let intermediates: Vec<CertificateDer<'_>> = presented
        .iter()
        .map(|cert| CertificateDer::from(cert.as_ref()))
        .collect();
    // An ineligible intermediate stays in the candidate list, so the error from
    // a path through it is preserved, but no accepted path may use it.
    let eligible: Vec<Option<Certificate>> = intermediates
        .iter()
        .map(|der| eligible_intermediate(der))
        .collect();
    // webpki calls this for each path it builds, and goes on searching when it
    // fails, so a path through another anchor or intermediate may still verify.
    let path_is_eligible = |path: &webpki::VerifiedPath<'_>| {
        let (_, constraints) =
            anchor_at(&anchors, &anchor_authorities, path).ok_or(webpki::Error::UnknownIssuer)?;
        if !constraints.allows_intermediates(path.intermediate_certificates().count()) {
            return Err(webpki::Error::PathLenConstraintViolated);
        }
        if path
            .intermediate_certificates()
            .all(|cert| eligible_at(&intermediates, &eligible, &cert.der()).is_some())
        {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };

    let leaf_der = CertificateDer::from(leaf.as_bytes());
    let end_entity = webpki::EndEntityCert::try_from(&leaf_der).map_err(invalid_chain)?;
    let path = end_entity
        .verify_for_usage(
            options.algorithms,
            &anchors,
            &intermediates,
            time,
            PurposeValidator(options.key_purpose),
            None,
            Some(&path_is_eligible),
        )
        .map_err(invalid_chain)?;

    let mut verified = Vec::with_capacity(chain.len() + 1);
    verified.push(leaf.clone());
    for cert in path.intermediate_certificates() {
        let cert =
            eligible_at(&intermediates, &eligible, &cert.der()).ok_or_else(unknown_issuer)?;
        verified.push(cert.clone());
    }
    let (authority, _) =
        anchor_at(&anchors, &anchor_authorities, &path).ok_or_else(unknown_issuer)?;
    verified.push((*authority).clone());

    Ok(VerifiedX509Svid {
        spiffe_id,
        chain: CertificateChain::try_from_vec(verified)?,
    })
}

fn unix_time(time: SystemTime) -> Result<UnixTime, X509SvidError> {
    time.duration_since(UNIX_EPOCH)
        .map(UnixTime::since_unix_epoch)
        .map_err(|_before_epoch| X509SvidError::InvalidVerificationTime)
}

const fn invalid_chain(source: webpki::Error) -> X509SvidError {
    X509SvidError::InvalidChain(X509VerificationError::new(source))
}

const fn unknown_issuer() -> X509SvidError {
    invalid_chain(webpki::Error::UnknownIssuer)
}

/// Returns the item of `items` for the anchor of `path`, matched to the element
/// of `anchors` that webpki borrowed.
fn anchor_at<'a, T>(
    anchors: &[TrustAnchor<'_>],
    items: &'a [T],
    path: &webpki::VerifiedPath<'_>,
) -> Option<&'a T> {
    let index = anchors
        .iter()
        .position(|anchor| std::ptr::eq(anchor, path.anchor()))?;
    items.get(index)
}

/// Returns the eligible certificate for a path element, matched to the presented
/// intermediate whose bytes webpki borrowed.
fn eligible_at<'a>(
    intermediates: &[CertificateDer<'_>],
    eligible: &'a [Option<Certificate>],
    der: &CertificateDer<'_>,
) -> Option<&'a Certificate> {
    let index = intermediates
        .iter()
        .position(|candidate| std::ptr::eq(candidate.as_ref(), der.as_ref()))?;
    eligible.get(index)?.as_ref()
}

/// Parses an intermediate if it may issue certificates on a verified path.
fn eligible_intermediate(der: &CertificateDer<'_>) -> Option<Certificate> {
    if !issuer_allows_certificate_signing(der.as_ref()) {
        return None;
    }
    Certificate::try_from(der.as_ref()).ok()
}

/// Whether an issuer candidate's `KeyUsage` permits certificate signing.
///
/// Missing `KeyUsage` remains eligible under RFC 5280 section 6.1.4(n). Parsing failures and
/// duplicate extensions are never read as missing.
///
/// Keep the functions from here to [`key_usage_allows_certificate_signing`] in
/// sync with their counterparts in `spiffe-rustls/src/verifier.rs`. `spiffe`
/// cannot depend on `spiffe-rustls`, so the parser is duplicated until the
/// `spiffe-rustls` verifiers call [`verify_chain`].
fn issuer_allows_certificate_signing(der: &[u8]) -> bool {
    parse_issuer(der).is_some_and(|cert| key_usage_permits_signing(&cert))
}

/// The constraints under which a bundle authority may anchor a path, or why it
/// may never anchor one.
///
/// A webpki trust anchor is only a subject, a key and name constraints, so the authority's own
/// certificate is checked here, by the rules that [`verify_chain`] documents. RFC 5280 leaves
/// these checks to the relying party.
pub(super) fn trust_anchor_constraints(
    der: &[u8],
) -> Result<AnchorConstraints, IneligibleAuthority> {
    let cert = parse_issuer(der).ok_or(IneligibleAuthority::Unparsable)?;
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
pub(super) enum IneligibleAuthority {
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

/// The constraints under which a bundle authority anchors a path.
#[derive(Clone, Copy, Debug)]
pub(super) struct AnchorConstraints {
    validity: Validity,
    /// The `pathLenConstraint`, if any.
    max_intermediates: Option<u32>,
}

impl AnchorConstraints {
    /// Whether the authority is in its validity period at `time`.
    fn valid_at(self, time: UnixTime) -> bool {
        self.validity.contains(time)
    }

    /// Whether a path with `count` intermediates below the authority satisfies its
    /// `pathLenConstraint`. Unlike in RFC 5280, self-issued intermediates count, as they do in
    /// webpki's check of intermediates.
    fn allows_intermediates(self, count: usize) -> bool {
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
fn parse_issuer(der: &[u8]) -> Option<x509_parser::certificate::X509Certificate<'_>> {
    use x509_parser::nom::Parser as _;

    // Only decode the extension envelopes: the deep parser discards inner DER
    // remainders and parses unrelated extensions not needed here.
    let Ok((remaining, cert)) = x509_parser::certificate::X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
    else {
        return None;
    };
    if !remaining.is_empty() {
        return None;
    }
    // OIDs are compared as raw bytes. Validate their DER before lookup so a
    // nonminimal encoding of an extension OID cannot masquerade as absent.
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
    match cert.get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(extension)) => key_usage_allows_certificate_signing(extension.value),
        Err(_) => false,
    }
}

/// The `pathLenConstraint` of a `BasicConstraints` that permits certificate
/// signing.
///
/// `BasicConstraints` permits signing when present with a DER `cA=true`, or absent from a
/// version 1 certificate, which has no path length. Malformed or duplicate extensions do not
/// ([`IneligibleAuthority::NotCa`]). A `cA=true` whose `pathLenConstraint` x509-parser cannot
/// read, such as one over `u32::MAX`, is [`IneligibleAuthority::UnreadablePathLength`].
fn ca_path_length(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<Option<u32>, IneligibleAuthority> {
    use x509_parser::prelude::FromDer as _;

    match cert.get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS) {
        // Version 1 cannot carry extensions. Version 2 cannot either, but webpki and rustls
        // cannot use it as an anchor.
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
///
/// DER omits trailing zero named bits, leaving exactly one or two data octets.
/// Matching the complete encoding also rejects constructed or indefinite
/// encodings, nonminimal lengths, invalid unused bits or padding, undefined
/// bits, and trailing DER.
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

/// Applies an [`X509KeyPurpose`] to the EKU extension of each path certificate.
struct PurposeValidator(X509KeyPurpose);

impl ExtendedKeyUsageValidator for PurposeValidator {
    fn validate(&self, mut iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        match self.0 {
            X509KeyPurpose::Any => iter.try_for_each(|purpose| purpose.map(drop)),
            X509KeyPurpose::ServerAuth => webpki::KeyUsage::server_auth().validate(iter),
            X509KeyPurpose::ClientAuth => webpki::KeyUsage::client_auth().validate(iter),
        }
    }
}
