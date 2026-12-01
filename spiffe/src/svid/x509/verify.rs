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
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use std::time::{SystemTime, UNIX_EPOCH};
use webpki::{ExtendedKeyUsageValidator, KeyPurposeIdIter};

/// Options for [`verify_chain`].
///
/// # Examples
///
/// ```
/// use spiffe::svid::x509::{X509KeyPurpose, X509VerifyOptions};
/// use std::time::SystemTime;
///
/// # fn example(algorithms: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm]) {
/// // With rustls: `provider.signature_verification_algorithms.all`.
/// let options = X509VerifyOptions::new(algorithms)
///     .key_purpose(X509KeyPurpose::ServerAuth)
///     .time(SystemTime::now());
/// # let _ = options;
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct X509VerifyOptions<'a> {
    algorithms: &'a [&'a dyn SignatureVerificationAlgorithm],
    time: Option<SystemTime>,
    key_purpose: X509KeyPurpose,
}

impl<'a> X509VerifyOptions<'a> {
    /// Creates options that allow `algorithms` for signatures on the path.
    ///
    /// With rustls, pass the `signature_verification_algorithms.all` of the
    /// `CryptoProvider` the TLS configuration uses, which also covers FIPS and
    /// other third-party providers. Without rustls, the `ring` or
    /// `aws-lc-rs` features of `rustls-webpki` provide algorithm lists such as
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

    /// Sets the time at which certificate validity periods are checked.
    ///
    /// Defaults to [`SystemTime::now`], read once per [`verify_chain`] call.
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
/// The X509-SVID specification asks issuers to set both `id-kp-serverAuth` and
/// `id-kp-clientAuth` when a leaf has an EKU extension, and requires no EKU
/// check during validation. TLS callers can match rustls by passing the role
/// of the peer.
///
/// New purposes may be added, so matches need a wildcard arm.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum X509KeyPurpose {
    /// Accept any extended key usage, or none. A present EKU extension must
    /// still be well formed. This matches go-spiffe's `x509svid.Verify`.
    #[default]
    Any,
    /// Require `id-kp-serverAuth` in every EKU extension on the path. A
    /// certificate without the extension is accepted. Use it to verify a TLS
    /// server, as rustls does.
    ServerAuth,
    /// Require `id-kp-clientAuth` in every EKU extension on the path. A
    /// certificate without the extension is accepted. Use it to verify a TLS
    /// client, as rustls does.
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
/// Use [`Self::kind`] to classify the failure. This wrapper is transparent.
/// Formatting it formats the underlying error, and [`std::error::Error::source`]
/// returns that error's source. The underlying error type is not part of this
/// crate's public API and may change between releases.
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
/// Verification reports one failure. A chain may have other problems, and when
/// several paths are possible the reported failure belongs to one of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum X509VerificationErrorKind {
    /// A certificate on the path has expired.
    Expired,
    /// A certificate on the path is not valid yet.
    NotYetValid,
    /// No path leads to an authority in the bundle of the leaf's trust domain.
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
    /// The path is longer than a `pathLenConstraint` on it allows, or has more
    /// intermediates than the verifier supports.
    PathTooLong,
    /// A certificate on the path has a critical extension the verifier does not
    /// understand.
    UnsupportedCriticalExtension,
    /// Another verification failure. The error source provides details.
    ///
    /// This is still a rejection. Do not treat it as recoverable: future
    /// releases may classify some of these failures under a more specific kind.
    Other,
}

/// Verifies a peer's X509-SVID certificate chain against a bundle source.
///
/// `chain` is the chain the peer presented, leaf first, as DER. It is the Rust
/// counterpart of go-spiffe's `x509svid.ParseAndVerify`. The function:
///
/// 1. rejects an empty chain, or one with more than 16 certificates, before
///    parsing it;
/// 2. validates the leaf as an X509-SVID leaf: exactly one URI SAN, holding a
///    SPIFFE ID with a non-root path; a `BasicConstraints` extension with
///    `cA=false`; and a `KeyUsage` extension with `digitalSignature` and
///    without `keyCertSign` or `cRLSign`;
/// 3. takes the bundle for the leaf's trust domain from `bundle_source`, and no
///    other bundle;
/// 4. validates the certificate path from the leaf to an authority in that
///    bundle under RFC 5280, using the presented intermediates: validity
///    periods at the configured time, signatures with the allowed algorithms,
///    CA basic constraints, path length and name constraints, and the
///    configured [`X509KeyPurpose`].
///
/// An intermediate whose `KeyUsage` extension is present but does not include
/// `keyCertSign`, is malformed, or is duplicated, is not used, and neither is
/// an intermediate this crate cannot parse. A path that verifies without them
/// is accepted. Bundle authorities that cannot be used as trust anchors are
/// skipped. URI name constraints are not supported and fail closed.
///
/// The function does not authorize the peer. A bundle source that holds
/// federated bundles authenticates SPIFFE IDs from those trust domains too, so
/// callers must check [`VerifiedX509Svid::spiffe_id`], including its trust
/// domain. It does not check revocation, and it does not match DNS names or IP
/// addresses.
///
/// It also does not prove that the peer holds the leaf's private key. A chain is
/// public data, so a successful return only says the chain is a valid X509-SVID
/// chain for that SPIFFE ID. In TLS the handshake proves possession of the key;
/// any other protocol must do so itself before treating the peer as that SPIFFE ID.
///
/// Requires the `x509-verify` feature.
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
/// - [`X509SvidError::Certificate`] for a chain that is too long, a leaf that
///   does not parse as one DER certificate, or a leaf without exactly one URI
///   SAN holding a valid SPIFFE ID;
/// - a `Leaf*` variant or [`X509SvidError::UnparseableExtension`] for a leaf
///   that violates the X509-SVID leaf profile;
/// - [`X509SvidError::InvalidVerificationTime`] if the time is before the Unix
///   epoch;
/// - [`X509SvidError::BundleSourceError`] if the bundle source fails;
/// - [`X509SvidError::BundleNotFound`] if it has no bundle for the leaf's
///   trust domain;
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
    let Some((leaf_der, presented)) = chain.split_first() else {
        return Err(X509SvidError::EmptyChain);
    };
    if chain.len() > MAX_CERT_CHAIN_LENGTH {
        return Err(CertificateError::TooManyCertificates {
            max: MAX_CERT_CHAIN_LENGTH,
        }
        .into());
    }
    let time = unix_time(options.time.unwrap_or_else(SystemTime::now))?;

    let leaf = Certificate::try_from(leaf_der.as_ref())?;
    let (spiffe_id, _expiry) = validate_leaf_certificate(&leaf)?;

    let trust_domain = spiffe_id.trust_domain();
    let bundle = bundle_source
        .bundle_for_trust_domain(trust_domain)
        .map_err(|source| X509SvidError::BundleSourceError(Box::new(source)))?
        .ok_or_else(|| X509SvidError::BundleNotFound(trust_domain.clone()))?;

    let authorities: Vec<CertificateDer<'_>> = bundle
        .authorities()
        .iter()
        .map(|authority| CertificateDer::from(authority.as_bytes()))
        .collect();
    let (anchors, anchor_authorities): (Vec<_>, Vec<_>) = authorities
        .iter()
        .zip(bundle.authorities())
        .filter_map(|(der, authority)| {
            webpki::anchor_from_trusted_cert(der)
                .ok()
                .map(|anchor| (anchor, authority))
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
    let path_is_eligible = |path: &webpki::VerifiedPath<'_>| {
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
    let authority = anchors
        .iter()
        .position(|anchor| std::ptr::eq(anchor, path.anchor()))
        .and_then(|index| anchor_authorities.get(index))
        .ok_or_else(unknown_issuer)?;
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
/// Missing `KeyUsage` remains eligible under RFC 5280 section 6.1.4(n). Parsing
/// failures and duplicate extensions are never read as missing. This is the
/// rule `spiffe-rustls` applies to peer intermediates.
///
/// Keep this function and [`key_usage_allows_certificate_signing`] in sync with
/// their counterparts in `spiffe-rustls/src/verifier.rs`. `spiffe` cannot depend
/// on `spiffe-rustls`, so the parser is duplicated until the `spiffe-rustls`
/// verifiers call [`verify_chain`].
fn issuer_allows_certificate_signing(der: &[u8]) -> bool {
    use x509_parser::nom::Parser as _;

    // Only decode the extension envelopes: the deep parser discards inner DER
    // remainders and parses unrelated extensions not needed here.
    let Ok((remaining, cert)) = x509_parser::certificate::X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
    else {
        return false;
    };
    if !remaining.is_empty() {
        return false;
    }
    // OIDs are compared as raw bytes. Validate their DER before lookup so a
    // nonminimal encoding of the KeyUsage OID cannot masquerade as absent.
    if cert
        .extensions()
        .iter()
        .any(|extension| !extension_oid_is_der(extension.oid.as_bytes()))
    {
        return false;
    }

    match cert.get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(extension)) => key_usage_allows_certificate_signing(extension.value),
        Err(_) => false,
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
