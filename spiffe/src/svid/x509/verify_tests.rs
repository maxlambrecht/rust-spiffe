//! Acceptance and rejection tests for [`verify_chain`].
//!
//! Fixtures and their properties are described in
//! `tests/testdata/x509_verify/README.md`. Tests verify at 2030-01-01 UTC unless they set
//! another time.

use super::verify::verify_chain_with_clock;
use super::{
    verify_chain, VerifiedX509Svid, X509KeyPurpose, X509SvidError, X509VerificationErrorKind,
    X509VerifyOptions,
};
use crate::bundle::BundleSource;
use crate::cert::error::CertificateError;
use crate::cert::Certificate;
use crate::{SpiffeId, TrustDomain, X509Bundle, X509BundleSet};
use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 2030-01-01 00:00:00 UTC.
const VERIFY_AT: u64 = 1_893_456_000;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/testdata/x509_verify/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn chain(names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|name| fixture(name)).collect()
}

fn bundle(trust_domain: &str, authorities: &[&str]) -> X509Bundle {
    let ders = chain(authorities);
    let refs: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    X509Bundle::from_x509_authorities(TrustDomain::new(trust_domain).unwrap(), &refs).unwrap()
}

/// example.org trusts `root-a` and `ec-root`; other.org trusts `root-b`.
fn bundles() -> X509BundleSet {
    let mut set = X509BundleSet::new();
    set.add_bundle(bundle("example.org", &["root-a", "ec-root"]));
    set.add_bundle(bundle("other.org", &["root-b"]));
    set
}

fn options() -> X509VerifyOptions<'static> {
    X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS).time(at(VERIFY_AT))
}

fn at(unix_seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix_seconds)
}

fn verify(names: &[&str]) -> Result<VerifiedX509Svid, X509SvidError> {
    verify_chain(&chain(names), &bundles(), &options())
}

fn verified_chain_names(verified: &VerifiedX509Svid, names: &[&str]) {
    let expected = chain(names);
    let actual: Vec<&[u8]> = verified
        .verified_chain()
        .iter()
        .map(Certificate::as_bytes)
        .collect();
    let expected: Vec<&[u8]> = expected.iter().map(Vec::as_slice).collect();
    assert_eq!(actual, expected, "verified chain should be {names:?}");
}

#[track_caller]
fn assert_chain_error(
    result: Result<VerifiedX509Svid, X509SvidError>,
    kind: X509VerificationErrorKind,
) {
    match result {
        Err(X509SvidError::InvalidChain(error)) => assert_eq!(error.kind(), kind, "{error}"),
        other => panic!("expected InvalidChain({kind:?}), got {other:?}"),
    }
}

/// Records each trust domain requested, and fails when told to.
struct RecordingSource {
    inner: X509BundleSet,
    requested: RefCell<Vec<TrustDomain>>,
    fail: bool,
}

impl RecordingSource {
    fn new(inner: X509BundleSet) -> Self {
        Self {
            inner,
            requested: RefCell::new(Vec::new()),
            fail: false,
        }
    }
}

impl BundleSource for RecordingSource {
    type Item = X509Bundle;
    type Error = std::io::Error;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<X509Bundle>>, Self::Error> {
        self.requested.borrow_mut().push(trust_domain.clone());
        if self.fail {
            return Err(std::io::Error::other("bundle source unavailable"));
        }
        Ok(self.inner.get(trust_domain))
    }
}

// ---- acceptance ----

#[test]
fn accepts_leaf_through_intermediate_and_returns_the_path() {
    let verified = verify(&["leaf", "intermediate-a"]).unwrap();

    assert_eq!(
        verified.spiffe_id(),
        &SpiffeId::new("spiffe://example.org/workload").unwrap()
    );
    assert_eq!(verified.leaf().as_bytes(), fixture("leaf"));
    verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a"]);
}

#[test]
fn accepts_leaf_issued_by_the_root() {
    let verified = verify(&["leaf-direct"]).unwrap();
    verified_chain_names(&verified, &["leaf-direct", "root-a"]);
}

#[test]
fn accepts_an_ecdsa_chain() {
    let verified = verify(&["ec-leaf"]).unwrap();
    assert_eq!(verified.spiffe_id().path(), "/ec");
    verified_chain_names(&verified, &["ec-leaf", "ec-root"]);
}

#[test]
fn accepts_a_federated_leaf_with_its_own_trust_domain_bundle() {
    let source = RecordingSource::new(bundles());
    let verified = verify_chain(
        &chain(&["leaf-other", "intermediate-b"]),
        &source,
        &options(),
    )
    .unwrap();

    assert_eq!(verified.spiffe_id().trust_domain().as_str(), "other.org");
    verified_chain_names(&verified, &["leaf-other", "intermediate-b", "root-b"]);
    assert_eq!(
        *source.requested.borrow(),
        [TrustDomain::new("other.org").unwrap()]
    );
}

#[test]
fn leaves_presented_certificates_off_the_path_out_of_the_result() {
    let verified = verify(&["leaf", "intermediate-b", "root-a", "intermediate-a"]).unwrap();
    verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a"]);
}

#[test]
fn accepts_an_intermediate_without_key_usage() {
    let verified = verify(&["leaf", "intermediate-a-no-ku"]).unwrap();
    verified_chain_names(&verified, &["leaf", "intermediate-a-no-ku", "root-a"]);
}

#[test]
fn uses_an_eligible_intermediate_when_an_ineligible_one_is_presented_first() {
    let verified = verify(&["leaf", "intermediate-a-no-key-cert-sign", "intermediate-a"]).unwrap();
    verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a"]);
}

#[test]
fn accepts_several_chain_representations() {
    let ders = chain(&["leaf", "intermediate-a"]);
    let slices: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let certs: Vec<Certificate> = ders
        .iter()
        .map(|der| Certificate::try_from(der.as_slice()).unwrap())
        .collect();
    let set = bundles();

    let from_vecs = verify_chain(&ders, &set, &options()).unwrap();
    let from_slices = verify_chain(&slices, &set, &options()).unwrap();
    let from_certs = verify_chain(&certs, &set, &options()).unwrap();
    // A trait object source works too.
    let dyn_source: &dyn BundleSource<Item = X509Bundle, Error = std::convert::Infallible> = &set;
    let from_dyn = verify_chain(&ders, dyn_source, &options()).unwrap();

    assert_eq!(from_vecs, from_slices);
    assert_eq!(from_vecs, from_certs);
    assert_eq!(from_vecs, from_dyn);
}

#[test]
fn key_purpose_any_accepts_every_eku_combination() {
    for leaf in ["leaf", "leaf-client-eku", "leaf-server-eku", "leaf-no-eku"] {
        verify(&[leaf, "intermediate-a"]).unwrap_or_else(|e| panic!("{leaf}: {e}"));
    }
}

#[test]
fn key_purpose_requires_the_role_when_the_leaf_has_eku() {
    let cases = [
        (X509KeyPurpose::ServerAuth, "leaf-server-eku", true),
        (X509KeyPurpose::ServerAuth, "leaf-client-eku", false),
        (X509KeyPurpose::ServerAuth, "leaf-no-eku", true),
        (X509KeyPurpose::ServerAuth, "leaf", true),
        (X509KeyPurpose::ClientAuth, "leaf-client-eku", true),
        (X509KeyPurpose::ClientAuth, "leaf-server-eku", false),
        (X509KeyPurpose::ClientAuth, "leaf-no-eku", true),
        (X509KeyPurpose::ClientAuth, "leaf", true),
    ];
    for (purpose, leaf, accepted) in cases {
        let result = verify_chain(
            &chain(&[leaf, "intermediate-a"]),
            &bundles(),
            &options().key_purpose(purpose),
        );
        if accepted {
            result.unwrap_or_else(|e| panic!("{purpose:?} {leaf}: {e}"));
        } else {
            assert_chain_error(result, X509VerificationErrorKind::KeyPurposeNotAllowed);
        }
    }
}

#[test]
fn defaults_to_the_current_time() {
    // The fixtures are valid until 2125, so the default clock accepts them until then.
    let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS);
    verify_chain(&chain(&["leaf", "intermediate-a"]), &bundles(), &options).unwrap();
}

// ---- chain shape ----

#[test]
fn rejects_an_empty_chain() {
    let empty: [&[u8]; 0] = [];
    assert!(matches!(
        verify_chain(&empty, &bundles(), &options()),
        Err(X509SvidError::EmptyChain)
    ));
}

#[test]
fn rejects_more_than_sixteen_certificates_before_parsing() {
    let source = RecordingSource::new(bundles());
    let mut too_long = vec![b"not a certificate".to_vec(); 17];
    assert!(matches!(
        verify_chain(&too_long, &source, &options()),
        Err(X509SvidError::Certificate(
            CertificateError::TooManyCertificates { max: 16 }
        ))
    ));

    too_long.truncate(16);
    assert!(matches!(
        verify_chain(&too_long, &source, &options()),
        Err(X509SvidError::Certificate(
            CertificateError::ParseX509Certificate(_)
        ))
    ));
    assert!(source.requested.borrow().is_empty());
}

#[test]
fn rejects_trailing_bytes_after_the_leaf() {
    let mut leaf = fixture("leaf");
    leaf.push(0);
    assert!(matches!(
        verify_chain(&[leaf, fixture("intermediate-a")], &bundles(), &options()),
        Err(X509SvidError::Certificate(
            CertificateError::ParseX509Certificate(_)
        ))
    ));
}

// ---- leaf profile ----

#[test]
fn rejects_leaf_identity_violations_before_fetching_a_bundle() {
    let source = RecordingSource::new(bundles());
    let check = |leaf: &str| verify_chain(&chain(&[leaf, "intermediate-a"]), &source, &options());

    assert!(matches!(
        check("leaf-two-uris"),
        Err(X509SvidError::Certificate(
            CertificateError::MultipleUriSanEntries
        ))
    ));
    assert!(matches!(
        check("leaf-two-spiffe-ids"),
        Err(X509SvidError::Certificate(
            CertificateError::MultipleUriSanEntries
        ))
    ));
    assert!(matches!(
        check("leaf-no-uri"),
        Err(X509SvidError::Certificate(
            CertificateError::MissingSpiffeId
        ))
    ));
    assert!(matches!(
        check("leaf-invalid-id"),
        Err(X509SvidError::Certificate(
            CertificateError::InvalidSpiffeId(_)
        ))
    ));
    assert!(matches!(
        check("leaf-pathless"),
        Err(X509SvidError::LeafSpiffeIdMissingPath)
    ));
    assert!(source.requested.borrow().is_empty());
}

#[test]
fn rejects_leaf_profile_violations_before_fetching_a_bundle() {
    let source = RecordingSource::new(bundles());
    let check = |leaf: &str| verify_chain(&chain(&[leaf, "intermediate-a"]), &source, &options());

    assert!(matches!(
        check("leaf-ca"),
        Err(X509SvidError::LeafCertificateHasCaFlag)
    ));
    assert!(matches!(
        check("leaf-key-cert-sign"),
        Err(X509SvidError::LeafCertificateHasKeyCertSign)
    ));
    assert!(matches!(
        check("leaf-crl-sign"),
        Err(X509SvidError::LeafCertificateHasCrlSign)
    ));
    assert!(matches!(
        check("leaf-no-digital-signature"),
        Err(X509SvidError::LeafCertificateMissingDigitalSignature)
    ));
    assert!(matches!(
        check("leaf-no-ku"),
        Err(X509SvidError::Certificate(
            CertificateError::MissingX509Extension(_)
        ))
    ));
    assert!(matches!(
        check("leaf-no-bc"),
        Err(X509SvidError::Certificate(
            CertificateError::MissingX509Extension(_)
        ))
    ));
    assert!(source.requested.borrow().is_empty());
}

// ---- bundle selection ----

#[test]
fn rejects_a_leaf_signed_by_another_trust_domains_authority() {
    // spiffe://example.org/workload issued by other.org's intermediate. other.org's
    // bundle is in the source but must not be consulted.
    let source = RecordingSource::new(bundles());
    let result = verify_chain(
        &chain(&["leaf-domain-mismatch", "intermediate-b"]),
        &source,
        &options(),
    );

    assert_chain_error(result, X509VerificationErrorKind::UnknownIssuer);
    assert_eq!(
        *source.requested.borrow(),
        [TrustDomain::new("example.org").unwrap()]
    );
}

#[test]
fn rejects_a_missing_bundle() {
    let mut set = X509BundleSet::new();
    set.add_bundle(bundle("other.org", &["root-b"]));

    match verify_chain(&chain(&["leaf", "intermediate-a"]), &set, &options()) {
        Err(X509SvidError::BundleNotFound(trust_domain)) => {
            assert_eq!(trust_domain.as_str(), "example.org");
        }
        other => panic!("expected BundleNotFound, got {other:?}"),
    }
}

#[test]
fn rejects_when_the_bundle_source_fails_and_keeps_its_error() {
    let mut source = RecordingSource::new(bundles());
    source.fail = true;

    match verify_chain(&chain(&["leaf", "intermediate-a"]), &source, &options()) {
        Err(X509SvidError::BundleSourceError(source)) => {
            assert_eq!(source.to_string(), "bundle source unavailable");
        }
        other => panic!("expected BundleSourceError, got {other:?}"),
    }
}

#[test]
fn rejects_a_bundle_without_authorities() {
    let mut set = X509BundleSet::new();
    set.add_bundle(X509Bundle::new(TrustDomain::new("example.org").unwrap()));

    assert_chain_error(
        verify_chain(&chain(&["leaf", "intermediate-a"]), &set, &options()),
        X509VerificationErrorKind::UnknownIssuer,
    );
}

#[test]
fn does_not_trust_presented_roots() {
    let mut set = X509BundleSet::new();
    set.add_bundle(bundle("example.org", &["root-b"]));

    assert_chain_error(
        verify_chain(
            &chain(&["leaf", "intermediate-a", "root-a"]),
            &set,
            &options(),
        ),
        X509VerificationErrorKind::UnknownIssuer,
    );
}

// ---- path validation ----

#[test]
fn rejects_expired_and_not_yet_valid_leaves() {
    assert_chain_error(
        verify(&["leaf-expired", "intermediate-a"]),
        X509VerificationErrorKind::Expired,
    );
    assert_chain_error(
        verify(&["leaf-not-yet-valid", "intermediate-a"]),
        X509VerificationErrorKind::NotYetValid,
    );
}

#[test]
fn validity_ends_after_not_after() {
    // leaf-expired is valid until 2029-01-01 00:00:00 UTC.
    let not_after = 1_861_920_000;
    let check = |time| {
        verify_chain(
            &chain(&["leaf-expired", "intermediate-a"]),
            &bundles(),
            &options().time(at(time)),
        )
    };

    check(not_after).unwrap();
    assert_chain_error(check(not_after + 1), X509VerificationErrorKind::Expired);
}

#[test]
fn kept_options_follow_the_clock_unless_a_time_is_set() {
    // leaf-expired is valid until 2029-01-01 00:00:00 UTC.
    let not_after = 1_861_920_000;
    let check = |options: &X509VerifyOptions<'_>, now| {
        verify_chain_with_clock(
            &chain(&["leaf-expired", "intermediate-a"]),
            &bundles(),
            options,
            || at(now),
        )
    };

    let default = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS);
    check(&default, not_after).unwrap();
    assert_chain_error(
        check(&default, not_after + 1),
        X509VerificationErrorKind::Expired,
    );

    let fixed = default.time(at(not_after));
    check(&fixed, not_after).unwrap();
    check(&fixed, not_after + 1).unwrap();
}

#[test]
fn rejects_a_time_before_the_unix_epoch() {
    let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
    assert!(matches!(
        verify_chain(
            &chain(&["leaf", "intermediate-a"]),
            &bundles(),
            &options().time(before_epoch)
        ),
        Err(X509SvidError::InvalidVerificationTime)
    ));
}

#[test]
fn rejects_a_bad_signature() {
    assert_chain_error(
        verify(&["leaf-bad-signature", "intermediate-a"]),
        X509VerificationErrorKind::InvalidSignature,
    );
}

#[test]
fn rejects_signatures_with_algorithms_that_are_not_allowed() {
    let none = X509VerifyOptions::new(&[]).time(at(VERIFY_AT));
    assert_chain_error(
        verify_chain(&chain(&["leaf", "intermediate-a"]), &bundles(), &none),
        X509VerificationErrorKind::UnsupportedSignatureAlgorithm,
    );

    let ecdsa_only = [webpki::ring::ECDSA_P256_SHA256];
    let ecdsa_only = X509VerifyOptions::new(&ecdsa_only).time(at(VERIFY_AT));
    verify_chain(&chain(&["ec-leaf"]), &bundles(), &ecdsa_only).unwrap();
    assert_chain_error(
        verify_chain(&chain(&["leaf", "intermediate-a"]), &bundles(), &ecdsa_only),
        X509VerificationErrorKind::UnsupportedSignatureAlgorithm,
    );
}

#[test]
fn rejects_a_missing_intermediate() {
    assert_chain_error(verify(&["leaf"]), X509VerificationErrorKind::UnknownIssuer);
}

#[test]
fn rejects_an_intermediate_without_key_cert_sign() {
    assert_chain_error(
        verify(&["leaf", "intermediate-a-no-key-cert-sign"]),
        X509VerificationErrorKind::UnknownIssuer,
    );
}

#[test]
fn rejects_an_intermediate_that_is_not_a_ca() {
    assert_chain_error(
        verify(&["leaf", "intermediate-a-not-ca"]),
        X509VerificationErrorKind::IssuerNotCa,
    );
}

#[test]
fn rejects_a_path_that_violates_a_path_length_constraint() {
    let leaf_below_two = ["leaf-below-a2", "intermediate-a2"];
    verify(&[&leaf_below_two[..], &["intermediate-a"]].concat()).unwrap();
    assert_chain_error(
        verify(&[&leaf_below_two[..], &["intermediate-a-path-len-zero"]].concat()),
        X509VerificationErrorKind::PathTooLong,
    );
}

#[test]
fn rejects_an_intermediate_with_an_unknown_critical_extension() {
    assert_chain_error(
        verify(&["leaf", "intermediate-a-unknown-critical"]),
        X509VerificationErrorKind::UnsupportedCriticalExtension,
    );
}

// ---- bundle authorities ----

/// Variants of `root-a`, with its subject and key, that may not anchor a path.
const INELIGIBLE_AUTHORITIES: [&str; 10] = [
    "root-a-expired",
    "root-a-not-yet-valid",
    "root-a-not-ca",
    "root-a-no-bc",
    "root-a-ber-ca",
    "root-a-no-key-cert-sign",
    "root-a-empty-ku",
    "root-a-nonminimal-ku",
    "root-a-v2",
    "root-a-pathlen-unreadable",
];

fn verify_under(
    authorities: &[&str],
    names: &[&str],
    time: u64,
) -> Result<VerifiedX509Svid, X509SvidError> {
    let mut set = X509BundleSet::new();
    set.add_bundle(bundle("example.org", authorities));
    verify_chain(&chain(names), &set, &options().time(at(time)))
}

#[test]
fn does_not_anchor_a_path_at_an_authority_that_cannot_sign() {
    for authority in INELIGIBLE_AUTHORITIES {
        for names in [&["leaf", "intermediate-a"][..], &["leaf-direct"]] {
            match verify_under(&[authority], names, VERIFY_AT) {
                Err(X509SvidError::InvalidChain(error)) => assert_eq!(
                    error.kind(),
                    X509VerificationErrorKind::UnknownIssuer,
                    "{authority} {names:?}: {error}"
                ),
                other => panic!("{authority} {names:?}: expected UnknownIssuer, got {other:?}"),
            }
        }
    }
}

#[test]
fn rejects_an_authority_with_an_unterminated_extension_oid() {
    let mut authority = fixture("root-a");
    let key_usage_extension = b"\x06\x03\x55\x1d\x0f\x01\x01\xff";
    let offset = authority
        .windows(key_usage_extension.len())
        .position(|window| window == key_usage_extension)
        .expect("root-a has a KeyUsage extension");
    // Turn KeyUsage into an unrecognized noncritical extension whose OID
    // ends in a continuation byte. The modified root is still an anchor
    // candidate if the OID check is weakened.
    *authority
        .get_mut(offset + 4)
        .expect("OID byte in extension") = 0x81;
    *authority
        .get_mut(offset + 7)
        .expect("critical flag in extension") = 0;
    let domain = TrustDomain::new("example.org").unwrap();
    let bundle = X509Bundle::from_x509_authorities(domain, &[authority.as_slice()]).unwrap();
    let mut source = X509BundleSet::new();
    source.add_bundle(bundle);
    assert_chain_error(
        verify_chain(&chain(&["leaf", "intermediate-a"]), &source, &options()),
        X509VerificationErrorKind::UnknownIssuer,
    );
}

#[test]
fn an_authority_that_cannot_sign_does_not_hide_one_that_can() {
    for authority in INELIGIBLE_AUTHORITIES {
        for authorities in [[authority, "root-a"], ["root-a", authority]] {
            let verified = verify_under(&authorities, &["leaf", "intermediate-a"], VERIFY_AT)
                .unwrap_or_else(|e| panic!("{authorities:?}: {e}"));
            verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a"]);
        }
    }
}

#[test]
fn accepts_a_version_1_authority_without_basic_constraints() {
    // A version 1 certificate cannot carry extensions.
    for names in [&["leaf", "intermediate-a"][..], &["leaf-direct"]] {
        let verified = verify_under(&["root-a-v1"], names, VERIFY_AT)
            .unwrap_or_else(|e| panic!("{names:?}: {e}"));
        verified_chain_names(&verified, &[names, &["root-a-v1"][..]].concat());
    }
}

#[test]
fn only_a_version_1_authority_may_omit_basic_constraints() {
    // webpki cannot use a version 2 certificate as a trust anchor, so the rule
    // does not admit one.
    use super::verify::{trust_anchor_constraints, IneligibleAuthority};

    trust_anchor_constraints(&fixture("root-a-v1")).unwrap();
    assert_eq!(
        trust_anchor_constraints(&fixture("root-a-v2")).unwrap_err(),
        IneligibleAuthority::NotCa
    );
    for (authority, reason) in [
        ("root-a-not-ca", IneligibleAuthority::NotCa),
        ("root-a-no-bc", IneligibleAuthority::NotCa),
        ("root-a-ber-ca", IneligibleAuthority::NotCa),
        (
            "root-a-no-key-cert-sign",
            IneligibleAuthority::NoKeyCertSign,
        ),
        // go-spiffe accepts these two.
        ("root-a-empty-ku", IneligibleAuthority::NoKeyCertSign),
        ("root-a-nonminimal-ku", IneligibleAuthority::NoKeyCertSign),
        // A pathLenConstraint of 2^32, which x509-parser does not read.
        (
            "root-a-pathlen-unreadable",
            IneligibleAuthority::UnreadablePathLength,
        ),
    ] {
        assert_eq!(
            trust_anchor_constraints(&fixture(authority)).unwrap_err(),
            reason
        );
    }
}

#[test]
fn applies_the_path_length_constraint_of_an_authority() {
    // webpki anchors carry no path length, so this crate applies the authority's.
    let direct = &["leaf-direct"][..];
    let one = &["leaf", "intermediate-a"][..];
    let two = &["leaf-below-a2", "intermediate-a2", "intermediate-a"][..];
    for (authority, accepted, rejected) in [
        ("root-a-pathlen0", &[direct][..], &[one, two][..]),
        ("root-a-pathlen", &[direct, one], &[two]),
        ("root-a", &[direct, one, two], &[]),
    ] {
        for names in accepted {
            let verified = verify_under(&[authority], names, VERIFY_AT)
                .unwrap_or_else(|e| panic!("{authority} {names:?}: {e}"));
            verified_chain_names(&verified, &[names, &[authority][..]].concat());
        }
        for names in rejected {
            assert_chain_error(
                verify_under(&[authority], names, VERIFY_AT),
                X509VerificationErrorKind::PathTooLong,
            );
        }
    }
}

#[test]
fn a_path_length_constraint_does_not_hide_another_authority() {
    // The path through root-a-pathlen0 is rejected, and path building goes on
    // to root-a, which has the same subject and key.
    for authorities in [["root-a-pathlen0", "root-a"], ["root-a", "root-a-pathlen0"]] {
        let verified = verify_under(&authorities, &["leaf", "intermediate-a"], VERIFY_AT)
            .unwrap_or_else(|e| panic!("{authorities:?}: {e}"));
        verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a"]);
    }
}

#[test]
fn counts_a_self_issued_intermediate_against_the_path_length() {
    // Unlike in RFC 5280, a self-issued intermediate counts: this path has two intermediates
    // below the authority.
    let names = [
        "leaf-below-self-issued",
        "intermediate-a-self-issued",
        "intermediate-a",
    ];
    for authority in ["root-a-pathlen2", "root-a"] {
        let verified = verify_under(&[authority], &names, VERIFY_AT)
            .unwrap_or_else(|e| panic!("{authority}: {e}"));
        verified_chain_names(&verified, &[&names[..], &[authority]].concat());
    }
    // The leaf's issuer name also matches intermediate-a, whose key did not
    // sign it. webpki reports that failure, which ranks above the path length.
    for authority in ["root-a-pathlen", "root-a-pathlen0"] {
        assert_chain_error(
            verify_under(&[authority], &names, VERIFY_AT),
            X509VerificationErrorKind::InvalidSignature,
        );
    }
}

#[test]
fn a_more_specific_failure_outranks_the_path_length() {
    // root-a-rekeyed has root-a's subject and another key, as during a rotation
    // that keeps the subject. The path to root-a-pathlen0 fails on its path
    // length, the one to root-a-rekeyed on its signature, and webpki reports
    // the signature failure, which ranks higher.
    for authorities in [
        ["root-a-pathlen0", "root-a-rekeyed"],
        ["root-a-rekeyed", "root-a-pathlen0"],
    ] {
        assert_chain_error(
            verify_under(&authorities, &["leaf", "intermediate-a"], VERIFY_AT),
            X509VerificationErrorKind::InvalidSignature,
        );
        verify_under(&authorities, &["leaf-direct"], VERIFY_AT).unwrap();
    }
}

#[test]
fn accepts_an_authority_without_key_usage() {
    let verified = verify_under(&["root-a-no-ku"], &["leaf", "intermediate-a"], VERIFY_AT).unwrap();
    verified_chain_names(&verified, &["leaf", "intermediate-a", "root-a-no-ku"]);
}

#[test]
fn checks_authority_validity_at_the_verification_time() {
    // root-a-expired is valid until 2029-01-01 00:00:00 UTC, and
    // root-a-not-yet-valid from 2031-01-01 00:00:00 UTC, both inclusive.
    let (not_after, not_before) = (1_861_920_000, 1_924_992_000);
    for (authority, valid, invalid) in [
        ("root-a-expired", not_after, not_after + 1),
        ("root-a-not-yet-valid", not_before, not_before - 1),
    ] {
        let names = ["leaf", "intermediate-a"];
        let verified = verify_under(&[authority], &names, valid).unwrap();
        verified_chain_names(&verified, &["leaf", "intermediate-a", authority]);
        assert_chain_error(
            verify_under(&[authority], &names, invalid),
            X509VerificationErrorKind::UnknownIssuer,
        );
    }
}

#[test]
fn key_purpose_applies_to_intermediates() {
    // The intermediate's EKU allows only clientAuth. webpki applies the purpose
    // to every certificate on the path that has an EKU, not only the leaf.
    let names = ["leaf", "intermediate-a-client-eku"];
    for (purpose, accepted) in [
        (X509KeyPurpose::Any, true),
        (X509KeyPurpose::ClientAuth, true),
        (X509KeyPurpose::ServerAuth, false),
    ] {
        let result = verify_chain(&chain(&names), &bundles(), &options().key_purpose(purpose));
        if accepted {
            result.unwrap_or_else(|e| panic!("{purpose:?}: {e}"));
        } else {
            assert_chain_error(result, X509VerificationErrorKind::KeyPurposeNotAllowed);
        }
    }
}

#[test]
fn uri_name_constraints_fail_closed() {
    // rustls-webpki does not support URI name constraints and rejects any
    // URI SAN below one, including a SPIFFE ID inside the permitted subtree.
    assert_chain_error(
        verify(&["leaf", "intermediate-a-uri-constraint"]),
        X509VerificationErrorKind::NameConstraintViolated,
    );
}

#[test]
fn errors_keep_their_cause() {
    let error = verify(&["leaf-expired", "intermediate-a"]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "X.509-SVID certificate chain verification failed"
    );
    assert!(std::error::Error::source(&error).is_some());
}

/// Returns one bundle whatever trust domain is asked for, as a source with a
/// miskeyed cache would.
struct MiskeyedSource(Arc<X509Bundle>);

impl BundleSource for MiskeyedSource {
    type Item = X509Bundle;
    type Error = std::convert::Infallible;

    fn bundle_for_trust_domain(
        &self,
        _trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<X509Bundle>>, Self::Error> {
        Ok(Some(Arc::clone(&self.0)))
    }
}

// The bundle is labeled example.org but holds other.org's root, so the chain of
// the other.org leaf would verify under it. The label alone must reject it.
#[test]
fn rejects_a_bundle_labeled_for_another_trust_domain() {
    let source = MiskeyedSource(Arc::new(bundle("example.org", &["root-b"])));
    let leaf_chain = chain(&["leaf-other", "intermediate-b"]);

    // Sanity check: the chain verifies when the bundle is labeled for its domain.
    let mut matching = X509BundleSet::new();
    matching.add_bundle(bundle("other.org", &["root-b"]));
    verify_chain(&leaf_chain, &matching, &options()).unwrap();

    match verify_chain(&leaf_chain, &source, &options()) {
        Err(X509SvidError::BundleNotFound(trust_domain)) => {
            assert_eq!(trust_domain.as_str(), "other.org");
        }
        other => panic!("expected BundleNotFound, got {other:?}"),
    }
}
