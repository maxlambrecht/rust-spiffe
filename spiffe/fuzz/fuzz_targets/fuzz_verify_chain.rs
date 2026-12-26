#![no_main]
#![expect(clippy::expect_used, reason = "fuzz target")]

//! `verify_chain` on a fuzzed peer chain, against fixed bundles or, when the
//! input asks for it, a fuzzed example.org bundle. See `chain_input` for the
//! input format. Verification time is fixed at the fixtures' 2030-01-01.

mod chain_input;

use chain_input::ChainInput;
use libfuzzer_sys::fuzz_target;
use spiffe::svid::x509::{verify_chain, VerifiedX509Svid, X509KeyPurpose, X509VerifyOptions};
use spiffe::{
    BundleSource as _, Certificate, TrustDomain, X509Bundle, X509BundleSet, X509SvidError,
};
use std::time::{Duration, UNIX_EPOCH};
// The fuzz crate's dependencies are shared by every target.
use base64ct as _;
use serde as _;
use serde_json as _;

macro_rules! fixtures {
    ($($name:literal),* $(,)?) => {
        [$(
            include_bytes!(concat!("../../tests/testdata/x509_verify/", $name, ".der")).as_slice()
        ),*]
    };
}

/// Certificates that fixture items pick by index. See the fixture README.
const FIXTURES: &[&[u8]] = &fixtures![
    "root-a",
    "intermediate-a",
    "leaf",
    "leaf-direct",
    "intermediate-a2",
    "leaf-below-a2",
    "root-b",
    "intermediate-b",
    "leaf-other",
    "leaf-domain-mismatch",
    "ec-root",
    "ec-leaf",
    "intermediate-a-self-issued",
    "leaf-below-self-issued",
    "intermediate-a-uri-constraint",
    "intermediate-a-path-len-zero",
    "root-a-pathlen0",
    "root-a-pathlen",
    "root-a-v1",
    "root-a-no-ku",
    "intermediate-a-no-ku",
    "root-a-rekeyed",
    "leaf-no-eku",
    "leaf-client-eku",
    "leaf-server-eku",
];

const ROOT_A: &[u8] = include_bytes!("../../tests/testdata/x509_verify/root-a.der");
const ROOT_B: &[u8] = include_bytes!("../../tests/testdata/x509_verify/root-b.der");
const EC_ROOT: &[u8] = include_bytes!("../../tests/testdata/x509_verify/ec-root.der");

/// 2030-01-01T00:00:00Z, the fixtures' verification time.
const VERIFICATION_TIME_SECS: u64 = 1_893_456_000;

fn trust_domain(name: &str) -> TrustDomain {
    TrustDomain::new(name).expect("fixed trust domain is valid")
}

fn bundles(input: &ChainInput) -> X509BundleSet {
    let mut set = X509BundleSet::new();
    set.add_bundle(
        X509Bundle::from_x509_authorities(trust_domain("other.org"), &[ROOT_B])
            .expect("fixture parses"),
    );
    if input.fuzzed_authorities() {
        let authorities: Vec<&[u8]> = input.authorities().iter().map(Vec::as_slice).collect();
        // An authority that doesn't parse fails the whole bundle, as it does
        // for bundles from the Workload API; verification then sees no bundle.
        if let Ok(bundle) =
            X509Bundle::from_x509_authorities(trust_domain("example.org"), &authorities)
        {
            set.add_bundle(bundle);
        }
    } else {
        set.add_bundle(
            X509Bundle::from_x509_authorities(trust_domain("example.org"), &[ROOT_A, EC_ROOT])
                .expect("fixtures parse"),
        );
    }
    set
}

fn verify(
    chain: &[Vec<u8>],
    bundles: &X509BundleSet,
    purpose: X509KeyPurpose,
) -> Result<VerifiedX509Svid, X509SvidError> {
    let time = UNIX_EPOCH + Duration::from_secs(VERIFICATION_TIME_SECS);
    let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS)
        .time(time)
        .key_purpose(purpose);
    verify_chain(chain, bundles, &options)
}

fn check_verified(verified: &VerifiedX509Svid, chain: &[Vec<u8>], bundles: &X509BundleSet) {
    let path = verified.verified_chain();
    let leaf = chain.first().expect("a verified chain has a leaf");
    assert_eq!(verified.leaf().as_bytes(), leaf.as_slice());
    assert_eq!(
        path.first().map(Certificate::as_bytes),
        Some(leaf.as_slice())
    );
    assert!(path.len() >= 2, "path holds the leaf and an authority");

    // The path ends at an authority of the leaf's trust domain's bundle...
    let bundle = bundles
        .bundle_for_trust_domain(verified.spiffe_id().trust_domain())
        .expect("bundle set lookup doesn't fail")
        .expect("a verified chain has a bundle");
    let anchor = path.last().expect("path is not empty");
    assert!(bundle
        .authorities()
        .iter()
        .any(|authority| authority.as_bytes() == anchor.as_bytes()));

    // ...and every certificate between was presented.
    for intermediate in path.iter().skip(1).take(path.len() - 2) {
        assert!(chain
            .iter()
            .skip(1)
            .any(|presented| presented.as_slice() == intermediate.as_bytes()));
    }
    assert_eq!(
        spiffe::cert::spiffe_id_from_der(leaf).ok().as_ref(),
        Some(verified.spiffe_id())
    );
}

fuzz_target!(|data: &[u8]| {
    let input = ChainInput::parse(data, FIXTURES);
    let bundles = bundles(&input);

    let any = verify(input.chain(), &bundles, X509KeyPurpose::Any);
    let any_again = verify(input.chain(), &bundles, X509KeyPurpose::Any);
    assert_eq!(any.as_ref().ok(), any_again.as_ref().ok());
    assert_eq!(format!("{any:?}"), format!("{any_again:?}"));
    if let Ok(verified) = &any {
        check_verified(verified, input.chain(), &bundles);
    }

    let purpose = match input.selector() {
        1 => X509KeyPurpose::ServerAuth,
        2 => X509KeyPurpose::ClientAuth,
        _ => return,
    };
    // Not compared with `Any`: `Any` reads every EKU purpose and fails on one
    // that doesn't parse, while the TLS purposes stop at their own OID, so an
    // EKU of `serverAuth` followed by a non-OID verifies only for `ServerAuth`.
    let restricted = verify(input.chain(), &bundles, purpose);
    if let Ok(verified) = &restricted {
        check_verified(verified, input.chain(), &bundles);
    }
});
