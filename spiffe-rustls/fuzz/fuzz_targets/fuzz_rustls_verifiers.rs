#![no_main]
#![expect(clippy::expect_used, reason = "fuzz target")]

//! `SpiffeServerCertVerifier::verify_server_cert` and
//! `SpiffeClientCertVerifier::verify_client_cert` on a fuzzed peer chain, over
//! fixed material or, when the input asks for it, a fuzzed example.org bundle.
//! Each result is compared with `spiffe::svid::x509::verify_chain` for the same
//! role, which must accept the same chains. The input format is
//! `spiffe/fuzz/fuzz_targets/chain_input`. Verification time is fixed at the
//! fixtures' 2030-01-01.

#[path = "../../../spiffe/fuzz/fuzz_targets/chain_input/mod.rs"]
mod chain_input;

use chain_input::ChainInput;
use libfuzzer_sys::fuzz_target;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier as _;
use rustls::sign::CertifiedKey;
use spiffe::svid::x509::{verify_chain, X509KeyPurpose, X509VerifyOptions};
use spiffe::{TrustDomain, X509Bundle, X509BundleSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

/// A certificate from `tests/fixtures/issuer_key_usage`.
macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../tests/fixtures/issuer_key_usage/",
            $name,
            ".der"
        ))
        .as_slice()
    };
}

/// An ECDSA P-256 example.org authority and leaf, from spiffe's fixtures.
const EC_ROOT: &[u8] = include_bytes!("../../../spiffe/tests/testdata/x509_verify/ec-root.der");
const EC_LEAF: &[u8] = include_bytes!("../../../spiffe/tests/testdata/x509_verify/ec-leaf.der");
const ROOT: &[u8] = fixture!("root");
const ROOT_B: &[u8] = fixture!("root-b");
const LEAF: &[u8] = fixture!("leaf");
const LEAF_KEY: &[u8] = include_bytes!("../../tests/fixtures/issuer_key_usage/leaf.pkcs8");

/// Certificates that fixture items pick by index. See the fixture README.
const FIXTURES: &[&[u8]] = &[
    fixture!("root"),
    fixture!("issuer-good"),
    fixture!("leaf"),
    fixture!("leaf-direct"),
    fixture!("root-b"),
    fixture!("issuer-untrusted"),
    fixture!("leaf-wrong-domain"),
    fixture!("issuer-key-cert-sign"),
    fixture!("issuer-missing"),
    fixture!("issuer-name-constraints"),
    fixture!("leaf-blocked-name"),
    fixture!("issuer-self-issued"),
    fixture!("leaf-below-self-issued"),
    fixture!("upper-good"),
    fixture!("upper-restricted"),
    fixture!("upper-pathlen"),
    fixture!("issuer-cross-good"),
    fixture!("issuer-cross-restricted"),
    fixture!("root-pathlen0"),
    fixture!("root-pathlen"),
    fixture!("root-v1"),
    fixture!("root-missing-ku"),
    fixture!("issuer-not-ca"),
    fixture!("leaf-client-eku"),
    fixture!("leaf-server-eku"),
    EC_ROOT,
    EC_LEAF,
];

/// 2030-01-01T00:00:00Z, the fixtures' verification time.
const VERIFICATION_TIME_SECS: u64 = 1_893_456_000;

/// spiffe's limit on presented chain length. `verify_chain` rejects longer
/// chains before path validation; the rustls verifiers leave the limit to the
/// TLS stack, so the two aren't compared there.
const MAX_CHAIN_LENGTH: usize = 16;

struct Fixed {
    crypto: Arc<CryptoProvider>,
    certified_key: Arc<CertifiedKey>,
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let crypto = Arc::new(ring_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY));
        let certified_key = CertifiedKey::from_der(vec![CertificateDer::from(LEAF)], key, &crypto)
            .expect("fixture key matches its leaf");
        Fixed {
            crypto,
            certified_key: Arc::new(certified_key),
        }
    })
}

fn trust_domain(name: &str) -> TrustDomain {
    TrustDomain::new(name).expect("fixed trust domain is valid")
}

fn certs(ders: &[&[u8]]) -> Vec<CertificateDer<'static>> {
    ders.iter()
        .map(|der| CertificateDer::from(der.to_vec()))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let input = ChainInput::parse(data, FIXTURES);
    let Some((leaf, intermediates)) = input.chain().split_first() else {
        return;
    };
    let leaf = CertificateDer::from(leaf.as_slice());
    let intermediates: Vec<_> = intermediates
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();

    let example: Vec<&[u8]> = if input.fuzzed_authorities() {
        input.authorities().iter().map(Vec::as_slice).collect()
    } else {
        vec![ROOT, EC_ROOT]
    };
    let bundles = [
        (trust_domain("example.org"), certs(&example)),
        (trust_domain("other.org"), certs(&[ROOT_B])),
    ];

    let fixed = fixed();
    let (server, client) = spiffe_rustls::fuzzing::verifiers(
        Arc::clone(&fixed.crypto),
        Arc::clone(&fixed.certified_key),
        trust_domain("example.org"),
        &bundles,
    );
    let now = UnixTime::since_unix_epoch(Duration::from_secs(VERIFICATION_TIME_SECS));
    // SPIFFE server authentication ignores the name. `blocked.example` is
    // excluded by the `issuer-name-constraints` fixture.
    let server_name = ["localhost", "example.org", "127.0.0.1", "blocked.example"]
        .get(usize::from(input.selector()))
        .copied()
        .unwrap_or("localhost");
    let server_name = ServerName::try_from(server_name).expect("fixed name is valid");
    let verify_server = || {
        server
            .verify_server_cert(&leaf, &intermediates, &server_name, &[], now)
            .map(drop)
    };
    let verify_client = || {
        client
            .verify_client_cert(&leaf, &intermediates, now)
            .map(drop)
    };

    // The second call reuses the leaf parse and per-trust-domain verifier caches.
    let server_result = verify_server();
    let client_result = verify_client();
    assert_eq!(
        format!("{server_result:?}"),
        format!("{:?}", verify_server())
    );
    assert_eq!(
        format!("{client_result:?}"),
        format!("{:?}", verify_client())
    );

    if input.chain().len() > MAX_CHAIN_LENGTH {
        return;
    }
    // Material from an X509Source always comes from bundles that parsed.
    let mut set = X509BundleSet::new();
    for (trust_domain, authorities) in &bundles {
        let authorities: Vec<&[u8]> = authorities.iter().map(AsRef::as_ref).collect();
        match X509Bundle::from_x509_authorities(trust_domain.clone(), &authorities) {
            Ok(bundle) => set.add_bundle(bundle),
            Err(_) => return,
        }
    }
    let time = UNIX_EPOCH + Duration::from_secs(VERIFICATION_TIME_SECS);
    for (purpose, rustls_result) in [
        (X509KeyPurpose::ServerAuth, &server_result),
        (X509KeyPurpose::ClientAuth, &client_result),
    ] {
        let options = X509VerifyOptions::new(fixed.crypto.signature_verification_algorithms.all)
            .time(time)
            .key_purpose(purpose);
        let spiffe_result = verify_chain(input.chain(), &set, &options);
        assert_eq!(
            spiffe_result.is_ok(),
            rustls_result.is_ok(),
            "{purpose:?}: verify_chain {spiffe_result:?}, verifier {rustls_result:?}"
        );
    }
});

/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
fn ring_provider() -> CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}
