//! `spiffe::svid::x509::verify_chain` and these verifiers accept the same peer chains.
//!
//! Both enforce the X509-SVID leaf profile, bundle selection by the leaf's trust
//! domain and the intermediate `KeyUsage` rule, in separate implementations.
//! With the peer's role as the key purpose and the provider's algorithms, they
//! must agree on every chain. Which error each reports may differ.

use super::*;
use spiffe::svid::x509::{verify_chain, X509KeyPurpose, X509VerifyOptions};

/// A named fixture, so a disagreement names the chain.
macro_rules! named {
    ($name:literal) => {
        ($name, fixture!($name))
    };
}

type Named = (&'static str, CertificateDer<'static>);

fn spiffe_accepts(role: Role, chain: &[CertificateDer<'static>]) -> bool {
    let purpose = match role {
        Role::Server => X509KeyPurpose::ServerAuth,
        Role::Client => X509KeyPurpose::ClientAuth,
    };
    let mut bundles = spiffe::X509BundleSet::new();
    bundles.add_bundle(
        spiffe::X509Bundle::from_x509_authorities(
            "example.org".try_into().unwrap(),
            &[fixture!("root").as_ref()],
        )
        .unwrap(),
    );
    let provider = crate::crypto::test_provider();
    let time = std::time::UNIX_EPOCH + Duration::from_secs(now().as_secs());
    let options = X509VerifyOptions::new(provider.signature_verification_algorithms.all)
        .time(time)
        .key_purpose(purpose);
    verify_chain(chain, &bundles, &options).is_ok()
}

fn rustls_accepts(role: Role, chain: &[CertificateDer<'static>]) -> bool {
    let (leaf, intermediates) = chain.split_first().unwrap();
    let material = material(&[fixture!("root")], "example.org");
    let policy = TrustDomainPolicy::any_in_bundle_set();
    match role {
        Role::Server => {
            SpiffeServerCertVerifier::for_test(material, crate::authorizer::any(), policy)
                .verify_server_cert(
                    leaf,
                    intermediates,
                    &ServerName::try_from("localhost").unwrap(),
                    &[],
                    now(),
                )
                .is_ok()
        }
        Role::Client => {
            SpiffeClientCertVerifier::for_test(material, crate::authorizer::any(), policy)
                .verify_client_cert(leaf, intermediates, now())
                .is_ok()
        }
    }
}

fn chains() -> Vec<Vec<Named>> {
    let leaves = [
        named!("leaf"),
        named!("leaf-basic-constraints"),
        named!("leaf-suffix-ku"),
        named!("leaf-no-basic-constraints"),
        named!("leaf-ca"),
        named!("leaf-malformed-basic-constraints"),
        named!("leaf-expired"),
        named!("leaf-invalid-id"),
        named!("leaf-wrong-domain"),
        named!("leaf-unauthorized"),
        named!("leaf-client-eku"),
        named!("leaf-server-eku"),
        named!("leaf-bad-signature"),
    ];
    let issuers = [
        named!("issuer-good"),
        named!("issuer-key-cert-sign"),
        named!("issuer-good-noncritical"),
        named!("issuer-decipher-only"),
        named!("issuer-missing"),
        named!("issuer-digital-signature"),
        named!("issuer-crl-sign"),
        named!("issuer-noncritical"),
        named!("issuer-wrong-tag"),
        named!("issuer-duplicate"),
        named!("issuer-trailing"),
        named!("issuer-truncated"),
        named!("issuer-empty"),
        named!("issuer-invalid-unused"),
        named!("issuer-invalid-padding"),
        named!("issuer-nonminimal-bits"),
        named!("issuer-nonminimal-length"),
        named!("issuer-nonminimal-oid"),
        named!("issuer-undefined-bit"),
        named!("issuer-constructed"),
        named!("issuer-indefinite"),
        named!("issuer-not-ca"),
        named!("issuer-untrusted"),
        named!("issuer-wrong-eku"),
        named!("issuer-name-constraints"),
        named!("issuer-bad-signature"),
    ];

    let mut chains = Vec::new();
    for leaf in &leaves {
        chains.push(vec![leaf.clone()]);
        chains.push(vec![leaf.clone(), named!("issuer-good")]);
    }
    chains.push(vec![named!("leaf-direct")]);
    chains.push(vec![named!("leaf-blocked-name"), named!("issuer-good")]);
    chains.push(vec![
        named!("leaf-blocked-name"),
        named!("issuer-name-constraints"),
    ]);
    for issuer in &issuers {
        chains.push(vec![named!("leaf"), issuer.clone()]);
        chains.push(vec![named!("leaf"), issuer.clone(), named!("issuer-good")]);
        chains.push(vec![named!("leaf"), named!("issuer-good"), issuer.clone()]);
        chains.push(vec![named!("leaf-direct"), issuer.clone()]);
    }
    for cross in [
        [
            named!("issuer-cross-restricted"),
            named!("upper-restricted"),
        ],
        [named!("issuer-cross-good"), named!("upper-good")],
        [named!("issuer-cross-good"), named!("upper-pathlen")],
        [named!("issuer-cross-restricted"), named!("upper-good")],
        [named!("issuer-cross-good"), named!("upper-restricted")],
    ] {
        let mut chain = vec![named!("leaf")];
        chain.extend(cross);
        chains.push(chain);
    }
    chains.push(vec![
        named!("leaf"),
        named!("issuer-cross-restricted"),
        named!("issuer-cross-good"),
        named!("upper-restricted"),
        named!("upper-good"),
    ]);
    chains.push(vec![
        named!("leaf"),
        named!("issuer-digital-signature"),
        named!("issuer-cross-good"),
        named!("upper-pathlen"),
    ]);
    chains
}

#[test]
fn verify_chain_agrees_with_the_verifiers() {
    let (mut accepted, mut rejected) = (0, 0);
    for chain in chains() {
        let names: Vec<&str> = chain.iter().map(|(name, _)| *name).collect();
        let ders: Vec<CertificateDer<'static>> = chain.into_iter().map(|(_, der)| der).collect();
        for role in ROLES {
            let verifier = rustls_accepts(role, &ders);
            assert_eq!(
                spiffe_accepts(role, &ders),
                verifier,
                "{role:?} {names:?}: the verifier accepted: {verifier}"
            );
            if verifier {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    // Both outcomes are exercised.
    assert!(
        accepted > 20 && rejected > 20,
        "{accepted} accepted, {rejected} rejected"
    );
}
