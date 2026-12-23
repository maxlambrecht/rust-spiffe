//! `spiffe::svid::x509::verify_chain` and these verifiers accept the same peer chains.
//!
//! Both enforce the X509-SVID leaf profile, bundle selection by the leaf's trust
//! domain, the intermediate `KeyUsage` rule and the bundle authority rule
//! (validity, `BasicConstraints`, `KeyUsage`, path length), in separate
//! implementations.
//! With the peer's role as the key purpose and the provider's algorithms, they
//! must agree on every chain, and report the same kind of path validation
//! failure. A rejection before path validation (leaf profile, trust domain,
//! bundle selection) is compared as such, not by its error.

use super::*;
use spiffe::svid::x509::{
    verify_chain, X509KeyPurpose, X509SvidError, X509VerificationErrorKind, X509VerifyOptions,
};

/// What a verification concluded, comparable across the two implementations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Accepted,
    /// Rejected before path validation.
    Rejected,
    /// Path validation failed.
    Path(X509VerificationErrorKind),
}

fn spiffe_outcome(result: std::result::Result<(), X509SvidError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Accepted,
        Err(X509SvidError::InvalidChain(error)) => Outcome::Path(error.kind()),
        Err(_) => Outcome::Rejected,
    }
}

/// Classifies a verifier result like `X509VerificationError::kind`, from the
/// `rustls::Error` rustls makes of the `rustls-webpki` error.
#[expect(
    deprecated,
    reason = "rustls still returns UnsupportedSignatureAlgorithm for some keys"
)]
fn rustls_outcome(result: std::result::Result<(), rustls::Error>) -> Outcome {
    use rustls::CertificateError as C;
    use X509VerificationErrorKind as K;

    let error = match result {
        Ok(()) => return Outcome::Accepted,
        Err(rustls::Error::InvalidCertificate(error)) => error,
        Err(other) => panic!("not a certificate rejection: {other:?}"),
    };
    Outcome::Path(match error {
        C::Expired | C::ExpiredContext { .. } => K::Expired,
        C::NotValidYet | C::NotValidYetContext { .. } => K::NotYetValid,
        C::UnknownIssuer => K::UnknownIssuer,
        C::BadSignature => K::InvalidSignature,
        C::UnsupportedSignatureAlgorithm
        | C::UnsupportedSignatureAlgorithmContext { .. }
        | C::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
            K::UnsupportedSignatureAlgorithm
        }
        C::InvalidPurpose | C::InvalidPurposeContext { .. } => K::KeyPurposeNotAllowed,
        C::Other(other) => {
            if other.0.downcast_ref::<Error>().is_some() {
                return Outcome::Rejected;
            }
            match other.0.downcast_ref::<webpki::Error>() {
                Some(webpki::Error::EndEntityUsedAsCa) => K::IssuerNotCa,
                Some(
                    webpki::Error::NameConstraintViolation | webpki::Error::UnsupportedNameType,
                ) => K::NameConstraintViolated,
                Some(
                    webpki::Error::PathLenConstraintViolated
                    | webpki::Error::MaximumPathDepthExceeded,
                ) => K::PathTooLong,
                Some(webpki::Error::UnsupportedCriticalExtension) => {
                    K::UnsupportedCriticalExtension
                }
                _ => K::Other,
            }
        }
        _ => K::Other,
    })
}

/// A named fixture, so a disagreement names the chain.
macro_rules! named {
    ($name:literal) => {
        ($name, fixture!($name))
    };
}

type Named = (&'static str, CertificateDer<'static>);

fn spiffe_verifies(
    role: Role,
    anchors: &[CertificateDer<'static>],
    chain: &[CertificateDer<'static>],
) -> Outcome {
    let purpose = match role {
        Role::Server => X509KeyPurpose::ServerAuth,
        Role::Client => X509KeyPurpose::ClientAuth,
    };
    let authorities: Vec<&[u8]> = anchors.iter().map(AsRef::as_ref).collect();
    let mut bundles = spiffe::X509BundleSet::new();
    bundles.add_bundle(
        spiffe::X509Bundle::from_x509_authorities("example.org".try_into().unwrap(), &authorities)
            .unwrap(),
    );
    let provider = crate::crypto::test_provider();
    let time = std::time::UNIX_EPOCH + Duration::from_secs(now().as_secs());
    let options = X509VerifyOptions::new(provider.signature_verification_algorithms.all)
        .time(time)
        .key_purpose(purpose);
    spiffe_outcome(verify_chain(chain, &bundles, &options).map(drop))
}

fn rustls_verifies(
    role: Role,
    anchors: &[CertificateDer<'static>],
    chain: &[CertificateDer<'static>],
) -> Outcome {
    let (leaf, intermediates) = chain.split_first().unwrap();
    let material = material(anchors, "example.org");
    let policy = TrustDomainPolicy::any_in_bundle_set();
    rustls_outcome(match role {
        Role::Server => {
            SpiffeServerCertVerifier::for_test(material, crate::authorizer::any(), policy)
                .verify_server_cert(
                    leaf,
                    intermediates,
                    &ServerName::try_from("localhost").unwrap(),
                    &[],
                    now(),
                )
                .map(drop)
        }
        Role::Client => {
            SpiffeClientCertVerifier::for_test(material, crate::authorizer::any(), policy)
                .verify_client_cert(leaf, intermediates, now())
                .map(drop)
        }
    })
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
    chains.push(self_issued_chain());
    chains
}

/// Two intermediates below `root`, the first self-issued.
fn self_issued_chain() -> Vec<Named> {
    vec![
        named!("leaf-below-self-issued"),
        named!("issuer-self-issued"),
        named!("issuer-good"),
    ]
}

/// Bundles that differ in which authorities may anchor a path. Every `root-*`
/// variant here has the subject of `root` and, except for `root-rekeyed`, its key.
fn anchor_sets() -> Vec<Vec<Named>> {
    let mut sets: Vec<Vec<Named>> = [
        named!("root-expired"),
        named!("root-not-yet-valid"),
        named!("root-not-ca"),
        named!("root-no-basic-constraints"),
        named!("root-malformed-basic-constraints"),
        named!("root-ber-ca"),
        named!("root-v1"),
        named!("root-v2"),
        named!("root-empty-ku"),
        named!("root-nonminimal-ku"),
        named!("root-pathlen"),
        named!("root-pathlen0"),
        named!("root-pathlen2"),
        named!("root-pathlen-unreadable"),
        named!("root-rekeyed"),
        named!("root-digital-signature"),
        named!("root-missing-ku"),
        named!("issuer-good"),
        named!("issuer-digital-signature"),
        named!("issuer-crl-sign"),
    ]
    .into_iter()
    .map(|anchor| vec![anchor])
    .collect();
    sets.push(vec![named!("root-expired"), named!("root")]);
    sets.push(vec![named!("root"), named!("root-not-ca")]);
    sets.push(vec![named!("root-pathlen0"), named!("root")]);
    sets.push(vec![named!("root-expired"), named!("root-pathlen0")]);
    sets.push(vec![named!("root-pathlen0"), named!("root-rekeyed")]);
    sets
}

/// Leaves whose defect the verifiers leave to path validation, so its error
/// is rustls's, while `verify_chain` rejects them in its leaf profile check. A
/// malformed `BasicConstraints` keeps the rustls error (see
/// `leaf_constraint_check`); only acceptance is compared for these.
const PATH_REPORTED_LEAVES: [&str; 1] = ["leaf-malformed-basic-constraints"];

/// Asserts agreement on every chain under `anchors`, and returns how many
/// verifications accepted and rejected.
fn assert_agreement(anchors: &[Named], chains: Vec<Vec<Named>>) -> (usize, usize) {
    let anchor_names: Vec<&str> = anchors.iter().map(|(name, _)| *name).collect();
    let anchors: Vec<CertificateDer<'static>> =
        anchors.iter().map(|(_, der)| der.clone()).collect();
    // A bundle with no authority that can ever anchor a path is left out of
    // the TLS material, so the verifiers reject with `NoBundle` before path
    // validation, while verify_chain validates against no anchors. Both reject;
    // only acceptance is compared.
    let usable_bundle = crate::material::roots_from_certs(
        &"example.org".try_into().unwrap(),
        &anchors,
        &mut crate::material::Diagnostics::default(),
    )
    .is_some();
    let (mut accepted, mut rejected) = (0, 0);
    for chain in chains {
        let names: Vec<&str> = chain.iter().map(|(name, _)| *name).collect();
        let ders: Vec<CertificateDer<'static>> = chain.into_iter().map(|(_, der)| der).collect();
        for role in ROLES {
            let verifier = rustls_verifies(role, &anchors, &ders);
            let spiffe = spiffe_verifies(role, &anchors, &ders);
            let path_reported = names
                .first()
                .is_some_and(|leaf| PATH_REPORTED_LEAVES.contains(leaf));
            if usable_bundle && !path_reported {
                assert_eq!(spiffe, verifier, "{role:?} {anchor_names:?} {names:?}");
            } else {
                assert_eq!(
                    spiffe == Outcome::Accepted,
                    verifier == Outcome::Accepted,
                    "{role:?} {anchor_names:?} {names:?}: verify_chain {spiffe:?}, the verifier {verifier:?}"
                );
            }
            if verifier == Outcome::Accepted {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    (accepted, rejected)
}

#[test]
fn verify_chain_agrees_with_the_verifiers() {
    let (accepted, rejected) = assert_agreement(&[named!("root")], chains());
    // Both outcomes are exercised.
    assert!(
        accepted > 20 && rejected > 20,
        "{accepted} accepted, {rejected} rejected"
    );
}

#[test]
fn verify_chain_agrees_with_the_verifiers_on_bundle_authorities() {
    let chains = || {
        vec![
            vec![named!("leaf"), named!("issuer-good")],
            vec![named!("leaf"), named!("issuer-missing")],
            vec![named!("leaf"), named!("issuer-digital-signature")],
            vec![named!("leaf")],
            vec![named!("leaf-direct")],
            vec![
                named!("leaf"),
                named!("issuer-cross-good"),
                named!("upper-good"),
            ],
            self_issued_chain(),
        ]
    };
    let (mut accepted, mut rejected) = (0, 0);
    for anchors in anchor_sets() {
        let (a, r) = assert_agreement(&anchors, chains());
        accepted += a;
        rejected += r;
    }
    assert!(
        accepted > 10 && rejected > 10,
        "{accepted} accepted, {rejected} rejected"
    );
}

#[test]
fn peer_chain_errors_match_rustls() {
    // The helper that verifies peer chains must report what rustls's chain
    // verification reports for the same anchors, in each role: the server's
    // with rustls's chain-only helper, the client's with rustls's client
    // verifier. rustls applies neither an anchor's path length nor the
    // intermediate KeyUsage rule, so the anchors have no path length and the
    // intermediates pass the rule.
    let provider = crate::crypto::test_provider();
    let algorithms = provider.signature_verification_algorithms.all;
    let mut chains: Vec<Vec<Named>> = chains()
        .into_iter()
        .filter(|chain| {
            chain
                .iter()
                .skip(1)
                .all(|(_, der)| issuer_allows_certificate_signing(der))
        })
        .collect();
    assert!(chains.len() > 30, "{} chains", chains.len());
    chains.push(vec![("truncated", CertificateDer::from(vec![0x30, 0x00]))]);
    for anchors in [
        vec![fixture!("root")],
        vec![fixture!("root"), fixture!("root-b")],
    ] {
        let roots = crate::material::roots_from_certs(
            &"example.org".try_into().unwrap(),
            &anchors,
            &mut crate::material::Diagnostics::default(),
        )
        .unwrap();
        let verifier = build_client_verifier(Arc::clone(roots.all()), &provider).unwrap();
        for chain in &chains {
            let names: Vec<&str> = chain.iter().map(|(name, _)| *name).collect();
            let ders: Vec<CertificateDer<'static>> =
                chain.iter().map(|(_, der)| der.clone()).collect();
            let (leaf, intermediates) = ders.split_first().unwrap();
            let helper = |usage| {
                chain::verify_peer_cert_chain(
                    roots.anchors(),
                    algorithms,
                    leaf,
                    intermediates,
                    now(),
                    usage,
                )
            };
            let server = rustls::server::ParsedCertificate::try_from(leaf).and_then(|cert| {
                rustls::client::verify_server_cert_signed_by_trust_anchor(
                    &cert,
                    roots.all(),
                    intermediates,
                    now(),
                    algorithms,
                )
            });
            let client = verifier
                .verify_client_cert(leaf, intermediates, now())
                .map(drop);
            // `OtherError` never compares equal, so compare the debug output.
            assert_eq!(
                format!("{:?}", helper(webpki::KeyUsage::server_auth())),
                format!("{server:?}"),
                "server {names:?}"
            );
            assert_eq!(
                format!("{:?}", helper(webpki::KeyUsage::client_auth())),
                format!("{client:?}"),
                "client {names:?}"
            );
        }
    }
}
