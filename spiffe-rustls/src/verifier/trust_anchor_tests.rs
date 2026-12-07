//! Bundle authorities as trust anchors: validity, `BasicConstraints` and `KeyUsage`.
//!
//! Every `root-*` variant has the subject and key of `root`, so the issuer
//! fixtures and `leaf-direct` chain to any of them. Only `root-missing-ku` may
//! anchor a path.

use super::*;

fn ineligible_anchors() -> [(&'static str, CertificateDer<'static>); 11] {
    [
        ("root-expired", fixture!("root-expired")),
        ("root-not-yet-valid", fixture!("root-not-yet-valid")),
        ("root-not-ca", fixture!("root-not-ca")),
        (
            "root-no-basic-constraints",
            fixture!("root-no-basic-constraints"),
        ),
        (
            "root-malformed-basic-constraints",
            fixture!("root-malformed-basic-constraints"),
        ),
        ("root-digital-signature", fixture!("root-digital-signature")),
        ("root-ber-ca", fixture!("root-ber-ca")),
        ("root-v2", fixture!("root-v2")),
        ("root-empty-ku", fixture!("root-empty-ku")),
        ("root-nonminimal-ku", fixture!("root-nonminimal-ku")),
        (
            "root-pathlen-unreadable",
            fixture!("root-pathlen-unreadable"),
        ),
    ]
}

#[test]
fn does_not_trust_an_anchor_that_cannot_sign() {
    for (name, anchor) in ineligible_anchors() {
        eprintln!("{name}");
        let anchors = std::slice::from_ref(&anchor);
        assert_path_to(
            &fixture!("leaf"),
            &[fixture!("issuer-good")],
            anchors,
            false,
        );
        assert_path_to(&fixture!("leaf-direct"), &[], anchors, false);
    }
}

#[test]
fn an_anchor_that_cannot_sign_does_not_hide_one_that_can() {
    for (name, anchor) in ineligible_anchors() {
        eprintln!("{name}");
        for anchors in [
            [anchor.clone(), fixture!("root")],
            [fixture!("root"), anchor.clone()],
        ] {
            assert_path_to(
                &fixture!("leaf"),
                &[fixture!("issuer-good")],
                &anchors,
                true,
            );
            assert_path_to(&fixture!("leaf-direct"), &[], &anchors, true);
        }
    }
}

#[test]
fn trusts_an_anchor_without_key_usage() {
    let anchors = [fixture!("root-missing-ku")];
    assert_path_to(
        &fixture!("leaf"),
        &[fixture!("issuer-good")],
        &anchors,
        true,
    );
    assert_path_to(&fixture!("leaf-direct"), &[], &anchors, true);
}

#[test]
fn trusts_an_anchor_with_a_path_length_constraint() {
    let anchors = [fixture!("root-pathlen")];
    assert_path_to(
        &fixture!("leaf"),
        &[fixture!("issuer-good")],
        &anchors,
        true,
    );
    assert_path_to(&fixture!("leaf-direct"), &[], &anchors, true);
}

/// Asserts the error both roles report when the only paths exceed an anchor's
/// path length: what rustls makes of webpki's own path length error.
#[track_caller]
fn assert_path_too_long(result: &std::result::Result<(), rustls::Error>, context: &str) {
    let Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) = result
    else {
        panic!("{context}: {result:?}");
    };
    assert!(
        matches!(
            other.0.downcast_ref::<webpki::Error>(),
            Some(webpki::Error::PathLenConstraintViolated)
        ),
        "{context}: {other:?}"
    );
}

#[test]
fn applies_the_path_length_constraint_of_an_anchor() {
    // An anchor with pathLenConstraint n anchors paths with at most n
    // intermediates, as in Go's crypto/x509. rustls anchors carry no path length.
    let direct = vec![fixture!("leaf-direct")];
    let one = vec![fixture!("leaf"), fixture!("issuer-good")];
    let two = vec![
        fixture!("leaf"),
        fixture!("issuer-cross-good"),
        fixture!("upper-good"),
    ];
    for (anchor, accepted, rejected) in [
        (fixture!("root-pathlen0"), vec![&direct], vec![&one, &two]),
        (fixture!("root-pathlen"), vec![&direct, &one], vec![&two]),
        (fixture!("root"), vec![&direct, &one, &two], vec![]),
    ] {
        // Without and with an anchor that is not valid at the handshake time,
        // so both the cached verifier and the per-handshake anchor set are used.
        for anchors in [vec![anchor.clone()], vec![fixture!("root-expired"), anchor]] {
            let provider = material(&anchors, "example.org");
            for role in ROLES {
                for chain in &accepted {
                    verify_at(role, &provider, chain, 1_893_456_000)
                        .unwrap_or_else(|e| panic!("{role:?} {}: {e:?}", chain.len()));
                }
                for chain in &rejected {
                    assert_path_too_long(
                        &verify_at(role, &provider, chain, 1_893_456_000),
                        &format!(
                            "{role:?} {} anchors, {} certificates",
                            anchors.len(),
                            chain.len()
                        ),
                    );
                }
            }
        }
    }
}

#[test]
fn counts_a_self_issued_intermediate_against_the_path_length() {
    // As in Go's crypto/x509, and unlike RFC 5280, a self-issued intermediate
    // counts: this path has two intermediates below the anchor.
    let chain = [
        fixture!("leaf-below-self-issued"),
        fixture!("issuer-self-issued"),
        fixture!("issuer-good"),
    ];
    for (anchor, accepted) in [
        (fixture!("root-pathlen2"), true),
        (fixture!("root"), true),
        (fixture!("root-pathlen"), false),
        (fixture!("root-pathlen0"), false),
    ] {
        let provider = material(&[anchor], "example.org");
        for role in ROLES {
            let result = verify_at(role, &provider, &chain, 1_893_456_000);
            if accepted {
                result.unwrap_or_else(|e| panic!("{role:?}: {e:?}"));
            } else {
                // The leaf's issuer name also matches issuer-good, whose key
                // did not sign it. webpki reports that failure, which ranks
                // above the path length.
                assert_eq!(
                    result,
                    Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::BadSignature
                    )),
                    "{role:?}"
                );
            }
        }
    }
}

#[test]
fn a_more_specific_failure_outranks_the_path_length() {
    // root-rekeyed has root's subject and another key, as during a rotation
    // that keeps the subject. The path to root-pathlen0 fails on its path
    // length, the one to root-rekeyed on its signature, and webpki reports the
    // signature failure, which ranks higher, in both roles.
    for anchors in [
        [fixture!("root-pathlen0"), fixture!("root-rekeyed")],
        [fixture!("root-rekeyed"), fixture!("root-pathlen0")],
    ] {
        let provider = material(&anchors, "example.org");
        for role in ROLES {
            assert_eq!(
                verify_at(
                    role,
                    &provider,
                    &[fixture!("leaf"), fixture!("issuer-good")],
                    1_893_456_000
                ),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature
                )),
                "{role:?}"
            );
            verify_at(role, &provider, &[fixture!("leaf-direct")], 1_893_456_000)
                .unwrap_or_else(|e| panic!("{role:?}: {e:?}"));
        }
    }
}

#[test]
fn a_path_length_constraint_does_not_hide_another_anchor() {
    // The path through root-pathlen0 is rejected, and path building goes on to
    // root, which has the same subject and key.
    for anchors in [
        [fixture!("root-pathlen0"), fixture!("root")],
        [fixture!("root"), fixture!("root-pathlen0")],
    ] {
        assert_path_to(
            &fixture!("leaf"),
            &[fixture!("issuer-good")],
            &anchors,
            true,
        );
    }
}

#[test]
fn tls_handshakes_apply_the_path_length_constraint_of_an_anchor() {
    for role in ROLES {
        let (failed_role, err) = handshake_to(
            vec![fixture!("leaf"), fixture!("issuer-good")],
            role,
            &rustls::version::TLS13,
            &[fixture!("root-pathlen0")],
        )
        .expect_err("the anchor's path length must apply");
        assert!(matches!(
            (role, failed_role),
            (Role::Server, Role::Server) | (Role::Client, Role::Client)
        ));
        assert_path_too_long(&Err(err), &format!("{role:?}"));
        handshake_to(
            vec![fixture!("leaf-direct")],
            role,
            &rustls::version::TLS13,
            &[fixture!("root-pathlen0")],
        )
        .unwrap();
    }
}

#[test]
fn trusts_a_version_1_anchor_without_basic_constraints() {
    // A version 1 certificate cannot carry extensions. Go's crypto/x509 also
    // accepts one as a root.
    let anchors = [fixture!("root-v1")];
    assert_path_to(
        &fixture!("leaf"),
        &[fixture!("issuer-good")],
        &anchors,
        true,
    );
    assert_path_to(&fixture!("leaf-direct"), &[], &anchors, true);
}

#[test]
fn only_a_version_1_anchor_may_omit_basic_constraints() {
    // rustls cannot use a version 2 certificate as a trust anchor, so the rule
    // does not admit one.
    trust_anchor_constraints(&fixture!("root-v1")).unwrap();
    assert_eq!(
        trust_anchor_constraints(&fixture!("root-v2")).unwrap_err(),
        IneligibleAuthority::NotCa
    );
}

#[test]
fn reports_why_an_authority_cannot_anchor_a_path() {
    // The reason is logged with the trust domain when the material is built.
    for (anchor, reason) in [
        (fixture!("root-not-ca"), IneligibleAuthority::NotCa),
        (
            fixture!("root-no-basic-constraints"),
            IneligibleAuthority::NotCa,
        ),
        (
            fixture!("root-malformed-basic-constraints"),
            IneligibleAuthority::NotCa,
        ),
        (fixture!("root-ber-ca"), IneligibleAuthority::NotCa),
        (
            fixture!("root-digital-signature"),
            IneligibleAuthority::NoKeyCertSign,
        ),
        (
            fixture!("issuer-duplicate"),
            IneligibleAuthority::NoKeyCertSign,
        ),
        // Stricter than Go's crypto/x509, which treats an empty KeyUsage as
        // absent and accepts a non-minimal encoding.
        (
            fixture!("root-empty-ku"),
            IneligibleAuthority::NoKeyCertSign,
        ),
        (
            fixture!("root-nonminimal-ku"),
            IneligibleAuthority::NoKeyCertSign,
        ),
        (
            fixture!("issuer-nonminimal-oid"),
            IneligibleAuthority::Unparsable,
        ),
        // Go reads a pathLenConstraint of 2^32; x509-parser does not.
        (
            fixture!("root-pathlen-unreadable"),
            IneligibleAuthority::UnreadablePathLength,
        ),
    ] {
        assert_eq!(trust_anchor_constraints(&anchor).unwrap_err(), reason);
    }
    assert_eq!(
        IneligibleAuthority::NoKeyCertSign.to_string(),
        "its KeyUsage does not permit certificate signing"
    );
    assert_eq!(
        IneligibleAuthority::UnreadablePathLength.to_string(),
        "its BasicConstraints path length cannot be read"
    );
    for anchor in [fixture!("root-expired"), fixture!("root-missing-ku")] {
        trust_anchor_constraints(&anchor).unwrap();
    }
}

/// A verifier for one role, kept across calls so its caches are reused.
enum Verifier {
    Server(SpiffeServerCertVerifier),
    Client(SpiffeClientCertVerifier),
}

impl Verifier {
    fn new(role: Role, provider: &Arc<dyn MaterialProvider>) -> Self {
        let policy = TrustDomainPolicy::any_in_bundle_set();
        let provider = Arc::clone(provider);
        match role {
            Role::Server => Self::Server(SpiffeServerCertVerifier::for_test(
                provider,
                crate::authorizer::any(),
                policy,
            )),
            Role::Client => Self::Client(SpiffeClientCertVerifier::for_test(
                provider,
                crate::authorizer::any(),
                policy,
            )),
        }
    }

    #[expect(
        clippy::unwrap_in_result,
        reason = "Result carries verifier rejections; invalid fixtures fail the test"
    )]
    fn verify(
        &self,
        chain: &[CertificateDer<'static>],
        unix_seconds: u64,
    ) -> std::result::Result<(), rustls::Error> {
        let (leaf, intermediates) = chain.split_first().unwrap();
        let time = UnixTime::since_unix_epoch(Duration::from_secs(unix_seconds));
        match self {
            Self::Server(verifier) => verifier
                .verify_server_cert(
                    leaf,
                    intermediates,
                    &ServerName::try_from("localhost").unwrap(),
                    &[],
                    time,
                )
                .map(drop),
            Self::Client(verifier) => verifier
                .verify_client_cert(leaf, intermediates, time)
                .map(drop),
        }
    }
}

/// Verifies `chain` with a new verifier for `role`.
fn verify_at(
    role: Role,
    provider: &Arc<dyn MaterialProvider>,
    chain: &[CertificateDer<'static>],
    unix_seconds: u64,
) -> std::result::Result<(), rustls::Error> {
    Verifier::new(role, provider).verify(chain, unix_seconds)
}

#[test]
fn checks_anchor_validity_at_each_handshake() {
    // root-expired is valid until 2029-01-01 00:00:00 UTC, and
    // root-not-yet-valid from 2031-01-01 00:00:00 UTC, both inclusive. The
    // issuer and leaf are valid at all these times.
    let (not_after, not_before) = (1_861_920_000, 1_924_992_000);
    let unknown_issuer = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
    for (anchor, valid, invalid) in [
        (fixture!("root-expired"), not_after, not_after + 1),
        (fixture!("root-not-yet-valid"), not_before, not_before - 1),
    ] {
        let provider = material(&[anchor], "example.org");
        for chain in [
            vec![fixture!("leaf"), fixture!("issuer-good")],
            vec![fixture!("leaf-direct")],
        ] {
            for role in ROLES {
                // One verifier instance, so one snapshot and one cached
                // verifier serve every call: validity must be decided at each
                // handshake, not once when the cached verifier is built.
                let verifier = Verifier::new(role, &provider);
                verifier.verify(&chain, valid).unwrap();
                assert_eq!(
                    verifier.verify(&chain, invalid),
                    Err(unknown_issuer.clone()),
                    "{role:?}"
                );
                verifier.verify(&chain, valid).unwrap();
            }
        }
    }
}

#[test]
fn tls_handshakes_skip_an_expired_anchor() {
    for role in ROLES {
        let (failed_role, err) = handshake_to(
            vec![fixture!("leaf"), fixture!("issuer-good")],
            role,
            &rustls::version::TLS13,
            &[fixture!("root-expired")],
        )
        .expect_err("an expired anchor must not authenticate the peer");
        assert!(matches!(
            (role, failed_role),
            (Role::Server, Role::Server) | (Role::Client, Role::Client)
        ));
        assert_eq!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        );
        handshake_to(
            vec![fixture!("leaf"), fixture!("issuer-good")],
            role,
            &rustls::version::TLS13,
            &[fixture!("root-expired"), fixture!("root")],
        )
        .unwrap();
    }
}

#[test]
fn both_roles_report_the_chains_own_error_when_no_anchor_is_valid() {
    // leaf-expired and root-expired both expired on 2029-01-01. With no
    // authority valid at `now`, each role still reports the chain's own error,
    // as it does when another authority in the bundle is valid.
    let chain = [fixture!("leaf-expired"), fixture!("issuer-good")];
    for anchors in [
        vec![fixture!("root-expired")],
        vec![fixture!("root-expired"), fixture!("root-b")],
    ] {
        let provider = material(&anchors, "example.org");
        let server = verify_at(Role::Server, &provider, &chain, 1_893_456_000).unwrap_err();
        let client = verify_at(Role::Client, &provider, &chain, 1_893_456_000).unwrap_err();
        assert!(
            matches!(
                server,
                rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext { .. })
            ),
            "{server:?}"
        );
        assert_eq!(client, server);
    }
}

#[test]
fn a_bundle_without_an_eligible_authority_is_reported_as_no_bundle() {
    // A bundle whose authorities can never anchor a path is left out of the
    // material, like one whose authorities cannot be parsed. A bundle that
    // still has an eligible authority reports the chain's error instead.
    let chain = [fixture!("leaf"), fixture!("issuer-good")];
    let provider = material(&[fixture!("root-not-ca")], "example.org");
    for role in ROLES {
        let err = verify_at(role, &provider, &chain, 1_893_456_000).unwrap_err();
        let rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) = &err else {
            panic!("{role:?}: {err:?}");
        };
        let error = other.0.downcast_ref::<Error>().unwrap();
        assert!(matches!(error, Error::NoBundle(_)), "{role:?}: {error:?}");
        assert_eq!(
            error.to_string(),
            "x509 source has no bundle with an authority that can anchor a path for trust domain example.org"
        );
    }
    let provider = material(
        &[fixture!("root-not-ca"), fixture!("root-b")],
        "example.org",
    );
    for role in ROLES {
        assert_eq!(
            verify_at(role, &provider, &chain, 1_893_456_000),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            )),
            "{role:?}"
        );
    }
    assert_eq!(
        Error::NoUsableRootStores.to_string(),
        "no trust domain bundle has an authority that can anchor a path"
    );
}

#[test]
fn both_roles_report_the_same_error_for_path_defects_when_no_anchor_is_valid() {
    // A bad leaf signature, or a name excluded by the expired anchor, is found
    // only on a path to an anchor. No anchor is valid at `now`, so no path
    // exists, and both roles report UnknownIssuer, as verify_chain does.
    for (anchor, chain) in [
        (
            fixture!("root-expired"),
            [fixture!("leaf-bad-signature"), fixture!("issuer-good")],
        ),
        (
            fixture!("root-expired-name-constraints"),
            [fixture!("leaf-blocked-name"), fixture!("issuer-good")],
        ),
    ] {
        let provider = material(&[anchor], "example.org");
        for role in ROLES {
            assert_eq!(
                verify_at(role, &provider, &chain, 1_893_456_000),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                )),
                "{role:?}"
            );
        }
    }
}
