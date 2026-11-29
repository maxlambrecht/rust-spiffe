//! No Workload API message may print a private key or a JWT-SVID token through `Debug`.
//!
//! `xtask/src/proto_inventory.rs` lists every message that holds such a value, directly or
//! nested. Cover each Workload API message on that list here.

use super::pb::workload::{
    Jwtsvid, JwtsvidResponse, ValidateJwtsvidRequest, X509svid, X509svidResponse,
};
use std::collections::HashMap;
use std::fmt::Debug;

// The two secrets of a pair have one length and differ at every byte.
const KEY_PAIRS: [[&[u8]; 2]; 2] = [
    [b"ABCDEFGHIJKL", b"012345678901"],
    // Not UTF-8, for formatters that treat text and binary keys differently.
    [
        b"\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b",
        b"\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff\xc0\xc1\xf5\xf6",
    ],
];
// Shaped like compact JWTs.
const TOKENS: [&str; 2] = ["eyJhbGci.eyJzdWIi.c2lnbmF0", "0123.456789012.34567890123"];

/// Formats the message built around each of two secrets, in both `Debug` styles. The output
/// must not change with the secret, which rules out printing it whole, in part or encoded.
/// `placeholder` appears once per secret, and `visible` proves that the message was
/// formatted.
fn assert_redacted<S: Copy + AsRef<[u8]>, T: Debug>(
    build: impl Fn(S) -> T,
    secrets: [S; 2],
    placeholder: &str,
    count: usize,
    visible: &[&str],
) {
    let [left, right] = secrets.map(|secret| secret.as_ref().to_vec());
    assert!(
        left.len() == right.len() && left.iter().zip(&right).all(|(a, b)| a != b),
        "fixtures must have one length and differ at every byte"
    );
    let placeholder = format!("{placeholder}{{len:{}", left.len());
    let [first, second] = secrets.map(build);
    for [output, other] in [
        [format!("{first:?}"), format!("{second:?}")],
        [format!("{first:#?}"), format!("{second:#?}")],
    ] {
        // Don't print the outputs: they differ only if one discloses its secret.
        assert!(output == other, "Debug output depends on the secret");
        let compact: String = output.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(compact.matches(&placeholder).count(), count, "{output}");
        for text in visible {
            assert!(output.contains(text), "missing {text}: {output}");
        }
    }
}

fn x509_svid(key: &[u8]) -> X509svid {
    X509svid {
        spiffe_id: "spiffe://td/x509".into(),
        x509_svid: "public-chain".into(),
        x509_svid_key: key.to_vec().into(),
        bundle: "public-bundle".into(),
        hint: "public-hint".into(),
    }
}

fn jwt_svid(token: &str) -> Jwtsvid {
    Jwtsvid {
        spiffe_id: "spiffe://td/jwt".into(),
        svid: token.into(),
        hint: "public-hint".into(),
    }
}

#[test]
fn x509_svid_messages_redact_the_private_key() {
    let visible = [
        "spiffe://td/x509",
        "public-chain",
        "public-bundle",
        "public-hint",
    ];
    for keys in KEY_PAIRS {
        assert_redacted(x509_svid, keys, "PrivateKey", 1, &visible);
        let response = |key: &'static [u8]| X509svidResponse {
            svids: vec![x509_svid(key), x509_svid(key)],
            crl: vec!["public-crl".into()],
            federated_bundles: HashMap::from([("spiffe://other".into(), "public-bundle".into())]),
        };
        assert_redacted(
            response,
            keys,
            "PrivateKey",
            2,
            &["public-crl", "spiffe://other"],
        );
    }
}

#[test]
fn jwt_svid_messages_redact_the_token() {
    let visible = ["spiffe://td/jwt", "public-hint"];
    assert_redacted(jwt_svid, TOKENS, "Token", 1, &visible);
    let response = |token: &'static str| JwtsvidResponse {
        svids: vec![jwt_svid(token), jwt_svid(token)],
    };
    assert_redacted(response, TOKENS, "Token", 2, &visible);
    let request = |token: &'static str| ValidateJwtsvidRequest {
        audience: "public-audience".into(),
        svid: token.into(),
    };
    assert_redacted(request, TOKENS, "Token", 1, &["public-audience"]);
}
