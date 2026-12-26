#![no_main]
#![expect(
    clippy::expect_used,
    clippy::panic_in_result_fn,
    reason = "fuzz target"
)]

//! Offline JWT-SVID verification with a verifier that accepts every signature,
//! so the fuzzer gets past the check it can't forge.
//!
//! The input is a header, claims and a JWK, one per line. A missing or empty line
//! is replaced by a valid default. The checks on an accepted token restate the
//! validation policy documented on `JwtSvid::parse_and_validate_with_verifier`.
//!
//! Only accepted tokens are kept in the corpus. The others, mostly broken JSON,
//! would crowd them out.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use libfuzzer_sys::{fuzz_target, Corpus};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::Value;
use spiffe::bundle::jwt::JwtAuthority;
use spiffe::fuzzing::verified_jwt_svid;
use spiffe::svid::jwt::{JwtAlg, JwtSignatureError, JwtSignatureVerifier};
use spiffe::{BundleSource, JwtBundle, JwtSvid, JwtSvidError, TrustDomain};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
// The fuzz crate's dependencies are shared by every target.
use webpki as _;

const DEFAULT_HEADER: &[u8] = br#"{"alg":"ES256","kid":"key-1","typ":"JWT"}"#;
const DEFAULT_CLAIMS: &[u8] =
    br#"{"sub":"spiffe://example.org/workload","aud":["reports"],"exp":253402300799}"#;
const DEFAULT_JWK: &[u8] = br#"{"kty":"EC","kid":"key-1","crv":"P-256","x":"ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k","y":"tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM"}"#;

const TRUST_DOMAIN: &str = "example.org";
/// The audiences of the conformance vectors and of `authority-policy.json`.
const AUDIENCES: [&str; 2] = ["reports", "receiver"];
/// 2030-01-01T00:00:00Z.
const NOW_SECS: u32 = 1_893_456_000;

const ALGORITHMS: [(&str, JwtAlg); 8] = [
    ("RS256", JwtAlg::RS256),
    ("RS384", JwtAlg::RS384),
    ("RS512", JwtAlg::RS512),
    ("ES256", JwtAlg::ES256),
    ("ES384", JwtAlg::ES384),
    ("PS256", JwtAlg::PS256),
    ("PS384", JwtAlg::PS384),
    ("PS512", JwtAlg::PS512),
];

/// Returns the same bundle for every trust domain, so only the library's own
/// check rejects a `sub` from another one.
struct OneBundle(Arc<JwtBundle>);

impl BundleSource for OneBundle {
    type Item = JwtBundle;
    type Error = Infallible;

    fn bundle_for_trust_domain(
        &self,
        _trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<JwtBundle>>, Infallible> {
        Ok(Some(Arc::clone(&self.0)))
    }
}

#[derive(Clone, Copy)]
enum Verdict {
    Accept,
    InvalidSignature,
    UnsupportedAlgorithm,
    InvalidKey,
}

/// Returns a fixed verdict, after checking that it was given what the
/// `JwtSignatureVerifier` documentation promises.
struct FixedVerifier<'a> {
    verdict: Verdict,
    authority: &'a JwtAuthority,
    signed: &'a str,
    signature: &'a [u8],
    /// The algorithm it was called with.
    called: Cell<Option<JwtAlg>>,
}

impl JwtSignatureVerifier for FixedVerifier<'_> {
    fn verify_signature(
        &self,
        algorithm: JwtAlg,
        authority: &JwtAuthority,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError> {
        assert_eq!(authority, self.authority);
        assert_eq!(signed_bytes, self.signed.as_bytes());
        assert_eq!(signature, self.signature);
        self.called.set(Some(algorithm));
        match self.verdict {
            Verdict::Accept => Ok(()),
            Verdict::InvalidSignature => Err(JwtSignatureError::invalid_signature("fuzz")),
            Verdict::UnsupportedAlgorithm => Err(JwtSignatureError::unsupported_algorithm("fuzz")),
            Verdict::InvalidKey => Err(JwtSignatureError::invalid_key("fuzz")),
        }
    }
}

/// The members of a JSON object, repeated ones included. The values stay raw,
/// because `Value` can't hold every value that a claim the library ignores may have.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = Members;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

impl Members {
    fn all(&self, name: &'static str) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(move |(member, _)| member == name)
            .map(|(_, value)| value.get())
    }

    /// The value of a member that must not be repeated.
    fn optional(&self, name: &'static str) -> Option<&str> {
        let values: Vec<&str> = self.all(name).collect();
        assert!(values.len() <= 1, "repeated {name}");
        values.first().copied()
    }

    fn required(&self, name: &'static str) -> &str {
        self.optional(name).expect("a required member is present")
    }
}

fn string(json: &str) -> String {
    serde_json::from_str(json).expect("the member is a string")
}

fn member<'a>(jwk: &'a Value, name: &str) -> Option<&'a str> {
    jwk.get(name).and_then(Value::as_str)
}

fn decoded_member(jwk: &Value, name: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(member(jwk, name)?).ok()
}

/// The signature length that fits the key.
fn signature_length(jwk: &Value) -> usize {
    match (member(jwk, "kty"), member(jwk, "crv")) {
        (Some("RSA"), _) => decoded_member(jwk, "n").map_or(0, |n| n.len()),
        (_, Some("P-384")) => 96,
        _ => 64,
    }
}

/// Checks the header and returns its `alg` and `kid`.
fn check_header(json: &[u8]) -> (String, String) {
    let header: Members = serde_json::from_slice(json).expect("the header is a JSON object");
    assert!(header
        .0
        .iter()
        .all(|(name, _)| matches!(name.as_str(), "alg" | "kid" | "typ")));
    if let Some(typ) = header.optional("typ") {
        assert!(matches!(string(typ).as_str(), "JWT" | "JOSE"));
    }
    (
        string(header.required("alg")),
        string(header.required("kid")),
    )
}

/// Whether a JSON value is an `nbf` in the documented range and precision, and not
/// after `NOW_SECS`. Decides on the decimal digits, without rounding.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`power` is 0 to 20 where it is cast"
)]
const fn nbf_allows_now(json: &str) -> bool {
    const MIN_NANOS: i128 = -377_705_116_800_000_000_000;
    const NOW_NANOS: i128 = NOW_SECS as i128 * 1_000_000_000;

    let (negative, number) = match json.as_bytes() {
        [b'-', number @ ..] => (true, number),
        number => (false, number),
    };

    // The power of ten, in nanoseconds, of the first digit.
    let mut power: i64 = 8;
    let mut in_integer = true;
    let mut rest = number;
    while let [byte, tail @ ..] = rest {
        match byte {
            b'0'..=b'9' if in_integer => power += 1,
            b'0'..=b'9' => {}
            b'.' => in_integer = false,
            b'e' | b'E' => {
                let Some(exponent) = parse_exponent(tail) else {
                    return false;
                };
                power += exponent;
                break;
            }
            _ => return false,
        }
        rest = tail;
    }

    let mut nanos: i128 = 0;
    let mut rest = number;
    while let [byte, tail @ ..] = rest {
        match byte {
            b'0' => power -= 1,
            b'1'..=b'9' => {
                // Below a nanosecond, or beyond the range: 10^21 ns is over 31,000 years.
                if power < 0 || power > 20 {
                    return false;
                }
                nanos += (*byte - b'0') as i128 * 10i128.pow(power as u32);
                power -= 1;
            }
            b'.' => {}
            _ => break,
        }
        rest = tail;
    }
    if negative {
        nanos = -nanos;
    }
    MIN_NANOS <= nanos && nanos <= NOW_NANOS
}

/// The exponent of a JSON number, or `None` outside the signed 32-bit range.
const fn parse_exponent(text: &[u8]) -> Option<i64> {
    let (negative, mut digits) = match text {
        [b'-', digits @ ..] => (true, digits),
        [b'+', digits @ ..] | digits => (false, digits),
    };
    let mut exponent: i64 = 0;
    while let [digit, tail @ ..] = digits {
        exponent = exponent
            .saturating_mul(10)
            .saturating_add((*digit - b'0') as i64);
        digits = tail;
    }
    if negative {
        exponent = -exponent;
    }
    if i32::MIN as i64 <= exponent && exponent <= i32::MAX as i64 {
        Some(exponent)
    } else {
        None
    }
}

// Tests of `nbf_allows_now`. The compiler evaluates them, so `make fuzz-check` fails
// if one does.
const _: () = {
    // NOW, and one nanosecond before and after it.
    assert!(nbf_allows_now("1893456000"));
    assert!(nbf_allows_now("1893456000.0"));
    assert!(nbf_allows_now("1893456000.000000000"));
    assert!(nbf_allows_now("1893455999.999999999"));
    assert!(!nbf_allows_now("1893456000.000000001"));
    assert!(!nbf_allows_now("1893456001"));

    // Precision below a nanosecond, zero and nonzero.
    assert!(nbf_allows_now("1700000000.0000000000"));
    assert!(!nbf_allows_now("1700000000.0000000001"));
    assert!(!nbf_allows_now("1893455999.9999999999"));
    assert!(nbf_allows_now("1e-9"));
    assert!(!nbf_allows_now("1e-10"));

    // Exponents.
    assert!(nbf_allows_now("1.893456e9"));
    assert!(nbf_allows_now("1.893456E+9"));
    assert!(nbf_allows_now("18934560000e-1"));
    assert!(nbf_allows_now("1893456000000000000e-9"));
    assert!(nbf_allows_now("0.000001893456e15"));
    assert!(!nbf_allows_now("1.893456000000000001e9"));
    assert!(!nbf_allows_now("1.893456e10"));
    assert!(!nbf_allows_now("1893456000000000001e-9"));
    assert!(nbf_allows_now("0e2147483647"));
    assert!(!nbf_allows_now("0e2147483648"));
    assert!(nbf_allows_now("0e-2147483648"));
    assert!(!nbf_allows_now("0e-2147483649"));
    assert!(!nbf_allows_now("0e99999999999999999999"));

    // Zero, negative values and the lower bound.
    assert!(nbf_allows_now("0"));
    assert!(nbf_allows_now("-0.0"));
    assert!(nbf_allows_now("-1893456001"));
    assert!(nbf_allows_now("-0.000000001"));
    assert!(!nbf_allows_now("-0.0000000001"));
    assert!(nbf_allows_now("-377705116800"));
    assert!(nbf_allows_now("-3.777051168e11"));
    assert!(nbf_allows_now("-377705116799.999999999"));
    assert!(!nbf_allows_now("-377705116800.000000001"));
    assert!(!nbf_allows_now("-1e12"));

    // The upper bound of the range is after NOW, as is a value too large to add up.
    assert!(!nbf_allows_now("253402300799.999999999"));
    assert!(!nbf_allows_now("1e2147483647"));

    // Not numbers.
    assert!(!nbf_allows_now("null"));
    assert!(!nbf_allows_now("true"));
    assert!(!nbf_allows_now("\"1893456000\""));
    assert!(!nbf_allows_now("[0]"));
};

fn check_claims(json: &[u8], svid: &JwtSvid) {
    let json = std::str::from_utf8(json).expect("the claims are UTF-8");
    let claims: Members = serde_json::from_str(json).expect("the claims are a JSON object");

    let sub = string(claims.required("sub"));
    let (scheme, id) = sub.split_once("://").expect("`sub` is a URI");
    let (trust_domain, path) = id.split_at(id.find('/').unwrap_or(id.len()));
    assert!(scheme.eq_ignore_ascii_case("spiffe"));
    assert!(trust_domain.eq_ignore_ascii_case(TRUST_DOMAIN));
    assert_eq!(svid.spiffe_id().trust_domain().as_str(), TRUST_DOMAIN);
    assert_eq!(svid.spiffe_id().path(), path);

    let exp: i64 = claims
        .required("exp")
        .parse()
        .expect("`exp` is an integer number of seconds");
    assert!(i64::from(NOW_SECS) < exp, "expired");

    // No promise about a repeated `aud` or `nbf`, so the rule holds for each one.
    assert!(claims.all("aud").next().is_some());
    for aud in claims.all("aud") {
        let aud: Value = serde_json::from_str(aud).expect("`aud` is JSON");
        let expected = |value: &Value| value.as_str().is_some_and(|aud| AUDIENCES.contains(&aud));
        assert!(
            expected(&aud) || aud.as_array().is_some_and(|all| all.iter().any(expected)),
            "unexpected audience"
        );
    }
    for nbf in claims.all("nbf") {
        assert!(nbf_allows_now(nbf), "`nbf` is invalid or after NOW");
    }
    // `iss` isn't validated, but it must not be repeated.
    let _: Option<&str> = claims.optional("iss");
}

fn check_key(jwk: &Value, alg: &str, kid: &str) {
    assert_eq!(member(jwk, "kid"), Some(kid));
    if jwk.get("alg").is_some() {
        assert_eq!(member(jwk, "alg"), Some(alg));
    }
    if jwk.get("use").is_some() {
        assert!(matches!(member(jwk, "use"), Some("sig" | "jwt-svid")));
    }
    if let Some(operations) = jwk.get("key_ops") {
        let operations: Vec<&str> = operations
            .as_array()
            .expect("`key_ops` is an array")
            .iter()
            .map(|operation| operation.as_str().expect("`key_ops` holds strings"))
            .collect();
        let distinct: BTreeSet<&str> = operations.iter().copied().collect();
        assert_eq!(distinct.len(), operations.len());
        assert!(distinct.contains("verify"));
        if jwk.get("use").is_some() {
            for forbidden in [
                "encrypt",
                "decrypt",
                "wrapKey",
                "unwrapKey",
                "deriveKey",
                "deriveBits",
            ] {
                assert!(!distinct.contains(forbidden));
            }
        }
    }

    let (curve, width) = match alg {
        "ES256" => ("P-256", 32),
        "ES384" => ("P-384", 48),
        _ => {
            check_rsa_key(jwk);
            return;
        }
    };
    assert_eq!(member(jwk, "kty"), Some("EC"));
    assert_eq!(member(jwk, "crv"), Some(curve));
    for name in ["x", "y"] {
        assert_eq!(decoded_member(jwk, name).map(|c| c.len()), Some(width));
    }
}

fn check_rsa_key(jwk: &Value) {
    assert_eq!(member(jwk, "kty"), Some("RSA"));

    let modulus = decoded_member(jwk, "n").expect("`n` is base64url");
    let first = modulus.first().expect("`n` is not empty");
    let last = modulus.last().expect("`n` is not empty");
    assert_ne!(*first, 0);
    assert_eq!(last % 2, 1);
    // 2048 bits, up to the 8192 bits that a signature can have.
    assert!((256..=1024).contains(&modulus.len()));
    assert!(modulus.len() > 256 || *first >= 0x80);

    let exponent = decoded_member(jwk, "e").expect("`e` is base64url");
    assert_ne!(exponent.first(), Some(&0));
    assert!(exponent.len() <= 5);
    let exponent = exponent
        .iter()
        .fold(0, |value: u64, byte| (value << 8) | u64::from(*byte));
    assert_eq!(exponent % 2, 1);
    assert!((3..1 << 33).contains(&exponent));
}

fuzz_target!(|data: &[u8]| -> Corpus {
    let mut lines = data.splitn(3, |byte| *byte == b'\n');
    let mut part = |default| lines.next().filter(|l| !l.is_empty()).unwrap_or(default);
    let header = part(DEFAULT_HEADER);
    let claims = part(DEFAULT_CLAIMS);
    let jwk = part(DEFAULT_JWK);

    let Ok(authority) = JwtAuthority::from_jwk_json(jwk) else {
        return Corpus::Reject;
    };
    let jwk: Value = serde_json::from_slice(jwk).expect("an authority is JSON");
    let trust_domain = TrustDomain::new(TRUST_DOMAIN).expect("fixed trust domain is valid");
    let mut bundle = JwtBundle::new(trust_domain);
    bundle.add_jwt_authority(authority.clone());
    let bundles = OneBundle(Arc::new(bundle));

    let signed = format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(header),
        Base64UrlUnpadded::encode_string(claims)
    );
    // Returns the result, and the algorithm if the verifier was called.
    let validate = |verdict, signature: &[u8]| -> (Result<JwtSvid, JwtSvidError>, Option<JwtAlg>) {
        let verifier = FixedVerifier {
            verdict,
            authority: &authority,
            signed: &signed,
            signature,
            called: Cell::new(None),
        };
        let token = format!("{signed}.{}", Base64UrlUnpadded::encode_string(signature));
        let now = UNIX_EPOCH + Duration::from_secs(NOW_SECS.into());
        let result = verified_jwt_svid(&token, &bundles, &AUDIENCES, &verifier, now);
        (result, verifier.called.get())
    };

    let signature = vec![1; signature_length(&jwk)];
    let (result, called) = validate(Verdict::Accept, &signature);
    let (again, called_again) = validate(Verdict::Accept, &signature);
    assert_eq!(called, called_again);
    assert_eq!(
        result.as_ref().map_err(ToString::to_string),
        again.as_ref().map_err(ToString::to_string)
    );

    if called.is_some() {
        let verdict = match data.len() % 3 {
            0 => Verdict::InvalidSignature,
            1 => Verdict::UnsupportedAlgorithm,
            _ => Verdict::InvalidKey,
        };
        let (rejected, _) = validate(verdict, &signature);
        assert!(rejected.is_err(), "accepted a rejected signature");
    }

    let Ok(svid) = result else {
        return Corpus::Reject;
    };
    let called = called.expect("no token is accepted without a signature check");
    let (alg, kid) = check_header(header);
    assert!(ALGORITHMS.contains(&(alg.as_str(), called)));
    assert_eq!(svid.key_id(), kid);
    check_claims(claims, &svid);
    check_key(&jwk, &alg, &kid);

    let short = signature.split_last().map_or(&[][..], |(_, short)| short);
    let (truncated, called) = validate(Verdict::Accept, short);
    assert!(truncated.is_err() && called.is_none());
    Corpus::Keep
});
