//! Signed regressions use the same verification body as the public method, with
//! a private clock seam for boundaries. Public-path cases exercise the real clock.

use super::*;
use crate::bundle::jwt::JwtBundleSet;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use std::time::{Duration, UNIX_EPOCH};

const N: i64 = 2_000_000_000;
const HEADER: &str = r#"{"alg":"ES256","kid":"k1"}"#;

#[cfg(feature = "jwt-source")]
#[path = "source_regression_tests.rs"]
mod source_regressions;

struct Fixture {
    key: PKey<Private>,
    bundles: JwtBundleSet,
}

impl Fixture {
    fn ec(nid: Nid, curve: &str) -> Self {
        let group = EcGroup::from_curve_name(nid).unwrap();
        let key = EcKey::generate(&group).unwrap();
        let mut x = BigNum::new().unwrap();
        let mut y = BigNum::new().unwrap();
        key.public_key()
            .affine_coordinates_gfp(&group, &mut x, &mut y, &mut BigNumContext::new().unwrap())
            .unwrap();
        let width = usize::try_from(group.degree().div_ceil(8)).unwrap();
        let jwk = serde_json::json!({"kid":"k1", "kty":"EC", "crv":curve,
            "x":b64(&padded(&x, width)), "y":b64(&padded(&y, width))});
        Self::new(PKey::from_ec_key(key).unwrap(), &jwk)
    }

    fn es256() -> Self {
        Self::ec(Nid::X9_62_PRIME256V1, "P-256")
    }

    fn rsa() -> Self {
        let key = Rsa::generate(2048).unwrap();
        let jwk = serde_json::json!({"kid":"k1", "kty":"RSA",
            "n":b64(&key.n().to_vec()), "e":b64(&key.e().to_vec())});
        Self::new(PKey::from_rsa(key).unwrap(), &jwk)
    }

    fn new(key: PKey<Private>, jwk: &serde_json::Value) -> Self {
        let authority = JwtAuthority::from_jwk_json(&serde_json::to_vec(jwk).unwrap()).unwrap();
        let mut bundle = JwtBundle::new(TrustDomain::new("example.org").unwrap());
        bundle.add_jwt_authority(authority);
        let mut bundles = JwtBundleSet::default();
        bundles.add_bundle(bundle);
        Self { key, bundles }
    }

    fn sign(&self, alg: JwtAlg, header: &str, payload: &str) -> String {
        let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
        let digest = match alg {
            JwtAlg::ES256 | JwtAlg::RS256 | JwtAlg::PS256 => MessageDigest::sha256(),
            JwtAlg::ES384 | JwtAlg::RS384 | JwtAlg::PS384 => MessageDigest::sha384(),
            JwtAlg::RS512 | JwtAlg::PS512 => MessageDigest::sha512(),
            _ => panic!("unsupported fixture algorithm"),
        };
        let mut signer = Signer::new(digest, &self.key).unwrap();
        let mut verifier = Verifier::new(digest, &self.key).unwrap();
        if matches!(alg, JwtAlg::PS256 | JwtAlg::PS384 | JwtAlg::PS512) {
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            signer.set_rsa_mgf1_md(digest).unwrap();
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
            verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            verifier.set_rsa_mgf1_md(digest).unwrap();
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
        }
        signer.update(input.as_bytes()).unwrap();
        let signature = signer.sign_to_vec().unwrap();
        verifier.update(input.as_bytes()).unwrap();
        assert!(verifier.verify(&signature).unwrap(), "fixture signature");
        let signature = match alg {
            JwtAlg::ES256 | JwtAlg::ES384 => {
                let width = if alg == JwtAlg::ES256 { 32 } else { 48 };
                let sig = EcdsaSig::from_der(&signature).unwrap();
                [padded(sig.r(), width), padded(sig.s(), width)].concat()
            }
            _ => signature,
        };
        format!("{input}.{}", b64(&signature))
    }

    fn token(&self, exp: i64, nbf: Option<&str>) -> String {
        self.sign(JwtAlg::ES256, HEADER, &payload(exp, nbf))
    }

    /// Runs the token through both entry points, the built-in backend and
    /// [`OpenSslVerifier`], and asserts they classify it identically; returns
    /// the built-in path's result.
    fn validate(&self, token: &str, nanos: u32) -> Result<JwtSvid, JwtSvidError> {
        let (builtin, through_verifier) = self.validate_both(token, nanos);
        assert_entry_points_agree(&builtin, &through_verifier);
        builtin
    }

    /// The same token through the built-in backend and `OpenSslVerifier`,
    /// with the same clock reading for both.
    fn validate_both(
        &self,
        token: &str,
        nanos: u32,
    ) -> (Result<JwtSvid, JwtSvidError>, Result<JwtSvid, JwtSvidError>) {
        let seconds = u64::try_from(N).unwrap();
        (
            JwtSvid::parse_and_validate_with_clock(token, &self.bundles, &["audience"], || {
                UNIX_EPOCH + Duration::new(seconds, nanos)
            }),
            JwtSvid::parse_and_validate_verified(
                token,
                &self.bundles,
                &["audience"],
                || UNIX_EPOCH + Duration::new(seconds, nanos),
                Some(&OpenSslVerifier),
            ),
        )
    }
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn padded(value: &openssl::bn::BigNumRef, width: usize) -> Vec<u8> {
    let bytes = value.to_vec();
    let mut padded = vec![0; width - bytes.len()];
    padded.extend(bytes);
    padded
}

fn payload(exp: i64, nbf: Option<&str>) -> String {
    let nbf = nbf.map_or_else(String::new, |v| format!(",\"nbf\":{v}"));
    format!(r#"{{"sub":"spiffe://example.org/service","aud":"audience","exp":{exp}{nbf}}}"#)
}

fn assert_kind(result: Result<JwtSvid, JwtSvidError>, kind: JwtVerificationErrorKind) {
    let error = result.unwrap_err();
    let JwtSvidError::InvalidToken(error) = error else {
        panic!("expected {kind:?}, got {error:?}");
    };
    assert_eq!(error.kind(), kind);
}

/// Asserts the two entry points classified the token identically.
///
/// `Debug` is redacted on both paths: kind only, no backend text.
fn assert_entry_points_agree(
    builtin: &Result<JwtSvid, JwtSvidError>,
    through_verifier: &Result<JwtSvid, JwtSvidError>,
) {
    match (builtin, through_verifier) {
        (Ok(builtin), Ok(verified)) => {
            assert_eq!(builtin.token(), verified.token());
            assert_eq!(builtin.claims(), verified.claims());
        }
        (Err(builtin), Err(verified)) => assert_eq!(
            format!("{builtin:?}"),
            format!("{verified:?}"),
            "entry points disagree"
        ),
        _ => panic!("entry points disagree: {builtin:?} vs {through_verifier:?}"),
    }
}

/// A real verifier implementation, the way an embedder routing signatures
/// through the system OpenSSL module would write one. `Fixture::validate`
/// runs every case through it next to the built-in backend, so the two entry
/// points are exercised against each other.
struct OpenSslVerifier;

impl OpenSslVerifier {
    fn digest(algorithm: JwtAlg) -> MessageDigest {
        match algorithm {
            JwtAlg::ES256 | JwtAlg::RS256 | JwtAlg::PS256 => MessageDigest::sha256(),
            JwtAlg::ES384 | JwtAlg::RS384 | JwtAlg::PS384 => MessageDigest::sha384(),
            // RS512 and PS512 in practice; ES512 never reaches the verifier.
            _ => MessageDigest::sha512(),
        }
    }

    fn component(jwk: &serde_json::Value, field: &str) -> Result<Vec<u8>, JwtSignatureError> {
        let encoded = jwk
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                JwtSignatureError::invalid_key(format!("JWK field {field} is missing"))
            })?;
        Base64UrlUnpadded::decode_vec(encoded).map_err(JwtSignatureError::invalid_key)
    }

    fn verify_ec(
        algorithm: JwtAlg,
        jwk: &serde_json::Value,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError> {
        let (nid, width) = match algorithm {
            JwtAlg::ES256 => (Nid::X9_62_PRIME256V1, 32),
            JwtAlg::ES384 => (Nid::SECP384R1, 48),
            _ => {
                return Err(JwtSignatureError::unsupported_algorithm(
                    "unsupported algorithm",
                ))
            }
        };
        let x = BigNum::from_slice(&Self::component(jwk, "x")?)
            .map_err(JwtSignatureError::invalid_key)?;
        let y = BigNum::from_slice(&Self::component(jwk, "y")?)
            .map_err(JwtSignatureError::invalid_key)?;
        let group = EcGroup::from_curve_name(nid).map_err(JwtSignatureError::invalid_key)?;
        let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)
            .map_err(JwtSignatureError::invalid_key)?;
        let (r, s) = signature.split_at(width);
        let signature = EcdsaSig::from_private_components(
            BigNum::from_slice(r).map_err(JwtSignatureError::invalid_signature)?,
            BigNum::from_slice(s).map_err(JwtSignatureError::invalid_signature)?,
        )
        .map_err(JwtSignatureError::invalid_signature)?;
        let digest = hash(Self::digest(algorithm), signed_bytes)
            .map_err(JwtSignatureError::invalid_signature)?;
        if signature
            .verify(&digest, &key)
            .map_err(JwtSignatureError::invalid_signature)?
        {
            Ok(())
        } else {
            Err(JwtSignatureError::invalid_signature(
                "signature does not verify",
            ))
        }
    }

    fn verify_rsa(
        algorithm: JwtAlg,
        jwk: &serde_json::Value,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError> {
        let digest = Self::digest(algorithm);
        let n = BigNum::from_slice(&Self::component(jwk, "n")?)
            .map_err(JwtSignatureError::invalid_key)?;
        let e = BigNum::from_slice(&Self::component(jwk, "e")?)
            .map_err(JwtSignatureError::invalid_key)?;
        let key = PKey::<Public>::from_rsa(
            Rsa::from_public_components(n, e).map_err(JwtSignatureError::invalid_key)?,
        )
        .map_err(JwtSignatureError::invalid_key)?;
        let mut verifier = Verifier::new(digest, &key).map_err(JwtSignatureError::invalid_key)?;
        if matches!(algorithm, JwtAlg::PS256 | JwtAlg::PS384 | JwtAlg::PS512) {
            verifier
                .set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(JwtSignatureError::invalid_key)?;
            verifier
                .set_rsa_mgf1_md(digest)
                .map_err(JwtSignatureError::invalid_key)?;
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(JwtSignatureError::invalid_key)?;
        }
        verifier
            .update(signed_bytes)
            .map_err(JwtSignatureError::invalid_signature)?;
        if verifier
            .verify(signature)
            .map_err(JwtSignatureError::invalid_signature)?
        {
            Ok(())
        } else {
            Err(JwtSignatureError::invalid_signature(
                "signature does not verify",
            ))
        }
    }
}

impl JwtSignatureVerifier for OpenSslVerifier {
    fn verify_signature(
        &self,
        algorithm: JwtAlg,
        authority: &JwtAuthority,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), JwtSignatureError> {
        let jwk: serde_json::Value =
            serde_json::from_slice(authority.jwk_json()).map_err(JwtSignatureError::invalid_key)?;
        match algorithm {
            JwtAlg::ES256 | JwtAlg::ES384 => {
                Self::verify_ec(algorithm, &jwk, signed_bytes, signature)
            }
            JwtAlg::RS256
            | JwtAlg::RS384
            | JwtAlg::RS512
            | JwtAlg::PS256
            | JwtAlg::PS384
            | JwtAlg::PS512 => Self::verify_rsa(algorithm, &jwk, signed_bytes, signature),
            // ES512 is rejected by the shared policy before the verifier
            // runs; the arm keeps this implementation safe to call directly.
            _ => Err(JwtSignatureError::unsupported_algorithm(
                "ES512 is not supported",
            )),
        }
    }
}

#[test]
fn jwt_signed_audience_and_claims_regression() {
    let fixture = Fixture::es256();
    // Sign raw JSON so duplicate keys and escaped spellings reach both parsers intact.
    let verify = |claims: &str, expected: &[&str]| {
        let payload = format!(r#"{{"sub":"spiffe://example.org/x",{claims}}}"#);
        let token = fixture.sign(JwtAlg::ES256, HEADER, &payload);
        JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, expected, || {
            UNIX_EPOCH + Duration::from_secs(u64::try_from(N).unwrap())
        })
    };
    let verify_aud =
        |aud: &str, expected: &[&str]| verify(&format!(r#""exp":2000000600,{aud}"#), expected);

    let mut audiences = vec!["expected".to_owned()];
    audiences.extend((0..32).map(|index| format!("other{index}")));
    let oversized_aud = format!(r#""aud":{}"#, serde_json::to_string(&audiences).unwrap());

    // Claims parsing rejects absent or unparsable `aud` before the audience
    // check. The backend no longer parses claims at all, so the audience
    // decision is entirely this crate's. `validate_audience` has its own unit
    // tests.
    assert!(matches!(
        verify(r#""exp":2000000600"#, &["expected"]),
        Err(JwtSvidError::InvalidJson(_))
    ));
    for aud in [
        r#""aud":null"#,
        r#""aud":1"#,
        r#""aud":true"#,
        r#""aud":{"expected":1}"#,
        r#""aud":[]"#,
        r#""aud":["other",1]"#,
        r#""aud":["other",null]"#,
        r#""aud":[["expected"]]"#,
        r#""aud":"other","aud":"expected""#,
        r#""aud":"expected","aud":"other""#,
        r#""aud":"other","a\u0075d":"expected""#,
        r#""a\u0075d":"expected","aud":"other""#,
        r#""aud":"other","aud":1"#,
        r#""aud":"expected","aud":null"#,
        r#""AUD":"expected","aud":"other""#,
        r#""aud":"expected\u0000""#,
        r#""aud":"Expected""#,
        &oversized_aud,
    ] {
        assert!(verify_aud(aud, &["expected"]).is_err(), "accepted {aud}");
    }

    for claims in [
        r#""exp":2000000600.5"#,
        r#""exp":"2000000600""#,
        r#""exp":-1"#,
        r#""exp":2000000600,"exp":2000000601"#,
        r#""exp":2000000600,"sub":"spiffe://foreign.org/x""#,
        r#""exp":2000000600,"nbf":2000000001"#,
        r#""exp":2000000600,"nbf":null"#,
    ] {
        let result = verify(&format!(r#""aud":"expected",{claims}"#), &["expected"]);
        assert!(result.is_err(), "accepted {claims}");
    }

    verify_aud(r#""aud":"expected""#, &["expected"]).unwrap();
    verify_aud(r#""aud":["other","expected"]"#, &["expected"]).unwrap();
    // A wrong audience reports `InvalidAudience`, like `validate_jwt_token`,
    // on every verification path: the backend no longer checks the audience.
    assert!(matches!(
        verify_aud(r#""aud":"other""#, &["expected"]),
        Err(JwtSvidError::InvalidAudience { .. })
    ));
    verify_aud(r#""aud":"expected""#, &[]).unwrap_err();
}

// The decoded signature length is checked in shared code before either
// verification path runs, so a decodable signature of the wrong length for
// the algorithm classifies as `InvalidToken(Other)` on both paths and never
// reaches a verifier.
#[test]
fn jwt_signature_length_checked_before_verification() {
    use std::cell::Cell;

    struct CountingVerifier<'a>(&'a Cell<usize>);
    impl JwtSignatureVerifier for CountingVerifier<'_> {
        fn verify_signature(
            &self,
            _algorithm: JwtAlg,
            _authority: &JwtAuthority,
            _signed_bytes: &[u8],
            _signature: &[u8],
        ) -> Result<(), JwtSignatureError> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }
    }

    let fixture = Fixture::es256();
    let signed = fixture.token(N + 600, None);
    let unsigned = signed.rsplit_once('.').unwrap().0;
    // Decodes to 63 zero bytes; ES256 requires exactly 64.
    let wrong_length = format!("{unsigned}.{}", b64(&[0; 63]));
    assert_kind(
        fixture.validate(&wrong_length, 0),
        JwtVerificationErrorKind::Other,
    );

    let calls = Cell::new(0);
    assert_kind(
        JwtSvid::parse_and_validate_verified(
            &wrong_length,
            &fixture.bundles,
            &["audience"],
            || UNIX_EPOCH + Duration::new(u64::try_from(N).unwrap(), 0),
            Some(&CountingVerifier(&calls)),
        ),
        JwtVerificationErrorKind::Other,
    );
    assert_eq!(
        calls.get(),
        0,
        "verifier reached with a wrong-length signature"
    );

    // A correctly sized signature still reaches the verifier.
    JwtSvid::parse_and_validate_verified(
        &fixture.token(N + 600, None),
        &fixture.bundles,
        &["audience"],
        || UNIX_EPOCH + Duration::new(u64::try_from(N).unwrap(), 0),
        Some(&CountingVerifier(&calls)),
    )
    .unwrap();
    assert_eq!(calls.get(), 1);
}

// The single clock reading happens after signature verification: time spent
// inside a caller-supplied verifier (for example a busy HSM) counts against
// the token, so a verifier that returns after `exp` has passed must not
// salvage an expired token.
#[test]
fn jwt_clock_read_after_signature_verification() {
    use std::cell::Cell;
    use std::time::SystemTime;

    struct StalledVerifier<'a>(&'a Cell<SystemTime>, SystemTime);
    impl JwtSignatureVerifier for StalledVerifier<'_> {
        fn verify_signature(
            &self,
            _algorithm: JwtAlg,
            _authority: &JwtAuthority,
            _signed_bytes: &[u8],
            _signature: &[u8],
        ) -> Result<(), JwtSignatureError> {
            self.0.set(self.1);
            Ok(())
        }
    }

    // The verifier call takes so long that the wall clock passes `exp` (N + 600)
    // while it runs.
    let stalled = UNIX_EPOCH + Duration::new(u64::try_from(N + 601).unwrap(), 0);

    let fixture = Fixture::es256();
    let now = Cell::new(UNIX_EPOCH + Duration::new(u64::try_from(N).unwrap(), 0));
    assert_kind(
        JwtSvid::parse_and_validate_verified(
            &fixture.token(N + 600, None),
            &fixture.bundles,
            &["audience"],
            || now.get(),
            Some(&StalledVerifier(&now, stalled)),
        ),
        JwtVerificationErrorKind::Expired,
    );
}

// Claims the backend's `decode` used to reject while validating them (a
// negative `exp`, a lone surrogate in `iss`) classify identically through
// both entry points now that claims validation is entirely this crate's.
#[test]
fn jwt_entry_points_agree_on_claims_validation() {
    struct AcceptingVerifier;
    impl JwtSignatureVerifier for AcceptingVerifier {
        fn verify_signature(
            &self,
            _algorithm: JwtAlg,
            _authority: &JwtAuthority,
            _signed_bytes: &[u8],
            _signature: &[u8],
        ) -> Result<(), JwtSignatureError> {
            Ok(())
        }
    }

    let fixture = Fixture::es256();
    let verifier_path = |token: &str| {
        JwtSvid::parse_and_validate_verified(
            token,
            &fixture.bundles,
            &["audience"],
            || UNIX_EPOCH + Duration::new(u64::try_from(N).unwrap(), 0),
            Some(&AcceptingVerifier),
        )
    };

    // `iss` is never validated; a lone surrogate stays acceptable.
    let claims = format!(
        r#"{{"sub":"spiffe://example.org/service","aud":"audience","exp":{},"iss":"\ud800A"}}"#,
        N + 600
    );
    let token = fixture.sign(JwtAlg::ES256, HEADER, &claims);
    fixture.validate(&token, 0).unwrap();
    verifier_path(&token).unwrap();

    // A negative `exp` is expired on both paths, not `Other` on one of them.
    let token = fixture.sign(
        JwtAlg::ES256,
        HEADER,
        r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":-1}"#,
    );
    assert_kind(
        fixture.validate(&token, 0),
        JwtVerificationErrorKind::Expired,
    );
    assert_kind(verifier_path(&token), JwtVerificationErrorKind::Expired);
}

#[test]
fn jwt_input_size_signature_boundary_before_bundle_lookup() {
    use std::cell::Cell;
    use std::convert::Infallible;

    #[derive(Default)]
    struct CountingBundleSource(Cell<usize>);

    impl BundleSource for CountingBundleSource {
        type Item = JwtBundle;
        type Error = Infallible;

        fn bundle_for_trust_domain(
            &self,
            _trust_domain: &TrustDomain,
        ) -> Result<Option<Arc<JwtBundle>>, Self::Error> {
            self.0.set(self.0.get() + 1);
            Ok(None)
        }
    }

    let bundles = CountingBundleSource::default();
    let header = b64(br#"{"alg":"RS256","kid":"k1"}"#);
    let claims = b64(payload(0xFFFF_FFFF, None).as_bytes());
    let mut token = format!("{header}.{claims}.{}", "A".repeat(1_366));
    assert!(matches!(
        JwtSvid::parse_and_validate(&token, &bundles, &["audience"]),
        Err(JwtSvidError::BundleNotFound(_))
    ));
    assert_eq!(bundles.0.replace(0), 1);

    token.push('A');
    let result = JwtSvid::parse_and_validate(&token, &bundles, &["audience"]);
    assert_eq!(
        bundles.0.get(),
        0,
        "oversized signature reached bundle lookup"
    );
    assert!(matches!(result, Err(JwtSvidError::InvalidJwtFormat)));
}

#[test]
fn jwt_temporal_nbf_activation() {
    let fixture = Fixture::es256();
    for value in [
        None,
        Some("1999999999"),
        Some("2000000000"),
        Some("1999999999.75"),
        Some("-1"),
        Some("-0.25"),
        Some("2000000000.0"),
        Some("2e9"),
        Some("2E+9"),
        Some("2000000000.000e+0"),
        Some(" 2000000000 \n"),
        Some("200000000000e-2"),
    ] {
        assert!(
            fixture.validate(&fixture.token(N + 600, value), 0).is_ok(),
            "nbf={value:?}"
        );
    }
    for value in [
        "2000000001",
        "2000001800",
        "2000000000.25",
        "2000000000.75",
        "2.00000000025e9",
        "2000000000.000000001",
    ] {
        assert_kind(
            fixture.validate(&fixture.token(N + 600, Some(value)), 0),
            JwtVerificationErrorKind::NotYetValid,
        );
    }
    let token = fixture.token(N + 1, Some("2000000000.25"));
    assert_kind(
        fixture.validate(&token, 249_999_999),
        JwtVerificationErrorKind::NotYetValid,
    );
    fixture.validate(&token, 250_000_000).unwrap();
    fixture.validate(&token, 750_000_000).unwrap();
    let token = fixture.token(N + 1, Some("2000000000.000000100"));
    assert_kind(
        fixture.validate(&token, 99),
        JwtVerificationErrorKind::NotYetValid,
    );
    fixture.validate(&token, 100).unwrap();
}

#[test]
fn jwt_temporal_malformed_and_out_of_range_nbf() {
    let fixture = Fixture::es256();
    for value in [
        "null",
        "\"later\"",
        "\"2000000000\"",
        "true",
        "false",
        "[]",
        "{}",
        "[2000000000]",
        "{\"time\":2000000000}",
        "18446744073709551615",
        "-9223372036854775808",
        "1e100",
        "1e309",
        "1e-100",
        "1e2147483648",
        "1e-2147483649",
        "9007199254740993",
        "2000000000.0000000001",
        "253402300800",
        "253402300799.9999999991",
        "-377705116800.000000001",
        "-377705116801",
    ] {
        let error = fixture
            .validate(&fixture.token(N + 600, Some(value)), 0)
            .unwrap_err();
        assert!(
            matches!(error, JwtSvidError::InvalidNotBefore),
            "nbf={value}: {error:?}"
        );
    }
    // Exact nanoseconds, signed dates, exponent notation, and trailing zeros.
    for value in [
        "-377705116800",
        "-377705116799.999999999",
        "-0",
        "-0.000000001",
        "0e100",
        "2000000000.0000000000",
        "20000000000000000000000000000000000000000e-31",
        "20000000000000000000000000000000000000000.0e-31",
    ] {
        assert!(
            fixture
                .validate(&fixture.token(N + 600, Some(value)), 0)
                .is_ok(),
            "nbf={value}"
        );
    }
    for value in ["253402300799.999999999", "253402300799999999999e-9"] {
        assert_kind(
            fixture.validate(&fixture.token(N + 600, Some(value)), 0),
            JwtVerificationErrorKind::NotYetValid,
        );
    }
    let claims_json = format!(
        r#"{{"sub":"spiffe://example.org/service","aud":"audience","exp":{},"nbf":null,"nbf":0}}"#,
        N + 600
    );
    assert!(matches!(
        fixture.validate(&fixture.sign(JwtAlg::ES256, HEADER, &claims_json), 0),
        Err(JwtSvidError::InvalidNotBefore)
    ));
}

#[test]
fn jwt_temporal_expiration_exclusive() {
    let fixture = Fixture::es256();
    for exp in [N - 1, N] {
        for nanos in [0, 500_000_000, 999_999_999] {
            assert_kind(
                fixture.validate(&fixture.token(exp, None), nanos),
                JwtVerificationErrorKind::Expired,
            );
        }
    }
    for nanos in [0, 500_000_000, 999_999_999] {
        fixture
            .validate(&fixture.token(N + 1, None), nanos)
            .unwrap();
    }
    fixture.validate(&fixture.token(N + 600, None), 0).unwrap();
    fixture
        .validate(&fixture.token(N + 1, Some("2000000000.5")), 500_000_000)
        .unwrap();
    assert_kind(
        fixture.validate(&fixture.token(N, Some("2000000000")), 0),
        JwtVerificationErrorKind::Expired,
    );
    for exp in [
        "null",
        "\"2000000001\"",
        "true",
        "[]",
        "{}",
        "2000000001.0",
        "2000000001.5",
        "9223372036854775808",
    ] {
        let claims_json =
            format!(r#"{{"sub":"spiffe://example.org/service","aud":"audience","exp":{exp}}}"#);
        assert!(matches!(
            fixture.validate(&fixture.sign(JwtAlg::ES256, HEADER, &claims_json), 0),
            Err(JwtSvidError::InvalidJson(_))
        ));
    }
    let missing = r#"{"sub":"spiffe://example.org/service","aud":"audience"}"#;
    assert!(matches!(
        fixture.validate(&fixture.sign(JwtAlg::ES256, HEADER, missing), 0),
        Err(JwtSvidError::InvalidJson(_))
    ));
}

#[test]
fn jwt_jose_header_allowlist_public_path() {
    let fixture = Fixture::es256();
    let claims_json = payload(0xFFFF_FFFF, None);
    for header in [
        HEADER,
        r#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#,
        r#"{"alg":"ES256","kid":"k1","typ":"JOSE"}"#,
    ] {
        let token = fixture.sign(JwtAlg::ES256, header, &claims_json);
        JwtSvid::parse_and_validate(&token, &fixture.bundles, &["audience"]).unwrap();
    }
    for extra in [
        r#""typ":null"#,
        r#""typ":true"#,
        r#""typ":0"#,
        r#""typ":[]"#,
        r#""typ":{}"#,
        r#""crit":["private"],"private":true"#,
        r#""crit":["b64"],"b64":false"#,
        r#""crit":["absent"]"#,
        r#""crit":[]"#,
        r#""crit":null"#,
        r#""crit":true"#,
        r#""b64":false"#,
        r#""b64":true"#,
        r#""b64":null"#,
        r#""jku":"http://127.0.0.1/unused""#,
        r#""jwk":{"kty":"EC"}"#,
        r#""x5u":"http://127.0.0.1/unused""#,
        r#""x5c":["unused"]"#,
        r#""x5t":"unused""#,
        r#""x5t#S256":"unused""#,
        r#""cty":"JWT""#,
        r#""private":{"nested":true}"#,
        r#""private":1,"private":2"#,
    ] {
        let header = format!(r#"{{"alg":"ES256","kid":"k1",{extra}}}"#);
        let token = fixture.sign(JwtAlg::ES256, &header, &claims_json);
        let error =
            JwtSvid::parse_and_validate(&token, &fixture.bundles, &["audience"]).unwrap_err();
        assert!(
            matches!(error, JwtSvidError::InvalidJoseHeader(_)),
            "{extra}: {error:?}"
        );
    }
}

#[test]
fn jwt_offline_verification_rejects_ml_dsa_algorithms() {
    let bundles = JwtBundleSet::default();
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let header = format!(r#"{{"alg":"{alg}","kid":"k1"}}"#);
        let token = mk_token(&header, &payload(N + 600, None));
        assert!(matches!(
            JwtSvid::parse_and_validate(&token, &bundles, &["audience"]),
            Err(JwtSvidError::UnsupportedAlgorithm)
        ));
    }
}

#[test]
fn jwt_jose_supported_field_errors() {
    let fixture = Fixture::es256();
    for header in [
        r#"{"kid":"k1"}"#,
        r#"{"alg":null,"kid":"k1"}"#,
        r#"{"alg":1,"kid":"k1"}"#,
        r#"{"alg":true,"kid":"k1"}"#,
        r#"{"alg":[],"kid":"k1"}"#,
        r#"{"alg":{},"kid":"k1"}"#,
        r#"{"alg":"ES256","kid":true}"#,
        r#"{"alg":"ES256","kid":1}"#,
        r#"{"alg":"ES256","kid":[]}"#,
        r#"{"alg":"ES256","kid":{}}"#,
        r#"{"alg":"ES256","alg":"ES256","kid":"k1"}"#,
        r#"{"alg":"ES256","kid":"k1","kid":"k1"}"#,
        r#"{"alg":"ES256","kid":"k1","typ":"JWT","typ":"JOSE"}"#,
        r#"{"alg":"ES256","kid":"k1","typ":null,"typ":"JWT"}"#,
    ] {
        let token = fixture.sign(JwtAlg::ES256, header, &payload(N + 600, None));
        assert!(
            matches!(
                fixture.validate(&token, 0),
                Err(JwtSvidError::InvalidJoseHeader(_))
            ),
            "{header}"
        );
    }
    for header in [r#"{"alg":"ES256"}"#, r#"{"alg":"ES256","kid":null}"#] {
        let token = fixture.sign(JwtAlg::ES256, header, &payload(N + 600, None));
        assert!(matches!(
            fixture.validate(&token, 0),
            Err(JwtSvidError::MissingKeyId)
        ));
    }
    let token = fixture.sign(
        JwtAlg::ES256,
        r#"{"alg":"ES256","kid":"k1","typ":"OTHER"}"#,
        &payload(N + 600, None),
    );
    assert!(matches!(
        fixture.validate(&token, 0),
        Err(JwtSvidError::InvalidTyp)
    ));
}

#[test]
fn jwt_temporal_public_path_and_parse_only_compatibility() {
    let fixture = Fixture::es256();
    for nbf in [
        "4000000000",
        "4000000000.25",
        "null",
        "\"later\"",
        "[]",
        "{}",
    ] {
        let token = fixture.token(0xFFFF_FFFF, Some(nbf));
        JwtSvid::parse_insecure(&token).unwrap();
        JwtSvid::from_workload_api_token(&token).unwrap();
        let result = JwtSvid::parse_and_validate(&token, &fixture.bundles, &["audience"]);
        if matches!(nbf, "4000000000" | "4000000000.25") {
            assert_kind(result, JwtVerificationErrorKind::NotYetValid);
        } else {
            assert!(matches!(result, Err(JwtSvidError::InvalidNotBefore)));
        }
    }
    let token = fixture.sign(
        JwtAlg::ES256,
        r#"{"alg":"ES256","kid":"k1","typ":null,"private":true}"#,
        &payload(N + 600, None),
    );
    JwtSvid::parse_insecure(&token).unwrap();
    JwtSvid::from_workload_api_token(&token).unwrap();
    assert_kind(
        JwtSvid::parse_and_validate(&fixture.token(1, None), &fixture.bundles, &["audience"]),
        JwtVerificationErrorKind::Expired,
    );
}

#[test]
fn jwt_verification_controls_and_private_claims() {
    let fixture = Fixture::es256();
    let claims_json = r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":2000000600,"iat":"unrestricted","iss":{"private":true},"extra":{"roles":["reader"]}}"#;
    let token = fixture.sign(JwtAlg::ES256, HEADER, claims_json);
    fixture.validate(&token, 0).unwrap();
    // A wrong audience reports `InvalidAudience`, like `validate_jwt_token`;
    // `AudienceMismatch` is deprecated and no longer returned here.
    for audience in [vec!["wrong"], vec![]] {
        assert!(matches!(
            JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, &audience, || {
                UNIX_EPOCH + Duration::from_secs(N.try_into().unwrap())
            }),
            Err(JwtSvidError::InvalidAudience { .. })
        ));
    }
    for (claims_json, expected) in [
        (
            payload(N + 600, None).replace("example.org", "other.org"),
            "domain",
        ),
        (payload(N + 600, None), "key"),
    ] {
        let header = if expected == "key" {
            r#"{"alg":"ES256","kid":"unknown"}"#
        } else {
            HEADER
        };
        let error = fixture
            .validate(&fixture.sign(JwtAlg::ES256, header, &claims_json), 0)
            .unwrap_err();
        if expected == "domain" {
            assert!(matches!(error, JwtSvidError::BundleNotFound(_)));
        } else {
            assert!(matches!(error, JwtSvidError::AuthorityNotFound(_)));
        }
    }
    for claim in ["sub", "aud", "exp"] {
        let mut claims_json: serde_json::Value =
            serde_json::from_str(&payload(N + 600, None)).unwrap();
        claims_json.as_object_mut().unwrap().remove(claim);
        assert!(matches!(
            fixture.validate(
                &fixture.sign(JwtAlg::ES256, HEADER, &claims_json.to_string()),
                0
            ),
            Err(JwtSvidError::InvalidJson(_))
        ));
    }
    let attacker = Fixture::es256();
    let token = attacker.token(N + 600, Some("2000000001"));
    assert_kind(
        fixture.validate(&token, 0),
        JwtVerificationErrorKind::InvalidSignature,
    );
    let token = attacker.token(N + 600, None);
    assert_kind(
        fixture.validate(&token, 0),
        JwtVerificationErrorKind::InvalidSignature,
    );
}

#[test]
fn jwt_builtin_invalid_signature_keeps_backend_source() {
    // A token signed by another key reaches the backend and fails there. The
    // backend's `signature::Error` stays available as the source, while
    // `Display` and `Debug` report the kind only.
    let fixture = Fixture::es256();
    let token = Fixture::es256().token(N + 600, None);
    let (builtin, _) = fixture.validate_both(&token, 0);
    let JwtSvidError::InvalidToken(error) = builtin.unwrap_err() else {
        panic!("expected InvalidToken");
    };
    assert_eq!(error.kind(), JwtVerificationErrorKind::InvalidSignature);
    assert_eq!(error.to_string(), "invalid signature");
    assert_eq!(
        format!("{error:?}"),
        "JwtVerificationError(InvalidSignature)"
    );
    let source = std::error::Error::source(&error).expect("backend error kept as source");
    assert!(
        source.is::<jsonwebtoken::signature::Error>(),
        "unexpected source type"
    );
}

#[test]
fn jwt_builtin_rejects_an_authority_jsonwebtoken_cannot_read() {
    // The shared authority policy does not check `x5c`, so an otherwise valid
    // ES256 key whose `x5c` is a string passes it, but `jsonwebtoken` cannot
    // read it as a JWK. The built-in path fails closed for a correctly signed
    // token.
    let fixture = Fixture::es256();
    let token = fixture.token(N + 600, None);
    JwtSvid::parse_and_validate(&token, &fixture.bundles, &["audience"]).unwrap();

    let trust_domain = TrustDomain::new("example.org").unwrap();
    let bundle = fixture.bundles.get(&trust_domain).unwrap();
    let authority = bundle.find_jwt_authority("k1").unwrap();
    let mut jwk: serde_json::Value = serde_json::from_slice(authority.jwk_json()).unwrap();
    jwk.as_object_mut()
        .unwrap()
        .insert("x5c".into(), serde_json::json!("not-an-array"));
    let fixture = Fixture::new(fixture.key, &jwk);

    let error = JwtSvid::parse_and_validate(&token, &fixture.bundles, &["audience"]).unwrap_err();
    assert!(
        matches!(error, JwtSvidError::InvalidAuthorityJwk(_)),
        "{error:?}"
    );
}

#[test]
fn jwt_verification_supported_asymmetric_algorithms() {
    let rsa = Fixture::rsa();
    for alg in [
        JwtAlg::RS256,
        JwtAlg::RS384,
        JwtAlg::RS512,
        JwtAlg::PS256,
        JwtAlg::PS384,
        JwtAlg::PS512,
    ] {
        let header = format!(r#"{{"alg":"{alg:?}","kid":"k1"}}"#);
        assert!(
            rsa.validate(&rsa.sign(alg, &header, &payload(N + 600, Some("-1"))), 0)
                .is_ok(),
            "{alg:?}"
        );
    }
    let es384 = Fixture::ec(Nid::SECP384R1, "P-384");
    let header = r#"{"alg":"ES384","kid":"k1"}"#;
    es384
        .validate(
            &es384.sign(JwtAlg::ES384, header, &payload(N + 600, None)),
            0,
        )
        .unwrap();
}

#[test]
fn jwt_temporal_clock_read_once_and_failure() {
    let fixture = Fixture::es256();
    let token = fixture.token(N + 1, Some("2000000000.25"));
    let calls = std::cell::Cell::new(0);
    JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, &["audience"], || {
        calls.set(calls.get() + 1);
        UNIX_EPOCH + Duration::new(N.try_into().unwrap(), 250_000_000)
    })
    .unwrap();
    assert_eq!(calls.get(), 1);
    for now in [
        UNIX_EPOCH - Duration::from_nanos(1),
        UNIX_EPOCH + Duration::from_secs(253_402_300_800),
    ] {
        assert!(matches!(
            JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, &["audience"], || now),
            Err(JwtSvidError::InvalidVerificationTime)
        ));
    }
    // The final supported nanosecond is a valid clock reading, at which this
    // token is expired. It must not be classified as an invalid clock.
    let last_instant = UNIX_EPOCH + Duration::new(253_402_300_799, 999_999_999);
    for result in [
        JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, &["audience"], || {
            last_instant
        }),
        JwtSvid::parse_and_validate_verified(
            &token,
            &fixture.bundles,
            &["audience"],
            || last_instant,
            Some(&OpenSslVerifier),
        ),
    ] {
        assert_kind(result, JwtVerificationErrorKind::Expired);
    }
}

// Retaining the claim set must not change which tokens parse or verify. The
// expected outcomes were recorded against the parser before retention existed.
// Each unusual payload is one where reading every claim into a JSON value could
// otherwise add a rejection.
#[test]
fn jwt_claim_retention_preserves_acceptance() {
    let fixture = Fixture::es256();
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let base = r#""sub":"spiffe://example.org/service","aud":"audience","exp":2000000600"#;
    let cases = [
        (String::new(), true),
        (r#","x":1e400"#.to_owned(), true),
        (r#","x":-1e400"#.to_owned(), true),
        (r#","x":"\ud800""#.to_owned(), true),
        (format!(r#","x":{deep}"#), true),
        (r#","x":1,"x":2"#.to_owned(), true),
        (r#","iat":1,"iat":2"#.to_owned(), true),
        (r#","iat":"later","nbf":1999999999,"iss":1,"jti":{}"#.to_owned(), true),
        (r#","iat":null,"iss":null,"jti":null"#.to_owned(), true),
        // The issuer is never validated; a lone surrogate in `iss` stays
        // acceptable now that the backend verifies only the signature.
        (r#","iss":"\ud800A""#.to_owned(), true),
        (
            r#","act":{"sub":"spiffe://example.org/actor","act":{"sub":"spiffe://example.org/root"}}"#
                .to_owned(),
            true,
        ),
        (r#","sub":"spiffe://example.org/other""#.to_owned(), false),
        (r#","nbf":null"#.to_owned(), false),
        (r#","nbf":"1""#.to_owned(), false),
    ];
    for (extra, verifies) in &cases {
        let token = fixture.sign(JwtAlg::ES256, HEADER, &format!("{{{base}{extra}}}"));
        let parsed = JwtSvid::parse_insecure(&token);
        if extra.contains(r#""sub":"spiffe://example.org/other""#) {
            assert!(
                matches!(parsed, Err(JwtSvidError::InvalidJson(_))),
                "{extra}"
            );
        } else {
            parsed.unwrap_or_else(|e| panic!("parse {extra}: {e}"));
        }
        assert_eq!(fixture.validate(&token, 0).is_ok(), *verifies, "{extra}");
    }

    // A duplicate `iss` rejects during shared claims parsing, like a duplicate
    // `sub` or `exp`, before signature verification; the parse-only path and
    // both verification entry points report `InvalidJson`. The issuer value
    // itself stays unvalidated (see the surrogate case above).
    let token = fixture.sign(
        JwtAlg::ES256,
        HEADER,
        &format!("{{{base},\"iss\":\"a\",\"iss\":\"b\"}}"),
    );
    assert!(matches!(
        JwtSvid::parse_insecure(&token),
        Err(JwtSvidError::InvalidJson(_))
    ));
    assert!(matches!(
        fixture.validate(&token, 0),
        Err(JwtSvidError::InvalidJson(_))
    ));

    // A claims array is not a JWT claim set (RFC 7519 §7.2). Both paths reject it.
    let token = fixture.sign(
        JwtAlg::ES256,
        HEADER,
        r#"["spiffe://example.org/service","audience",2000000600]"#,
    );
    assert!(matches!(
        JwtSvid::parse_insecure(&token),
        Err(JwtSvidError::InvalidJson(_))
    ));
    assert!(matches!(
        fixture.validate(&token, 0),
        Err(JwtSvidError::InvalidJson(_))
    ));

    // Invalid UTF-8 inside a claim other than `sub`, `aud` and `exp`.
    let claims = [format!("{{{base},\"x\":\"").as_bytes(), &[0xff], b"\"}"].concat();
    let token = format!(
        "{}.{}.{}",
        b64(HEADER.as_bytes()),
        b64(&claims),
        b64(b"sig")
    );
    JwtSvid::parse_insecure(&token).unwrap();
}

// On a verified token, `nbf()` is the instant the offline check compared, and
// the other claims are readable from the same verified payload.
#[test]
fn jwt_verified_claims_match_checked_values() {
    let fixture = Fixture::es256();
    let payload = r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":2000000600,"nbf":1999999999.123456789,"iat":1999999999,"iss":"spire","act":{"sub":"spiffe://example.org/actor"}}"#;
    let token = fixture.sign(JwtAlg::ES256, HEADER, payload);
    let svid = fixture.validate(&token, 0).unwrap();
    let claims = svid.claims();
    let nbf = UNIX_EPOCH + Duration::new(1_999_999_999, 123_456_789);
    assert_eq!(claims.nbf(), Ok(Some(nbf)));
    assert_eq!(
        claims.iat(),
        Ok(Some(UNIX_EPOCH + Duration::from_secs(1_999_999_999)))
    );
    assert_eq!(claims.iss(), Ok(Some("spire")));
    assert_eq!(claims.jti(), Ok(None));
    assert_eq!(
        claims
            .claim("act")
            .unwrap()
            .unwrap()
            .pointer("/sub")
            .unwrap(),
        "spiffe://example.org/actor"
    );

    // One nanosecond before the retained `nbf`, verification rejects the token.
    assert_kind(
        JwtSvid::parse_and_validate_with_clock(&token, &fixture.bundles, &["audience"], || {
            UNIX_EPOCH + Duration::new(1_999_999_999, 123_456_788)
        }),
        JwtVerificationErrorKind::NotYetValid,
    );
}

// The key ID comes from the unverified header, so error output must not echo it.
#[test]
fn jwt_unknown_authority_error_omits_key_id() {
    let fixture = Fixture::es256();
    let header = r#"{"alg":"ES256","kid":"kid-canary\u001b[31m"}"#;
    let error = fixture
        .validate(
            &fixture.sign(JwtAlg::ES256, header, &payload(N + 600, None)),
            0,
        )
        .unwrap_err();
    let JwtSvidError::AuthorityNotFound(key_id) = &error else {
        panic!("unexpected error: {error:?}");
    };
    assert_eq!(key_id, "kid-canary\u{1b}[31m");
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(!rendered.contains("kid-canary"), "{rendered}");
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
    }
    assert_eq!(
        error.to_string(),
        "cannot find JWT authority for the token's key ID"
    );
    assert_eq!(format!("{error:?}"), "AuthorityNotFound(<redacted>)");
}

// Header and claim JSON errors are built before the signature is checked, so
// their output must not echo the token's field names or values.
#[test]
fn jwt_json_errors_omit_token_text() {
    fn assert_redacted(error: &JwtSvidError, canary: &str) {
        let error: &(dyn std::error::Error + 'static) = error;
        for e in std::iter::successors(Some(error), |e| e.source()) {
            for (rendered, single_line) in [
                (e.to_string(), true),
                (format!("{e:?}"), true),
                (format!("{e:#?}"), false),
            ] {
                assert!(!rendered.contains(canary), "{rendered}");
                assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
                assert!(!single_line || !rendered.contains('\n'), "{rendered:?}");
            }
        }
    }

    let fixture = Fixture::es256();
    let claims = payload(N + 600, None);
    for (header, canary) in [
        (
            r#"{"alg":"ES256","kid":"k1","x\nWARN forged log line \u001b[31m":1}"#,
            "forged log line",
        ),
        (r#"{"alg":"ES256","kid":1234567890}"#, "1234567890"),
    ] {
        let error = fixture
            .validate(&fixture.sign(JwtAlg::ES256, header, &claims), 0)
            .unwrap_err();
        assert!(
            matches!(error, JwtSvidError::InvalidJoseHeader(_)),
            "{error:?}"
        );
        assert_redacted(&error, canary);
    }

    for claims in [
        r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":"claim-value-canary"}"#,
        r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":"claim-value-canary\n\u001b[31m"}"#,
    ] {
        let token = fixture.sign(JwtAlg::ES256, HEADER, claims);
        for error in [
            JwtSvid::parse_insecure(&token).unwrap_err(),
            fixture.validate(&token, 0).unwrap_err(),
        ] {
            assert!(matches!(error, JwtSvidError::InvalidJson(_)), "{error:?}");
            assert_redacted(&error, "claim-value-canary");
        }
    }

    // The signature segment is decoded in shared code before either
    // verification path runs: text that is not base64url returns
    // `InvalidBase64`, and a decodable signature of the wrong length for the
    // algorithm returns `InvalidToken`. Neither error contains the segment.
    let signed = fixture.token(N + 600, None);
    let unsigned = signed.rsplit_once('.').unwrap().0;
    for signature in ["\u{1b}[31mforged-canary", "canary"] {
        let error = fixture
            .validate(&format!("{unsigned}.{signature}"), 0)
            .unwrap_err();
        assert!(matches!(error, JwtSvidError::InvalidBase64), "{error:?}");
        assert_redacted(&error, "canary");
    }
}

// RFC 7519 §7.2: the JOSE header and the claim set must be JSON objects.
#[test]
fn jwt_offline_verification_rejects_json_arrays() {
    let fixture = Fixture::es256();
    let token = fixture.sign(JwtAlg::ES256, r#"["ES256","k1"]"#, &payload(N + 600, None));
    let error = fixture.validate(&token, 0).unwrap_err();
    assert!(
        matches!(error, JwtSvidError::InvalidJoseHeader(_)),
        "{error:?}"
    );

    let claims = format!(r#"["spiffe://example.org/service","audience",{}]"#, N + 600);
    let token = fixture.sign(JwtAlg::ES256, HEADER, &claims);
    let error = fixture.validate(&token, 0).unwrap_err();
    assert!(matches!(error, JwtSvidError::InvalidJson(_)), "{error:?}");
}

// A source that returns the example.org bundle for every lookup, as a source with
// a miskeyed cache would. A token of other.org signed with example.org's key must
// not validate under it.
#[test]
fn jwt_rejects_a_bundle_labeled_for_another_trust_domain() {
    use std::convert::Infallible;

    struct MiskeyedSource(Arc<JwtBundle>);

    impl BundleSource for MiskeyedSource {
        type Item = JwtBundle;
        type Error = Infallible;

        fn bundle_for_trust_domain(
            &self,
            _trust_domain: &TrustDomain,
        ) -> Result<Option<Arc<JwtBundle>>, Self::Error> {
            Ok(Some(Arc::clone(&self.0)))
        }
    }

    let fixture = Fixture::es256();
    let example = TrustDomain::new("example.org").unwrap();
    let source = MiskeyedSource(fixture.bundles.get(&example).unwrap());
    let claims = payload(N + 600, None).replace("example.org", "other.org");
    let token = fixture.sign(JwtAlg::ES256, HEADER, &claims);
    let clock = || UNIX_EPOCH + Duration::from_secs(u64::try_from(N).unwrap());

    // The same token validates when the bundle is labeled for its own domain.
    let mut other_bundle = JwtBundle::new(TrustDomain::new("other.org").unwrap());
    for authority in source.0.jwt_authorities() {
        other_bundle
            .add_jwk_authority_json(authority.jwk_json())
            .unwrap();
    }
    let mut matching = JwtBundleSet::default();
    matching.add_bundle(other_bundle);
    JwtSvid::parse_and_validate_with_clock(&token, &matching, &["audience"], clock).unwrap();

    match JwtSvid::parse_and_validate_with_clock(&token, &source, &["audience"], clock) {
        Err(JwtSvidError::BundleNotFound(trust_domain)) => {
            assert_eq!(trust_domain.as_str(), "other.org");
        }
        other => panic!("expected BundleNotFound, got {other:?}"),
    }
}
