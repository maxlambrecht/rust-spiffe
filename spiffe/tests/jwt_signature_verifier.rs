//! Offline JWT-SVID verification through a caller-supplied
//! [`JwtSignatureVerifier`], with no signature backend compiled in.
//!
//! Uses only spiffe's public API, the way an out-of-tree embedder would. A
//! stub verifier observes the policy the crate enforces around the signature
//! check, and a real OpenSSL-backed verifier (the shape of a FIPS deployment's
//! system module) runs the check end to end. The last test additionally pins
//! `parse_and_validate`'s behavior in the `jwt-verify`-without-backend lane.
//!
//! [`JwtSignatureVerifier`]: spiffe::svid::jwt::JwtSignatureVerifier

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(feature = "jwt-verify")]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::error::Error as _;

    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::ecdsa::EcdsaSig;
    use openssl::hash::{hash, MessageDigest};
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private, Public};
    use openssl::rsa::{Padding, Rsa};
    use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
    use spiffe::bundle::jwt::JwtAuthority;
    use spiffe::svid::jwt::{
        JwtAlg, JwtSignatureError, JwtSignatureErrorKind, JwtSignatureVerifier,
    };
    use spiffe::{
        JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
    };

    const HEADER_ES256: &str = r#"{"alg":"ES256","kid":"k1"}"#;
    // Far past and far future NumericDates, valid whatever the real clock is.
    const EXPIRED: i64 = 1;
    const FAR_FUTURE: i64 = 0xFFFF_FFFF;

    // ---------------------------------------------------------------- fixture

    /// A trust anchor and its private key, both held by the test.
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
            if matches!(alg, JwtAlg::PS256 | JwtAlg::PS384 | JwtAlg::PS512) {
                signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
                signer.set_rsa_mgf1_md(digest).unwrap();
                signer
                    .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                    .unwrap();
            }
            signer.update(input.as_bytes()).unwrap();
            let signature = signer.sign_to_vec().unwrap();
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

        /// A well-formed token signed by this fixture, expiring far in the future.
        fn token(&self, alg: JwtAlg, header: &str) -> String {
            self.sign(
                alg,
                header,
                &format!(
                    r#"{{"sub":"spiffe://example.org/service","aud":"audience","exp":{FAR_FUTURE}}}"#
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

    /// An unsigned token: the signature segment is a correctly sized dummy,
    /// which only a stub verifier (or a policy failure before the signature
    /// check) tolerates.
    fn unsigned_token(header: &str, claims: &str) -> String {
        // The signature segment decodes to exactly 64 zero bytes, the ES256
        // length the shared signature-length check requires, so these tokens
        // reach the verifier instead of failing that check.
        format!(
            "{}.{}.{}",
            b64(header.as_bytes()),
            b64(claims.as_bytes()),
            "A".repeat(86)
        )
    }

    fn assert_invalid_token_kind(
        result: Result<JwtSvid, JwtSvidError>,
        kind: JwtVerificationErrorKind,
    ) {
        let error = result.unwrap_err();
        let JwtSvidError::InvalidToken(error) = error else {
            panic!("expected InvalidToken({kind:?}), got {error:?}");
        };
        assert_eq!(error.kind(), kind);
    }

    // ---------------------------------------------------------- stub verifiers

    /// What the pipeline handed to a verifier, as recorded by [`AcceptingStub`].
    #[derive(Default)]
    struct VerifierCall {
        algorithm: Option<JwtAlg>,
        signed_bytes: Vec<u8>,
        signature: Vec<u8>,
    }

    /// Accepts every signature, recording what the pipeline handed over.
    #[derive(Default)]
    struct AcceptingStub {
        calls: Cell<usize>,
        seen: RefCell<VerifierCall>,
    }

    impl JwtSignatureVerifier for AcceptingStub {
        fn verify_signature(
            &self,
            algorithm: JwtAlg,
            _authority: &JwtAuthority,
            signed_bytes: &[u8],
            signature: &[u8],
        ) -> Result<(), JwtSignatureError> {
            self.calls.set(self.calls.get() + 1);
            *self.seen.borrow_mut() = VerifierCall {
                algorithm: Some(algorithm),
                signed_bytes: signed_bytes.to_vec(),
                signature: signature.to_vec(),
            };
            Ok(())
        }
    }

    /// Rejects every signature, like a failed crypto verify.
    struct RejectingStub;

    impl JwtSignatureVerifier for RejectingStub {
        fn verify_signature(
            &self,
            _algorithm: JwtAlg,
            _authority: &JwtAuthority,
            _signed_bytes: &[u8],
            _signature: &[u8],
        ) -> Result<(), JwtSignatureError> {
            Err(JwtSignatureError::invalid_signature("stub rejection"))
        }
    }

    // --------------------------------------------------------- OpenSSL backend

    /// A real verifier implementation: parses the authority JWK, rebuilds the
    /// public key, and checks the compact JWS with OpenSSL, the way an embedder
    /// routing signatures through the system module would.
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
            if signature.len() != 2 * width {
                return Err(JwtSignatureError::invalid_signature(
                    "unexpected ECDSA signature length",
                ));
            }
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
            let mut verifier =
                Verifier::new(digest, &key).map_err(JwtSignatureError::invalid_key)?;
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
            let jwk: serde_json::Value = serde_json::from_slice(authority.jwk_json())
                .map_err(JwtSignatureError::invalid_key)?;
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

    // ------------------------------------------------------------------ tests

    #[test]
    fn stub_verifier_receives_compact_jws_and_decoded_signature() {
        let fixture = Fixture::es256();
        let token = fixture.token(JwtAlg::ES256, HEADER_ES256);
        let stub = AcceptingStub::default();

        let svid = JwtSvid::parse_and_validate_with_verifier(
            &token,
            &fixture.bundles,
            &["audience"],
            &stub,
        )
        .unwrap();

        assert_eq!(stub.calls.get(), 1);
        let call = std::mem::take(&mut *stub.seen.borrow_mut());
        assert_eq!(call.algorithm, Some(JwtAlg::ES256));
        // The bytes covered by the signature are the compact JWS text before
        // the last separator, and the signature is decoded, not base64 text.
        let (signed, signature_b64) = token.rsplit_once('.').unwrap();
        assert_eq!(call.signed_bytes, signed.as_bytes());
        assert_eq!(
            call.signature,
            Base64UrlUnpadded::decode_vec(signature_b64).unwrap()
        );
        // The verified SVID keeps its claims.
        assert_eq!(svid.audience(), &["audience".to_owned()]);
        assert_eq!(svid.key_id(), "k1");
        assert_eq!(svid.spiffe_id().to_string(), "spiffe://example.org/service");
    }

    #[test]
    fn stub_verifier_rejection_is_invalid_signature_with_backend_source() {
        let fixture = Fixture::es256();
        let token = fixture.token(JwtAlg::ES256, HEADER_ES256);

        let error = JwtSvid::parse_and_validate_with_verifier(
            &token,
            &fixture.bundles,
            &["audience"],
            &RejectingStub,
        )
        .unwrap_err();
        let JwtSvidError::InvalidToken(verification) = error else {
            panic!("expected InvalidToken, got {error:?}");
        };
        assert_eq!(
            verification.kind(),
            JwtVerificationErrorKind::InvalidSignature
        );

        // The backend failure stays inspectable through the source chain.
        let signature_error = verification
            .source()
            .expect("verification error source")
            .downcast_ref::<JwtSignatureError>()
            .expect("source is a JwtSignatureError");
        let backend = signature_error.source().expect("backend error source");
        assert_eq!(backend.to_string(), "stub rejection");
    }

    #[test]
    fn only_a_failed_signature_check_reports_invalid_signature() {
        // A verifier that rejects the algorithm or the key has not seen a
        // forged signature: those report Other, not InvalidSignature.
        struct KindedStub(JwtSignatureErrorKind);
        impl JwtSignatureVerifier for KindedStub {
            fn verify_signature(
                &self,
                _algorithm: JwtAlg,
                _authority: &JwtAuthority,
                _signed_bytes: &[u8],
                _signature: &[u8],
            ) -> Result<(), JwtSignatureError> {
                let source = std::io::Error::other("kinded stub rejection");
                Err(match self.0 {
                    JwtSignatureErrorKind::InvalidSignature => {
                        JwtSignatureError::invalid_signature(source)
                    }
                    JwtSignatureErrorKind::UnsupportedAlgorithm => {
                        JwtSignatureError::unsupported_algorithm(source)
                    }
                    JwtSignatureErrorKind::InvalidKey => JwtSignatureError::invalid_key(source),
                    _ => JwtSignatureError::invalid_signature(source),
                })
            }
        }

        let fixture = Fixture::es256();
        let token = fixture.token(JwtAlg::ES256, HEADER_ES256);
        for (kind, expected) in [
            (
                JwtSignatureErrorKind::InvalidSignature,
                JwtVerificationErrorKind::InvalidSignature,
            ),
            (
                JwtSignatureErrorKind::UnsupportedAlgorithm,
                JwtVerificationErrorKind::Other,
            ),
            (
                JwtSignatureErrorKind::InvalidKey,
                JwtVerificationErrorKind::Other,
            ),
        ] {
            let error = JwtSvid::parse_and_validate_with_verifier(
                &token,
                &fixture.bundles,
                &["audience"],
                &KindedStub(kind),
            )
            .unwrap_err();
            let JwtSvidError::InvalidToken(verification) = error else {
                panic!("expected InvalidToken, got {error:?}");
            };
            assert_eq!(verification.kind(), expected, "{kind:?}");
            assert_eq!(
                verification
                    .source()
                    .and_then(|source| source.downcast_ref::<JwtSignatureError>())
                    .expect("source is a JwtSignatureError")
                    .kind(),
                kind
            );
        }
    }

    #[test]
    fn policy_after_signature_check_runs_without_a_backend() {
        let fixture = Fixture::es256();
        let stub = AcceptingStub::default();
        let validate = |claims: String| {
            let token = unsigned_token(HEADER_ES256, &claims);
            JwtSvid::parse_and_validate_with_verifier(
                &token,
                &fixture.bundles,
                &["expected"],
                &stub,
            )
        };
        let claims = |aud: &str, exp: i64, nbf: Option<i64>| {
            let nbf = nbf.map_or_else(String::new, |value| format!(",\"nbf\":{value}"));
            format!(r#"{{"sub":"spiffe://example.org/service","aud":"{aud}","exp":{exp}{nbf}}}"#)
        };

        // The audience policy is the crate's own check on every verification
        // path, and reports the dedicated `InvalidAudience` variant.
        assert!(matches!(
            validate(claims("other", FAR_FUTURE, None)),
            Err(JwtSvidError::InvalidAudience { expected, actual, .. })
                if expected == ["expected"] && actual == ["other"]
        ));
        assert_invalid_token_kind(
            validate(claims("expected", EXPIRED, None)),
            JwtVerificationErrorKind::Expired,
        );
        assert_invalid_token_kind(
            validate(claims("expected", FAR_FUTURE, Some(FAR_FUTURE))),
            JwtVerificationErrorKind::NotYetValid,
        );
        // The signature check ran first, exactly once per attempt.
        assert_eq!(stub.calls.get(), 3);
    }

    #[test]
    fn policy_before_signature_check_rejects_without_calling_the_verifier() {
        let fixture = Fixture::es256();
        let stub = AcceptingStub::default();
        let validate = |token: &str| {
            JwtSvid::parse_and_validate_with_verifier(token, &fixture.bundles, &["audience"], &stub)
        };
        let claims = r#"{"sub":"spiffe://example.org/service","aud":"audience","exp":4294967295}"#;

        // ES512 is rejected before the bundle lookup.
        assert!(matches!(
            validate(&unsigned_token(r#"{"alg":"ES512","kid":"k1"}"#, claims)),
            Err(JwtSvidError::BackendUnsupportedAlgorithm(JwtAlg::ES512))
        ));
        // Unknown key id: the authority is not found.
        assert!(matches!(
            validate(&unsigned_token(r#"{"alg":"ES256","kid":"k2"}"#, claims)),
            Err(JwtSvidError::AuthorityNotFound(_))
        ));
        // Foreign trust domain: no bundle.
        assert!(matches!(
            validate(&unsigned_token(
                HEADER_ES256,
                r#"{"sub":"spiffe://foreign.org/service","aud":"audience","exp":4294967295}"#
            )),
            Err(JwtSvidError::BundleNotFound(_))
        ));
        // P-384 authority for an ES256 token: the JWK policy rejects the curve.
        let p384 = Fixture::ec(Nid::SECP384R1, "P-384");
        assert!(matches!(
            JwtSvid::parse_and_validate_with_verifier(
                &unsigned_token(HEADER_ES256, claims),
                &p384.bundles,
                &["audience"],
                &stub
            ),
            Err(JwtSvidError::AuthorityCurveMismatch(_))
        ));
        // An RSA authority with exponent 1: the shared exponent policy rejects
        // the key component. Exponent 1 makes every signature trivially
        // forgeable, and a raw-OpenSSL verifier would otherwise accept
        // forgeries under such a key.
        let key = Rsa::generate(2048).unwrap();
        let jwk = serde_json::json!({"kid":"k1", "kty":"RSA",
            "n":b64(&key.n().to_vec()), "e":b64(&[1])});
        let exponent_one = Fixture::new(PKey::from_rsa(key).unwrap(), &jwk);
        assert!(matches!(
            JwtSvid::parse_and_validate_with_verifier(
                &unsigned_token(r#"{"alg":"RS256","kid":"k1"}"#, claims),
                &exponent_one.bundles,
                &["audience"],
                &stub
            ),
            Err(JwtSvidError::InvalidAuthorityKeyComponent("e"))
        ));

        assert_eq!(stub.calls.get(), 0, "verifier ran before a policy check");
    }

    #[test]
    fn openssl_verifier_accepts_signed_tokens_end_to_end() {
        for (fixture, alg, header) in [
            (Fixture::es256(), JwtAlg::ES256, HEADER_ES256),
            (
                Fixture::ec(Nid::SECP384R1, "P-384"),
                JwtAlg::ES384,
                r#"{"alg":"ES384","kid":"k1"}"#,
            ),
            (
                Fixture::rsa(),
                JwtAlg::RS256,
                r#"{"alg":"RS256","kid":"k1"}"#,
            ),
            (
                Fixture::rsa(),
                JwtAlg::PS256,
                r#"{"alg":"PS256","kid":"k1"}"#,
            ),
        ] {
            let token = fixture.token(alg, header);
            let svid = JwtSvid::parse_and_validate_with_verifier(
                &token,
                &fixture.bundles,
                &["audience"],
                &OpenSslVerifier,
            )
            .unwrap_or_else(|error| panic!("{alg:?} token rejected: {error:?}"));
            assert_eq!(svid.audience(), &["audience".to_owned()]);
        }
    }

    #[test]
    fn openssl_verifier_rejects_forged_signatures() {
        let fixture = Fixture::es256();
        let token = fixture.token(JwtAlg::ES256, HEADER_ES256);

        // Tampered signature segment.
        let (signed, signature_b64) = token.rsplit_once('.').unwrap();
        let mut signature = Base64UrlUnpadded::decode_vec(signature_b64).unwrap();
        *signature.first_mut().unwrap() ^= 0xFF;
        let tampered = format!("{signed}.{}", b64(&signature));
        assert_invalid_token_kind(
            JwtSvid::parse_and_validate_with_verifier(
                &tampered,
                &fixture.bundles,
                &["audience"],
                &OpenSslVerifier,
            ),
            JwtVerificationErrorKind::InvalidSignature,
        );

        // Well-formed signature by a different key.
        let attacker = Fixture::es256();
        let forged = attacker.token(JwtAlg::ES256, HEADER_ES256);
        assert_invalid_token_kind(
            JwtSvid::parse_and_validate_with_verifier(
                &forged,
                &fixture.bundles,
                &["audience"],
                &OpenSslVerifier,
            ),
            JwtVerificationErrorKind::InvalidSignature,
        );
    }

    #[test]
    #[cfg(not(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs")))]
    fn parse_and_validate_without_a_backend_feature_reports_no_crypto_provider() {
        let bundles = JwtBundleSet::default();
        // The backend is resolved before any parsing: every input reports the
        // same missing backend, including malformed tokens.
        for token in ["", "a.b.c"] {
            assert!(matches!(
                JwtSvid::parse_and_validate(token, &bundles, &["audience"]),
                Err(JwtSvidError::NoCryptoProvider)
            ));
        }
    }
}
