//! Offline JWT-SVID verification through an installed `jsonwebtoken` crypto
//! provider whose verifier does not match the token's algorithm.
//!
//! Installing a process default is process-wide and permanent, so this test
//! lives in its own binary with a single test. It is not run in the
//! `make spiffe-jwt-provider-conflict` lanes, which run only
//! `jwt_crypto_provider`.

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use jsonwebtoken::crypto::{CryptoProvider, JwtVerifier, KeyUtils};
    use jsonwebtoken::errors::{Error, ErrorKind};
    use jsonwebtoken::signature;
    use jsonwebtoken::{Algorithm, DecodingKey};
    use spiffe::{
        JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
    };

    /// Whether the provider's verifier reports another algorithm than the one
    /// requested. It reports one of the same family, so a check that compares
    /// only families would not catch it.
    static MISMATCH: AtomicBool = AtomicBool::new(true);
    static FACTORY_ERROR: AtomicU8 = AtomicU8::new(0);

    /// Accepts every signature and reports a fixed algorithm, standing in for
    /// a misbehaving custom provider.
    struct AcceptAll(Algorithm);

    impl signature::Verifier<Vec<u8>> for AcceptAll {
        fn verify(&self, _msg: &[u8], _signature: &Vec<u8>) -> Result<(), signature::Error> {
            Ok(())
        }
    }

    impl JwtVerifier for AcceptAll {
        fn algorithm(&self) -> Algorithm {
            self.0
        }
    }

    static PROVIDER: CryptoProvider = CryptoProvider {
        signer_factory: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
        verifier_factory: |algorithm: &Algorithm, _key: &DecodingKey| {
            match FACTORY_ERROR.load(Ordering::SeqCst) {
                1 => return Err(ErrorKind::InvalidSignature.into()),
                2 => return Err(ErrorKind::InvalidAlgorithm.into()),
                _ => {}
            }
            let reported = if MISMATCH.load(Ordering::SeqCst) {
                Algorithm::ES384
            } else {
                *algorithm
            };
            Ok::<Box<dyn JwtVerifier>, Error>(Box::new(AcceptAll(reported)))
        },
        key_utils: KeyUtils::new_unimplemented(),
    };

    /// A well-formed ES256 token for a trusted `kid` with a garbage signature.
    fn forged_token() -> (String, JwtBundleSet) {
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "kid": "k1",
            "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
        });
        let mut bundle = JwtBundle::new(TrustDomain::new("example.org").unwrap());
        bundle
            .add_jwk_authority_json(&serde_json::to_vec(&jwk).unwrap())
            .unwrap();

        let header = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#);
        let claims = Base64UrlUnpadded::encode_string(
            br#"{"sub":"spiffe://example.org/w","aud":["receiver"],"exp":4294967295}"#,
        );
        let signature = Base64UrlUnpadded::encode_string(&[7; 64]);
        (
            format!("{header}.{claims}.{signature}"),
            std::iter::once(bundle).collect(),
        )
    }

    #[test]
    fn builtin_path_checks_provider_algorithm_and_preserves_factory_errors() {
        PROVIDER
            .install_default()
            .expect("no jsonwebtoken default installed before this test");
        let (token, bundles) = forged_token();

        // The provider's verifier is for ES384, not the token's ES256: the
        // built-in path rejects it without trusting its verdict.
        let error = JwtSvid::parse_and_validate(&token, &bundles, &["receiver"])
            .expect_err("a verifier for another algorithm must not decide");
        match error {
            JwtSvidError::InvalidToken(error) => {
                assert_eq!(error.kind(), JwtVerificationErrorKind::Other);
            }
            other => panic!("expected InvalidToken(Other), got {other:?}"),
        }

        // Control: the same accept-all verifier reporting the requested
        // algorithm owns the signature decision.
        MISMATCH.store(false, Ordering::SeqCst);
        JwtSvid::parse_and_validate(&token, &bundles, &["receiver"]).unwrap();

        for (mode, kind, source_kind) in [
            (
                1,
                JwtVerificationErrorKind::InvalidSignature,
                ErrorKind::InvalidSignature,
            ),
            (
                2,
                JwtVerificationErrorKind::Other,
                ErrorKind::InvalidAlgorithm,
            ),
        ] {
            FACTORY_ERROR.store(mode, Ordering::SeqCst);
            let error = JwtSvid::parse_and_validate(&token, &bundles, &["receiver"])
                .expect_err("a provider factory error must reject the token");
            let JwtSvidError::InvalidToken(error) = error else {
                panic!("expected InvalidToken, got {error:?}");
            };
            assert_eq!(error.kind(), kind);
            let source = std::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<Error>())
                .expect("the provider factory error must remain available");
            assert_eq!(source.kind(), &source_kind);
        }
    }
}
