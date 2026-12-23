//! Offline JWT-SVID verification when the JWT library has no unambiguous
//! crypto provider.
//!
//! Both `jsonwebtoken` backends can be compiled in at once: by enabling both
//! of spiffe's `jwt-verify-*` features, or because another crate in the build
//! enables `jsonwebtoken`'s other backend and Cargo unifies the features.
//! `make spiffe-jwt-provider-conflict` runs this binary in those
//! configurations with `SPIFFE_TEST_JWT_PROVIDER_CONFLICT=1`; the ordinary
//! lanes run it without. Only this binary runs there, because the unit tests
//! sign tokens through `jsonwebtoken`'s process default.

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use jsonwebtoken::crypto::CryptoProvider;
    use spiffe::{
        JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
    };

    const CONFLICT_ENV: &str = "SPIFFE_TEST_JWT_PROVIDER_CONFLICT";

    /// A well-formed ES256 token for a trusted `kid` with a garbage signature:
    /// what an unauthenticated client can send.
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

    /// Verifies a token that must not verify, and returns the error.
    fn verification_error(token: &str, bundles: &JwtBundleSet) -> JwtSvidError {
        catch_unwind(AssertUnwindSafe(|| {
            JwtSvid::parse_and_validate(token, bundles, &["receiver"])
        }))
        .expect("parse_and_validate must return an error, not panic")
        .expect_err("a forged token must not verify")
    }

    fn assert_invalid_signature(error: JwtSvidError) {
        match error {
            JwtSvidError::InvalidToken(error) => {
                assert_eq!(error.kind(), JwtVerificationErrorKind::InvalidSignature);
            }
            other => panic!("expected InvalidToken(InvalidSignature), got {other:?}"),
        }
    }

    #[test]
    fn verification_without_unambiguous_provider_returns_error() {
        let conflict = std::env::var_os(CONFLICT_ENV).is_some();
        // The lane sets up the configuration; check that it took effect.
        assert_eq!(
            CryptoProvider::try_get_default().is_none(),
            conflict,
            "{CONFLICT_ENV} must be set exactly when both jsonwebtoken backends are enabled"
        );

        let (token, bundles) = forged_token();
        if !conflict {
            assert_invalid_signature(verification_error(&token, &bundles));
            return;
        }

        // Every call, for any input, reports the configuration.
        for input in [token.as_str(), "a.b.c", ""] {
            assert!(
                matches!(
                    verification_error(input, &bundles),
                    JwtSvidError::AmbiguousCryptoProvider
                ),
                "input {input:?}"
            );
        }

        // An application that installed a jsonwebtoken process default keeps
        // working: the ambiguity check must be no broader than the panic it
        // replaced. Installing one isn't a supported way to configure spiffe.
        #[cfg(feature = "jwt-verify-rust-crypto")]
        let provider = &jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER;
        #[cfg(not(feature = "jwt-verify-rust-crypto"))]
        let provider = &jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER;
        provider.install_default().unwrap();
        assert_invalid_signature(verification_error(&token, &bundles));
    }
}
