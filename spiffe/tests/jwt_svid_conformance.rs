//! Runs the spiffe-conformance JWT-SVID vectors against
//! [`JwtSvid::parse_and_validate`].
//!
//! See `testdata/spiffe-conformance/README.md` for the corpus version and its
//! provenance. The results cover that version of the corpus only.
//!
//! [`JwtSvid::parse_and_validate`]: spiffe::JwtSvid::parse_and_validate

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod conformance;

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod tests {
    use crate::conformance::{cases, load, observe, run, text, Operation, Outcome};
    use serde_json::{json, Value};
    use spiffe::{
        JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
    };

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/jwt-svid.json");
    const MANIFEST_SHA256: &str =
        "fd305364865dc5b302430c45dbcdf4b302b2b2b21d28e5d006e09960c75e5b1d";
    /// The conforming token.
    const SETUP_CASE: &str = "V-JSVID-001";
    const CASES: usize = 34;

    fn authorities(input: &Value) -> &Vec<Value> {
        input
            .pointer("/jwt_authorities/keys")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("no JWT authorities in {input}"))
    }

    /// Validates the token with a bundle source that trusts the case's
    /// authorities and no others.
    fn validate_jwt_svid(input: &Value) -> Outcome {
        let token = text(input, "token").to_owned();
        let audience = text(input, "audience").to_owned();
        let mut bundle = JwtBundle::new(TrustDomain::new(text(input, "trust_domain")).unwrap());
        for jwk in authorities(input) {
            bundle
                .add_jwk_authority_json(&serde_json::to_vec(jwk).unwrap())
                .unwrap();
        }
        let mut bundles = JwtBundleSet::new();
        bundles.add_bundle(bundle);
        observe(
            move || {
                JwtSvid::parse_and_validate(&token, &bundles, &[audience])
                    .map(|svid| json!(svid.spiffe_id().to_string()))
            },
            is_rejection,
        )
    }

    /// Whether `error` is a verdict on the presented token. Other errors, such
    /// as a missing bundle or an unusable authority, would pass a case without
    /// judging it.
    ///
    /// `AuthorityCurveMismatch` and `JwtVerificationErrorKind::Other` can also
    /// come from the authority key. Here they can't: the setup check accepts a
    /// token under the same key, so what doesn't fit is the token's `alg` or
    /// the length of its signature.
    const fn is_rejection(error: &JwtSvidError) -> bool {
        match error {
            JwtSvidError::InvalidJwtFormat
            | JwtSvidError::InvalidBase64
            | JwtSvidError::InvalidJoseHeader(_)
            | JwtSvidError::InvalidJson(_)
            | JwtSvidError::UnsupportedAlgorithm
            | JwtSvidError::AuthorityCurveMismatch(_)
            | JwtSvidError::InvalidAudience { .. } => true,
            JwtSvidError::InvalidToken(error) => matches!(
                error.kind(),
                JwtVerificationErrorKind::Expired
                    | JwtVerificationErrorKind::InvalidSignature
                    | JwtVerificationErrorKind::Other
            ),
            _ => false,
        }
    }

    /// `is_rejection` relies on this.
    fn assert_same_authorities(manifest: &Value) {
        let cases = cases(manifest);
        let setup = cases
            .iter()
            .find(|case| text(case, "id") == SETUP_CASE)
            .unwrap();
        for case in &cases {
            if case.get("expected") != Some(&Value::Null) {
                assert_eq!(
                    authorities(case.get("input").unwrap()),
                    authorities(setup.get("input").unwrap()),
                    "{}: the setup check uses other authorities",
                    text(case, "id")
                );
            }
        }
    }

    #[test]
    fn jwt_svid_vectors() {
        let manifest = load(MANIFEST, MANIFEST_SHA256);
        assert_same_authorities(&manifest);
        let operation = Operation {
            name: "validate_jwt_svid",
            run: validate_jwt_svid,
            setup: &[SETUP_CASE],
            scored: 25,
            unscored: 9,
        };
        run(&manifest, CASES, &[operation]);
    }
}
