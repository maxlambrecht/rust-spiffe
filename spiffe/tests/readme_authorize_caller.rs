//! Runs the example that `README.md` and the documentation of
//! [`JwtSvid::parse_and_validate`] show, and checks that both show the code in
//! `readme/authorize_caller.rs`.
//!
//! [`JwtSvid::parse_and_validate`]: spiffe::JwtSvid::parse_and_validate

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
mod tests {
    use serde_json::Value;
    use spiffe::{JwtBundleSet, JwtSvidError, TrustDomain};

    include!("readme/authorize_caller.rs");

    const EXAMPLE: &str = include_str!("readme/authorize_caller.rs");
    const VECTORS: &str = include_str!("testdata/spiffe-conformance/bundle-selection.json");

    /// Returns the token of a conformance case, and the case's bundles: those of
    /// `example.org` and `example.com`.
    fn case(id: &str) -> (String, JwtBundleSet) {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let cases = vectors.get("cases").and_then(Value::as_array).unwrap();
        let case = cases
            .iter()
            .find(|case| case.get("id").and_then(Value::as_str) == Some(id))
            .unwrap();
        let token = case.pointer("/input/token").and_then(Value::as_str);
        let bundles = case.pointer("/input/bundles").and_then(Value::as_object);
        let bundles = bundles.unwrap().iter().map(|(trust_domain, jwk_set)| {
            let trust_domain = TrustDomain::new(trust_domain).unwrap();
            JwtBundle::from_jwt_authorities(trust_domain, jwk_set.to_string().as_bytes()).unwrap()
        });
        (token.unwrap().to_owned(), bundles.collect())
    }

    #[test]
    fn accepts_only_the_expected_caller_and_audience() {
        let allowed = SpiffeId::new("spiffe://example.org/workload").unwrap();

        let (token, bundles) = case("V-BNDL-001");
        authorize_caller(&token, "reports", &allowed, &bundles).unwrap();

        let error = authorize_caller(&token, "billing", &allowed, &bundles).unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(JwtSvidError::InvalidAudience { .. })
        ));

        // Valid, but issued to another workload of the same trust domain.
        let other = SpiffeId::new("spiffe://example.org/another").unwrap();
        let error = authorize_caller(&token, "reports", &other, &bundles).unwrap_err();
        assert_eq!(
            error.to_string(),
            "spiffe://example.org/workload is not allowed"
        );

        // Valid, but issued to a workload of another trust domain.
        let (token, bundles) = case("V-BNDL-002");
        JwtSvid::parse_and_validate(&token, &bundles, &["reports"]).unwrap();
        let error = authorize_caller(&token, "reports", &allowed, &bundles).unwrap_err();
        assert_eq!(
            error.to_string(),
            "spiffe://example.com/workload is not allowed"
        );
    }

    #[test]
    fn documentation_shows_the_tested_code() {
        let readme = include_str!("../README.md");
        assert!(readme.contains(&format!("```rust\n{EXAMPLE}```\n")));

        let rustdoc = include_str!("../src/svid/jwt/mod.rs")
            .replace("    /// ", "")
            .replace("    ///\n", "\n");
        assert!(rustdoc.contains(&format!("```\n{EXAMPLE}```\n")));
    }
}
