//! Runs the spiffe-conformance bundle selection vectors against
//! [`JwtSvid::parse_and_validate`] and [`verify_chain`], each with the features
//! that provide it.
//!
//! See `testdata/spiffe-conformance/README.md` for the corpus version and its
//! provenance. The results cover that version of the corpus only.
//!
//! [`JwtSvid::parse_and_validate`]: spiffe::JwtSvid::parse_and_validate
//! [`verify_chain`]: spiffe::svid::x509::verify_chain

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(any(
    feature = "jwt-verify-rust-crypto",
    feature = "jwt-verify-aws-lc-rs",
    feature = "x509-verify"
))]
mod conformance;

#[cfg(test)]
#[cfg(any(
    feature = "jwt-verify-rust-crypto",
    feature = "jwt-verify-aws-lc-rs",
    feature = "x509-verify"
))]
mod tests {
    use crate::conformance::{load, run};
    use serde_json::{Map, Value};

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/bundle-selection.json");
    const MANIFEST_SHA256: &str =
        "c0116ecd288cc62745c6077e5f95658c58d5c16822dfe1ceac124f93d180a98f";
    const CASES: usize = 19;

    /// Returns the bundles of a case, by the name of their trust domain.
    fn bundles(input: &Value) -> Map<String, Value> {
        input
            .get("bundles")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("no bundles in {input}"))
            .clone()
    }

    /// Returns the trust domain name of a SPIFFE ID, without using the library.
    fn trust_domain_name(spiffe_id: &str) -> String {
        let (name, _path) = spiffe_id
            .strip_prefix("spiffe://")
            .and_then(|rest| rest.split_once('/'))
            .unwrap_or_else(|| panic!("no trust domain and path in {spiffe_id}"));
        name.to_owned()
    }

    #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
    mod jwt {
        use super::{bundles, trust_domain_name};
        use crate::conformance::{observe, text, Operation, Outcome};
        use base64ct::{Base64UrlUnpadded, Encoding as _};
        use serde_json::{json, Map, Value};
        use spiffe::{
            JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
        };

        pub(super) const OPERATION: Operation = Operation {
            name: "validate_jwt_with_bundles",
            run: validate_jwt_with_bundles,
            // A token for each trust domain.
            setup: &["V-BNDL-001", "V-BNDL-002"],
            scored: 8,
            unscored: 2,
        };

        fn keys(jwk_set: &Value) -> &Vec<Value> {
            jwk_set.get("keys").and_then(Value::as_array).unwrap()
        }

        /// Loads every bundle, including one without keys.
        fn bundle_set(bundles: &Map<String, Value>) -> JwtBundleSet {
            bundles
                .iter()
                .map(|(name, jwk_set)| {
                    let mut bundle = JwtBundle::new(TrustDomain::new(name).unwrap());
                    for jwk in keys(jwk_set) {
                        bundle
                            .add_jwk_authority_json(&serde_json::to_vec(jwk).unwrap())
                            .unwrap();
                    }
                    bundle
                })
                .collect()
        }

        fn validate_jwt_with_bundles(input: &Value) -> Outcome {
            let token = text(input, "token").to_owned();
            let audience = text(input, "audience").to_owned();
            let bundles = bundles(input);
            let judged = (token.clone(), bundles.clone());
            observe(
                move || {
                    // Loading the bundles is part of the operation: a refusal
                    // panics, which is an error of the case.
                    JwtSvid::parse_and_validate(&token, &bundle_set(&bundles), &[audience])
                        .map(|svid| json!(svid.spiffe_id().to_string()))
                },
                |error| is_rejection(error, &judged.0, &judged.1),
            )
        }

        /// Decodes a segment of a token, without using the library.
        fn segment(token: &str, index: usize) -> Value {
            let encoded = token.split('.').nth(index).unwrap();
            let mut buffer = vec![0; encoded.len()];
            serde_json::from_slice(Base64UrlUnpadded::decode(encoded, &mut buffer).unwrap())
                .unwrap()
        }

        /// Whether `error` says that the bundle of the subject's trust domain
        /// doesn't authenticate the token: there is no such bundle, it has no
        /// key with the token's `kid`, or that key doesn't verify the signature.
        ///
        /// The first two count only if the case's own bundles agree. Every token
        /// passes the other checks, so any other error is unexpected.
        fn is_rejection(error: &JwtSvidError, token: &str, bundles: &Map<String, Value>) -> bool {
            let trust_domain = trust_domain_name(text(&segment(token, 1), "sub"));
            let bundle = bundles.get(&trust_domain);
            match error {
                JwtSvidError::BundleNotFound(missing) => {
                    missing.as_str() == trust_domain && bundle.is_none()
                }
                JwtSvidError::AuthorityNotFound(kid) => {
                    kid == text(&segment(token, 0), "kid")
                        && bundle
                            .is_some_and(|set| keys(set).iter().all(|jwk| text(jwk, "kid") != kid))
                }
                JwtSvidError::InvalidToken(error) => {
                    error.kind() == JwtVerificationErrorKind::InvalidSignature
                }
                _ => false,
            }
        }
    }

    #[cfg(feature = "x509-verify")]
    mod x509 {
        use super::{bundles, trust_domain_name};
        use crate::conformance::{observe, Operation, Outcome};
        use openssl::base64::decode_block;
        use openssl::x509::X509;
        use serde_json::{json, Map, Value};
        use spiffe::svid::x509::{verify_chain, X509VerificationErrorKind, X509VerifyOptions};
        use spiffe::{TrustDomain, X509Bundle, X509BundleSet, X509SvidError};

        pub(super) const OPERATION: Operation = Operation {
            name: "validate_x509_with_bundles",
            run: validate_x509_with_bundles,
            // A leaf for each trust domain.
            setup: &["V-BNDL-050", "V-BNDL-051"],
            scored: 7,
            unscored: 2,
        };

        fn certificates(encoded: &Value) -> Vec<Vec<u8>> {
            encoded
                .as_array()
                .unwrap()
                .iter()
                .map(|encoded| decode_block(encoded.as_str().unwrap()).unwrap())
                .collect()
        }

        /// Loads every bundle.
        fn bundle_set(bundles: &Map<String, Value>) -> X509BundleSet {
            bundles
                .iter()
                .map(|(name, authorities)| {
                    let authorities = certificates(authorities);
                    let authorities: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
                    X509Bundle::from_x509_authorities(TrustDomain::new(name).unwrap(), &authorities)
                        .unwrap()
                })
                .collect()
        }

        fn validate_x509_with_bundles(input: &Value) -> Outcome {
            let chain = certificates(input.get("chain").unwrap());
            let leaf = chain.first().unwrap().clone();
            let bundles = bundles(input);
            let judged = bundles.clone();
            observe(
                move || {
                    // Loading the bundles is part of the operation: a refusal
                    // panics, which is an error of the case.
                    let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS);
                    verify_chain(&chain, &bundle_set(&bundles), &options)
                        .map(|svid| json!(svid.spiffe_id().to_string()))
                },
                |error| is_rejection(error, &leaf, &judged),
            )
        }

        /// Returns the trust domain name of a leaf, without using the library.
        fn leaf_trust_domain(leaf: &[u8]) -> String {
            let names = X509::from_der(leaf).unwrap().subject_alt_names().unwrap();
            trust_domain_name(names.iter().find_map(|name| name.uri()).unwrap())
        }

        /// Whether `error` says that the bundle of the leaf's trust domain
        /// doesn't authenticate the chain: there is no such bundle, or no path
        /// leads to one of its authorities.
        ///
        /// The first counts only if the case has no such bundle either. Every
        /// chain passes the other checks, so any other error is unexpected.
        fn is_rejection(error: &X509SvidError, leaf: &[u8], bundles: &Map<String, Value>) -> bool {
            match error {
                X509SvidError::BundleNotFound(missing) => {
                    let trust_domain = leaf_trust_domain(leaf);
                    missing.as_str() == trust_domain && !bundles.contains_key(&trust_domain)
                }
                X509SvidError::InvalidChain(error) => matches!(
                    error.kind(),
                    X509VerificationErrorKind::UnknownIssuer
                        | X509VerificationErrorKind::InvalidSignature
                ),
                _ => false,
            }
        }
    }

    #[test]
    fn bundle_selection_vectors() {
        let operations = [
            #[cfg(any(feature = "jwt-verify-rust-crypto", feature = "jwt-verify-aws-lc-rs"))]
            jwt::OPERATION,
            #[cfg(feature = "x509-verify")]
            x509::OPERATION,
        ];
        run(&load(MANIFEST, MANIFEST_SHA256), CASES, &operations);
    }
}
