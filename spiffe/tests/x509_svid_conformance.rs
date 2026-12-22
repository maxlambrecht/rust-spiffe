//! Runs the spiffe-conformance X.509-SVID vectors against [`verify_chain`].
//!
//! See `testdata/spiffe-conformance/README.md` for the corpus version and its
//! provenance. The results cover that version of the corpus only.
//!
//! [`verify_chain`]: spiffe::svid::x509::verify_chain

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
#[cfg(feature = "x509-verify")]
mod conformance;

#[cfg(test)]
#[cfg(feature = "x509-verify")]
mod tests {
    use crate::conformance::{load, observe, run, text, Operation, Outcome};
    use openssl::base64::decode_block;
    use serde_json::{json, Value};
    use spiffe::svid::x509::{verify_chain, X509VerifyOptions};
    use spiffe::{TrustDomain, X509Bundle, X509BundleSet, X509SvidError};

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/x509-svid.json");
    const MANIFEST_SHA256: &str =
        "2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e";
    const CASES: usize = 26;

    fn certificates(input: &Value, key: &str) -> Vec<Vec<u8>> {
        input
            .get(key)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("`{key}` is not an array in {input}"))
            .iter()
            .map(|encoded| decode_block(encoded.as_str().unwrap()).unwrap())
            .collect()
    }

    /// Verifies the chain with a bundle source that trusts the case's
    /// authorities and no others.
    fn validate_svid(input: &Value) -> Outcome {
        let chain = certificates(input, "chain");
        let authorities = certificates(input, "authorities");
        let authorities: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        let trust_domain = TrustDomain::new(text(input, "trust_domain")).unwrap();
        let mut bundles = X509BundleSet::new();
        bundles.add_bundle(X509Bundle::from_x509_authorities(trust_domain, &authorities).unwrap());
        observe(
            move || {
                let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS);
                verify_chain(&chain, &bundles, &options)
                    .map(|svid| json!(svid.spiffe_id().to_string()))
            },
            is_rejection,
        )
    }

    /// Whether `error` is a verdict on the presented certificate. Other errors,
    /// such as a missing bundle, would pass a case without judging it.
    const fn is_rejection(error: &X509SvidError) -> bool {
        matches!(
            error,
            X509SvidError::Certificate(_)
                | X509SvidError::LeafCertificateHasCaFlag
                | X509SvidError::LeafCertificateHasCrlSign
                | X509SvidError::LeafCertificateHasKeyCertSign
                | X509SvidError::LeafCertificateMissingDigitalSignature
                | X509SvidError::LeafSpiffeIdMissingPath
                | X509SvidError::UnparseableExtension { .. }
                | X509SvidError::InvalidChain(_)
        )
    }

    #[test]
    fn x509_svid_vectors() {
        let operation = Operation {
            name: "validate_svid",
            run: validate_svid,
            setup: &["V-XSVID-001"],
            scored: 14,
            unscored: 12,
        };
        run(&load(MANIFEST, MANIFEST_SHA256), CASES, &[operation]);
    }
}
