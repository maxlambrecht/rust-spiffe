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
mod tests {
    use base64ct::{Base64, Encoding as _};
    use openssl::sha::sha256;
    use serde_json::{json, Value};
    use spiffe::svid::x509::{verify_chain, VerifiedX509Svid, X509VerifyOptions};
    use spiffe::{TrustDomain, X509Bundle, X509BundleSet, X509SvidError};
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/x509-svid.json");
    const MANIFEST_SHA256: &str =
        "2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e";
    /// The operation this test declares.
    const OPERATION: &str = "validate_svid";
    /// The conforming leaf. It must be accepted, or a rejection proves nothing.
    const SETUP_CASE: &str = "V-XSVID-001";
    const CASES: usize = 26;
    const SCORED_CASES: usize = 14;
    const UNSCORED_CASES: usize = 12;
    /// Far longer than a verification needs, so that only a hang reaches it.
    const TIMEOUT: Duration = Duration::from_secs(5);

    /// The result of one call, or why there is none.
    type Observed = Result<Result<VerifiedX509Svid, X509SvidError>, RecvTimeoutError>;

    fn text<'a>(value: &'a Value, key: &str) -> &'a str {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("`{key}` is not a string in {value}"))
    }

    fn certificates(input: &Value, key: &str) -> Vec<Vec<u8>> {
        input
            .get(key)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("`{key}` is not an array in {input}"))
            .iter()
            .map(|encoded| {
                let encoded = encoded.as_str().unwrap();
                let mut der = vec![0; encoded.len()];
                let length = Base64::decode(encoded, &mut der).unwrap().len();
                der.truncate(length);
                der
            })
            .collect()
    }

    /// Returns the chain a case presents, and a bundle source that trusts the
    /// case's authorities and no others.
    fn prepare(case: &Value) -> (Vec<Vec<u8>>, X509BundleSet) {
        let input = case.get("input").unwrap();
        let chain = certificates(input, "chain");
        let authorities = certificates(input, "authorities");
        let authorities: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        let trust_domain = TrustDomain::new(text(input, "trust_domain")).unwrap();
        let mut bundles = X509BundleSet::new();
        bundles.add_bundle(X509Bundle::from_x509_authorities(trust_domain, &authorities).unwrap());
        (chain, bundles)
    }

    /// Runs `validate_svid` on a case.
    ///
    /// Only the verification runs on its own thread, so that a panic or a hang
    /// in it is an error of one case. A failure to prepare its input fails the
    /// run. A hung thread is left behind.
    fn validate_svid(case: &Value) -> Observed {
        let (chain, bundles) = prepare(case);
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let options = X509VerifyOptions::new(webpki::ALL_VERIFICATION_ALGS);
            sender.send(verify_chain(&chain, &bundles, &options))
        });
        receiver.recv_timeout(TIMEOUT)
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
        let digest = sha256(MANIFEST)
            .iter()
            .fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").unwrap();
                hex
            });
        assert_eq!(
            digest, MANIFEST_SHA256,
            "the vendored manifest was modified"
        );

        let manifest: Value = serde_json::from_slice(MANIFEST).unwrap();
        assert_eq!(manifest.get("format_version"), Some(&json!(1)));
        assert!(
            manifest
                .pointer(&format!("/operations/{OPERATION}"))
                .is_some(),
            "the manifest has no operation `{OPERATION}`"
        );

        let cases: Vec<&Value> = manifest
            .get("cases")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter(|case| case.get("retired").is_none())
            .collect();

        let setup = cases
            .iter()
            .find(|case| text(case, "id") == SETUP_CASE)
            .unwrap_or_else(|| panic!("the manifest has no case {SETUP_CASE}"));
        let observed = validate_svid(setup);
        assert!(
            matches!(observed, Ok(Ok(_))),
            "setup check failed, so there are no counts: {SETUP_CASE} was not accepted: \
             {observed:?}"
        );

        let mut ids = BTreeSet::new();
        let mut passed = 0;
        let mut failures = Vec::new();
        let mut unscored = Vec::new();

        for case in cases {
            let id = text(case, "id");
            assert!(ids.insert(id), "duplicate case {id}");
            // Before the unscored branch, so an unknown operation always fails.
            let operation = text(case, "operation");
            assert_eq!(operation, OPERATION, "{id}: unknown operation");

            match case.get("expected") {
                Some(Value::Null) => {
                    unscored.push(id);
                    continue;
                }
                Some(Value::String(expected)) if expected == "reject" => {}
                other => panic!("{id}: unknown expectation {other:?}"),
            }

            match validate_svid(case) {
                Ok(Err(error)) if is_rejection(&error) => passed += 1,
                Ok(Ok(svid)) => failures.push(format!(
                    "{id}: expected a rejection, accepted as {}",
                    svid.spiffe_id()
                )),
                Ok(Err(error)) => {
                    failures.push(format!("{id}: expected a rejection, got error {error:?}"));
                }
                // A panic disconnects the channel; a hang times out.
                Err(error) => {
                    failures.push(format!("{id}: expected a rejection, got error ({error:?})"));
                }
            }
        }

        println!(
            "spiffe-conformance v0.3.0 x509-svid, operation {OPERATION}: {passed} of {} scored \
             cases passed (0 known failures, {} unexpected failures); {} unscored ({}); \
             0 unsupported",
            passed + failures.len(),
            failures.len(),
            unscored.len(),
            unscored.join(", "),
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert_eq!(ids.len(), CASES, "case count changed");
        assert_eq!(passed, SCORED_CASES, "scored case count changed");
        assert_eq!(
            unscored.len(),
            UNSCORED_CASES,
            "unscored case count changed"
        );
    }
}
