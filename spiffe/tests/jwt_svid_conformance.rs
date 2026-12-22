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
mod tests {
    use openssl::sha::sha256;
    use serde_json::{json, Value};
    use spiffe::{
        JwtBundle, JwtBundleSet, JwtSvid, JwtSvidError, JwtVerificationErrorKind, TrustDomain,
    };
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/jwt-svid.json");
    const MANIFEST_SHA256: &str =
        "fd305364865dc5b302430c45dbcdf4b302b2b2b21d28e5d006e09960c75e5b1d";
    /// The operation this test declares.
    const OPERATION: &str = "validate_jwt_svid";
    /// The conforming token. It must be accepted, or a rejection proves nothing.
    const SETUP_CASE: &str = "V-JSVID-001";
    const CASES: usize = 34;
    const SCORED_CASES: usize = 25;
    const UNSCORED_CASES: usize = 9;
    /// Far longer than a validation needs, so that only a hang reaches it.
    const TIMEOUT: Duration = Duration::from_secs(5);

    /// The result of one call, or why there is none.
    type Observed = Result<Result<JwtSvid, JwtSvidError>, RecvTimeoutError>;

    fn text<'a>(value: &'a Value, key: &str) -> &'a str {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("`{key}` is not a string in {value}"))
    }

    fn authorities(case: &Value) -> &Vec<Value> {
        case.pointer("/input/jwt_authorities/keys")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("no JWT authorities in {case}"))
    }

    /// Returns a bundle source that trusts the case's authorities and no others.
    fn bundles(case: &Value) -> JwtBundleSet {
        let input = case.get("input").unwrap();
        let mut bundle = JwtBundle::new(TrustDomain::new(text(input, "trust_domain")).unwrap());
        for jwk in authorities(case) {
            bundle
                .add_jwk_authority_json(&serde_json::to_vec(jwk).unwrap())
                .unwrap();
        }
        let mut bundles = JwtBundleSet::new();
        bundles.add_bundle(bundle);
        bundles
    }

    /// Runs `validate_jwt_svid` on a case.
    ///
    /// Only the validation runs on its own thread, so that a panic or a hang in
    /// it is an error of one case. A failure to prepare its input fails the run.
    /// A hung thread is left behind.
    fn validate_jwt_svid(case: &Value) -> Observed {
        let input = case.get("input").unwrap();
        let token = text(input, "token").to_owned();
        let audience = text(input, "audience").to_owned();
        let bundles = bundles(case);
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = JwtSvid::parse_and_validate(&token, &bundles, &[audience]);
            // Fails only after a timeout, which the receiver has reported.
            drop(sender.send(result));
        });
        receiver.recv_timeout(TIMEOUT)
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

    #[test]
    fn jwt_svid_vectors() {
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
            .copied()
            .find(|case| text(case, "id") == SETUP_CASE)
            .unwrap_or_else(|| panic!("the manifest has no case {SETUP_CASE}"));
        let observed = validate_jwt_svid(setup);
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
            // `is_rejection` relies on it.
            assert_eq!(
                authorities(case),
                authorities(setup),
                "{id}: the setup check used other authorities"
            );

            match validate_jwt_svid(case) {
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
            "spiffe-conformance v0.4.0 jwt-svid, operation {OPERATION}: {passed} of {} scored \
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
