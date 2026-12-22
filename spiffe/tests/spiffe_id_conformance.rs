//! Runs the spiffe-conformance SPIFFE ID vectors against [`SpiffeId`] and
//! [`TrustDomain`].
//!
//! See `testdata/spiffe-conformance/README.md` for the corpus version and its
//! provenance. The results cover that version of the corpus only.

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
mod tests {
    use openssl::sha::sha256;
    use serde_json::{json, Value};
    use spiffe::{SpiffeId, TrustDomain};
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/spiffe-id.json");
    const MANIFEST_SHA256: &str =
        "b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3";
    const CASES: usize = 59;
    const SCORED_CASES: usize = 55;
    const UNSCORED_CASES: usize = 4;
    /// Far longer than a parser needs, so that only a hang reaches it.
    const TIMEOUT: Duration = Duration::from_secs(5);

    fn text<'a>(case: &'a Value, key: &str) -> &'a str {
        case.get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("`{key}` is not a string in {case}"))
    }

    /// Runs a parser. Returns the value of an accepted input, or `None` if it
    /// rejects the input.
    type Operation = fn(&str) -> Option<Value>;

    fn parse_id(input: &str) -> Option<Value> {
        SpiffeId::new(input)
            .ok()
            .map(|id| json!({ "trust_domain": id.trust_domain_name(), "path": id.path() }))
    }

    fn parse_trust_domain(input: &str) -> Option<Value> {
        TrustDomain::new(input)
            .ok()
            .map(|trust_domain| json!({ "trust_domain": trust_domain.as_str() }))
    }

    /// The operations this test declares.
    const OPERATIONS: [(&str, Operation); 2] = [
        ("parse_id", parse_id),
        ("parse_trust_domain", parse_trust_domain),
    ];

    /// Runs a parser on its own thread, so that a panic or a hang is an error of
    /// one case and the run goes on. A hung thread is left behind.
    fn call(run: Operation, input: &str) -> Result<Option<Value>, RecvTimeoutError> {
        let (sender, receiver) = mpsc::channel();
        let input = input.to_owned();
        thread::spawn(move || sender.send(run(&input)));
        receiver.recv_timeout(TIMEOUT)
    }

    #[test]
    fn spiffe_id_vectors() {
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

        for (name, _) in OPERATIONS {
            assert!(
                manifest.pointer(&format!("/operations/{name}")).is_some(),
                "the manifest has no operation `{name}`"
            );
        }

        let mut ids = BTreeSet::new();
        let mut passed = 0;
        let mut failures = Vec::new();
        let mut unscored = Vec::new();

        for case in manifest.get("cases").and_then(Value::as_array).unwrap() {
            if case.get("retired").is_some() {
                continue;
            }
            let id = text(case, "id");
            assert!(ids.insert(id), "duplicate case {id}");
            let operation = text(case, "operation");
            let input = text(case, "input");

            // Before the unscored branch, so an unknown operation always fails.
            let (_, run) = OPERATIONS
                .into_iter()
                .find(|(name, _)| *name == operation)
                .unwrap_or_else(|| panic!("{id}: unknown operation `{operation}`"));

            let expected = match case.get("expected") {
                Some(Value::Null) => {
                    unscored.push(id);
                    continue;
                }
                Some(Value::String(expected)) if expected == "accept" => {
                    Some(case.get("value").cloned().unwrap())
                }
                Some(Value::String(expected)) if expected == "reject" => None,
                other => panic!("{id}: unknown expectation {other:?}"),
            };

            match call(run, input) {
                Ok(observed) if observed == expected => passed += 1,
                Ok(observed) => failures.push(format!(
                    "{id} {operation} {input:?}: expected {expected:?}, got {observed:?}"
                )),
                // A panic disconnects the channel; a hang times out.
                Err(error) => failures.push(format!(
                    "{id} {operation} {input:?}: expected {expected:?}, got error ({error:?})"
                )),
            }
        }

        println!(
            "spiffe-conformance v0.4.0 spiffe-id, operations parse_id and parse_trust_domain: \
             {passed} of {} scored cases passed (0 known failures, {} unexpected failures); \
             {} unscored ({}); 0 unsupported",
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
