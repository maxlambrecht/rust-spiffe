//! Runs the cases of a spiffe-conformance manifest and reports the counts.
//!
//! Follows the corpus integration guide. There is no known-failure list, so any
//! scored case that doesn't pass fails the test.

use openssl::sha::sha256;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::{self, Debug, Display, Formatter, Write as _};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// The corpus tag of the vendored manifests.
const CORPUS: &str = "v0.5.0";
/// Far longer than an operation needs, so that only a hang reaches it.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The result of running an operation on the input of a case.
pub(crate) enum Outcome {
    /// The operation succeeded and returned this value.
    Accepted(Value),
    /// The operation returned an error that is a verdict on the input.
    Rejected(String),
    /// Anything else: another error, a panic or a hang.
    Error(String),
}

impl Display for Outcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted(value) => write!(f, "accepted {value}"),
            Self::Rejected(error) => write!(f, "rejected: {error}"),
            Self::Error(error) => write!(f, "error: {error}"),
        }
    }
}

/// An operation that a test declares.
pub(crate) struct Operation {
    pub name: &'static str,
    /// Runs the operation on the `input` of a case.
    pub run: fn(&Value) -> Outcome,
    /// The cases that must be accepted, or a rejection proves nothing.
    pub setup: &'static [&'static str],
    pub scored: usize,
    pub unscored: usize,
}

/// Returns the string `key` of `value`.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("`{key}` is not a string in {value}"))
}

/// Parses a manifest after checking that it is the expected one.
pub(crate) fn load(manifest: &[u8], expected_sha256: &str) -> Value {
    let digest = sha256(manifest)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
    assert_eq!(
        digest, expected_sha256,
        "the vendored manifest was modified"
    );

    let manifest: Value = serde_json::from_slice(manifest).unwrap();
    assert_eq!(manifest.get("format_version"), Some(&json!(1)));
    manifest
}

/// Returns the cases of a manifest that aren't retired.
pub(crate) fn cases(manifest: &Value) -> Vec<&Value> {
    manifest
        .get("cases")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter(|case| case.get("retired").is_none())
        .collect()
}

/// Makes one call to the library on its own thread, so that a panic or a hang in
/// it is an error of one case. A hung thread is left behind.
///
/// Prepare the input outside `call`: a failure to do so fails the run.
pub(crate) fn observe<E: Debug + Send + 'static>(
    call: impl FnOnce() -> Result<Value, E> + Send + 'static,
    is_rejection: impl FnOnce(&E) -> bool,
) -> Outcome {
    let (sender, receiver) = mpsc::channel();
    // The send fails only after a timeout, which the receiver has reported.
    thread::spawn(move || drop(sender.send(call())));
    match receiver.recv_timeout(TIMEOUT) {
        Ok(Ok(value)) => Outcome::Accepted(value),
        Ok(Err(error)) if is_rejection(&error) => Outcome::Rejected(format!("{error:?}")),
        Ok(Err(error)) => Outcome::Error(format!("{error:?}")),
        Err(mpsc::RecvTimeoutError::Disconnected) => Outcome::Error("panic".to_owned()),
        Err(mpsc::RecvTimeoutError::Timeout) => Outcome::Error("timeout".to_owned()),
    }
}

/// Runs the setup cases of an operation.
fn check_setup(operation: &Operation, cases: &[&Value]) {
    for id in operation.setup {
        let case = cases
            .iter()
            .find(|case| text(case, "id") == *id)
            .unwrap_or_else(|| panic!("the manifest has no case {id}"));
        assert_eq!(text(case, "operation"), operation.name, "{id}");
        let outcome = (operation.run)(case.get("input").unwrap());
        assert!(
            matches!(outcome, Outcome::Accepted(_)),
            "setup check failed, so there are no counts: {id} was not accepted, got {outcome}"
        );
    }
}

/// Whether a scored case passes.
fn passes(case: &Value, outcome: &Outcome) -> bool {
    match text(case, "expected") {
        "accept" => {
            matches!(outcome, Outcome::Accepted(value) if case.get("value") == Some(value))
        }
        "reject" => matches!(outcome, Outcome::Rejected(_)),
        other => panic!("unknown expectation `{other}` in {case}"),
    }
}

/// Runs the setup cases of `operations`, then their scored cases. Prints the
/// error behind each rejection and the counts, and fails unless every scored
/// case passes and the counts are the expected ones.
pub(crate) fn run(manifest: &Value, case_count: usize, operations: &[Operation]) {
    let is_known = |name| {
        manifest
            .get("operations")
            .is_some_and(|all| all.get(name).is_some())
    };
    for operation in operations {
        let name = operation.name;
        assert!(is_known(name), "the manifest has no operation `{name}`");
    }

    let cases = cases(manifest);
    let ids: BTreeSet<_> = cases.iter().map(|case| text(case, "id")).collect();
    assert_eq!(ids.len(), cases.len(), "duplicate case ID");
    assert_eq!(cases.len(), case_count, "case count changed");

    for operation in operations {
        check_setup(operation, &cases);
    }

    let mut scored = 0;
    let mut failures = Vec::new();
    let mut unscored = Vec::new();
    for operation in operations {
        let (skipped, run): (Vec<&Value>, Vec<&Value>) = cases
            .iter()
            .filter(|case| text(case, "operation") == operation.name)
            .partition(|case| case.get("expected") == Some(&Value::Null));
        assert_eq!(
            (run.len(), skipped.len()),
            (operation.scored, operation.unscored),
            "{}: scored or unscored case count changed",
            operation.name
        );
        scored += run.len();
        unscored.extend(skipped.into_iter().map(|case| text(case, "id")));

        for case in run {
            let id = text(case, "id");
            let outcome = (operation.run)(case.get("input").unwrap());
            if matches!(outcome, Outcome::Rejected(_)) {
                println!("{id} {outcome}");
            }
            if !passes(case, &outcome) {
                let expected = case.get("value").map_or_else(
                    || "a rejection".to_owned(),
                    |value| format!("accepted {value}"),
                );
                failures.push(format!("{id}: expected {expected}, got {outcome}"));
            }
        }
    }

    let names: Vec<_> = operations.iter().map(|operation| operation.name).collect();
    let unsupported: Vec<_> = cases
        .iter()
        .filter(|case| !names.contains(&text(case, "operation")))
        .collect();
    for case in &unsupported {
        let name = text(case, "operation");
        assert!(is_known(name), "unknown operation `{name}` in {case}");
    }
    let unsupported_scored = unsupported
        .iter()
        .filter(|case| case.get("expected") != Some(&Value::Null))
        .count();

    println!(
        "spiffe-conformance {CORPUS} {}, {} {}: {} of {scored} scored cases passed \
         (0 known failures, {} unexpected failures); {} unscored ({}); \
         {} unsupported, {unsupported_scored} of them scored",
        text(manifest, "group"),
        if names.len() == 1 {
            "operation"
        } else {
            "operations"
        },
        names.join(" and "),
        scored - failures.len(),
        failures.len(),
        unscored.len(),
        unscored.join(", "),
        unsupported.len(),
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
