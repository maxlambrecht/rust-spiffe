//! Runs the spiffe-conformance SPIFFE ID vectors against [`SpiffeId`] and
//! [`TrustDomain`].
//!
//! See `testdata/spiffe-conformance/README.md` for the corpus version and its
//! provenance. The results cover that version of the corpus only.
//!
//! [`SpiffeId`]: spiffe::SpiffeId
//! [`TrustDomain`]: spiffe::TrustDomain

#![allow(
    unused_crate_dependencies,
    reason = "used in other test and library targets"
)]

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod tests {
    use crate::conformance::{load, observe, run, Operation, Outcome};
    use serde_json::{json, Value};
    use spiffe::{SpiffeId, TrustDomain};

    const MANIFEST: &[u8] = include_bytes!("testdata/spiffe-conformance/spiffe-id.json");
    const MANIFEST_SHA256: &str =
        "b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3";
    const CASES: usize = 59;

    fn parse_id(input: &Value) -> Outcome {
        let input = input.as_str().unwrap().to_owned();
        observe(
            move || {
                SpiffeId::new(&input)
                    .map(|id| json!({ "trust_domain": id.trust_domain_name(), "path": id.path() }))
            },
            |_| true,
        )
    }

    fn parse_trust_domain(input: &Value) -> Outcome {
        let input = input.as_str().unwrap().to_owned();
        observe(
            move || {
                TrustDomain::new(&input)
                    .map(|trust_domain| json!({ "trust_domain": trust_domain.as_str() }))
            },
            |_| true,
        )
    }

    #[test]
    fn spiffe_id_vectors() {
        let operations = [
            Operation {
                name: "parse_id",
                run: parse_id,
                setup: &[],
                scored: 49,
                unscored: 3,
            },
            Operation {
                name: "parse_trust_domain",
                run: parse_trust_domain,
                setup: &[],
                scored: 6,
                unscored: 1,
            },
        ];
        run(&load(MANIFEST, MANIFEST_SHA256), CASES, &operations);
    }
}
