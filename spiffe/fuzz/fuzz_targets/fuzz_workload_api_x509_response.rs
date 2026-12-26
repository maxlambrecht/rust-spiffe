#![no_main]
#![expect(clippy::expect_used, reason = "fuzz target")]

//! Fuzzed bytes decoded as an `X509SVIDResponse` and an `X509BundlesResponse`,
//! then run through the parsers the Workload API client and `X509Source` use.

use libfuzzer_sys::fuzz_target;
use spiffe::fuzzing::{x509_bundles_response, x509_svid_response};
// The fuzz crate's dependencies are shared by every target.
use base64ct as _;
use serde as _;
use serde_json as _;
use webpki as _;

/// Asserts two parser results agree: both fail, or both succeed with equal
/// values. Errors aren't compared, because a response with several bad map
/// entries may report whichever the decoded `HashMap` yields first.
fn assert_same<T: PartialEq + std::fmt::Debug, E: std::fmt::Debug>(
    first: &Result<T, E>,
    second: &Result<T, E>,
) {
    assert_eq!(
        first.as_ref().ok(),
        second.as_ref().ok(),
        "{first:?} vs {second:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    if let Some(results) = x509_svid_response(data) {
        let again = x509_svid_response(data).expect("decodes again");
        assert_same(&results.default_svid, &again.default_svid);
        assert_same(&results.svids, &again.svids);
        assert_same(&results.context, &again.context);
        assert_same(&results.context_update, &again.context_update);
        assert_eq!(results.empty_bundle_targets, again.empty_bundle_targets);
        assert_eq!(results.empty_svid_targets, again.empty_svid_targets);

        // Every parser checks the same required fields and parses every entry.
        assert_eq!(results.default_svid.is_ok(), results.svids.is_ok());
        if let (Ok(default_svid), Ok(svids)) = (&results.default_svid, &results.svids) {
            assert_eq!(svids.first(), Some(default_svid));
        }
        if let Ok(context) = &results.context {
            let svids = results.svids.as_ref().expect("a context implies its SVIDs");
            assert_eq!(context.svids().len(), svids.len());
            for (in_context, parsed) in context.svids().iter().zip(svids) {
                assert_eq!(in_context.as_ref(), parsed);
                assert!(context
                    .bundle_set()
                    .get_ref(parsed.spiffe_id().trust_domain())
                    .is_some());
            }
            assert_eq!(
                context.default_svid().map(AsRef::as_ref),
                results.default_svid.as_ref().ok()
            );
        }

        // X509Source sees the same outcome; it only learns more about an empty bundle,
        // certificate or key.
        assert_same(&results.context_update, &results.context);
        if let (Err(update), Err(direct)) = (&results.context_update, &results.context) {
            assert_eq!(update.to_string(), direct.to_string());
        }
        // An empty bundle always drops something: a trust domain it names, or
        // every held SVID's when its leaf can't be read.
        if let Some(targets) = &results.empty_bundle_targets {
            assert!(!targets.trust_domains.is_empty() || targets.held_svids);
        }
        // So does an empty certificate or key: an identity it names, or every held SVID
        // when it names none.
        if let Some(targets) = &results.empty_svid_targets {
            assert!(!targets.spiffe_ids.is_empty() || targets.held_svids);
        }
        if results.empty_bundle_targets.is_some() || results.empty_svid_targets.is_some() {
            results
                .context_update
                .as_ref()
                .expect_err("a response with an empty value must be rejected");
        }
    }

    if let Some(bundles) = x509_bundles_response(data) {
        let again = x509_bundles_response(data).expect("decodes again");
        assert_same(&bundles, &again);
        if let Ok(bundles) = bundles {
            assert_ne!(bundles.len(), 0);
        }
    }
});
