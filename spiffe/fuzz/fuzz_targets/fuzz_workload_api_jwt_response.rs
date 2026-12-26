#![no_main]
#![expect(clippy::expect_used, reason = "fuzz target")]

//! Fuzzed bytes decoded as a `JWTSVIDResponse`, a `JWTBundlesResponse` and a
//! `ValidateJWTSVIDResponse`, then run through the client's parsers. The
//! validation response is also checked against fixed tokens, as
//! `validate_jwt_token` does, at a fixed time.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use libfuzzer_sys::fuzz_target;
use spiffe::fuzzing::{
    jwt_bundles_response, jwt_svid_response, validate_jwt_svid_response, validated_jwt_token,
};
use spiffe::SpiffeId;
use std::time::{Duration, UNIX_EPOCH};
// The fuzz crate's dependencies are shared by every target.
use serde as _;
use serde_json as _;
use webpki as _;

/// 2030-01-01T00:00:00Z.
const NOW_SECS: u64 = 1_893_456_000;

/// Unsigned tokens for `spiffe://example.org/workload` (the agent checked the
/// signature). Only the first passes the local checks at `NOW_SECS` for the
/// audience `receiver`.
const TOKEN_CLAIMS: [&str; 4] = [
    r#"{"sub":"spiffe://example.org/workload","aud":["receiver"],"exp":4294967295}"#,
    r#"{"sub":"spiffe://example.org/workload","aud":["receiver"],"exp":4294967295,"nbf":4294967000}"#,
    r#"{"sub":"spiffe://example.org/workload","aud":["receiver"],"exp":1}"#,
    r#"{"sub":"spiffe://example.org/workload","aud":["other"],"exp":4294967295}"#,
];

fn token(claims: &str) -> String {
    let header = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","kid":"k","typ":"JWT"}"#);
    let claims = Base64UrlUnpadded::encode_string(claims.as_bytes());
    format!("{header}.{claims}.c2lnbmF0dXJl")
}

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
    let audience = ["receiver".to_owned()];
    let requested_id = SpiffeId::new("spiffe://example.org/workload").expect("fixed ID is valid");

    if let Some(any_id) = jwt_svid_response(data, &audience, None) {
        let again = jwt_svid_response(data, &audience, None).expect("decodes again");
        assert_same(&any_id, &again);
        let for_id =
            jwt_svid_response(data, &audience, Some(&requested_id)).expect("decodes again");

        if let Ok(svids) = &any_id {
            assert_ne!(svids.len(), 0);
            for svid in svids {
                assert!(svid.audience().iter().all(|aud| audience.contains(aud)));
            }
        }
        if let Ok(svids) = &for_id {
            // Requesting an ID only adds a check.
            assert_eq!(any_id.as_ref().ok(), Some(svids));
            assert!(svids.iter().all(|svid| svid.spiffe_id() == &requested_id));
        }
    }

    if let Some(bundles) = jwt_bundles_response(data) {
        let again = jwt_bundles_response(data).expect("decodes again");
        assert_same(&bundles, &again);
        if let Ok(bundles) = bundles {
            assert_ne!(bundles.len(), 0);
        }
    }

    if let Some(validated) = validate_jwt_svid_response(data) {
        let again = validate_jwt_svid_response(data).expect("decodes again");
        assert_same(&validated, &again);

        let now = UNIX_EPOCH + Duration::from_secs(NOW_SECS);
        for (index, claims) in TOKEN_CLAIMS.iter().enumerate() {
            let token = token(claims);
            let result = validated_jwt_token(data, &token, "receiver", now).expect("decodes again");
            if let Ok(svid) = &result {
                assert_eq!(index, 0, "accepted a token the local checks reject");
                assert!(validated.is_ok());
                assert_eq!(svid.spiffe_id(), &requested_id);
            }
        }
    }
});
