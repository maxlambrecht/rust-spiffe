//! Entry points for the fuzz targets in `spiffe/fuzz/`.
//!
//! Compiled only with `--cfg fuzzing`, which `cargo fuzz` sets, so nothing here
//! is part of the public API. The functions that take `bytes` decode them as the
//! Workload API message the agent sends and run the parser the client applies to
//! it. They return `None` when prost rejects the bytes.

use crate::workload_api::pb::workload::{
    JwtBundlesResponse, JwtsvidResponse, ValidateJwtsvidResponse, X509BundlesResponse,
    X509svidResponse,
};
use crate::{
    JwtBundleSet, JwtSvid, SpiffeId, WorkloadApiClient, WorkloadApiError, X509BundleSet,
    X509Context, X509Svid,
};
use prost::Message as _;

/// What each parser of an `X509SVIDResponse` made of one message.
#[derive(Debug)]
pub struct X509SvidResponseResults {
    /// `fetch_x509_svid` and `stream_x509_svids`.
    pub default_svid: Result<X509Svid, WorkloadApiError>,
    /// `fetch_all_x509_svids`.
    pub svids: Result<Vec<X509Svid>, WorkloadApiError>,
    /// `fetch_x509_context` and `stream_x509_contexts`.
    pub context: Result<X509Context, WorkloadApiError>,
    /// `X509Source` updates, as direct callers would see the error.
    pub context_update: Result<X509Context, WorkloadApiError>,
    /// For an `X509Source` update rejected for an empty `X509SVID.bundle`: the
    /// bundles it drops.
    pub empty_bundle_targets: Option<EmptyBundleTargets>,
    /// For an `X509Source` update rejected for an empty `X509SVID.x509_svid` or
    /// `X509SVID.x509_svid_key`: the SVIDs it drops.
    pub empty_svid_targets: Option<EmptySvidTargets>,
}

/// The bundles an `X509Source` drops for a rejected empty `X509SVID.bundle`.
#[derive(Debug, PartialEq, Eq)]
pub struct EmptyBundleTargets {
    /// Trust domains of the entries' leaf certificates and `spiffe_id` fields.
    pub trust_domains: Vec<crate::TrustDomain>,
    /// Whether the trust domains of every held SVID are dropped too.
    pub held_svids: bool,
}

/// The SVIDs an `X509Source` drops for a rejected empty `X509SVID.x509_svid` or
/// `X509SVID.x509_svid_key`.
#[derive(Debug, PartialEq, Eq)]
pub struct EmptySvidTargets {
    /// SPIFFE IDs of the entries' leaf certificates and `spiffe_id` fields.
    pub spiffe_ids: Vec<SpiffeId>,
    /// Whether every held SVID is dropped.
    pub held_svids: bool,
}

/// Runs every `X509SVIDResponse` parser on `bytes`.
pub fn x509_svid_response(bytes: &[u8]) -> Option<X509SvidResponseResults> {
    use crate::workload_api::client::X509ContextUpdateError;

    let response = X509svidResponse::decode(bytes).ok()?;
    let (context_update, empty_bundle_targets, empty_svid_targets) =
        match WorkloadApiClient::parse_x509_context_update(response.clone()) {
            Ok(context) => (Ok(context), None, None),
            Err(X509ContextUpdateError::EmptyValue(targets)) => {
                let bundles = targets.bundles().map(|bundles| EmptyBundleTargets {
                    trust_domains: bundles.trust_domains().iter().cloned().collect(),
                    held_svids: bundles.includes_held_svids(),
                });
                let svids = targets.svids().map(|svids| EmptySvidTargets {
                    spiffe_ids: svids.spiffe_ids().iter().cloned().collect(),
                    held_svids: svids.includes_held_svids(),
                });
                (
                    Err(X509ContextUpdateError::EmptyValue(targets).into()),
                    bundles,
                    svids,
                )
            }
            Err(error) => (Err(error.into()), None, None),
        };
    Some(X509SvidResponseResults {
        default_svid: WorkloadApiClient::parse_x509_svid_from_grpc_response(&response),
        svids: WorkloadApiClient::parse_x509_svids_from_grpc_response(&response),
        context: WorkloadApiClient::parse_x509_context_from_grpc_response(response),
        context_update,
        empty_bundle_targets,
        empty_svid_targets,
    })
}

/// Runs the `X509BundlesResponse` parser on `bytes`.
pub fn x509_bundles_response(bytes: &[u8]) -> Option<Result<X509BundleSet, WorkloadApiError>> {
    let response = X509BundlesResponse::decode(bytes).ok()?;
    Some(WorkloadApiClient::parse_x509_bundle_set_from_grpc_response(
        response,
    ))
}

/// Runs the `JWTSVIDResponse` checks and parses every entry, as the JWT-SVID
/// fetches do for a request with `audience` and `spiffe_id`.
pub fn jwt_svid_response(
    bytes: &[u8],
    audience: &[String],
    spiffe_id: Option<&SpiffeId>,
) -> Option<Result<Vec<JwtSvid>, WorkloadApiError>> {
    let response = JwtsvidResponse::decode(bytes).ok()?;
    Some(
        WorkloadApiClient::validate_required_jwt_svid_fields(&response).and_then(|()| {
            response
                .svids
                .iter()
                .map(|entry| WorkloadApiClient::parse_jwt_svid_entry(entry, audience, spiffe_id))
                .collect()
        }),
    )
}

/// Runs the `JWTBundlesResponse` parser on `bytes`.
pub fn jwt_bundles_response(bytes: &[u8]) -> Option<Result<JwtBundleSet, WorkloadApiError>> {
    let response = JwtBundlesResponse::decode(bytes).ok()?;
    Some(WorkloadApiClient::parse_jwt_bundle_set_from_grpc_response(
        response,
    ))
}

/// Runs the `ValidateJWTSVIDResponse` structure check on `bytes`.
pub fn validate_jwt_svid_response(bytes: &[u8]) -> Option<Result<(), WorkloadApiError>> {
    let response = ValidateJwtsvidResponse::decode(bytes).ok()?;
    Some(WorkloadApiClient::validate_jwt_response(&response))
}

/// Runs what `validate_jwt_token` does after the RPC, with `bytes` as the
/// agent's `ValidateJWTSVIDResponse`: the structure check, then the local
/// checks of `token` against that response, `audience` and `now`.
pub fn validated_jwt_token(
    bytes: &[u8],
    token: &str,
    audience: &str,
    now: std::time::SystemTime,
) -> Option<Result<JwtSvid, WorkloadApiError>> {
    let response = ValidateJwtsvidResponse::decode(bytes).ok()?;
    let check = || {
        WorkloadApiClient::validate_jwt_response(&response)?;
        let (svid, not_before) = JwtSvid::parse_insecure_with_not_before(token)?;
        WorkloadApiClient::check_validated_token(&svid, not_before, &response, audience, now)?;
        Ok(svid)
    };
    Some(check())
}

/// `JwtSvid::parse_and_validate_with_verifier` at `now` instead of the current
/// time.
#[cfg(feature = "jwt-verify")]
pub fn verified_jwt_svid<B>(
    token: &str,
    bundle_source: &B,
    expected_audience: &[&str],
    verifier: &dyn crate::svid::jwt::JwtSignatureVerifier,
    now: std::time::SystemTime,
) -> Result<JwtSvid, crate::JwtSvidError>
where
    B: crate::BundleSource<Item = crate::JwtBundle>,
{
    JwtSvid::parse_and_validate_with_verifier_at(
        token,
        bundle_source,
        expected_audience,
        verifier,
        now,
    )
}
