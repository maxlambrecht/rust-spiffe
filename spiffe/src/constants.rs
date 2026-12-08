//! Deprecated constants, kept for compatibility.
//!
//! Every item in this module is deprecated and will be removed in a future
//! breaking release.

/// Index of the default SVID (SPIFFE Verifiable Identity Document) in a list of SVIDs.
///
/// The Workload API returns the default SVID first, so this is always `0`.
#[deprecated(
    since = "0.20.0",
    note = "use `0`, or `X509Context::default_svid()` for the default X.509-SVID"
)]
pub const DEFAULT_SVID: usize = 0;

/// Name of the environment variable that holds the Workload API endpoint.
///
/// Use `spiffe::workload_api::endpoint::WORKLOAD_API_ENDPOINT_ENV` instead
/// (needs the `workload-api-x509` or `workload-api-jwt` feature).
#[deprecated(
    since = "0.20.0",
    note = "use `spiffe::workload_api::endpoint::WORKLOAD_API_ENDPOINT_ENV`"
)]
pub const SPIFFE_SOCKET_ENV: &str = "SPIFFE_ENDPOINT_SOCKET";
