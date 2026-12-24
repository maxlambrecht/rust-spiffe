#![cfg_attr(
    not(feature = "x509-source"),
    doc = crate::doc_links::docs_rs_link!("`crate::X509Source`", "struct.X509Source.html")
)]
#![cfg_attr(
    not(feature = "jwt-source"),
    doc = crate::doc_links::docs_rs_link!("`crate::JwtSource`", "struct.JwtSource.html")
)]
//! Client, endpoint and errors of the SPIFFE Workload API.
//!
//! [`crate::WorkloadApiClient`] makes single requests and opens streams. It returns errors
//! directly and doesn't retry. [`crate::X509Source`] and [`crate::JwtSource`] cache the
//! material, reconnect, and retry; their documentation says which failures end construction
//! instead.

// Generated protobuf bindings.
// Regenerate with: `cargo run -p xtask -- gen spiffe` from the repo root.
#[expect(
    clippy::allow_attributes_without_reason,
    clippy::derive_partial_eq_without_eq,
    clippy::doc_markdown,
    clippy::empty_structs_with_brackets,
    unreachable_pub,
    unused_qualifications,
    unused_results
)]
pub(crate) mod pb {
    pub(crate) mod workload {
        include!("pb/workload.rs");
    }
}
#[cfg(all(test, any(feature = "jwt-source", feature = "x509-source")))]
pub(crate) mod lifecycle_test_support;
mod protobuf_debug;
#[cfg(test)]
mod secret_debug_tests;
#[cfg(all(test, any(feature = "jwt-source", feature = "x509-source")))]
pub(crate) mod sequence_test_support;
#[cfg(any(feature = "jwt-source", feature = "x509-source"))]
pub(crate) mod source_publication;
#[cfg(all(test, any(feature = "jwt-source", feature = "x509-source")))]
pub(crate) mod startup_test_support;
#[cfg(any(feature = "jwt-source", feature = "x509-source"))]
pub(crate) mod supervisor_common;

pub mod client;
pub mod endpoint;
pub mod error;

#[cfg(feature = "x509")]
pub mod x509_context;

#[expect(deprecated, reason = "re-exported until removal")]
pub use client::InterceptorFn;
pub use client::WorkloadApiClient;
pub use error::WorkloadApiError;

#[cfg(feature = "x509")]
pub use x509_context::X509Context;
