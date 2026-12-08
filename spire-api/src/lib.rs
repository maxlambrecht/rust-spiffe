//! Client bindings for SPIRE gRPC APIs.
//!
//! Provides wrappers around SPIRE's gRPC APIs (generated from protobuf)
//! with strongly-typed request helpers.
//!
//! SPIRE exposes multiple gRPC APIs over a local endpoint (typically a Unix domain socket).
//! High-level clients accept a pre-built `tonic::transport::Channel` for
//! explicit transport configuration (timeouts, TLS, interceptors, etc).
//!
//! ## Quick start
//!
//! ```no_run
//! use spire_api::{DelegatedIdentityClient, DelegateAttestationRequest};
//! use spire_api::selectors;
//!
//! # async fn demo() -> Result<(), spire_api::DelegatedIdentityError> {
//! // Connect using the SPIRE_ADMIN_ENDPOINT_SOCKET environment variable
//! let client = DelegatedIdentityClient::connect_env().await?;
//!
//! // Or connect to a specific endpoint
//! // let client = DelegatedIdentityClient::connect_to("unix:///tmp/spire-agent/public/admin.sock").await?;
//!
//! let request = DelegateAttestationRequest::for_selectors(vec![
//!     selectors::Selector::Unix(selectors::Unix::Uid(selectors::UnixId::new(1000))),
//! ])?;
//! let snapshot = client.fetch_x509_svids(request).await?;
//! for svid in snapshot.svids() {
//!     println!("SPIFFE ID: {}", svid.spiffe_id());
//! }
//! if snapshot.is_empty() {
//!     println!("the workload has no X.509-SVID");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Generated protobuf types
//!
//! Protobuf-generated types are available under [`pb`]. Most users should not need to use these
//! directly, but they are exposed for advanced use-cases.

// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(unused_crate_dependencies, reason = "used in the integration tests")
)]
#![allow(
    clippy::multiple_crate_versions,
    reason = "transitive dependencies may temporarily pull multiple proc-macro support crate versions"
)]

/// Generated protobuf bindings for SPIRE APIs.
///
/// **This module contains generated code. Do not edit these files manually.**
///
/// This is a low-level API whose types and module layout follow the upstream
/// SPIRE protobuf definitions. Changes to them, including new fields and enum
/// values, ship only in breaking releases; building messages with
/// `..Default::default()` and matching enums with a wildcard arm makes those
/// upgrades easier. See the [stability and versioning policy]. Prefer the
/// crate's high-level clients and request types to reduce coupling to generated
/// bindings.
///
/// Credential message `Debug` output replaces private keys and JWT bearer tokens
/// with length-only placeholders, including in containing responses. Certificates
/// and identity metadata remain visible. Public fields and protobuf serialization
/// still contain the full credentials; formatting those fields directly is not redacted.
///
/// Regenerate with: `cargo run -p xtask -- gen spire-api` from the repo root.
///
/// [stability and versioning policy]: https://github.com/maxlambrecht/rust-spiffe/blob/main/STABILITY.md#beyond-cargos-semver-rules
///
/// ## Lint Suppressions
///
/// The following lint suppressions are applied to this module because the generated code
/// from `prost`/`tonic-build` does not always conform to our linting standards:
///
/// - `clippy::all` and `clippy::pedantic`: Generated code may not follow all clippy rules
/// - `missing_docs`: Generated types may lack documentation
/// - `dead_code`, `unused_imports`, etc.: Generated code may include unused items depending on features
///
/// These suppressions are intentional and scoped to this generated code module only.
#[expect(
    clippy::allow_attributes_without_reason,
    clippy::derive_partial_eq_without_eq,
    clippy::doc_lazy_continuation,
    clippy::doc_markdown,
    clippy::empty_structs_with_brackets,
    clippy::missing_const_for_fn,
    clippy::missing_errors_doc,
    clippy::too_long_first_doc_paragraph,
    missing_docs,
    unused_qualifications,
    unused_results
)]
pub mod pb {
    pub mod spire {
        pub mod api {
            pub mod agent {
                pub mod delegatedidentity {
                    pub mod v1 {
                        include!("pb/spire.api.agent.delegatedidentity.v1.rs");
                    }
                }
            }

            pub mod types {
                include!("pb/spire.api.types.rs");
            }
        }
    }
}

mod protobuf_debug;

/// SPIRE Agent API clients.
pub mod agent;

/// Selector types used by SPIRE APIs.
pub mod selectors;

/// Common re-exports.
pub mod prelude {
    /// Common imports for SPIRE client usage.
    pub use crate::agent::delegated_identity::{
        DelegateAttestationRequest, DelegateAttestationRequestError, DelegatePid,
        DelegateSelectors, DelegatedIdentityClient, DelegatedIdentityError, DelegatedX509Svids,
    };
    pub use crate::selectors;
}

pub use agent::delegated_identity::{
    DelegateAttestationRequest, DelegateAttestationRequestError, DelegatePid, DelegateSelectors,
    DelegatedIdentityClient, DelegatedIdentityError, DelegatedX509Svids,
};
