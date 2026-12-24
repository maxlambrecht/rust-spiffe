//! Client for the SPIRE agent's Delegated Identity API.
//!
//! The [Delegated Identity API] lets an authorized workload, such as a proxy or a node
//! agent, obtain X.509-SVIDs, JWT-SVIDs and bundles on behalf of other workloads on the
//! same node. [`DelegatedIdentityClient`] wraps it and returns the types of the
//! [`spiffe`] crate. This is the only SPIRE API the crate covers.
//!
//! The API is served on the agent's admin socket (`admin_socket_path` in the agent
//! configuration), not on the Workload API socket, and only to workloads listed in the
//! agent's `authorized_delegates`. The crate emits no logs: every failure is returned as an
//! error or a stream item.
//!
//! # Quick start
//!
//! ```no_run
//! use spire_api::{DelegatedIdentityClient, DelegateAttestationRequest};
//! use spire_api::selectors;
//! use std::time::Duration;
//! use tokio::time::timeout;
//!
//! // An example limit for connecting and for each request: the client has no timeouts.
//! const LIMIT: Duration = Duration::from_secs(10);
//!
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! // Reads the socket from SPIRE_ADMIN_ENDPOINT_SOCKET, or use
//! // `connect_to("unix:/tmp/spire-agent/private/admin.sock")`.
//! let client = timeout(LIMIT, DelegatedIdentityClient::connect_env()).await??;
//!
//! let request = DelegateAttestationRequest::for_selectors(vec![
//!     selectors::Selector::Unix(selectors::Unix::Uid(selectors::UnixId::new(1000))),
//! ])?;
//! let snapshot = timeout(LIMIT, client.fetch_x509_svids(request)).await??;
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
//! # Main types
//!
//! * [`DelegatedIdentityClient`]: the client. `fetch_*` methods make one request,
//!   `stream_*` methods follow updates.
//! * [`DelegateAttestationRequest`]: names the workload, by [`selectors`] or by PID.
//! * [`DelegatedX509Svids`]: every X.509-SVID of a workload and the trust domains it
//!   federates with.
//! * [`pb`]: the generated protobuf types, for callers that need the raw messages.
//!
//! [Delegated Identity API]: https://spiffe.io/docs/latest/deploying/spire_agent/#delegated-identity-api
//! [`spiffe`]: https://docs.rs/spiffe

// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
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
/// Prefer [`DelegatedIdentityClient`] and the crate's request types. The types and module
/// layout here follow the upstream SPIRE protobuf definitions. Changes to them, including new
/// fields and enum values, ship only in breaking releases; building messages with
/// `..Default::default()` and matching enums with a wildcard arm makes those upgrades easier.
/// See the [stability and versioning policy].
///
/// Credential message `Debug` output replaces private keys and JWT bearer tokens
/// with length-only placeholders, including in containing responses. Certificates
/// and identity metadata remain visible. Public fields and protobuf serialization
/// still contain the full credentials; formatting those fields directly is not redacted.
///
/// [stability and versioning policy]: https://github.com/maxlambrecht/rust-spiffe/blob/spire-api-0.12.1/STABILITY.md#beyond-cargos-semver-rules
//
// Don't edit the included files. Regenerate them with `cargo run -p xtask -- gen spire-api`.
// The generated code doesn't meet the lints below.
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

pub mod agent;

/// Selectors, which describe a workload to the agent.
pub mod selectors;

/// Common re-exports.
pub mod prelude {
    pub use crate::agent::delegated_identity::{
        DelegateAttestationRequest, DelegateAttestationRequestError, DelegatePid,
        DelegateSelectors, DelegatedIdentityClient, DelegatedIdentityError, DelegatedX509Svids,
    };
    pub use crate::selectors;
}

#[doc(inline)]
pub use agent::delegated_identity::{
    DelegateAttestationRequest, DelegateAttestationRequestError, DelegatePid, DelegateSelectors,
    DelegatedIdentityClient, DelegatedIdentityError, DelegatedX509Svids,
};
