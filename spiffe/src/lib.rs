//! Core SPIFFE identity types, Workload API sources, and experimental Broker API bindings.
//!
//! The crate fetches a workload's X.509-SVIDs, JWT-SVIDs and trust bundles from a
//! [SPIFFE Workload API] endpoint, such as a SPIRE agent, and keeps X.509-SVIDs and bundles
//! current as they rotate. The identity types ([`SpiffeId`], [`TrustDomain`], [`X509Svid`],
//! [`JwtSvid`] and the bundles) also work without the Workload API.
//!
//! It does not do TLS: [`spiffe-rustls`] builds rustls configurations from an
//! [`X509Source`].
//!
//! # Quick start
//!
//! [`X509Source`] (feature `x509-source`) connects to the endpoint in
//! `SPIFFE_ENDPOINT_SOCKET`, waits for the first SVID, and follows rotations in the
//! background.
//!
//! ```no_run
//! # #[cfg(feature = "x509-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::{BundleSource, TrustDomain, X509Source};
//! use std::time::Duration;
//!
//! // Bound startup if the Workload API is unavailable.
//! let source = X509Source::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
//!
//! let svid = source.svid()?;
//! println!("I am {}", svid.spiffe_id());
//!
//! let trust_domain = TrustDomain::new("example.org")?;
//! let bundle = source
//!     .bundle_for_trust_domain(&trust_domain)?
//!     .ok_or("no bundle for example.org")?;
//! println!("{} X.509 authorities", bundle.authorities().len());
//!
//! source.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! [`JwtSource`] (feature `jwt-source`) keeps the JWT bundles current and fetches JWT-SVIDs
//! on demand:
//!
//! ```no_run
//! # #[cfg(feature = "jwt-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::JwtSource;
//! use std::time::Duration;
//! use tokio::time::timeout;
//!
//! // Bound startup if the Workload API is unavailable.
//! let source = JwtSource::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
//!
//! // A fetch has no timeout of its own.
//! let fetch = source.fetch_jwt_svid(&["https://api.example.org"]);
//! let svid = timeout(Duration::from_secs(10), fetch).await??;
//! let bearer_token: &str = svid.token();
//! # let _ = bearer_token;
//! # Ok(())
//! # }
//! ```
//!
//! # Where to look
//!
//! | To | Use | Feature |
//! |----|-----|---------|
//! | Keep X.509-SVIDs and bundles current | [`X509Source`], [`x509_source`] | `x509-source` |
//! | Keep JWT bundles current and fetch JWT-SVIDs | [`JwtSource`], [`jwt_source`] | `jwt-source` |
//! | Make single Workload API requests or open streams | [`WorkloadApiClient`] | `workload-api` |
//! | Validate a JWT-SVID received from a peer, then authorize its SPIFFE ID | [`JwtSvid::parse_and_validate`], or [`WorkloadApiClient::validate_jwt_token`] | `jwt-source` and a `jwt-verify-*` backend, or `workload-api-jwt` |
//! | Verify an X.509-SVID chain outside rustls | [`svid::x509::verify_chain`] | `x509-verify` |
//! | Parse and compare identities | [`SpiffeId`], [`TrustDomain`] | none |
//!
//! The [Workload API startup] guide describes retries and timeouts, and the [Observability]
//! guide what the sources log and count.
//!
//! # Feature flags
//!
//! No feature is on by default. Each row includes the features it names.
//!
//! | Feature | Enables |
//! |---------|---------|
//! | `x509-source` | [`X509Source`]. Includes `workload-api-x509` |
//! | `jwt-source` | [`JwtSource`]. Includes `workload-api-jwt` |
//! | `workload-api` | [`WorkloadApiClient`] with X.509 and JWT calls: `workload-api-x509` plus `workload-api-jwt` |
//! | `workload-api-x509`, `workload-api-jwt` | [`WorkloadApiClient`] with one of the two. Each includes `workload-api-core` and `x509` or `jwt` |
//! | `x509` | [`X509Svid`], [`X509Bundle`] and DER parsing. No async runtime |
//! | `jwt` | [`JwtSvid`], [`JwtBundle`] and token parsing, without signature verification |
//! | `x509-verify` | [`svid::x509::verify_chain`]. Includes `x509`; adds `rustls-webpki` with no crypto backend |
//! | `jwt-verify` | [Experimental]: [`JwtSvid::parse_and_validate_with_verifier`] with a caller-supplied [`JwtSignatureVerifier`]; no signature backend compiled in. Includes `jwt` |
//! | `jwt-verify-rust-crypto` | [`JwtSvid::parse_and_validate`] with the `RustCrypto` backend. Includes `jwt-verify` |
//! | `jwt-verify-aws-lc-rs` | The same with `aws-lc-rs`, which needs a C compiler |
//! | `logging` | Diagnostics through `log` |
//! | `tracing` | Diagnostics through `tracing`. Includes `logging`; with both, events go through `tracing` only |
//! | `transport`, `transport-grpc` | Endpoint parsing alone; gRPC transport errors |
//! | `workload-api-core` | The shared base of `workload-api-x509` and `workload-api-jwt`: `transport-grpc` plus the runtime and protobuf dependencies. Adds no public items of its own |
//! | `broker-api`, `broker-api-server` | [Experimental]: [SPIFFE Broker API] client and server bindings ([`broker_api`]) |
//!
//! Enable only one `jwt-verify-*` backend. When at least one is enabled, `parse_and_validate`
//! returns `AmbiguousCryptoProvider` for every token if both crypto backends of `jsonwebtoken` are
//! compiled in, by these features or by another crate, and no `jsonwebtoken` process default is
//! installed; `parse_and_validate_with_verifier` still works.
//! Libraries should leave the backend to the application.
//!
//! [SPIFFE Workload API]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md
//! [SPIFFE Broker API]: https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Broker_API.md
//! [Experimental]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/STABILITY.md#experimental-features
//! [`spiffe-rustls`]: https://docs.rs/spiffe-rustls
//! [Workload API startup]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/workload-api-startup.md
//! [Observability]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/observability.md
#![cfg_attr(not(feature = "x509"), doc = crate::doc_links::docs_rs_link!("`X509Svid`", "struct.X509Svid.html"))]
#![cfg_attr(not(feature = "x509"), doc = crate::doc_links::docs_rs_link!("`X509Bundle`", "struct.X509Bundle.html"))]
#![cfg_attr(not(feature = "jwt"), doc = crate::doc_links::docs_rs_link!("`JwtSvid`", "struct.JwtSvid.html"))]
#![cfg_attr(not(feature = "jwt"), doc = crate::doc_links::docs_rs_link!("`JwtBundle`", "struct.JwtBundle.html"))]
#![cfg_attr(not(feature = "x509-source"), doc = crate::doc_links::docs_rs_link!("`X509Source`", "struct.X509Source.html"))]
#![cfg_attr(not(feature = "x509-source"), doc = crate::doc_links::docs_rs_link!("`x509_source`", "x509_source/index.html"))]
#![cfg_attr(not(feature = "jwt-source"), doc = crate::doc_links::docs_rs_link!("`JwtSource`", "struct.JwtSource.html"))]
#![cfg_attr(not(feature = "jwt-source"), doc = crate::doc_links::docs_rs_link!("`jwt_source`", "jwt_source/index.html"))]
#![cfg_attr(
    not(any(feature = "workload-api-x509", feature = "workload-api-jwt")),
    doc = crate::doc_links::docs_rs_link!("`WorkloadApiClient`", "struct.WorkloadApiClient.html")
)]
#![cfg_attr(
    not(all(feature = "jwt", any(feature = "workload-api-x509", feature = "workload-api-jwt"))),
    doc = crate::doc_links::docs_rs_link!(
        "`WorkloadApiClient::validate_jwt_token`",
        "struct.WorkloadApiClient.html#method.validate_jwt_token"
    )
)]
#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!(
        "`JwtSvid::parse_and_validate`",
        "struct.JwtSvid.html#method.parse_and_validate"
    )
)]
#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!(
        "`JwtSvid::parse_and_validate_with_verifier`",
        "struct.JwtSvid.html#method.parse_and_validate_with_verifier"
    )
)]
#![cfg_attr(
    not(feature = "jwt-verify"),
    doc = crate::doc_links::docs_rs_link!("`JwtSignatureVerifier`", "svid/jwt/trait.JwtSignatureVerifier.html")
)]
#![cfg_attr(
    not(feature = "x509-verify"),
    doc = crate::doc_links::docs_rs_link!("`svid::x509::verify_chain`", "svid/x509/fn.verify_chain.html")
)]
#![cfg_attr(not(feature = "broker-api"), doc = crate::doc_links::docs_rs_link!("`broker_api`", "broker_api/index.html"))]
// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
// Not under `cfg(test)`: a unit test changes the environment, which needs `unsafe`.
#![cfg_attr(not(test), forbid(unsafe_code))]
// For example, `log` is unused when `tracing` is also enabled, and `tokio-util` without
// `x509-source` or `jwt-source`. `tokio-util` stays a direct dependency to set the 0.7.5
// floor that tonic needs but does not declare.
#![allow(
    unused_crate_dependencies,
    reason = "optional dependencies and features are not well factored"
)]
#![allow(
    clippy::multiple_crate_versions,
    reason = "transitive dependencies may temporarily pull multiple proc-macro support crate versions"
)]

mod doc_links {
    //! Docs link items behind other features. When such a feature is off,
    //! `#[cfg_attr(not(feature = "..."), doc = crate::doc_links::docs_rs_link!(...))]`
    //! defines the link, so `cargo doc` with fewer features has no unresolved
    //! intra-doc links. With the feature on, nothing is added and the intra-doc
    //! link resolves. A definition can't interrupt a paragraph, so the attribute
    //! goes before the doc comment, or after an existing block of definitions.
    #![allow(
        unused_macros,
        unused_imports,
        reason = "unused when every linked feature is enabled"
    )]

    /// Expands to a Markdown link reference definition pointing `$label` at
    /// `$path` in this version's documentation on docs.rs.
    macro_rules! docs_rs_link {
        ($label:literal, $path:literal) => {
            concat!(
                "[",
                $label,
                "]: https://docs.rs/spiffe/",
                env!("CARGO_PKG_VERSION"),
                "/spiffe/",
                $path
            )
        };
    }
    pub(crate) use docs_rs_link;
}

pub mod bundle;
#[cfg(feature = "x509")]
pub mod cert;
pub mod constants;
#[cfg(feature = "jwt")]
mod error;
pub mod spiffe_id;
pub mod svid;

mod observability;
mod prelude;

#[cfg(any(feature = "transport", feature = "transport-grpc"))]
pub mod transport;

#[cfg(any(feature = "workload-api-x509", feature = "workload-api-jwt"))]
pub mod workload_api;

#[cfg(feature = "x509-source")]
pub mod x509_source;

#[cfg(feature = "broker-api")]
pub mod broker_api;

#[cfg(feature = "jwt-source")]
pub mod jwt_source;

// Hooks for `spiffe/fuzz`. `cargo fuzz` sets `--cfg fuzzing`; no other build
// compiles this module, so it is not public API.
#[cfg(all(fuzzing, feature = "x509-source", feature = "workload-api-jwt"))]
#[doc(hidden)]
pub mod fuzzing;

// Core identifiers
#[doc(inline)]
pub use crate::spiffe_id::{SpiffeId, SpiffeIdError, TrustDomain};

// Shared errors
#[cfg(feature = "jwt")]
#[doc(inline)]
pub use crate::error::JsonError;

// SVIDs
#[cfg(feature = "jwt-verify")]
pub use crate::svid::jwt::{
    JwtSignatureError, JwtSignatureErrorKind, JwtSignatureVerifier, JwtVerificationError,
    JwtVerificationErrorKind,
};
#[cfg(feature = "jwt")]
#[doc(inline)]
pub use crate::svid::jwt::{JwtSvid, JwtSvidError, JwtSvidJsonError, JwtSvidJsonErrorKind};
#[cfg(feature = "x509-verify")]
#[doc(inline)]
pub use crate::svid::x509::{
    VerifiedX509Svid, X509KeyPurpose, X509VerificationError, X509VerificationErrorKind,
    X509VerifyOptions,
};
#[cfg(feature = "x509")]
#[doc(inline)]
pub use crate::svid::x509::{X509Svid, X509SvidError};

// Bundles
#[cfg(feature = "jwt")]
#[doc(inline)]
pub use crate::bundle::jwt::{JwtBundle, JwtBundleError, JwtBundleSet};
#[cfg(feature = "x509")]
#[doc(inline)]
pub use crate::bundle::x509::{X509Bundle, X509BundleError, X509BundleSet};

// Certificate and private key types
#[cfg(feature = "x509")]
#[doc(inline)]
pub use crate::cert::{Certificate, PrivateKey};

// Source traits
#[doc(inline)]
pub use crate::bundle::BundleSource;
#[doc(inline)]
pub use crate::svid::SvidSource;

// Workload API client
#[cfg(any(feature = "workload-api-x509", feature = "workload-api-jwt"))]
#[doc(inline)]
#[expect(deprecated, reason = "re-exported until removal")]
pub use crate::workload_api::InterceptorFn;
#[cfg(feature = "workload-api-x509")]
#[doc(inline)]
pub use crate::workload_api::X509Context;
#[cfg(any(feature = "workload-api-x509", feature = "workload-api-jwt"))]
#[doc(inline)]
pub use crate::workload_api::{WorkloadApiClient, WorkloadApiError};

// Sources
//
// `ResourceLimits` gets an `X509` or `Jwt` prefix here, because both source modules have one.
#[cfg(feature = "x509-source")]
#[doc(inline)]
pub use crate::x509_source::{
    ResourceLimits as X509ResourceLimits, X509Source, X509SourceBuilder, X509SourceError,
    X509SourceUpdates,
};

#[cfg(feature = "jwt-source")]
#[doc(inline)]
pub use crate::jwt_source::{
    JwtSource, JwtSourceBuilder, JwtSourceError, JwtSourceUpdates,
    ResourceLimits as JwtResourceLimits,
};
