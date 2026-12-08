//! # spiffe-rustls-tokio
//!
//! Tokio-native accept/connect helpers for [spiffe-rustls](https://docs.rs/spiffe-rustls) configs.
//!
//! Integrates `tokio-rustls` with automatic peer SPIFFE ID extraction. Provides `TlsAcceptor` and
//! `TlsConnector` that return `(TlsStream, PeerIdentity)` after successful handshakes. Transport-agnostic
//! TLS configuration remains in `spiffe-rustls`.
//!
//! ## Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use spiffe::X509Source;
//! use spiffe_rustls::{authorizer, mtls_client};
//! use spiffe_rustls_tokio::TlsConnector;
//! use std::sync::Arc;
//!
//! let source = X509Source::new().await?;
//! // Accept only this server's SPIFFE ID.
//! let client_config = mtls_client(
//!     source,
//!     authorizer::exact(["spiffe://example.org/my-service"])?,
//! )
//! .build()?;
//!
//! let connector = TlsConnector::new(Arc::new(client_config));
//! # Ok(())
//! # }
//! ```
//!
//! Build the configurations with `spiffe-rustls`. [`TlsAcceptor`] and [`TlsConnector`]
//! accept any rustls configuration, and [`PeerIdentity`] only reports the URI SAN of the
//! certificate that the configured verifier let through.

// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
#![expect(clippy::multiple_crate_versions, reason = "transitive")]
#![cfg_attr(
    test,
    allow(unused_crate_dependencies, reason = "used in the examples")
)]

mod acceptor;
mod connector;
mod error;
mod identity;

pub use acceptor::TlsAcceptor;
pub use connector::TlsConnector;
pub use error::{CertParseError, Error};
pub use identity::PeerIdentity;
