//! Tokio TLS acceptor and connector that return the peer's SPIFFE ID.
//!
//! [`TlsAcceptor`] and [`TlsConnector`] wrap the ones in `tokio-rustls`. After the handshake
//! they return the TLS stream together with a [`PeerIdentity`], the SPIFFE ID read from the
//! peer's certificate.
//!
//! The crate does not verify or authorize peers: the rustls configuration does. Build it with
//! [`spiffe-rustls`](https://docs.rs/spiffe-rustls). [`TlsAcceptor`] and [`TlsConnector`]
//! accept any rustls configuration, and [`PeerIdentity`] only reports the URI SAN of the
//! certificate that the configured verifier let through.
//!
//! The crate has no features and emits no logs.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use spiffe::X509Source;
//! use spiffe_rustls::{authorizer, mtls_client};
//! use spiffe_rustls_tokio::TlsConnector;
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! // Bound startup if the Workload API is unavailable.
//! let source = X509Source::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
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

// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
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
