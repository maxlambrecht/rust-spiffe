//! JWT bundles from the Workload API, kept current, and JWT-SVIDs fetched on demand (feature
//! `jwt-source`).
//!
//! [`JwtSource`] is the entry point. Its documentation covers [updates, rejections and
//! withdrawal](JwtSource#updates-rejections-and-withdrawal), shutdown and the runtime it
//! needs. [`JwtSourceBuilder`] configures it.
//!
//! The main types are also at the crate root. Import the others, such as [`LimitKind`],
//! [`MetricsErrorKind`] and [`MetricsRecorder`], from this module.
//!
//! # Startup
//!
//! Construction waits for an accepted JWT bundle set. By default it waits indefinitely;
//! [`JwtSourceBuilder::initial_sync_timeout`] bounds it.
//!
//! A ready source implies trust bundles only, not that this workload can be issued a JWT-SVID.
//! For example, a SPIRE agent with `allow_unauthenticated_verifiers` enabled serves bundles to
//! unregistered workloads, whose [`JwtSource::fetch_jwt_svid`] then fails with
//! `FetchJwtSvid(NoIdentityIssued)` or `FetchJwtSvid(PermissionDenied(_))`. Applications that
//! issue JWT-SVIDs should fetch one at startup:
//!
//! ```no_run
//! # #[cfg(feature = "jwt-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::{JwtSource, JwtSourceError};
//! use std::time::Duration;
//! use tokio::time::timeout;
//!
//! let source = match JwtSource::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await
//! {
//!     Ok(source) => source,
//!     Err(JwtSourceError::InitialSyncTimeout { last_error, .. }) => {
//!         return Err(format!("JWT bundles unavailable; last error: {last_error:?}").into());
//!     }
//!     Err(error) => return Err(error.into()),
//! };
//! // Bundles are ready; confirm that this workload can also be issued a JWT-SVID.
//! let fetch = source.fetch_jwt_svid(["startup-check"]);
//! let _svid = timeout(Duration::from_secs(10), fetch).await??;
//! # Ok(())
//! # }
//! ```
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "jwt-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::{TrustDomain, JwtSource};
//! use spiffe::BundleSource;
//! use std::time::Duration;
//! use tokio::time::timeout;
//!
//! // Bounds startup; `JwtSource::new()` waits with no timeout.
//! let source = JwtSource::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
//!
//! // Fetch a JWT SVID for specific audiences. A fetch has no timeout of its own.
//! let fetch = source.fetch_jwt_svid(&["service-a", "service-b"]);
//! let jwt_svid = timeout(Duration::from_secs(10), fetch).await??;
//!
//! let td = TrustDomain::new("example.org")?;
//! let bundle = source
//!     .bundle_for_trust_domain(&td)?
//!     .ok_or("missing bundle")?;
//!
//! # Ok(())
//! # }
//! ```

mod builder;
mod errors;
mod limits;
mod metrics;
mod source;
mod supervisor;
mod types;

#[cfg(test)]
pub(crate) use builder::ReconnectConfig;
pub use builder::{JwtSourceBuilder, ResourceLimits};
pub use errors::{JwtSourceError, JwtUpdateRejection, LimitKind, MetricsErrorKind};
pub use metrics::MetricsRecorder;
pub use source::{JwtSource, JwtSourceState, JwtSourceUpdates};
