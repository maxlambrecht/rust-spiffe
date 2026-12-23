//! X.509-SVIDs and bundles from the Workload API, kept current (feature `x509-source`).
//!
//! [`X509Source`] is the entry point. Its documentation covers [updates, rejections and
//! withdrawal](X509Source#updates-rejections-and-withdrawal), shutdown and the runtime it
//! needs. [`X509SourceBuilder`] configures it, and an [`SvidPicker`] chooses among several
//! SVIDs. A picker is a preference, not an authorization control.
//!
//! The main types are also at the crate root. Import the others, such as [`LimitKind`],
//! [`MetricsErrorKind`] and [`MetricsRecorder`], from this module.
//!
//! # Startup
//!
//! Construction waits for an accepted X.509 context with a selected, unexpired SVID, so a
//! ready source implies an identity. By default it waits indefinitely, also for a workload
//! that isn't registered. [`X509SourceBuilder::initial_sync_timeout`] bounds it.
//!
//! An application can apply its own policy over repeated bounded attempts. This one gives up
//! after several attempts in a row that ended with the workload still unregistered:
//!
//! ```no_run
//! # #[cfg(feature = "x509-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::{WorkloadApiError, X509Source, X509SourceError};
//! use std::time::Duration;
//!
//! const MAX_UNREGISTERED_WINDOWS: u32 = 10;
//! let mut unregistered_windows = 0;
//! let source = loop {
//!     // `build()` consumes the builder, so create one per attempt.
//!     let result = X509Source::builder()
//!         .initial_sync_timeout(Duration::from_secs(30))
//!         .build()
//!         .await;
//!     match result {
//!         Ok(source) => break source,
//!         Err(X509SourceError::InitialSyncTimeout { last_error, .. }) => {
//!             // The last failure seen in this window, not necessarily what the
//!             // pending attempt was waiting on. `None`: the first attempt was pending.
//!             let unregistered = matches!(
//!                 last_error.as_deref(),
//!                 Some(X509SourceError::Source(WorkloadApiError::NoIdentityIssued))
//!             );
//!             unregistered_windows = if unregistered { unregistered_windows + 1 } else { 0 };
//!             if unregistered_windows >= MAX_UNREGISTERED_WINDOWS {
//!                 return Err("workload has no registration entry".into());
//!             }
//!         }
//!         // Every other error is already terminal, such as invalid endpoint
//!         // configuration or an unsupported FetchX509SVID.
//!         Err(error) => return Err(error.into()),
//!     }
//! };
//! # drop(source);
//! # Ok(())
//! # }
//! ```
//!
//! The Workload API startup guide, linked from the [crate documentation](crate), covers
//! cancellation, probes and Kubernetes.
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "x509-source")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! use spiffe::{TrustDomain, X509Source};
//! use spiffe::BundleSource;
//! use std::time::Duration;
//!
//! // Bounds startup; `X509Source::new()` waits with no timeout.
//! let source = X509Source::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
//!
//! // Selected SVID (default or picker).
//! let svid = source.svid()?;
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

pub use builder::{ResourceLimits, X509SourceBuilder};
pub use errors::{LimitKind, MetricsErrorKind, X509SourceError, X509UpdateRejection};
pub use metrics::MetricsRecorder;
pub use source::{X509Source, X509SourceState, X509SourceUpdates};
pub use types::SvidPicker;
