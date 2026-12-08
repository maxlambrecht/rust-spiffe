//! Transport layer for SPIFFE endpoints.
//!
//! - `transport`: endpoint parsing only (no runtime deps)
//! - `transport-grpc`: gRPC connector + transport errors

#[cfg(feature = "transport")]
pub mod endpoint;

// Plumbing that `spire-api` shares; hidden, so it isn't covered by the stability policy.
#[cfg(feature = "transport-grpc")]
#[doc(hidden)]
pub mod connector;

#[cfg(feature = "transport-grpc")]
pub mod error;

#[cfg(feature = "transport")]
pub use endpoint::{Endpoint, EndpointError, EndpointParseError};

#[cfg(feature = "transport-grpc")]
#[doc(hidden)]
pub use connector::connect;

#[cfg(feature = "transport-grpc")]
pub use error::{GrpcStatusCode, GrpcStatusError, TransportConnectError, TransportError};
