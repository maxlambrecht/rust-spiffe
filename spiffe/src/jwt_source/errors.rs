use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::supervisor_common::LastError;
use std::fmt;
use thiserror::Error;

/// Errors returned by `JwtSource`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JwtSourceError {
    /// Failed to retrieve or refresh JWT material from the source.
    ///
    /// [`JwtSourceBuilder::build`](crate::JwtSourceBuilder::build) says which failures it
    /// returns and which it retries. After construction, the source reconnects with backoff
    /// whenever it can't open the bundle stream, or the stream fails or ends.
    ///
    /// [`JwtSource::fetch_jwt_svid`](crate::JwtSource::fetch_jwt_svid) also returns this if it
    /// can't create a client. A fetch is retried at most once, without backoff, and only after
    /// some failures.
    #[error("jwt source error: {0}")]
    Source(#[from] WorkloadApiError),

    /// The required `FetchJWTBundles` RPC returned gRPC `UNIMPLEMENTED` during initial sync.
    ///
    /// This covers the status at any point before the first accepted response. The source
    /// error is the original one, with its status code. Fix the agent's configuration and
    /// build a new source. After construction, this status is retried instead.
    #[error("required Workload API RPC FetchJWTBundles is unsupported during initial synchronization: {0}")]
    UnsupportedRpc(#[source] WorkloadApiError),

    /// A JWT-SVID fetch failed: the audience is invalid, the request failed, or the response
    /// was rejected.
    #[error("failed to fetch jwt svid: {0}")]
    FetchJwtSvid(WorkloadApiError),

    /// The agent denied permission for the JWT bundles. Only a valid complete response
    /// restores them.
    #[error("material withdrawn: {0}")]
    Withdrawn(#[source] std::sync::Arc<WorkloadApiError>),

    /// The source was closed.
    #[error("source is closed")]
    Closed,

    /// Initial synchronization did not complete within the configured
    /// [`JwtSourceBuilder::initial_sync_timeout`](crate::JwtSourceBuilder::initial_sync_timeout).
    ///
    /// `last_error` is the latest recoverable failure seen before the timeout was returned, or
    /// `None`. Terminal failures are returned directly, without waiting for the deadline.
    ///
    /// A gRPC status in it is shown by its code only; read the agent's text with
    /// [`GrpcStatusError::message`](crate::transport::error::GrpcStatusError::message).
    #[error("initial synchronization timed out{}", LastError::new(.last_error.as_deref()))]
    #[non_exhaustive]
    InitialSyncTimeout {
        /// The most recent recoverable failure, if any attempt failed before the timeout.
        #[source]
        last_error: Option<Box<Self>>,
    },

    /// The Workload API ended the stream without an error status.
    #[error("workload api stream ended")]
    StreamEnded,

    /// A received JWT bundle set exceeds one of the configured resource limits.
    #[error("resource limit exceeded: {kind} (limit={limit}, actual={actual})")]
    #[non_exhaustive]
    ResourceLimitExceeded {
        /// The kind of limit that was exceeded.
        kind: LimitKind,
        /// The configured limit value.
        limit: usize,
        /// The actual value that exceeded the limit.
        actual: usize,
    },

    /// The background task didn't end within the grace period of a shutdown. It has been
    /// aborted and has ended by the time this is returned.
    #[error("shutdown timeout exceeded")]
    ShutdownTimeout,
}

impl JwtSourceError {
    pub(super) fn initial_rpc_error(error: WorkloadApiError) -> Self {
        if error.is_unimplemented() {
            Self::UnsupportedRpc(error)
        } else {
            Self::Source(error)
        }
    }
}

/// The kind of resource limit that was exceeded.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum LimitKind {
    /// Maximum number of bundles exceeded.
    MaxBundles,
    /// Maximum bundle JWKS bytes exceeded.
    MaxBundleJwksBytes,
}

impl LimitKind {
    /// Returns a stable string representation of the limit kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxBundles => "max_bundles",
            Self::MaxBundleJwksBytes => "max_bundle_jwks_bytes",
        }
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a JWT bundle response was rejected after initial synchronization.
///
/// Most rejections keep the held bundles. An empty bundle map, or a zero-length value in it,
/// also removes the bundles it replaces; see [empty values](crate::JwtSource#empty-values).
/// Both are reported as `MissingRequiredField` for `JWTBundlesResponse.bundles`.
///
/// This diagnostic contains only a reason category, protocol field name, or limit kind.
///
/// Struct variants can gain fields, so patterns need `..`:
///
/// ```compile_fail,E0638
/// use spiffe::jwt_source::JwtUpdateRejection;
///
/// fn field(rejection: JwtUpdateRejection) -> Option<&'static str> {
///     match rejection {
///         JwtUpdateRejection::MissingRequiredField { field } => Some(field),
///         JwtUpdateRejection::InvalidResponseField { field } => Some(field),
///         JwtUpdateRejection::ResourceLimitExceeded { kind } => Some(kind.as_str()),
///         _ => None,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum JwtUpdateRejection {
    /// A mandatory response field was missing or empty.
    #[error("missing required JWT bundle response field: {field}")]
    #[non_exhaustive]
    MissingRequiredField {
        /// Name of the mandatory protocol field.
        field: &'static str,
    },
    /// A response field failed a structure or consistency check.
    #[error("invalid JWT bundle response field: {field}")]
    #[non_exhaustive]
    InvalidResponseField {
        /// Name of the invalid protocol field.
        field: &'static str,
    },
    /// A JWT bundle could not be parsed.
    #[error("invalid JWT bundle")]
    InvalidBundle,
    /// A bundle trust domain could not be parsed.
    #[error("invalid JWT bundle trust domain")]
    InvalidTrustDomain,
    /// The update exceeded a configured resource limit.
    #[error("JWT bundle update exceeded resource limit: {kind}")]
    #[non_exhaustive]
    ResourceLimitExceeded {
        /// The configured limit that was exceeded.
        kind: LimitKind,
    },
}

/// Kinds of errors, for metrics.
///
/// Label with [`MetricsErrorKind::as_str`], which is stable and has low cardinality.
/// Discriminant values are not stable: don't convert a kind with `as` or use it as an index.
///
/// Each event records one specific kind. `InitialSyncFailed` and `UpdateRejected` are also
/// umbrella kinds: a failed initial synchronization attempt records its specific kind and
/// `InitialSyncFailed`, and an update over a resource limit records the `Limit*` kind and
/// `UpdateRejected`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum MetricsErrorKind {
    /// Failed to create a Workload API client.
    ClientCreation,
    /// Failed to connect to the Workload API stream.
    StreamConnect,
    /// Error occurred while reading from the stream.
    StreamError,
    /// The Workload API stream ended unexpectedly.
    StreamEnded,
    /// Initial synchronization with the Workload API failed.
    InitialSyncFailed,
    /// Resource limit exceeded: maximum bundle count.
    LimitMaxBundles,
    /// Resource limit exceeded: maximum bundle JWKS bytes.
    LimitMaxBundleJwksBytes,
    /// A JWT bundle set update was rejected (validation failed), including a response the
    /// client could not parse, which is recorded as `UpdateRejected` instead of `StreamError`.
    UpdateRejected,
    /// Failed to join supervisor task during shutdown.
    SupervisorJoinFailed,
    /// The Workload API reported that no identity is issued to this workload.
    ///
    /// Recorded instead of `StreamConnect` or `StreamError` when the material RPC
    /// fails with this status, during initial synchronization and steady state.
    NoIdentityIssued,
    /// The Workload API denied permission (`PERMISSION_DENIED`) to the material RPC, which
    /// withdraws the source's material until a valid response.
    ///
    /// Recorded instead of `StreamConnect` or `StreamError` when the material RPC fails with
    /// this status, during initial synchronization and steady state. "No identity issued" is
    /// recorded as `NoIdentityIssued` instead.
    PermissionDenied,
}

impl MetricsErrorKind {
    /// Returns a string representation of the error kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientCreation => "client_creation",
            Self::StreamConnect => "stream_connect",
            Self::StreamError => "stream_error",
            Self::StreamEnded => "stream_ended",
            Self::InitialSyncFailed => "initial_sync_failed",
            Self::LimitMaxBundles => "limit_max_bundles",
            Self::LimitMaxBundleJwksBytes => "limit_max_bundle_jwks_bytes",
            Self::UpdateRejected => "update_rejected",
            Self::SupervisorJoinFailed => "supervisor_join_failed",
            Self::NoIdentityIssued => "no_identity_issued",
            Self::PermissionDenied => "permission_denied",
        }
    }
}

impl fmt::Display for MetricsErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::MetricsErrorKind;

    #[test]
    fn no_identity_issued_metrics_label_is_stable() {
        assert_eq!(
            MetricsErrorKind::NoIdentityIssued.as_str(),
            "no_identity_issued"
        );
        assert_eq!(
            MetricsErrorKind::NoIdentityIssued.to_string(),
            "no_identity_issued"
        );
    }

    /// Discriminants are not a stable contract (use `as_str()`), but 0.20.0 keeps every
    /// 0.19.0 value so that `kind as usize` in an exporter does not silently shift; kinds
    /// added since then come last.
    #[test]
    fn discriminants_keep_the_0_19_values() {
        let actual = [
            (MetricsErrorKind::ClientCreation as u8, 0),
            (MetricsErrorKind::StreamConnect as u8, 1),
            (MetricsErrorKind::StreamError as u8, 2),
            (MetricsErrorKind::StreamEnded as u8, 3),
            (MetricsErrorKind::InitialSyncFailed as u8, 4),
            (MetricsErrorKind::LimitMaxBundles as u8, 5),
            (MetricsErrorKind::LimitMaxBundleJwksBytes as u8, 6),
            (MetricsErrorKind::UpdateRejected as u8, 7),
            (MetricsErrorKind::SupervisorJoinFailed as u8, 8),
            (MetricsErrorKind::NoIdentityIssued as u8, 9),
            (MetricsErrorKind::PermissionDenied as u8, 10),
        ];
        for (index, (discriminant, expected)) in actual.into_iter().enumerate() {
            assert_eq!(discriminant, expected, "kind at position {index}");
        }
    }

    #[test]
    fn permission_denied_metrics_label_is_stable() {
        assert_eq!(
            MetricsErrorKind::PermissionDenied.as_str(),
            "permission_denied"
        );
        assert_eq!(
            MetricsErrorKind::PermissionDenied.to_string(),
            "permission_denied"
        );
    }
}
