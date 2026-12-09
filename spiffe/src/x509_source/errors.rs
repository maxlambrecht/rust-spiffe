use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::supervisor_common::LastError;
use std::fmt;
use thiserror::Error;

/// Errors returned by `X509Source`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum X509SourceError {
    /// Failed to retrieve or refresh X.509 material from the source.
    ///
    /// During the initial synchronization performed by [`X509Source::new`](crate::X509Source::new)/
    /// [`X509SourceBuilder::build`](crate::X509SourceBuilder::build), most underlying
    /// [`WorkloadApiError`]s (e.g. transient connectivity failures, `NoIdentityIssued`)
    /// are retried with backoff rather than surfaced immediately. Endpoint configuration,
    /// fixed or from `SPIFFE_ENDPOINT_SOCKET`, is validated before synchronization. gRPC `INVALID_ARGUMENT` fails initial sync
    /// immediately; an unsupported `FetchX509SVID` returns [`Self::UnsupportedRpc`].
    /// Steady-state reconnects continue retrying after successful initial sync.
    #[error("x509 source error: {0}")]
    Source(#[from] WorkloadApiError),

    /// The required `FetchX509SVID` RPC returned gRPC `UNIMPLEMENTED` during initial sync.
    ///
    /// Includes failures in response headers or trailers before the first accepted
    /// item. The original Workload API error, status code, and diagnostic cause are
    /// retained. Correct the server/profile configuration and build a new source.
    /// After successful initialization, this status continues to be retried.
    #[error("required Workload API RPC FetchX509SVID is unsupported during initial synchronization: {0}")]
    UnsupportedRpc(#[source] WorkloadApiError),

    /// No SVID could be selected from the received context.
    ///
    /// This can occur when:
    /// - The picker rejects all available SVIDs
    /// - No default SVID is available and no picker is configured
    /// - The selected SVID is expired or the local clock is unavailable
    ///
    /// Initial synchronization requires a usable identity. Later complete updates
    /// still replace trust bundles even when this error prevents identity acquisition.
    /// If expiry is unexpected, check the host's clock for skew.
    #[error("no suitable svid found")]
    NoSuitableSvid,

    /// The monitored material RPC denied permission. Recovery requires a valid complete response.
    #[error("material withdrawn: {0}")]
    Withdrawn(#[source] std::sync::Arc<WorkloadApiError>),

    /// The source was closed.
    #[error("source is closed")]
    Closed,

    /// Initial synchronization did not complete within the configured
    /// [`X509SourceBuilder::initial_sync_timeout`](crate::X509SourceBuilder::initial_sync_timeout).
    ///
    /// `last_error` is the latest recoverable failure seen before the timeout was
    /// returned, or `None`. A poll after the deadline can still record a newer one.
    /// Match the field to read it. A gRPC status in it is shown by its code only; read
    /// the agent's text with [`GrpcStatusError::message`](crate::transport::error::GrpcStatusError::message).
    ///
    /// Terminal failures are returned directly, without waiting for the deadline.
    #[error("initial synchronization timed out{}", LastError::new(.last_error.as_deref()))]
    #[non_exhaustive]
    InitialSyncTimeout {
        /// The most recent recoverable failure, if any attempt failed before the timeout.
        #[source]
        last_error: Option<Box<Self>>,
    },

    /// The workload API stream ended.
    ///
    /// This error occurs when the gRPC stream from the Workload API terminates
    /// normally (returns `None`). This is distinct from `Source(WorkloadApiError)`,
    /// which represents actual errors during stream operations.
    ///
    /// **When this occurs:**
    /// - The stream reaches end-of-stream (normal termination)
    /// - The connection is closed by the server
    ///
    /// **Not to be confused with:**
    /// - `Source(WorkloadApiError::EmptyResponse)` - occurs when the API returns
    ///   empty data, not when the stream ends
    /// - `Source(WorkloadApiError::Transport(...))` - occurs for transport-level errors
    #[error("workload api stream ended")]
    StreamEnded,

    /// Resource limit exceeded.
    ///
    /// This error indicates that a received X.509 context exceeds one of the configured
    /// resource limits. The error includes the kind of limit, the configured limit, and
    /// the actual value that exceeded it.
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

    /// Shutdown timeout exceeded.
    ///
    /// Returned by `shutdown()` and `shutdown_with_timeout()` when the background
    /// task does not complete within the grace period. The task has been aborted
    /// and joined by the time this is returned.
    #[error("shutdown timeout exceeded")]
    ShutdownTimeout,
}

impl X509SourceError {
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
    /// Maximum number of SVIDs exceeded.
    MaxSvids,
    /// Maximum number of bundles exceeded.
    MaxBundles,
    /// Maximum bundle DER bytes exceeded.
    MaxBundleDerBytes,
}

impl LimitKind {
    /// Returns a stable string representation of the limit kind.
    ///
    /// This is useful for error messages, metrics labels, and logging.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxSvids => "max_svids",
            Self::MaxBundles => "max_bundles",
            Self::MaxBundleDerBytes => "max_bundle_der_bytes",
        }
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason an X.509 response was rejected after initial synchronization.
///
/// A rejected response keeps the held material, except after an empty SVID value. The
/// Workload API says to report and discard a response whose mandatory field is empty (§4.5),
/// and forbids keeping previously received values after an empty one (§4.4):
///
/// - An SVID with an empty `bundle` replaces with an empty one the held bundle of the trust
///   domain of that SVID's leaf certificate and that of the trust domain its `spiffe_id`
///   names, whether a held SVID is in it or it is only federated. If the leaf is not valid,
///   the bundles of all held SVIDs' trust domains are emptied too.
/// - An SVID with an empty `x509_svid` or `x509_svid_key` removes the held SVIDs with the
///   SPIFFE ID of that SVID's leaf certificate or the one its `spiffe_id` names, or every
///   held SVID if neither can be read. A configured picker then selects among the SVIDs
///   left; without one, [`X509Source::svid`](crate::X509Source::svid) returns
///   `NoSuitableSvid` if the selected SVID was removed.
///
/// Either is reported as `MissingRequiredField` with the field direct
/// [`WorkloadApiClient`](crate::WorkloadApiClient) callers see: the first empty one, with
/// every SVID's `bundle` checked before the other fields. Material no empty value replaces
/// stays; the rejected response's `federated_bundles` is not applied.
/// [`X509Source::is_healthy`](crate::X509Source::is_healthy) returns `false` while no SVID
/// is selected or the selected SVID's trust domain has no authority.
///
/// This diagnostic contains only a reason category, protocol field name, or limit kind.
///
/// Struct variants can gain fields, so patterns need `..`:
///
/// ```compile_fail,E0638
/// use spiffe::x509_source::X509UpdateRejection;
///
/// fn field(rejection: X509UpdateRejection) -> Option<&'static str> {
///     match rejection {
///         X509UpdateRejection::MissingRequiredField { field } => Some(field),
///         X509UpdateRejection::InvalidResponseField { field } => Some(field),
///         X509UpdateRejection::ResourceLimitExceeded { kind } => Some(kind.as_str()),
///         _ => None,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum X509UpdateRejection {
    /// A mandatory response field was missing or empty.
    #[error("missing required X.509 response field: {field}")]
    #[non_exhaustive]
    MissingRequiredField {
        /// Name of the mandatory protocol field.
        field: &'static str,
    },
    /// A response field failed a structure or consistency check.
    #[error("invalid X.509 response field: {field}")]
    #[non_exhaustive]
    InvalidResponseField {
        /// Name of the invalid protocol field.
        field: &'static str,
    },
    /// An X.509 SVID could not be parsed.
    #[error("invalid X.509 SVID")]
    InvalidSvid,
    /// An X.509 bundle could not be parsed.
    #[error("invalid X.509 bundle")]
    InvalidBundle,
    /// A bundle trust domain could not be parsed.
    #[error("invalid X.509 bundle trust domain")]
    InvalidTrustDomain,
    /// The update exceeded a configured resource limit.
    #[error("X.509 update exceeded resource limit: {kind}")]
    #[non_exhaustive]
    ResourceLimitExceeded {
        /// The configured limit that was exceeded.
        kind: LimitKind,
    },
}

/// Error kinds for structured metrics reporting.
///
/// Use these stable, low-cardinality labels when recording metrics.
///
/// Each event records one specific kind. `InitialSyncFailed` and `UpdateRejected` are also
/// umbrella kinds: a failed initial synchronization attempt records its specific kind and
/// `InitialSyncFailed`, and an update over a resource limit records the `Limit*` kind and
/// `UpdateRejected`.
///
/// Label with [`MetricsErrorKind::as_str`]. Discriminant values are not stable: don't
/// convert a kind with `as` or use it as an index.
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
    /// No suitable SVID could be selected from the context, or the selected SVID is expired
    /// per the local clock.
    ///
    /// Recorded when initial synchronization rejects such a context, and, in addition to an
    /// update, when an accepted update publishes one.
    NoSuitableSvid,
    /// Resource limit exceeded: maximum SVID count.
    LimitMaxSvids,
    /// Resource limit exceeded: maximum bundle count.
    LimitMaxBundles,
    /// Resource limit exceeded: maximum bundle DER bytes.
    LimitMaxBundleDerBytes,
    /// An X.509 context update was rejected (validation failed), including a response the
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
    ///
    /// This is useful for metrics systems that require string labels.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientCreation => "client_creation",
            Self::StreamConnect => "stream_connect",
            Self::StreamError => "stream_error",
            Self::StreamEnded => "stream_ended",
            Self::InitialSyncFailed => "initial_sync_failed",
            Self::NoSuitableSvid => "no_suitable_svid",
            Self::LimitMaxSvids => "limit_max_svids",
            Self::LimitMaxBundles => "limit_max_bundles",
            Self::LimitMaxBundleDerBytes => "limit_max_bundle_der_bytes",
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
            (MetricsErrorKind::NoSuitableSvid as u8, 5),
            (MetricsErrorKind::LimitMaxSvids as u8, 6),
            (MetricsErrorKind::LimitMaxBundles as u8, 7),
            (MetricsErrorKind::LimitMaxBundleDerBytes as u8, 8),
            (MetricsErrorKind::UpdateRejected as u8, 9),
            (MetricsErrorKind::SupervisorJoinFailed as u8, 10),
            (MetricsErrorKind::NoIdentityIssued as u8, 11),
            (MetricsErrorKind::PermissionDenied as u8, 12),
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
