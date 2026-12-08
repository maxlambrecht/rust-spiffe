//! Error types for the transport layer (gRPC/tonic).

use thiserror::Error;

/// A gRPC status code.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum GrpcStatusCode {
    /// The operation completed successfully.
    Ok,
    /// The operation was cancelled.
    Cancelled,
    /// An unknown error occurred.
    Unknown,
    /// The client supplied an invalid argument.
    InvalidArgument,
    /// The operation exceeded its deadline.
    DeadlineExceeded,
    /// The requested resource was not found.
    NotFound,
    /// The resource already exists.
    AlreadyExists,
    /// The caller does not have permission.
    PermissionDenied,
    /// A resource limit was exhausted.
    ResourceExhausted,
    /// A required precondition was not met.
    FailedPrecondition,
    /// The operation was aborted.
    Aborted,
    /// A value was outside the valid range.
    OutOfRange,
    /// The operation is not implemented.
    Unimplemented,
    /// An internal error occurred.
    Internal,
    /// The service is unavailable.
    Unavailable,
    /// Unrecoverable data loss or corruption occurred.
    DataLoss,
    /// The request is not authenticated.
    Unauthenticated,
}

impl GrpcStatusCode {
    const fn from_tonic(code: tonic::Code) -> Self {
        match code {
            tonic::Code::Ok => Self::Ok,
            tonic::Code::Cancelled => Self::Cancelled,
            tonic::Code::Unknown => Self::Unknown,
            tonic::Code::InvalidArgument => Self::InvalidArgument,
            tonic::Code::DeadlineExceeded => Self::DeadlineExceeded,
            tonic::Code::NotFound => Self::NotFound,
            tonic::Code::AlreadyExists => Self::AlreadyExists,
            tonic::Code::PermissionDenied => Self::PermissionDenied,
            tonic::Code::ResourceExhausted => Self::ResourceExhausted,
            tonic::Code::FailedPrecondition => Self::FailedPrecondition,
            tonic::Code::Aborted => Self::Aborted,
            tonic::Code::OutOfRange => Self::OutOfRange,
            tonic::Code::Unimplemented => Self::Unimplemented,
            tonic::Code::Internal => Self::Internal,
            tonic::Code::Unavailable => Self::Unavailable,
            tonic::Code::DataLoss => Self::DataLoss,
            tonic::Code::Unauthenticated => Self::Unauthenticated,
        }
    }

    /// Returns the lowercase gRPC status name, such as `"permission_denied"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
            Self::InvalidArgument => "invalid_argument",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::PermissionDenied => "permission_denied",
            Self::ResourceExhausted => "resource_exhausted",
            Self::FailedPrecondition => "failed_precondition",
            Self::Aborted => "aborted",
            Self::OutOfRange => "out_of_range",
            Self::Unimplemented => "unimplemented",
            Self::Internal => "internal",
            Self::Unavailable => "unavailable",
            Self::DataLoss => "data_loss",
            Self::Unauthenticated => "unauthenticated",
        }
    }
}

impl std::fmt::Display for GrpcStatusCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A gRPC error status.
///
/// Use [`Self::code`] to classify the failure.
///
/// The status message comes from the peer, such as a SPIFFE or SPIRE agent, and is
/// untrusted: it has no length limit and may contain credentials or control
/// characters. `Display` and `Debug` therefore omit it, and so does the source chain
/// of a status received over gRPC. `Display` renders only the code, for example
/// `gRPC status permission_denied`. Read the message explicitly with
/// [`Self::message`].
///
/// For a status received over gRPC, [`std::error::Error::source`] returns the
/// status's own cause, if any. That is a local failure, such as an I/O error when
/// connecting to the endpoint socket; a status sent by the peer has none. A cause
/// whose own source chain reaches another gRPC status is dropped, since that
/// status can carry the peer's text. When there is no cause, only the code and
/// message are kept; the peer's details and metadata are discarded. For a status
/// built with
/// [`TransportError::status_with_source`], `source` returns the supplied source,
/// formatted as given. The concrete source type and its text are not stable API
/// contracts.
pub struct GrpcStatusError {
    code: GrpcStatusCode,
    message: Box<str>,
    source: Option<StatusSource>,
}

enum StatusSource {
    /// A source supplied by the caller of `status_with_source`.
    Supplied(Box<dyn std::error::Error + Send + Sync>),
    /// A received status that has a local cause. tonic offers no way to take the
    /// cause out of the status, so the whole status is kept, including the peer's
    /// details and metadata. Only its cause is ever exposed: never format the
    /// status itself, and never return it from `source`.
    Received(tonic::Status),
}

impl StatusSource {
    fn as_error(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Supplied(source) => Some(source.as_ref()),
            Self::Received(status) => std::error::Error::source(status),
        }
    }
}

impl GrpcStatusError {
    fn new(code: GrpcStatusCode, message: impl Into<Box<str>>) -> Self {
        Self {
            code,
            message: message.into(),
            source: None,
        }
    }

    fn with_source(
        code: GrpcStatusCode,
        message: impl Into<Box<str>>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            source: Some(StatusSource::Supplied(Box::new(source))),
        }
    }

    fn received(status: tonic::Status) -> Self {
        let code = GrpcStatusCode::from_tonic(status.code());
        let message = status.message().into();
        // Keep the status only for its local cause. A cause whose chain reaches
        // another status can expose that status's peer text, so it is dropped.
        let keep = std::error::Error::source(&status).is_some_and(|cause| {
            std::iter::successors(Some(cause), |e| e.source())
                .all(|e| e.downcast_ref::<tonic::Status>().is_none())
        });
        Self {
            code,
            message,
            source: keep.then_some(StatusSource::Received(status)),
        }
    }

    /// Returns the gRPC status code.
    pub const fn code(&self) -> GrpcStatusCode {
        self.code
    }

    /// Returns the raw status message.
    ///
    /// For a status received over gRPC, this is text chosen by the peer. Treat it
    /// as untrusted: it has no length limit and may contain credentials or control
    /// characters. Don't log it or show it to users without bounding and
    /// sanitizing it first. `Display` and `Debug` omit it.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for GrpcStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gRPC status {}", self.code)
    }
}

// Written by hand to omit the message, and the details and metadata of a received
// status.
impl std::fmt::Debug for GrpcStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcStatusError")
            .field("code", &self.code)
            .field("message", &format_args!("<redacted>"))
            .field(
                "source",
                &self.source.as_ref().and_then(StatusSource::as_error),
            )
            .finish()
    }
}

impl std::error::Error for GrpcStatusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().and_then(StatusSource::as_error)
    }
}

/// An error returned while establishing a gRPC transport connection.
///
/// The underlying error is available through [`std::error::Error::source`]
/// for diagnostics. Its concrete type and formatted message may change
/// between releases.
#[derive(Debug)]
pub struct TransportConnectError {
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl TransportConnectError {
    fn new(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            source: Box::new(source),
        }
    }
}

impl std::fmt::Display for TransportConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gRPC transport connection failed: {}", self.source)
    }
}

impl std::error::Error for TransportConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// Errors produced by the shared transport layer (tonic channel/connector).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The endpoint transport is unsupported on the current platform.
    #[error("unsupported endpoint transport: {scheme}")]
    #[non_exhaustive]
    UnsupportedEndpointTransport {
        /// The unsupported transport scheme.
        scheme: &'static str,
    },

    /// gRPC status returned by the Workload API.
    #[error(transparent)]
    Status(#[from] GrpcStatusError),

    /// Transport error while connecting to the Workload API.
    #[error(transparent)]
    Connect(#[from] TransportConnectError),
}

impl TransportError {
    /// Creates a gRPC status error from a code and message, without a diagnostic source.
    pub fn status(code: GrpcStatusCode, message: impl Into<Box<str>>) -> Self {
        Self::Status(GrpcStatusError::new(code, message))
    }

    /// Creates a gRPC status error with a diagnostic source.
    ///
    /// The supplied code determines the classification, and the formatted error
    /// shows only the code. The source provides diagnostic context without
    /// overriding the code or message. It is returned by
    /// [`std::error::Error::source`] and formatted as given, so don't pass a source
    /// whose `Display` or `Debug` includes the message.
    pub fn status_with_source(
        code: GrpcStatusCode,
        message: impl Into<Box<str>>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Status(GrpcStatusError::with_source(code, message, source))
    }

    /// Creates a connection error with the supplied diagnostic source.
    ///
    /// The source is available through [`std::error::Error::source`].
    pub fn connect(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Connect(TransportConnectError::new(source))
    }

    /// Creates a gRPC status error from a status received over gRPC.
    ///
    /// The code and message are copied into the error. The message stays available
    /// through [`GrpcStatusError::message`] and is omitted from `Display` and
    /// `Debug`. [`std::error::Error::source`] returns the status's own cause, if
    /// any, instead of the status: the status's message, details and metadata are
    /// not reachable through the error. A cause whose source chain reaches another
    /// gRPC status is dropped, and a status without a cause keeps only its code and
    /// message.
    ///
    /// Hidden: it exists for `spire-api`, which shares this crate's transport, and
    /// isn't covered by the stability policy.
    #[doc(hidden)]
    pub fn from_tonic_status(status: tonic::Status) -> Self {
        Self::Status(GrpcStatusError::received(status))
    }

    pub(crate) fn from_transport(source: tonic::transport::Error) -> Self {
        Self::connect(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    /// Formats `err` and every error in its source chain with `Display`, `Debug`
    /// and alternate `Debug`.
    fn rendered_chain(err: &(dyn std::error::Error + 'static)) -> String {
        std::iter::successors(Some(err), |e| (*e).source())
            .map(|e| {
                format!(
                    "{e}
{e:?}
{e:#?}
"
                )
            })
            .collect::<Vec<_>>()
            .concat()
    }

    fn assert_omits(rendered: &str, canaries: &[&str]) {
        for canary in canaries {
            assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
        }
    }

    #[test]
    fn status_display_and_debug_omit_the_message() {
        let err = TransportError::status(GrpcStatusCode::Unavailable, "message-canary");

        assert_eq!(err.to_string(), "gRPC status unavailable");
        assert_eq!(
            format!("{err:?}"),
            "Status(GrpcStatusError { code: Unavailable, message: <redacted>, source: None })"
        );
        assert_omits(&rendered_chain(&err), &["message-canary"]);
        let TransportError::Status(status) = &err else {
            panic!("expected status error");
        };
        assert_eq!(status.code(), GrpcStatusCode::Unavailable);
        assert_eq!(status.message(), "message-canary");
        assert!(status.source().is_none());
    }

    #[test]
    fn status_with_source_omits_the_message_and_keeps_the_supplied_source() {
        let err = TransportError::status_with_source(
            GrpcStatusCode::Unavailable,
            "message-canary",
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "socket refused"),
        );

        assert_eq!(err.to_string(), "gRPC status unavailable");
        assert_omits(&rendered_chain(&err), &["message-canary"]);
        assert_eq!(
            err.source().expect("diagnostic source").to_string(),
            "socket refused"
        );
        let TransportError::Status(status) = err else {
            panic!("expected status error");
        };
        assert_eq!(status.code(), GrpcStatusCode::Unavailable);
        assert_eq!(status.message(), "message-canary");
    }

    fn received_status() -> tonic::Status {
        let mut status = tonic::Status::with_details(
            tonic::Code::PermissionDenied,
            "message-canary token=secret",
            b"details-canary".as_slice().into(),
        );
        status.metadata_mut().insert(
            "metadata-key-canary",
            "metadata-value-canary".parse().unwrap(),
        );
        status
    }

    const RECEIVED_CANARIES: &[&str] = &[
        "message-canary",
        "secret",
        "details-canary",
        "metadata-key-canary",
        "metadata-value-canary",
    ];

    #[test]
    fn received_status_omits_peer_text_from_display_debug_and_source_chain() {
        let err = TransportError::from_tonic_status(received_status());

        assert_eq!(err.to_string(), "gRPC status permission_denied");
        assert_omits(&rendered_chain(&err), RECEIVED_CANARIES);
        let TransportError::Status(status) = &err else {
            panic!("expected status error");
        };
        assert_eq!(status.code(), GrpcStatusCode::PermissionDenied);
        assert_eq!(status.message(), "message-canary token=secret");
        // A status sent by the peer has no cause of its own, and the status itself
        // is not exposed.
        assert!(status.source().is_none());
    }

    #[test]
    fn received_status_keeps_its_local_cause() {
        let mut status = received_status();
        status.set_source(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "socket not found",
        )));
        let err = TransportError::from_tonic_status(status);

        assert_omits(&rendered_chain(&err), RECEIVED_CANARIES);
        let cause = err.source().expect("local cause");
        assert_eq!(cause.to_string(), "socket not found");
        assert!(cause.downcast_ref::<std::io::Error>().is_some());
        assert!(cause.downcast_ref::<tonic::Status>().is_none());
        assert!(format!("{err:?}").contains("socket not found"));
    }

    /// An error that wraps a peer's status, the shape `tonic::Status::from_error`
    /// gets when a status is nested in another error's source chain.
    #[derive(Debug)]
    struct WrapsStatus(tonic::Status);

    impl std::fmt::Display for WrapsStatus {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("transport error")
        }
    }

    impl std::error::Error for WrapsStatus {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn received_status_drops_a_cause_that_reaches_a_peer_status() {
        // tonic copies the nested status's message and attaches the wrapping error
        // as the new status's source, so that source still reaches the peer's text.
        let status = tonic::Status::from_error(Box::new(WrapsStatus(received_status())));
        assert!(std::error::Error::source(&status).is_some());

        let err = TransportError::from_tonic_status(status);

        assert_omits(&rendered_chain(&err), RECEIVED_CANARIES);
        assert!(err.source().is_none());
    }

    #[test]
    fn received_status_without_a_cause_keeps_only_code_and_message() {
        let err = GrpcStatusError::received(received_status());

        assert_eq!(err.code(), GrpcStatusCode::PermissionDenied);
        assert_eq!(err.message(), "message-canary token=secret");
        // The status, with its details and metadata, is not kept.
        assert!(err.source.is_none());
    }

    #[test]
    fn log_rendering_keeps_the_local_cause_of_a_received_status() {
        // tonic builds a connect failure as a status whose message is the OS error
        // and whose source chain holds the local errors.
        let mut status = tonic::Status::unavailable("message-canary");
        status.set_source(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Connection refused (os error 61)",
        )));
        let err = TransportError::from_tonic_status(status);

        let logged = crate::observability::error_chain(&err).to_string();

        assert_eq!(
            logged,
            "gRPC status unavailable: Connection refused (os error 61)"
        );
        assert_omits(&logged, &["message-canary"]);
    }

    #[test]
    fn log_rendering_omits_a_received_status_message() {
        let err = TransportError::from_tonic_status(received_status());

        let logged = crate::observability::error_chain(&err).to_string();

        assert_eq!(logged, "gRPC status permission_denied");
    }

    #[test]
    fn received_status_maps_every_code() {
        let cases = [
            (tonic::Code::Ok, GrpcStatusCode::Ok),
            (tonic::Code::Cancelled, GrpcStatusCode::Cancelled),
            (tonic::Code::Unknown, GrpcStatusCode::Unknown),
            (
                tonic::Code::InvalidArgument,
                GrpcStatusCode::InvalidArgument,
            ),
            (
                tonic::Code::DeadlineExceeded,
                GrpcStatusCode::DeadlineExceeded,
            ),
            (tonic::Code::NotFound, GrpcStatusCode::NotFound),
            (tonic::Code::AlreadyExists, GrpcStatusCode::AlreadyExists),
            (
                tonic::Code::PermissionDenied,
                GrpcStatusCode::PermissionDenied,
            ),
            (
                tonic::Code::ResourceExhausted,
                GrpcStatusCode::ResourceExhausted,
            ),
            (
                tonic::Code::FailedPrecondition,
                GrpcStatusCode::FailedPrecondition,
            ),
            (tonic::Code::Aborted, GrpcStatusCode::Aborted),
            (tonic::Code::OutOfRange, GrpcStatusCode::OutOfRange),
            (tonic::Code::Unimplemented, GrpcStatusCode::Unimplemented),
            (tonic::Code::Internal, GrpcStatusCode::Internal),
            (tonic::Code::Unavailable, GrpcStatusCode::Unavailable),
            (tonic::Code::DataLoss, GrpcStatusCode::DataLoss),
            (
                tonic::Code::Unauthenticated,
                GrpcStatusCode::Unauthenticated,
            ),
        ];
        for (code, expected) in cases {
            let err = TransportError::from_tonic_status(tonic::Status::new(code, "detail"));
            let TransportError::Status(status) = err else {
                panic!("expected status error");
            };
            assert_eq!(status.code(), expected);
            assert_eq!(
                status.to_string(),
                format!("gRPC status {}", expected.as_str())
            );
        }
    }

    #[test]
    fn connect_display_is_dependency_independent() {
        let failure = tonic::transport::Endpoint::from_shared("http://")
            .expect_err("invalid endpoint should fail");
        let expected = failure.to_string();
        let err = TransportError::from_transport(failure);

        assert_eq!(
            err.to_string(),
            format!("gRPC transport connection failed: {expected}")
        );
        let TransportError::Connect(wrapper) = &err else {
            panic!("expected connection error");
        };
        assert_eq!(
            wrapper.source().expect("foreign source").to_string(),
            expected
        );
    }
}
