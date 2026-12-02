//! Crate-internal observability macros.
//!
//! Behavior:
//! - `tracing` feature => emit `tracing::*` events (preferred when enabled)
//! - `logging` feature (without `tracing`) => emit `log::*` records
//! - Neither enabled => macros consume variables via `format_args!` but produce no output
//!
//! This ensures that variables passed to logging macros are always consumed,
//! preventing `unused_variable` warnings when observability features are disabled.

#[expect(clippy::allow_attributes, reason = "might be used at any given time")]
#[allow(unused_macros, reason = "might not be used at any given time")]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        #[cfg(feature = "tracing")]
        {
            tracing::debug!($($arg)*);
        }
        #[cfg(all(not(feature = "tracing"), feature = "logging"))]
        {
            log::debug!($($arg)*);
        }
        #[cfg(not(any(feature = "tracing", feature = "logging")))]
        {
            let _type_check: std::fmt::Arguments<'_> = format_args!($($arg)*);
        }
    };
}

#[expect(clippy::allow_attributes, reason = "might be used at any given time")]
#[allow(unused_macros, reason = "might not be used at any given time")]
macro_rules! log_info {
    ($($arg:tt)*) => {
        #[cfg(feature = "tracing")]
        {
            tracing::info!($($arg)*);
        }
        #[cfg(all(not(feature = "tracing"), feature = "logging"))]
        {
            log::info!($($arg)*);
        }
        #[cfg(not(any(feature = "tracing", feature = "logging")))]
        {
            let _type_check: std::fmt::Arguments<'_> = format_args!($($arg)*);
        }
    };
}

#[expect(clippy::allow_attributes, reason = "might be used at any given time")]
#[allow(unused_macros, reason = "might not be used at any given time")]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        #[cfg(feature = "tracing")]
        {
            tracing::warn!($($arg)*);
        }
        #[cfg(all(not(feature = "tracing"), feature = "logging"))]
        {
            log::warn!($($arg)*);
        }
        #[cfg(not(any(feature = "tracing", feature = "logging")))]
        {
            let _type_check: std::fmt::Arguments<'_> = format_args!($($arg)*);
        }
    };
}

#[expect(clippy::allow_attributes, reason = "might be used at any given time")]
#[allow(unused_macros, reason = "might not be used at any given time")]
macro_rules! log_error {
    ($($arg:tt)*) => {
        #[cfg(feature = "tracing")]
        {
            tracing::error!($($arg)*);
        }
        #[cfg(all(not(feature = "tracing"), feature = "logging"))]
        {
            log::error!($($arg)*);
        }
        #[cfg(not(any(feature = "tracing", feature = "logging")))]
        {
            let _type_check: std::fmt::Arguments<'_> = format_args!($($arg)*);
        }
    };
}

pub(crate) use log_debug;
pub(crate) use log_error;
pub(crate) use log_info;
pub(crate) use log_warn;

/// Renders an error with its source chain on one line, for the crate's log lines.
///
/// `Display` of an error describes only that error; its cause is in `source()`.
/// Logging only `Display` would drop local context such as the OS error behind a
/// failed connection, so log lines use this instead. A cause whose text the line
/// already contains is skipped, since some errors include their source in their own
/// `Display`. Peer-supplied gRPC status text is never in a chain built by this
/// crate: see `GrpcStatusError`.
#[expect(
    clippy::allow_attributes,
    reason = "used only with the source features and in tests"
)]
#[allow(
    dead_code,
    reason = "unused in feature combinations without x509-source or jwt-source"
)]
pub(crate) struct ErrorChain<'a>(&'a dyn std::error::Error);

/// Wraps `error` so it renders with its source chain. See [`ErrorChain`].
#[expect(
    clippy::allow_attributes,
    reason = "used only with the source features and in tests"
)]
#[allow(
    dead_code,
    reason = "unused in feature combinations without x509-source or jwt-source"
)]
pub(crate) fn error_chain(error: &dyn std::error::Error) -> ErrorChain<'_> {
    ErrorChain(error)
}

impl std::fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut line = self.0.to_string();
        let mut cause = self.0.source();
        while let Some(err) = cause {
            let text = err.to_string();
            if !text.is_empty() && !line.contains(&text) {
                line.push_str(": ");
                line.push_str(&text);
            }
            cause = err.source();
        }
        f.write_str(&line)
    }
}
