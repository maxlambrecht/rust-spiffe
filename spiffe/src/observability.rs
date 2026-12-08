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
        #[cfg(test)]
        {
            $crate::observability::capture::record(
                $crate::observability::capture::Level::Debug,
                format_args!($($arg)*),
            );
        }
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
        #[cfg(test)]
        {
            $crate::observability::capture::record(
                $crate::observability::capture::Level::Info,
                format_args!($($arg)*),
            );
        }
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
        #[cfg(test)]
        {
            $crate::observability::capture::record(
                $crate::observability::capture::Level::Warn,
                format_args!($($arg)*),
            );
        }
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
        #[cfg(test)]
        {
            $crate::observability::capture::record(
                $crate::observability::capture::Level::Error,
                format_args!($($arg)*),
            );
        }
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

/// Test-only record of the events this crate emits on the current thread.
///
/// The macros above also hand every event to [`capture::record`] in test builds, in every
/// feature lane, so tests can assert levels and text without installing a logger. Events
/// are kept only while a [`capture::Capture`] is alive on the thread; a current-thread
/// tokio runtime runs spawned tasks, such as a source supervisor, on that thread too.
#[cfg(test)]
#[expect(
    clippy::allow_attributes,
    reason = "used only by tests of the source features"
)]
#[allow(
    dead_code,
    reason = "unused in lanes without x509-source or jwt-source"
)]
pub(crate) mod capture {
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Level {
        Debug,
        Info,
        Warn,
        Error,
    }

    type Events = Rc<RefCell<Vec<(Level, String)>>>;

    thread_local! {
        static SINK: RefCell<Option<Events>> = const { RefCell::new(None) };
    }

    pub(crate) fn record(level: Level, args: std::fmt::Arguments<'_>) {
        SINK.with_borrow(|sink| {
            if let Some(events) = sink {
                events.borrow_mut().push((level, args.to_string()));
            }
        });
    }

    /// Records events on this thread until dropped.
    pub(crate) struct Capture(Events);

    pub(crate) fn start() -> Capture {
        let events = Events::default();
        SINK.set(Some(Rc::clone(&events)));
        Capture(events)
    }

    impl Capture {
        /// Messages at `level` that contain `needle`, in order.
        pub(crate) fn lines(&self, level: Level, needle: &str) -> Vec<String> {
            self.0
                .borrow()
                .iter()
                .filter(|(l, message)| *l == level && message.contains(needle))
                .map(|(_, message)| message.clone())
                .collect()
        }

        pub(crate) fn count(&self, level: Level, needle: &str) -> usize {
            self.lines(level, needle).len()
        }

        /// Every message, at any level, that contains `needle`.
        pub(crate) fn all(&self, needle: &str) -> Vec<(Level, String)> {
            self.0
                .borrow()
                .iter()
                .filter(|(_, message)| message.contains(needle))
                .cloned()
                .collect()
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            SINK.set(None);
        }
    }
}
