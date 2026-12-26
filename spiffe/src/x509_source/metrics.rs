use super::errors::MetricsErrorKind;
use crate::workload_api::supervisor_common::RecorderPanics;
use std::sync::Arc;

/// Receives the metrics of an `X509Source`.
///
/// Implement this trait to integrate with your metrics system (e.g., Prometheus, `StatsD`),
/// with stable, low-cardinality labels such as [`MetricsErrorKind::as_str`].
///
/// The source calls the recorder synchronously, so a method that blocks delays updates and
/// shutdown, and `build()` during the initial synchronization.
///
/// Avoid panicking. The source catches every panic, logs the first one as a warning, and
/// carries on as if the method had returned. It keeps calling the recorder. The panic hook
/// still runs each time. In a program built with `panic = "abort"`, or if a destructor panics
/// while a panic unwinds, the process ends.
///
/// # Example
///
/// ```no_run
/// use spiffe::x509_source::{MetricsErrorKind, MetricsRecorder};
/// use std::sync::Arc;
///
/// struct MyMetrics;
///
/// impl MetricsRecorder for MyMetrics {
///     fn record_update(&self) {
///         // Record update metric
///     }
///
///     fn record_reconnect(&self) {
///         // Record reconnect metric
///     }
///
///     fn record_error(&self, kind: MetricsErrorKind) {
///         // Record error metric with kind label
///         println!("Error: {}", kind.as_str());
///     }
/// }
///
/// let metrics = Arc::new(MyMetrics);
/// // Pass to `X509SourceBuilder::metrics`.
/// ```
pub trait MetricsRecorder: Send + Sync {
    /// Records an applied X.509 context update.
    fn record_update(&self);

    /// Records a reconnect: once before each backoff sleep, after the initial synchronization.
    ///
    /// Failed attempts of the initial synchronization record
    /// [`MetricsErrorKind::InitialSyncFailed`] instead.
    fn record_reconnect(&self);

    /// Records an error of the given kind.
    fn record_error(&self, kind: MetricsErrorKind);
}

/// The application's recorder, with its panics contained. A source holds and calls only this.
pub(super) struct ContainedRecorder {
    recorder: Arc<dyn MetricsRecorder>,
    panics: RecorderPanics,
}

impl ContainedRecorder {
    pub(super) const fn new(recorder: Arc<dyn MetricsRecorder>) -> Self {
        Self {
            recorder,
            panics: RecorderPanics::new("X509Source"),
        }
    }

    pub(super) fn record_update(&self) {
        self.panics
            .contain("record_update", || self.recorder.record_update());
    }

    pub(super) fn record_reconnect(&self) {
        self.panics
            .contain("record_reconnect", || self.recorder.record_reconnect());
    }

    pub(super) fn record_error(&self, kind: MetricsErrorKind) {
        self.panics
            .contain("record_error", || self.recorder.record_error(kind));
    }
}
