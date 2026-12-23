use super::errors::MetricsErrorKind;

/// Receives the metrics of a `JwtSource`.
///
/// Implement this trait to integrate with your metrics system (e.g., Prometheus, `StatsD`),
/// with stable, low-cardinality labels such as [`MetricsErrorKind::as_str`]. Implementations
/// must not panic.
///
/// # Example
///
/// ```no_run
/// use spiffe::jwt_source::{MetricsErrorKind, MetricsRecorder};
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
/// // Use with JwtSourceBuilder::metrics()
/// ```
pub trait MetricsRecorder: Send + Sync {
    /// Records an applied JWT bundle set update.
    fn record_update(&self);

    /// Records a reconnect: once before each backoff sleep, after the initial synchronization.
    ///
    /// Failed attempts of the initial synchronization record
    /// [`MetricsErrorKind::InitialSyncFailed`] instead.
    fn record_reconnect(&self);

    /// Records an error of the given kind.
    fn record_error(&self, kind: MetricsErrorKind);
}
