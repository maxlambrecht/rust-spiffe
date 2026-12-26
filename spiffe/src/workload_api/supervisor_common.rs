//! Supervisor code shared by the X.509 and JWT sources.

use crate::observability::error_chain;
use crate::prelude::{debug, info, warn};
use crate::transport::Endpoint;
use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::source_publication::Lifecycle;
use futures::future::{Map, Shared};
use futures::FutureExt as _;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio::time::{sleep, Instant};
use tokio_util::sync::CancellationToken;

/// Public-owner cleanup is independent of the supervisor's references to Inner.
#[derive(Debug)]
pub(crate) struct SourceOwner {
    lifecycle: Arc<Lifecycle>,
    abort: OnceLock<AbortHandle>,
}

impl SourceOwner {
    pub(crate) const fn new(lifecycle: Arc<Lifecycle>) -> Self {
        Self {
            lifecycle,
            abort: OnceLock::new(),
        }
    }

    /// Installed synchronously after spawn, before another build await or public return.
    pub(crate) fn install_abort(&self, abort: AbortHandle) {
        let installed = self.abort.set(abort);
        debug_assert!(installed.is_ok(), "source supervisor installed only once");
    }
}

impl Drop for SourceOwner {
    fn drop(&mut self) {
        self.lifecycle.close();
        if let Some(abort) = self.abort.get() {
            abort.abort();
        }
    }
}

/// Compact joined outcome; does not retain a supervisor panic payload or Inner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JoinOutcome {
    Finished,
    Cancelled,
    Panicked,
}

fn join_outcome(result: Result<(), JoinError>) -> JoinOutcome {
    match result {
        Ok(()) => JoinOutcome::Finished,
        Err(error) if error.is_panic() => JoinOutcome::Panicked,
        Err(_) => JoinOutcome::Cancelled,
    }
}

type JoinCompletion = Shared<Map<JoinHandle<()>, fn(Result<(), JoinError>) -> JoinOutcome>>;

/// Durable ownership of the single source supervisor, independent of shutdown waiters.
#[derive(Debug)]
pub(crate) struct SupervisorTask {
    completion: JoinCompletion,
    abort: AbortHandle,
    failure_reported: AtomicBool,
}

impl SupervisorTask {
    pub(crate) fn new(handle: JoinHandle<()>) -> Self {
        let map_outcome: fn(Result<(), JoinError>) -> JoinOutcome = join_outcome;
        Self {
            abort: handle.abort_handle(),
            completion: handle.map(map_outcome).shared(),
            failure_reported: AtomicBool::new(false),
        }
    }

    pub(crate) fn abort_handle(&self) -> AbortHandle {
        self.abort.clone()
    }

    /// The boolean records only this caller's grace expiry. Even after abort,
    /// returning requires observation of the actual joined task completion.
    pub(crate) async fn join(&self, timeout: Option<Duration>) -> (JoinOutcome, bool) {
        if let Some(timeout) = timeout {
            // Tokio timeout polls completion before the deadline, including zero grace.
            if let Ok(outcome) = tokio::time::timeout(timeout, self.completion.clone()).await {
                return (outcome, false);
            }
            self.abort.abort();
            (self.completion.clone().await, true)
        } else {
            (self.completion.clone().await, false)
        }
    }

    /// Claim diagnostics only after Shared has persisted completion. No callback
    /// runs in its mapper or while a lifecycle lock is held.
    pub(crate) fn report_failure_once(&self, outcome: JoinOutcome) -> bool {
        outcome != JoinOutcome::Finished && !self.failure_reported.swap(true, Ordering::AcqRel)
    }
}

/// Contains the panics of one source's `MetricsRecorder`, so that the application's
/// instrumentation can't end the supervisor, `build()` or `shutdown()`.
///
/// With `panic = "abort"` there is nothing to catch: the process ends.
#[derive(Debug)]
pub(crate) struct RecorderPanics {
    source: &'static str,
    logged: AtomicBool,
}

impl RecorderPanics {
    pub(crate) const fn new(source: &'static str) -> Self {
        Self {
            source,
            logged: AtomicBool::new(false),
        }
    }

    /// Runs `callback`, which only calls the recorder's `method`. Logs the first panic.
    pub(crate) fn contain(&self, method: &str, callback: impl FnOnce()) {
        // `AssertUnwindSafe` holds because the callback reaches only the recorder, and the
        // source runs it with no lock held and no update half applied. A panic can leave only
        // the recorder's own state inconsistent, which is for the recorder to handle.
        let Err(payload) = catch_unwind(AssertUnwindSafe(callback)) else {
            return;
        };
        // The payload is the application's value too, and dropping it can panic again.
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
            #[expect(
                clippy::mem_forget,
                reason = "A payload that panicked while dropping another one is leaked, not \
                          dropped, because that could go on forever"
            )]
            std::mem::forget(payload);
        }
        if !self.logged.swap(true, Ordering::Relaxed) {
            warn!(
                "MetricsRecorder panicked in {method}: source={}; the source ignores this panic \
                 and later ones, and logs only this one",
                self.source
            );
        }
    }
}

/// Number of consecutive identical failures logged at WARN. The rest are logged at DEBUG, and
/// periodically at WARN again; see [`REWARN_INTERVAL`].
pub(crate) const MAX_CONSECUTIVE_SAME_ERROR: u32 = 3;

/// While the same failure keeps repeating after the first [`MAX_CONSECUTIVE_SAME_ERROR`]
/// warnings, it is logged at WARN again at most this often, with the failure count and the
/// outage duration, so a long outage stays visible at WARN.
pub(crate) const REWARN_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Which part of a source opens the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamPhase {
    InitialSync,
    Supervisor,
}

/// What a failure is, for [`ErrorTracker`]: failures of the same kind share a count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ErrorKey {
    ClientCreation,
    StreamConnect,
    UpdateRejected,
    /// No identity issued (expected transient state).
    NoIdentityIssued,
    /// The Workload API denied permission (`PERMISSION_DENIED`).
    PermissionDenied,
    /// An open stream failed.
    StreamError,
    /// An open stream ended.
    StreamEnded,
    /// An open stream delivered a response the client could not parse, which ends it.
    StreamRejected,
}

/// Failures since the last success: their number and when the first one happened.
#[derive(Debug, Clone, Copy)]
struct Outage {
    started: Instant,
    failures: u32,
}

/// Helper for tracking repeated errors to suppress log noise.
///
/// The first N consecutive failures of the same kind are logged at WARN, the rest at DEBUG,
/// except that a repeating failure is logged at WARN again once [`REWARN_INTERVAL`] has passed
/// since the last WARN. A different kind is logged at WARN and restarts the count.
///
/// The tracker also counts every failure since the last [`ErrorTracker::recover`] or
/// [`ErrorTracker::reset`], across kinds, for the outage fields in log lines.
pub(crate) struct ErrorTracker {
    last_error_kind: Option<ErrorKey>,
    consecutive_same_error: u32,
    max_consecutive: u32,
    outage: Option<Outage>,
    last_warn_at: Option<Instant>,
}

impl ErrorTracker {
    pub(crate) const fn new(max_consecutive: u32) -> Self {
        Self {
            last_error_kind: None,
            consecutive_same_error: 0,
            max_consecutive,
            outage: None,
            last_warn_at: None,
        }
    }

    /// Whether a failure of `error_kind` recorded now would be logged at WARN.
    pub(crate) fn would_warn(&self, error_kind: ErrorKey) -> bool {
        let rewarn_due = self
            .last_warn_at
            .is_none_or(|at| Instant::now().saturating_duration_since(at) >= REWARN_INTERVAL);
        self.last_error_kind != Some(error_kind)
            || self.consecutive_same_error < self.max_consecutive
            || rewarn_due
    }

    /// Records one failure and returns whether to log it at WARN (otherwise DEBUG).
    pub(crate) fn record_error(&mut self, error_kind: ErrorKey) -> bool {
        let now = Instant::now();
        let should_warn = self.would_warn(error_kind);

        if self.last_error_kind == Some(error_kind) {
            self.consecutive_same_error = self.consecutive_same_error.saturating_add(1);
        } else {
            self.consecutive_same_error = 1;
            self.last_error_kind = Some(error_kind);
        }
        let outage = self.outage.get_or_insert(Outage {
            started: now,
            failures: 0,
        });
        outage.failures = outage.failures.saturating_add(1);
        if should_warn {
            self.last_warn_at = Some(now);
        }

        should_warn
    }

    pub(crate) const fn reset(&mut self) {
        self.consecutive_same_error = 0;
        self.last_error_kind = None;
        self.outage = None;
        self.last_warn_at = None;
    }

    /// Ends the outage, if any, and returns how many failures it had and how long it lasted
    /// until `until`.
    pub(crate) fn recover(&mut self, until: Instant) -> Option<Recovery> {
        let outage = self.outage?;
        self.reset();
        Some(Recovery {
            failures: outage.failures,
            duration: until.saturating_duration_since(outage.started),
        })
    }

    /// Whether a failure was recorded since the last recovery or reset.
    pub(crate) const fn is_failing(&self) -> bool {
        self.outage.is_some()
    }

    pub(crate) const fn consecutive_count(&self) -> u32 {
        self.consecutive_same_error
    }

    /// Log fields for the current outage: `consecutive_failures=N, outage_secs=T`.
    pub(crate) fn failures(&self) -> Failures {
        let (failures, duration) = self.outage.map_or((0, Duration::ZERO), |outage| {
            (
                outage.failures,
                Instant::now().saturating_duration_since(outage.started),
            )
        });
        Failures { failures, duration }
    }
}

/// Outage fields for a failure log line. See [`ErrorTracker::failures`].
pub(crate) struct Failures {
    failures: u32,
    duration: Duration,
}

impl std::fmt::Display for Failures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "consecutive_failures={}, outage_secs={}",
            self.failures,
            self.duration.as_secs()
        )
    }
}

/// An outage that ended. See [`ErrorTracker::recover`].
pub(crate) struct Recovery {
    failures: u32,
    duration: Duration,
}

impl std::fmt::Display for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let plural = if self.failures == 1 { "" } else { "s" };
        write!(
            f,
            "{} consecutive failure{plural} over {}s",
            self.failures,
            self.duration.as_secs()
        )
    }
}

/// A source's client factory, and the endpoint label for log lines when the source resolved
/// the endpoint itself (`None` for a custom client factory). See [`endpoint_label`].
pub(crate) struct ClientConfig<F> {
    pub make_client: F,
    pub endpoint: Option<Arc<str>>,
}

impl<F> ClientConfig<F> {
    pub(crate) fn setup(&self) -> ClientSetup<'_, F> {
        ClientSetup {
            make_client: &self.make_client,
            endpoint: self.endpoint.as_deref(),
        }
    }
}

/// A borrowed [`ClientConfig`].
pub(crate) struct ClientSetup<'a, F> {
    pub make_client: &'a F,
    pub endpoint: Option<&'a str>,
}

impl<F> Clone for ClientSetup<'_, F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F> Copy for ClientSetup<'_, F> {}

/// Log state a source supervisor keeps across streams, and the log lines of an open stream.
///
/// `material` names what the stream carries in log lines: `X509 context` or
/// `JWT bundle set`.
pub(crate) struct SupervisorLog {
    /// Client creation, stream connection and open-stream failures, until a stream is stable.
    pub failures: ErrorTracker,
    /// Rejected responses on open streams, until a response is accepted.
    rejections: ErrorTracker,
    /// Whether the last stream ended before it was stable.
    flapping: bool,
    supervisor_id: u64,
}

impl SupervisorLog {
    pub(crate) const fn new(supervisor_id: u64) -> Self {
        Self {
            failures: ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR),
            rejections: ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR),
            flapping: false,
            supervisor_id,
        }
    }

    /// Logs a new stream: at INFO, or at DEBUG when the last stream ended before it was
    /// stable, so a flapping stream doesn't log a line per reconnect.
    pub(crate) fn connected(&self, stream: &str) {
        let id = self.supervisor_id;
        if self.flapping {
            debug!("Connected to Workload API {stream} stream (phase=Supervisor, id={id})");
        } else {
            info!("Connected to Workload API {stream} stream (phase=Supervisor, id={id})");
        }
    }

    pub(crate) const fn stream_closed(&mut self, stable: bool) {
        self.flapping = !stable;
    }

    /// Marks the stream opened at `opened_at` as stable: it delivered an applied update, or
    /// stayed open for the stability window. Ends the current outage and logs it at INFO.
    pub(crate) fn stream_stable(&mut self, opened_at: Instant) {
        self.flapping = false;
        if let Some(recovery) = self.failures.recover(opened_at) {
            info!(
                "Workload API stream recovered after {recovery}: id={}",
                self.supervisor_id
            );
        }
    }

    /// Logs an accepted response: applied, or a re-delivery of the held material.
    pub(crate) fn update_accepted(&mut self, material: &str, applied: bool) {
        let rejections = self.rejections.consecutive_count();
        if rejections > 0 {
            if applied {
                info!("Update validation recovered after {rejections} consecutive failures");
            } else {
                debug!(
                    "Update validation recovered with unchanged {material} after {rejections} \
                     consecutive failures"
                );
            }
            self.rejections.reset();
        }
        if applied {
            info!("{material} updated");
        } else {
            debug!("{material} unchanged; skipping update notification");
        }
    }

    /// Logs a response rejected when it was applied (for example, over a resource limit).
    pub(crate) fn update_rejected(&mut self, material: &str, error: &dyn std::error::Error) {
        let warn = self.rejections.record_error(ErrorKey::UpdateRejected);
        let count = self.rejections.consecutive_count();
        if warn {
            warn!(
                "Rejected {material} update: error={}, consecutive_rejections={count}",
                error_chain(error)
            );
        } else {
            debug!(
                "Rejected {material} update (repeated): error={}, consecutive_rejections={count}",
                error_chain(error)
            );
        }
    }

    /// Logs a response rejected for an empty mandatory `field`, which drops held material
    /// (`dropped`, described by `drop_note`). A drop is always logged at WARN: it needs held
    /// material first, so it can't repeat without an accepted update.
    pub(crate) fn empty_value_rejected(
        &mut self,
        material: &str,
        field: &str,
        dropped: bool,
        drop_note: &str,
    ) {
        let warn = self.rejections.record_error(ErrorKey::UpdateRejected);
        let count = self.rejections.consecutive_count();
        if dropped {
            warn!(
                "Rejected {material} update: missing {field}; {drop_note}: \
                 consecutive_rejections={count}"
            );
        } else if warn {
            warn!("Rejected {material} update: missing {field}: consecutive_rejections={count}");
        } else {
            debug!(
                "Rejected {material} update (repeated): missing {field}: \
                 consecutive_rejections={count}"
            );
        }
    }

    /// Logs an error read from an open stream, which ends it. `rejected` marks a response
    /// the client could not parse.
    pub(crate) fn stream_failed(&mut self, error: &WorkloadApiError, rejected: bool) {
        let (key, what) = open_stream_failure(error, rejected);
        let id = self.supervisor_id;
        if self.failures.record_error(key) {
            warn!(
                "{what}; reconnecting: id={id}, error={}, {}",
                error_chain(error),
                self.failures.failures()
            );
        } else {
            debug!(
                "{what} (repeated); reconnecting: id={id}, error={}, {}",
                error_chain(error),
                self.failures.failures()
            );
        }
    }

    /// Logs the end of an open stream.
    pub(crate) fn stream_ended(&mut self) {
        let id = self.supervisor_id;
        if self.failures.record_error(ErrorKey::StreamEnded) {
            warn!(
                "Workload API stream ended; reconnecting: id={id}, {}",
                self.failures.failures()
            );
        } else {
            debug!(
                "Workload API stream ended (repeated); reconnecting: id={id}, {}",
                self.failures.failures()
            );
        }
    }
}

/// Logs the connection of an initial synchronization attempt: at INFO, or at DEBUG when an
/// earlier attempt failed. `stream` names the stream, as in `X509 context`.
pub(crate) fn log_initial_connected(tracker: &ErrorTracker, stream: &str) {
    if tracker.is_failing() {
        debug!("Connected to Workload API {stream} stream (phase=InitialSync)");
    } else {
        info!("Connected to Workload API {stream} stream (phase=InitialSync)");
    }
}

/// Logs a retried failure of the first message during initial synchronization, through the
/// tracker (three warnings, then debug, with a warning every five minutes). `failure` is the
/// error read and whether it is a response the client could not parse, or `None` when the
/// stream ended.
pub(crate) fn log_initial_stream_failure(
    tracker: &mut ErrorTracker,
    failure: Option<(&WorkloadApiError, bool)>,
) {
    let Some((error, rejected)) = failure else {
        if tracker.record_error(ErrorKey::StreamEnded) {
            warn!(
                "Initial sync: Workload API stream ended immediately; will retry: {}",
                tracker.failures()
            );
        } else {
            debug!(
                "Initial sync: Workload API stream ended immediately (repeated); will retry: {}",
                tracker.failures()
            );
        }
        return;
    };
    let (key, what) = open_stream_failure(error, rejected);
    if tracker.record_error(key) {
        warn!(
            "Initial sync: {what}; will retry: error={}, {}",
            error_chain(error),
            tracker.failures()
        );
    } else {
        debug!(
            "Initial sync: {what} (repeated); will retry: error={}, {}",
            error_chain(error),
            tracker.failures()
        );
    }
}

/// How a failure read from an open stream is tracked and described in logs.
const fn open_stream_failure(error: &WorkloadApiError, rejected: bool) -> (ErrorKey, &'static str) {
    if rejected {
        return (
            ErrorKey::StreamRejected,
            "Rejected response on Workload API stream",
        );
    }
    match error {
        WorkloadApiError::NoIdentityIssued => (
            ErrorKey::NoIdentityIssued,
            "No identity issued on Workload API stream",
        ),
        WorkloadApiError::PermissionDenied(_) => (
            ErrorKey::PermissionDenied,
            "Workload API denied permission on stream",
        ),
        _ => (ErrorKey::StreamError, "Workload API stream error"),
    }
}

/// Renders a resolved endpoint for log lines: `unix:<path>` or `tcp://<ip>:<port>`.
///
/// A parsed [`Endpoint`] holds no user info, query or fragment (they are rejected when it is
/// parsed), so this never shows credentials that `SPIFFE_ENDPOINT_SOCKET` may carry. Control
/// characters in a socket path are escaped.
pub(crate) fn endpoint_label(endpoint: &Endpoint) -> Arc<str> {
    let label = match endpoint {
        Endpoint::Unix(path) => {
            format!("unix:{}", path.to_string_lossy().escape_debug())
        }
        Endpoint::Tcp { host, port } => {
            format!("tcp://{}", std::net::SocketAddr::new(*host, *port))
        }
    };
    Arc::from(label)
}

/// Log suffix naming the endpoint a client is created for, if the source knows it.
pub(crate) struct EndpointField<'a>(pub Option<&'a str>);

impl std::fmt::Display for EndpointField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(endpoint) => write!(f, ", endpoint={endpoint}"),
            None => Ok(()),
        }
    }
}

/// Panics in the caller when the current Tokio runtime has no time driver.
///
/// The supervisor sleeps between reconnects. Without the driver it would panic on its
/// first sleep, inside the spawned task, and the source would close for good. Tokio has
/// no non-panicking query for the driver, so building a timer is the check: `Sleep`
/// panics on construction ("timers are disabled") and registers nothing until polled.
#[track_caller]
pub(crate) fn assert_time_driver() {
    drop(sleep(Duration::ZERO));
}

pub(crate) async fn sleep_or_cancel(token: &CancellationToken, dur: Duration) -> bool {
    tokio::select! {
        () = token.cancelled() => true,
        () = sleep(dur) => false,
    }
}

/// Bounds the whole initial synchronization future by the configured deadline.
///
/// Returns `None` on timeout. The future is dropped before this returns, and
/// `cancel` is cancelled. A `None` timeout waits without a deadline.
///
/// The deadline is not a cutoff for the future's progress: each wake-up polls the
/// future before the timer. If the task resumes after the deadline, that poll still
/// runs. Output that is ready in it is returned instead of a timeout, and state it
/// records before returning pending is visible to the caller.
pub(crate) async fn with_initial_deadline<F: Future>(
    initial_sync: F,
    cancel: &CancellationToken,
    timeout: Option<Duration>,
) -> Option<F::Output> {
    let Some(timeout) = timeout else {
        return Some(initial_sync.await);
    };

    match tokio::time::timeout(timeout, initial_sync).await {
        Ok(output) => Some(output),
        Err(_elapsed) => {
            cancel.cancel();
            None
        }
    }
}

/// Formats the optional cause of an initial synchronization timeout.
pub(crate) struct LastError<'a, E>(Option<&'a E>);

impl<'a, E> LastError<'a, E> {
    pub(crate) const fn new(last_error: Option<&'a E>) -> Self {
        Self(last_error)
    }
}

impl<E: std::fmt::Display> std::fmt::Display for LastError<'_, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(error) => write!(f, "; last error: {error}"),
            None => f.write_str(" before the first attempt completed"),
        }
    }
}

/// Lowest reconnect delay a source uses: smaller configured values are raised to it, so a
/// failing agent is never retried in a tight loop.
pub(crate) const MIN_RECONNECT_BACKOFF: Duration = Duration::from_millis(MIN_RECONNECT_BACKOFF_MS);
const MIN_RECONNECT_BACKOFF_MS: u64 = 1;

/// Doubles `current` up to `max`, less a random jitter of up to 10%, so a fleet that starts
/// together doesn't reconnect in step. The result is never below `min`.
///
/// Durations are computed in whole milliseconds. `current` and `max` below
/// [`MIN_RECONNECT_BACKOFF`] are raised to it, so a sub-millisecond or zero configuration
/// still grows instead of retrying with no delay.
pub(crate) fn next_backoff(current: Duration, min: Duration, max: Duration) -> Duration {
    let cur = u64::try_from(current.as_millis())
        .unwrap_or(u64::MAX)
        .max(MIN_RECONNECT_BACKOFF_MS);
    let max = u64::try_from(max.as_millis())
        .unwrap_or(u64::MAX)
        .max(MIN_RECONNECT_BACKOFF_MS);

    let base = (cur.saturating_mul(2)).min(max);

    let jitter = base / 10;
    let add = if jitter > 0 {
        fastrand::u64(0..=jitter)
    } else {
        0
    };

    // Subtract the jitter first, so the result varies also when `base` is `max`.
    let jitter_base = base.saturating_sub(jitter);
    // `min` comes last: the jitter and the rounding to milliseconds can go below it.
    Duration::from_millis(jitter_base.saturating_add(add)).max(min)
}

/// Slower backoff while no identity is issued, an expected transient state.
///
/// It counts from at least 1 s, up to 10 s or a ninth above `min`, whichever is higher, but
/// never above `max`.
pub(crate) fn next_backoff_for_no_identity(
    current: Duration,
    min: Duration,
    max: Duration,
) -> Duration {
    const START: Duration = Duration::from_secs(1);
    const LIMIT: Duration = Duration::from_secs(10);

    // Less the 10% of jitter, a ninth above `min` is `min` again: with a high `min`, the delays
    // spread evenly above it.
    let limit = LIMIT.max(min.saturating_add(min / 9));
    next_backoff(current.max(START), min, max.min(limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn initial_deadline_elapse_returns_none_drops_future_and_cancels_token() {
        let cancel = CancellationToken::new();
        let (drop_tx, dropped) = tokio::sync::oneshot::channel::<()>();
        let pending = async move {
            let _drop_tx = drop_tx;
            std::future::pending::<()>().await;
        };

        let outcome = with_initial_deadline(pending, &cancel, Some(Duration::from_secs(5))).await;

        assert!(outcome.is_none());
        assert!(cancel.is_cancelled());
        assert!(
            dropped.await.is_err(),
            "the timed-out future is dropped before the helper returns"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn initial_deadline_returns_output_completed_before_deadline() {
        let cancel = CancellationToken::new();

        let outcome =
            with_initial_deadline(async { "synced" }, &cancel, Some(Duration::from_secs(60))).await;

        assert_eq!(outcome, Some("synced"));
        assert!(!cancel.is_cancelled());
    }

    async fn is_pending_after_one_poll<F: Future>(mut future: std::pin::Pin<&mut F>) -> bool {
        std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx).is_pending()))
            .await
    }

    /// A task that resumes after the deadline polls the future once more before the
    /// timer, so a failure recorded in that poll replaces the earlier one.
    #[tokio::test(start_paused = true)]
    async fn initial_deadline_late_poll_records_failure_before_timing_out() {
        let cancel = CancellationToken::new();
        let (fail, failure) = tokio::sync::oneshot::channel();
        let mut last_error = None;
        {
            let attempts = async {
                last_error = Some("before the deadline");
                last_error = Some(failure.await.unwrap());
                std::future::pending::<()>().await;
            };
            let mut bounded = std::pin::pin!(with_initial_deadline(
                attempts,
                &cancel,
                Some(Duration::from_secs(5))
            ));
            assert!(is_pending_after_one_poll(bounded.as_mut()).await);

            // The failure arrives, but the task is not polled until after the deadline.
            tokio::time::advance(Duration::from_secs(10)).await;
            fail.send("after the deadline").unwrap();

            assert_eq!(bounded.await, None);
        }
        assert_eq!(last_error, Some("after the deadline"));
        assert!(cancel.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn initial_deadline_late_poll_with_ready_output_is_not_a_timeout() {
        let cancel = CancellationToken::new();
        let (complete, completion) = tokio::sync::oneshot::channel();
        let mut bounded = std::pin::pin!(with_initial_deadline(
            completion,
            &cancel,
            Some(Duration::from_secs(5))
        ));
        assert!(is_pending_after_one_poll(bounded.as_mut()).await);

        tokio::time::advance(Duration::from_secs(10)).await;
        complete.send("synced").unwrap();

        assert_eq!(bounded.await, Some(Ok("synced")));
        assert!(!cancel.is_cancelled());
    }

    #[tokio::test]
    async fn no_initial_deadline_passes_output_through() {
        let cancel = CancellationToken::new();

        let outcome = with_initial_deadline(async { "synced" }, &cancel, None).await;

        assert_eq!(outcome, Some("synced"));
        assert!(!cancel.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_failure_warns_three_times_then_once_per_rewarn_interval() {
        let mut tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);
        let mut warned = Vec::new();
        // One failure every 10 s for 30 minutes.
        for attempt in 0..180 {
            if tracker.record_error(ErrorKey::ClientCreation) {
                warned.push(attempt);
            }
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        // The first three, then one per five minutes after the last warning.
        assert_eq!(warned, [0, 1, 2, 32, 62, 92, 122, 152]);
        assert_eq!(
            tracker.failures().to_string(),
            "consecutive_failures=180, outage_secs=1800"
        );

        let recovery = tracker.recover(Instant::now()).unwrap();
        assert_eq!(recovery.to_string(), "180 consecutive failures over 1800s");
        assert!(tracker.recover(Instant::now()).is_none());
        assert!(tracker.record_error(ErrorKey::ClientCreation));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_failure_kind_warns_and_the_outage_spans_kinds() {
        let mut tracker = ErrorTracker::new(MAX_CONSECUTIVE_SAME_ERROR);
        for _ in 0..5 {
            tracker.record_error(ErrorKey::ClientCreation);
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert!(tracker.record_error(ErrorKey::StreamConnect));
        assert_eq!(
            tracker.failures().to_string(),
            "consecutive_failures=6, outage_secs=5"
        );
    }

    #[test]
    fn last_error_formats_cause_or_absence() {
        assert_eq!(
            LastError::new(Some(&"no identity issued")).to_string(),
            "; last error: no identity issued"
        );
        assert_eq!(
            LastError::<&str>::new(None).to_string(),
            " before the first attempt completed"
        );
    }

    #[test]
    fn next_backoff_at_max_preserves_jitter() {
        let max = Duration::from_secs(30);
        let lo = max.saturating_sub(max / 10);

        for _ in 0..100 {
            let result = next_backoff(max, MIN_RECONNECT_BACKOFF, max);
            assert!(
                result >= lo && result <= max,
                "expected backoff in [{lo:?}, {max:?}], got {result:?}"
            );
        }

        let mut results = std::collections::HashSet::new();
        for _ in 0..100 {
            results.insert(next_backoff(max, MIN_RECONNECT_BACKOFF, max).as_millis());
        }
        assert!(
            results.len() > 1,
            "expected jitter to produce varying results, got {results:?}"
        );
    }

    #[test]
    fn next_backoff_floors_sub_millisecond_and_zero_current() {
        let max = Duration::from_secs(10);
        for start in [Duration::ZERO, Duration::from_micros(500)] {
            let mut backoff = next_backoff(start, MIN_RECONNECT_BACKOFF, max);
            assert!(
                backoff >= MIN_RECONNECT_BACKOFF,
                "start {start:?}: expected at least 1 ms, got {backoff:?}"
            );
            for _ in 0..5 {
                let next = next_backoff(backoff, MIN_RECONNECT_BACKOFF, max);
                assert!(
                    next > backoff,
                    "start {start:?}: backoff did not grow: {backoff:?} -> {next:?}"
                );
                assert!(next <= max, "start {start:?}: {next:?} exceeds {max:?}");
                backoff = next;
            }
        }
    }

    #[test]
    fn next_backoff_floors_sub_millisecond_max() {
        for max in [Duration::ZERO, Duration::from_micros(500)] {
            assert_eq!(
                next_backoff(Duration::ZERO, MIN_RECONNECT_BACKOFF, max),
                MIN_RECONNECT_BACKOFF
            );
            assert_eq!(
                next_backoff(Duration::from_secs(5), MIN_RECONNECT_BACKOFF, max),
                MIN_RECONNECT_BACKOFF
            );
        }
    }

    #[test]
    fn no_identity_backoff_starts_at_minimum_1s() {
        // At least 1 s, doubled to 2 s, less up to 10% jitter.
        let result = next_backoff_for_no_identity(
            Duration::from_millis(100),
            MIN_RECONNECT_BACKOFF,
            Duration::from_secs(30),
        );
        assert!(
            result >= Duration::from_millis(1800),
            "expected >= 1800ms (2s - 10% jitter), got {}ms",
            result.as_millis()
        );
    }

    #[test]
    fn no_identity_backoff_respects_default_10s_cap() {
        let result = next_backoff_for_no_identity(
            Duration::from_secs(8),
            MIN_RECONNECT_BACKOFF,
            Duration::from_secs(60),
        );
        assert!(
            result <= Duration::from_secs(11),
            "expected <= 11s (10s + jitter), got {}ms",
            result.as_millis()
        );
    }

    #[test]
    fn no_identity_backoff_respects_user_max_below_default() {
        let result = next_backoff_for_no_identity(
            Duration::from_secs(2),
            MIN_RECONNECT_BACKOFF,
            Duration::from_secs(3),
        );
        assert!(
            result <= Duration::from_millis(3300),
            "expected <= 3.3s (3s + jitter), got {}ms",
            result.as_millis()
        );
    }

    #[test]
    fn no_identity_backoff_grows_exponentially() {
        let first = next_backoff_for_no_identity(
            Duration::from_secs(1),
            MIN_RECONNECT_BACKOFF,
            Duration::from_secs(30),
        );
        let second =
            next_backoff_for_no_identity(first, MIN_RECONNECT_BACKOFF, Duration::from_secs(30));

        assert!(
            second > first,
            "expected growth: first={}ms, second={}ms",
            first.as_millis(),
            second.as_millis()
        );
    }
}
