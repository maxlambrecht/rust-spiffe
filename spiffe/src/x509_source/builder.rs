use super::errors::X509SourceError;
use super::metrics::MetricsRecorder;
use super::source::X509Source;
use crate::transport::Endpoint;
use crate::workload_api::supervisor_common::{endpoint_label, ClientConfig, MIN_RECONNECT_BACKOFF};
use crate::workload_api::{WorkloadApiClient, WorkloadApiError};
use crate::x509_source::types::{ClientFactory, SvidPicker};
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

/// Reconnect/backoff configuration.
///
/// When the Workload API connection fails, the source will retry with exponential
/// backoff between `min_backoff` and `max_backoff`. The backoff includes small jitter
/// to prevent synchronized reconnect storms in high-concurrency scenarios.
///
/// If `min_backoff > max_backoff`, they will be swapped to ensure valid configuration.
/// A `min_backoff` below 1 ms is raised to 1 ms, and `max_backoff` to at least `min_backoff`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReconnectConfig {
    /// Initial delay before retrying.
    pub min_backoff: Duration,
    /// Maximum delay between retries.
    pub max_backoff: Duration,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            min_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
        }
    }
}

impl ReconnectConfig {
    /// Creates a `ReconnectConfig` with explicit backoff bounds.
    ///
    /// `min_backoff` is the initial retry delay and `max_backoff` is the cap. If
    /// `min_backoff > max_backoff`, the values are swapped when the source is built, and
    /// values below 1 ms are raised to 1 ms.
    #[must_use]
    pub(crate) const fn new(min_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            min_backoff,
            max_backoff,
        }
    }

    /// Normalizes the configuration to ensure `1 ms <= min_backoff <= max_backoff`.
    ///
    /// If `min_backoff > max_backoff`, they are swapped. A `min_backoff` below 1 ms is then
    /// raised to 1 ms, so a failing agent is never retried with no delay, and `max_backoff`
    /// is raised to at least `min_backoff`. This ensures valid configuration regardless of
    /// how the config was constructed.
    pub(crate) fn normalize(mut self) -> Self {
        if self.min_backoff > self.max_backoff {
            std::mem::swap(&mut self.min_backoff, &mut self.max_backoff);
        }
        self.min_backoff = self.min_backoff.max(MIN_RECONNECT_BACKOFF);
        self.max_backoff = self.max_backoff.max(self.min_backoff);
        self
    }
}

/// Normalizes a `ReconnectConfig` to ensure `1 ms <= min_backoff <= max_backoff`.
///
/// This is the single authoritative normalization function used by `X509Source::new_with()`.
/// All construction paths should normalize through this function to ensure consistency.
pub(super) fn normalize_reconnect(reconnect: ReconnectConfig) -> ReconnectConfig {
    reconnect.normalize()
}

/// Resource limits for defense-in-depth security.
///
/// These are best-effort limits intended to prevent accidental or malicious resource exhaustion.
/// Limits are enforced before a new context is published to consumers.
///
/// Use `None` for unlimited (no limit enforced), or `Some(usize)` for a specific limit.
///
/// # Examples
///
/// ```rust
/// use spiffe::X509ResourceLimits;
///
/// // Limited resources
/// let limits = X509ResourceLimits::new(
///     Some(100),
///     Some(200),
///     Some(4 * 1024 * 1024), // 4MB
/// );
///
/// // Unlimited (no limits enforced)
/// let unlimited = X509ResourceLimits::unlimited();
///
/// // Mixed (some limits, some unlimited)
/// let mixed = X509ResourceLimits::new(
///     Some(50),
///     None, // Unlimited bundles
///     Some(1024 * 1024), // 1MB
/// );
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum number of SVIDs allowed in a context.
    ///
    /// `None` means unlimited (no limit enforced).
    pub max_svids: Option<usize>,
    /// Maximum number of bundles allowed in a bundle set.
    ///
    /// `None` means unlimited (no limit enforced).
    pub max_bundles: Option<usize>,
    /// Maximum bundle DER size in bytes (per bundle).
    ///
    /// Definition: for each bundle, this is the sum of DER byte lengths of all
    /// authority certificates contained in that bundle. The limit is enforced
    /// independently per bundle.
    ///
    /// `None` means unlimited (no limit enforced).
    pub max_bundle_der_bytes: Option<usize>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            // Conservative defaults; typical workloads are far below these.
            max_svids: Some(100),
            max_bundles: Some(200),
            max_bundle_der_bytes: Some(4 * 1024 * 1024), // 4MB
        }
    }
}

impl ResourceLimits {
    /// Creates a `ResourceLimits` with explicit limits.
    ///
    /// Use `None` for unlimited (no limit enforced), or `Some(usize)` for a
    /// specific limit.
    #[must_use]
    pub const fn new(
        max_svids: Option<usize>,
        max_bundles: Option<usize>,
        max_bundle_der_bytes: Option<usize>,
    ) -> Self {
        Self {
            max_svids,
            max_bundles,
            max_bundle_der_bytes,
        }
    }

    /// Creates a `ResourceLimits` with all limits set to unlimited (no limits enforced).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use spiffe::X509ResourceLimits;
    ///
    /// let unlimited = X509ResourceLimits::unlimited();
    /// assert_eq!(unlimited.max_svids, None);
    /// assert_eq!(unlimited.max_bundles, None);
    /// assert_eq!(unlimited.max_bundle_der_bytes, None);
    /// ```
    pub const fn unlimited() -> Self {
        Self {
            max_svids: None,
            max_bundles: None,
            max_bundle_der_bytes: None,
        }
    }

    /// Creates a `ResourceLimits` with default conservative limits.
    ///
    /// This is equivalent to `ResourceLimits::default()` but provided for clarity.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use spiffe::X509ResourceLimits;
    ///
    /// let limits = X509ResourceLimits::default_limits();
    /// assert_eq!(limits.max_svids, Some(100));
    /// assert_eq!(limits.max_bundles, Some(200));
    /// ```
    pub fn default_limits() -> Self {
        Self::default()
    }
}

/// Builder for [`X509Source`].
///
/// Use this when you need explicit configuration (socket path, picker, backoff, resource limits).
/// By default, `build()` waits until initial synchronization succeeds or returns a
/// terminal startup error. Invalid fixed endpoint syntax, gRPC `INVALID_ARGUMENT`,
/// and `UNIMPLEMENTED` from the required material RPC fail immediately. Use
/// [`X509SourceBuilder::initial_sync_timeout`] to opt into bounding only that construction-time
/// initial sync.
///
/// # Example
///
/// ```no_run
/// use spiffe::{X509ResourceLimits, X509Source, X509SourceBuilder};
/// use std::time::Duration;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::builder()
///     .endpoint("unix:/tmp/spire-agent/public/api.sock")
///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30))
///     .resource_limits(X509ResourceLimits::new(
///         Some(100),
///         Some(500),
///         Some(5 * 1024 * 1024),
///     ))
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct X509SourceBuilder {
    svid_picker: Option<Box<dyn SvidPicker>>,
    reconnect: ReconnectConfig,
    make_client: Option<ClientFactory>,
    endpoint: Option<Arc<str>>,
    limits: ResourceLimits,
    metrics: Option<Arc<dyn MetricsRecorder>>,
    shutdown_timeout: Option<Duration>,
    initial_sync_timeout: Option<Duration>,
}

impl Debug for X509SourceBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X509SourceBuilder")
            .field(
                "svid_picker",
                &self.svid_picker.as_ref().map(|_| "<SvidPicker>"),
            )
            .field("reconnect", &self.reconnect)
            .field("endpoint", &self.endpoint.as_ref().map(|_| "<Endpoint>"))
            .field("limits", &self.limits)
            .field(
                "make_client",
                &self.make_client.as_ref().map(|_| "<ClientFactory>"),
            )
            .field(
                "metrics",
                &self.metrics.as_ref().map(|_| "<MetricsRecorder>"),
            )
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("initial_sync_timeout", &self.initial_sync_timeout)
            .finish()
    }
}

impl Default for X509SourceBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl X509SourceBuilder {
    /// Creates a new `X509SourceBuilder`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509SourceBuilder;
    /// # use std::time::Duration;
    ///
    /// let builder = X509SourceBuilder::new()
    ///     .endpoint("unix:/tmp/spire-agent/public/api.sock")
    ///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new() -> Self {
        Self {
            svid_picker: None,
            reconnect: ReconnectConfig::default(),
            make_client: None,
            endpoint: None,
            limits: ResourceLimits::default(),
            metrics: None,
            shutdown_timeout: Some(Duration::from_secs(30)),
            initial_sync_timeout: None,
        }
    }

    /// Sets the Workload API endpoint.
    ///
    /// Accepts a SPIFFE endpoint URI, such as `unix:///tmp/spire-agent/public/api.sock`
    /// or `tcp://127.0.0.1:8081`. Syntax is checked once by `build()`, before
    /// connection attempts or initial synchronization. Invalid fixed configuration
    /// fails immediately; an unavailable valid endpoint is retried with backoff.
    /// The last call to `endpoint()` or `client_factory()` selects the client setup.
    /// When neither is called, `build()` reads `SPIFFE_ENDPOINT_SOCKET` once, with the
    /// same validation, and uses that endpoint for the life of the source.
    ///
    /// # Security
    ///
    /// Prefer a Unix socket. A TCP endpoint is plaintext gRPC: X.509-SVID private keys
    /// travel in cleartext, and the source trusts whatever answers at that
    /// address. Use TCP only where the network authenticates the workload to the
    /// endpoint (loopback in a network namespace no other workload shares, or
    /// equivalent controls), as the SPIFFE
    /// Workload Endpoint specification requires, and no one else can observe
    /// the traffic (for example, loopback). See the
    /// [`Endpoint` security note](crate::transport::Endpoint#security).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509SourceBuilder;
    ///
    /// let builder = X509SourceBuilder::new()
    ///     .endpoint("unix:/tmp/spire-agent/public/api.sock");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn endpoint(mut self, endpoint: impl AsRef<str>) -> Self {
        self.endpoint = Some(Arc::from(endpoint.as_ref()));
        self.make_client = None;
        self
    }

    /// Sets a custom client factory.
    ///
    /// Supervisor setup may drop the returned future on cancellation. Factories
    /// must tolerate abandonment and yield during asynchronous work; invoking the
    /// callback or polling its future must not block synchronously. Tasks spawned
    /// by a custom factory remain that factory's responsibility.
    #[must_use]
    pub fn client_factory(mut self, factory: ClientFactory) -> Self {
        self.make_client = Some(factory);
        self.endpoint = None;
        self
    }

    /// Sets a custom SVID selection strategy.
    ///
    /// The picker chooses among the SVIDs the Workload API authorized for the workload. It
    /// is not an authorization control; see [`SvidPicker`] for when the source calls it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(feature = "x509-source")]
    /// # fn example() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    /// use std::sync::Arc;
    ///
    /// use spiffe::x509_source::{SvidPicker, X509SourceBuilder};
    /// use spiffe::X509Svid;
    ///
    /// #[derive(Debug)]
    /// struct HintPicker {
    ///     hint: String,
    /// }
    ///
    /// impl SvidPicker for HintPicker {
    ///     fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
    ///         svids
    ///             .iter()
    ///             .position(|svid: &Arc<X509Svid>| svid.hint() == Some(self.hint.as_str()))
    ///     }
    /// }
    ///
    /// let _builder = X509SourceBuilder::new()
    ///     .picker(HintPicker {
    ///         hint: "internal".to_string(),
    ///     });
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn picker<P>(mut self, picker: P) -> Self
    where
        P: SvidPicker + 'static,
    {
        self.svid_picker = Some(Box::new(picker));
        self
    }

    /// Sets the reconnect backoff range.
    ///
    /// When the Workload API connection fails, the source will retry with exponential
    /// backoff between `min_backoff` and `max_backoff`. If `min_backoff > max_backoff`,
    /// the values are swapped. Values below 1 ms are raised to 1 ms.
    ///
    /// The backoff returns to `min_backoff` only after a stream is stable: it applied an
    /// update, or stayed open for `max_backoff`. A stream that re-delivers the held material
    /// and then fails or ends keeps backing off.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509SourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = X509SourceBuilder::new()
    ///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(60));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn reconnect_backoff(mut self, min_backoff: Duration, max_backoff: Duration) -> Self {
        // Normalization happens at the authoritative boundary in X509Source::new_with().
        // This setter stores the raw values; normalization ensures 1 ms <= min <= max.
        self.reconnect = ReconnectConfig::new(min_backoff, max_backoff);
        self
    }

    /// Sets resource limits for defense-in-depth security.
    ///
    /// These limits prevent resource exhaustion from malicious or misconfigured agents.
    /// Default limits are reasonable for most use cases.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{X509ResourceLimits, X509SourceBuilder};
    ///
    /// let limits = X509ResourceLimits::new(
    ///     Some(50),
    ///     Some(500),
    ///     Some(5 * 1024 * 1024), // 5MB
    /// );
    /// let builder = X509SourceBuilder::new().resource_limits(limits);
    ///
    /// // Or disable limits:
    /// let unlimited = X509ResourceLimits::unlimited();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn resource_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets an optional metrics recorder for observability.
    ///
    /// The metrics recorder will be called to record updates, reconnections, and errors.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{X509SourceBuilder, x509_source::{MetricsErrorKind, MetricsRecorder}};
    /// use std::sync::Arc;
    ///
    /// struct MyMetrics;
    ///
    /// impl MetricsRecorder for MyMetrics {
    ///     fn record_update(&self) { /* ... */ }
    ///     fn record_reconnect(&self) { /* ... */ }
    ///     fn record_error(&self, _kind: MetricsErrorKind) { /* ... */ }
    /// }
    ///
    /// let metrics = Arc::new(MyMetrics);
    /// let builder = X509SourceBuilder::new().metrics(metrics);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn metrics(mut self, metrics: Arc<dyn MetricsRecorder>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Sets the graceful deadline used by [`X509Source::shutdown`].
    ///
    /// On expiry, shutdown requests supervisor abort and then waits for actual
    /// termination. This is not an absolute bound on synchronous callbacks or
    /// destructors. With `None`, shutdown waits indefinitely and never aborts.
    /// An explicit [`X509Source::shutdown_with_timeout`] call uses its own argument.
    ///
    /// Default is 30 seconds.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509SourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = X509SourceBuilder::new()
    ///     .shutdown_timeout(Some(Duration::from_secs(10)));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn shutdown_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// Sets an optional timeout for the initial synchronization performed by `build()`.
    ///
    /// By default this is `None`: recoverable transport, provisioning, and response
    /// failures retry until initial sync succeeds, so `build()` can wait indefinitely,
    /// including for a workload that is not registered (`NoIdentityIssued`). Invalid
    /// endpoint configuration (fixed or from `SPIFFE_ENDPOINT_SOCKET`), gRPC
    /// `INVALID_ARGUMENT`, and `UNIMPLEMENTED` from the required material RPC return
    /// immediately without waiting for this timeout.
    ///
    /// When configured, the timeout is a single deadline around the whole initial sync,
    /// including pending attempts and backoff sleeps. On timeout `build()` returns
    /// [`X509SourceError::InitialSyncTimeout`] carrying the most recent recoverable failure
    /// observed before the timeout was returned, or `None` if none was observed.
    /// That failure is a diagnostic; the timeout does not change which failures retry.
    ///
    /// Each wake-up advances the sync before checking the deadline. If the task is
    /// polled late, that poll can still complete `build()` with a source or a terminal
    /// error, or record a newer failure before the timeout is returned.
    ///
    /// The timeout bounds only the initial sync performed during source construction.
    /// It does not bound background reconnects or update retries after the source has
    /// been constructed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::X509SourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = X509SourceBuilder::new()
    ///     .initial_sync_timeout(Duration::from_secs(10));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn initial_sync_timeout(mut self, timeout: Duration) -> Self {
        self.initial_sync_timeout = Some(timeout);
        self
    }

    /// Builds a ready-to-use [`X509Source`].
    ///
    /// On success, the returned source has completed an initial synchronization with
    /// the Workload API and will continue updating in the background.
    ///
    /// # Errors
    ///
    /// Returns an [`X509SourceError`] if the endpoint configuration is invalid, the
    /// initial synchronization fails with a terminal error, or the optional
    /// initial synchronization timeout elapses. An unreachable endpoint and a context
    /// with no suitable X.509 SVID are retried, not returned.
    /// Invalid fixed endpoint syntax returns `Source(WorkloadApiError::Endpoint(_))`
    /// before initialization. Without `endpoint()` or `client_factory()`,
    /// `SPIFFE_ENDPOINT_SOCKET` is read once: unset, non-Unicode, or invalid values
    /// return `Source(_)` before initialization, and the resolved endpoint is used for
    /// the life of the source. The required material RPC returning `UNIMPLEMENTED`
    /// returns `UnsupportedRpc`; the original status remains its diagnostic cause.
    /// Transient connection and provisioning failures retry, subject to the optional
    /// initial synchronization timeout. After correcting a terminal failure, build
    /// a new source.
    ///
    /// # Panics
    ///
    /// Panics if the current Tokio runtime has no time driver; see the `# Runtime` section
    /// of [`X509Source`].
    pub async fn build(self) -> Result<X509Source, X509SourceError> {
        // Endpoint configuration is resolved and validated once, before any connection
        // attempt. Invalid configuration is terminal; an unavailable valid endpoint is
        // retried. The resolved endpoint is reused for the source's lifetime. Custom
        // factories are called on every attempt and keep their own retry behavior.
        let client = if let Some(raw) = self.endpoint {
            fixed_endpoint_client(Endpoint::parse(&raw).map_err(WorkloadApiError::from)?)
        } else if let Some(factory) = self.make_client {
            ClientConfig {
                make_client: factory,
                endpoint: None,
            }
        } else {
            fixed_endpoint_client(crate::workload_api::endpoint::from_env()?)
        };

        X509Source::build_with(
            client,
            self.svid_picker,
            self.reconnect,
            self.limits,
            self.metrics,
            self.shutdown_timeout,
            self.initial_sync_timeout,
        )
        .await
    }
}

/// Connects every attempt to the same resolved endpoint, which log lines name.
fn fixed_endpoint_client(endpoint: Endpoint) -> ClientConfig<ClientFactory> {
    let label = endpoint_label(&endpoint);
    ClientConfig {
        make_client: Arc::new(move || {
            let endpoint = endpoint.clone();
            Box::pin(async move { WorkloadApiClient::connect(endpoint).await })
        }),
        endpoint: Some(label),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_config_normalization() {
        // Test that normalization swaps min/max when min > max
        let config = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };
        let normalized = config.normalize();
        assert_eq!(normalized.min_backoff, Duration::from_secs(1));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

        // Test that normalization preserves valid config
        let config = ReconnectConfig {
            min_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
        };
        let normalized = config.normalize();
        assert_eq!(normalized.min_backoff, Duration::from_millis(200));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

        // Test that normalization handles equal values
        let config = ReconnectConfig {
            min_backoff: Duration::from_secs(5),
            max_backoff: Duration::from_secs(5),
        };
        let normalized = config.normalize();
        assert_eq!(normalized.min_backoff, Duration::from_secs(5));
        assert_eq!(normalized.max_backoff, Duration::from_secs(5));
    }

    #[test]
    fn reconnect_config_normalization_floors_min_backoff_at_1ms() {
        let one_ms = Duration::from_millis(1);
        let cases = [
            // (min, max) -> (normalized min, normalized max)
            (
                Duration::from_micros(500),
                Duration::from_secs(10),
                one_ms,
                Duration::from_secs(10),
            ),
            (
                Duration::ZERO,
                Duration::from_secs(10),
                one_ms,
                Duration::from_secs(10),
            ),
            (Duration::ZERO, Duration::ZERO, one_ms, one_ms),
            (Duration::ZERO, Duration::from_micros(500), one_ms, one_ms),
            (
                Duration::from_secs(10),
                Duration::ZERO,
                one_ms,
                Duration::from_secs(10),
            ),
        ];
        for (min, max, want_min, want_max) in cases {
            let normalized = normalize_reconnect(ReconnectConfig::new(min, max));
            assert_eq!(normalized.min_backoff, want_min, "({min:?}, {max:?})");
            assert_eq!(normalized.max_backoff, want_max, "({min:?}, {max:?})");
        }
    }

    #[test]
    fn reconnect_config_setter_does_not_normalize() {
        // Test that reconnect_backoff is a pure setter and does NOT normalize.
        // Normalization happens at the authoritative boundary in X509Source::new_with().
        let builder = X509SourceBuilder::new()
            .reconnect_backoff(Duration::from_secs(10), Duration::from_secs(1));
        // Builder stores raw values; normalization happens later at the boundary
        assert_eq!(builder.reconnect.min_backoff, Duration::from_secs(10));
        assert_eq!(builder.reconnect.max_backoff, Duration::from_secs(1));
    }

    #[test]
    fn initial_sync_timeout_defaults_to_none() {
        let builder = X509SourceBuilder::new();
        assert_eq!(builder.initial_sync_timeout, None);
    }

    #[test]
    fn initial_sync_timeout_setter_stores_timeout() {
        let builder = X509SourceBuilder::new().initial_sync_timeout(Duration::from_secs(5));
        assert_eq!(builder.initial_sync_timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn normalize_reconnect_authoritative_boundary() {
        // This test verifies that normalize_reconnect() is the single authoritative boundary.
        let inverted = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };
        let normalized = normalize_reconnect(inverted);
        assert_eq!(normalized.min_backoff, Duration::from_secs(1));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

        // Verify that valid configs are preserved
        let valid = ReconnectConfig {
            min_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
        };
        let normalized = normalize_reconnect(valid);
        assert_eq!(normalized.min_backoff, Duration::from_millis(200));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));
    }
}
