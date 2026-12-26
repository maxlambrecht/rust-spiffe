use super::errors::JwtSourceError;
use super::metrics::MetricsRecorder;
use super::source::JwtSource;
use super::types::ClientFactory;
use crate::transport::Endpoint;
use crate::workload_api::supervisor_common::{endpoint_label, ClientConfig, MIN_RECONNECT_BACKOFF};
use crate::workload_api::{WorkloadApiClient, WorkloadApiError};
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

/// Range of the exponential reconnect backoff. See [`Self::normalize`].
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
    /// Creates a configuration with the given bounds, which [`Self::normalize`] adjusts when
    /// the source is built.
    #[must_use]
    pub(crate) const fn new(min_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            min_backoff,
            max_backoff,
        }
    }

    /// Ensures `1 ms <= min_backoff <= max_backoff`: swaps inverted bounds, then raises
    /// `min_backoff` to 1 ms, so a failing agent is never retried with no delay.
    pub(crate) fn normalize(mut self) -> Self {
        if self.min_backoff > self.max_backoff {
            std::mem::swap(&mut self.min_backoff, &mut self.max_backoff);
        }
        self.min_backoff = self.min_backoff.max(MIN_RECONNECT_BACKOFF);
        self.max_backoff = self.max_backoff.max(self.min_backoff);
        self
    }
}

/// Every way to construct a source normalizes its configuration here.
pub(super) fn normalize_reconnect(reconnect: ReconnectConfig) -> ReconnectConfig {
    reconnect.normalize()
}

/// Limits on the bundles a [`JwtSource`] accepts.
///
/// A response over a limit is rejected before any of it is published. This is best-effort
/// protection against accidental or malicious resource exhaustion. `None` means no limit.
///
/// # Examples
///
/// ```rust
/// use spiffe::JwtResourceLimits;
///
/// // Limited resources
/// let limits = JwtResourceLimits::new(
///     Some(200),
///     Some(4 * 1024 * 1024), // 4MB
/// );
///
/// // Unlimited (no limits enforced)
/// let unlimited = JwtResourceLimits::unlimited();
///
/// // Mixed (some limits, some unlimited)
/// let mixed = JwtResourceLimits::new(
///     Some(50),
///     None, // Unlimited JWKS bytes
/// );
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum number of bundles in a bundle set.
    pub max_bundles: Option<usize>,
    /// Maximum size of each bundle: the sum of the JWK JSON lengths of its JWT authorities, in
    /// bytes.
    pub max_bundle_jwks_bytes: Option<usize>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            // Conservative defaults; typical workloads are far below these.
            max_bundles: Some(200),
            max_bundle_jwks_bytes: Some(4 * 1024 * 1024), // 4MB
        }
    }
}

impl ResourceLimits {
    /// Creates limits from the given values. `None` means no limit.
    #[must_use]
    pub const fn new(max_bundles: Option<usize>, max_bundle_jwks_bytes: Option<usize>) -> Self {
        Self {
            max_bundles,
            max_bundle_jwks_bytes,
        }
    }

    /// Creates limits that restrict nothing.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use spiffe::JwtResourceLimits;
    ///
    /// let unlimited = JwtResourceLimits::unlimited();
    /// assert_eq!(unlimited.max_bundles, None);
    /// assert_eq!(unlimited.max_bundle_jwks_bytes, None);
    /// ```
    pub const fn unlimited() -> Self {
        Self {
            max_bundles: None,
            max_bundle_jwks_bytes: None,
        }
    }

    /// Creates the default limits, like `ResourceLimits::default()`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use spiffe::JwtResourceLimits;
    ///
    /// let limits = JwtResourceLimits::default_limits();
    /// assert_eq!(limits.max_bundles, Some(200));
    /// ```
    pub fn default_limits() -> Self {
        Self::default()
    }
}

/// Configures and builds a [`JwtSource`].
///
/// [`JwtSourceBuilder::build`] describes what it waits for and which failures it returns.
///
/// # Example
///
/// ```no_run
/// use spiffe::{JwtResourceLimits, JwtSource, JwtSourceBuilder};
/// use std::time::Duration;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = JwtSource::builder()
///     .endpoint("unix:/tmp/spire-agent/public/api.sock")
///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30))
///     .resource_limits(JwtResourceLimits::new(
///         Some(500),
///         Some(5 * 1024 * 1024),
///     ))
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct JwtSourceBuilder {
    reconnect: ReconnectConfig,
    make_client: Option<ClientFactory>,
    endpoint: Option<Arc<str>>,
    limits: ResourceLimits,
    metrics: Option<Arc<dyn MetricsRecorder>>,
    shutdown_timeout: Option<Duration>,
    initial_sync_timeout: Option<Duration>,
}

impl Debug for JwtSourceBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtSourceBuilder")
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

impl Default for JwtSourceBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl JwtSourceBuilder {
    /// Creates a builder with the default settings.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSourceBuilder;
    /// # use std::time::Duration;
    ///
    /// let builder = JwtSourceBuilder::new()
    ///     .endpoint("unix:/tmp/spire-agent/public/api.sock")
    ///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new() -> Self {
        Self {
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
    /// Accepts a SPIFFE endpoint URI, such as `unix:///tmp/spire-agent/public/api.sock` or
    /// `tcp://127.0.0.1:8081`; [`Endpoint::parse`] has the full syntax. Without `endpoint()`
    /// or `client_factory()`, the source uses `SPIFFE_ENDPOINT_SOCKET`. If both are called,
    /// the last call wins.
    ///
    /// `build()` reads and parses the endpoint once, and the source uses it for its whole
    /// life. An invalid endpoint fails at once; a valid one that is unavailable is retried
    /// with backoff.
    ///
    /// # Security
    ///
    /// Prefer a Unix socket. TCP is plaintext gRPC: JWT-SVIDs travel in cleartext, and the
    /// source trusts whatever answers at that address. Use it only where the network
    /// authenticates the workload to the endpoint and no one else can observe the traffic; see
    /// the [`Endpoint` security note](crate::transport::Endpoint#security).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSourceBuilder;
    ///
    /// let builder = JwtSourceBuilder::new()
    ///     .endpoint("unix:/tmp/spire-agent/public/api.sock");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn endpoint(mut self, endpoint: impl AsRef<str>) -> Self {
        self.endpoint = Some(Arc::from(endpoint.as_ref()));
        self.make_client = None;
        self
    }

    /// Sets a custom client factory, called for every connection attempt and to create the
    /// client for JWT-SVID fetches.
    ///
    /// The returned future can be dropped before it completes: when the source closes, when
    /// [`Self::initial_sync_timeout`] expires, or when the caller drops `build()` or a JWT-SVID
    /// fetch. The factory must tolerate that. Neither the call nor a poll of the future may
    /// block; asynchronous work must yield. Tasks that the factory spawns remain its own
    /// responsibility.
    ///
    /// The source drops the clients it gets when it no longer needs them, and never closes
    /// them, so a factory can return clones of a client the caller keeps.
    /// [`JwtSource::shutdown`] describes what is released when.
    #[must_use]
    pub fn client_factory(mut self, factory: ClientFactory) -> Self {
        self.make_client = Some(factory);
        self.endpoint = None;
        self
    }

    /// Sets the range of the exponential backoff between connection attempts.
    ///
    /// Every delay is within this range. The first one at startup, or after a stable stream ends,
    /// is `min_backoff`, without jitter. If both bounds are equal, no delay has jitter, so
    /// workloads that lose the agent together keep retrying together.
    ///
    /// While the agent keeps refusing the stream because no identity is issued, delays are at
    /// most 10 s from the second refusal on, or about 11% above `min_backoff` if that is higher.
    ///
    /// If `min_backoff > max_backoff`, the values are swapped. Values below 1 ms are raised to
    /// 1 ms.
    ///
    /// The backoff returns to `min_backoff` only after a stream is stable: it applied an
    /// update, or stayed open for `max_backoff`. A stream that re-delivers the held material
    /// and then fails or ends keeps backing off.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = JwtSourceBuilder::new()
    ///     .reconnect_backoff(Duration::from_secs(1), Duration::from_secs(60));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn reconnect_backoff(mut self, min_backoff: Duration, max_backoff: Duration) -> Self {
        // Stored as given: `normalize_reconnect` adjusts them when the source is built.
        self.reconnect = ReconnectConfig::new(min_backoff, max_backoff);
        self
    }

    /// Sets the resource limits for received bundles, against malicious or misconfigured
    /// agents.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{JwtResourceLimits, JwtSourceBuilder};
    ///
    /// let limits = JwtResourceLimits::new(
    ///     Some(500),
    ///     Some(5 * 1024 * 1024), // 5MB
    /// );
    /// let builder = JwtSourceBuilder::new().resource_limits(limits);
    ///
    /// // Or disable limits:
    /// let unlimited = JwtResourceLimits::unlimited();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn resource_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets a recorder for updates, reconnects and errors.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::{MetricsErrorKind, MetricsRecorder, JwtSourceBuilder};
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
    /// let builder = JwtSourceBuilder::new().metrics(metrics);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn metrics(mut self, metrics: Arc<dyn MetricsRecorder>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Sets the grace period of [`JwtSource::shutdown`], 30 seconds by default.
    ///
    /// When it expires, shutdown aborts the background task and still waits for it to end, so
    /// this is not a hard limit; see [`JwtSource::shutdown_with_timeout`], which takes its
    /// own. With `None`, shutdown waits indefinitely and never aborts.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = JwtSourceBuilder::new()
    ///     .shutdown_timeout(Some(Duration::from_secs(10)));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn shutdown_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// Bounds how long `build()` waits for the initial synchronization. By default, there is
    /// no limit.
    ///
    /// This is a single deadline for the whole synchronization, including pending attempts and
    /// backoff. When it expires, `build()` returns [`JwtSourceError::InitialSyncTimeout`] with
    /// the most recent recoverable failure, or `None` if there was none. It doesn't change
    /// which failures are retried, terminal failures don't wait for it, and it doesn't apply
    /// to reconnects after construction.
    ///
    /// The deadline is not a hard cutoff: each wake-up advances the synchronization before
    /// checking it. If the task is polled late, that poll can still complete `build()` with a
    /// source or a terminal error, or record a newer failure.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::jwt_source::JwtSourceBuilder;
    /// use std::time::Duration;
    ///
    /// let builder = JwtSourceBuilder::new()
    ///     .initial_sync_timeout(Duration::from_secs(10));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn initial_sync_timeout(mut self, timeout: Duration) -> Self {
        self.initial_sync_timeout = Some(timeout);
        self
    }

    /// Connects to the Workload API, waits for the first JWT bundles, and starts the
    /// background task that keeps them current.
    ///
    /// Failures that can go away are retried with backoff until
    /// [`JwtSourceBuilder::initial_sync_timeout`] expires, or without limit if it isn't set.
    /// These include an unreachable endpoint, a denied request and a rejected response.
    ///
    /// A ready source doesn't mean that the workload can be issued a JWT-SVID; see
    /// [Startup](crate::jwt_source#startup). The bundles may also hold no JWT authorities yet,
    /// and [`JwtSource::is_healthy`] is `false` until some arrive. The client for JWT-SVID
    /// fetches is created on the first fetch, which reports a failure to create it.
    ///
    /// # Errors
    ///
    /// After fixing the cause of an error, build a new source.
    ///
    /// - [`JwtSourceError::Source`], before any connection attempt, if the endpoint is not
    ///   valid: the one passed to `endpoint()`, or, without `endpoint()` or
    ///   `client_factory()`, the one in `SPIFFE_ENDPOINT_SOCKET`, which must also be set and
    ///   be Unicode.
    /// - [`JwtSourceError::Source`] if the agent answers `FetchJWTBundles` with gRPC
    ///   `INVALID_ARGUMENT`, or a client factory returns that status. Other errors of a client
    ///   factory are retried.
    /// - [`JwtSourceError::UnsupportedRpc`] if the agent answers `FetchJWTBundles` with
    ///   `UNIMPLEMENTED`.
    /// - [`JwtSourceError::InitialSyncTimeout`] if the timeout expires first.
    ///
    /// # Panics
    ///
    /// Panics if there is no current Tokio runtime, or if it has no time driver; see
    /// [Runtime](JwtSource#runtime).
    pub async fn build(self) -> Result<JwtSource, JwtSourceError> {
        // Resolved once, before any connection attempt, and reused for the source's lifetime.
        // A custom factory is called on every attempt instead.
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

        JwtSource::build_with(
            client,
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
        let config = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };
        let normalized = config.normalize();
        assert_eq!(normalized.min_backoff, Duration::from_secs(1));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

        let config = ReconnectConfig {
            min_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
        };
        let normalized = config.normalize();
        assert_eq!(normalized.min_backoff, Duration::from_millis(200));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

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
        let builder = JwtSourceBuilder::new()
            .reconnect_backoff(Duration::from_secs(10), Duration::from_secs(1));
        assert_eq!(builder.reconnect.min_backoff, Duration::from_secs(10));
        assert_eq!(builder.reconnect.max_backoff, Duration::from_secs(1));
    }

    #[test]
    fn initial_sync_timeout_defaults_to_none() {
        let builder = JwtSourceBuilder::new();
        assert_eq!(builder.initial_sync_timeout, None);
    }

    #[test]
    fn initial_sync_timeout_setter_stores_timeout() {
        let builder = JwtSourceBuilder::new().initial_sync_timeout(Duration::from_secs(5));
        assert_eq!(builder.initial_sync_timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn normalize_reconnect_authoritative_boundary() {
        let inverted = ReconnectConfig {
            min_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(1),
        };
        let normalized = normalize_reconnect(inverted);
        assert_eq!(normalized.min_backoff, Duration::from_secs(1));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));

        let valid = ReconnectConfig {
            min_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
        };
        let normalized = normalize_reconnect(valid);
        assert_eq!(normalized.min_backoff, Duration::from_millis(200));
        assert_eq!(normalized.max_backoff, Duration::from_secs(10));
    }
}
