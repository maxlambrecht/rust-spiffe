#![cfg_attr(
    not(feature = "x509-source"),
    doc = crate::doc_links::docs_rs_link!("`crate::X509Source`", "struct.X509Source.html")
)]
//! Client for the SPIFFE Workload API.
//!
//! [`WorkloadApiClient`] makes single requests and opens streams. Higher-level types like
//! [`crate::X509Source`] follow the agent's updates, reconnect, and keep the last accepted
//! material while it is unreachable.
//!
//! When the agent issues several SVIDs to a workload, it may attach a **hint** to each to tell
//! them apart. Hints are not part of the certificate or token and have no security meaning.
//!
//! # Response checks
//!
//! - A response must contain the mandatory fields of its RPC; a missing or empty one is
//!   [`WorkloadApiError::MissingRequiredField`]. Every SVID entry is checked, even when a
//!   method returns only one. Federated bundles are optional.
//! - A bundle map key is a trust domain name or a SPIFFE ID without a path. A key with a path,
//!   or two keys for one trust domain, is rejected.
//! - An X.509 context is rejected if two SVIDs of one trust domain have different bundles, or
//!   if a federated bundle is for the trust domain of one of the SVIDs.
//! - The identity is the one in the certificate or token, not the one in the response's
//!   `spiffe_id`.

#[cfg(feature = "x509")]
mod x509;
#[cfg(feature = "x509-source")]
pub(crate) use x509::{EmptySvidBundleTargets, EmptyValueTargets, X509ContextUpdateError};
#[cfg(all(test, feature = "x509-source"))]
pub(crate) use x509::{EmptySvidTargets, X509_SVID_BUNDLE_FIELD};

mod header;
#[cfg(feature = "jwt")]
mod jwt;
#[cfg(feature = "jwt-source")]
pub(crate) use jwt::{requested_audience, JwtBundlesUpdateError, JWT_BUNDLES_FIELD};

#[cfg(test)]
mod response_tests;

use crate::transport::connect;
use crate::transport::Endpoint;
use crate::workload_api::client::header::MetadataAdder;
use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::pb::workload::spiffe_workload_api_client::SpiffeWorkloadApiClient;
use crate::TrustDomain;
use prost::bytes::Bytes;
use std::collections::{BTreeMap, HashMap};

#[cfg(all(test, feature = "jwt"))]
use crate::{JwtSvid, SpiffeId};
#[cfg(all(test, feature = "jwt"))]
use std::{future::Future, pin::Pin, sync::Arc};

#[expect(deprecated, reason = "re-exported until removal")]
pub use header::InterceptorFn;
use header::MetadataInterceptor;

#[cfg(all(test, feature = "jwt"))]
pub(crate) type JwtFetchTestHook = Arc<
    dyn Fn(
            Vec<String>,
            Option<SpiffeId>,
        ) -> Pin<Box<dyn Future<Output = Result<JwtSvid, WorkloadApiError>> + Send>>
        + Send
        + Sync
        + 'static,
>;

#[cfg_attr(
    not(feature = "x509-source"),
    doc = crate::doc_links::docs_rs_link!("crate::X509Source", "struct.X509Source.html")
)]
#[cfg_attr(
    not(feature = "jwt-source"),
    doc = crate::doc_links::docs_rs_link!("crate::JwtSource", "struct.JwtSource.html")
)]
/// Client for the SPIFFE Workload API.
///
/// Makes single requests and opens streams for X.509 and JWT SVIDs and bundles, without
/// caching, reconnecting or timeouts. To follow the agent's updates across reconnects, use
/// [`X509Source`][crate::X509Source] or [`JwtSource`][crate::JwtSource].
///
/// Certificate revocation lists (CRLs) in responses are ignored.
///
/// ```no_run
/// # #[cfg(feature = "workload-api-x509")]
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe::WorkloadApiClient;
/// use std::time::Duration;
/// use tokio::time::timeout;
///
/// // An example limit for connecting and for each request.
/// const LIMIT: Duration = Duration::from_secs(10);
///
/// // Or `connect_to("unix:/tmp/spire-agent/public/api.sock")`.
/// let client = timeout(LIMIT, WorkloadApiClient::connect_env()).await??;
/// let context = timeout(LIMIT, client.fetch_x509_context()).await??;
/// println!("{} SVIDs", context.svids().len());
/// # Ok(())
/// # }
/// ```
#[cfg_attr(not(all(test, feature = "jwt")), derive(Debug))]
#[derive(Clone)]
pub struct WorkloadApiClient {
    endpoint: Endpoint,
    client: SpiffeWorkloadApiClient<
        tonic::service::interceptor::InterceptedService<tonic::transport::Channel, MetadataAdder>,
    >,
    #[cfg(all(test, feature = "jwt"))]
    jwt_fetch_hook: Option<JwtFetchTestHook>,
}

#[cfg(all(test, feature = "jwt"))]
impl std::fmt::Debug for WorkloadApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadApiClient")
            .field("endpoint", &self.endpoint)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl WorkloadApiClient {
    /// Returns the configured Workload API endpoint.
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Connects to the Workload API using a parsed [`Endpoint`].
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the endpoint cannot be reached or the gRPC
    /// connection fails.
    ///
    /// # Security
    ///
    /// An [`Endpoint::Tcp`] connection is plaintext. See the
    /// [`Endpoint` security note](crate::transport::Endpoint#security).
    pub async fn connect(endpoint: Endpoint) -> Result<Self, WorkloadApiError> {
        let channel = connect(&endpoint).await?;
        Ok(Self {
            endpoint,
            client: SpiffeWorkloadApiClient::with_interceptor(channel, MetadataAdder::new(None)),
            #[cfg(all(test, feature = "jwt"))]
            jwt_fetch_hook: None,
        })
    }

    /// Connects to the Workload API using an endpoint string, such as
    /// `unix:/tmp/spire-agent/public/api.sock` or `tcp://127.0.0.1:8081`.
    ///
    /// [`Endpoint::parse`](crate::transport::Endpoint::parse) has the full syntax.
    ///
    /// # Security
    ///
    /// Prefer a Unix socket. TCP is plaintext gRPC: private keys and JWT-SVIDs travel in
    /// cleartext, and the client trusts whatever answers at that address. Use it only where
    /// the network authenticates the workload to the endpoint and no one else can observe the
    /// traffic; see the [`Endpoint` security note](crate::transport::Endpoint#security).
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if the endpoint string is invalid, the endpoint
    /// cannot be reached, or the gRPC connection fails.
    pub async fn connect_to(endpoint: impl AsRef<str>) -> Result<Self, WorkloadApiError> {
        let endpoint = Endpoint::parse(endpoint.as_ref())?;
        Self::connect(endpoint).await
    }

    /// Connects to the Workload API using `SPIFFE_ENDPOINT_SOCKET`.
    ///
    /// # Errors
    ///
    /// Returns a [`WorkloadApiError`] if `SPIFFE_ENDPOINT_SOCKET` is not set or not a valid
    /// endpoint, the endpoint cannot be reached, or the gRPC connection fails.
    ///
    /// # Security
    ///
    /// `SPIFFE_ENDPOINT_SOCKET` may name a TCP endpoint, which is plaintext. See
    /// the [`Endpoint` security note](crate::transport::Endpoint#security).
    pub async fn connect_env() -> Result<Self, WorkloadApiError> {
        let endpoint = crate::workload_api::endpoint::from_env()?;
        Self::connect(endpoint).await
    }

    /// Creates a client from an existing gRPC channel.
    ///
    /// This is for tests and custom transports, such as TLS, load balancing or connection
    /// pooling. The channel must connect to the actual SPIFFE endpoint.
    ///
    /// # Example (TCP endpoint)
    ///
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # use spiffe::{WorkloadApiClient, transport::Endpoint};
    /// # use tonic::transport::Channel;
    /// let endpoint = "tcp://127.0.0.1:8080".parse::<Endpoint>()?;
    /// let channel = Channel::from_shared("http://127.0.0.1:8080")?
    ///     .connect()
    ///     .await?;
    /// # #[allow(deprecated)]
    /// let client = WorkloadApiClient::new_with_channel(endpoint, channel);
    /// # Ok(())
    /// # }
    /// ```
    #[deprecated(
        since = "0.20.0",
        note = "takes a `tonic` channel; use `connect_to` or `connect_env` for a Unix socket or \
                plain TCP endpoint. A client builder without `tonic` types, for custom \
                transports such as TLS, is planned for a 0.20.x release, and this is removed \
                only after it ships"
    )]
    pub fn new_with_channel(endpoint: Endpoint, channel: tonic::transport::Channel) -> Self {
        Self::from_channel(endpoint, channel, None)
    }

    /// Creates a client from an existing gRPC channel with a custom per-RPC metadata
    /// interceptor.
    ///
    /// The `interceptor` runs on every RPC and can add metadata, such as an authentication
    /// token. The required `workload.spiffe.io: true` header is always added after it.
    #[deprecated(
        since = "0.20.0",
        note = "takes `tonic` types; a client builder without them, covering per-RPC metadata \
                and custom TLS, is planned for a 0.20.x release, and this is removed only after \
                it ships"
    )]
    #[expect(
        deprecated,
        reason = "the parameter type is the deprecated `InterceptorFn`"
    )]
    pub fn new_with_channel_and_interceptor(
        endpoint: Endpoint,
        channel: tonic::transport::Channel,
        interceptor: InterceptorFn,
    ) -> Self {
        Self::from_channel(endpoint, channel, Some(interceptor))
    }

    /// Creates a client from an existing gRPC channel, for this crate's tests and
    /// the deprecated public constructors.
    pub(crate) fn from_channel(
        endpoint: Endpoint,
        channel: tonic::transport::Channel,
        interceptor: Option<MetadataInterceptor>,
    ) -> Self {
        Self {
            endpoint,
            client: SpiffeWorkloadApiClient::with_interceptor(
                channel,
                MetadataAdder::new(interceptor),
            ),
            #[cfg(all(test, feature = "jwt"))]
            jwt_fetch_hook: None,
        }
    }

    #[cfg(all(test, feature = "jwt-source"))]
    pub(crate) fn new_with_jwt_fetch_hook(endpoint: Endpoint, hook: JwtFetchTestHook) -> Self {
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();

        Self {
            endpoint,
            client: SpiffeWorkloadApiClient::with_interceptor(channel, MetadataAdder::new(None)),
            jwt_fetch_hook: Some(hook),
        }
    }
}

impl WorkloadApiClient {
    /// Extracts the first message from a streaming gRPC response.
    ///
    /// Returns `WorkloadApiError::EmptyResponse` if the stream ends first.
    async fn first_message<T>(mut stream: tonic::Streaming<T>) -> Result<T, WorkloadApiError> {
        stream
            .message()
            .await
            .map_err(WorkloadApiError::from_status)?
            .ok_or(WorkloadApiError::EmptyResponse)
    }
}

/// Validates and canonicalizes trust domain keys before parsing bundle values.
/// Bare names identify the same domain as pathless SPIFFE IDs and are accepted
/// for compatibility with SPIRE X.509 bundle maps that use them.
fn normalize_bundle_keys(
    bundles: HashMap<String, Bytes>,
    field: &'static str,
) -> Result<BTreeMap<TrustDomain, Bytes>, WorkloadApiError> {
    let mut normalized = BTreeMap::new();
    for (key, bundle) in bundles {
        let trust_domain = normalize_bundle_key(&key, field)?;
        if normalized.insert(trust_domain, bundle).is_some() {
            return Err(WorkloadApiError::InvalidResponseField { field });
        }
    }
    Ok(normalized)
}

/// Reads one bundle map key as [`normalize_bundle_keys`] does: a bare trust domain name or a
/// pathless SPIFFE ID.
fn normalize_bundle_key(key: &str, field: &'static str) -> Result<TrustDomain, WorkloadApiError> {
    // A bundle key must not have a path, even a valid one. Parse the key without its path,
    // so a bad scheme or trust domain is reported as before, and reject any path here.
    let (without_path, path) = key
        .split_once("://")
        .and_then(|(scheme, authority_and_path)| {
            let path_start = scheme.len() + "://".len() + authority_and_path.find('/')?;
            key.split_at_checked(path_start)
        })
        .unwrap_or((key, ""));
    let trust_domain = TrustDomain::try_from(without_path)?;
    if !path.is_empty() {
        return Err(WorkloadApiError::InvalidResponseField { field });
    }
    Ok(trust_domain)
}
