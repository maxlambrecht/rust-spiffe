//! Client for the SPIRE agent's [Delegated Identity API].
//!
//! The API is served on the agent's admin socket, not on the Workload API socket.
//! Its messages are defined in [`delegatedidentity.proto`].
//!
//! [Delegated Identity API]: https://spiffe.io/docs/latest/deploying/spire_agent/#delegated-identity-api
//! [`delegatedidentity.proto`]: https://github.com/spiffe/spire-api-sdk/blob/main/proto/spire/api/agent/delegatedidentity/v1/delegatedidentity.proto

use crate::pb::spire::api::agent::delegatedidentity::v1::delegated_identity_client::DelegatedIdentityClient as DelegatedIdentityApiClient;
use crate::pb::spire::api::agent::delegatedidentity::v1::{
    FetchJwtsviDsRequest, SubscribeToJwtBundlesRequest, SubscribeToJwtBundlesResponse,
    SubscribeToX509BundlesRequest, SubscribeToX509BundlesResponse, SubscribeToX509sviDsRequest,
    SubscribeToX509sviDsResponse, X509svidWithKey,
};
use crate::pb::spire::api::types::Jwtsvid as ProtoJwtSvid;

use crate::selectors::Selector;

use spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT;
use spiffe::transport::{Endpoint, TransportError};
use spiffe::{
    JwtBundle, JwtBundleError, JwtBundleSet, JwtSvid, JwtSvidError, SpiffeId, SpiffeIdError,
    TrustDomain, X509Bundle, X509BundleError, X509BundleSet, X509Svid, X509SvidError,
};

use std::fmt;
use std::sync::Arc;

use futures::{Stream, StreamExt as _};

/// Environment variable that holds the admin endpoint, as a `unix:` URI.
pub const ADMIN_SOCKET_ENV: &str = "SPIRE_ADMIN_ENDPOINT_SOCKET";

/// Errors produced by the Delegated Identity API client.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum DelegatedIdentityError {
    /// The environment variable for the admin endpoint socket is not set.
    #[error("missing admin endpoint socket path ({ADMIN_SOCKET_ENV})")]
    MissingEndpointSocket,

    /// The environment variable for the admin endpoint socket is not a valid UTF-8 string.
    ///
    /// The field holds the raw value, which may contain credentials. `Display` and
    /// `Debug` omit it; take care when reading the field directly.
    #[error("admin endpoint socket path is not a valid UTF-8 string")]
    NotUnicodeEndpointSocket(std::ffi::OsString),

    /// Failed to parse the endpoint URI.
    #[error("invalid endpoint: {0}")]
    Endpoint(#[from] spiffe::transport::EndpointError),

    /// The admin endpoint is not a `unix:` socket, for example a `tcp:` endpoint.
    ///
    /// Returned before any connection attempt. This API returns other workloads'
    /// private keys, and SPIRE serves it only on a Unix domain socket. To use
    /// another transport deliberately, build the channel yourself and pass it to
    /// [`DelegatedIdentityClient::new`].
    #[error("SPIRE admin endpoint must be a unix: socket")]
    NonUnixEndpoint,

    /// The connection, a call or a stream failed.
    #[error(transparent)]
    Transport(#[from] TransportError),

    /// The response stream of a fetch ended before its first message.
    ///
    /// The deprecated `fetch_x509_svid` also returns it for a response with no
    /// X.509-SVID, which is otherwise not an error: see
    /// [`DelegatedX509Svids::is_empty`].
    #[error("empty response")]
    EmptyResponse,

    /// Failed to parse a JWT SVID.
    #[error("JWT SVID error: {0}")]
    JwtSvid(#[from] JwtSvidError),

    /// Failed to parse an X.509 bundle.
    #[error("X.509 bundle error: {0}")]
    X509Bundle(#[from] X509BundleError),

    /// Failed to parse an X.509 SVID.
    #[error("X.509 SVID error: {0}")]
    X509Svid(#[from] X509SvidError),

    /// Failed to parse a JWT bundle.
    #[error("JWT bundle error: {0}")]
    JwtBundle(#[from] JwtBundleError),

    /// A response map key is not a SPIFFE ID with an empty path or, for X.509, a bare trust-domain name.
    #[error("invalid delegated bundle key {key:?}")]
    #[non_exhaustive]
    InvalidBundleKey {
        /// The response map key that failed validation.
        key: String,
    },

    /// Distinct delegated bundle keys resolve to the same canonical trust domain.
    #[error("duplicate delegated bundle trust domain {trust_domain}")]
    #[non_exhaustive]
    DuplicateTrustDomain {
        /// The canonical trust domain shared by the entries.
        trust_domain: TrustDomain,
    },

    /// The response omitted a required field, or it is empty.
    ///
    /// - `X509SVIDWithKey.x509_svid`: an entry has no such message.
    /// - `FetchJWTSVIDsResponse.svids`: the response has no JWT-SVID.
    #[error("Delegated Identity API response is missing required field: {field}")]
    #[non_exhaustive]
    MissingRequiredField {
        /// The protocol field that was absent or empty.
        field: &'static str,
    },

    /// A present response field violates a structure or consistency requirement.
    ///
    /// Only the field path is reported; response values may contain credentials.
    ///
    /// - `JWTSVID.token.aud`: a token's `aud` holds a value the caller did not request.
    /// - `SubscribeToX509SVIDsResponse.federates_with`: a value is not a trust domain,
    ///   or names one already listed.
    #[error("Delegated Identity API response has invalid field: {field}")]
    #[non_exhaustive]
    InvalidResponseField {
        /// The malformed protocol field.
        field: &'static str,
    },

    /// Failed to parse a SPIFFE identifier.
    #[error("SPIFFE ID error: {0}")]
    SpiffeId(#[from] SpiffeIdError),

    /// The delegated attestation request is invalid.
    #[error(transparent)]
    InvalidRequest(#[from] DelegateAttestationRequestError),
}

// Written by hand so that `NotUnicodeEndpointSocket` can omit its value. Every
// other variant is formatted as `#[derive(Debug)]` would format it.
impl fmt::Debug for DelegatedIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEndpointSocket => f.write_str("MissingEndpointSocket"),
            // The raw value bypasses the endpoint parser and may contain user info.
            Self::NotUnicodeEndpointSocket(_) => f
                .debug_tuple("NotUnicodeEndpointSocket")
                .field(&format_args!("<redacted>"))
                .finish(),
            Self::Endpoint(inner) => f.debug_tuple("Endpoint").field(inner).finish(),
            Self::NonUnixEndpoint => f.write_str("NonUnixEndpoint"),
            Self::Transport(inner) => f.debug_tuple("Transport").field(inner).finish(),
            Self::EmptyResponse => f.write_str("EmptyResponse"),
            Self::JwtSvid(inner) => f.debug_tuple("JwtSvid").field(inner).finish(),
            Self::X509Bundle(inner) => f.debug_tuple("X509Bundle").field(inner).finish(),
            Self::X509Svid(inner) => f.debug_tuple("X509Svid").field(inner).finish(),
            Self::JwtBundle(inner) => f.debug_tuple("JwtBundle").field(inner).finish(),
            Self::InvalidBundleKey { key } => f
                .debug_struct("InvalidBundleKey")
                .field("key", key)
                .finish(),
            Self::DuplicateTrustDomain { trust_domain } => f
                .debug_struct("DuplicateTrustDomain")
                .field("trust_domain", trust_domain)
                .finish(),
            Self::MissingRequiredField { field } => f
                .debug_struct("MissingRequiredField")
                .field("field", field)
                .finish(),
            Self::InvalidResponseField { field } => f
                .debug_struct("InvalidResponseField")
                .field("field", field)
                .finish(),
            Self::SpiffeId(inner) => f.debug_tuple("SpiffeId").field(inner).finish(),
            Self::InvalidRequest(inner) => f.debug_tuple("InvalidRequest").field(inner).finish(),
        }
    }
}

/// Reads the admin endpoint from [`ADMIN_SOCKET_ENV`].
///
/// # Errors
///
/// Returns [`DelegatedIdentityError::MissingEndpointSocket`] if the variable is not set,
/// [`DelegatedIdentityError::NotUnicodeEndpointSocket`] or
/// [`DelegatedIdentityError::Endpoint`] if its value is invalid, and
/// [`DelegatedIdentityError::NonUnixEndpoint`] if it is a `tcp:` endpoint.
pub fn admin_endpoint_from_env() -> Result<Endpoint, DelegatedIdentityError> {
    let raw =
        std::env::var_os(ADMIN_SOCKET_ENV).ok_or(DelegatedIdentityError::MissingEndpointSocket)?;
    if let Some(raw) = raw.to_str() {
        require_unix(Endpoint::parse(raw)?)
    } else {
        Err(DelegatedIdentityError::NotUnicodeEndpointSocket(raw))
    }
}

/// Returns `endpoint` if it is a Unix domain socket.
fn require_unix(endpoint: Endpoint) -> Result<Endpoint, DelegatedIdentityError> {
    // `Endpoint` is non-exhaustive: any transport added later is rejected too.
    if matches!(endpoint, Endpoint::Unix(_)) {
        Ok(endpoint)
    } else {
        Err(DelegatedIdentityError::NonUnixEndpoint)
    }
}

/// Client for the SPIRE agent's Delegated Identity API.
///
/// Obtains X.509-SVIDs, JWT-SVIDs and bundles on behalf of other workloads. The caller's
/// SPIFFE ID must be in the agent's `authorized_delegates`, and the client must connect to
/// the agent's admin socket, not the Workload API socket.
///
/// Create one with [`connect_env`](Self::connect_env), [`connect_to`](Self::connect_to) or
/// [`connect`](Self::connect), which accept only `unix:` endpoints, or with
/// [`new`](Self::new) from a channel you built. Clones share the connection.
///
/// The bundle methods are not scoped to a delegated workload: they return every bundle the
/// agent tracks. See [`fetch_x509_bundles`](Self::fetch_x509_bundles).
#[derive(Debug, Clone)]
pub struct DelegatedIdentityClient {
    client: DelegatedIdentityApiClient<tonic::transport::Channel>,
}

/// The workload that a request is for, named by PID or by selectors.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DelegateAttestationRequest {
    /// The agent attests the process with this PID to get its selectors.
    Pid(DelegatePid),
    /// The caller has already attested the workload. This is its full set of selectors.
    Selectors(DelegateSelectors),
}

impl DelegateAttestationRequest {
    /// Creates a request for the process with this ID, in `1..=i32::MAX`.
    ///
    /// Only the numeric range is checked. The caller must track the process's
    /// lifetime: the methods that take a request say for how long, and what to do if
    /// the process exits or its PID is reused.
    ///
    /// # Errors
    ///
    /// Returns [`DelegateAttestationRequestError::PidOutOfRange`] when `pid` is
    /// outside `1..=i32::MAX`.
    pub fn for_pid(pid: u32) -> Result<Self, DelegateAttestationRequestError> {
        Ok(Self::Pid(DelegatePid::try_from(pid)?))
    }

    /// Creates a request from a non-empty selector list.
    ///
    /// # Errors
    ///
    /// Returns [`DelegateAttestationRequestError::EmptySelectors`] when no
    /// selectors are supplied.
    pub fn for_selectors(
        selectors: Vec<Selector>,
    ) -> Result<Self, DelegateAttestationRequestError> {
        Ok(Self::Selectors(DelegateSelectors::try_from(selectors)?))
    }
}

/// A process ID in `1..=i32::MAX` for delegated attestation.
///
/// The API's PID field is a signed 32-bit integer. PID selectors have a wider range:
/// see [`UnixPid`](crate::selectors::UnixPid). The caller must track the process's
/// lifetime, as described in [`DelegateAttestationRequest::for_pid`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct DelegatePid(i32);

impl DelegatePid {
    /// Returns the numeric process ID, in `1..=i32::MAX`.
    pub const fn get(self) -> u32 {
        // The value is always positive, so this is a lossless conversion.
        self.0.unsigned_abs()
    }
}

impl TryFrom<u32> for DelegatePid {
    type Error = DelegateAttestationRequestError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err(DelegateAttestationRequestError::PidOutOfRange(value));
        }
        i32::try_from(value)
            .map(Self)
            .map_err(|_range_error| DelegateAttestationRequestError::PidOutOfRange(value))
    }
}

/// A non-empty selector list for delegated attestation.
#[derive(Debug, Clone)]
pub struct DelegateSelectors(Vec<Selector>);

impl DelegateSelectors {
    fn into_vec(self) -> Vec<Selector> {
        self.0
    }

    /// Returns the selectors in this request.
    pub fn as_slice(&self) -> &[Selector] {
        &self.0
    }
}

impl TryFrom<Vec<Selector>> for DelegateSelectors {
    type Error = DelegateAttestationRequestError;

    fn try_from(value: Vec<Selector>) -> Result<Self, Self::Error> {
        if value.is_empty() {
            Err(DelegateAttestationRequestError::EmptySelectors)
        } else {
            Ok(Self(value))
        }
    }
}

/// Errors encountered when validating delegated attestation or JWT-SVID requests.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DelegateAttestationRequestError {
    /// The process ID is outside `1..=i32::MAX`.
    #[error("delegated PID {0} is outside the supported range 1..={max}", max = i32::MAX)]
    PidOutOfRange(u32),
    /// The selector list is empty.
    #[error("delegated attestation selector list must not be empty")]
    EmptySelectors,
    /// The audience list is empty or contains an empty value.
    #[error("JWT-SVID audience must contain at least one non-empty value")]
    EmptyAudience,
    /// The audience list has more values than a JWT-SVID's `aud` may hold
    /// (`spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT`), so the returned token could
    /// not be parsed.
    #[error(
        "JWT-SVID audience list has {count} values; at most {MAX_JWT_AUDIENCE_COUNT} are supported"
    )]
    #[non_exhaustive]
    TooManyAudiences {
        /// The number of requested audience values.
        count: usize,
    },
}

impl DelegatedIdentityClient {
    /// Connects to the agent's admin socket at `endpoint`, a `unix:` URI such as
    /// `unix:/tmp/spire-agent/private/admin.sock`.
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::Endpoint`] if the URI is invalid, and the
    /// errors of [`connect`](Self::connect).
    pub async fn connect_to(endpoint: impl AsRef<str>) -> Result<Self, DelegatedIdentityError> {
        let endpoint = Endpoint::parse(endpoint.as_ref())?;
        Self::connect(endpoint).await
    }

    /// Connects to the agent's admin socket at the `unix:` URI in [`ADMIN_SOCKET_ENV`]
    /// (`SPIRE_ADMIN_ENDPOINT_SOCKET`).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`admin_endpoint_from_env`] and of
    /// [`connect`](Self::connect).
    pub async fn connect_env() -> Result<Self, DelegatedIdentityError> {
        let endpoint = admin_endpoint_from_env()?;
        Self::connect(endpoint).await
    }

    /// Connects to the agent's admin socket at a parsed [`Endpoint`], which must be
    /// [`Endpoint::Unix`].
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::NonUnixEndpoint`] for [`Endpoint::Tcp`] or
    /// any other non-Unix endpoint, before any connection attempt, and
    /// [`DelegatedIdentityError::Transport`] if the connection fails.
    pub async fn connect(endpoint: Endpoint) -> Result<Self, DelegatedIdentityError> {
        let endpoint = require_unix(endpoint)?;
        let channel = spiffe::transport::connector::connect(&endpoint).await?;
        Ok(Self {
            client: DelegatedIdentityApiClient::new(channel),
        })
    }

    /// Creates a client from a gRPC channel, without network I/O.
    ///
    /// It does not check the transport. The other constructors accept only a Unix
    /// domain socket; a channel passed here may use any transport, and the caller
    /// is responsible for not sending private keys over an unprotected network.
    pub fn new(conn: tonic::transport::Channel) -> Self {
        Self {
            client: DelegatedIdentityApiClient::new(conn),
        }
    }
}

/// The X.509-SVIDs the SPIRE agent issued to a delegated workload, from one
/// `SubscribeToX509SVIDs` response.
///
/// Each value is a complete snapshot. On a stream, it replaces the previous one:
/// an SVID absent from the latest snapshot must no longer be served.
///
/// SPIRE sends one SVID per registration entry that matches the workload, in ascending
/// order of entry ID. Choose an SVID by the SPIFFE ID or [hint](X509Svid::hint) you
/// expect, not by position: the first one can change when entries are added or removed.
/// Decide how to handle several matches, because neither is unique: SPIRE allows two
/// entries with the same SPIFFE ID and different parents or selectors, and hints are
/// often empty.
///
/// An empty snapshot ([`Self::is_empty`]) is not an error. It means the workload has no
/// identity: SPIRE sends it as the first response when no entry matches, and on an open
/// stream when the workload's last entry is deleted.
///
/// `Debug` prints certificates, but only the length of each private key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DelegatedX509Svids {
    svids: Vec<X509Svid>,
    federates_with: Vec<TrustDomain>,
}

impl DelegatedX509Svids {
    /// Returns the X.509-SVIDs, in the order the agent sent them.
    pub fn svids(&self) -> &[X509Svid] {
        &self.svids
    }

    /// Returns the X.509-SVIDs, in the order the agent sent them, without cloning
    /// their private keys.
    pub fn into_svids(self) -> Vec<X509Svid> {
        self.svids
    }

    /// Returns the trust domains the workload federates with, in agent order.
    ///
    /// To build this workload's trust store, use only the bundles of its own trust
    /// domain and of these trust domains: the bundle methods return every bundle the
    /// agent tracks. See [`DelegatedIdentityClient::fetch_x509_bundles`].
    pub fn federates_with(&self) -> &[TrustDomain] {
        &self.federates_with
    }

    /// Returns `true` if the workload has no X.509-SVID.
    ///
    /// On a stream, this means the workload's identities were withdrawn: stop
    /// serving any X.509-SVID from an earlier snapshot.
    pub const fn is_empty(&self) -> bool {
        self.svids.is_empty()
    }
}

impl DelegatedIdentityClient {
    /// Fetches the workload's X.509-SVIDs and the trust domains it federates with.
    ///
    /// Returns the agent's first response, with every X.509-SVID in it. A workload with
    /// no identity is not an error: when no registration entry matches, SPIRE sends an
    /// empty response, not `PermissionDenied`, and [`DelegatedX509Svids::is_empty`] is
    /// `true`. An empty hint from the API is [`None`] in [`X509Svid::hint`].
    ///
    /// For a PID request, track the target process until the first response
    /// arrives. If it exits or its PID is reused, cancel the pending fetch and
    /// discard any response that arrives in flight.
    ///
    /// # Errors
    ///
    /// - [`DelegatedIdentityError::Transport`] if the gRPC call fails.
    /// - [`DelegatedIdentityError::EmptyResponse`] if the stream ends before its first
    ///   response.
    ///
    /// The whole response is rejected with:
    ///
    /// - [`DelegatedIdentityError::X509Svid`] if any X.509-SVID cannot be parsed.
    /// - [`DelegatedIdentityError::MissingRequiredField`] if any entry has no
    ///   `X509SVIDWithKey.x509_svid`.
    /// - [`DelegatedIdentityError::InvalidResponseField`] if a `federates_with` value is
    ///   not a trust domain or repeats one.
    pub async fn fetch_x509_svids(
        &self,
        attest_type: DelegateAttestationRequest,
    ) -> Result<DelegatedX509Svids, DelegatedIdentityError> {
        let request = make_x509svid_request(attest_type);

        self.client
            .clone()
            .subscribe_to_x509svi_ds(request)
            .await
            .map_err(status_error)?
            .into_inner()
            .message()
            .await
            .map_err(status_error)?
            .ok_or(DelegatedIdentityError::EmptyResponse)
            .and_then(|resp| Self::parse_x509_svids_from_grpc_response(&resp))
    }

    /// Fetches the first X.509-SVID SPIRE issues to the workload.
    ///
    /// Forwards to [`Self::fetch_x509_svids`] and drops the other SVIDs and
    /// `federates_with`. The first SVID can change when the workload's registration
    /// entries change.
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::EmptyResponse`] if the workload has no
    /// X.509-SVID, and the errors of [`Self::fetch_x509_svids`].
    #[deprecated(
        since = "0.12.0",
        note = "use `fetch_x509_svids`, which returns every X.509-SVID and `federates_with`"
    )]
    pub async fn fetch_x509_svid(
        &self,
        attest_type: DelegateAttestationRequest,
    ) -> Result<X509Svid, DelegatedIdentityError> {
        self.fetch_x509_svids(attest_type)
            .await?
            .into_svids()
            .into_iter()
            .next()
            .ok_or(DelegatedIdentityError::EmptyResponse)
    }

    /// Watches the workload's X.509-SVIDs and the trust domains it federates with.
    ///
    /// Each item is a complete snapshot that replaces the previous one.
    ///
    /// **An empty snapshot is a withdrawal.** When the workload's last registration
    /// entry is deleted, SPIRE sends a response with no X.509-SVID and keeps the
    /// stream open. The item is `Ok`, with [`DelegatedX509Svids::is_empty`] `true`: stop
    /// serving every X.509-SVID received earlier. Replacing your state with each `Ok`
    /// item does this.
    ///
    /// For a PID request, track the target process for the entire subscription.
    /// If it exits or its PID is reused, close the stream immediately and
    /// discard any in-flight updates.
    ///
    /// An item is an error if its response could not be parsed, with the same rules as
    /// [`Self::fetch_x509_svids`], or if the stream failed. After an error item, the
    /// latest snapshot may be stale: the rejected update may have withdrawn or
    /// replaced SVIDs. Stop serving it, or resubscribe, rather than keep it.
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::Transport`] if the subscription fails.
    pub async fn stream_x509_svids(
        &self,
        attest_type: DelegateAttestationRequest,
    ) -> Result<
        impl Stream<Item = Result<DelegatedX509Svids, DelegatedIdentityError>>
            + Send
            + Unpin
            + 'static
            + use<>,
        DelegatedIdentityError,
    > {
        let request = make_x509svid_request(attest_type);

        let response = self
            .client
            .clone()
            .subscribe_to_x509svi_ds(request)
            .await
            .map_err(status_error)?;

        let stream = response.into_inner().map(|message| {
            let resp = message.map_err(status_error)?;
            Self::parse_x509_svids_from_grpc_response(&resp)
        });

        Ok(stream)
    }

    /// Fetches the X.509 bundles that the agent tracks, by trust domain.
    ///
    /// **The set is not scoped to a delegated workload.** It holds every bundle the
    /// agent tracks across all attested workloads. Do not build one workload's trust
    /// store directly from it: a peer from a trust domain the agent tracks for some
    /// other workload would be accepted even if this workload does not federate with
    /// it. Keep only the bundles of the workload's own trust domain and of its
    /// [`federates_with`](DelegatedX509Svids::federates_with) trust domains.
    ///
    /// A key in the response may be a bare trust-domain name (`example.org`), as the
    /// SDK protobuf describes, or a SPIFFE ID with an empty path
    /// (`spiffe://example.org`), as released SPIRE agents send. An invalid key, or two
    /// keys for the same trust domain, rejects the whole response, even when the bundle
    /// values are identical.
    ///
    /// # Errors
    ///
    /// - [`DelegatedIdentityError::Transport`] if the gRPC call fails.
    /// - [`DelegatedIdentityError::EmptyResponse`] if the stream ends before its first
    ///   response.
    /// - [`DelegatedIdentityError::InvalidBundleKey`],
    ///   [`DelegatedIdentityError::DuplicateTrustDomain`] or
    ///   [`DelegatedIdentityError::X509Bundle`] if the response is rejected.
    pub async fn fetch_x509_bundles(&self) -> Result<X509BundleSet, DelegatedIdentityError> {
        let request = SubscribeToX509BundlesRequest::default();

        let response = self
            .client
            .clone()
            .subscribe_to_x509_bundles(request)
            .await
            .map_err(status_error)?;

        let initial = response
            .into_inner()
            .message()
            .await
            .map_err(status_error)?
            .ok_or(DelegatedIdentityError::EmptyResponse)?;

        Self::parse_x509_bundle_set_from_grpc_response(initial)
    }

    /// Watches the X.509 bundles that the agent tracks.
    ///
    /// Each item is a set that replaces the previous one. **It is not scoped to a
    /// delegated workload**: see [`Self::fetch_x509_bundles`] before building a trust
    /// store from it.
    ///
    /// An item is an error if its response is rejected, by the rules of
    /// [`Self::fetch_x509_bundles`], or if the stream failed.
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::Transport`] if the subscription fails.
    pub async fn stream_x509_bundles(
        &self,
    ) -> Result<
        impl Stream<Item = Result<X509BundleSet, DelegatedIdentityError>>
            + Send
            + Unpin
            + 'static
            + use<>,
        DelegatedIdentityError,
    > {
        let request = SubscribeToX509BundlesRequest::default();

        let response = self
            .client
            .clone()
            .subscribe_to_x509_bundles(request)
            .await
            .map_err(status_error)?;

        Ok(response.into_inner().map(|msg| {
            msg.map_err(status_error)
                .and_then(Self::parse_x509_bundle_set_from_grpc_response)
        }))
    }

    /// Fetches the workload's JWT-SVIDs for `audience`, which can be an array, a `&Vec` or
    /// any other iterable of strings.
    ///
    /// Every value in every token's `aud` must be one of the requested audiences. A
    /// token for a subset of the request is accepted. The tokens are parsed without
    /// local signature verification.
    ///
    /// When the workload has several identities, [`JwtSvid::hint`] can help choose one. An
    /// empty hint from the API is [`None`].
    ///
    /// For a PID request, track the target process until the RPC returns.
    /// If it exits or its PID is reused, discard any in-flight response.
    ///
    /// # Errors
    ///
    /// Before contacting the API, returns [`DelegatedIdentityError::InvalidRequest`] with:
    ///
    /// - [`DelegateAttestationRequestError::EmptyAudience`] if the audience list is
    ///   empty or contains an empty value.
    /// - [`DelegateAttestationRequestError::TooManyAudiences`] if it has more than
    ///   `spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT` values.
    ///
    /// After that:
    ///
    /// - [`DelegatedIdentityError::Transport`] if the gRPC call fails.
    /// - [`DelegatedIdentityError::MissingRequiredField`] if the response has no JWT-SVID.
    /// - [`DelegatedIdentityError::JwtSvid`] if any token cannot be parsed.
    /// - [`DelegatedIdentityError::InvalidResponseField`], with the field
    ///   `JWTSVID.token.aud`, if any token's `aud` holds a value that was not requested.
    pub async fn fetch_jwt_svids<I>(
        &self,
        audience: I,
        attest_type: DelegateAttestationRequest,
    ) -> Result<Vec<JwtSvid>, DelegatedIdentityError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let request = make_jwtsvid_request(audience, attest_type)?;
        let requested_audience = request.audience.clone();

        let resp = self
            .client
            .clone()
            .fetch_jwtsvi_ds(request)
            .await
            .map_err(status_error)?
            .into_inner()
            .svids;
        if resp.is_empty() {
            return Err(DelegatedIdentityError::MissingRequiredField {
                field: "FetchJWTSVIDsResponse.svids",
            });
        }

        Self::parse_jwt_svid_from_grpc_response(resp, &requested_audience)
    }

    /// Watches the JWT bundles that the agent tracks.
    ///
    /// Each item is a set that replaces the previous one. It is not scoped to a delegated
    /// workload: see [`Self::fetch_x509_bundles`].
    ///
    /// An item is an error if its response is rejected, by the rules of
    /// [`Self::fetch_jwt_bundles`], or if the stream failed.
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedIdentityError::Transport`] if the subscription fails.
    pub async fn stream_jwt_bundles(
        &self,
    ) -> Result<
        impl Stream<Item = Result<JwtBundleSet, DelegatedIdentityError>>
            + Send
            + Unpin
            + 'static
            + use<>,
        DelegatedIdentityError,
    > {
        let request = SubscribeToJwtBundlesRequest::default();

        let response = self
            .client
            .clone()
            .subscribe_to_jwt_bundles(request)
            .await
            .map_err(status_error)?;

        Ok(response.into_inner().map(|msg| {
            msg.map_err(status_error)
                .and_then(Self::parse_jwt_bundle_set_from_grpc_response)
        }))
    }

    /// Fetches the JWT bundles that the agent tracks, by trust domain.
    ///
    /// The set is not scoped to a delegated workload: see [`Self::fetch_x509_bundles`].
    ///
    /// Each key in the response must be a SPIFFE ID with an empty path, such as
    /// `spiffe://example.org`. Bare trust-domain names are rejected. An invalid key, or
    /// two keys for the same trust domain, rejects the whole response, even when the
    /// bundle values are identical.
    ///
    /// # Errors
    ///
    /// - [`DelegatedIdentityError::Transport`] if the gRPC call fails.
    /// - [`DelegatedIdentityError::EmptyResponse`] if the stream ends before its first
    ///   response.
    /// - [`DelegatedIdentityError::InvalidBundleKey`],
    ///   [`DelegatedIdentityError::DuplicateTrustDomain`] or
    ///   [`DelegatedIdentityError::JwtBundle`] if the response is rejected.
    pub async fn fetch_jwt_bundles(&self) -> Result<JwtBundleSet, DelegatedIdentityError> {
        let request = SubscribeToJwtBundlesRequest::default();

        let response = self
            .client
            .clone()
            .subscribe_to_jwt_bundles(request)
            .await
            .map_err(status_error)?;

        let initial = response
            .into_inner()
            .message()
            .await
            .map_err(status_error)?
            .ok_or(DelegatedIdentityError::EmptyResponse)?;

        Self::parse_jwt_bundle_set_from_grpc_response(initial)
    }
}

impl DelegatedIdentityClient {
    fn parse_x509_svids_from_grpc_response(
        response: &SubscribeToX509sviDsResponse,
    ) -> Result<DelegatedX509Svids, DelegatedIdentityError> {
        let svids = response
            .x509_svids
            .iter()
            .map(Self::parse_x509_svid_entry)
            .collect::<Result<Vec<_>, _>>()?;

        let invalid = || DelegatedIdentityError::InvalidResponseField {
            field: "SubscribeToX509SVIDsResponse.federates_with",
        };
        let mut federates_with: Vec<TrustDomain> =
            Vec::with_capacity(response.federates_with.len());
        for value in &response.federates_with {
            let trust_domain = parse_trust_domain_name_or_id(value).ok_or_else(invalid)?;
            if federates_with.contains(&trust_domain) {
                return Err(invalid());
            }
            federates_with.push(trust_domain);
        }

        Ok(DelegatedX509Svids {
            svids,
            federates_with,
        })
    }

    fn parse_x509_svid_entry(svid: &X509svidWithKey) -> Result<X509Svid, DelegatedIdentityError> {
        let x509_svid =
            svid.x509_svid
                .as_ref()
                .ok_or(DelegatedIdentityError::MissingRequiredField {
                    field: "X509SVIDWithKey.x509_svid",
                })?;

        let total_length: usize = x509_svid
            .cert_chain
            .iter()
            .map(prost::bytes::Bytes::len)
            .sum();
        let mut cert_chain_bytes = Vec::with_capacity(total_length);
        for c in &x509_svid.cert_chain {
            cert_chain_bytes.extend_from_slice(c);
        }

        let hint = (!x509_svid.hint.is_empty()).then(|| Arc::<str>::from(x509_svid.hint.as_str()));

        X509Svid::parse_from_der_with_hint(&cert_chain_bytes, svid.x509_svid_key.as_ref(), hint)
            .map_err(Into::into)
    }

    fn parse_jwt_svid_from_grpc_response(
        svids: Vec<ProtoJwtSvid>,
        requested_audience: &[String],
    ) -> Result<Vec<JwtSvid>, DelegatedIdentityError> {
        svids
            .into_iter()
            .map(|r| {
                let mut svid = JwtSvid::parse_insecure(&r.token)?;
                // Every audience must have been requested, so the token cannot also
                // be replayed to a receiver the caller did not name. Same rule as
                // spiffe's Workload API client.
                if !svid
                    .audience()
                    .iter()
                    .all(|aud| requested_audience.contains(aud))
                {
                    return Err(DelegatedIdentityError::InvalidResponseField {
                        field: "JWTSVID.token.aud",
                    });
                }
                if !r.hint.is_empty() {
                    svid = svid.with_hint(Arc::<str>::from(r.hint));
                }
                Ok(svid)
            })
            .collect()
    }

    fn parse_jwt_bundle_set_from_grpc_response(
        response: SubscribeToJwtBundlesResponse,
    ) -> Result<JwtBundleSet, DelegatedIdentityError> {
        let mut bundle_set = JwtBundleSet::new();

        for (td, bundle_data) in response.bundles {
            // The protocol requires a trust domain's SPIFFE ID, not a name or workload ID.
            let id = SpiffeId::new(&td).map_err(|_invalid_id| {
                DelegatedIdentityError::InvalidBundleKey { key: td.clone() }
            })?;
            if !id.path().is_empty() {
                return Err(DelegatedIdentityError::InvalidBundleKey { key: td });
            }
            let trust_domain = id.trust_domain();
            if bundle_set.get_ref(trust_domain).is_some() {
                return Err(DelegatedIdentityError::DuplicateTrustDomain {
                    trust_domain: trust_domain.clone(),
                });
            }
            let bundle = JwtBundle::from_jwt_authorities(trust_domain.clone(), &bundle_data)
                .map_err(DelegatedIdentityError::from)?;
            bundle_set.add_bundle(bundle);
        }

        Ok(bundle_set)
    }

    fn parse_x509_bundle_set_from_grpc_response(
        response: SubscribeToX509BundlesResponse,
    ) -> Result<X509BundleSet, DelegatedIdentityError> {
        let mut bundle_set = X509BundleSet::new();

        for (td, bundle) in response.ca_certificates {
            let Some(trust_domain) = parse_trust_domain_name_or_id(&td) else {
                return Err(DelegatedIdentityError::InvalidBundleKey { key: td });
            };
            if bundle_set.get_ref(&trust_domain).is_some() {
                return Err(DelegatedIdentityError::DuplicateTrustDomain { trust_domain });
            }
            let parsed = X509Bundle::parse_from_der(trust_domain, &bundle)
                .map_err(DelegatedIdentityError::from)?;
            bundle_set.add_bundle(parsed);
        }

        Ok(bundle_set)
    }
}

/// Parses a trust domain that the protocol describes as a name and SPIRE sends as
/// a SPIFFE ID: an X.509 bundle key or a `federates_with` value.
///
/// Bare names contain no ':'. Anything else must be a SPIFFE ID with an empty path.
/// `TrustDomain::new` would accept a SPIFFE URI and discard its path.
fn parse_trust_domain_name_or_id(value: &str) -> Option<TrustDomain> {
    if value.contains(':') {
        let id = SpiffeId::new(value).ok()?;
        id.path().is_empty().then(|| id.trust_domain().clone())
    } else {
        TrustDomain::new(value).ok()
    }
}

fn status_error(status: tonic::Status) -> DelegatedIdentityError {
    DelegatedIdentityError::Transport(TransportError::from_tonic_status(status))
}

fn make_x509svid_request(attest_type: DelegateAttestationRequest) -> SubscribeToX509sviDsRequest {
    match attest_type {
        DelegateAttestationRequest::Selectors(selectors) => SubscribeToX509sviDsRequest {
            selectors: selectors.into_vec().into_iter().map(Into::into).collect(),
            pid: 0,
        },
        DelegateAttestationRequest::Pid(pid) => SubscribeToX509sviDsRequest {
            selectors: Vec::new(),
            pid: pid.0,
        },
    }
}

fn make_jwtsvid_request<I>(
    audience: I,
    attest_type: DelegateAttestationRequest,
) -> Result<FetchJwtsviDsRequest, DelegateAttestationRequestError>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let audience: Vec<String> = audience
        .into_iter()
        .map(|a| a.as_ref().to_owned())
        .collect();
    if audience.is_empty() || audience.iter().any(String::is_empty) {
        return Err(DelegateAttestationRequestError::EmptyAudience);
    }
    if audience.len() > MAX_JWT_AUDIENCE_COUNT {
        return Err(DelegateAttestationRequestError::TooManyAudiences {
            count: audience.len(),
        });
    }

    Ok(match attest_type {
        DelegateAttestationRequest::Selectors(selectors) => FetchJwtsviDsRequest {
            audience,
            selectors: selectors.into_vec().into_iter().map(Into::into).collect(),
            pid: 0,
        },
        DelegateAttestationRequest::Pid(pid) => FetchJwtsviDsRequest {
            audience,
            selectors: Vec::new(),
            pid: pid.0,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::spire::api::types::X509svid as ProtoX509Svid;
    use spiffe::transport::GrpcStatusCode;

    const JWT_TOKEN: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlLm9yZy9zZXJ2aWNlIiwiYXVkIjoiYXVkMSIsImV4cCI6NDI5NDk2NzI5NX0.sig";

    fn delegated_x509_response(hint: &str) -> SubscribeToX509sviDsResponse {
        SubscribeToX509sviDsResponse {
            x509_svids: vec![X509svidWithKey {
                x509_svid: Some(ProtoX509Svid {
                    cert_chain: vec![prost::bytes::Bytes::from_static(include_bytes!(
                        "../../tests/testdata/svid/x509/1-svid-chain.der"
                    ))],
                    hint: hint.to_owned(),
                    ..Default::default()
                }),
                x509_svid_key: prost::bytes::Bytes::from_static(include_bytes!(
                    "../../tests/testdata/svid/x509/1-key.der"
                )),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn delegated_x509_svid_preserves_non_empty_hint() {
        let response = delegated_x509_response("internal");

        let svid = DelegatedIdentityClient::parse_x509_svids_from_grpc_response(&response)
            .map(|svids| svids.into_svids().remove(0))
            .expect("delegated X.509 SVID should parse");

        assert_eq!(svid.hint(), Some("internal"));
    }

    #[test]
    fn delegated_x509_svid_maps_empty_hint_to_none() {
        let response = delegated_x509_response("");

        let svid = DelegatedIdentityClient::parse_x509_svids_from_grpc_response(&response)
            .map(|svids| svids.into_svids().remove(0))
            .expect("delegated X.509 SVID should parse");

        assert_eq!(svid.hint(), None);
    }

    #[test]
    fn delegated_jwt_svids_preserve_order_and_hints() {
        let svids = DelegatedIdentityClient::parse_jwt_svid_from_grpc_response(
            vec![
                ProtoJwtSvid {
                    token: JWT_TOKEN.to_owned(),
                    hint: "internal".to_owned(),
                    ..Default::default()
                },
                ProtoJwtSvid {
                    token: JWT_TOKEN.to_owned(),
                    hint: "external".to_owned(),
                    ..Default::default()
                },
                ProtoJwtSvid {
                    token: JWT_TOKEN.to_owned(),
                    hint: String::new(),
                    ..Default::default()
                },
            ],
            &["aud1".to_owned()],
        )
        .expect("delegated JWT SVIDs should parse");

        assert_eq!(svids.len(), 3);
        assert_eq!(
            svids.first().expect("first JWT-SVID").hint(),
            Some("internal")
        );
        assert_eq!(
            svids.get(1).expect("second JWT-SVID").hint(),
            Some("external")
        );
        assert_eq!(svids.get(2).expect("third JWT-SVID").hint(), None);
    }

    #[test]
    fn delegated_jwt_svids_reject_an_unrequested_audience() {
        // JWT_TOKEN's `aud` is "aud1".
        let err = DelegatedIdentityClient::parse_jwt_svid_from_grpc_response(
            vec![ProtoJwtSvid {
                token: JWT_TOKEN.to_owned(),
                ..Default::default()
            }],
            &["receiver".to_owned()],
        )
        .expect_err("a token for another audience must be rejected");

        assert!(
            matches!(
                err,
                DelegatedIdentityError::InvalidResponseField {
                    field: "JWTSVID.token.aud"
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "Delegated Identity API response has invalid field: JWTSVID.token.aud"
        );
    }

    #[test]
    fn tonic_status_keeps_its_code_and_message() {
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

        for (tonic_code, expected) in cases {
            let status = tonic::Status::new(tonic_code, "detail");
            let err = status_error(status);
            let DelegatedIdentityError::Transport(transport) = err else {
                panic!("{tonic_code:?} should remain a transport error");
            };
            let TransportError::Status(grpc) = transport else {
                panic!("{tonic_code:?} should remain a gRPC status");
            };

            assert_eq!(grpc.code(), expected);
            assert_eq!(grpc.message(), "detail");
            // A status sent by the agent has no cause of its own.
            assert!(std::error::Error::source(&grpc).is_none());
        }
    }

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

    #[test]
    fn delegated_status_omits_agent_text_and_keeps_local_cause() {
        let mut status = tonic::Status::with_details(
            tonic::Code::Unavailable,
            "agent-message-canary",
            b"agent-details-canary".as_slice().into(),
        );
        status.metadata_mut().insert(
            "agent-metadata-key",
            "agent-metadata-canary".parse().unwrap(),
        );
        status.set_source(Arc::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "admin socket refused",
        )));
        let err = status_error(status);

        assert_eq!(err.to_string(), "gRPC status unavailable");
        let rendered = rendered_chain(&err);
        for canary in [
            "agent-message-canary",
            "agent-details-canary",
            "agent-metadata",
        ] {
            assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
        }
        let DelegatedIdentityError::Transport(TransportError::Status(grpc)) = &err else {
            panic!("expected a gRPC status, got {err:?}");
        };
        assert_eq!(grpc.message(), "agent-message-canary");
        let cause = std::error::Error::source(&err).expect("local cause");
        assert_eq!(cause.to_string(), "admin socket refused");
        assert!(cause.downcast_ref::<std::io::Error>().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn not_unicode_endpoint_socket_omits_the_raw_value() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        const RAW: &[u8] = b"tcp://user:canary\xff@10.0.0.5:8081";
        let err =
            DelegatedIdentityError::NotUnicodeEndpointSocket(OsString::from_vec(RAW.to_vec()));

        assert_eq!(
            err.to_string(),
            "admin endpoint socket path is not a valid UTF-8 string"
        );
        assert_eq!(format!("{err:?}"), "NotUnicodeEndpointSocket(<redacted>)");
        let rendered = rendered_chain(&err);
        for fragment in ["user", "canary", "10.0.0.5"] {
            assert!(
                !rendered.contains(fragment),
                "{fragment} leaked: {rendered}"
            );
        }
    }

    #[test]
    fn delegate_pid_round_trips_u32_and_fills_the_wire_field() {
        for pid in [1, 500, i32::MAX.unsigned_abs()] {
            let DelegateAttestationRequest::Pid(delegate) =
                DelegateAttestationRequest::for_pid(pid).unwrap()
            else {
                panic!("expected a PID request");
            };
            assert_eq!(delegate.get(), pid);
            let request =
                make_jwtsvid_request(&["aud"], DelegateAttestationRequest::Pid(delegate)).unwrap();
            assert_eq!(i64::from(request.pid), i64::from(pid));
        }
    }

    #[test]
    fn delegated_request_rejects_invalid_protocol_states() {
        assert_eq!(
            DelegateAttestationRequest::for_pid(0).unwrap_err(),
            DelegateAttestationRequestError::PidOutOfRange(0)
        );
        assert_eq!(
            DelegateAttestationRequest::for_pid(i32::MAX as u32 + 1).unwrap_err(),
            DelegateAttestationRequestError::PidOutOfRange(i32::MAX as u32 + 1)
        );
        assert_eq!(
            DelegateAttestationRequest::for_selectors(Vec::new()).unwrap_err(),
            DelegateAttestationRequestError::EmptySelectors
        );
        assert_eq!(
            make_jwtsvid_request(&["", ""], DelegateAttestationRequest::for_pid(1).unwrap())
                .unwrap_err(),
            DelegateAttestationRequestError::EmptyAudience
        );
        assert_eq!(
            make_jwtsvid_request(
                &["payments", ""],
                DelegateAttestationRequest::for_pid(1).unwrap()
            )
            .unwrap_err(),
            DelegateAttestationRequestError::EmptyAudience
        );
    }

    /// Marks the child process that makes the environment assertions.
    const CHILD_ENV: &str = "RUST_SPIFFE_TEST_ADMIN_ENDPOINT_ENV_CHILD";

    /// Reruns only the test `name` in a child process that starts with
    /// [`ADMIN_SOCKET_ENV`] set to `value`, and asserts that it passed.
    ///
    /// Changing this process's environment is unsound while other test threads run.
    fn run_in_child_with_admin_env(name: &str, value: &str) {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        let test = format!("{module}::{name}");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary path"))
            .args([test.as_str(), "--exact"])
            .env(CHILD_ENV, "1")
            .env(ADMIN_SOCKET_ENV, value)
            .output()
            .expect("run child test process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        // A filter that matches nothing also exits successfully.
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child test failed ({}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn admin_endpoint_from_env_matches_parse_for_percent_encoded_unix_path() {
        let value = "unix:///tmp/agent%20sock";

        if std::env::var_os(CHILD_ENV).is_some() {
            let endpoint = admin_endpoint_from_env().expect("encoded admin endpoint");
            assert_eq!(endpoint, Endpoint::parse(value).expect("parse"));
            assert_eq!(
                endpoint,
                Endpoint::Unix(std::path::PathBuf::from("/tmp/agent sock"))
            );
            return;
        }

        run_in_child_with_admin_env(
            "admin_endpoint_from_env_matches_parse_for_percent_encoded_unix_path",
            value,
        );
    }

    // The admin API is served only on a Unix socket, so a TCP value in the
    // environment is rejected before `connect_env` opens a connection. Nothing
    // listens on port 1, so a connection attempt would be a transport error.
    #[test]
    fn admin_endpoint_from_env_and_connect_env_reject_tcp() {
        if std::env::var_os(CHILD_ENV).is_some() {
            let result = admin_endpoint_from_env();
            assert!(
                matches!(result, Err(DelegatedIdentityError::NonUnixEndpoint)),
                "{result:?}"
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let result = runtime.block_on(DelegatedIdentityClient::connect_env());
            assert!(
                matches!(result, Err(DelegatedIdentityError::NonUnixEndpoint)),
                "{result:?}"
            );
            return;
        }

        run_in_child_with_admin_env(
            "admin_endpoint_from_env_and_connect_env_reject_tcp",
            "tcp://127.0.0.1:1",
        );
    }

    fn delegated_x509_entry(
        cert: &'static [u8],
        key: &'static [u8],
        hint: &str,
    ) -> X509svidWithKey {
        X509svidWithKey {
            x509_svid: Some(ProtoX509Svid {
                cert_chain: vec![prost::bytes::Bytes::from_static(cert)],
                hint: hint.to_owned(),
                ..Default::default()
            }),
            x509_svid_key: prost::bytes::Bytes::from_static(key),
        }
    }

    #[test]
    fn delegated_x509_svids_reject_an_entry_whose_key_does_not_match_its_leaf() {
        // A valid first entry doesn't save the response: every entry is parsed.
        let response = SubscribeToX509sviDsResponse {
            x509_svids: vec![
                delegated_x509_entry(
                    include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                    include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
                    "",
                ),
                delegated_x509_entry(
                    include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                    include_bytes!("../../tests/testdata/svid/x509/2-key.der"),
                    "",
                ),
            ],
            ..Default::default()
        };

        let err = DelegatedIdentityClient::parse_x509_svids_from_grpc_response(&response)
            .expect_err("a mismatched key must be rejected");

        assert!(
            matches!(
                err,
                DelegatedIdentityError::X509Svid(X509SvidError::PrivateKeyMismatch)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn delegated_x509_svids_keep_agent_order_and_federates_with() {
        let response = SubscribeToX509sviDsResponse {
            x509_svids: vec![
                delegated_x509_entry(
                    include_bytes!("../../tests/testdata/svid/x509/2-svid-chain.der"),
                    include_bytes!("../../tests/testdata/svid/x509/2-key.der"),
                    "second-fixture",
                ),
                delegated_x509_entry(
                    include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der"),
                    include_bytes!("../../tests/testdata/svid/x509/1-key.der"),
                    "first-fixture",
                ),
            ],
            federates_with: vec!["spiffe://b.example".to_owned(), "a.example".to_owned()],
        };

        let svids = DelegatedIdentityClient::parse_x509_svids_from_grpc_response(&response)
            .expect("delegated X.509 SVIDs should parse");

        let hints: Vec<_> = svids.svids().iter().map(X509Svid::hint).collect();
        assert_eq!(hints, [Some("second-fixture"), Some("first-fixture")]);
        let federates_with: Vec<_> = svids
            .federates_with()
            .iter()
            .map(TrustDomain::as_str)
            .collect();
        assert_eq!(federates_with, ["b.example", "a.example"]);
    }
}
