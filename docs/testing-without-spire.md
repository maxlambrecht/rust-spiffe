# Testing without SPIRE

> This page describes the `main` branch. The tags of `spiffe` 0.20.0, `spiffe-rustls` 0.12.0 and `spiffe-rustls-tokio` 0.8.0 don't have it, but its code works with those versions. For a later release, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags).

How to test your use of `spiffe` and `spiffe-rustls` with `cargo test` alone, without a SPIRE
agent:

| To test | You need |
| --- | --- |
| [An authorization rule](#an-authorization-rule) | A SPIFFE ID |
| [JWT-SVID validation](#jwt-svid-validation) | A test key |
| [An mTLS connection](#an-mtls-connection) | [A fake agent](#a-fake-agent) |
| [Changes after startup](#changes-after-startup), such as a rotation | The same fake agent |

These tests cover your code and its configuration, not your SPIRE deployment: see
[What these tests don't cover](#what-these-tests-dont-cover).

The Rust blocks are one test file. Copy them in this order into, for example,
`tests/identity.rs`, or only the sections you need: the last one also needs the two before it.
The items marked "Your service's code" are examples: import your own instead. CI runs the file as
shown, with these dependencies:

```toml
[dependencies]
# What your service uses. Only JWT-SVIDs need `jwt-verify-rust-crypto`.
spiffe = { version = "0.20", features = ["x509-source", "jwt-verify-rust-crypto"] }
spiffe-rustls = "0.12"

[dev-dependencies]
rustls = { version = "0.23", default-features = false, features = ["std"] }
# Test keys and certificates.
rcgen = "0.14"
# Only for JWT-SVIDs. With `jwt-verify-aws-lc-rs` in `spiffe`, use `aws_lc_rs` here.
jsonwebtoken = { version = "12", features = ["rust_crypto"] }
serde_json = "1"
# Only for the fake agent and the tests that use it.
axum = { version = "0.8", default-features = false, features = ["http2", "tokio"] }
prost = "0.14"
spiffe-rustls-tokio = "0.8"
tokio = { version = "1", features = ["io-util", "macros", "net", "rt", "sync", "time"] }
tokio-stream = { version = "0.1", features = ["sync"] }
tonic = "0.14"
tonic-prost = "0.14"
tower = { version = "0.5", features = ["util"] }
```

## An authorization rule

`PeerContext::new` builds the peer that an authorizer decides on, without a connection
or a real certificate:

```rust
use spiffe_rustls::{Authorizer, PeerContext, PeerRole};

/// Your service's code: accepts the workloads of `example.org` under `/api/`.
fn api_workloads() -> impl Authorizer {
    |peer: &spiffe::SpiffeId| {
        peer.trust_domain_name() == "example.org" && peer.path().starts_with("/api/")
    }
}

#[test]
fn accepts_only_the_api_workloads_of_example_org() {
    let accepts = |id: &str| {
        let id = spiffe::SpiffeId::new(id).unwrap();
        // Use a real certificate if your rule reads it.
        let leaf = rustls::pki_types::CertificateDer::from(&b"not a certificate"[..]);
        let peer = PeerContext::new(&id, &leaf, PeerRole::Client);
        api_workloads().authorize(&peer).is_ok()
    };

    assert!(accepts("spiffe://example.org/api/orders"));
    assert!(!accepts("spiffe://example.org/billing"));
    // The same path in another trust domain is another workload.
    assert!(!accepts("spiffe://other.example/api/orders"));
}
```

## JWT-SVID validation

`JwtSvid::parse_and_validate` takes the trust bundles from any `BundleSource`. Your service
passes its `JwtSource`; a test passes a `JwtBundleSet` with the public key of a test authority.

The code under test here is `authorize_caller` from the
[`spiffe` README](../spiffe/README.md#validate-a-token-you-receive):

```rust
use spiffe::{BundleSource, JwtBundle, JwtSvid, SpiffeId};
use std::error::Error;

/// Your service's code: accepts `token` only if it is valid for `audience` and its
/// SPIFFE ID is `allowed`.
fn authorize_caller(
    token: &str,
    audience: &str,
    allowed: &SpiffeId,
    bundles: &impl BundleSource<Item = JwtBundle>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    // Authenticate: check the signature, the audience and the validity times.
    let caller = JwtSvid::parse_and_validate(token, bundles, &[audience])?;

    // Authorize: a valid token can come from any trust domain in `bundles`.
    if caller.spiffe_id() != allowed {
        return Err(format!("{} is not allowed", caller.spiffe_id()).into());
    }
    Ok(())
}
```

The test signs its own tokens:

```rust
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{encode, get_current_timestamp, Algorithm, EncodingKey, Header};
use serde_json::json;
use spiffe::{JwtBundleSet, JwtSvidError, TrustDomain};

/// Test only: issues JWT-SVIDs for the trust domain `example.org`.
struct JwtAuthority(EncodingKey);

impl JwtAuthority {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        Self(EncodingKey::from_ec_der(&key.serialize_der()))
    }

    fn bundles(&self) -> JwtBundleSet {
        let mut key = Jwk::from_encoding_key(&self.0, Algorithm::ES256).unwrap();
        key.common.key_id = Some("test".to_owned());
        key.common.public_key_use = Some(PublicKeyUse::Other("jwt-svid".to_owned()));
        let jwks = json!({ "keys": [key] }).to_string();
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let bundle = JwtBundle::from_jwt_authorities(trust_domain, jwks.as_bytes()).unwrap();
        [bundle].into_iter().collect()
    }

    fn token(&self, spiffe_id: &str, audience: &str) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("test".to_owned());
        let expiry = get_current_timestamp() + 300;
        let claims = json!({ "sub": spiffe_id, "aud": [audience], "exp": expiry });
        encode(&header, &claims, &self.0).unwrap()
    }
}

#[test]
fn accepts_only_the_allowed_caller_and_audience() {
    let authority = JwtAuthority::new();
    let bundles = authority.bundles();
    let allowed = SpiffeId::new("spiffe://example.org/frontend").unwrap();
    let authorize = |spiffe_id, audience| {
        let token = authority.token(spiffe_id, audience);
        authorize_caller(&token, "reports", &allowed, &bundles)
    };

    authorize("spiffe://example.org/frontend", "reports").unwrap();

    // A token for another service.
    let error = authorize("spiffe://example.org/frontend", "billing").unwrap_err();
    let cause = error.downcast_ref();
    assert!(
        matches!(cause, Some(JwtSvidError::InvalidAudience { .. })),
        "{error}"
    );

    // A valid token of another workload.
    let error = authorize("spiffe://example.org/other", "reports").unwrap_err();
    let expected = "spiffe://example.org/other is not allowed";
    assert_eq!(error.to_string(), expected);
}
```

## A fake agent

`X509Source` gets its X.509-SVID and bundle from the Workload API. This module serves that API
on a loopback port, with certificates and keys that exist only for the test. Copy it as it is.

Don't use it outside tests: it gives a private key to any process that connects.

```rust
/// Test only: a fake SPIFFE agent.
mod fake_agent {
    use axum::{extract::Request, routing::post, Router};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use std::future::IntoFuture as _;
    use tokio::{net::TcpListener, sync::watch, task::JoinSet};
    use tokio_stream::wrappers::WatchStream;
    use tonic::{server::Grpc, Status};
    use tonic_prost::ProstCodec;

    // The Workload API messages, with only the fields that the fake sends.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct X509SvidResponse {
        #[prost(message, repeated, tag = "1")]
        svids: Vec<X509Svid>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct X509Svid {
        #[prost(string, tag = "1")]
        spiffe_id: String,
        #[prost(bytes = "vec", tag = "2")]
        x509_svid: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        x509_svid_key: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        bundle: Vec<u8>,
    }

    /// The certificate authority of a trust domain.
    pub struct Ca {
        certificate: Vec<u8>,
        issuer: Issuer<'static, KeyPair>,
    }

    impl Ca {
        pub fn new() -> Self {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let key = KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap().der().to_vec();
            let issuer = Issuer::new(params, key);
            Self {
                certificate,
                issuer,
            }
        }

        /// What an agent sends to the workload `spiffe_id`: a new X.509-SVID with its key,
        /// and this authority as the bundle.
        pub fn issue(&self, spiffe_id: &str) -> X509SvidResponse {
            let mut params = CertificateParams::default();
            params.subject_alt_names = vec![rcgen::SanType::URI(spiffe_id.try_into().unwrap())];
            params.is_ca = IsCa::ExplicitNoCa; // Not `NoCa`: see below.
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let key = KeyPair::generate().unwrap();
            let certificate = params.signed_by(&key, &self.issuer).unwrap();
            let svid = X509Svid {
                spiffe_id: spiffe_id.to_owned(),
                x509_svid: certificate.der().to_vec(),
                x509_svid_key: key.serialize_der(),
                bundle: self.certificate.clone(),
            };
            X509SvidResponse { svids: vec![svid] }
        }
    }

    /// Serves one workload. Keep it for as long as the test uses its source.
    pub struct FakeAgent {
        pub endpoint: String,
        response: watch::Sender<Result<X509SvidResponse, Status>>,
        _server: JoinSet<std::io::Result<()>>, // Dropping it closes the listener.
    }

    impl FakeAgent {
        pub async fn start(response: X509SvidResponse) -> Self {
            let (sender, receiver) = watch::channel(Ok(response));
            let fetch_x509_svid = move |request: Request| async move {
                let service = tower::service_fn(move |_: tonic::Request<()>| {
                    let responses = WatchStream::new(receiver.clone());
                    async { Ok::<_, Status>(tonic::Response::new(responses)) }
                });
                let mut grpc = Grpc::new(ProstCodec::default());
                grpc.server_streaming(service, request).await
            };
            let api =
                Router::new().route("/SpiffeWorkloadAPI/FetchX509SVID", post(fetch_x509_svid));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
            let mut server = JoinSet::new();
            server.spawn(axum::serve(listener, api).into_future());
            Self {
                endpoint,
                response: sender,
                _server: server,
            }
        }

        /// Sends `response` on the open streams, and first on new ones.
        pub fn send(&self, response: Result<X509SvidResponse, Status>) {
            let _previous = self.response.send_replace(response);
        }
    }
}
```

If you issue certificates another way and `build()` doesn't return, the source is rejecting them
and retrying. Set `initial_sync_timeout`: the error then has the reason in `last_error`. For
example, `IsCa::NoCa`, the default in `rcgen`, leaves out the basic constraints extension, and
an X.509-SVID has to
[say that it isn't a CA](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md#41-basic-constraints):

```text
InitialSyncTimeout { last_error: Some(Source(X509Svid(Certificate(MissingX509Extension(X509ExtensionId("2.5.29.19")))))) }
```

## An mTLS connection

The code under test is the TLS configuration of each side, and above all its authorizer:

```rust
use rustls::{ClientConfig, ServerConfig};
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, mtls_server};

/// Your service's code: a client that accepts only the server `/api`.
fn client_config(source: X509Source) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let server = authorizer::exact(["spiffe://example.org/api"])?;
    Ok(mtls_client(source, server).build()?)
}

/// Your service's code: a server that accepts only the client `/frontend`.
fn server_config(source: X509Source) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let client = authorizer::exact(["spiffe://example.org/frontend"])?;
    Ok(mtls_server(source, client).build()?)
}
```

The tests keep these configurations and change the SPIFFE ID that the agent gives to one side.
The rejected peer has a valid certificate from the same trust domain, so only the authorizer
can reject it:

```rust
use fake_agent::{Ca, FakeAgent};
use spiffe_rustls_tokio::{Error as TlsError, TlsAcceptor, TlsConnector};
use std::time::Duration;
use tokio::time::timeout;

const API: &str = "spiffe://example.org/api";
const FRONTEND: &str = "spiffe://example.org/frontend";
const OTHER: &str = "spiffe://example.org/other";
const LIMIT: Duration = Duration::from_secs(10);

async fn source(agent: &FakeAgent) -> X509Source {
    let builder = X509Source::builder().endpoint(&agent.endpoint);
    builder.initial_sync_timeout(LIMIT).build().await.unwrap()
}

/// One side's result of a handshake: the SPIFFE ID of the peer it accepted, or its error.
type Handshake = Result<spiffe::SpiffeId, TlsError>;

/// Connects a client and a server with these SPIFFE IDs, in memory. Returns the result of the
/// client and of the server.
async fn connect(client_id: &str, server_id: &str) -> (Handshake, Handshake) {
    let ca = Ca::new();
    let client_agent = FakeAgent::start(ca.issue(client_id)).await;
    let server_agent = FakeAgent::start(ca.issue(server_id)).await;
    let client = client_config(source(&client_agent).await).unwrap();
    let server = server_config(source(&server_agent).await).unwrap();

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let connect = async {
        // `spiffe-rustls` ignores the server name.
        let name = "localhost".try_into().unwrap();
        let (_, peer) = TlsConnector::new(client.into())
            .connect(name, client_io)
            .await?;
        peer.require_spiffe_id().cloned()
    };
    let accept = async {
        let (_, peer) = TlsAcceptor::new(server.into()).accept(server_io).await?;
        peer.require_spiffe_id().cloned()
    };
    timeout(LIMIT, async { tokio::join!(connect, accept) })
        .await
        .unwrap()
}

/// The SPIFFE ID that the authorizer rejected. Panics if the handshake failed for another reason.
fn unauthorized_id(error: TlsError) -> String {
    use rustls::{CertificateError::Other, Error::InvalidCertificate};
    let cause = match &error {
        TlsError::Rustls(InvalidCertificate(Other(cause))) => cause.0.downcast_ref(),
        _ => None,
    };
    match cause {
        Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id, .. }) => spiffe_id.to_string(),
        _ => panic!("not rejected by the authorizer: {error:?}"),
    }
}

#[tokio::test]
async fn client_and_server_accept_each_other() {
    let (client, server) = connect(FRONTEND, API).await;
    assert_eq!(client.unwrap().to_string(), API);
    assert_eq!(server.unwrap().to_string(), FRONTEND);
}

#[tokio::test]
async fn client_rejects_another_server() {
    let (client, _) = connect(FRONTEND, OTHER).await;
    assert_eq!(unauthorized_id(client.unwrap_err()), OTHER);
}

#[tokio::test]
async fn server_rejects_another_client() {
    let (_, server) = connect(OTHER, API).await;
    assert_eq!(unauthorized_id(server.unwrap_err()), OTHER);
}
```

Check a rejection on the side that decides. In TLS 1.3 the client finishes its handshake before
the server checks the client's certificate, so a rejected client gets its error only when it
reads.

To test a whole service, start it with `SPIFFE_ENDPOINT_SOCKET` set to the `endpoint` of a fake
agent. Give your test client a source from a second fake agent, with an SVID from the same `Ca`.

## Changes after startup

`FakeAgent::send` changes what the agent answers while the source runs: a new response is a
rotation, and `PERMISSION_DENIED` is how an agent withdraws an identity.

```rust
/// Waits until `condition` holds, checking it after each update of the source.
async fn wait_until(source: &X509Source, condition: impl Fn(&X509Source) -> bool) {
    let mut updates = source.updated();
    let wait = async {
        while !condition(source) {
            updates.changed().await.unwrap();
        }
    };
    timeout(LIMIT, wait)
        .await
        .expect("the source didn't get there in time");
}

#[tokio::test]
async fn follows_a_rotation_and_a_withdrawal() {
    let ca = Ca::new();
    let agent = FakeAgent::start(ca.issue(API)).await;
    let source = source(&agent).await;
    let first = source.svid().unwrap();

    // A rotation: another certificate for the same SPIFFE ID.
    agent.send(Ok(ca.issue(API)));
    wait_until(&source, |s| {
        s.svid().is_ok_and(|svid| svid.leaf() != first.leaf())
    })
    .await;

    // The workload loses its identity.
    agent.send(Err(tonic::Status::permission_denied("no identity issued")));
    wait_until(&source, |s| {
        matches!(s.svid(), Err(spiffe::X509SourceError::Withdrawn(_)))
    })
    .await;

    // It gets one again. The source reconnects by itself, after a short backoff.
    agent.send(Ok(ca.issue(API)));
    wait_until(&source, |s| s.svid().is_ok()).await;
}
```

After each `wait_until`, assert what your service does in that state, for example that its
readiness check fails while it has no identity. [Workload API startup](workload-api-startup.md)
lists what the source does for each error an agent can return.

## What these tests don't cover

- **SPIRE itself:** attestation, registration entries, the agent's configuration and access to
  its socket. The fake gives the identity you choose to whoever connects.
- **Real certificates:** the fake's certificates practically never expire and have no
  intermediates, and nothing rotates until the test says so.
- **The rest of the Workload API:** the fake serves only `FetchX509SVID`. `JwtSource` can't
  start with it, and fetching JWT-SVIDs isn't covered here.

Before you deploy, also test your service against SPIRE.
