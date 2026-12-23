# spiffe

[![spiffe on crates.io](https://img.shields.io/crates/v/spiffe.svg)](https://crates.io/crates/spiffe)
[![spiffe on docs.rs](https://docs.rs/spiffe/badge.svg)](https://docs.rs/spiffe)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Core [SPIFFE](https://spiffe.io) identity types, Workload API sources, and experimental Broker API bindings.

Upgrading from 0.19? See the [0.20 migration guide](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/migration-spiffe-0.20.md).

The crate fetches a workload's X.509-SVIDs, JWT-SVIDs and trust bundles from a SPIFFE
[Workload API](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md) endpoint,
such as a [SPIRE](https://github.com/spiffe/spire) agent, and keeps X.509-SVIDs and bundles
current as they rotate. It also has the types for SPIFFE IDs, trust domains, SVIDs (SPIFFE
Verifiable Identity Documents) and bundles, which work without the Workload API.

It does not do TLS. For mutual TLS (mTLS) with rustls use
[`spiffe-rustls`](https://crates.io/crates/spiffe-rustls), which builds on this crate's
`X509Source`. It does not fetch bundles from a federation bundle endpoint, and it has no
client for SPIRE's own APIs: the agent's Delegated Identity API is in
[`spire-api`](https://crates.io/crates/spire-api).

## Installation

The crate has no default features. Enable what you use:

```toml
[dependencies]
# X.509-SVIDs and bundles, kept current (most services)
spiffe = { version = "0.20", features = ["x509-source"] }

# JWT-SVIDs, to send your own and validate the ones you receive. The other backend is
# `jwt-verify-aws-lc-rs`, which needs a C compiler; enable only one
# spiffe = { version = "0.20", features = ["jwt-source", "jwt-verify-rust-crypto"] }

# JWT-SVIDs, only to send your own
# spiffe = { version = "0.20", features = ["jwt-source"] }

# Only SpiffeId and TrustDomain
# spiffe = "0.20"

# The Workload API features need a Tokio runtime; the JWT-SVID example also uses `time`
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time"] }
```

See [Feature flags](#feature-flags) for the rest.

## Quick start

`X509Source` connects to the endpoint in `SPIFFE_ENDPOINT_SOCKET`, waits for the first SVID,
and then follows rotations in the background. Reads return the current material without
waiting.

```rust
use spiffe::{BundleSource, TrustDomain, X509Source};
use std::time::Duration;

// Bound startup if the Workload API is unavailable.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

let svid = source.svid()?;
println!("I am {}", svid.spiffe_id());

let trust_domain = TrustDomain::new("example.org")?;
let bundle = source
    .bundle_for_trust_domain(&trust_domain)?
    .ok_or("no bundle for example.org")?;
println!("{} X.509 authorities", bundle.authorities().len());

source.shutdown().await?;
```

Clones of a source share one background task, and `source.updated()` notifies when the
material changes. When the agent returns several SVIDs, the source uses the first one unless
you set `X509SourceBuilder::picker`, for example to select by the operator-defined hint. A
picker is a preference, not an authorization control.

For TLS, pass the source to `spiffe_rustls::mtls_client` or `mtls_server`.

## JWT-SVIDs

`JwtSource` (feature `jwt-source`) keeps the JWT bundles current and fetches JWT-SVIDs on
demand:

```rust
use spiffe::JwtSource;
use std::time::Duration;
use tokio::time::timeout;

// Bound startup if the Workload API is unavailable.
let source = JwtSource::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// A fetch has no timeout of its own.
let fetch = source.fetch_jwt_svid(&["https://api.example.org"]);
let svid = timeout(Duration::from_secs(10), fetch).await??;
let bearer_token: &str = svid.token();
```

A ready `JwtSource` has bundles; it does not mean the workload can be issued a JWT-SVID, so a
service that sends JWT-SVIDs should fetch one at startup. Fetched tokens are parsed, not
verified: the agent that issued them is trusted.

### Validate a token you receive

Enable `jwt-source` and one `jwt-verify-*` backend. Validation shows which SPIFFE ID a token was
issued to, not that this ID may call you, so check both:

```rust
// Cargo features: "jwt-source", "jwt-verify-rust-crypto"
use spiffe::{BundleSource, JwtBundle, JwtSvid, SpiffeId};
use std::error::Error;

/// Accepts `token` only if it is valid for `audience` and its SPIFFE ID is `allowed`.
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

`bundles` is the `JwtSource` above, `audience` is your service's own, and `allowed` is an ID such
as `SpiffeId::new("spiffe://example.org/frontend")?`. Accept tokens only over TLS: whoever holds
one can use it until it expires.

`parse_and_validate` checks the signature, `exp`, `nbf` if present, and that `aud` contains one
of the expected audiences, with no clock-skew leeway. Its
[documentation](https://docs.rs/spiffe/latest/spiffe/struct.JwtSvid.html#method.parse_and_validate)
has the full rules. The other ways to handle a token are:

| Function | Who checks the signature | Feature |
| --- | --- | --- |
| `WorkloadApiClient::validate_jwt_token` | The agent. The client checks the audience, the validity times and the subject | `workload-api-jwt` |
| `JwtSvid::parse_and_validate_with_verifier` | Your own `JwtSignatureVerifier`. [Experimental](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/STABILITY.md#experimental-features) | `jwt-verify` |
| `JwtSvid::parse_insecure` | Nobody: it only parses | `jwt` |

The [`svid::jwt` documentation](https://docs.rs/spiffe/latest/spiffe/svid/jwt/index.html#verification-modes)
compares them, and lists the supported algorithms and the required header fields and claims.

## Workload API client

`WorkloadApiClient` (features `workload-api`, `workload-api-x509` or `workload-api-jwt`) makes
single requests and opens streams, without caching, reconnecting or timeouts:

```rust
use futures_util::StreamExt;
use spiffe::WorkloadApiClient;
use std::time::Duration;
use tokio::time::timeout;

// An example limit for connecting and for each request.
const LIMIT: Duration = Duration::from_secs(10);

// Or `connect_to("unix:/tmp/spire-agent/public/api.sock")`.
let client = timeout(LIMIT, WorkloadApiClient::connect_env()).await??;

let context = timeout(LIMIT, client.fetch_x509_context()).await??;
println!("{} SVIDs", context.svids().len());

let mut updates = timeout(LIMIT, client.stream_x509_contexts()).await??;
// No timeout here: the stream is silent for as long as nothing changes.
while let Some(update) = updates.next().await {
    let context = update?;
    // New SVIDs or bundles.
}
// The agent closed the stream, and the client doesn't reconnect.
```

The stream example needs
`futures-util = { version = "0.3", default-features = false, features = ["std"] }`.
The [`WorkloadApiClient` documentation](https://docs.rs/spiffe/latest/spiffe/struct.WorkloadApiClient.html)
has the JWT calls. Every JWT-SVID fetch, here and in `JwtSource`, rejects a response in which a
token's `aud` holds a value you did not request.

## Verifying an X.509-SVID chain

With `x509-verify`, `svid::x509::verify_chain` authenticates a certificate chain that a peer
presented, for use in your own TLS verifier or another TLS stack. It checks the leaf against
the X.509-SVID profile and validates the path, with `rustls-webpki`, against the bundle of the
leaf's trust domain only. The feature adds no crypto backend; you pass the signature
algorithms.

```rust
use spiffe::svid::x509::{verify_chain, X509KeyPurpose, X509VerifyOptions};
use spiffe::SpiffeId;

// `peer_chain`: the presented certificates as DER, leaf first.
// `provider`: the rustls `CryptoProvider` your TLS configuration uses.
let options = X509VerifyOptions::new(provider.signature_verification_algorithms.all)
    .key_purpose(X509KeyPurpose::ClientAuth);
let peer = verify_chain(&peer_chain, &source, &options)?;

// Authorize: a valid chain can come from any trust domain in `source`.
if peer.spiffe_id() != &SpiffeId::new("spiffe://example.org/frontend")? {
    return Err("unexpected SPIFFE ID".into());
}
```

`verify_chain` does not authorize the peer, check revocation, match DNS names, or prove that
the peer holds the private key; in TLS the handshake does the last. With rustls, use the
`spiffe-rustls` verifiers instead, which also apply an authorizer and follow the source's
updates.

## Startup, failures and shutdown

`build()` returns once the source has its first material. Until then it retries with backoff,
for example while the agent is unreachable or the workload isn't registered yet, and without
limit unless you set `initial_sync_timeout`. On timeout, `InitialSyncTimeout` carries the last
failure. A missing or invalid `SPIFFE_ENDPOINT_SOCKET`, and an agent that answers
`INVALID_ARGUMENT` or `UNIMPLEMENTED`, fail at once. See
[Workload API startup](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/workload-api-startup.md), which also covers Kubernetes.

After startup, failures don't end the source. What it holds changes as follows:

| Event | `X509Source` and `JwtSource` |
| --- | --- |
| Agent unreachable, or the stream ends | Keep the material and reconnect with backoff |
| Malformed or over-limit response | Keep the material; `state().last_rejection()` reports the rejection |
| `PermissionDenied`, including SPIRE's "no identity issued" | Withdraw the material until the next valid response; reads fail meanwhile |
| An empty SVID bundle, certificate or key, or an empty JWT bundle map or value | Reject the response and remove the affected material. If the target is ambiguous, this can remove all held SVIDs or bundles |
| `shutdown()`, or the last clone is dropped | Stop; reads fail from then on |

The documentation of
[`X509Source`](https://docs.rs/spiffe/latest/spiffe/struct.X509Source.html#updates-rejections-and-withdrawal)
and [`JwtSource`](https://docs.rs/spiffe/latest/spiffe/struct.JwtSource.html#updates-rejections-and-withdrawal)
has the details, including what each empty value drops. `source.is_healthy()` says whether the
source currently has usable material, and [Observability](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/observability.md) says what to
log, count and alert on.

`shutdown()` waits for the background task to finish. If that takes longer than the builder's
`shutdown_timeout` (30 seconds by default), it requests an abort and returns `ShutdownTimeout`
once the task has finished. Connections and credentials you already hold are not affected.

[Testing without SPIRE](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/testing-without-spire.md) shows how to test your code without an
agent.

## Troubleshooting

`build()` or `new()` does not return. The source is retrying. The usual causes are a wrong
socket path, an agent that isn't running, and a workload with no matching registration entry,
which SPIRE reports as `PermissionDenied` with "no identity issued". Set
`initial_sync_timeout` and read `last_error` on `InitialSyncTimeout`, or enable `logging` or
`tracing` to see the failures.

`MissingEndpointSocket`. `SPIFFE_ENDPOINT_SOCKET` is not set. There is no default socket path.

`build()` panics. There is no current Tokio runtime, or it has no time driver; see
[Runtime requirements](#runtime-requirements).

## Runtime requirements

`X509Source` and `JwtSource` need Tokio with the I/O and time drivers enabled
(`#[tokio::main]` and `Builder::enable_all()` do). `build()` spawns the background task onto the
current runtime, so build the source on the runtime that will serve the workload. That runtime
must outlive the source and keep being polled; otherwise the source goes stale or closes, as the
[`X509Source` documentation](https://docs.rs/spiffe/latest/spiffe/struct.X509Source.html#runtime)
describes.

Write endpoints as `unix:/tmp/spire-agent/public/api.sock` or `tcp://127.0.0.1:8081`;
[`Endpoint::parse`](https://docs.rs/spiffe/latest/spiffe/transport/endpoint/enum.Endpoint.html#method.parse)
has the full syntax. Prefer a Unix socket: TCP has no TLS, so use it only where the network
authenticates the workload to the endpoint and no one else can observe the traffic
([security model](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/security-model.md#assumptions-and-non-goals)).

## Feature flags

No feature is on by default. [Installation](#installation) shows the usual choices, and the
[crate documentation](https://docs.rs/spiffe/latest/spiffe/#feature-flags) lists every feature.
`broker-api`, `broker-api-server` and `jwt-verify` are
[experimental](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/STABILITY.md#experimental-features).

Enable only one `jwt-verify-*` backend. When at least one is enabled, `parse_and_validate` returns
[`JwtSvidError::AmbiguousCryptoProvider`](https://docs.rs/spiffe/latest/spiffe/enum.JwtSvidError.html#variant.AmbiguousCryptoProvider)
for every token if both crypto backends of `jsonwebtoken` are compiled in, by these features or by
another crate, and no `jsonwebtoken` process default is installed. A library should leave the
choice to the application.

## Security

- Treat a token from a peer as untrusted until `validate_jwt_token`, `parse_and_validate` or
  `parse_and_validate_with_verifier` has accepted it.
- Authentication is not authorization. `verify_chain`, `parse_and_validate` and a source's
  bundles establish which SPIFFE ID a peer has, across every trust domain the source holds
  bundles for. Your code decides which IDs to accept.
- `Display` and `Debug` of errors, and log lines, leave out status messages sent by the agent.
  `Debug` for SVIDs shows the length of private keys and tokens, not their content.

[Security model](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/docs/security-model.md) describes what the crate checks. Report
vulnerabilities as described in [SECURITY.md](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/SECURITY.md).

## Stability

`spiffe` follows SemVer as Cargo applies it, so `0.20.x` releases are compatible. A compatible
release can start to reject input only to fix a vulnerability or because the SPIFFE
specifications forbid that input. The MSRV is Rust 1.88. The
[stability and versioning policy](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-0.20.1/STABILITY.md) has the release schedule and the rules for
deprecations and experimental features.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
