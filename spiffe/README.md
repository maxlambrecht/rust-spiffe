# spiffe

[![spiffe on crates.io](https://img.shields.io/crates/v/spiffe.svg)](https://crates.io/crates/spiffe)
[![spiffe on docs.rs](https://docs.rs/spiffe/badge.svg)](https://docs.rs/spiffe)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Core [SPIFFE](https://spiffe.io) identity types, Workload API sources, and experimental Broker API bindings.

Upgrading from 0.19? See the [0.20 migration guide](../docs/migration-spiffe-0.20.md).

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

[Feature flags](#feature-flags) lists the rest.

## Quick start

`X509Source` connects to the endpoint in `SPIFFE_ENDPOINT_SOCKET`, waits for the first SVID,
and then follows rotations in the background. Reads return the current material without
waiting.

```rust
use spiffe::{BundleSource, TrustDomain, X509Source};
use std::time::Duration;

// `X509Source::new()` waits for the agent with no timeout, as go-spiffe's
// `workloadapi.NewX509Source` does. This fails after 30 seconds instead.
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

Clones of a source share one background task. `source.updated()` notifies when the material
changes; a receiver sees the latest update sequence number, so a slow one can skip
intermediate updates. When the agent returns several SVIDs, the source uses the first one
unless you set `X509SourceBuilder::picker`, for example to select by the operator-defined hint.
A picker only chooses among the SVIDs the agent authorized for the workload; it isn't an
authorization control.

To use the source for TLS, pass it to `spiffe_rustls::mtls_client` or `mtls_server`.

## JWT-SVIDs

`JwtSource` (feature `jwt-source`) keeps the JWT bundles current and fetches JWT-SVIDs on
demand:

```rust
use spiffe::JwtSource;
use std::time::Duration;
use tokio::time::timeout;

// `JwtSource::new()` waits for the agent with no timeout. This fails after 30
// seconds instead.
let source = JwtSource::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Each fetch is a request to the agent, with no timeout of its own.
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

`parse_and_validate` is one of four ways to handle a token, and three of them authenticate it:

| | Function | Checks the signature | Needs |
| --- | --- | --- | --- |
| Validate with the agent | `WorkloadApiClient::validate_jwt_token` | The agent does. The client also checks `aud`, `exp`, `nbf` and that the agent's answer names the token's subject | `workload-api-jwt` |
| Validate locally | `JwtSvid::parse_and_validate` | Yes, against a JWT bundle source, with the built-in backend | a `jwt-verify-*` feature |
| Validate locally with your own crypto | `JwtSvid::parse_and_validate_with_verifier` | Yes, against a JWT bundle source, with your `JwtSignatureVerifier`. Experimental, see [STABILITY.md](../STABILITY.md#experimental-features) | `jwt-verify` |
| Parse only | `JwtSvid::parse_insecure` | No | `jwt` |

Local validation checks the signature, `exp`, `nbf` if present, and that `aud` contains one of
the expected audiences, with no clock-skew leeway. It accepts RS256/384/512, PS256/384/512,
ES256 and ES384; ES512 parses but can't be verified. The `kid` header is required. The full
rules are in the
[`parse_and_validate` documentation](https://docs.rs/spiffe/latest/spiffe/struct.JwtSvid.html#method.parse_and_validate),
and the [`svid::jwt` module documentation](https://docs.rs/spiffe/latest/spiffe/svid/jwt/index.html#verification-modes)
compares the three ways.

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
The JWT calls are `fetch_jwt_svid`, `fetch_jwt_svid_for` (one SPIFFE ID),
`fetch_all_jwt_svids`, `fetch_all_jwt_svids_for`, `fetch_jwt_svid_by_hint`,
`fetch_jwt_bundles`, `stream_jwt_bundles` and `validate_jwt_token`. Every JWT-SVID fetch
rejects a response in which a token's `aud` holds a value you did not request. This is
stricter than go-spiffe, which accepts a token that shares one audience with the request.

## Verifying an X.509-SVID chain

With `x509-verify`, `svid::x509::verify_chain` authenticates a certificate chain a peer
presented, for use in your own TLS verifier or another TLS stack. It is the counterpart of
go-spiffe's `x509svid.ParseAndVerify`: it checks the leaf against the X.509-SVID profile, takes
only the bundle of the leaf's trust domain, and validates the path with `rustls-webpki`. The
feature adds no crypto backend; you pass the signature algorithms.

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

`build()` returns once the source has its first material. Until then it retries an unreachable
agent, `PermissionDenied` and a workload that isn't registered yet, with backoff and, unless
you set `initial_sync_timeout`, without limit. It returns at once for a missing or invalid
`SPIFFE_ENDPOINT_SOCKET` and for an agent that answers `INVALID_ARGUMENT` or `UNIMPLEMENTED`.
On timeout, `InitialSyncTimeout` carries the last failure. See
[Workload API startup](../docs/workload-api-startup.md), which also covers Kubernetes.

After startup, failures don't end the source. What it holds changes as follows:

| Event | `X509Source` and `JwtSource` |
| --- | --- |
| Agent unreachable, or the stream ends | Keep the material and reconnect with backoff |
| Malformed or over-limit response | Keep the material; `state().last_rejection()` reports the rejection |
| `PermissionDenied`, including SPIRE's "no identity issued" | Withdraw the material until the next valid response; reads fail meanwhile |
| An X.509-SVID with an empty bundle | `X509Source` drops the bundles of the trust domains of that SVID's leaf certificate and of its `spiffe_id`, and, if the leaf is not one X.509-SVID parsing accepts, those of every held SVID's trust domain. Other bundles and the SVIDs stay |
| An X.509-SVID with an empty certificate or key | `X509Source` drops the held SVIDs with the SPIFFE ID of that SVID's leaf certificate or of its `spiffe_id`, or every held SVID if neither can be read. The bundles and other SVIDs stay; without a picker, `svid()` fails if the selected SVID was dropped |
| An empty JWT bundle map, or an empty value in it | `JwtSource` drops its bundles, or that trust domain's bundle |
| `shutdown()`, or the last clone is dropped | Stop; reads fail from then on |

The empty-value rows remove trust or identity because the Workload API forbids keeping previous values
after an empty one. `source.is_healthy()` says whether the source currently has usable
material. The rustdoc of [`X509Source`](https://docs.rs/spiffe/latest/spiffe/struct.X509Source.html)
and [`JwtSource`](https://docs.rs/spiffe/latest/spiffe/struct.JwtSource.html) has the details,
and [Observability](../docs/observability.md) says what to log, count and alert on.
[Testing without SPIRE](../docs/testing-without-spire.md) shows how to test your code without an
agent.

`shutdown()` waits for the background task up to the builder's `shutdown_timeout` (30 seconds
by default). If the task is still running then, it requests an abort, keeps waiting until the
task has finished, and returns `ShutdownTimeout`. Connections and credentials you already hold
are not affected.

## Runtime requirements

`X509Source` and `JwtSource` need Tokio with the I/O and time drivers enabled
(`#[tokio::main]` and `Builder::enable_all()` do). With `Builder::enable_io()` alone,
`build()` panics in the caller, before contacting the Workload API, because the background
task couldn't sleep between reconnects. `build()` spawns that task onto the runtime that is
current at that moment. The runtime must outlive the source and keep being polled: a
current-thread runtime that nothing drives leaves the source stale, and `is_healthy()` can
stay `true` while the last material keeps being served. If the runtime is dropped, the task
stops and the source fails closed: getters return `Closed` and `is_healthy()` is `false`.
Build the source on the runtime that will serve the workload.

Write endpoints as `unix:/tmp/spire-agent/public/api.sock` or `tcp://127.0.0.1:8081`. The path
is percent-decoded once, so write a literal `%` as `%25`.

Prefer a Unix socket. The TCP transport has no TLS, so private keys and JWT-SVIDs travel in
cleartext and the workload trusts whatever answers at that address. Use TCP only where the
network authenticates the workload to the endpoint (loopback in a network namespace no other
workload shares, or equivalent controls), as the [Workload Endpoint specification](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_Endpoint.md#3-transport)
requires, and no one else can observe the traffic (for example, loopback).

## Feature flags

No feature is on by default. Each row includes the features it names.

| Feature | Enables |
| --- | --- |
| `x509-source` | `X509Source`. Includes `workload-api-x509` |
| `jwt-source` | `JwtSource`. Includes `workload-api-jwt` |
| `workload-api` | `WorkloadApiClient` with X.509 and JWT calls: `workload-api-x509` plus `workload-api-jwt` |
| `workload-api-x509`, `workload-api-jwt` | `WorkloadApiClient` with one of the two. Each includes `workload-api-core` and `x509` or `jwt` |
| `x509` | `X509Svid`, `X509Bundle` and DER parsing. No async runtime |
| `jwt` | `JwtSvid`, `JwtBundle` and token parsing, without signature verification |
| `x509-verify` | `svid::x509::verify_chain`. Includes `x509`; adds `rustls-webpki` with no crypto backend |
| `jwt-verify` | `JwtSvid::parse_and_validate_with_verifier` with a caller-supplied `JwtSignatureVerifier`; no signature backend compiled in. Includes `jwt` |
| `jwt-verify-rust-crypto` | `JwtSvid::parse_and_validate` with the RustCrypto backend. Includes `jwt-verify` |
| `jwt-verify-aws-lc-rs` | The same with `aws-lc-rs`, which needs a C compiler |
| `logging` | Diagnostics through [`log`](https://crates.io/crates/log) |
| `tracing` | Diagnostics through [`tracing`](https://crates.io/crates/tracing). Includes `logging`; with both, events go through `tracing` only |
| `transport`, `transport-grpc` | Endpoint parsing alone; gRPC transport errors |
| `workload-api-core` | The shared base of `workload-api-x509` and `workload-api-jwt`: `transport-grpc` plus the runtime and protobuf dependencies. Adds no public items of its own |
| `broker-api`, `broker-api-server` | Experimental [SPIFFE Broker API](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Broker_API.md) client and server bindings |

Enable at most one `jwt-verify-*` backend for `parse_and_validate`: with both compiled in,
whether directly or through another crate, and no `jsonwebtoken` process default installed,
it returns `JwtSvidError::AmbiguousCryptoProvider` for every token. When a second backend is already in the build, verify through
`parse_and_validate_with_verifier` with a caller-supplied `JwtSignatureVerifier` instead.
A library should leave the choice to the application. `jsonwebtoken`, which the backends
use, is an internal dependency; find the crate enabling the other backend with
`cargo tree -e features -i jsonwebtoken`.

`broker-api` is experimental: it does not break in compatible releases, but it may change in
any scheduled breaking release without a deprecation period. See the
[stability and versioning policy](../STABILITY.md#experimental-features). The generated client has no
plaintext `connect`: the Broker Endpoint requires mutual TLS, and the caller builds the channel
and checks the provider's SPIFFE ID. The generated server checks neither the security header
nor the caller's SPIFFE ID; the provider must.

## Troubleshooting

`build()` or `new()` does not return. The source is retrying. The usual causes are a wrong
socket path, an agent that isn't running, and a workload with no matching registration entry,
which SPIRE reports as `PermissionDenied` with "no identity issued". Set
`initial_sync_timeout` and read `last_error` on `InitialSyncTimeout`, or enable `logging` or
`tracing`: the source logs the first three failures in a row at `warn`, the rest at `debug`,
with another `warn` every five minutes while they continue.

`MissingEndpointSocket`. `SPIFFE_ENDPOINT_SOCKET` is not set. There is no default socket path.

## Security

- Treat a token from a peer as untrusted until `validate_jwt_token` or `parse_and_validate`
  has accepted it. `parse_insecure` and the fetch calls verify nothing.
- Authentication is not authorization. `verify_chain`, `parse_and_validate` and a source's
  bundles establish which SPIFFE ID a peer has, across every trust domain the source holds
  bundles for. Your code decides which IDs to accept.
- `Display` and `Debug` of errors, and log lines, leave out status messages sent by the agent.
  `Debug` for SVIDs shows the length of private keys and tokens, not their content.

[Security model](../docs/security-model.md) describes what the crate checks. Report
vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Stability

`spiffe` follows SemVer as Cargo applies it: `0.20.x` releases are compatible, and
breaking changes come in a new `0.y.0` on a published schedule, at most one every six
months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. Experimental features such as
`broker-api` may change in any scheduled breaking release without a deprecation period.
The MSRV is Rust 1.88. See the [stability and versioning policy](../STABILITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
