# spiffe

[![Crates.io](https://img.shields.io/crates/v/spiffe.svg)](https://crates.io/crates/spiffe)
[![Docs.rs](https://docs.rs/spiffe/badge.svg)](https://docs.rs/spiffe/)
[![Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Core SPIFFE identity types and Workload API sources.

> **Upgrading from 0.19?** Read the [0.20 migration guide](../docs/migration-spiffe-0.20.md).

This crate provides SPIFFE identity primitives (`SpiffeId`, `TrustDomain`) and clients for the
SPIFFE Workload API (`X509Source`, `JwtSource`, `WorkloadApiClient`). It handles X.509 and JWT
SVIDs, trust bundles, and streaming updates. All cryptography and TLS integration are intentionally delegated to other crates.

---

## Installation

Add `spiffe` to your `Cargo.toml`. All features are opt-in:

```toml
[dependencies]
# Minimal: only SPIFFE primitives 
spiffe = "0.19"

# OR X.509 workloads (recommended)
# spiffe = { version = "0.19", features = ["x509-source"] }

# OR JWT workloads (recommended)
# spiffe = { version = "0.19", features = ["jwt-source"] }

# OR Direct Workload API usage
# spiffe = { version = "0.19", features = ["workload-api"] }
```

---

## Quick start

### Create a Workload API client

Using an explicit socket path:

```rust
use spiffe::WorkloadApiClient;

let client = WorkloadApiClient::connect_to(
    "unix:/tmp/spire-agent/public/api.sock",
).await?;
```

Or via the `SPIFFE_ENDPOINT_SOCKET` environment variable:

```rust
use spiffe::WorkloadApiClient;

let client = WorkloadApiClient::connect_env().await?;
```

Successful RPC responses are checked for mandatory protocol fields before
returning material. SVID lists and standalone bundle maps must be nonempty,
and every SVID entry must include its required wire metadata and material.
SVID fetches parse every returned entry, including entries after the selected
default. Missing fields return `WorkloadApiError::MissingRequiredField` with
the protobuf field path; malformed material retains its parsing error.
Certificate and JWT payloads remain the source of the parsed identity; no new
wire/payload identity equality check is applied. Optional hints, CRLs, and
federation data may be absent. Complete updates still remove omitted federation
trust, and present empty authority bundles retain their existing behavior.

Bundle maps accept bare trust domain names and pathless SPIFFE IDs as keys.
They reject SPIFFE IDs with a path and keys that normalize to the same trust
domain before parsing bundle values. X.509 contexts also check federated keys
against local trust domains before parsing federated values, and reject
conflicting bundles attached to local SVIDs in the same domain. Multiple local
SVIDs may carry the same authorities in any order. Path-bearing keys and these
conflicts return `WorkloadApiError::InvalidResponseField`, and sources keep the
last accepted trust snapshot until a valid update arrives or permission is
withdrawn.

---

## X.509 identities

The Workload API client exposes low-level access to X.509 materials.

```rust
use spiffe::{TrustDomain, X509Context};

let context: X509Context = client.fetch_x509_context().await?;

let trust_domain = TrustDomain::new("example.org")?;
let bundle = context
    .bundle_set()
    .get(&trust_domain)
    .ok_or("missing bundle")?;
```

### Watch for updates

Streaming examples use `futures-util`; add
`futures-util = { version = "0.3", default-features = false, features = ["std"] }`
to your dependencies.

```rust
use futures_util::StreamExt;

let mut stream = client.stream_x509_contexts().await?;

while let Some(update) = stream.next().await {
    let context = update?;
    // react to updated SVIDs and bundles
}
```

### Verify a peer's X.509-SVID chain

With the `x509-verify` feature, `svid::x509::verify_chain` authenticates a
certificate chain a peer presented, for example in your own rustls verifier or
another TLS stack. It is the counterpart of go-spiffe's `x509svid.ParseAndVerify`. It
validates the leaf as an X509-SVID leaf (exactly one URI SAN, no CA or signing
usage, `digitalSignature` set), takes only the bundle of the leaf's trust
domain from a `BundleSource` such as `X509Source` or `X509BundleSet`, and
validates the path to that bundle with `rustls-webpki`. A bundle authority
anchors a path only while it is valid, a CA, and allowed to sign certificates,
and only for as many intermediates as its `pathLenConstraint` allows, as in
go-spiffe.

The feature adds no crypto backend: pass the signature algorithms, for example
from the rustls `CryptoProvider` your TLS configuration uses.

```rust
use spiffe::svid::x509::{verify_chain, X509KeyPurpose, X509VerifyOptions};

// `peer_chain`: the presented certificates, leaf first, as DER.
let options = X509VerifyOptions::new(provider.signature_verification_algorithms.all)
    .key_purpose(X509KeyPurpose::ClientAuth);
let peer = verify_chain(&peer_chain, &source, &options)?;

// Authorize the peer before trusting it: a federated bundle set
// authenticates IDs from other trust domains too.
if peer.spiffe_id().trust_domain().as_str() != "example.org" {
    return Err("unexpected trust domain".into());
}
```

`verify_chain` does not authorize the peer, check revocation, or match DNS names.
With `rustls`, `spiffe-rustls` provides complete verifiers that also apply an
authorizer and follow source updates.

---

## `X509Source` (recommended)

`X509Source` is a higher-level abstraction built on top of the Workload API.

It maintains a locally cached, automatically refreshed view of X.509 SVIDs and bundles,
handling reconnections and rotations transparently.

```rust
use spiffe::{BundleSource, TrustDomain, X509Source};
use std::time::Duration;

// `X509Source::new()` waits until the agent delivers an SVID, with no timeout, as
// go-spiffe does. Bound the wait so a missing agent or registration fails instead:
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Snapshot of current materials
let context = source.x509_context()?;

// Selected SVID (default or picker)
let svid = source.svid()?;

// Bundle for a trust domain
let trust_domain = TrustDomain::new("example.org")?;
let bundle = source
    .bundle_for_trust_domain(&trust_domain)?
    .ok_or("missing bundle")?;
```

A valid complete response replaces the trust view even if the configured picker
cannot select an SVID or the selected SVID is expired. Identity acquisition then
returns `NoSuitableSvid`; it never falls back to an old or default identity.
`source.state()` obtains one immutable revision containing the matching identity
and context, its withdrawal reason, and terminal status. Reacquire the state for
current authorization.

`PermissionDenied` and `NoIdentityIssued` on the monitored material RPC withdraw
its cached material until a valid complete response reauthorizes it. A
byte-identical recovery response notifies consumers. EOF, `Unavailable`, reconnect,
and rejected malformed/over-limit updates retain previously accepted permission.
Shutdown is terminal and distinct from withdrawal. Already acquired `Arc`
credentials remain owned by their callers.

Malformed and over-limit updates are rejected and keep the last accepted material.
A response whose SVID has an empty `bundle`, which the client reports as
`MissingRequiredField`, is also rejected, but `X509Source` replaces with an empty one
the held bundle of the trust domain of that SVID's leaf certificate and that of the
trust domain its `spiffe_id` names, whether a held SVID is in that trust domain or it
is only federated: the Workload API says to discard a response with an empty mandatory
field and forbids keeping previous values after an empty one. If the leaf is not
valid, the bundles of all held SVIDs' trust domains are emptied too. This is the one rejection that removes trust. The rest of
the response is not applied: the source keeps its SVIDs, and every other bundle keeps
its last accepted value even if the response's `federated_bundles` omits it. go-spiffe
instead installs the whole response as a successful update with no error or
diagnostic, so its bundle set becomes the response's. Peers of the emptied trust domains
then fail validation (`spiffe-rustls` rejects them with `NoBundle` and keeps presenting
the SVID), with a new revision and notification, until a valid complete response
arrives; `is_healthy()` returns `false` when that is the selected SVID's trust domain.
SPIRE fills the field from the local bundle's X.509 authorities, which are never empty
in normal operation. As with `JwtSource`, `source.state().last_rejection()` and
`consecutive_rejections()` report rejected responses until the next accepted one.

For most X.509-based workloads, `X509Source` provides a higher-level API.

---

## `JwtSource` (recommended)

`JwtSource` is a higher-level abstraction built on top of the Workload API for JWT workloads.

It maintains a locally cached, automatically refreshed view of JWT bundles,
handling reconnections and rotations transparently. JWT SVIDs are fetched on-demand
with specific audiences.
Permission denial on its bundle stream withdraws JWT bundles with the same
recovery contract. An independently denied JWT issuance request does not withdraw
bundles or X.509 material, and issuance success cannot restore withdrawn bundles.

Malformed and over-limit bundle updates are rejected and keep the last accepted
bundles. A response with an empty `bundles` map, which the client reports as
`MissingRequiredField`, is also rejected, but `JwtSource` drops its held bundles:
the Workload API says to discard a response with an empty mandatory field and
forbids keeping previous values after an empty one. A zero-length value in the map
is rejected the same way and drops the held bundle of its trust domain; the rest
of that response is not applied, so the other bundles stay. This is the one rejection
that removes trust. go-spiffe ends in the same state, but installs the empty set
as a successful update with no error or diagnostic; this crate also records
`MissingRequiredField` as the rejection. Validation against the source then fails
closed and `is_healthy()` returns `false` until a valid complete response arrives. SPIRE always includes the
local trust domain's bundle, so it does not send an empty map. As with `X509Source`,
`source.state().last_rejection()` and `consecutive_rejections()` report rejected
responses until the next accepted one.

A ready `JwtSource` holds JWT bundles; it does not imply that the workload can be
issued a JWT-SVID. For example, a SPIRE agent with `allow_unauthenticated_verifiers`
enabled serves bundles to unregistered workloads, whose `fetch_jwt_svid` then fails.
Applications that issue JWT-SVIDs should fetch one at startup.


```rust
use spiffe::{BundleSource, TrustDomain, JwtSource};
use std::time::Duration;

// `JwtSource::new()` waits until the agent delivers JWT bundles, with no timeout, as
// go-spiffe does. Bound the wait so a missing agent fails instead:
let source = JwtSource::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Fetch JWT SVID for specific audiences
let jwt_svid = source.fetch_jwt_svid(&["service-a", "service-b"]).await?;

// Fetch JWT SVID for a specific SPIFFE ID
let spiffe_id = "spiffe://example.org/my-service".parse()?;
let jwt_svid = source.fetch_jwt_svid_for(&["audience"], &spiffe_id).await?;

// Bundle for a trust domain
let trust_domain = TrustDomain::new("example.org")?;
let bundle = source
    .bundle_for_trust_domain(&trust_domain)?
    .ok_or("missing bundle")?;
```

For most JWT-based workloads, `JwtSource` provides a higher-level API.

---

## SVID hints

When multiple SVIDs are returned by the Workload API, SPIRE may attach an
**operator-defined hint** (for example, `internal` or `external`) to guide selection.

Hints are **not part of the cryptographic identity**. They are metadata
returned by the Workload API and are exposed by this crate for convenience.

* X.509 hints are attached to `X509Svid`
* JWT hints are attached to `JwtSvid`

Higher-level abstractions like `X509Source` preserve hints and allow custom
selection logic via `SvidPicker`.

---

## JWT identities

### Using `JwtSource` (recommended)

For most JWT workloads, use `JwtSource` which provides automatic bundle caching and on-demand SVID fetching:

```rust
use spiffe::JwtSource;
use std::time::Duration;

// Fails after 30 seconds if no JWT bundles arrive; `JwtSource::new()` would wait.
let source = JwtSource::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Fetch JWT SVID
let jwt_svid = source.fetch_jwt_svid(&["audience1", "audience2"]).await?;
```

See the [`JwtSource`](#jwtsource-recommended) section above for more details.

### Direct Workload API access

For direct access without caching, use the Workload API client. Its JWT-SVID
fetches take the same arguments as `JwtSource`'s:

```rust
use spiffe::{SpiffeId, WorkloadApiClient};

let client = WorkloadApiClient::connect_env().await?;

// The default identity
let jwt = client.fetch_jwt_svid(&["audience1", "audience2"]).await?;

// A specific SPIFFE ID
let spiffe_id = SpiffeId::try_from("spiffe://example.org/my-service")?;
let jwt = client
    .fetch_jwt_svid_for(&["audience1", "audience2"], &spiffe_id)
    .await?;

// The bearer token to send
let token: &str = jwt.token();
```

| Wanted | `WorkloadApiClient` | `JwtSource` |
| --- | --- | --- |
| The default identity | `fetch_jwt_svid(audience)` | `fetch_jwt_svid(audience)` |
| One SPIFFE ID | `fetch_jwt_svid_for(audience, &id)` | `fetch_jwt_svid_for(audience, &id)` |
| Every identity | `fetch_all_jwt_svids(audience)` | — |
| Every SVID for one SPIFFE ID | `fetch_all_jwt_svids_for(audience, &id)` | — |
| The SVID with a hint | `fetch_jwt_svid_by_hint(audience, hint)` | — |

Without a SPIFFE ID, the request asks the agent for JWT-SVIDs for all authorized
identities, and `fetch_jwt_svid` returns the first parsed entry in the agent's
response order. That order can change between requests independently of the
workload's X.509 default identity. `fetch_all_jwt_svids` returns the full parsed
list in the same order, and `fetch_jwt_svid_by_hint` returns the first parsed
entry with the requested hint.
Every fetch rejects the response if any token's `aud` holds a value that was
not requested. A token for a subset of the requested audiences is accepted. This
is stricter than go-spiffe, which accepts a token that shares any one audience
with the request. The `_for` fetches also reject the response if any token's
subject differs from the requested ID. An empty audience list, an empty value in
it, or more than `MAX_JWT_AUDIENCE_COUNT` (32) values is rejected before the
request is sent.

The fetches parse the JWT without verifying its signature; use `JwtSvid::token`
for the bearer token to send. To authenticate a JWT received from a peer, use
`validate_jwt_token` or offline verification as described below.

### Fetch and watch JWT bundles

```rust
use futures_util::StreamExt;
use spiffe::TrustDomain;
use spiffe::WorkloadApiClient;

let client = WorkloadApiClient::connect_env().await?;

let bundles = client.fetch_jwt_bundles().await?;
let trust_domain = TrustDomain::try_from("example.org")?;
let bundle = bundles.get(&trust_domain);

let mut stream = client.stream_jwt_bundles().await?;
while let Some(update) = stream.next().await {
    let bundles = update?;
    // react to updated JWT authorities
}
```

---

## JWT verification modes

| Input or operation | Parse-only APIs | Agent validation | Offline verification |
| --- | --- | --- | --- |
| Entry point | `JwtSvid::parse_insecure`, `JwtSvid::from_workload_api_token`, typed fetch | `WorkloadApiClient::validate_jwt_token` | `JwtSvid::parse_and_validate` |
| Authentication | Structural parsing only | Workload API endpoint verifies the signature; the client parses the submitted token and checks its audience, validity times and subject | Local signature, expected audience, and validity checks against trusted JWT bundles |
| `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` | Parsed | Parsed after agent acceptance | Supported by both backend features |
| `ES512` | Parsed | Parsed after agent acceptance | Rejected by both backend features |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and all other algorithm names | Rejected | Rejected by the local parser | Rejected |
| `kid` | Required string | Required by the local parser | Required and used for key lookup |
| `exp` | Required integer Unix seconds in the parser's supported date range | Same requirement for the submitted token | Same representation, with expiration enforced |

The current JWT-SVID profile lists ES512 and the ML-DSA algorithms and makes
`kid` optional. JWT NumericDate permits fractional seconds. The table describes
the client-side limits, so an agent can accept a token that the client then
rejects. [JWT-SVID §§2–3](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#2-jose-header) · [RFC 7519 §2](https://www.rfc-editor.org/rfc/rfc7519.html#section-2)

### 1. Parse a token from a trusted source

Use `JwtSvid::from_workload_api_token` to inspect a token obtained from a trusted
Workload API endpoint.

```rust
use spiffe::JwtSvid;

let svid = JwtSvid::from_workload_api_token(token_str)?;
```

Requires the `jwt` feature; no JWT verification backend is required.

---

### 2. Validation via the Workload API (recommended when available)

The Workload API exposes a validation RPC.
`WorkloadApiClient::validate_jwt_token` delegates signature verification to the
SPIRE agent, checks the agent's answer, and returns a parsed `JwtSvid`.

```rust
use spiffe::WorkloadApiClient;

let client = WorkloadApiClient::connect_env().await?;

let svid = client
    .validate_jwt_token("my-audience", jwt_token)
    .await?;
```

Characteristics:

* Signature verification is performed **by the SPIRE agent**
* The audience, expiry and subject are also checked locally
* No local cryptography required
* **Does not require any JWT verification feature**
* Recommended whenever the Workload API is reachable

The client also checks the successful response's required wire identity and
claims structure. The SPIFFE `sub`, `aud`, and `exp` claims must be present;
`sub` must be a SPIFFE ID, `aud` a string or nonempty string array, and `exp`
a finite number. Absent fields return `MissingRequiredField`; malformed claim
values return `InvalidResponseField`, without including response values in the
error. Other claims may be omitted or empty.

The agent's acceptance is then checked against the supplied token, which is
parsed without verifying its signature, as go-spiffe's `ValidateJWTSVID` does:

* its `aud` must contain the requested audience (exact, case-sensitive; other
  values are allowed), or the method returns `JwtSvidError::InvalidAudience`;
* its `exp` must be after the current time, or the method returns
  `JwtSvidError::Expired`;
* a present `nbf` must be at or before the current time, or the method returns
  `JwtSvidError::NotYetValid`, and must be a `NumericDate` offline verification
  accepts, or the method returns `JwtSvidError::InvalidNotBefore`. As in offline
  verification, both time checks read the clock once and have no clock-skew
  leeway, so a token SPIRE still accepts within its one-minute leeway after
  `exp` or before `nbf` is rejected;
* the response's `spiffe_id` must be the token's `sub`, compared as SPIFFE IDs,
  or the method returns `InvalidResponseField` for
  `ValidateJWTSVIDResponse.spiffe_id`. go-spiffe ignores the response.

Token errors are wrapped in `WorkloadApiError::JwtSvid`, and none includes the
token. The returned `JwtSvid` is parsed from the supplied token.

---

### 3. Offline verification (explicit backend selection required)

If you need to validate **untrusted JWTs** locally (for example, tokens received
over the network), enable offline JWT verification with an explicit cryptographic
backend.

The JWT-SVID verification backend is chosen by `spiffe`'s `jwt-verify-*` features;
`jsonwebtoken`, its version and its process-default provider are internal.

#### Using the pure-Rust backend (portable, recommended)

```toml
[dependencies]
spiffe = { version = "0.19", features = ["jwt-verify-rust-crypto"] }
```

#### Using the AWS-LC backend

```toml
[dependencies]
spiffe = { version = "0.19", features = ["jwt-verify-aws-lc-rs"] }
```

This enables local signature verification using JWT authorities from bundles:

```rust
use spiffe::JwtSvid;

let svid = JwtSvid::parse_and_validate(
    token_str,
    &bundle_source,
    &["expected-audience"],
)?;
```

Use this mode when:

* The Workload API is not available
* Tokens are received from external peers
* Fully offline validation is required

---

## Source initialization

`X509Source` and `JwtSource` finish their first synchronization before `build()` returns.
`X509Source::new()` and `JwtSource::new()` are `builder().build()` with the defaults, so
they wait the same way, with no timeout.

The endpoint is resolved once, during `build()`: from `.endpoint(...)`, or from
`SPIFFE_ENDPOINT_SOCKET` when neither `.endpoint(...)` nor `.client_factory(...)` is set. A
missing or invalid endpoint fails immediately; an endpoint whose agent isn't reachable yet is
retried. The source keeps using that endpoint, including when it reconnects. Write Unix
endpoints as URIs such as `unix:/tmp/spire-agent/public/api.sock`. The path is
percent-decoded once, so `unix:///tmp/agent%20sock` is the socket `agent sock`; write a
literal `%` as `%25`.

Two startup failures can't be fixed by retrying and are returned right away:
`UNIMPLEMENTED` from the required RPC, as the source's `UnsupportedRpc` error, and
`INVALID_ARGUMENT` from that RPC or the client factory. Fix the configuration and build a
new source. Everything else, including an unreachable agent, `PermissionDenied` and "no
identity issued", is retried with backoff. After the first synchronization, those two errors
cause a reconnect instead, and the source keeps its material.

By default `build()` waits indefinitely, including for a workload that isn't registered yet.
`initial_sync_timeout(...)` bounds startup, and the timeout carries the latest failure as a
clue:

```rust
use spiffe::{X509Source, X509SourceError};
use std::time::Duration;

match X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await
{
    Ok(source) => { /* ready */ }
    Err(X509SourceError::InitialSyncTimeout { last_error, .. }) => {
        // `None`: no attempt had failed when the timeout was returned.
        eprintln!("startup timed out; last error: {last_error:?}");
    }
    Err(e) => { /* terminal: configuration or unsupported RPC */ }
}
```

See [Workload API startup](../docs/workload-api-startup.md) for the full classification,
cancellation, application-managed retries, preliminary probes and Kubernetes.

## Runtime requirements

`X509Source` and `JwtSource` need Tokio with the I/O and time drivers enabled
(`#[tokio::main]` and `Builder::enable_all()` do; with `Builder::enable_io()` alone,
`build()` panics in the caller because the supervisor couldn't sleep between
reconnects). `build()` spawns the supervisor onto the runtime that is current at that
moment. That runtime must outlive the source and keep being polled: a current-thread
runtime that nothing drives leaves the source stale (`is_healthy()` can stay `true`
while the last material keeps being served). If the runtime is dropped, the
supervisor stops and the source fails closed: getters return `Closed` and
`is_healthy()` is `false`. Build the source on the runtime that will serve the
workload.

## Source shutdown

`X509Source` and `JwtSource` keep join ownership independently of shutdown callers.
The first poll of a shutdown method closes admission and requests cancellation;
dropping that future leaves the request in effect. Concurrent or repeated callers
wait for actual supervisor completion, including destruction of directly owned work.

`shutdown()` uses the builder's `shutdown_timeout`, which defaults to 30 seconds: it
gives a graceful deadline, then requests abort and joins before returning
`ShutdownTimeout`. With `shutdown_timeout(None)`, it waits indefinitely and never
aborts. `shutdown_with_timeout(duration)` takes its own deadline instead. Each caller
has its own deadline, and another caller whose deadline has not expired can return
`Ok(())` after the same completion. A graceful deadline cannot preempt blocking
synchronous callbacks or destructors, so the final join can exceed that duration.

Dropping the last public source handle requests cancellation and abort without
blocking. A remaining clone keeps the source alive. The supervisor's termination
guard also closes getters and update subscriptions if the task is destroyed before
its first poll, while preserving the final authoritative material revision.

These guarantees cover the source supervisor. Dependency-owned transport workers,
already admitted caller-owned JWT fetches, and established TLS connections have
their own lifetimes. Custom client factories must support future abandonment and
avoid synchronous blocking.

## Features

All features are opt-in. The crate has **no default features** (`default = []`). All are
additive except the two `jwt-verify-*` backends, which exclude each other (see
[JWT verification backends](#jwt-verification-backends)).

### Core features

#### `x509`

Enables X.509 SVID and bundle types plus parsing. Gates X.509 dependencies (`x509-parser`, `pkcs8`, `zeroize`).

**Note:** Most users should enable `x509-source` instead, which includes this feature automatically.

#### `x509-verify`

Enables `svid::x509::verify_chain`, which verifies a peer's X.509-SVID chain against the bundle of its trust
domain. Includes `x509` and adds `rustls-webpki` and `rustls-pki-types` without a crypto backend; callers pass the
signature algorithms.

#### `transport`

Lightweight endpoint parsing and normalization. No runtime dependencies (pure parsing logic).

#### `transport-grpc`

gRPC connector for Unix/TCP endpoints. Requires `transport` and adds tokio/tonic/tower dependencies.

#### `workload-api`

Enables the async SPIFFE Workload API client. Includes `workload-api-x509` and `workload-api-jwt` (and their `x509` and `jwt` parsing features).

Provides:

* `WorkloadApiClient` and streaming APIs
* X.509 and JWT SVID and bundle retrieval
* Streaming watch semantics
* Agent-side JWT validation (`validate_jwt_token`)

#### `x509-source`

High-level X.509 watcher and caching abstraction. Includes `workload-api-x509` (and transitively `x509`).

Provides:

* `X509Source` for automatic SVID/bundle watching and caching
* Automatic reconnection and rotation handling
* Recommended for most X.509-based workloads

#### `jwt-source`

High-level JWT watcher and caching abstraction. Includes `workload-api-jwt` (and transitively `jwt`).

Provides:

* `JwtSource` for automatic bundle watching and caching
* On-demand JWT SVID fetching with audience specification
* Automatic reconnection and rotation handling
* Recommended for most JWT-based workloads

#### `jwt`

Enables JWT SVID and bundle types plus parsing. Gates JWT-related dependencies (`serde`, `serde_json`, `time`,
`base64ct`).

**Note:** JWT verification requires an additional backend feature (see below).

---

### JWT verification backends

Enable at most one. Libraries should not enable a `jwt-verify-*` backend; leave it to the
application, so two dependencies can't pick different ones and break its build.

#### `jwt-verify-rust-crypto`

Enables **offline JWT-SVID verification** using a **pure Rust cryptography backend**.

* Portable and dependency-light
* Recommended default for offline verification
* Required only when validating untrusted JWTs locally

When enabled, [`JwtSvid::parse_and_validate`] performs JWT-SVID validation:

- **Signature verification** using keys from the trust domain's JWT bundle
- **`exp` claim**: requires `now < exp`; equality is expired
- **`nbf` claim**: optional; when present, requires `now >= nbf`
- **JOSE headers**: only `alg`, required `kid`, and optional string `typ`
  (`JWT` or `JOSE`); null `typ`, duplicates, and all extra fields reject
- **`aud` claim**: must intersect the `expected_audience` parameter
  (empty audience arrays are rejected)
- **`sub` claim**: must be present and parse as a valid SPIFFE ID
- **`kid` header**: must be present and match a key in the bundle
- **Trusted JWK metadata**: explicit `alg` must match the token; EC curve labels
  and coordinate widths must match ES256/P-256 or ES384/P-384. Explicit `use`
  must be `sig` or `jwt-svid`. Explicit `key_ops` must be a non-null array of
  distinct strings that includes `verify`, and must not declare known encryption
  or derivation operations alongside an explicit signature purpose.
- **RSA authorities**: `n` and `e` must use canonical unpadded Base64urlUInt
  encoding without leading zero octets; the actual modulus must have at least
  2048 significant bits, as required by [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3).

Optional JWK `alg`, `use`, and `key_ops` may be omitted for purpose-selected JWT
bundles. Additional operations, including unknown extension operations, remain
supported when `verify` is present; they do not grant additional verification
permissions. Without explicit RSA `alg`, a key may verify multiple supported
RSA algorithms. This does not provide the complete single-algorithm-per-key
binding required by [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1);
provision explicit trusted `alg` metadata to constrain it.

These checks run after exact subject-domain and `kid` selection. Failure does
not try another authority. `JwtAuthority` and `JwtBundle` parsing/storage remain
flexible, retain unknown JWK extensions, and preserve last-entry replacement
for duplicate key IDs. Duplicate JSON members still normalize to their last
value. Full SPIFFE bundles must still be filtered for JWT purposes before
being passed to the purpose-specific JWKS parser.

Temporal checks share one `SystemTime` observation at nanosecond precision with
zero clock skew. `exp` remains required integer seconds. A present `nbf` must be
a JSON number exactly representable as nanoseconds in years -9999 through 9999
(-377705116800 through 253402300799.999999999 Unix seconds). Negative dates,
decimals, and exponent notation are supported; nonzero sub-nanosecond precision,
exponents outside the signed 32-bit range, and out-of-range values reject safely.
A pre-epoch or out-of-range verification clock fails closed.

`iat` and `iss` remain unchecked, and additional private payload claims remain
permitted. `Claims` exposes `nbf`, `iat`, `iss`, `jti` and any other claim for
your own policy. These header and temporal policies apply only to offline verification;
`parse_insecure` and Workload API token parsing retain their behavior.
See [`JwtSvid::parse_and_validate`] for complete details.

```rust
use spiffe::{BundleSource, JwtBundle, JwtSvid};

fn validate_token<B: BundleSource<Item = JwtBundle>>(
    token: &str,
    bundles: &B,
) -> Result<JwtSvid, spiffe::JwtSvidError> {
    JwtSvid::parse_and_validate(token, bundles, &["my-service"])
}
```

---

### `jwt-verify-aws-lc-rs`

Enables **offline JWT-SVID verification** using **AWS-LC** via `aws-lc-rs`.

* Alternative cryptography backend
* Mutually exclusive with `jwt-verify-rust-crypto`

Header, temporal, audience, and trust-domain policies are the same as
`jwt-verify-rust-crypto`. Both backends enforce the same trusted JWK metadata,
EC curve, canonical RSA encoding, and 2048-bit minimum policies. Both backends
verify RSA signatures up to the token signature limit of 8192 bits.

---

### Observability features

The crate supports optional observability through two mutually compatible features:
`logging` and `tracing`. Both features are optional and can be enabled independently
or together.

#### Feature precedence

When multiple observability features are enabled, the following precedence applies:

1. **`tracing`** (highest priority) — If enabled, all events are emitted via `tracing`
2. **`logging`** — If `tracing` is not enabled, events are emitted via the `log` crate
3. **No observability** — If neither feature is enabled, observability calls are no-ops

#### `logging`

Enables observability using the [`log`](https://crates.io/crates/log) crate.

This is a lightweight option suitable for applications that use the standard `log`
facade. Events are emitted via `log::debug!`, `log::info!`, `log::warn!`, and `log::error!`.

```toml
[dependencies]
spiffe = { version = "0.19", features = ["logging"] }
```

**Note:** The `logging` feature is not included in the default `workload-api` feature.
You must explicitly enable it if you want log output.

#### `tracing`

Enables structured observability using the [`tracing`](https://crates.io/crates/tracing) crate.

This is recommended for production environments that use structured logs, spans,
or distributed tracing systems. When both `tracing` and `logging` features are enabled,
**`tracing` takes precedence** and all events are emitted via `tracing` macros.

```toml
[dependencies]
spiffe = { version = "0.19", features = ["tracing"] }
```

**Note:** The `tracing` and `logging` features are not mutually exclusive. When both
features are enabled, events are emitted via `tracing`.

---

### Workload API core (advanced)

In addition to the higher-level bundles (`workload-api-x509`, `workload-api-jwt`,
`workload-api`), the crate exposes a lower-level
`workload-api-core` feature:

```toml
[dependencies]
spiffe = { version = "0.19", features = ["workload-api-core"] }
```

This feature includes:

- **Transport layer** (`transport-grpc`): endpoint parsing and gRPC connector
- **Runtime dependencies**: `tokio`, `tonic`, `tokio-util`
- **Protobuf types**: generated Workload API message definitions

**Excluded** (not included in `workload-api-core`):

- X.509 parsing (`x509` feature)
- JWT parsing (`jwt` feature)
- High-level client methods that require parsed SVIDs/bundles

Use `workload-api-core` if you want to build a custom client or integrate with
alternative SVID/bundle representations while reusing the transport layer.

---

### Experimental features

#### `broker-api`

Bindings for the [SPIFFE Broker API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Broker_API.md), which a broker uses to get SVIDs and bundles on behalf of the workloads it serves.

Provides:

* The generated `spiffe.broker` client and messages (`broker_api::pb::spiffe::broker`)
* `Debug` output for the SVID messages that shows only the length of private keys and JWT tokens
* A `SecurityHeader` interceptor that adds the required `broker.spiffe.io` security header after any custom per-request metadata
* `From` conversions that build a `WorkloadReference` from a PID or Kubernetes object reference

The Broker Endpoint requires mutual TLS, so the generated client has no plaintext `connect` and the caller builds the gRPC channel. The channel must also check the provider's SPIFFE ID.

`broker-api` is experimental: it does not break in compatible releases, but it may change in any scheduled breaking release without a deprecation period. See the [stability and versioning policy](../STABILITY.md#experimental-features).

#### `broker-api-server`

`broker-api` plus the generated `spiffe.broker` server: the `Api` trait and the `ApiServer` service (`broker_api::pb::spiffe::broker::api_server`). A provider implements `Api`, and so does a fake provider in a broker's tests. Each method that the provider does not implement answers `Unimplemented`, so an RPC added to the Broker API does not break a provider. The generated server does not check the security header or the caller's SPIFFE ID; the provider must check both. It is experimental, like `broker-api`.

---

### Notes on JWT verification features

* Each backend feature (`jwt-verify-rust-crypto`, `jwt-verify-aws-lc-rs`) is self-contained and automatically includes
  the `jwt` feature
* Exactly **one** offline verification backend must be selected (mutually exclusive)
* These features choose the backend. The JWT library behind them (`jsonwebtoken`), its
  version and its process-default crypto provider are internal, not part of `spiffe`'s API
* If another crate in the build enables a different backend of that library, Cargo
  combines them. With both backends enabled and none selected,
  `JwtSvid::parse_and_validate` returns `JwtSvidError::AmbiguousCryptoProvider` for
  every token. Find that crate with `cargo tree -e features -i jsonwebtoken`
* Offline verification features are **not required** when using `WorkloadApiClient::validate_jwt_token`
* X.509-based functionality is unaffected by JWT verification features

---

## Performance

Performance characteristics:

- **Zero-copy parsing** where possible (X.509 DER, JWT parsing)
- **Atomic updates** in `X509Source` and `JwtSource` (no locks on read path)
- **Streaming APIs** for real-time updates without polling
- **Minimal allocations** in hot paths

The `X509Source` and `JwtSource` maintain cached views of SVIDs and bundles, updating atomically when the Workload API delivers new
material. This eliminates the need for polling and ensures new handshakes always use the latest credentials.

---

## Architecture

The crate is organized into several layers:

1. **Core primitives** (`SpiffeId`, `TrustDomain`) — Always available, no dependencies
2. **Transport layer** (`transport`, `transport-grpc`) — Endpoint parsing and gRPC connectivity
3. **Workload API client** (`workload-api-*`) — Low-level client for SPIFFE Workload API
4. **High-level abstractions** (`x509-source`, `jwt-source`) — Automatic caching and rotation handling

This layered design allows you to use only what you need, minimizing dependencies and compile times.

---

## Troubleshooting

### Common Issues

#### "Workload API connection failed"

- **Cause**: SPIRE agent not running or socket path incorrect
- **Solution**: Verify `SPIFFE_ENDPOINT_SOCKET` environment variable or socket path

#### `build()` does not return / "no identity issued"

- **Cause**: SPIRE returns `PermissionDenied` with "no identity issued" when no
  registration entry matches the workload's selectors. On Kubernetes, registration
  may lag pod start. Sources retry this during startup, so an unbounded `build()`
  keeps waiting.
- **Diagnose**: enable the `logging` or `tracing` feature (the first three consecutive
  failures are logged at `warn`, the rest at `debug`, with another `warn` every five
  minutes while they continue), watch the `no_identity_issued` metrics kind, or set
  `initial_sync_timeout(...)` and inspect `last_error` on `InitialSyncTimeout`.
- **Solution**: check the registration entry's selectors and parent ID against the
  workload and the agent serving it.

---

## Security Best Practices

- **Always validate JWT tokens from untrusted sources** via a trusted Workload
  API endpoint or offline verification
- **Use `X509Source` or `JwtSource`** for automatic rotation instead of manual polling
- **Enable observability** (`logging` or `tracing`) in production for monitoring

For security vulnerabilities, see [SECURITY.md](../SECURITY.md).

### Dependency advisories (cargo audit)

This project runs `cargo audit` in CI. The RustCrypto JWT backend uses the
`rsa` 0.9 series affected by RUSTSEC-2023-0071, which RustSec lists as patched
in 0.10.0. The lockfile scan excludes this advisory under the workspace's
documented exception. `cargo deny`, which checks the graph with all workspace
features enabled, ignores the same advisory. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [Audit configuration](../.cargo/audit.toml) · [cargo-deny configuration](../deny.toml)

## Stability

`spiffe` follows SemVer as Cargo applies it: `0.20.x` releases are compatible, and
breaking changes come in a new `0.y.0` on a published schedule, at most one every six
months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. Experimental features such as
`broker-api` may change in any scheduled breaking release without a deprecation period.
The MSRV is Rust 1.88. See the [stability and versioning policy](../STABILITY.md).

## License

Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE) for details.
