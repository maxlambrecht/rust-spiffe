# spire-api

[![spire-api on crates.io](https://img.shields.io/crates/v/spire-api.svg)](https://crates.io/crates/spire-api)
[![spire-api on docs.rs](https://docs.rs/spire-api/badge.svg)](https://docs.rs/spire-api)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Client for the SPIRE agent's Delegated Identity API.

Upgrading from 0.11? See [`spire-api` 0.12](../docs/migration-spiffe-0.20.md#7-spire-api-012)
in the `spiffe` migration guide.

The [Delegated Identity API](https://spiffe.io/docs/latest/deploying/spire_agent/#delegated-identity-api)
lets an authorized workload, such as a proxy or a node agent, obtain X.509-SVIDs, JWT-SVIDs and
bundles on behalf of other workloads on the same node. `DelegatedIdentityClient` wraps it and
returns the types of the [`spiffe`](https://crates.io/crates/spiffe) crate.

This is the only SPIRE API the crate covers. It has no client for the SPIRE server APIs. A
workload that needs its own identity should use the Workload API through `spiffe` instead.

## Requirements

- The agent's admin socket, enabled with `admin_socket_path` in the agent configuration. It
  is a different socket from the Workload API socket and belongs in a directory of its own,
  such as `/tmp/spire-agent/private/`.
- The calling workload's SPIFFE ID in the agent's `authorized_delegates` list.
- A Tokio runtime.

## Installation

```toml
[dependencies]
spire-api = "0.12"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time"] }
```

The crate has no features. It emits no logs: every failure is returned as an error or a
stream item.

## Quick start

`connect_env` reads the socket from `SPIRE_ADMIN_ENDPOINT_SOCKET`, a variable this crate
defines:

```bash
export SPIRE_ADMIN_ENDPOINT_SOCKET=unix:/tmp/spire-agent/private/admin.sock
```

The client has no timeouts of its own, so bound each call. This is the body of an async
function that returns `Result<(), Box<dyn std::error::Error>>`:

```rust
use spire_api::selectors::{Selector, Unix, UnixId};
use spire_api::{DelegateAttestationRequest, DelegatedIdentityClient};
use std::time::Duration;
use tokio::time::timeout;

// An example limit for connecting and for each request.
const LIMIT: Duration = Duration::from_secs(10);

let client = timeout(LIMIT, DelegatedIdentityClient::connect_env()).await??;

// The workload is described by selectors, or by `DelegateAttestationRequest::for_pid(pid)`
// to let the agent attest a process.
let request = DelegateAttestationRequest::for_selectors(vec![
    Selector::Unix(Unix::Uid(UnixId::new(1000))),
])?;

let x509 = timeout(LIMIT, client.fetch_x509_svids(request)).await??;
for svid in x509.svids() {
    println!("{} (hint {:?})", svid.spiffe_id(), svid.hint());
}
println!("federates with {:?}", x509.federates_with());
```

The result holds every X.509-SVID issued to the workload, one per matching registration
entry. SPIRE orders them by entry ID, so the first one can change when entries change: choose
by SPIFFE ID or hint, not by position. A workload with no matching entry is not an error; the
result's `is_empty()` is `true`.

## Streaming updates

`stream_x509_svids`, `stream_x509_bundles` and `stream_jwt_bundles` deliver updates as the
agent sends them. Each item replaces the previous one. With `client` and `LIMIT` from the
quick start:

```rust
use futures_util::StreamExt;

let subscribe = client.stream_x509_svids(DelegateAttestationRequest::for_pid(1234)?);
let mut updates = timeout(LIMIT, subscribe).await??;
// No timeout here: the stream is silent for as long as nothing changes.
while let Some(update) = updates.next().await {
    let snapshot = update?;
    if snapshot.is_empty() {
        // The workload's last registration entry was deleted:
        // stop serving every SVID received earlier.
    }
    // Replace the identities you serve with `snapshot`.
}
// The agent closed the stream, and the client doesn't reconnect.
```

This example needs
`futures-util = { version = "0.3", default-features = false, features = ["std"] }`. For a
PID request, track the process for the life of the stream: if it exits or its PID is reused,
drop the stream and discard what it delivered.

## JWT-SVIDs

With `client` and `LIMIT` from the quick start:

```rust
let request = DelegateAttestationRequest::for_pid(1234)?;
let fetch = client.fetch_jwt_svids(&["https://api.example.org"], request);
let jwt_svids = timeout(LIMIT, fetch).await??;
```

The audience rules are those of `spiffe`: at least one value, none empty, at most 32, and a
returned token whose `aud` holds a value you did not request is rejected. The tokens are
parsed, not verified.

## Bundles

`fetch_x509_bundles` and `fetch_jwt_bundles` return bundle sets keyed by trust domain.

**They are not scoped to a delegated workload.** The requests name no workload, and the agent
returns every bundle it tracks, across all workloads it serves. Do not build one workload's
trust store from the whole set: a peer from a trust domain that some other workload federates
with would be accepted. Keep the bundle of the workload's own trust domain and those of the
trust domains in its `federates_with()` list.

## Transport

The endpoint must be a `unix:` socket. `connect_env`, `connect_to` and `connect` reject a
`tcp:` endpoint with `DelegatedIdentityError::NonUnixEndpoint`, because SPIRE serves the admin
socket only locally and this API returns other workloads' private keys. To use another
transport on purpose, build a `tonic::transport::Channel` and pass it to
`DelegatedIdentityClient::new`, which does not check it.

The generated protobuf types are public under `spire_api::pb` for callers that need them.
They change only in breaking releases.

## Stability

`spire-api` follows SemVer as Cargo applies it: `0.12.x` releases are compatible, and
breaking changes come in a new `0.y.0` on a published schedule, at most one every six
months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. Changes to the generated `pb`
modules ship only in breaking releases. The MSRV is Rust 1.88. See the [stability and
versioning policy](../STABILITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
