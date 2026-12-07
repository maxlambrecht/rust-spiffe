# spire-api

[![Crates.io](https://img.shields.io/crates/v/spire-api.svg)](https://crates.io/crates/spire-api)
[![Docs.rs](https://docs.rs/spire-api/badge.svg)](https://docs.rs/spire-api)
[![Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

A Rust library providing access to **SPIRE-specific gRPC APIs** that are not part of the core SPIFFE
standards.

This crate is intended for applications and services that need to interact directly with SPIRE agent
or server APIs beyond the Workload API.

---

## Scope

Currently supported APIs include:

- **Delegated Identity API**  
  Allows authorized workloads to obtain X.509 and JWT SVIDs (and bundles) on behalf of other workloads
  that cannot be directly attested by the SPIRE agent.

This is intended for advanced or constrained environments where direct workload
attestation is not feasible.

---

## Installation

Add `spire-api` to your `Cargo.toml`:

```toml
[dependencies]
spire-api = "0.11"
```

---

## Quick Start

The Delegated Identity API uses the **SPIRE Agent admin socket** (not the Workload API socket).
Set the `SPIRE_ADMIN_ENDPOINT_SOCKET` environment variable to the admin socket path:

```bash
export SPIRE_ADMIN_ENDPOINT_SOCKET="unix:///tmp/spire-agent/public/admin.sock"
```

The endpoint must be a `unix:` socket. `connect_env`, `connect_to` and `connect` reject a
`tcp:` endpoint with `DelegatedIdentityError::NonUnixEndpoint` before connecting: SPIRE serves
the admin API only on a Unix socket, and this API returns other workloads' private keys. To use
another transport deliberately, build a `tonic::transport::Channel` yourself and pass it to
`DelegatedIdentityClient::new`, which does not check the transport.

### Fetch delegated X.509 SVIDs

Using selector-based attestation:

```rust
use spire_api::{DelegatedIdentityClient, DelegateAttestationRequest};
use spire_api::selectors;

let client = DelegatedIdentityClient::connect_env().await?;

let x509_svids = client
    .fetch_x509_svids(DelegateAttestationRequest::for_selectors(vec![
        selectors::Selector::Unix(selectors::Unix::Uid(selectors::UnixId::new(1000))),
    ])?)
    .await?;

for svid in x509_svids.svids() {
    println!("{} (hint {:?})", svid.spiffe_id(), svid.hint());
}
println!("federates with {:?}", x509_svids.federates_with());
```

Using PID-based attestation (let the agent attest the PID and generate selectors):

```rust
let x509_svids = client
    .fetch_x509_svids(DelegateAttestationRequest::for_pid(1234)?)
    .await?;
```

The result holds every X.509-SVID SPIRE issued to the workload, one per matching registration
entry, in the order the agent sent them, and the trust domains the workload federates with.
SPIRE orders the SVIDs by entry ID, so the first one can change when entries change: choose
by SPIFFE ID or hint, not by position. Every SVID is validated; one invalid SVID or
`federates_with` value rejects the whole response.

A workload with no identity is not an error: `is_empty()` is `true`. SPIRE answers with an
empty response, not `PermissionDenied`, when no registration entry matches.

### Fetch JWT SVIDs

```rust
let jwt_svids = client
    .fetch_jwt_svids(
        &["audience1", "audience2"],
        DelegateAttestationRequest::for_selectors(vec![
            selectors::Selector::Unix(selectors::Unix::Uid(selectors::UnixId::new(1000))),
        ])?,
    )
    .await?;
```

The audience takes any list or iterator of strings, as in `spiffe`. An empty list, an
empty value in it, or more than `spiffe::svid::jwt::MAX_JWT_AUDIENCE_COUNT` (32) values
is rejected before the request is sent. Every value in a returned token's `aud` must be
one you requested; otherwise the call fails with
`DelegatedIdentityError::InvalidResponseField`. A response with no JWT-SVID fails with
`DelegatedIdentityError::MissingRequiredField`. The tokens are parsed, not verified.

### Fetch trust bundles

```rust
// X.509 bundles
let x509_bundles = client.fetch_x509_bundles().await?;

// JWT bundles
let jwt_bundles = client.fetch_jwt_bundles().await?;
```

Delegated X.509 bundle keys accept bare trust-domain names (for example, `example.org`)
and root SPIFFE IDs with an empty path (for example, `spiffe://example.org`). The
[SDK protobuf](https://github.com/spiffe/spire-api-sdk/blob/9701b78b4c3c2e22d866220ba16eb9e8da6eea96/proto/spire/api/agent/delegatedidentity/v1/delegatedidentity.proto)
describes bare names, while released SPIRE agents emit root URIs
([SPIRE 1.15.2 source](https://github.com/spiffe/spire/blob/v1.15.2/pkg/agent/api/delegatedidentity/v1/service.go#L314)).
Supporting both formats is an interoperability accommodation: URI-form keys are
parsed as complete SPIFFE IDs before extracting their trust domain.

JWT bundle keys require root SPIFFE IDs with an empty path; bare names are rejected.
Both bundle types reject workload paths, trailing slashes, invalid schemes, query/fragment
suffixes, userinfo/ports, and invalid domain characters.
Domain names and URI schemes are case-insensitive. Distinct keys that normalize to the
same trust domain return `DelegatedIdentityError::DuplicateTrustDomain`, even if their
bundle values are identical; malformed keys return `DelegatedIdentityError::InvalidBundleKey`.
This includes X.509 bare-name/root-URI aliases such as `example.org` and `spiffe://example.org`.
Fetches and stream updates reject the entire response instead of silently replacing
normalized entries. Valid multi-domain and federated responses, empty maps, and
empty authority sets remain supported.

**Bundle fetches are not scoped to a delegated workload.** `fetch_x509_bundles` and
`stream_x509_bundles` return every X.509 bundle the agent tracks across all attested
workloads, not just the trust domains the specific delegated workload federates with.
SPIRE reports that narrower federation set per workload, as `federates_with()` on the
result of `fetch_x509_svids` and on each `stream_x509_svids` update. Do not build a
workload's trust store directly from these bundle sets: a peer from a trust domain the
agent tracks for some other workload would be accepted even if your workload does not
federate with it. Keep only the bundles of the workload's own trust domain and of its
`federates_with()` trust domains.

### Streaming updates

The client also supports streaming methods for continuous updates:
- `stream_x509_svids(request)` - Stream X.509 SVID updates
- `stream_x509_bundles()` - Stream X.509 bundle updates
- `stream_jwt_bundles()` - Stream JWT bundle updates

Each `stream_x509_svids` item is a complete snapshot that replaces the previous one. When
the workload's last registration entry is deleted, SPIRE sends an update with no SVID and
keeps the stream open. It arrives as `Ok` with `is_empty()` set, not as an error: stop
serving every SVID received earlier.

```rust
use futures::StreamExt as _;

let mut updates = client
    .stream_x509_svids(DelegateAttestationRequest::for_pid(1234)?)
    .await?;
while let Some(update) = updates.next().await {
    let snapshot = update?;
    if snapshot.is_empty() {
        // The workload's identities were withdrawn.
    }
    // Replace the identities you serve with `snapshot`.
}
```

---

## Delegated Identity API

The Delegated Identity API allows authorized workloads to obtain X.509 and JWT SVIDs (and bundles)
on behalf of other workloads that cannot be directly attested by the SPIRE agent.

**Important:** This API must be used over the SPIRE Agent **admin socket**, not the Workload API socket.
The admin socket path is typically configured via the `SPIRE_ADMIN_ENDPOINT_SOCKET` environment variable.

For background and protocol-level details, see the
[SPIRE Delegated Identity API documentation](https://spiffe.io/docs/latest/deploying/spire_agent/#delegated-identity-api).

## Stability

`spire-api` follows SemVer as Cargo applies it: `0.12.x` releases are compatible, and
breaking changes come in a new `0.y.0` on a published schedule, at most one every six
months. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Deprecated items stay for at least six months. Changes to the generated `pb`
modules ship only in breaking releases. The MSRV is Rust 1.88. See the [stability and
versioning policy](../STABILITY.md).

---

## License

Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE) for details.
