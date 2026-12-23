# rust-spiffe

[![CI](https://github.com/maxlambrecht/rust-spiffe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/maxlambrecht/rust-spiffe/actions/workflows/ci.yml?query=branch%3Amain)
[![Coverage](https://coveralls.io/repos/github/maxlambrecht/rust-spiffe/badge.svg?branch=main)](https://coveralls.io/github/maxlambrecht/rust-spiffe?branch=main)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11801/badge)](https://www.bestpractices.dev/projects/11801)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Rust crates for [SPIFFE](https://spiffe.io) workload identity: a
[Workload API](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/SPIFFE_Workload_API.md) client,
[X.509-SVID](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/X509-SVID.md) and
[JWT-SVID](https://github.com/spiffe/spiffe/blob/14c9d4ff5094a8a6bd1613136bba3d4e46a799f7/standards/JWT-SVID.md) handling, mutual TLS (mTLS)
with [rustls](https://crates.io/crates/rustls), and a client for the SPIRE agent's Delegated Identity API.

| Crate | What it does | | |
| --- | --- | --- | --- |
| [`spiffe`](spiffe) | SPIFFE IDs, X.509-SVIDs, JWT-SVIDs and bundles; fetches them from the Workload API and follows X.509-SVID and bundle rotation | [![spiffe on crates.io](https://img.shields.io/crates/v/spiffe.svg)](https://crates.io/crates/spiffe) | [![spiffe on docs.rs](https://docs.rs/spiffe/badge.svg)](https://docs.rs/spiffe) |
| [`spiffe-rustls`](spiffe-rustls) | Builds rustls client and server configurations from an `X509Source`: mTLS with rotation and authorization by SPIFFE ID | [![spiffe-rustls on crates.io](https://img.shields.io/crates/v/spiffe-rustls.svg)](https://crates.io/crates/spiffe-rustls) | [![spiffe-rustls on docs.rs](https://docs.rs/spiffe-rustls/badge.svg)](https://docs.rs/spiffe-rustls) |
| [`spiffe-rustls-tokio`](spiffe-rustls-tokio) | Accepts and connects with `tokio-rustls` and returns the peer's SPIFFE ID | [![spiffe-rustls-tokio on crates.io](https://img.shields.io/crates/v/spiffe-rustls-tokio.svg)](https://crates.io/crates/spiffe-rustls-tokio) | [![spiffe-rustls-tokio on docs.rs](https://docs.rs/spiffe-rustls-tokio/badge.svg)](https://docs.rs/spiffe-rustls-tokio) |
| [`spire-api`](spire-api) | Client for the SPIRE agent's Delegated Identity API | [![spire-api on crates.io](https://img.shields.io/crates/v/spire-api.svg)](https://crates.io/crates/spire-api) | [![spire-api on docs.rs](https://docs.rs/spire-api/badge.svg)](https://docs.rs/spire-api) |

## Which crate

| You want to | Use |
| --- | --- |
| Serve or call other SPIFFE workloads over mTLS | `spiffe` with `x509-source`, and `spiffe-rustls` |
| The same over a Tokio TCP connection, with the peer's SPIFFE ID in hand | add `spiffe-rustls-tokio` |
| The same with tokio-rustls, axum, hyper, reqwest or tonic | the [integration recipes](docs/spiffe-rustls-integrations.md) |
| Send JWT-SVIDs | `spiffe` with `jwt-source` |
| Accept JWT-SVIDs from other workloads | `spiffe` with `jwt-source` and a `jwt-verify-*` backend: [validate the token, then authorize the caller](spiffe/README.md#validate-a-token-you-receive) |
| Parse and compare SPIFFE IDs and trust domains only | `spiffe` with no features |
| Verify an X.509-SVID chain in your own TLS stack | `spiffe` with `x509-verify` |
| Test your service without a SPIRE agent | the [testing guide](docs/testing-without-spire.md) |
| Obtain SVIDs on behalf of other workloads (a proxy or node agent) | `spire-api` |

## Example

An mTLS client configuration that presents the workload's X.509-SVID and accepts one server
identity. Each new handshake uses the current SVID and bundles, so rotation needs no restart.

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

This is the body of an async function that returns `Result<(), Box<dyn std::error::Error>>`:

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client};
use std::time::Duration;

// Reads SPIFFE_ENDPOINT_SOCKET and waits for the agent to deliver an SVID.
// Without a timeout, `build()` waits as long as it takes.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .build()?;
```

The [`spiffe-rustls` README](spiffe-rustls/README.md) has the server side and the options.

## Compatibility

- Rust 1.88 or later.
- rustls 0.23.29 or later, Tokio 1. The Workload API client uses tonic 0.14.
- Any agent that implements the SPIFFE Workload API. Integration tests run against SPIRE 1.16
  on Linux. Workload API endpoints are Unix domain sockets or TCP; Windows named pipes are
  not supported. Prefer Unix sockets: TCP has no TLS, so keys and tokens travel in cleartext.
  Use it only where the network authenticates the workload to the endpoint and no one else can
  observe the traffic, such as loopback in a network namespace no other workload shares
  ([security model](docs/security-model.md#assumptions-and-non-goals)).
- The library code contains no `unsafe`.

The API follows [go-spiffe](https://github.com/spiffe/go-spiffe) where Rust allows:
`X509Source` and `JwtSource` correspond to `workloadapi.X509Source` and `JWTSource`,
`spiffe-rustls` to `spiffetls/tlsconfig`, and `svid::x509::verify_chain` to
`x509svid.ParseAndVerify`. The documentation of an item says where it differs on purpose, for
example in the audience check of JWT-SVID fetches.

## Documentation

- API reference: [spiffe](https://docs.rs/spiffe), [spiffe-rustls](https://docs.rs/spiffe-rustls),
  [spiffe-rustls-tokio](https://docs.rs/spiffe-rustls-tokio), [spire-api](https://docs.rs/spire-api).
- [Workload API startup](docs/workload-api-startup.md): what `X509Source` and `JwtSource` retry,
  what they return, and how to bound startup.
- [Observability](docs/observability.md): what to log, count and alert on in production.
- [Integration recipes](docs/spiffe-rustls-integrations.md) for tokio-rustls, axum, hyper, reqwest and tonic.
- [Testing without SPIRE](docs/testing-without-spire.md): how to test authorization, JWT-SVID
  validation, mTLS and rotation with `cargo test` alone.
- [Security model](docs/security-model.md): what the crates check and what they leave to you.
- Migration guides: [`spiffe` 0.20 and `spire-api` 0.12](docs/migration-spiffe-0.20.md),
  [`spiffe-rustls` 0.12 and `spiffe-rustls-tokio` 0.8](docs/migration-spiffe-rustls-0.12.md).

## Security

The crates have not had an independent security audit. Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

## Stability and versioning

The four crates follow SemVer as Cargo applies it. Compatible releases carry fixes and
new features. A compatible release can make previously accepted input fail only to fix a
vulnerability or to reject input the SPIFFE specifications forbid, and the CHANGELOG
says what. Breaking changes come in scheduled releases, at most one every six months,
announced at least six weeks ahead in a pinned `breaking-release` issue. Deprecated
items stay for at least six months. The MSRV is Rust 1.88. [STABILITY.md](STABILITY.md)
has the details, including the two exceptions to the schedule.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). File bugs and feature requests in
[GitHub Issues](https://github.com/maxlambrecht/rust-spiffe/issues).

```bash
make check              # format, lint and build
make all                # the above, plus tests, doctests and examples
make ci                 # everything CI runs except loom, fuzz-check and examples
make integration-tests  # needs a running SPIRE server and agent
```

`make help` lists the other targets.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
