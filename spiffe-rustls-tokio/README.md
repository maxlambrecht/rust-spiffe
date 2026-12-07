# spiffe-rustls-tokio

[![Crates.io](https://img.shields.io/crates/v/spiffe-rustls-tokio.svg)](https://crates.io/crates/spiffe-rustls-tokio)
[![Docs.rs](https://docs.rs/spiffe-rustls-tokio/badge.svg)](https://docs.rs/spiffe-rustls-tokio/)
[![Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Tokio-native async accept/connect helpers for [`spiffe-rustls`](https://crates.io/crates/spiffe-rustls) configs.

> **Upgrading from 0.7?** Read the [`spiffe-rustls` 0.12 migration guide](../docs/migration-spiffe-rustls-0.12.md#9-spiffe-rustls-tokio-08),
> which covers this crate too.

Integrates `tokio-rustls` with automatic peer SPIFFE ID extraction. Provides `TlsAcceptor` and
`TlsConnector` that return `(TlsStream, PeerIdentity)` after successful handshakes. Transport-agnostic
TLS configuration remains in `spiffe-rustls`.

---

## Installation

Add `spiffe-rustls-tokio` to your `Cargo.toml`:

```toml
[dependencies]
spiffe-rustls-tokio = "0.7"
spiffe-rustls = "0.11"
spiffe = { version = "0.19", features = ["x509-source"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
rustls = { version = "0.23", default-features = false, features = ["std"] }
```

---

## Quick Start

### 1. Create a `spiffe-rustls` configuration

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, mtls_server};
use std::time::Duration;

// `X509Source::new()` waits for the agent with no timeout, as go-spiffe does;
// this fails after 30 seconds instead.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

// Client: accept only this server's SPIFFE ID.
// Clones share one source; keep one to shut it down.
let client_config = mtls_client(
    source.clone(),
    authorizer::exact(["spiffe://example.org/my-service"])?,
)
.build()?;

// Server: accept clients from the trust domain `example.org`.
let server_config = mtls_server(
    source.clone(),
    authorizer::trust_domains(["example.org"])?,
)
.build()?;
```

Build the configurations with `spiffe-rustls`, as here. `TlsAcceptor::new` and
`TlsConnector::new` accept any rustls configuration, and `PeerIdentity` only reports the
URI SAN of the certificate that the configured verifier let through: with another verifier,
`PeerIdentity::require_spiffe_id()` can return an ID that no trust-domain bundle vouched for.
See the [`spiffe-rustls` authorization docs](../spiffe-rustls/README.md#authorization) for
the authorizers.

### 2. Use `TlsConnector` or `TlsAcceptor`

```rust
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;

let connector = TlsConnector::new(Arc::new(client_config));
// ... use connector.connect() or connector.connect_addr()
```

The `ServerName` passed to `connect` and `connect_addr` is sent as SNI only: the server is
authenticated by its SPIFFE ID, so any valid name works, such as the host you dial.

When constructing an identity in application code, use `PeerIdentity::new`
instead of a struct literal; read the identity through `spiffe_id()`:

```rust
use spiffe_rustls_tokio::PeerIdentity;

let identity = PeerIdentity::new(Some("spiffe://example.org/my-service".parse()?));
assert!(identity.spiffe_id().is_some());
```

---

## Example: Using `connect_addr` Convenience Method

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fails after 30 seconds if no SVID arrives; `X509Source::new()` would wait.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;
    // Accept only this server's SPIFFE ID.
    // Clones share one source; keep one to shut it down.
    let client_config = mtls_client(
        source.clone(),
        authorizer::exact(["spiffe://example.org/my-service"])?,
    )
    .build()?;

    let connector = TlsConnector::new(Arc::new(client_config));
    // Sent as SNI only; the server is authenticated by its SPIFFE ID.
    let server_name = rustls::pki_types::ServerName::try_from("example.org")?;

    // connect_addr combines TCP connection and TLS handshake
    // and accepts a SocketAddr, "host:port" or (host, port)
    match connector.connect_addr(server_name, "127.0.0.1:8443").await {
        Ok((tls_stream, peer_identity)) => {
            if let Some(spiffe_id) = peer_identity.spiffe_id() {
                println!("Connected (SPIFFE ID: {})", spiffe_id);
            }
            // Use tls_stream...
        }
        Err(e) => eprintln!("Connection failed: {}", e),
    }

    // Stops background updates. Established TLS sessions are not affected;
    // new handshakes with `client_config` fail from now on.
    source.shutdown().await?;
    Ok(())
}
```

---

## API Overview

### Main Types

- **`TlsAcceptor`** — Server-side TLS acceptor that extracts peer SPIFFE identity
- **`TlsConnector`** — Client-side TLS connector that extracts peer SPIFFE identity
- **`PeerIdentity`** — Contains the extracted SPIFFE ID from the peer certificate
- **`Error`** — Error type for TLS and identity extraction failures

### Key Methods

- **`TlsAcceptor::accept()`** — Accepts a TLS connection and returns `(TlsStream, PeerIdentity)`
- **`TlsConnector::connect()`** — Establishes a TLS connection and returns `(TlsStream, PeerIdentity)`
- **`TlsConnector::connect_addr()`** — Convenience method that combines TCP connection and TLS handshake
- **`PeerIdentity::spiffe_id()`** — Returns the peer's SPIFFE ID, if present

---

## Examples

The crate includes complete working examples that demonstrate real mTLS connections using SPIRE.

### Prerequisites

- A running SPIRE agent with Workload API accessible
- The `SPIFFE_ENDPOINT_SOCKET` environment variable set (or use default Unix socket path)
- Both client and server workloads registered with SPIRE

### Running the Examples

The examples are located in the `examples/` directory:

- **`mtls_tcp_server`** - A server that accepts mTLS connections and extracts peer SPIFFE IDs
- **`mtls_tcp_client`** - A client that connects to the server and extracts peer SPIFFE IDs

To run the examples:

```bash
# Terminal 1: Start the server
cargo run --package spiffe-rustls-tokio --example mtls_tcp_server

# Terminal 2: Run the client
cargo run --package spiffe-rustls-tokio --example mtls_tcp_client
```

The examples will:

- Connect to SPIRE via the Workload API to obtain X.509 SVIDs and trust bundles
- Perform mutual TLS handshakes with automatic certificate rotation support
- Extract and display peer SPIFFE IDs from certificates
- Exchange messages over the encrypted connection

The server listens on `127.0.0.1:8443` by default. Both examples demonstrate:

- Authorization policies (trust domains, exact SPIFFE IDs)
- Trust domain policies (`allow_list` in the client, `only` in the server; without federation, prefer `own_trust_domain`)
- Peer identity extraction using `PeerIdentity::spiffe_id()`
- Error handling for TLS and identity extraction failures

## Peer Identity Extraction

After a successful TLS handshake, the wrapper extracts the SPIFFE ID from the
peer leaf certificate's URI SAN. The configured TLS verifier determines how
the peer is authenticated. See the [`PeerIdentity` API documentation](src/identity.rs)
for extraction outcomes.

## Stability

`spiffe-rustls-tokio` follows SemVer as Cargo applies it: `0.8.x` releases are
compatible, and breaking changes come in a new `0.y.0` on a published schedule, at most
one every six months. A compatible release can make previously accepted input fail only
to fix a vulnerability or to reject input the SPIFFE specifications forbid, and the
CHANGELOG says what. Deprecated items stay for at least six months. The MSRV is Rust
1.88. See the [stability and versioning policy](../STABILITY.md).

## License

Licensed under the Apache License, Version 2.0.
