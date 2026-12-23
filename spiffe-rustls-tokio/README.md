# spiffe-rustls-tokio

[![spiffe-rustls-tokio on crates.io](https://img.shields.io/crates/v/spiffe-rustls-tokio.svg)](https://crates.io/crates/spiffe-rustls-tokio)
[![spiffe-rustls-tokio on docs.rs](https://docs.rs/spiffe-rustls-tokio/badge.svg)](https://docs.rs/spiffe-rustls-tokio)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://www.rust-lang.org)

Tokio TLS acceptor and connector that return the peer's SPIFFE ID.

Upgrading from 0.7? See the
[`spiffe-rustls` 0.12 migration guide](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-tokio-0.8.1/docs/migration-spiffe-rustls-0.12.md#9-spiffe-rustls-tokio-08),
which covers this crate.

`TlsAcceptor` and `TlsConnector` wrap the ones in
[`tokio-rustls`](https://crates.io/crates/tokio-rustls). After the handshake they return the
TLS stream together with a `PeerIdentity`, the SPIFFE ID read from the peer's certificate, so
a handler can use it without parsing certificates.

The crate does not verify or authorize peers. That is the job of the rustls configuration,
which you build with [`spiffe-rustls`](https://crates.io/crates/spiffe-rustls). If you only
need the configurations, for example for reqwest or `tonic-rustls`, you don't need this crate; see
the [integration recipes](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-tokio-0.8.1/docs/spiffe-rustls-integrations.md).

## Installation

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
spiffe-rustls-tokio = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net", "io-util", "sync", "time"] }
# For `ServerName`, which `connect` and `connect_addr` take.
rustls = { version = "0.23", default-features = false, features = ["std"] }
```

The crate has no features and adds no crypto backend: the rustls configuration you pass
decides it. It emits no logs; every failure is returned to the caller.

## Quick start

The snippets are the body of an async function that returns
`Result<(), Box<dyn std::error::Error>>`.

A server that accepts every client in the trust domain `example.org`:

```rust
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsAcceptor;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

// Bound startup if the Workload API is unavailable.
let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

let config = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;
let acceptor = TlsAcceptor::new(Arc::new(config));

let listener = TcpListener::bind("127.0.0.1:8443").await?;
let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
loop {
    // At the limit, new clients wait in the listen backlog.
    let permit = Arc::clone(&connections).acquire_owned().await?;
    let tcp = match listener.accept().await {
        Ok((tcp, _)) => tcp,
        Err(err) => {
            eprintln!("accept failed: {err}");
            // Some errors persist, such as too many open files: don't spin.
            sleep(Duration::from_millis(100)).await;
            continue;
        }
    };
    let acceptor = acceptor.clone();
    tokio::spawn(async move {
        let _permit = permit; // Held until the connection ends.

        // A client that fails verification or authorization is rejected here.
        let handshake = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp));
        let Ok(Ok((mut stream, peer))) = handshake.await else { return };
        let Ok(id) = peer.require_spiffe_id() else { return };

        // Your protocol goes here. The timeout bounds all of it, so a client that
        // goes silent can't hold its place.
        let _ = timeout(EXCHANGE_TIMEOUT, async {
            stream.write_all(format!("hello, {id}\n").as_bytes()).await?;
            stream.shutdown().await
        })
        .await;
    });
}
```

What each limit covers, and HTTP and gRPC servers:
[integration recipes](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-tokio-0.8.1/docs/spiffe-rustls-integrations.md#server-limits).

A client that accepts only the server `spiffe://example.org/api`:

```rust
use rustls::pki_types::ServerName;
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

let source = X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;

let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;
let connector = TlsConnector::new(Arc::new(config));

// Sent as SNI only: the server is authenticated by its SPIFFE ID, not by this name.
let server_name = ServerName::try_from("127.0.0.1")?;
let connect = connector.connect_addr(server_name, "127.0.0.1:8443");
// Bounds the TCP connection and the handshake.
let (stream, peer) = timeout(Duration::from_secs(10), connect).await??;
println!("connected to {}", peer.require_spiffe_id()?);
// Read and write `stream`, with a timeout: a silent server would hold it.
```

`connect_addr` opens the TCP connection and runs the handshake; it takes a `SocketAddr`,
`"host:port"` or `(host, port)`. `connect` and `accept` take a stream you already have, which
can be any `AsyncRead + AsyncWrite + Unpin` transport.

## Peer identity

`PeerIdentity::spiffe_id()` returns `Option<&SpiffeId>`, and `require_spiffe_id()` returns an
error when there is none. With a `spiffe-rustls` mTLS configuration the ID is always present
on both sides, and it has been verified and authorized. On a server built with `tls_server`,
which requests no client certificate, it is `None`.

**Build the configurations with `spiffe-rustls`.** `TlsAcceptor::new` and `TlsConnector::new`
accept any rustls configuration, and `PeerIdentity` only reports the URI SAN of the certificate
the configured verifier let through. With another verifier, `require_spiffe_id()` can return
an ID that no trust bundle vouched for.

`PeerIdentity::new` builds a value for tests. To test whole handshakes without an agent, see
[Testing without SPIRE](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-tokio-0.8.1/docs/testing-without-spire.md).

## Errors

`accept`, `connect` and `connect_addr` return `Error::Rustls` when rustls rejects the
handshake, including a peer that failed verification or authorization, `Error::Io` for a
transport failure, and `Error::CertParse` when the handshake succeeded but the SPIFFE ID can't
be read from the peer's certificate. To read why a peer was rejected, see
[Handshake errors](https://docs.rs/spiffe-rustls/latest/spiffe_rustls/enum.Error.html#handshake-errors) in the `spiffe_rustls::Error` docs.

## Examples

The examples need a running SPIRE agent, `SPIFFE_ENDPOINT_SOCKET` set to the agent's Workload
API socket, and registration entries for both workloads. The server listens on
`127.0.0.1:8443`.

```bash
cargo run -p spiffe-rustls-tokio --example mtls_tcp_server
cargo run -p spiffe-rustls-tokio --example mtls_tcp_client
```

## Stability

`spiffe-rustls-tokio` follows SemVer as Cargo applies it, so `0.8.x` releases are compatible. A
compatible release can start to reject input only to fix a vulnerability or because the SPIFFE
specifications forbid that input. The MSRV is Rust 1.88. The
[stability and versioning policy](https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-tokio-0.8.1/STABILITY.md) has the release schedule and the rules for
deprecations.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
