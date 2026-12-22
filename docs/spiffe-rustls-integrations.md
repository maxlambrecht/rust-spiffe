# Using `spiffe-rustls` with tokio-rustls, axum, hyper, reqwest and tonic

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.0`.

`spiffe-rustls` builds plain `rustls::ClientConfig` and `rustls::ServerConfig` values, so
it works with `tokio-rustls` and with any HTTP or gRPC stack that runs on rustls 0.23.
This page shows how to plug them into the common Rust stacks without an extra TLS
integration crate.

The axum, hyper and tonic server recipes are complete, compiled examples in
[`spiffe-rustls-grpc-examples`](../spiffe-rustls-grpc-examples), which is not published.
The tokio-rustls and reqwest recipes are snippets, checked against `tokio-rustls` 0.26.6
and reqwest 0.13.5 but not compiled in CI.

## What every integration needs

* **One rustls.** The stack must use rustls 0.23, the version `spiffe-rustls` builds
  its configurations for. `cargo tree -i rustls` should list a single 0.23 copy.
* **ALPN.** Set the protocols the stack speaks with `alpn_protocols(...)`: `h2` for
  gRPC, and `h2` and `http/1.1` for an HTTP server that serves both. The built
  configurations set none by default.
* **A crypto provider.** Each built configuration needs one; see
  [Crypto provider](../spiffe-rustls/README.md#crypto-provider). A stack that enables
  rustls's `ring` feature next to the default `aws-lc-rs` needs a provider passed with
  `crypto_provider(...)` or installed as the process default.
* **Any TLS server name.** The verifier identifies the server by the SPIFFE ID in its
  X.509-SVID and ignores the TLS server name, so a client can connect to an IP address
  or a name the certificate doesn't list. No DNS name or `/etc/hosts` entry is needed.
* **The peer's SPIFFE ID, if handlers need it.** The verifier has authenticated and
  authorized the peer before the connection reaches the HTTP stack. Read the SPIFFE ID
  from the connection, with `spiffe_rustls_tokio::TlsAcceptor`, which returns a
  `PeerIdentity`, or with `spiffe_rustls::peer_spiffe_id` on the connection's
  `peer_certificates()`, and pass it to the handlers as a request extension.
* **Bounded waits.** `X509Source::new()` waits for the agent without a bound, and neither
  `tokio-rustls` nor `spiffe-rustls` sets a handshake deadline, so the recipes set both.
  A peer can also go silent after the handshake: put a timeout around your own reads,
  writes and RPCs. The axum and tonic servers here keep such a connection open. A
  handshake timeout doesn't limit how many connections are open; cap those too, for
  example with a `tokio::sync::Semaphore`.

Connections that are already open are not re-verified when the SVID, bundles or
authorizer change; only new handshakes use the new material. HTTP clients keep idle
connections in a pool, so cap their lifetime if a change must take effect quickly.

## tokio-rustls

For a protocol of your own over TCP, wrap the built configurations in `tokio-rustls`
directly. `spiffe_rustls::peer_spiffe_id` reads the peer's SPIFFE ID from the
established connection, so no other crate is needed.
[`spiffe-rustls-tokio`](../spiffe-rustls-tokio) does the same in one call, `accept` or
`connect`, which returns the stream and the peer's `PeerIdentity` together.

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "time"] }
tokio-rustls = { version = "0.26", default-features = false }
```

`tokio-rustls` 0.26 is the release line for rustls 0.23.

```rust
use spiffe_rustls::{authorizer, mtls_server, peer_spiffe_id, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
let config = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;
let acceptor = TlsAcceptor::from(Arc::new(config));
let listener = TcpListener::bind("0.0.0.0:8443").await?;

loop {
    let (tcp, addr) = match listener.accept().await {
        Ok(accepted) => accepted,
        Err(err) => {
            eprintln!("accept failed: {err}");
            // Some errors persist, such as too many open files: don't spin.
            sleep(Duration::from_millis(100)).await;
            continue;
        }
    };
    let acceptor = acceptor.clone();
    tokio::spawn(async move {
        // Fails unless the client's SVID verifies and the authorizer accepts it.
        let tls = match timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(err)) => {
                eprintln!("handshake with {addr} failed: {err}");
                return;
            }
            Err(_) => {
                eprintln!("handshake with {addr} timed out");
                return;
            }
        };
        // The verifier has already authenticated and authorized this certificate.
        let (_, conn) = tls.get_ref();
        let Ok(client) = peer_spiffe_id(conn.peer_certificates().unwrap_or_default()) else {
            return;
        };
        println!("accepted {client}");
        // ... read and write `tls`, with a timeout ...
    });
}
```

The client side, with the same `source`:

```rust
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .build()?;
let connector = TlsConnector::from(Arc::new(config));

// The server is identified by its SPIFFE ID, not by this name.
let server_name = ServerName::try_from("10.0.0.7")?;
let tls = timeout(Duration::from_secs(10), async {
    let tcp = TcpStream::connect("10.0.0.7:8443").await?;
    connector.connect(server_name, tcp).await
})
.await??;
// ... read and write `tls`, with a timeout ...
```

`TrustDomainPolicy::own_trust_domain()` verifies peers only against the bundle of the
workload's own trust domain. Without it, the configurations verify against every bundle
the Workload API delivers, which a federated deployment needs; the authorizer still
decides which SPIFFE IDs are accepted.

Call `peer_spiffe_id` only on a connection that a `spiffe-rustls` verifier accepted. It
reads the certificate and checks nothing, so on a connection configured with any other
verifier the ID it returns is unauthenticated.

## axum or hyper server

Accept with `spiffe_rustls_tokio::TlsAcceptor` and serve each connection with
hyper-util's `auto::Builder`, which speaks HTTP/1.1 and HTTP/2. The acceptor returns the
client's `PeerIdentity`; adding it to every request of the connection lets an axum
handler take it as an `Extension`. Full example:
[`axum_server_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/axum_server_mtls.rs).

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
spiffe-rustls-tokio = "0.8"
axum = "0.8"
hyper-util = { version = "0.1", features = ["tokio", "server-auto", "service", "http1", "http2"] }
tower = { version = "0.5", features = ["util"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "time"] }
```

```rust
use axum::{extract::Extension, http::StatusCode, routing::get, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tower::ServiceExt as _;

async fn hello(Extension(peer): Extension<PeerIdentity>) -> Result<String, StatusCode> {
    // The verifier requires a SPIFFE ID, so this only fails closed if the
    // server is misconfigured, for example without client authentication.
    let Ok(id) = peer.require_spiffe_id() else {
        return Err(StatusCode::FORBIDDEN);
    };
    Ok(format!("hello, {id}\n"))
}

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
let config = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .alpn_protocols(["h2", "http/1.1"])
    .build()?;
let acceptor = TlsAcceptor::new(Arc::new(config));
let app = Router::new().route("/", get(hello));

let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
loop {
    let tcp = match listener.accept().await {
        Ok((tcp, _)) => tcp,
        Err(err) => {
            eprintln!("accept failed: {err}");
            // Some errors persist, such as too many open files: don't spin.
            sleep(Duration::from_millis(100)).await;
            continue;
        }
    };
    let (acceptor, app) = (acceptor.clone(), app.clone());
    tokio::spawn(async move {
        // A rejected or too slow client fails here, before any request is read.
        let handshake = timeout(Duration::from_secs(10), acceptor.accept(tcp));
        let Ok(Ok((stream, peer))) = handshake.await else { return };
        let app = app.map_request(move |mut request: axum::extract::Request<_>| {
            request.extensions_mut().insert(peer.clone());
            request
        });
        // No timeout here: a client that goes silent now keeps its connection open.
        let _ = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
            .await;
    });
}
```

With hyper alone, pass any hyper service, such as `hyper::service::service_fn`, to
`serve_connection` instead of the axum router.

## reqwest client

reqwest takes a rustls `ClientConfig` through `tls_backend_preconfigured`
(`use_preconfigured_tls` in reqwest 0.12). It uses the configuration as given, ALPN
included.

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
reqwest = "0.13"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use std::time::Duration;

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
let tls = mtls_client(
    source.clone(),
    authorizer::exact(["spiffe://example.org/api"])?,
)
.trust_domain_policy(TrustDomainPolicy::own_trust_domain())
.alpn_protocols(["h2", "http/1.1"])
.build()?;

let client = reqwest::Client::builder()
    .tls_backend_preconfigured(tls)
    .https_only(true)
    // Per request, from connecting to the end of the response body.
    .timeout(Duration::from_secs(30))
    .build()?;
let body = client.get("https://127.0.0.1:8443/").send().await?.text().await?;
```

* Pass the `ClientConfig` itself, not an `Arc`. reqwest recognizes the configuration by
  its type: if reqwest's rustls is a different version, `build()` fails with
  "Unknown TLS backend passed to `use_preconfigured_tls`".
* reqwest's default `rustls` feature uses aws-lc-rs, as `spiffe-rustls` does by
  default. To use ring instead, enable reqwest's `rustls-no-provider` feature with
  `default-features = false`, and `spiffe-rustls`'s `ring` feature.
* `https_only(true)` makes reqwest refuse plain `http://` URLs, including redirect
  targets.
* Build one `reqwest::Client` and reuse it. Each new connection runs a full handshake
  with the source's current material.

## tonic server

tonic's `Server::serve_with_incoming` serves connections from any stream of I/O objects
that implement tonic's `Connected` trait. Accept with `spiffe_rustls_tokio::TlsAcceptor`
and wrap each TLS stream in a type whose `ConnectInfo` is the client's `PeerIdentity`:
tonic adds it to the extensions of every request on the connection. Full example:
[`grpc_server_mtls_incoming.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_server_mtls_incoming.rs).

```rust
use spiffe_rustls_tokio::PeerIdentity;
use tokio::net::TcpStream;
use tonic::transport::server::Connected;

/// A TLS connection whose client the spiffe-rustls verifier accepted.
struct SpiffeConnection {
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: PeerIdentity,
}

impl Connected for SpiffeConnection {
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> PeerIdentity {
        self.peer.clone()
    }
}

// SpiffeConnection also implements AsyncRead and AsyncWrite by forwarding to `stream`.
```

An accept loop logs accept errors and continues, runs each handshake in its own task
under `tokio::time::timeout`, and sends the finished connections
into a `tokio::sync::mpsc` channel; the receiving end, wrapped in
`tokio_stream::wrappers::ReceiverStream`, is the incoming stream:

```rust
// No timeout here: a client that goes silent after the handshake keeps its
// connection open.
Server::builder()
    .add_service(GreeterServer::new(MyGreeter))
    .serve_with_incoming(ReceiverStream::new(incoming).map(Ok::<_, std::io::Error>))
    .await?;
```

A handler reads the caller with
`request.extensions().get::<PeerIdentity>().and_then(PeerIdentity::spiffe_id)`.

## tonic client

tonic's `Endpoint::connect_with_connector` takes a connector service that opens each
connection. Run the handshake there with `spiffe_rustls_tokio::TlsConnector`. Full
example:
[`grpc_client_mtls_connector.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_client_mtls_connector.rs).

```rust
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use spiffe_rustls::{authorizer, mtls_client};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::{Endpoint, Uri};

let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .alpn_protocols(["h2"])
    .build()?;
let connector = TlsConnector::new(Arc::new(config));

let connect = tower::service_fn(move |uri: Uri| {
    let connector = connector.clone();
    async move {
        let host = uri.host().ok_or("the URI has no host")?;
        let port = uri.port_u16().ok_or("the URI has no port")?;
        let server_name = ServerName::try_from(host)?.to_owned();
        let (stream, _server) = connector.connect_addr(server_name, (host, port)).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(TokioIo::new(stream))
    }
});

// `http`, because the connector runs TLS, not tonic.
let channel = Endpoint::from_static("http://127.0.0.1:50051")
    // Applies to the connector, so it bounds each TCP connection and handshake,
    // reconnects included.
    .connect_timeout(Duration::from_secs(10))
    .connect_with_connector(connect)
    .await?;
```

Use an `http` URI: with one of tonic's own TLS features enabled, an `https` URI makes
tonic expect a TLS configuration of its own and fail.

`connect_timeout` doesn't cover the RPCs, so wrap each one in `tokio::time::timeout`, as
the full example does.

### With `tonic-rustls`

The third-party [`tonic-rustls`](https://crates.io/crates/tonic-rustls) crate takes the
configurations directly: `Server::builder().tls_config(server_config)?` and
`Endpoint::from(uri).tls_config(client_config)?`. It always enables rustls's `ring`
backend; see the [gRPC section of the README](../spiffe-rustls/README.md#grpc-tonic-rustls)
for the feature setup. Its servers store their own connection info type, so
`tonic::Request::peer_certs` sees no certificates; read
`tonic_rustls::server::TlsConnectInfo` from the request extensions instead, as
[`grpc_server_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_server_mtls.rs) does.

In `tonic-rustls` 0.3, the server has no handshake timeout, and an accept error such as
too many open files makes it stop serving and return without an error. To avoid both,
accept the connections yourself as in [tonic server](#tonic-server).

The client's `connect_timeout` covers only the TCP connection, so wrap `connect()` in
`tokio::time::timeout`. That bounds the first connection only: when the channel reconnects
later, the RPC waits for the new TLS handshake, which can stall. Wrap each RPC in
`tokio::time::timeout` too, as
[`grpc_client_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_client_mtls.rs) does.
`Request::set_timeout` and `Endpoint::timeout` don't bound that wait, because in
`tonic-rustls` 0.3 they start only once the connection is ready.
