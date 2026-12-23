# Using `spiffe-rustls` with tokio-rustls, axum, hyper, reqwest and tonic

> This page describes the `main` branch. For a released version, open it at that release's [tag](https://github.com/maxlambrecht/rust-spiffe/tags), for example `spiffe-0.20.1`.

`spiffe-rustls` builds plain `rustls::ClientConfig` and `rustls::ServerConfig` values, so
it works with `tokio-rustls` and with any HTTP or gRPC stack that runs on rustls 0.23.
This page shows how to plug them into the common Rust stacks without an extra TLS
integration crate.

The server recipes are complete programs, except where they say what they leave out. The
client recipes are the body of an async function that returns
`Result<(), Box<dyn std::error::Error>>`.

The axum and tonic recipes come from the example programs in
[`spiffe-rustls-grpc-examples`](../spiffe-rustls-grpc-examples), which is not published.
CI builds those programs and every recipe on this page with the dependencies shown here.
To test your integration without an agent, see [Testing without SPIRE](testing-without-spire.md).

## What every integration needs

* **One rustls.** The stack must use rustls 0.23, the version `spiffe-rustls` builds
  its configurations for. `cargo tree -i rustls` should list a single 0.23 copy.
* **ALPN.** Set the protocols the stack speaks with `alpn_protocols(...)`: `h2` for
  gRPC, and `h2` and `http/1.1` for an HTTP server that serves both. The built
  configurations set none by default.
* **A crypto provider.** With its default features, `spiffe-rustls` uses `aws-lc-rs` unless
  you pass a provider or install a process default, also when the stack enables `ring` on
  rustls. To choose another one, see
  [Crypto provider](../spiffe-rustls/README.md#crypto-provider).
* **Any TLS server name.** The verifier identifies the server by the SPIFFE ID in its
  X.509-SVID and ignores the TLS server name, so a client can connect to an IP address
  or a name the certificate doesn't list. No DNS name or `/etc/hosts` entry is needed.
* **The peer's SPIFFE ID, if handlers need it.** The verifier has authenticated and
  authorized the peer before the connection reaches the HTTP stack. Read the SPIFFE ID
  from the connection, with `spiffe_rustls_tokio::TlsAcceptor`, which returns a
  `PeerIdentity`, or with `spiffe_rustls::peer_spiffe_id` on the connection's
  `peer_certificates()`, and pass it to the handlers as a request extension.
* **Bounded waits.** `X509Source::new()` waits for the agent without a timeout, and
  neither `tokio-rustls` nor `spiffe-rustls` sets a handshake deadline, so the recipes
  set both. A peer can also go silent later: put a timeout around your own reads, writes
  and RPCs.
* **Limits, on a server.** See [Server limits](#server-limits).

Connections that are already open are not re-verified when the SVID, bundles or
authorizer change; only new handshakes use the new material. HTTP clients keep idle
connections in a pool, so cap their lifetime if a change must take effect quickly.

### Server limits

Every server here sets the limits that apply to its protocol, except the handshake timeout
[with `tonic-rustls`](#with-tonic-rustls). The values in the recipes are examples.

| Limit | Bounds | Doesn't bound |
| --- | --- | --- |
| Connections: a `Semaphore` permit, taken before `accept` and held until the connection ends | Open connections, handshakes included. At the limit, new clients wait in the listen backlog | Connections per client, or requests per connection |
| Handshake timeout | The whole TLS handshake | Anything after it |
| Idle timeout, in the axum and tonic servers. The TCP server bounds the whole exchange instead | A connection that moves no bytes in either direction, in any phase | A client that keeps sending a few bytes, or keeps answering HTTP/2 pings |
| HTTP/2 keep-alive | A client that stops answering pings | A client that never starts HTTP/2: hyper 1.13 sends no ping before the client's connection preface |
| HTTP/1.1 header timeout | The wait for a complete request head, on an idle connection too | Request and response bodies |

The idle timeout is [`LimitedStream`](../spiffe-rustls-grpc-examples/src/bin/limited_stream/mod.rs),
a small wrapper around the TCP stream that also holds the permit. It needs only tokio:
copy the file into your crate as `src/limited_stream.rs`.

Keep the connection limit below the open-file limit of the process. It protects the
server's memory and file descriptors, not its availability: all clients share it, so one
client can still take every place. Without an accepted X.509-SVID, it holds each for one
handshake timeout at most, or [with `tonic-rustls`](#with-tonic-rustls) for as long as it
keeps sending bytes. With one, it holds them for as long as it stays active.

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
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "io-util", "sync", "time"] }
tokio-rustls = { version = "0.26", default-features = false }
```

`tokio-rustls` 0.26 is the release line for rustls 0.23.

```rust
use spiffe_rustls::{authorizer, mtls_server, peer_spiffe_id, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds the whole exchange, so a client that goes silent can't hold its place.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Your protocol goes here. This one echoes up to 1 KiB.
async fn exchange(mut tls: TlsStream<TcpStream>) -> std::io::Result<()> {
    let mut buf = [0; 1024];
    let n = tls.read(&mut buf).await?;
    tls.write_all(&buf[..n]).await?;
    tls.shutdown().await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = spiffe::X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;
    // Accepts every client in the trust domain `example.org`.
    let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        .build()?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("0.0.0.0:8443").await?;

    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // At the limit, new clients wait in the listen backlog.
        let permit = Arc::clone(&connections).acquire_owned().await?;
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
            let _permit = permit; // Held until the connection ends.

            // Fails unless the client's SVID verifies and the authorizer accepts it.
            let tls = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => return eprintln!("handshake with {addr} failed: {err}"),
                Err(_) => return eprintln!("handshake with {addr} timed out"),
            };
            // The verifier has already authenticated and authorized this certificate.
            let (_, conn) = tls.get_ref();
            let Ok(client) = peer_spiffe_id(conn.peer_certificates().unwrap_or_default()) else {
                return;
            };
            println!("accepted {client}");
            match timeout(EXCHANGE_TIMEOUT, exchange(tls)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => eprintln!("exchange with {client} failed: {err}"),
                Err(_) => eprintln!("exchange with {client} timed out"),
            }
        });
    }
}
```

For a protocol with long connections, put the timeout around each read and write instead.

The client side, with the same dependencies:

```rust
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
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
handler take it as an `Extension`. The recipe needs
[`limited_stream.rs`](#server-limits). The full example,
[`axum_server_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/axum_server_mtls.rs), adds
error messages and shutdown, and builds with the same dependencies.

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
spiffe-rustls-tokio = "0.8"
axum = "0.8"
hyper-util = { version = "0.1", features = ["tokio", "server-auto", "service", "http1", "http2"] }
tower = { version = "0.5", features = ["util"] }
# The full example also uses `signal`.
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "signal", "sync", "time"] }
```

```rust
mod limited_stream;

use axum::{extract::Extension, http::StatusCode, routing::get, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use limited_stream::LimitedStream;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use tower::ServiceExt as _;

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may move no bytes in either direction. An HTTP/1.1
/// response has to start within it; HTTP/2 pings count as bytes.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Has to be shorter than `IDLE_TIMEOUT`, to keep healthy idle clients connected.
const HTTP2_PING_INTERVAL: Duration = Duration::from_secs(20);

async fn hello(Extension(peer): Extension<PeerIdentity>) -> Result<String, StatusCode> {
    // The verifier requires a SPIFFE ID, so this only fails closed if the
    // server is misconfigured, for example without client authentication.
    let Ok(id) = peer.require_spiffe_id() else {
        return Err(StatusCode::FORBIDDEN);
    };
    Ok(format!("hello, {id}\n"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = spiffe::X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;
    // Accepts every client in the trust domain `example.org`.
    let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        .alpn_protocols(["h2", "http/1.1"])
        .build()?;
    let acceptor = TlsAcceptor::new(Arc::new(config));
    let app = Router::new().route("/", get(hello));

    let mut http = auto::Builder::new(TokioExecutor::new());
    http.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30));
    http.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(HTTP2_PING_INTERVAL);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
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
        // Holds the permit until the connection ends.
        let tcp = LimitedStream::new(tcp, permit, IDLE_TIMEOUT);
        let (acceptor, app, http) = (acceptor.clone(), app.clone(), http.clone());
        tokio::spawn(async move {
            // A rejected or too slow client fails here, before any request is read.
            let handshake = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp));
            let Ok(Ok((stream, peer))) = handshake.await else { return };
            let app = app.map_request(move |mut request: axum::extract::Request<_>| {
                request.extensions_mut().insert(peer.clone());
                request
            });
            let _ = http
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
                .await;
        });
    }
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
tonic adds it to the extensions of every request on the connection.

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
spiffe-rustls-tokio = "0.8"
tonic = "0.14"
tonic-prost = "0.14"
prost = "0.14"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "signal", "sync", "time"] }
tokio-rustls = { version = "0.26", default-features = false }
tokio-stream = { version = "0.1", default-features = false }

[build-dependencies]
tonic-prost-build = "0.14"
```

The generated code needs `protoc` at build time: install it, or set `PROTOC` to its path.

These are the parts that matter. The block above builds the full example,
[`grpc_server_mtls_incoming.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_server_mtls_incoming.rs),
with [`limited_stream.rs`](#server-limits) and the crate's
[`build.rs`](../spiffe-rustls-grpc-examples/build.rs) and
[`helloworld.proto`](../spiffe-rustls-grpc-examples/proto/helloworld.proto).

```rust
/// A TLS connection whose client the spiffe-rustls verifier accepted.
struct SpiffeConnection {
    stream: tokio_rustls::server::TlsStream<LimitedStream<TcpStream>>,
    peer: PeerIdentity,
}

impl Connected for SpiffeConnection {
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> PeerIdentity {
        self.peer.clone()
    }
}

// SpiffeConnection also implements AsyncRead and AsyncWrite by forwarding to `stream`.

/// Sends each completed TLS handshake to tonic.
async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    incoming: mpsc::Sender<SpiffeConnection>,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // At the limit, new clients wait in the listen backlog.
    while let Ok(permit) = Arc::clone(&connections).acquire_owned().await {
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(err) => {
                eprintln!("accept failed: {err}");
                // Some errors persist, such as too many open files: don't spin.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Holds the permit until the connection ends.
        let tcp = LimitedStream::new(tcp, permit, IDLE_TIMEOUT);
        let (acceptor, incoming) = (acceptor.clone(), incoming.clone());
        tokio::spawn(async move {
            // A rejected or too slow client fails here, before tonic sees it.
            let handshake = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp));
            let Ok(Ok((stream, peer))) = handshake.await else { return };
            let _ = incoming.send(SpiffeConnection { stream, peer }).await;
        });
    }
}

// In `main`, with a `TlsAcceptor` whose configuration sets `alpn_protocols(["h2"])`:
let (sender, incoming) = mpsc::channel(64);
tokio::spawn(accept_loop(listener, acceptor, sender));
Server::builder()
    // Has to be shorter than `IDLE_TIMEOUT`, to keep healthy idle clients connected.
    .http2_keepalive_interval(Some(HTTP2_PING_INTERVAL))
    .add_service(GreeterServer::new(MyGreeter))
    .serve_with_incoming(ReceiverStream::new(incoming).map(Ok::<_, std::io::Error>))
    .await?;
```

A handler reads the caller with
`request.extensions().get::<PeerIdentity>().and_then(PeerIdentity::spiffe_id)`.

## tonic client

tonic's `Endpoint::connect_with_connector` takes a connector service that opens each
connection. Run the handshake there with `spiffe_rustls_tokio::TlsConnector`. The recipe
ends with a tonic `Channel` for your generated client. The full example,
[`grpc_client_mtls_connector.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_client_mtls_connector.rs),
adds an RPC and builds with the same dependencies, and the `build.rs`, proto file and
`protoc` of the [server](#tonic-server).

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = "0.12"
spiffe-rustls-tokio = "0.8"
tonic = "0.14"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time"] }
hyper-util = { version = "0.1", features = ["tokio"] }
tower = { version = "0.5", features = ["util"] }
# For `ServerName`, which `connect_addr` takes.
rustls = { version = "0.23", default-features = false, features = ["std"] }
# For the generated client.
tonic-prost = "0.14"
prost = "0.14"

[build-dependencies]
tonic-prost-build = "0.14"
```

```rust
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::{Endpoint, Uri};

let source = spiffe::X509Source::builder()
    .initial_sync_timeout(Duration::from_secs(30))
    .build()
    .await?;
let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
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
backend, so use `ring` in `spiffe-rustls` too, to build only one; see
[Crypto provider](../spiffe-rustls/README.md#crypto-provider).

```toml
[dependencies]
spiffe = { version = "0.20", features = ["x509-source"] }
spiffe-rustls = { version = "0.12", default-features = false, features = ["ring"] }
rustls = { version = "0.23", default-features = false, features = ["ring"] }
tonic = "0.14"
tonic-rustls = "0.3"
tonic-prost = "0.14"
prost = "0.14"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "signal", "sync", "time"] }
tokio-stream = { version = "0.1", default-features = false }

[build-dependencies]
tonic-prost-build = "0.14"
```

The block builds both full examples,
[`grpc_server_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_server_mtls.rs), which
also needs [`limited_stream.rs`](#server-limits), and
[`grpc_client_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_client_mtls.rs), with
the `build.rs`, proto file and `protoc` of the [tonic server](#tonic-server).

In `tonic-rustls` 0.3:

* `Server::serve` has no connection limit and no handshake timeout, and stops serving,
  without an error, on an accept error such as too many open files. The example runs its
  own accept loop and passes `LimitedStream`s to `serve_with_incoming`. The idle timeout
  ends a handshake that goes silent, but not one that keeps sending a few bytes, so a
  client without an X.509-SVID can hold a place. The [tonic server](#tonic-server) recipe
  bounds the whole handshake.
* The server stores its own connection info type, so `tonic::Request::peer_certs` sees no
  certificates. Read `tonic_rustls::server::TlsConnectInfo` from the request extensions
  instead, as the example does.
* The client's `connect_timeout` covers only the TCP connection, so wrap `connect()` in
  `tokio::time::timeout`. That bounds the first connection only: when the channel
  reconnects later, the RPC waits for the new TLS handshake, which can stall. Wrap each RPC
  in `tokio::time::timeout` too. `Request::set_timeout` and `Endpoint::timeout` don't bound
  that wait, because they start only once the connection is ready.
