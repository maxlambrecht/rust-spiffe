# Using `spiffe-rustls` with axum, hyper, reqwest and tonic

`spiffe-rustls` builds plain `rustls::ClientConfig` and `rustls::ServerConfig` values, so
it works with any HTTP or gRPC stack that runs on rustls 0.23. This page shows how to
plug them into the common Rust stacks without an extra TLS integration crate.

The server recipes are complete, compiled examples in
[`spiffe-rustls-grpc-examples`](../spiffe-rustls-grpc-examples), which is not published.
The reqwest recipe needs a crate that the repository doesn't depend on, so it is a
snippet, checked against reqwest 0.13.5 but not compiled in CI.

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

Connections that are already open are not re-verified when the SVID, bundles or
authorizer change; only new handshakes use the new material. HTTP clients keep idle
connections in a pool, so cap their lifetime if a change must take effect quickly.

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
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net"] }
```

```rust
use axum::{extract::Extension, http::StatusCode, routing::get, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::sync::Arc;
use tower::ServiceExt as _;

async fn hello(Extension(peer): Extension<PeerIdentity>) -> Result<String, StatusCode> {
    // The verifier requires a SPIFFE ID, so this only fails closed if the
    // server is misconfigured, for example without client authentication.
    let Ok(id) = peer.require_spiffe_id() else {
        return Err(StatusCode::FORBIDDEN);
    };
    Ok(format!("hello, {id}\n"))
}

let source = spiffe::X509Source::new().await?;
let config = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .alpn_protocols([b"h2".as_ref(), b"http/1.1".as_ref()])
    .build()?;
let acceptor = TlsAcceptor::new(Arc::new(config));
let app = Router::new().route("/", get(hello));

let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
loop {
    let (tcp, _) = listener.accept().await?;
    let (acceptor, app) = (acceptor.clone(), app.clone());
    tokio::spawn(async move {
        // A rejected client fails here, before any request is read.
        let Ok((stream, peer)) = acceptor.accept(tcp).await else { return };
        let app = app.map_request(move |mut request: axum::extract::Request<_>| {
            request.extensions_mut().insert(peer.clone());
            request
        });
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
```

```rust
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};

let source = spiffe::X509Source::new().await?;
let tls = mtls_client(
    source.clone(),
    authorizer::exact(["spiffe://example.org/api"])?,
)
.trust_domain_policy(TrustDomainPolicy::own_trust_domain())
.alpn_protocols([b"h2".as_ref(), b"http/1.1".as_ref()])
.build()?;

let client = reqwest::Client::builder()
    .tls_backend_preconfigured(tls)
    .build()?;
let body = client.get("https://127.0.0.1:8443/").send().await?.text().await?;
```

* Pass the `ClientConfig` itself, not an `Arc`. reqwest recognizes the configuration by
  its type: if reqwest's rustls is a different version, `build()` fails with
  "Unknown TLS backend passed to `use_preconfigured_tls`".
* reqwest's default `rustls` feature uses aws-lc-rs, as `spiffe-rustls` does by
  default. To use ring instead, enable reqwest's `rustls-no-provider` feature with
  `default-features = false`, and `spiffe-rustls`'s `ring` feature.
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

An accept loop runs each handshake in its own task and sends the finished connections
into a `tokio::sync::mpsc` channel; the receiving end, wrapped in
`tokio_stream::wrappers::ReceiverStream`, is the incoming stream:

```rust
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
use tonic::transport::{Endpoint, Uri};

let config = mtls_client(source.clone(), authorizer::exact(["spiffe://example.org/api"])?)
    .alpn_protocols([b"h2"])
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
    .connect_with_connector(connect)
    .await?;
```

Use an `http` URI: with one of tonic's own TLS features enabled, an `https` URI makes
tonic expect a TLS configuration of its own and fail.

### With `tonic-rustls`

The third-party [`tonic-rustls`](https://crates.io/crates/tonic-rustls) crate takes the
configurations directly: `Server::builder().tls_config(server_config)?` and
`Endpoint::from(uri).tls_config(client_config)?`. It always enables rustls's `ring`
backend; see the [gRPC section of the README](../spiffe-rustls/README.md#grpc-tonic-rustls)
for the feature setup. Its servers store their own connection info type, so
`tonic::Request::peer_certs` sees no certificates; read
`tonic_rustls::server::TlsConnectInfo` from the request extensions instead, as
[`grpc_server_mtls.rs`](../spiffe-rustls-grpc-examples/src/bin/grpc_server_mtls.rs) does.
