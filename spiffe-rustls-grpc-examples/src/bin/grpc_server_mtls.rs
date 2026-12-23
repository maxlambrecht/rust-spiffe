#![expect(missing_docs, reason = "example")]
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

mod limited_stream;

use limited_stream::LimitedStream;
use spiffe::{TrustDomain, X509Source};
use spiffe_rustls::{authorizer, mtls_server, peer_spiffe_id, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::sleep;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt as _;
use tonic::{Request, Response, Status};
use tonic_rustls::server::{Connected, TlsConnectInfo};
use tonic_rustls::Server;

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
/// How long a connection may move no bytes in either direction. tonic-rustls 0.3 has
/// no handshake timeout: this ends a silent handshake, but not one that trickles
/// bytes. `grpc_server_mtls_incoming.rs` bounds both.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Has to be shorter than `IDLE_TIMEOUT`, to keep healthy idle clients connected.
const HTTP2_PING_INTERVAL: Duration = Duration::from_secs(20);

#[expect(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::clone_on_ref_ptr,
    clippy::default_trait_access,
    clippy::doc_markdown,
    clippy::missing_const_for_fn,
    clippy::missing_errors_doc,
    missing_docs,
    unused_qualifications
)]
pub mod helloworld {
    tonic::include_proto!("helloworld");
}

use helloworld::greeter_server::{Greeter, GreeterServer};
use helloworld::{HelloReply, HelloRequest};

/// tonic-rustls requires connection info; it adds the TLS session's own.
impl Connected for LimitedStream<TcpStream> {
    type ConnectInfo = ();

    fn connect_info(&self) {}
}

#[derive(Default)]
struct MyGreeter;

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(
        &self,
        request: Request<HelloRequest>,
    ) -> Result<Response<HelloReply>, Status> {
        // The verifier has already authenticated and authorized the caller. tonic-rustls
        // stores its own `TlsConnectInfo` type, which `Request::peer_certs` doesn't see.
        let caller = request
            .extensions()
            .get::<TlsConnectInfo<()>>()
            .and_then(TlsConnectInfo::peer_certs)
            .ok_or_else(|| Status::unauthenticated("no peer certificates"))
            .and_then(|certs| {
                peer_spiffe_id(&certs).map_err(|e| Status::unauthenticated(e.to_string()))
            })?;
        let name = request.into_inner().name;
        Ok(Response::new(HelloReply {
            message: format!("hello, {name}, caller {caller}"),
        }))
    }
}

/// Accepts TCP connections and sends them to tonic-rustls, which runs the TLS
/// handshakes. Its own accept loop has no connection limit, and stops serving on
/// an accept error such as too many open files.
#[expect(clippy::print_stderr, reason = "example")]
async fn accept_loop(listener: TcpListener, incoming: mpsc::Sender<LimitedStream<TcpStream>>) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // At the limit, new clients wait in the listen backlog.
    while let Ok(permit) = Arc::clone(&connections).acquire_owned().await {
        let tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                eprintln!("accept failed: {e}");
                // Some errors persist, such as too many open files: don't spin.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Holds the permit until the connection ends.
        let tcp = LimitedStream::new(tcp, permit, IDLE_TIMEOUT);
        if incoming.send(tcp).await.is_err() {
            return; // The server has stopped.
        }
    }
}

#[expect(clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Uses SPIFFE_ENDPOINT_SOCKET. Bound startup if the Workload API is unavailable.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // tonic-rustls always enables rustls's `ring` backend, so use it here too.
    let provider = Arc::new(ring_provider());

    // Accept every client in these trust domains.
    let allowed_trust_domains = [
        "example.org",
        // With federation, add others here, and replace the policy below with
        // `TrustDomainPolicy::allow_list`, which takes several.
    ];

    // Verify clients only against this trust domain's bundle, even if the source has
    // others. `TrustDomainPolicy::own_trust_domain()` follows the workload's own SVID
    // instead of a fixed name.
    let local_trust_domain: TrustDomain = "example.org".try_into()?;

    let server_cfg = mtls_server(
        source.clone(),
        authorizer::trust_domains(allowed_trust_domains)?,
    )
    .crypto_provider(provider)
    .trust_domain_policy(TrustDomainPolicy::only(local_trust_domain))
    .alpn_protocols(["h2"])
    .build()?;

    let addr = "127.0.0.1:50051";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("gRPC server listening on https://{addr}");
    eprintln!("Server configured to:");
    eprintln!("  - Accept clients from trust domains: example.org");
    eprintln!("  - Trust domain policy: only (example.org)");

    let (sender, incoming) = mpsc::channel(64);
    let accept = tokio::spawn(accept_loop(listener, sender));

    Server::builder()
        .tls_config(server_cfg)?
        .http2_keepalive_interval(Some(HTTP2_PING_INTERVAL))
        .add_service(GreeterServer::new(MyGreeter))
        .serve_with_incoming_shutdown(
            ReceiverStream::new(incoming).map(Ok::<_, std::io::Error>),
            async {
                let _unused: std::io::Result<()> = tokio::signal::ctrl_c().await;
            },
        )
        .await?;

    accept.abort();
    // Graceful for up to 30 seconds by default (`shutdown_timeout`), then aborts the
    // source's task and waits for it to end.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}

/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
fn ring_provider() -> rustls::crypto::CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}
