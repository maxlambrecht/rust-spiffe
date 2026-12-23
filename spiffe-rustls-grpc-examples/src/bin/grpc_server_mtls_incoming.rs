//! gRPC mTLS server with tonic and no TLS crate for tonic.
//!
//! `spiffe-rustls-tokio` runs the handshake and returns the peer's SPIFFE ID.
//! The connections go to tonic through `Server::serve_with_incoming`, and the
//! peer identity reaches each request as a request extension.
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

mod limited_stream;

use limited_stream::LimitedStream;
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt as _;
use tonic::transport::server::Connected;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection may move no bytes in either direction.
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

/// A TLS connection whose client the `spiffe-rustls` verifier authenticated
/// and authorized.
struct SpiffeConnection {
    stream: tokio_rustls::server::TlsStream<LimitedStream<TcpStream>>,
    peer: PeerIdentity,
}

/// tonic adds the `ConnectInfo` of a connection to the extensions of each of
/// its requests.
impl Connected for SpiffeConnection {
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.peer.clone()
    }
}

impl AsyncRead for SpiffeConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SpiffeConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct MyGreeter;

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(
        &self,
        request: Request<HelloRequest>,
    ) -> Result<Response<HelloReply>, Status> {
        let caller = request
            .extensions()
            .get::<PeerIdentity>()
            .and_then(PeerIdentity::spiffe_id)
            .ok_or_else(|| Status::unauthenticated("no peer SPIFFE ID"))?
            .clone();
        let name = request.into_inner().name;
        Ok(Response::new(HelloReply {
            message: format!("hello, {name}, caller {caller}"),
        }))
    }
}

/// Accepts TCP connections and sends each completed TLS handshake to tonic,
/// until tonic stops reading them. Handshakes run in their own tasks, so a
/// slow client does not hold up others.
#[expect(clippy::print_stderr, reason = "example")]
async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    incoming: mpsc::Sender<SpiffeConnection>,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // At the limit, new clients wait in the listen backlog.
    while let Ok(permit) = Arc::clone(&connections).acquire_owned().await {
        let (tcp, addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("accept failed: {e}");
                // Some errors persist, such as too many open files: don't spin.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Holds the permit until the connection ends.
        let tcp = LimitedStream::new(tcp, permit, IDLE_TIMEOUT);
        let (acceptor, incoming) = (acceptor.clone(), incoming.clone());
        drop(tokio::spawn(async move {
            match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok((stream, peer))) => {
                    // The server has stopped if the receiver is gone.
                    let _closed = incoming.send(SpiffeConnection { stream, peer }).await;
                }
                Ok(Err(e)) => eprintln!("TLS handshake with {addr} failed: {e}"),
                Err(_) => eprintln!("TLS handshake with {addr} timed out"),
            }
        }));
    }
}

#[expect(clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Env-driven Workload API connection (SPIFFE_ENDPOINT_SOCKET). Fails after 30
    // seconds without an SVID; `X509Source::new()` waits without a bound.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // Accepts every client in the trust domain `example.org`.
    let server_cfg = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        .alpn_protocols(["h2"])
        .build()?;

    let addr = "127.0.0.1:50051";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("gRPC server listening on https://{addr}");

    let (sender, incoming) = mpsc::channel(64);
    let accept = tokio::spawn(accept_loop(
        listener,
        TlsAcceptor::new(Arc::new(server_cfg)),
        sender,
    ));

    Server::builder()
        .http2_keepalive_interval(Some(HTTP2_PING_INTERVAL))
        .add_service(GreeterServer::new(MyGreeter))
        .serve_with_incoming_shutdown(
            ReceiverStream::new(incoming).map(Ok::<_, io::Error>),
            async {
                let _unused: io::Result<()> = tokio::signal::ctrl_c().await;
            },
        )
        .await?;

    accept.abort();
    // Waits up to the builder's shutdown_timeout (30 s by default), then requests
    // an abort and keeps waiting for the background task to finish.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}
