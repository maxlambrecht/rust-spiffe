//! HTTPS mTLS server with axum and hyper, and no TLS crate for either.
//!
//! `spiffe-rustls-tokio` runs the handshake and returns the client's SPIFFE ID,
//! hyper serves HTTP/1.1 or HTTP/2 on the connection, and each request carries
//! the client's identity as an extension for the handlers.
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

mod limited_stream;

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use limited_stream::LimitedStream;
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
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

/// Runs after the `spiffe-rustls` verifier has authenticated and authorized
/// the client.
async fn hello(Extension(peer): Extension<PeerIdentity>) -> Result<String, StatusCode> {
    // The verifier requires a SPIFFE ID, so this only fails closed if the
    // server is misconfigured, for example without client authentication.
    let Ok(id) = peer.require_spiffe_id() else {
        return Err(StatusCode::FORBIDDEN);
    };
    Ok(format!("hello, {id}\n"))
}

#[expect(clippy::print_stderr, reason = "example")]
#[expect(
    clippy::significant_drop_tightening,
    reason = "the connection holds the permit"
)]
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
        // Offer both HTTP versions; hyper serves whichever the client picks.
        .alpn_protocols(["h2", "http/1.1"])
        .build()?;
    let acceptor = TlsAcceptor::new(Arc::new(server_cfg));

    let app = Router::new().route("/", get(hello));

    let mut http = auto::Builder::new(TokioExecutor::new());
    http.http1()
        .timer(TokioTimer::new())
        // From the end of the previous request to the end of the next one's headers.
        .header_read_timeout(Duration::from_secs(30));
    http.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(HTTP2_PING_INTERVAL);

    let addr = "127.0.0.1:8443";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("HTTPS server listening on https://{addr}");

    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        // At the limit, new clients wait in the listen backlog.
        let permit = tokio::select! {
            permit = Arc::clone(&connections).acquire_owned() => permit?,
            _ = &mut shutdown => break,
        };
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = &mut shutdown => break,
        };
        let (tcp, client_addr) = match accepted {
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
        let (acceptor, app, http) = (acceptor.clone(), app.clone(), http.clone());
        drop(tokio::spawn(async move {
            let (stream, peer) = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(accepted)) => accepted,
                Ok(Err(e)) => {
                    eprintln!("TLS handshake with {client_addr} failed: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("TLS handshake with {client_addr} timed out");
                    return;
                }
            };
            // Every request on this connection comes from the same client.
            let app = app.map_request(move |mut request: axum::extract::Request<_>| {
                let _previous = request.extensions_mut().insert(peer.clone());
                request
            });
            if let Err(e) = http
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
                .await
            {
                eprintln!("connection from {client_addr} failed: {e}");
            }
        }));
    }

    // Waits up to the builder's shutdown_timeout (30 s by default), then requests
    // an abort and keeps waiting for the background task to finish.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}
