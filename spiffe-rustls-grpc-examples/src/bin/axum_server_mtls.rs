//! HTTPS mTLS server with axum and hyper, and no TLS crate for either.
//!
//! `spiffe-rustls-tokio` runs the handshake and returns the client's SPIFFE ID,
//! hyper serves HTTP/1.1 or HTTP/2 on the connection, and each request carries
//! the client's identity as an extension for the handlers.
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::{PeerIdentity, TlsAcceptor};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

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
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    // Env-driven Workload API connection (SPIFFE_ENDPOINT_SOCKET). Fails after 30
    // seconds without an SVID; `X509Source::new()` waits without a bound.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // Choose the crypto provider; see grpc_server_mtls.rs.
    let provider = Arc::new(ring_provider());

    let server_cfg = mtls_server(source.clone(), authorizer::trust_domains(["example.org"])?)
        .crypto_provider(provider)
        .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
        // Offer both HTTP versions; hyper serves whichever the client picks.
        .alpn_protocols([b"h2".as_ref(), b"http/1.1".as_ref()])
        .build()?;
    let acceptor = TlsAcceptor::new(Arc::new(server_cfg));

    let app = Router::new().route("/", get(hello));

    let addr = "127.0.0.1:8443";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("HTTPS server listening on https://{addr}");

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = &mut shutdown => break,
        };
        let (tcp, client_addr) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("accept failed: {e}");
                // Some errors persist, such as too many open files: don't spin.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        drop(tokio::spawn(async move {
            let handshake = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp));
            let (stream, peer) = match handshake.await {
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
            // No timeout here: a client that goes silent after the handshake keeps
            // its connection open.
            if let Err(e) = auto::Builder::new(TokioExecutor::new())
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

/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
fn ring_provider() -> rustls::crypto::CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}
