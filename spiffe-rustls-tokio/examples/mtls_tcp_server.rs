#![expect(missing_docs, reason = "example")]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

use spiffe::{TrustDomain, X509Source};
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsAcceptor;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

// Example limits; choose yours. Clients in the TLS handshake count as connections.
const MAX_CONNECTIONS: usize = 1000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds the whole exchange, so a client that goes silent can't hold its place.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

#[expect(clippy::print_stdout, clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Uses SPIFFE_ENDPOINT_SOCKET. Bound startup if the Workload API is unavailable.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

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
    .trust_domain_policy(TrustDomainPolicy::only(local_trust_domain))
    .build()?;

    let acceptor = TlsAcceptor::new(Arc::new(server_cfg));

    let addr = "127.0.0.1:8443";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("mTLS server listening on tcp://{addr}");
    eprintln!("Server configured to:");
    eprintln!("  - Accept clients from trust domains: example.org");
    eprintln!("  - Trust domain policy: only (example.org)");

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
        let (tcp, addr) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("accept failed: {e}");
                // Some errors persist, such as too many open files: don't spin.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit; // Held until the connection ends.
            let (tls, peer) = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(accepted)) => accepted,
                Ok(Err(e)) => {
                    eprintln!("TLS handshake with {addr} failed: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("TLS handshake with {addr} timed out");
                    return;
                }
            };
            // Stop before any read or write if the peer has no SPIFFE ID.
            let Ok(spiffe_id) = peer.require_spiffe_id() else {
                return;
            };
            println!("TLS handshake OK from {addr} (SPIFFE ID: {spiffe_id})");
            match timeout(EXCHANGE_TIMEOUT, exchange(tls)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("exchange with {addr} failed: {e}"),
                Err(_) => eprintln!("exchange with {addr} timed out"),
            }
        });
    }
    println!("shutdown requested");

    // Graceful for up to 30 seconds by default (`shutdown_timeout`), then aborts the
    // source's task and waits for it to end.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}

/// Reads up to 1 KiB and replies with what it received.
#[expect(clippy::print_stdout, reason = "example")]
async fn exchange(mut tls: impl AsyncRead + AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let n = tls.read(&mut buf).await?;
    if n == 0 {
        println!("server: client closed without sending data");
        return Ok(());
    }
    #[expect(clippy::indexing_slicing, reason = "Read contract")]
    let msg = String::from_utf8_lossy(&buf[..n]);
    let msg = msg.trim_end();
    println!("server received: {msg}");
    let reply = format!("hello from server (got: {msg})\n");
    tls.write_all(reply.as_bytes()).await?;
    let _unused: std::io::Result<()> = tls.shutdown().await;
    Ok(())
}
