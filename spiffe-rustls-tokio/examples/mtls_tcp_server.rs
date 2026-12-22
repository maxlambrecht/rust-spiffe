#![expect(missing_docs, reason = "example")]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

use spiffe::{TrustDomain, X509Source};
use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsAcceptor;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::time::timeout;

#[expect(clippy::print_stdout, clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Env-driven Workload API connection (SPIFFE_ENDPOINT_SOCKET). Fails after 30
    // seconds without an SVID; `X509Source::new()` waits without a bound.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // Example 1: Authorization by trust domain
    // Accept clients from any SPIFFE ID in the specified trust domains.
    // This is more flexible than exact SPIFFE ID matching and works well
    // when you trust an entire trust domain.
    // Pass string literals directly - trust_domains() will convert them.
    let allowed_trust_domains = [
        "example.org",
        // In a federation scenario, you might also allow:
        // "broker.example",
    ];

    // Example 2: Trust Domain Policy - only (pin a named trust domain)
    // Only trust certificates from a single trust domain, even if the Workload API
    // provides bundles for multiple trust domains (federation scenario).
    // Use `TrustDomainPolicy::own_trust_domain()` instead to follow the
    // workload's own SVID without naming the trust domain.
    let local_trust_domain: TrustDomain = "example.org".try_into()?;

    // Build rustls server config with:
    // - Authorization: accept clients from the specified trust domains
    // - Trust Domain Policy: only trust certificates from our local trust domain
    //   (defense-in-depth: even if federation provides other bundles, we ignore them)
    let server_cfg = mtls_server(
        source.clone(),
        authorizer::trust_domains(allowed_trust_domains)?,
    )
    .trust_domain_policy(TrustDomainPolicy::only(local_trust_domain))
    .build()?;

    // Use spiffe-rustls-tokio::TlsAcceptor which automatically extracts peer identity
    let acceptor = TlsAcceptor::new(Arc::new(server_cfg));

    let addr = "127.0.0.1:8443";
    let listener = TcpListener::bind(addr).await?;
    eprintln!("mTLS server listening on tcp://{addr}");
    eprintln!("Server configured to:");
    eprintln!("  - Accept clients from trust domains: example.org");
    eprintln!("  - Trust domain policy: only (example.org)");

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        eprintln!("accept failed: {e}");
                        // Some errors persist, such as too many open files: don't spin.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();

                tokio::spawn(async move {
                    // Use spiffe-rustls-tokio::TlsAcceptor which returns (TlsStream, PeerIdentity)
                    let handshake = timeout(Duration::from_secs(10), acceptor.accept(tcp));
                    match handshake.await {
                        Ok(Ok((tls, peer_identity))) => {
                            // Stop before any read or write if the peer has no SPIFFE ID.
                            let Ok(spiffe_id) = peer_identity.require_spiffe_id() else { return };
                            println!("TLS handshake OK from {peer} (SPIFFE ID: {spiffe_id})");

                            // Bounds the exchange: a client that goes silent would
                            // hold the connection open forever.
                            match timeout(Duration::from_secs(10), exchange(tls)).await {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => eprintln!("exchange with {peer} failed: {e}"),
                                Err(_) => eprintln!("exchange with {peer} timed out"),
                            }
                        }
                        Ok(Err(e)) => eprintln!("TLS connection failed from {peer}: {e}"),
                        Err(_) => eprintln!("TLS handshake with {peer} timed out"),
                    }
                });
            }

            _ = &mut shutdown => {
                println!("shutdown requested");
                break;
            }
        }
    }

    // Waits up to the builder's shutdown_timeout (30 s by default), then requests
    // an abort and keeps waiting for the background task to finish.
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
