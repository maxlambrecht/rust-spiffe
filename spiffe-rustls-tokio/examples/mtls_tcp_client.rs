#![expect(missing_docs, reason = "example")]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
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

    // Example 1: Authorization by exact SPIFFE IDs
    // Only accept connections to servers with these specific SPIFFE IDs.
    // Pass string literals directly - exact() will convert them.
    let allowed_server_ids = [
        "spiffe://example.org/myservice",
        "spiffe://example.org/myservice2",
    ];

    // Example 2: Trust Domain Policy (defense-in-depth)
    // Restrict which trust domains are accepted, even if the Workload API
    // provides bundles for multiple trust domains (federation scenario).
    // This is a defense-in-depth mechanism - the primary trust comes from
    // the bundle set, but this policy adds an additional restriction.
    // In a federation scenario, you might also allow
    // "broker.example" and "stockmarket.example".
    let trust_domain_policy = TrustDomainPolicy::allow_list(["example.org"])?;

    // Build rustls client config with:
    // - Authorization: only accept servers with the specified SPIFFE IDs
    // - Trust Domain Policy: only trust certificates from the allowed trust domains
    let client_cfg = mtls_client(source.clone(), authorizer::exact(allowed_server_ids)?)
        .trust_domain_policy(trust_domain_policy)
        .build()?;

    // Use spiffe-rustls-tokio::TlsConnector which automatically extracts peer identity
    let connector = TlsConnector::new(Arc::new(client_cfg));

    // rustls requires a ServerName even though we authenticate via SPIFFE ID.
    // This is used for SNI (Server Name Indication) in the TLS handshake.
    // Certificate validation is based on SPIFFE ID, not hostname.
    let server_name = rustls::pki_types::ServerName::try_from("example.org")?;

    // Use connect_addr convenience method that combines TCP connect + TLS handshake,
    // and bound both.
    let connect = connector.connect_addr(server_name, "127.0.0.1:8443");
    match timeout(Duration::from_secs(10), connect).await? {
        Ok((mut tls, peer_identity)) => {
            // Stop before any read or write if the peer has no SPIFFE ID.
            let spiffe_id = peer_identity.require_spiffe_id()?;
            println!("Connected to server (SPIFFE ID: {spiffe_id})");

            // Bounds the exchange: a server that goes silent would hold the read forever.
            let mut buf = [0u8; 1024];
            let n = timeout(Duration::from_secs(10), async {
                tls.write_all(b"ping\n").await?;
                let n = tls.read(&mut buf).await?;
                let _unused: std::io::Result<()> = tls.shutdown().await;
                Ok::<_, std::io::Error>(n)
            })
            .await??;
            #[expect(clippy::indexing_slicing, reason = "Read contract")]
            let msg = String::from_utf8_lossy(&buf[..n]);
            let msg = msg.trim_end();
            println!("client received: {msg}");
        }
        Err(e) => {
            eprintln!("TLS connection failed: {e}");
            return Err(e.into());
        }
    }

    // Waits up to the builder's shutdown_timeout (30 s by default), then requests
    // an abort and keeps waiting for the background task to finish.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}
