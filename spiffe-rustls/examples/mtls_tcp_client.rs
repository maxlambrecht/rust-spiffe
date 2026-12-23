#![expect(missing_docs, reason = "example")]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

#[expect(clippy::print_stdout, clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Uses SPIFFE_ENDPOINT_SOCKET. Bound startup if the Workload API is unavailable.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // Accept only these servers.
    let allowed_server_ids = [
        "spiffe://example.org/myservice",
        "spiffe://example.org/myservice2",
    ];

    // Verify servers only against this trust domain's bundle, even if the source has
    // others. With federation, list each trust domain you accept.
    let trust_domain_policy = TrustDomainPolicy::allow_list(["example.org"])?;

    let client_cfg = mtls_client(source.clone(), authorizer::exact(allowed_server_ids)?)
        .trust_domain_policy(trust_domain_policy)
        .build()?;
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // Sent as SNI only: the server is identified by its SPIFFE ID, not by this name.
    let server_name = rustls::pki_types::ServerName::try_from("example.org")?;

    // Bounds the TCP connection and the handshake.
    let mut tls = timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect("127.0.0.1:8443").await?;
        connector.connect(server_name, tcp).await
    })
    .await??;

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

    // Graceful for up to 30 seconds by default (`shutdown_timeout`), then aborts the
    // source's task and waits for it to end.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}
