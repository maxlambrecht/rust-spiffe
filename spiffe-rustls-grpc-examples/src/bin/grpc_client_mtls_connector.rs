//! gRPC mTLS client with tonic and no TLS crate for tonic.
//!
//! `spiffe-rustls-tokio` runs the handshake inside a connector that tonic calls
//! through `Endpoint::connect_with_connector`.
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use spiffe_rustls_tokio::TlsConnector;
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::{Endpoint, Uri};
use tonic::Request;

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

use helloworld::greeter_client::GreeterClient;
use helloworld::HelloRequest;

#[expect(clippy::print_stdout, clippy::print_stderr, reason = "example")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Uses SPIFFE_ENDPOINT_SOCKET. Bound startup if the Workload API is unavailable.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    let client_cfg = mtls_client(
        source.clone(),
        authorizer::exact([
            "spiffe://example.org/myservice",
            "spiffe://example.org/myservice2",
        ])?,
    )
    .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
    .alpn_protocols(["h2"])
    .build()?;
    let connector = TlsConnector::new(Arc::new(client_cfg));

    // tonic calls the connector for each new connection. The server is identified by its
    // SPIFFE ID, so the TLS server name only has to be valid.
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

    // `http`, because the connector runs TLS, not tonic. With one of tonic's own TLS
    // features enabled, an `https` URI makes tonic expect a TLS configuration of its own.
    //
    // `connect_timeout` applies to the connector, so it bounds each TCP connection
    // and handshake, reconnects included.
    let channel = Endpoint::from_static("http://127.0.0.1:50051")
        .connect_timeout(Duration::from_secs(10))
        .connect_with_connector(connect)
        .await?;

    let mut client = GreeterClient::new(channel);
    let req = Request::new(HelloRequest {
        name: "spiffe".to_owned(),
    });
    // A server that never answers would hold the RPC forever.
    let resp = tokio::time::timeout(Duration::from_secs(10), client.say_hello(req)).await??;
    println!("{}", resp.into_inner().message);

    // Graceful for up to 30 seconds by default (`shutdown_timeout`), then aborts the
    // source's task and waits for it to end.
    if let Err(e) = source.shutdown().await {
        eprintln!("X.509 source shutdown: {e}");
    }
    Ok(())
}
