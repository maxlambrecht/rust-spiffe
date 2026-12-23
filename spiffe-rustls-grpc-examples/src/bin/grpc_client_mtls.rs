#![expect(missing_docs, reason = "example")]
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::Uri;
use tonic::Request;
use tonic_rustls::channel::Channel;
use tonic_rustls::Endpoint;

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

    // tonic-rustls always enables rustls's `ring` backend, so use it here too.
    let provider = Arc::new(ring_provider());

    // Accept only these servers.
    let allowed_server_ids = [
        "spiffe://example.org/myservice",
        "spiffe://example.org/myservice2",
    ];

    // Verify servers only against this trust domain's bundle, even if the source has
    // others. With federation, list each trust domain you accept.
    let trust_domain_policy = TrustDomainPolicy::allow_list(["example.org"])?;

    let client_cfg = mtls_client(source.clone(), authorizer::exact(allowed_server_ids)?)
        .crypto_provider(provider)
        .trust_domain_policy(trust_domain_policy)
        .alpn_protocols(["h2"])
        .build()?;

    // tonic-rustls uses the URI host as the TLS server name. The server is identified by
    // its SPIFFE ID, so an address works.
    let uri: Uri = "https://127.0.0.1:50051".parse()?;

    // tonic-rustls's `connect_timeout` covers only TCP, so bound the whole call. The
    // timeout on the RPC covers reconnects.
    let connect = Endpoint::from(uri).tls_config(client_cfg)?;
    let channel: Channel =
        tokio::time::timeout(Duration::from_secs(10), connect.connect()).await??;

    let mut client = GreeterClient::new(channel);

    let req = Request::new(HelloRequest {
        name: "spiffe".to_string(),
    });

    // Bounds the RPC, including a reconnect that stalls in the TLS handshake.
    // `Request::set_timeout` and `Endpoint::timeout` don't cover that in
    // tonic-rustls 0.3: they start once the connection is ready.
    let resp = tokio::time::timeout(Duration::from_secs(10), client.say_hello(req)).await??;
    println!("{}", resp.into_inner().message);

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
