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
    env_logger::init();

    // Env-driven Workload API connection (SPIFFE_ENDPOINT_SOCKET). Fails after 30
    // seconds without an SVID; `X509Source::new()` waits without a bound.
    let source = X509Source::builder()
        .initial_sync_timeout(Duration::from_secs(30))
        .build()
        .await?;

    // Choose the crypto provider. tonic-rustls enables rustls's `ring`, and a
    // workspace build can also enable `aws-lc-rs`; with both compiled in,
    // spiffe-rustls has no single fallback and would return
    // AmbiguousCryptoProvider.
    let provider = Arc::new(ring_provider());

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
    // - ALPN: HTTP/2 (required for gRPC)
    let client_cfg = mtls_client(source.clone(), authorizer::exact(allowed_server_ids)?)
        .crypto_provider(provider)
        .trust_domain_policy(trust_domain_policy)
        .alpn_protocols([b"h2"])
        .build()?;

    // The server is authenticated by its SPIFFE ID, not by a DNS name, so
    // connect to its address: tonic-rustls uses the URI host as the TLS server
    // name, and the SPIFFE verifier doesn't match it against the certificate.
    let uri: Uri = "https://127.0.0.1:50051".parse()?;

    // tonic-rustls's `connect_timeout` covers only TCP, so bound the whole call.
    // That bounds the first connection; the timeout on the RPC covers reconnects.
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
