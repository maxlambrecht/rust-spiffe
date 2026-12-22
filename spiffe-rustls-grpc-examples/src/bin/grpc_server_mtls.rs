#![expect(missing_docs, reason = "example")]
#![allow(
    unused_crate_dependencies,
    reason = "the example binaries share one dependency list"
)]

use spiffe::{TrustDomain, X509Source};
use spiffe_rustls::{authorizer, mtls_server, peer_spiffe_id, TrustDomainPolicy};
use std::sync::Arc;
use std::time::Duration;
use tonic::{Request, Response, Status};
use tonic_rustls::server::{TcpConnectInfo, TlsConnectInfo};
use tonic_rustls::Server;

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

#[derive(Default)]
struct MyGreeter;

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(
        &self,
        request: Request<HelloRequest>,
    ) -> Result<Response<HelloReply>, Status> {
        // The mTLS verifier has already authenticated and authorized the caller.
        // `Request::peer_certs` does not see these connections because tonic-rustls
        // stores its own `TlsConnectInfo` type, so read the extension directly.
        let caller = request
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(TlsConnectInfo::peer_certs)
            .ok_or_else(|| Status::unauthenticated("no peer certificates"))
            .and_then(|certs| {
                peer_spiffe_id(&certs).map_err(|e| Status::unauthenticated(e.to_string()))
            })?;
        let name = request.into_inner().name;
        Ok(Response::new(HelloReply {
            message: format!("hello, {name}, caller {caller}"),
        }))
    }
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

    // Choose the crypto provider. tonic-rustls enables rustls's `ring`, and a
    // workspace build can also enable `aws-lc-rs`; with both compiled in,
    // spiffe-rustls has no single fallback and would return
    // AmbiguousCryptoProvider.
    let provider = Arc::new(ring_provider());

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
    // - ALPN: HTTP/2 (required for gRPC)
    let server_cfg = mtls_server(
        source.clone(),
        authorizer::trust_domains(allowed_trust_domains)?,
    )
    .crypto_provider(provider)
    .trust_domain_policy(TrustDomainPolicy::only(local_trust_domain))
    .alpn_protocols([b"h2"])
    .build()?;

    let addr = "127.0.0.1:50051".parse()?;
    eprintln!("gRPC server listening on https://{addr}");
    eprintln!("Server configured to:");
    eprintln!("  - Accept clients from trust domains: example.org");
    eprintln!("  - Trust domain policy: only (example.org)");

    // tonic-rustls 0.3 has no handshake timeout, and stops serving on an accept
    // error such as too many open files. grpc_server_mtls_incoming.rs avoids both.
    let mut server = Server::builder().tls_config(server_cfg)?;

    server
        .add_service(GreeterServer::new(MyGreeter))
        .serve_with_shutdown(addr, async {
            let _unused: std::io::Result<()> = tokio::signal::ctrl_c().await;
        })
        .await?;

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
