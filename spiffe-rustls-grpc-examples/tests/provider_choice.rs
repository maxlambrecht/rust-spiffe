//! The example binaries choose their crypto provider instead of relying on the
//! `spiffe-rustls` backend fallback.
//!
//! The dev-dependency on `spiffe-rustls` enables `aws-lc-rs` next to the `ring`
//! feature of the normal dependency, as a repository-root `cargo build` does
//! through feature unification. With both backends compiled in, a builder with
//! no chosen provider returns `Error::AmbiguousCryptoProvider`.
#![allow(unused_crate_dependencies, reason = "shared with the example binaries")]

#[cfg(test)]
mod provider_choice {

    use futures::{stream, StreamExt as _};
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};
    use std::{convert::Infallible, future::ready, time::Duration};
    use tokio::net::TcpListener;

    #[expect(
        clippy::allow_attributes,
        reason = "dead_code fires here on stable but not on the 1.88 MSRV"
    )]
    #[allow(dead_code, reason = "the shared wire module also defines JWT messages")]
    mod wire {
        include!("../../spiffe-rustls/tests/support/workload_wire.rs");
    }
    use wire::{X509svid, X509svidRequest, X509svidResponse};

    const LEAF: &[u8] = include_bytes!("../../spiffe-rustls/tests/fixtures/withdrawal/a.der");
    const KEY: &[u8] = include_bytes!("../../spiffe-rustls/tests/fixtures/withdrawal/a.pkcs8");
    const CA: &[u8] = include_bytes!("../../spiffe-rustls/tests/fixtures/withdrawal/a-ca.der");

    /// Serves one X.509-SVID for `example.org` and returns the endpoint URI.
    async fn workload_api() -> String {
        let response = X509svidResponse {
            svids: vec![X509svid {
                spiffe_id: "spiffe://example.org/service".into(),
                x509_svid: LEAF.into(),
                x509_svid_key: KEY.into(),
                bundle: CA.into(),
                hint: String::new(),
            }],
            ..Default::default()
        };
        let service = tower::service_fn(
            move |request: tonic::codegen::http::Request<tonic::body::Body>| {
                let response = response.clone();
                async move {
                    let fetch = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                        let replies = stream::iter([Ok(response.clone())]).chain(stream::pending());
                        ready(Ok::<_, tonic::Status>(tonic::Response::new(replies)))
                    });
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    Ok::<_, Infallible>(grpc.server_streaming(fetch, request).await)
                }
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .serve_with_incoming(
                    service,
                    tonic::transport::server::TcpIncoming::from(listener),
                )
                .await
                .unwrap();
        });
        endpoint
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn server_builds_its_config_with_both_backends_compiled_in() {
        let endpoint = workload_api().await;
        let mut server = Command::new(env!("CARGO_BIN_EXE_grpc_server_mtls"))
            .env("SPIFFE_ENDPOINT_SOCKET", endpoint)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = server.stderr.take().unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                let mut seen = Vec::new();
                for line in BufReader::new(stderr).lines() {
                    let line = line.unwrap();
                    if line.starts_with("gRPC server listening") {
                        return Ok(line);
                    }
                    seen.push(line);
                }
                Err(seen.join("\n"))
            }),
        )
        .await;
        server.kill().unwrap();
        let _status = server.wait().unwrap();
        match outcome {
            Ok(Ok(Ok(_listening))) => {}
            Ok(Ok(Err(output))) => panic!("the server exited before listening:\n{output}"),
            Ok(Err(join)) => panic!("reading the server output failed: {join}"),
            Err(tokio::time::error::Elapsed { .. }) => {
                panic!("the server did not start listening within 30 s")
            }
        }
    }
}
