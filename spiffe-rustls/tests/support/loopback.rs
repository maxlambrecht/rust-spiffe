//! An `X509Source` fed by a loopback Workload API, and in-memory TLS handshakes.
//! `spiffe-rustls/openssl-tests` uses this file too, so it names no crypto backend.
#![allow(dead_code, reason = "no test binary uses every item")]

use futures::stream;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use spiffe::X509Source;
use std::{convert::Infallible, future::ready, io::Cursor, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

mod wire {
    include!("workload_wire.rs");
}
use wire::{X509svid, X509svidRequest, X509svidResponse};

/// An X.509-SVID that the Workload API serves, with a bundle of both CAs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Svid {
    pub id: &'static str,
    pub leaf: &'static [u8],
    pub key: &'static [u8],
}

pub(crate) const SERVICE: Svid = Svid {
    id: "spiffe://example.org/service",
    leaf: include_bytes!("../fixtures/withdrawal/a.der"),
    key: include_bytes!("../fixtures/withdrawal/a.pkcs8"),
};
/// `SERVICE` after a rotation: the same SPIFFE ID, with another key and CA.
pub(crate) const SERVICE_ROTATED: Svid = Svid {
    id: SERVICE.id,
    leaf: include_bytes!("../fixtures/withdrawal/b.der"),
    key: include_bytes!("../fixtures/withdrawal/b.pkcs8"),
};
pub(crate) const OTHER: Svid = Svid {
    id: "spiffe://example.org/other",
    leaf: include_bytes!("../fixtures/withdrawal/other.der"),
    key: SERVICE_ROTATED.key,
};
const CAS: [&[u8]; 2] = [
    include_bytes!("../fixtures/withdrawal/a-ca.der"),
    include_bytes!("../fixtures/withdrawal/b-ca.der"),
];

fn response(svid: Svid) -> X509svidResponse {
    X509svidResponse {
        svids: vec![X509svid {
            spiffe_id: svid.id.into(),
            x509_svid: svid.leaf.into(),
            x509_svid_key: svid.key.into(),
            bundle: CAS.concat().into(),
            hint: String::new(),
        }],
        ..Default::default()
    }
}

/// Serves `initial`, then whatever the sender publishes, and keeps the streams open.
pub(crate) async fn source(initial: Svid) -> (X509Source, watch::Sender<Svid>, JoinHandle<()>) {
    let (updates, svids) = watch::channel(initial);
    let service = tower::service_fn(
        move |request: tonic::codegen::http::Request<tonic::body::Body>| {
            let svids = svids.clone();
            async move {
                let fetch = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                    let replies = stream::unfold((svids.clone(), true), async |(mut rx, first)| {
                        if !first && rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                        let svid = *rx.borrow_and_update();
                        Some((Ok(response(svid)), (rx, false)))
                    });
                    ready(Ok::<_, tonic::Status>(tonic::Response::new(replies)))
                });
                let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                Ok::<_, Infallible>(grpc.server_streaming(fetch, request).await)
            }
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .serve_with_incoming(
                service,
                tonic::transport::server::TcpIncoming::from(listener),
            )
            .await
            .unwrap();
    });
    let source = tokio::time::timeout(
        Duration::from_secs(5),
        X509Source::builder().endpoint(endpoint).build(),
    )
    .await
    .expect("source initialization")
    .unwrap();
    (source, updates, server)
}

/// Runs an in-memory handshake to completion or to the first error.
#[expect(
    clippy::unwrap_in_result,
    clippy::panic_in_result_fn,
    reason = "in-memory test I/O and the fixed name are infallible; TLS errors are returned"
)]
pub(crate) fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut client = ClientConnection::new(client, "example.org".try_into().unwrap())?;
    let mut server = ServerConnection::new(server)?;
    for _ in 0..32 {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        if !bytes.is_empty() {
            server.read_tls(&mut Cursor::new(bytes)).unwrap();
            server.process_new_packets()?;
        }
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes).unwrap();
        if !bytes.is_empty() {
            client.read_tls(&mut Cursor::new(bytes)).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
    }
    panic!("handshake made no progress");
}
