mod wire;

use crate::support::{
    handshake, handshake_error, within, Credential, CA, CLIENT, CLIENT_ID, SERVER, SERVER_ID,
};
use futures::{stream, StreamExt as _};
use rustls::SupportedProtocolVersion;
use spiffe::{SpiffeId, X509Source};
use spiffe_rustls::{mtls_client, mtls_server};
use spiffe_rustls_tokio::{TlsAcceptor, TlsConnector};
use std::{
    convert::Infallible,
    future::ready,
    sync::{Arc, Mutex, Once},
};
use tokio::{net::TcpListener, task::JoinHandle};
use wire::{X509svid, X509svidRequest, X509svidResponse};

async fn source(credential: &Credential, id: &str) -> (X509Source, JoinHandle<()>) {
    let response = X509svidResponse {
        svids: vec![X509svid {
            spiffe_id: id.to_owned(),
            x509_svid: credential.cert.into(),
            x509_svid_key: credential.key.into(),
            bundle: CA.into(),
        }],
    };
    // Adapted from spiffe-rustls/tests/workload_trust.rs. Each subscription
    // gets the same initial update and stays open until its client disconnects.
    let service = tower::service_fn(
        move |request: tonic::codegen::http::Request<tonic::body::Body>| {
            let response = response.clone();
            async move {
                assert_eq!(request.uri().path(), "/SpiffeWorkloadAPI/FetchX509SVID");
                let fetch = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                    let replies = stream::iter([Ok(response.clone())]).chain(stream::pending());
                    ready(Ok::<_, tonic::Status>(tonic::Response::new(replies)))
                });
                let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                let reply = within(
                    "serve FetchX509SVID request",
                    grpc.server_streaming(fetch, request),
                )
                .await;
                Ok::<_, Infallible>(reply)
            }
        },
    );
    let listener = within("bind Workload API", TcpListener::bind("127.0.0.1:0"))
        .await
        .unwrap();
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        within(
            "serve Workload API",
            tonic::transport::Server::builder().serve_with_incoming(
                service,
                tonic::transport::server::TcpIncoming::from(listener),
            ),
        )
        .await
        .unwrap();
    });

    let source = within(
        "initialize X.509 source",
        X509Source::builder().endpoint(endpoint).build(),
    )
    .await
    .unwrap();
    (source, task)
}

async fn shutdown(source: X509Source, server: JoinHandle<()>) {
    within("shutdown X.509 source", source.shutdown_configured())
        .await
        .unwrap();
    server.abort();
    assert!(within("join Workload API server", server)
        .await
        .unwrap_err()
        .is_cancelled());
}

type ObservedPeer = Arc<Mutex<Option<SpiffeId>>>;

fn authorizer(
    expected: &'static str,
    allow: bool,
) -> (
    impl Fn(&SpiffeId) -> bool + Send + Sync + 'static,
    ObservedPeer,
) {
    let expected = SpiffeId::try_from(expected).unwrap();
    let observed = ObservedPeer::default();
    let record = Arc::clone(&observed);
    let authorize = move |peer: &SpiffeId| {
        *record.lock().unwrap() = Some(peer.clone());
        allow && *peer == expected
    };
    (authorize, observed)
}

fn assert_unauthorized(error: &rustls::Error, expected: &SpiffeId) {
    assert!(
        matches!(error, rustls::Error::InvalidCertificate(rustls::CertificateError::Other(inner))
            if matches!(inner.0.downcast_ref::<spiffe_rustls::Error>(),
                Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id: id, .. }) if id == expected)),
        "expected rejection of {expected:?}, got {error:?}",
    );
}

#[derive(Clone, Copy)]
pub(crate) enum Authorization {
    AcceptBoth,
    RejectClient,
    RejectServer,
}

pub(crate) async fn exercise(version: &'static SupportedProtocolVersion, policy: Authorization) {
    // Builders take the process-default provider. Each TLS version runs in
    // its own integration test binary so the provider can be pinned safely.
    static INSTALL_PROVIDER: Once = Once::new();
    INSTALL_PROVIDER.call_once(|| {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .cipher_suites
            .retain(|suite| suite.version() == version);
        provider.install_default().unwrap();
    });

    let (server_source, server_api) = source(&SERVER, SERVER_ID).await;
    let (client_source, client_api) = source(&CLIENT, CLIENT_ID).await;
    let (server_authorizer, client_seen) =
        authorizer(CLIENT_ID, !matches!(policy, Authorization::RejectClient));
    let (client_authorizer, server_seen) =
        authorizer(SERVER_ID, !matches!(policy, Authorization::RejectServer));

    let acceptor = TlsAcceptor::new(Arc::new(
        mtls_server(server_source.clone(), server_authorizer)
            .build()
            .unwrap(),
    ));
    let connector = TlsConnector::new(Arc::new(
        mtls_client(client_source.clone(), client_authorizer)
            .build()
            .unwrap(),
    ));
    let (accepted, connected) = handshake(&acceptor, &connector).await;

    let server_seen = server_seen.lock().unwrap().take().unwrap();
    assert_eq!(server_seen, SpiffeId::try_from(SERVER_ID).unwrap());
    match policy {
        Authorization::AcceptBoth => {
            let client_seen = client_seen.lock().unwrap().take().unwrap();
            assert_eq!(client_seen, SpiffeId::try_from(CLIENT_ID).unwrap());

            let (server_stream, client_identity) = accepted.unwrap();
            assert_eq!(
                server_stream.get_ref().1.protocol_version(),
                Some(version.version)
            );
            assert_eq!(client_identity.require_spiffe_id().unwrap(), &client_seen);

            let (client_stream, server_identity) = connected.unwrap();
            assert_eq!(
                client_stream.get_ref().1.protocol_version(),
                Some(version.version)
            );
            assert_eq!(server_identity.require_spiffe_id().unwrap(), &server_seen);
        }
        Authorization::RejectClient => {
            let client_seen = client_seen.lock().unwrap().take().unwrap();
            assert_eq!(client_seen, SpiffeId::try_from(CLIENT_ID).unwrap());
            assert_unauthorized(&handshake_error(accepted), &client_seen);
        }
        Authorization::RejectServer => {
            assert_unauthorized(&handshake_error(connected), &server_seen);
        }
    }
    tokio::join!(
        shutdown(server_source, server_api),
        shutdown(client_source, client_api)
    );
}
