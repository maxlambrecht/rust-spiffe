use super::{
    drive_handshake, handshake, peer_client_version, peer_server_version, response, source, A, CA,
    FOREIGN, KA, KB,
};
use rustls::pki_types::ServerName;
use rustls::{
    version::{TLS12, TLS13},
    ClientConfig, ClientConnection, HandshakeKind, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};
use spiffe::SpiffeId;
use spiffe_rustls::{mtls_client, mtls_server, Authorizer};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

struct PeerAuthorization {
    allowed: AtomicBool,
    calls: AtomicUsize,
}

impl PeerAuthorization {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allowed: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        })
    }

    fn authorizer(self: &Arc<Self>) -> impl Authorizer + use<> {
        let policy = Arc::clone(self);
        move |_: &SpiffeId| {
            let _previous = policy.calls.fetch_add(1, Ordering::Relaxed);
            policy.allowed.load(Ordering::Relaxed)
        }
    }
}

fn assert_reauthorization(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    version: &'static SupportedProtocolVersion,
    policy: &PeerAuthorization,
) {
    {
        let (client, _server) =
            handshake(Arc::clone(&client_config), Arc::clone(&server_config)).unwrap();
        assert_eq!(client.protocol_version(), Some(version.version));
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(policy.calls.load(Ordering::Relaxed), 1);
    }

    policy.allowed.store(false, Ordering::Relaxed);

    // Reuse both configs so any session state from the first connection is available.
    let mut client =
        ClientConnection::new(client_config, ServerName::try_from("example.org").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    let result = drive_handshake(&mut client, &mut server);
    assert_eq!(server.protocol_version(), Some(version.version));
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::Full),
        "second handshake returned {result:?}"
    );
    assert_eq!(policy.calls.load(Ordering::Relaxed), 2);

    let error = result.unwrap_err();
    assert!(
        matches!(&error, rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))
            if matches!(other.0.downcast_ref::<spiffe_rustls::Error>(),
                Some(spiffe_rustls::Error::UnauthorizedSpiffeId { spiffe_id: peer, .. })
                    if peer == &SpiffeId::try_from("spiffe://foreign.example/service").unwrap())),
        "expected the updated authorizer to reject the peer, got {error:?}"
    );
}

async fn check_client(version: &'static SupportedProtocolVersion) {
    let (source, _updates, _metrics, workload_api) =
        source(response(A, KA, CA, "", true), false).await;
    let policy = PeerAuthorization::new();
    let client = mtls_client(source.clone(), policy.authorizer())
        .build()
        .unwrap();
    // The rustls peer retains TLS 1.2 sessions and issues TLS 1.3 tickets backed by its cache.
    let server = peer_server_version(FOREIGN, KB, version);
    assert_reauthorization(Arc::new(client), server, version, &policy);
    source.shutdown().await.unwrap();
    workload_api.abort();
}

async fn check_server(version: &'static SupportedProtocolVersion) {
    let (source, _updates, _metrics, workload_api) =
        source(response(A, KA, CA, "", true), false).await;
    let policy = PeerAuthorization::new();
    let server = mtls_server(source.clone(), policy.authorizer())
        .build()
        .unwrap();
    // The rustls peer caches TLS 1.2 sessions and TLS 1.3 tickets across connections.
    let client = peer_client_version(FOREIGN, KB, version);
    assert_reauthorization(client, Arc::new(server), version, &policy);
    source.shutdown().await.unwrap();
    workload_api.abort();
}

#[tokio::test]
async fn g06_dp11_mtls_client_tls12_reauthorizes() {
    check_client(&TLS12).await;
}

#[tokio::test]
async fn g06_dp11_mtls_client_tls13_reauthorizes() {
    check_client(&TLS13).await;
}

#[tokio::test]
async fn g06_dp11_mtls_server_tls12_reauthorizes() {
    check_server(&TLS12).await;
}

#[tokio::test]
async fn g06_dp11_mtls_server_tls13_reauthorizes() {
    check_server(&TLS13).await;
}
