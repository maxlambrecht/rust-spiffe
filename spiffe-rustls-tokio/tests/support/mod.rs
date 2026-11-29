use rustls::pki_types::ServerName;
use spiffe_rustls_tokio::{Error, PeerIdentity, TlsAcceptor, TlsConnector};
use std::{fmt::Debug, future::Future, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

pub(crate) const CLIENT_ID: &str = "spiffe://example.org/client";
pub(crate) const SERVER_ID: &str = "spiffe://example.org/server";
pub(crate) const CA: &[u8] = include_bytes!("../fixtures/tls/ca.der");

pub(crate) struct Credential {
    pub cert: &'static [u8],
    pub key: &'static [u8],
}

pub(crate) const CLIENT: Credential = Credential {
    cert: include_bytes!("../fixtures/tls/client.der"),
    key: include_bytes!("../fixtures/tls/client.pkcs8"),
};
pub(crate) const SERVER: Credential = Credential {
    cert: include_bytes!("../fixtures/tls/server.der"),
    key: include_bytes!("../fixtures/tls/server.pkcs8"),
};

pub(crate) type Accepted =
    Result<(tokio_rustls::server::TlsStream<TcpStream>, PeerIdentity), Error>;
pub(crate) type Connected =
    Result<(tokio_rustls::client::TlsStream<TcpStream>, PeerIdentity), Error>;

pub(crate) async fn within<T>(operation: &str, future: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(10), future)
        .await
        .unwrap_or_else(|_| panic!("{operation} timed out"))
}

pub(crate) fn server_name() -> ServerName<'static> {
    ServerName::try_from("example.org").unwrap()
}

pub(crate) async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = within(
        "bind loopback TCP listener",
        TcpListener::bind("127.0.0.1:0"),
    )
    .await
    .unwrap();
    let client = within(
        "connect loopback TCP",
        TcpStream::connect(listener.local_addr().unwrap()),
    )
    .await
    .unwrap();
    let (server, _) = within("accept loopback TCP", listener.accept())
        .await
        .unwrap();
    (server, client)
}

pub(crate) async fn handshake(
    acceptor: &TlsAcceptor,
    connector: &TlsConnector,
) -> (Accepted, Connected) {
    let (server, client) = tcp_pair().await;
    tokio::join!(
        within("accept TLS", acceptor.accept(server)),
        within("connect TLS", connector.connect(server_name(), client)),
    )
}

pub(crate) fn handshake_error<T: Debug>(result: Result<T, Error>) -> rustls::Error {
    let error = result.unwrap_err();
    let Error::Io(io) = error else {
        panic!("expected Error::Io wrapping a rustls::Error, got {error:?}");
    };
    assert_eq!(io.kind(), std::io::ErrorKind::InvalidData);
    *io.into_inner()
        .unwrap()
        .downcast::<rustls::Error>()
        .unwrap()
}
