//! TLS connector for client-side connections.

use crate::error::Error;
use crate::identity::{extract_peer_identity_from_client, PeerIdentity};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector as TokioTlsConnector;

/// Opens TLS connections and returns the server's SPIFFE ID with each stream.
///
/// Wraps [`tokio_rustls::TlsConnector`].
///
/// # Example
///
/// ```no_run
/// # use spiffe::X509Source;
/// # use spiffe_rustls::{authorizer, mtls_client};
/// # use spiffe_rustls_tokio::TlsConnector;
/// # use std::sync::Arc;
/// # use std::time::Duration;
/// # use tokio::time::timeout;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // Bound startup if the Workload API is unavailable.
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
/// // Accept only this server's SPIFFE ID.
/// let client_config = mtls_client(
///     source,
///     authorizer::exact(["spiffe://example.org/my-service"])?,
/// )
/// .build()?;
///
/// let connector = TlsConnector::new(Arc::new(client_config));
///
/// // Sent as SNI only; the server is authenticated by its SPIFFE ID.
/// let server_name = rustls::pki_types::ServerName::try_from("example.org")?;
/// // Bounds the TCP connection and the handshake.
/// let connect = connector.connect_addr(server_name, "127.0.0.1:8443");
/// match timeout(Duration::from_secs(10), connect).await? {
///     Ok((tls_stream, peer_identity)) => {
///         if let Some(spiffe_id) = peer_identity.spiffe_id() {
///             println!("Connected to server: {}", spiffe_id);
///         }
///         // Use tls_stream, with a timeout on its reads and writes...
///     }
///     Err(e) => eprintln!("TLS connection failed: {}", e),
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct TlsConnector {
    inner: TokioTlsConnector,
}

impl std::fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConnector").finish_non_exhaustive()
    }
}

impl TlsConnector {
    /// Creates a `TlsConnector` from a `ClientConfig`.
    ///
    /// Build `config` with [`spiffe-rustls`](https://docs.rs/spiffe-rustls)'s `mtls_client` or
    /// `tls_client`. Any rustls configuration is accepted, but the [`PeerIdentity`] is only as
    /// trustworthy as the configured verifier.
    pub fn new(config: Arc<ClientConfig>) -> Self {
        Self::from(config)
    }

    /// Establishes a TLS connection to the server over `stream`, such as a `TcpStream`, a Unix
    /// socket or an in-memory duplex stream.
    ///
    /// `server_name` is sent as SNI (Server Name Indication) only. With the `spiffe-rustls`
    /// verifiers the server is authenticated by its SPIFFE ID, not by this name, so any valid
    /// name works, such as the host you dial.
    ///
    /// # Errors
    ///
    /// - [`Error::Rustls`] if rustls fails the handshake.
    /// - [`Error::Io`] if an I/O error occurs during the handshake.
    /// - [`Error::CertParse`] if the SPIFFE ID can't be read after the handshake; see
    ///   [`PeerIdentity`].
    pub async fn connect<IO>(
        &self,
        server_name: ServerName<'static>,
        stream: IO,
    ) -> Result<(TlsStream<IO>, PeerIdentity), Error>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let tls_stream = self
            .inner
            .connect(server_name, stream)
            .await
            .map_err(Error::from_handshake_io)?;

        let (_io, client_conn) = tls_stream.get_ref();
        let peer_identity = extract_peer_identity_from_client(client_conn)?;

        Ok((tls_stream, peer_identity))
    }

    /// Opens a TCP connection to `addr`, then calls [`Self::connect`].
    ///
    /// `addr` is anything [`ToSocketAddrs`] accepts, such as a `SocketAddr`,
    /// `"127.0.0.1:8443"` or `("service.internal", 8443)`. Each resolved address is tried in
    /// turn, as in `TcpStream::connect`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if the TCP connection fails, and otherwise the same errors as
    /// [`Self::connect`].
    pub async fn connect_addr(
        &self,
        server_name: ServerName<'static>,
        addr: impl ToSocketAddrs,
    ) -> Result<(TlsStream<TcpStream>, PeerIdentity), Error> {
        let stream = TcpStream::connect(addr).await?;
        self.connect(server_name, stream).await
    }
}

impl From<Arc<ClientConfig>> for TlsConnector {
    fn from(config: Arc<ClientConfig>) -> Self {
        Self {
            inner: TokioTlsConnector::from(config),
        }
    }
}
