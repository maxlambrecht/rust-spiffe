//! TLS acceptor for server-side connections.

use crate::error::Error;
use crate::identity::{extract_peer_identity_from_server, PeerIdentity};
use rustls::ServerConfig;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor as TokioTlsAcceptor;

/// A TLS acceptor that extracts peer SPIFFE identity from accepted connections.
///
/// Wrapper around [`tokio_rustls::TlsAcceptor`] that automatically extracts
/// the peer's SPIFFE ID from their certificate after a successful TLS handshake.
///
/// # Example
///
/// ```no_run
/// # use spiffe::X509Source;
/// # use spiffe_rustls::{authorizer, mtls_server};
/// # use spiffe_rustls_tokio::TlsAcceptor;
/// # use std::sync::Arc;
/// # use std::time::Duration;
/// # use tokio::net::TcpListener;
/// # use tokio::time::{sleep, timeout};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // Bounds startup; `X509Source::new()` waits with no timeout.
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
/// // Accept clients from the trust domain `example.org`.
/// let server_config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
///     .build()?;
///
/// let acceptor = TlsAcceptor::new(Arc::new(server_config));
/// let listener = TcpListener::bind("127.0.0.1:8443").await?;
///
/// loop {
///     let stream = match listener.accept().await {
///         Ok((stream, _)) => stream,
///         Err(e) => {
///             eprintln!("accept failed: {e}");
///             // Some errors persist, such as too many open files: don't spin.
///             sleep(Duration::from_millis(100)).await;
///             continue;
///         }
///     };
///     let acceptor = acceptor.clone();
///
///     tokio::spawn(async move {
///         // `accept` sets no handshake timeout of its own.
///         match timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
///             Ok(Ok((tls_stream, peer_identity))) => {
///                 if let Some(spiffe_id) = peer_identity.spiffe_id() {
///                     println!("Connected peer: {}", spiffe_id);
///                 }
///                 // Use tls_stream, with a timeout on its reads and writes...
///             }
///             Ok(Err(e)) => eprintln!("TLS connection failed: {}", e),
///             Err(_) => eprintln!("TLS handshake timed out"),
///         }
///     });
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct TlsAcceptor {
    inner: TokioTlsAcceptor,
}

impl std::fmt::Debug for TlsAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAcceptor").finish_non_exhaustive()
    }
}

impl TlsAcceptor {
    /// Creates a new `TlsAcceptor` from a `ServerConfig`.
    ///
    /// Build `config` with [`spiffe-rustls`](https://docs.rs/spiffe-rustls)'s
    /// `mtls_server`. This constructor accepts any rustls configuration, and
    /// [`PeerIdentity`] only reports the URI SAN of the client certificate that the
    /// configured verifier let through. With a verifier that is not from `spiffe-rustls`,
    /// [`PeerIdentity::require_spiffe_id`] can return an ID that no trust-domain bundle
    /// vouched for and no authorizer checked.
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self::from(config)
    }

    /// Accepts a TLS connection over the given transport.
    ///
    /// `IO` is any `AsyncRead + AsyncWrite + Unpin` transport, such as a
    /// `TcpStream`, a Unix socket or an in-memory duplex stream.
    ///
    /// After a successful TLS handshake, the peer's SPIFFE ID is extracted from
    /// their certificate and returned along with the TLS stream.
    ///
    /// See [`PeerIdentity`] for post-handshake extraction outcomes.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - rustls rejects the handshake ([`Error::Rustls`]).
    /// - An I/O error occurs during the handshake ([`Error::Io`]).
    /// - Peer identity extraction fails after a successful handshake ([`Error::CertParse`]).
    pub async fn accept<IO>(&self, stream: IO) -> Result<(TlsStream<IO>, PeerIdentity), Error>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let tls_stream = self
            .inner
            .accept(stream)
            .await
            .map_err(Error::from_handshake_io)?;

        // Extract peer identity from the verified connection
        let (_io, server_conn) = tls_stream.get_ref();
        let peer_identity = extract_peer_identity_from_server(server_conn)?;

        Ok((tls_stream, peer_identity))
    }
}

impl From<Arc<ServerConfig>> for TlsAcceptor {
    fn from(config: Arc<ServerConfig>) -> Self {
        Self {
            inner: TokioTlsAcceptor::from(config),
        }
    }
}
