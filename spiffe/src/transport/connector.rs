//! gRPC channel connector for SPIFFE endpoints.
//!
//! Builds a `tonic::transport::Channel` from a parsed [`Endpoint`].
//!
//! Supported transports:
//! - `unix:///path` or `unix:/path` (Unix domain sockets; Unix platforms only).
//!   The path is the percent-decoded filesystem path from [`Endpoint::parse`](crate::transport::Endpoint::parse).
//! - `tcp://1.2.3.4:port` or `tcp:1.2.3.4:port`
//!
//! Available when the `transport-grpc` feature is enabled (or any feature that enables it,
//! such as `workload-api`).

use std::net::IpAddr;
use std::path::Path;

use hyper_util::rt::TokioIo;
#[cfg(unix)]
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint as TonicEndpoint, Uri};
use tower::service_fn;

use crate::transport::endpoint::Endpoint;
use crate::transport::TransportError;

const TONIC_DUMMY_URI: &str = "http://localhost";

/// Connect to a SPIFFE endpoint and return a `tonic` gRPC channel.
///
/// ## Errors
///
/// Returns [`TransportError`] if:
/// - the endpoint transport is unsupported on the current platform,
/// - the tonic endpoint could not be constructed,
/// - or the underlying connection fails.
pub async fn connect(endpoint: &Endpoint) -> Result<Channel, TransportError> {
    match endpoint {
        Endpoint::Unix(path) => connect_unix(path).await,
        Endpoint::Tcp { host, port } => connect_tcp(*host, *port).await,
    }
}

/// Format a TCP URI for the given host and port, bracketing IPv6 addresses
/// per RFC 2732.
fn tcp_uri(host: IpAddr, port: u16) -> String {
    match host {
        IpAddr::V4(v4) => format!("http://{v4}:{port}"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
    }
}

/// Connects over plaintext HTTP.
///
/// # Security
///
/// This transport does **not** use TLS. Private key material and JWT-SVIDs
/// are transmitted in cleartext, and the caller trusts whatever answers at the
/// address. The SPIFFE Workload Endpoint specification prefers Unix domain
/// sockets and allows TCP only where the network lets the endpoint strongly
/// authenticate the workload (loopback in a network namespace no other workload
/// shares, or equivalent controls).
/// The traffic must also be unobservable by anyone else, for example loopback.
/// The public statement of this boundary is on [`Endpoint`].
async fn connect_tcp(host: IpAddr, port: u16) -> Result<Channel, TransportError> {
    let uri = tcp_uri(host, port);
    TonicEndpoint::try_from(uri)
        .map_err(TransportError::from_transport)?
        .connect()
        .await
        .map_err(TransportError::from_transport)
}

async fn connect_unix(path: &Path) -> Result<Channel, TransportError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err(TransportError::UnsupportedEndpointTransport { scheme: "unix" });
    }

    #[cfg(unix)]
    {
        let path = path.to_owned();

        let channel = TonicEndpoint::try_from(TONIC_DUMMY_URI)
            .map_err(TransportError::from_transport)?
            .connect_with_connector(service_fn(move |_: Uri| {
                let path = path.clone();
                async move {
                    let stream = UnixStream::connect(&path).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(stream))
                }
            }))
            .await
            .map_err(TransportError::from_transport)?;

        Ok(channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn tcp_uri_formats_ipv4() {
        let uri = tcp_uri(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        assert_eq!(uri, "http://127.0.0.1:8080");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn log_rendering_of_a_missing_socket_keeps_the_os_error() {
        let path = std::env::temp_dir().join(format!(
            "spiffe-connector-missing-{}.sock",
            std::process::id()
        ));
        assert!(!path.exists());

        let err = connect(&Endpoint::Unix(path)).await.unwrap_err();
        assert!(matches!(err, TransportError::Connect(_)), "{err:?}");

        // The connect error wraps `tonic::transport::Error`, whose own `Display` is
        // only "transport error"; the OS error is further down the source chain.
        let logged = crate::observability::error_chain(&err).to_string();
        assert!(logged.contains("(os error 2)"), "{logged}");
    }

    #[test]
    fn tcp_uri_brackets_ipv6() {
        let uri = tcp_uri(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        assert_eq!(uri, "http://[::1]:443");
    }
}
