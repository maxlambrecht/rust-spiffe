//! Disabling TLS session resumption on rustls configurations.

use rustls::server::{NoServerSessionStorage, ProducesTickets};
use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;

/// Disables TLS session resumption on a client configuration.
///
/// The client neither stores sessions nor offers them, so every handshake is a full one that
/// runs the server certificate verifier. For what resumption would skip, see
/// [`disable_server_resumption`](disable_server_resumption#why-disable-it).
///
/// [`crate::mtls_client`] and [`crate::tls_client`] do this for you. Call it on a
/// configuration you build with [`crate::server_cert_verifier`], after any other change to
/// `config.resumption`.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "aws-lc-rs")]
/// # {
/// use std::sync::Arc;
///
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
/// let mut config = rustls::ClientConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()
///     .unwrap()
///     .with_root_certificates(rustls::RootCertStore::empty())
///     .with_no_client_auth();
/// spiffe_rustls::disable_client_resumption(&mut config);
/// # }
/// ```
pub fn disable_client_resumption(config: &mut ClientConfig) {
    config.resumption = rustls::client::Resumption::disabled();
}

/// Disables TLS session resumption on a server configuration.
///
/// The server keeps no session cache, issues no TLS 1.3 tickets, and has no ticketer for
/// TLS 1.2 tickets, so every handshake is a full one that runs the client certificate
/// verifier, if there is one.
///
/// [`crate::mtls_server`] and [`crate::tls_server`] do this for you. Call it on a
/// configuration you build with [`crate::client_cert_verifier`], after any other change to
/// `session_storage`, `send_tls13_tickets` or `ticketer`.
///
/// # Why disable it
///
/// rustls doesn't call the certificate verifier on a resumed handshake, and the connection
/// keeps the peer certificate of the original one. This holds on both sides: the server doesn't
/// verify the client again, and the client doesn't verify the server again. The peer stays
/// accepted past its SVID's expiry and past any bundle, policy or authorizer change, such as an
/// ended federation, as long as each resumption happens before the latest ticket or session
/// expires. With rustls 0.23, that can go on indefinitely:
///
/// * a server issues new TLS 1.3 tickets on every resumed handshake;
/// * a TLS 1.2 server with a ticketer issues a new ticket on each resumption, and the tickets
///   of `Ticketer::new()` last 12 hours;
/// * TLS 1.2 sessions in the default `ServerSessionMemoryCache` have no lifetime.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "aws-lc-rs")]
/// # fn example(
/// #     chain: Vec<rustls::pki_types::CertificateDer<'static>>,
/// #     key: rustls::pki_types::PrivateKeyDer<'static>,
/// # ) -> Result<(), rustls::Error> {
/// use std::sync::Arc;
///
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
/// let mut config = rustls::ServerConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .with_no_client_auth()
///     .with_single_cert(chain, key)?;
/// spiffe_rustls::disable_server_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
pub fn disable_server_resumption(config: &mut ServerConfig) {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.ticketer = Arc::new(NoTickets);
}

/// A ticketer that never produces or accepts tickets.
#[derive(Debug)]
struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
