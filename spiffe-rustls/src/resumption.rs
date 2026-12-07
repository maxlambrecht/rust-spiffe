//! Disabling TLS session resumption on rustls configurations.
//!
//! rustls does not call the certificate verifier on a resumed handshake. A resumed
//! session would therefore outlive the peer's SVID and skip bundle, policy and
//! authorizer changes made since the session was established, for as long as the
//! peer keeps resuming. Every resumed TLS 1.3 handshake issues new tickets, a TLS 1.2
//! server with a ticketer issues a new ticket on each resumption, and TLS 1.2
//! sessions in rustls's default `ServerSessionMemoryCache` have no lifetime, so a
//! peer that reconnects before its latest ticket expires is never verified again.

use rustls::server::{NoServerSessionStorage, ProducesTickets};
use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;

/// Disables TLS session resumption on a client configuration.
///
/// The client neither stores sessions nor offers them, so every handshake is a
/// full handshake that runs the server certificate verifier. [`crate::mtls_client`]
/// and [`crate::tls_client`] apply this to the configurations they build. Apply it
/// to a configuration you build with [`crate::server_cert_verifier`]; call it after
/// any other change to `config.resumption`.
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
/// The server keeps no session cache, issues no TLS 1.3 tickets, and has no
/// ticketer for TLS 1.2 tickets, so every handshake is a full handshake that runs
/// the client certificate verifier. [`crate::mtls_server`] and [`crate::tls_server`]
/// apply this to the configurations they build. Apply it to a configuration you
/// build with [`crate::client_cert_verifier`]; call it after any other change to
/// `session_storage`, `send_tls13_tickets` or `ticketer`.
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
