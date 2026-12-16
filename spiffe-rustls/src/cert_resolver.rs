//! Builders for the SVID certificate resolvers, for configurations built by the caller.

use crate::cert_verifier::watch_source;
use crate::client::resolve_client::SpiffeClientCertResolver;
use crate::error::Result;
use crate::resolve::{TerminalSourcePolicy, TlsStatus};
use crate::server::resolve_server::SpiffeServerCertResolver;
use rustls::crypto::CryptoProvider;
use spiffe::X509Source;
use std::sync::Arc;

/// Settings shared by the server and client certificate resolver builders.
struct ResolverSettings {
    source: Arc<X509Source>,
    terminal_source_policy: TerminalSourcePolicy,
    crypto_provider: Option<Arc<CryptoProvider>>,
}

impl ResolverSettings {
    fn new(source: X509Source) -> Self {
        Self {
            source: Arc::new(source),
            terminal_source_policy: TerminalSourcePolicy::default(),
            crypto_provider: None,
        }
    }

    fn debug(&self, name: &str, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(name)
            .field("source", &"<Arc<X509Source>>")
            .field("terminal_source_policy", &self.terminal_source_policy)
            .field("crypto_provider", &self.crypto_provider.is_some())
            .finish()
    }
}

/// Builds a [`SpiffeServerCertResolver`] for a [`rustls::ServerConfig`] you build yourself.
///
/// Create it with [`crate::server_cert_resolver`]. The resolver is the one
/// [`crate::mtls_server`] and [`crate::tls_server`] install, with the same SVID
/// selection, rotation and source lifecycle. It presents the server's own SVID; to
/// authenticate clients, install a verifier from [`crate::client_cert_verifier`] in
/// the same configuration.
///
/// # Your configuration
///
/// * Build the configuration with the same crypto provider as the resolver. The
///   resolver loads the SVID private key with its provider.
/// * Disable session resumption with [`crate::disable_server_resumption`] when the
///   configuration also verifies clients. A resumed handshake runs no verifier.
///
/// # Examples
///
/// ```no_run
/// # #[cfg(feature = "aws-lc-rs")]
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe_rustls::{authorizer, client_cert_verifier, server_cert_resolver};
/// use std::sync::Arc;
///
/// let source = spiffe::X509Source::new().await?;
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
///
/// let resolver = server_cert_resolver(source.clone())
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
/// let verifier = client_cert_verifier(source, authorizer::trust_domains(["example.org"])?)
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
///
/// let mut config = rustls::ServerConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .with_client_cert_verifier(verifier)
///     .with_cert_resolver(resolver);
/// spiffe_rustls::disable_server_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
pub struct ServerCertResolverBuilder {
    settings: ResolverSettings,
}

impl std::fmt::Debug for ServerCertResolverBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.settings.debug("ServerCertResolverBuilder", f)
    }
}

impl ServerCertResolverBuilder {
    /// Creates a builder from an `X509Source`.
    ///
    /// Equivalent to [`crate::server_cert_resolver`].
    pub fn new(source: X509Source) -> Self {
        Self {
            settings: ResolverSettings::new(source),
        }
    }

    /// Sets behavior after terminal source or watcher closure.
    ///
    /// Defaults to [`TerminalSourcePolicy::FailClosed`]: after the source is shut
    /// down or fails permanently, the resolver presents no certificate. Pass
    /// [`TerminalSourcePolicy::RetainFinal`] to keep presenting the final SVID.
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: TerminalSourcePolicy) -> Self {
        self.settings.terminal_source_policy = policy;
        self
    }

    /// Sets the rustls crypto provider the resolver uses.
    ///
    /// The provider loads every SVID private key, including rotated ones. Without
    /// this setting, `build()` uses the process default
    /// ([`CryptoProvider::get_default`]), then the provider of the single enabled `ring`
    /// or `aws-lc-rs` feature, used for this resolver only. `spiffe-rustls` never
    /// installs a process default.
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.settings.crypto_provider = Some(provider);
        self
    }

    /// Builds the resolver.
    ///
    /// The resolver keeps its material current with the source in the background
    /// for as long as it, or a configuration holding it, is alive.
    ///
    /// # Errors
    ///
    /// Returns an error if no crypto provider is available
    /// ([`crate::Error::NoCryptoProvider`], or [`crate::Error::AmbiguousCryptoProvider`] with both
    /// backend features enabled), if no Tokio runtime is current, or if
    /// the source has no usable X.509 SVID and bundles, including an SVID key the
    /// provider cannot load ([`crate::Error::CertifiedKey`]).
    ///
    /// # Runtime
    ///
    /// The material watcher runs on the Tokio runtime that is current when `build`
    /// is called; see [`crate::ServerConfigBuilder::build`].
    pub fn build(self) -> Result<Arc<SpiffeServerCertResolver>> {
        self.build_with_status().map(|(resolver, _)| resolver)
    }

    /// Builds the resolver and a material and refresh status subscription.
    ///
    /// The status holds a handle to the source: while it is alive, dropping the
    /// resolver and every other source handle doesn't stop the source. See
    /// [`TlsStatus`](crate::TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(Arc<SpiffeServerCertResolver>, TlsStatus)> {
        let ResolverSettings {
            source,
            terminal_source_policy,
            crypto_provider,
        } = self.settings;
        let (_crypto, watcher) = watch_source(source, terminal_source_policy, crypto_provider)?;
        let status = watcher.status();
        Ok((Arc::new(SpiffeServerCertResolver::new(watcher)), status))
    }
}

/// Builds a [`SpiffeClientCertResolver`] for a [`rustls::ClientConfig`] you build yourself.
///
/// Create it with [`crate::client_cert_resolver`]. The resolver is the one
/// [`crate::mtls_client`] installs, with the same SVID selection, rotation and
/// source lifecycle. It presents the client's own SVID; to authenticate the server,
/// install a verifier from [`crate::server_cert_verifier`] in the same configuration.
///
/// # Your configuration
///
/// * Build the configuration with the same crypto provider as the resolver. The
///   resolver loads the SVID private key with its provider.
/// * Disable session resumption with [`crate::disable_client_resumption`]. A
///   resumed handshake runs no verifier.
///
/// # Examples
///
/// ```no_run
/// # #[cfg(feature = "aws-lc-rs")]
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe_rustls::{authorizer, client_cert_resolver, server_cert_verifier};
/// use std::sync::Arc;
///
/// let source = spiffe::X509Source::new().await?;
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
///
/// let resolver = client_cert_resolver(source.clone())
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
/// let verifier = server_cert_verifier(source, authorizer::exact(["spiffe://example.org/api"])?)
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
///
/// let mut config = rustls::ClientConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .dangerous()
///     .with_custom_certificate_verifier(verifier)
///     .with_client_cert_resolver(resolver);
/// spiffe_rustls::disable_client_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
pub struct ClientCertResolverBuilder {
    settings: ResolverSettings,
}

impl std::fmt::Debug for ClientCertResolverBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.settings.debug("ClientCertResolverBuilder", f)
    }
}

impl ClientCertResolverBuilder {
    /// Creates a builder from an `X509Source`.
    ///
    /// Equivalent to [`crate::client_cert_resolver`].
    pub fn new(source: X509Source) -> Self {
        Self {
            settings: ResolverSettings::new(source),
        }
    }

    /// Sets behavior after terminal source or watcher closure.
    ///
    /// Defaults to [`TerminalSourcePolicy::FailClosed`]: after the source is shut
    /// down or fails permanently, the resolver presents no certificate. Pass
    /// [`TerminalSourcePolicy::RetainFinal`] to keep presenting the final SVID.
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: TerminalSourcePolicy) -> Self {
        self.settings.terminal_source_policy = policy;
        self
    }

    /// Sets the rustls crypto provider the resolver uses.
    ///
    /// See [`ServerCertResolverBuilder::crypto_provider`].
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.settings.crypto_provider = Some(provider);
        self
    }

    /// Builds the resolver.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`ServerCertResolverBuilder::build`].
    pub fn build(self) -> Result<Arc<SpiffeClientCertResolver>> {
        self.build_with_status().map(|(resolver, _)| resolver)
    }

    /// Builds the resolver and a material and refresh status subscription.
    ///
    /// The status holds a handle to the source: while it is alive, dropping the
    /// resolver and every other source handle doesn't stop the source. See
    /// [`TlsStatus`](crate::TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`ServerCertResolverBuilder::build`].
    pub fn build_with_status(self) -> Result<(Arc<SpiffeClientCertResolver>, TlsStatus)> {
        let ResolverSettings {
            source,
            terminal_source_policy,
            crypto_provider,
        } = self.settings;
        let (_crypto, watcher) = watch_source(source, terminal_source_policy, crypto_provider)?;
        let status = watcher.status();
        Ok((Arc::new(SpiffeClientCertResolver::new(watcher)), status))
    }
}
