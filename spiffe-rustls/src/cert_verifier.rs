//! Builders for the SPIFFE certificate verifiers, for configurations built by the caller.

use crate::authorizer::Authorizer;
use crate::error::Result;
use crate::policy::TrustDomainPolicy;
use crate::resolve::{MaterialWatcher, TerminalSourcePolicy, TlsStatus};
use crate::verifier::{SpiffeClientCertVerifier, SpiffeServerCertVerifier};
use rustls::crypto::CryptoProvider;
use spiffe::X509Source;
use std::sync::Arc;

/// Resolves the crypto provider and starts the TLS material watcher, for every builder.
pub(crate) fn watch_source(
    source: Arc<X509Source>,
    terminal_source_policy: TerminalSourcePolicy,
    crypto_provider: Option<Arc<CryptoProvider>>,
) -> Result<(Arc<CryptoProvider>, MaterialWatcher)> {
    let crypto = crate::crypto::resolve_provider(crypto_provider)?;
    let watcher = MaterialWatcher::spawn(source, terminal_source_policy, Arc::clone(&crypto))?;
    Ok((crypto, watcher))
}

/// Settings shared by the server and client certificate verifier builders.
struct VerifierSettings {
    source: Arc<X509Source>,
    authorizer: Arc<dyn Authorizer>,
    trust_domain_policy: TrustDomainPolicy,
    terminal_source_policy: TerminalSourcePolicy,
    crypto_provider: Option<Arc<CryptoProvider>>,
}

impl VerifierSettings {
    fn new<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            source: Arc::new(source),
            authorizer: Arc::new(authorizer),
            trust_domain_policy: TrustDomainPolicy::default(),
            terminal_source_policy: TerminalSourcePolicy::default(),
            crypto_provider: None,
        }
    }

    fn debug(&self, name: &str, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(name)
            .field("source", &"<Arc<X509Source>>")
            .field("authorizer", &"<Arc<dyn Authorizer>>")
            .field("trust_domain_policy", &self.trust_domain_policy)
            .field("terminal_source_policy", &self.terminal_source_policy)
            .field("crypto_provider", &self.crypto_provider.is_some())
            .finish()
    }
}

/// Builds a [`SpiffeServerCertVerifier`] for a [`rustls::ClientConfig`] you build yourself.
///
/// Create it with [`crate::server_cert_verifier`]. The verifier is the one
/// [`crate::mtls_client`] installs, with the same defaults.
///
/// # Your configuration
///
/// The verifier cannot control the rest of your configuration:
///
/// * Disable session resumption with [`crate::disable_client_resumption`], after any other
///   change to it: rustls doesn't call the verifier on a resumed handshake.
/// * The verifier ignores the TLS server name: the server is identified by its
///   SPIFFE ID, so connecting to `localhost` or an IP address works.
/// * Build the configuration with the same crypto provider as the verifier, so
///   the handshake signature schemes the verifier advertises are ones it can check.
/// # Examples
///
/// ```no_run
/// # #[cfg(feature = "aws-lc-rs")]
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe_rustls::{authorizer, server_cert_verifier};
/// use std::sync::Arc;
///
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
///
/// let verifier = server_cert_verifier(source, authorizer::exact(["spiffe://example.org/api"])?)
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
///
/// let mut config = rustls::ClientConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .dangerous()
///     .with_custom_certificate_verifier(verifier)
///     .with_no_client_auth();
/// spiffe_rustls::disable_client_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
pub struct ServerCertVerifierBuilder {
    settings: VerifierSettings,
}

impl std::fmt::Debug for ServerCertVerifierBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.settings.debug("ServerCertVerifierBuilder", f)
    }
}

impl ServerCertVerifierBuilder {
    /// Creates a builder. Equivalent to [`crate::server_cert_verifier`].
    ///
    /// `authorizer` decides which server SPIFFE IDs are accepted. Pass
    /// [`crate::authorizer::any`] only to accept any authenticated SPIFFE ID on purpose.
    pub fn new<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            settings: VerifierSettings::new(source, authorizer),
        }
    }

    /// Sets which trust domains' bundles verify the server.
    ///
    /// Defaults to [`TrustDomainPolicy::any_in_bundle_set`], which accepts every trust
    /// domain the source has a bundle for. Without federation, use
    /// [`TrustDomainPolicy::own_trust_domain`].
    #[must_use]
    pub fn trust_domain_policy(mut self, policy: TrustDomainPolicy) -> Self {
        self.settings.trust_domain_policy = policy;
        self
    }

    /// Sets what verification does once the source has closed or the material watcher has
    /// stopped.
    ///
    /// Defaults to [`TerminalSourcePolicy::FailClosed`]: it fails. For what
    /// [`TerminalSourcePolicy::RetainFinal`] keeps in use, and until when, see
    /// [`TerminalSourcePolicy`].
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: TerminalSourcePolicy) -> Self {
        self.settings.terminal_source_policy = policy;
        self
    }

    /// Sets the rustls crypto provider the verifier uses.
    ///
    /// It verifies the certificate chain and handshake signatures, and loads the source's SVID
    /// private key, which the verifier's material includes. Without this setting, `build()`
    /// chooses one as described in [Crypto provider](crate#crypto-provider).
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.settings.crypto_provider = Some(provider);
        self
    }

    /// Builds the verifier.
    ///
    /// The verifier keeps its material current with the source in the background
    /// for as long as it, or a configuration holding it, is alive.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`crate::ClientConfigBuilder::build`], except
    /// [`crate::Error::CryptoProvider`]. The source needs a usable X.509-SVID although the
    /// verifier presents none, because its SVID and bundles are converted together.
    ///
    /// # Runtime
    ///
    /// The Tokio runtime that is current when `build` is called must outlive the verifier, but
    /// it doesn't have to be driven; see
    /// [`ClientConfigBuilder::build`](crate::ClientConfigBuilder::build).
    pub fn build(self) -> Result<Arc<SpiffeServerCertVerifier>> {
        self.build_with_status().map(|(verifier, _)| verifier)
    }

    /// Builds the verifier and a [`TlsStatus`], which reports whether TLS material is
    /// available, why not, and whether refresh continues.
    ///
    /// The status holds a handle to the source, so drop it together with the verifier; see
    /// [its lifetime](TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(Arc<SpiffeServerCertVerifier>, TlsStatus)> {
        let VerifierSettings {
            source,
            authorizer,
            trust_domain_policy,
            terminal_source_policy,
            crypto_provider,
        } = self.settings;
        let (crypto, watcher) = watch_source(source, terminal_source_policy, crypto_provider)?;
        let status = watcher.status();
        let verifier = SpiffeServerCertVerifier::new(
            Arc::new(watcher),
            crypto,
            authorizer,
            trust_domain_policy,
        );
        Ok((Arc::new(verifier), status))
    }
}

/// Builds a [`SpiffeClientCertVerifier`] for a [`rustls::ServerConfig`] you build yourself.
///
/// Create it with [`crate::client_cert_verifier`]. The verifier is the one
/// [`crate::mtls_server`] installs, with the same defaults. It requires a client
/// certificate.
///
/// # Your configuration
///
/// The verifier cannot control the rest of your configuration:
///
/// * Disable session resumption with [`crate::disable_server_resumption`], after any other
///   change to the session cache or tickets: rustls doesn't call the verifier on a resumed
///   handshake.
/// * Build the configuration with the same crypto provider as the verifier, so
///   the handshake signature schemes the verifier advertises are ones it can check.
///
/// # Examples
///
/// ```no_run
/// # #[cfg(feature = "aws-lc-rs")]
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
/// use spiffe_rustls::{authorizer, client_cert_verifier};
/// use std::sync::Arc;
///
/// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
///
/// let verifier = client_cert_verifier(source, authorizer::trust_domains(["example.org"])?)
///     .crypto_provider(Arc::clone(&provider))
///     .build()?;
///
/// let resolver = rustls::server::ResolvesServerCertUsingSni::new();
/// let mut config = rustls::ServerConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .with_client_cert_verifier(verifier)
///     .with_cert_resolver(Arc::new(resolver));
/// spiffe_rustls::disable_server_resumption(&mut config);
/// # Ok(())
/// # }
/// ```
pub struct ClientCertVerifierBuilder {
    settings: VerifierSettings,
}

impl std::fmt::Debug for ClientCertVerifierBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.settings.debug("ClientCertVerifierBuilder", f)
    }
}

impl ClientCertVerifierBuilder {
    /// Creates a builder. Equivalent to [`crate::client_cert_verifier`].
    ///
    /// `authorizer` decides which client SPIFFE IDs are accepted. Pass
    /// [`crate::authorizer::any`] only to accept any authenticated SPIFFE ID on purpose.
    pub fn new<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            settings: VerifierSettings::new(source, authorizer),
        }
    }

    /// Sets which trust domains' bundles verify clients.
    ///
    /// Defaults to [`TrustDomainPolicy::any_in_bundle_set`], which accepts every trust
    /// domain the source has a bundle for. Without federation, use
    /// [`TrustDomainPolicy::own_trust_domain`].
    #[must_use]
    pub fn trust_domain_policy(mut self, policy: TrustDomainPolicy) -> Self {
        self.settings.trust_domain_policy = policy;
        self
    }

    /// Sets what verification does once the source has closed or the material watcher has
    /// stopped.
    ///
    /// Defaults to [`TerminalSourcePolicy::FailClosed`]: it fails. For what
    /// [`TerminalSourcePolicy::RetainFinal`] keeps in use, and until when, see
    /// [`TerminalSourcePolicy`].
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: TerminalSourcePolicy) -> Self {
        self.settings.terminal_source_policy = policy;
        self
    }

    /// Sets the rustls crypto provider the verifier uses.
    ///
    /// See [`ServerCertVerifierBuilder::crypto_provider`].
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.settings.crypto_provider = Some(provider);
        self
    }

    /// Builds the verifier.
    ///
    /// For its lifetime and runtime requirements, see
    /// [`ServerCertVerifierBuilder::build`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`ServerCertVerifierBuilder::build`].
    pub fn build(self) -> Result<Arc<SpiffeClientCertVerifier>> {
        self.build_with_status().map(|(verifier, _)| verifier)
    }

    /// Builds the verifier and a [`TlsStatus`], which reports whether TLS material is
    /// available, why not, and whether refresh continues.
    ///
    /// The status holds a handle to the source, so drop it together with the verifier; see
    /// [its lifetime](TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(Arc<SpiffeClientCertVerifier>, TlsStatus)> {
        let VerifierSettings {
            source,
            authorizer,
            trust_domain_policy,
            terminal_source_policy,
            crypto_provider,
        } = self.settings;
        let (crypto, watcher) = watch_source(source, terminal_source_policy, crypto_provider)?;
        let status = watcher.status();
        let verifier = SpiffeClientCertVerifier::new(
            Arc::new(watcher),
            crypto,
            authorizer,
            trust_domain_policy,
        );
        Ok((Arc::new(verifier), status))
    }
}
