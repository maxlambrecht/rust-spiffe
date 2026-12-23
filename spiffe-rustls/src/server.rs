use crate::authorizer::Authorizer;
use crate::error::{CryptoProviderError, Error, Result};
use crate::policy::TrustDomainPolicy;
use crate::verifier::SpiffeClientCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::ServerConfig;
use spiffe::X509Source;
use std::sync::Arc;

/// Changes the finished `ServerConfig`.
type ServerConfigCustomizer = Box<dyn FnOnce(&mut ServerConfig) + Send + Sync>;

/// Builds a [`rustls::ServerConfig`] from an [`X509Source`], for mTLS.
///
/// Create it with [`crate::mtls_server`]. The configuration:
///
/// * presents the workload's X.509-SVID as the server certificate;
/// * requires a client certificate and verifies its chain against the bundle of the trust
///   domain in its SPIFFE ID, if the [`TrustDomainPolicy`] allows that trust domain;
/// * then runs the [`Authorizer`]. A rejection fails the handshake.
///
/// New handshakes use the source's current SVID and bundles, so rotation needs no new
/// configuration. The configuration holds a handle to the source, so dropping yours doesn't
/// stop it; [`X509Source::shutdown`] does. Certificate revocation isn't checked; see
/// [`SpiffeServerCertVerifier`](crate::SpiffeServerCertVerifier#revocation).
///
/// <div class="warning">
///
/// With [`crate::authorizer::any`] and the default [`TrustDomainPolicy::any_in_bundle_set`],
/// every client whose certificate verifies is accepted, from any trust domain in the source.
/// In production, pass a specific [`Authorizer`] and narrow the policy with
/// [`Self::trust_domain_policy`]; without federation, use
/// [`TrustDomainPolicy::own_trust_domain`].
///
/// </div>
///
/// # Examples
///
/// ```no_run
/// # use spiffe::X509Source;
/// use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
///
/// # async fn example(source: X509Source) -> Result<(), Box<dyn std::error::Error>> {
/// let server_config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
///     .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub struct ServerConfigBuilder {
    tls: TlsServerConfigBuilder,
    authorizer: Arc<dyn Authorizer>,
    trust_domain_policy: TrustDomainPolicy,
}

impl std::fmt::Debug for ServerConfigBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfigBuilder")
            .field("source", &"<Arc<X509Source>>")
            .field("authorizer", &"<Arc<dyn Authorizer>>")
            .field("trust_domain_policy", &self.trust_domain_policy)
            .field("alpn_protocols", &self.tls.alpn_protocols)
            .field("config_customizer", &self.tls.config_customizer.is_some())
            .field("terminal_source_policy", &self.tls.terminal_source_policy)
            .field("crypto_provider", &self.tls.crypto_provider.is_some())
            .finish()
    }
}

impl ServerConfigBuilder {
    /// Creates an mTLS builder. Equivalent to [`crate::mtls_server`].
    ///
    /// `authorizer` decides which client SPIFFE IDs are accepted. Pass
    /// [`crate::authorizer::any`] only to accept any authenticated SPIFFE ID on purpose.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, ServerConfigBuilder};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// // Every SPIFFE ID in a trust domain
    /// let config = ServerConfigBuilder::new(
    ///     source.clone(),
    ///     authorizer::trust_domains(["example.org"])?,
    /// )
    /// .build()?;
    ///
    /// // Using a closure
    /// let config = ServerConfigBuilder::new(
    ///     source.clone(),
    ///     |id: &spiffe::SpiffeId| {
    ///         id.trust_domain_name() == "example.org" && id.path().starts_with("/api/")
    ///     },
    /// )
    /// .build()?;
    ///
    /// // Accepting any authenticated SPIFFE ID, explicitly
    /// let config = ServerConfigBuilder::new(source, authorizer::any()).build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            tls: TlsServerConfigBuilder::new(source),
            authorizer: Arc::new(authorizer),
            trust_domain_policy: TrustDomainPolicy::default(),
        }
    }

    /// Sets which trust domains' bundles verify clients.
    ///
    /// Defaults to [`TrustDomainPolicy::any_in_bundle_set`], which accepts every trust
    /// domain the source has a bundle for. Without federation, use
    /// [`TrustDomainPolicy::own_trust_domain`].
    #[must_use]
    pub fn trust_domain_policy(mut self, policy: TrustDomainPolicy) -> Self {
        self.trust_domain_policy = policy;
        self
    }

    /// Sets the rustls crypto provider for this configuration.
    ///
    /// See [`ClientConfigBuilder::crypto_provider`](crate::ClientConfigBuilder::crypto_provider).
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.tls.crypto_provider = Some(provider);
        self
    }

    /// Sets the ALPN protocols to accept, most preferred first. The default is none.
    ///
    /// Use `b"h2"` for HTTP/2, which gRPC requires, and `b"http/1.1"` for HTTP/1.1.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_server};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    ///     .alpn_protocols(["h2"])
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn alpn_protocols<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.tls = self.tls.alpn_protocols(protocols);
        self
    }

    /// Deprecated name for [`Self::alpn_protocols`].
    #[deprecated(since = "0.12.0", note = "renamed to `alpn_protocols`")]
    #[must_use]
    pub fn with_alpn_protocols<I, P>(self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn_protocols(protocols)
    }

    /// Deprecated. Change the `ServerConfig` that [`Self::build`] returns instead.
    ///
    /// Runs `customizer` last, on the finished configuration. Replacing the verifier or the
    /// resolver, or turning resumption back on, removes SPIFFE authentication guarantees;
    /// build your own `rustls` configuration for that instead.
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_server};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
    ///     .build()?;
    /// // Cap the size of TLS records this side sends.
    /// config.max_fragment_size = Some(4096);
    /// # Ok(())
    /// # }
    /// ```
    #[deprecated(
        since = "0.12.0",
        note = "change the `ServerConfig` returned by `build` instead"
    )]
    #[must_use]
    pub fn with_config_customizer<F>(mut self, customizer: F) -> Self
    where
        F: FnOnce(&mut ServerConfig) + Send + Sync + 'static,
    {
        self.tls.config_customizer = Some(Box::new(customizer));
        self
    }

    /// Builds the [`rustls::ServerConfig`].
    ///
    /// Session resumption is disabled, both the session cache and tickets, because rustls
    /// doesn't call the client certificate verifier on a resumed handshake. Changing
    /// `session_storage`, `send_tls13_tickets` or `ticketer` on the returned configuration can
    /// turn it back on, depending on the combination, and accepts the exposure that
    /// [`disable_server_resumption`](crate::disable_server_resumption#why-disable-it)
    /// describes.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`ClientConfigBuilder::build`](crate::ClientConfigBuilder::build).
    ///
    /// # Runtime
    ///
    /// The Tokio runtime that is current when `build` is called must outlive the configuration,
    /// but it doesn't have to be driven; see
    /// [`ClientConfigBuilder::build`](crate::ClientConfigBuilder::build).
    pub fn build(self) -> Result<ServerConfig> {
        self.build_with_status().map(|(config, _)| config)
    }

    /// Sets what new handshakes do once the source has closed or the material watcher has
    /// stopped.
    ///
    /// Defaults to [`FailClosed`](crate::TerminalSourcePolicy::FailClosed): they fail. For what
    /// [`RetainFinal`](crate::TerminalSourcePolicy::RetainFinal) keeps in use, and until when,
    /// see [`TerminalSourcePolicy`](crate::TerminalSourcePolicy).
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: crate::TerminalSourcePolicy) -> Self {
        self.tls.terminal_source_policy = policy;
        self
    }

    /// Builds the configuration and a [`TlsStatus`](crate::TlsStatus), which reports whether
    /// TLS material is available, why not, and whether refresh continues.
    ///
    /// The status holds a handle to the source, so drop it together with the configuration;
    /// see [its lifetime](crate::TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(ServerConfig, crate::TlsStatus)> {
        self.tls
            .build_with_client_verification(Some((self.authorizer, self.trust_domain_policy)))
    }
}

/// Builds a [`rustls::ServerConfig`] from an [`X509Source`], for one-way TLS.
///
/// Create it with [`crate::tls_server`]. The server presents the workload's X.509-SVID and
/// requests no client certificate.
///
/// The configuration holds a handle to the source, so dropping yours doesn't stop it;
/// [`X509Source::shutdown`] does.
pub struct TlsServerConfigBuilder {
    source: Arc<X509Source>,
    alpn_protocols: Vec<Vec<u8>>,
    terminal_source_policy: crate::TerminalSourcePolicy,
    crypto_provider: Option<Arc<CryptoProvider>>,
    config_customizer: Option<ServerConfigCustomizer>,
}

impl std::fmt::Debug for TlsServerConfigBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerConfigBuilder")
            .field("alpn_protocols", &self.alpn_protocols)
            .field("terminal_source_policy", &self.terminal_source_policy)
            .field("crypto_provider", &self.crypto_provider.is_some())
            .field("config_customizer", &self.config_customizer.is_some())
            .finish_non_exhaustive()
    }
}

impl TlsServerConfigBuilder {
    /// Creates a one-way TLS builder. Equivalent to [`crate::tls_server`].
    pub fn new(source: X509Source) -> Self {
        Self {
            source: Arc::new(source),
            alpn_protocols: Vec::new(),
            terminal_source_policy: crate::TerminalSourcePolicy::default(),
            crypto_provider: None,
            config_customizer: None,
        }
    }

    /// Sets the rustls crypto provider for this configuration.
    ///
    /// It is used for the TLS configuration and for loading every SVID private key, including
    /// rotated ones. Without this setting, `build()` chooses one as described in
    /// [Crypto provider](crate#crypto-provider).
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.crypto_provider = Some(provider);
        self
    }

    /// Sets the ALPN protocols to accept, most preferred first. The default is none.
    #[must_use]
    pub fn alpn_protocols<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn_protocols = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Sets what new handshakes do once the source has closed or the material watcher has
    /// stopped.
    ///
    /// Defaults to [`FailClosed`](crate::TerminalSourcePolicy::FailClosed): they fail. For what
    /// [`RetainFinal`](crate::TerminalSourcePolicy::RetainFinal) keeps in use, and until when,
    /// see [`TerminalSourcePolicy`](crate::TerminalSourcePolicy).
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: crate::TerminalSourcePolicy) -> Self {
        self.terminal_source_policy = policy;
        self
    }

    /// Builds the [`rustls::ServerConfig`].
    ///
    /// Session resumption is disabled, so every handshake uses the current SVID.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`ClientConfigBuilder::build`](crate::ClientConfigBuilder::build).
    ///
    /// # Runtime
    ///
    /// The Tokio runtime that is current when `build` is called must outlive the configuration,
    /// but it doesn't have to be driven; see
    /// [`ClientConfigBuilder::build`](crate::ClientConfigBuilder::build).
    pub fn build(self) -> Result<ServerConfig> {
        self.build_with_status().map(|(config, _)| config)
    }

    /// Builds the configuration and a [`TlsStatus`](crate::TlsStatus), which reports whether
    /// TLS material is available, why not, and whether refresh continues.
    ///
    /// The status holds a handle to the source, so drop it together with the configuration;
    /// see [its lifetime](crate::TlsStatus#lifetime).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(ServerConfig, crate::TlsStatus)> {
        self.build_with_client_verification(None)
    }

    fn build_with_client_verification(
        self,
        client_verification: Option<(Arc<dyn Authorizer>, TrustDomainPolicy)>,
    ) -> Result<(ServerConfig, crate::TlsStatus)> {
        let (crypto, watcher) = crate::cert_verifier::watch_source(
            self.source,
            self.terminal_source_policy,
            self.crypto_provider,
        )?;
        let status = watcher.status();
        let builder = ServerConfig::builder_with_provider(Arc::clone(&crypto))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::CryptoProvider(CryptoProviderError::rustls(e)))?;

        let builder = if let Some((authorizer, trust_domain_policy)) = client_verification {
            builder.with_client_cert_verifier(Arc::new(SpiffeClientCertVerifier::new(
                Arc::new(watcher.clone()),
                crypto,
                authorizer,
                trust_domain_policy,
            )))
        } else {
            builder.with_no_client_auth()
        };
        let mut cfg = builder.with_cert_resolver(Arc::new(
            resolve_server::SpiffeServerCertResolver::new(watcher),
        ));

        cfg.alpn_protocols = self.alpn_protocols;

        // rustls doesn't call the verifier on a resumed handshake; see `ServerConfigBuilder::build`.
        crate::disable_server_resumption(&mut cfg);

        // Last, so it sees the finished configuration.
        if let Some(customizer) = self.config_customizer {
            customizer(&mut cfg);
        }

        Ok((cfg, status))
    }
}

pub(crate) mod resolve_server {
    use crate::resolve::MaterialWatcher;
    use rustls::server::ResolvesServerCert;
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    /// A rustls [`ResolvesServerCert`] that presents the source's current X.509-SVID.
    ///
    /// This is the resolver [`crate::mtls_server`] and [`crate::tls_server`] install.
    /// Build one with [`crate::server_cert_resolver`] to install it in a
    /// [`rustls::ServerConfig`] you build yourself.
    ///
    /// Each handshake gets the SVID of the source's current revision, whatever server name
    /// the client indicates. While no usable material is available (a withdrawn or
    /// unconvertible SVID, a revision published after the material watcher stopped, or a
    /// closed source under [`crate::TerminalSourcePolicy::FailClosed`]), it resolves no
    /// certificate and rustls fails the handshake.
    ///
    /// Clones share their source material.
    #[derive(Clone)]
    pub struct SpiffeServerCertResolver {
        watcher: MaterialWatcher,
    }

    impl SpiffeServerCertResolver {
        pub(crate) const fn new(watcher: MaterialWatcher) -> Self {
            Self { watcher }
        }
    }

    impl std::fmt::Debug for SpiffeServerCertResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SpiffeServerCertResolver").finish()
        }
    }

    impl ResolvesServerCert for SpiffeServerCertResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<CertifiedKey>> {
            self.watcher
                .current()
                .ok()
                .map(|material| Arc::clone(&material.certified_key))
        }
    }
}
