use crate::authorizer::Authorizer;
use crate::error::{CryptoProviderError, Error, Result};
use crate::policy::TrustDomainPolicy;
use crate::verifier::SpiffeClientCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::ServerConfig;
use spiffe::X509Source;
use std::sync::Arc;

/// Function type for customizing a `ServerConfig`.
type ServerConfigCustomizer = Box<dyn FnOnce(&mut ServerConfig) + Send + Sync>;

/// Builds a [`rustls::ServerConfig`] backed by a live SPIFFE `X509Source`.
///
/// The resulting server configuration:
///
/// * presents the current SPIFFE X.509 SVID as the server certificate
/// * requires and validates client certificates (mTLS)
/// * authorizes the client by SPIFFE ID (URI SAN)
///
/// ## Revocation
///
/// Peer verification does not enforce Workload API CRLs or stapled OCSP.
/// Operators are responsible for revocation policy beyond trust-bundle changes
/// and certificate expiry.
///
/// ## Trust Domain Selection
///
/// The builder uses the bundle set from `X509Source`, which may contain bundles
/// for multiple trust domains (when SPIFFE federation is configured). The verifier
/// automatically selects the correct bundle based on the peer's SPIFFE ID—no
/// manual configuration is required. You can optionally restrict which trust
/// domains are accepted using [`Self::trust_domain_policy`].
///
/// The default policy is [`TrustDomainPolicy::any_in_bundle_set`], which accepts any
/// trust domain present in the source bundle set. For non-federated deployments,
/// prefer [`TrustDomainPolicy::own_trust_domain`] to restrict verification to the
/// workload's own trust domain. [`TrustDomainPolicy::only`] pins a named one.
///
/// ## Authorization
///
/// Client authorization is performed by invoking the provided [`Authorizer`] with
/// a [`crate::PeerContext`] holding the client's SPIFFE ID (from the certificate's
/// URI SAN), and its leaf certificate. The authorizer runs after that leaf has been
/// validated against the bundle of the peer's trust domain. A rejection fails the handshake
/// with [`crate::Error::UnauthorizedSpiffeId`], which carries the reason.
///
/// The authorizer is required and has no default. [`crate::authorizer::any`]
/// accepts any authenticated SPIFFE ID from any trust domain accepted by the
/// configured trust-domain policy; pass it only when that is intended.
///
/// <div class="warning">
///
/// **Security:** authentication validates the client certificate against the
/// trust bundle for the peer's SPIFFE ID trust domain. With
/// [`crate::authorizer::any`] and the default [`TrustDomainPolicy::any_in_bundle_set`],
/// any client whose certificate validates is allowed. Production deployments
/// should normally pass a specific [`Authorizer`] and an appropriate
/// [`TrustDomainPolicy`] (via [`Self::trust_domain_policy`]);
/// [`TrustDomainPolicy::own_trust_domain`] is suitable when federation is not required.
///
/// </div>
///
/// # Examples
///
/// ```no_run
/// use spiffe::X509Source;
/// use spiffe_rustls::{authorizer, mtls_server, TrustDomainPolicy};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::new().await?;
///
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
    /// Creates a new builder from an `X509Source` and an authorizer.
    ///
    /// The authorizer decides which client SPIFFE IDs are accepted. It is
    /// required; pass [`crate::authorizer::any`] to accept any authenticated
    /// SPIFFE ID on purpose.
    ///
    /// Defaults:
    /// - Trust domain policy: [`TrustDomainPolicy::any_in_bundle_set`], which accepts any
    ///   trust domain present in the source bundle set
    /// - ALPN protocols: empty (no ALPN)
    ///
    /// Production deployments should normally set an appropriate trust domain
    /// policy via [`Self::trust_domain_policy`]; [`TrustDomainPolicy::own_trust_domain`]
    /// is suitable when federation is not required.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, ServerConfigBuilder};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    ///
    /// // Pass string literals directly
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

    /// Sets the trust domain policy.
    ///
    /// Defaults to [`TrustDomainPolicy::any_in_bundle_set`], which accepts any trust
    /// domain present in the source bundle set. For non-federated deployments,
    /// prefer [`TrustDomainPolicy::own_trust_domain`] to restrict verification to the
    /// workload's own trust domain. [`TrustDomainPolicy::only`] pins a named one.
    #[must_use]
    pub fn trust_domain_policy(mut self, policy: TrustDomainPolicy) -> Self {
        self.trust_domain_policy = policy;
        self
    }

    /// Sets the rustls crypto provider for this configuration.
    ///
    /// The provider is used for the TLS configuration, for verifying the peer's
    /// certificate chain and handshake signatures, and for loading every SVID
    /// private key, including rotated ones. Without this setting, `build()` uses
    /// the process default ([`rustls::crypto::CryptoProvider::get_default`]), then
    /// the provider of the single enabled `ring` or `aws-lc-rs` feature, used for this
    /// configuration only. `spiffe-rustls` never installs a process default.
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.tls.crypto_provider = Some(provider);
        self
    }

    /// Sets the ALPN (Application-Layer Protocol Negotiation) protocols.
    ///
    /// The protocols are advertised during the TLS handshake. Common values:
    /// - `b"h2"` for HTTP/2 (required for gRPC)
    /// - `b"http/1.1"` for HTTP/1.1
    ///
    /// Protocols should be specified in order of preference (most preferred first).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_server};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    /// let config = mtls_server(source, authorizer::any())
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

    /// Applies a customizer function to the `ServerConfig` after it's built.
    ///
    /// This is an **advanced** API for configuration not directly exposed by the builder.
    /// The customizer is called **last**, after all other builder settings (including
    /// ALPN) have been applied, and gives direct access to the underlying `rustls`
    /// configuration.
    ///
    /// **Warning:** Replacing the verifier or resolver disables SPIFFE authentication.
    /// Do not use this hook for that purpose; build a custom `rustls` configuration instead.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_server};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    /// let config = mtls_server(source, authorizer::any())
    ///     .config_customizer(|cfg| {
    ///         // Example: cap the size of TLS records this side sends
    ///         cfg.max_fragment_size = Some(4096);
    ///     })
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn config_customizer<F>(mut self, customizer: F) -> Self
    where
        F: FnOnce(&mut ServerConfig) + Send + Sync + 'static,
    {
        self.tls = self.tls.config_customizer(customizer);
        self
    }

    /// Deprecated name for [`Self::config_customizer`].
    #[deprecated(since = "0.12.0", note = "renamed to `config_customizer`")]
    #[must_use]
    pub fn with_config_customizer<F>(self, customizer: F) -> Self
    where
        F: FnOnce(&mut ServerConfig) + Send + Sync + 'static,
    {
        self.config_customizer(customizer)
    }

    /// Builds the `rustls::ServerConfig`.
    ///
    /// TLS session resumption (stateful session caching and TLS 1.3 session
    /// tickets) is **disabled by default**. rustls does not re-invoke the
    /// client certificate verifier on a resumed handshake, and the resumed
    /// connection keeps the client certificate of the original one. With
    /// resumption, a client would keep its identity past its SVID's
    /// (deliberately short) expiry and past any bundle or authorizer change
    /// (e.g. defederation, a tightened allow list) for as long as it keeps
    /// resuming. The session does not age out: every resumed TLS 1.3
    /// handshake issues new tickets, a TLS 1.2 server with a ticketer issues
    /// a new ticket on each resumption (`Ticketer::new()` tickets last 12
    /// hours), and TLS 1.2 sessions in rustls's default
    /// `ServerSessionMemoryCache` have no lifetime. A client that reconnects
    /// before its latest ticket expires is never verified again. SPIRE's own TLS server endpoint disables
    /// session tickets for the same reason. Re-enabling resumption through
    /// [`Self::config_customizer`], by setting `cfg.session_storage`,
    /// `cfg.send_tls13_tickets` or `cfg.ticketer`, accepts that exposure.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    ///
    /// * the SPIFFE `X509Source` does not currently have an SVID,
    /// * no crypto provider is available ([`crate::Error::NoCryptoProvider`], or
    ///   [`crate::Error::AmbiguousCryptoProvider`] with both backend features enabled), or
    ///   rustls rejects the chosen one ([`crate::Error::CryptoProvider`]); see
    ///   [`Self::crypto_provider`],
    /// * or the material watcher cannot be initialized.
    ///
    /// # Runtime
    ///
    /// The TLS material watcher runs on the Tokio runtime that is current when
    /// `build` is called. It only converts new source revisions ahead of time: a
    /// handshake that finds a revision the watcher hasn't converted yet converts it
    /// itself. Handshakes therefore don't wait for the watcher to be scheduled, and a
    /// config built under a runtime that is entered but never driven still follows
    /// rotations. The `X509Source` needs a driven runtime of its own to receive them.
    ///
    /// The build-time runtime must outlive the config. If it shuts down, the watcher
    /// stops, which ends refresh: under the default
    /// [`crate::TerminalSourcePolicy::FailClosed`], new handshakes fail. The handshake
    /// reports a generic rustls error, not the cause: use `build_with_status` and read
    /// `TlsStatus::current().error()`, which reports [`crate::Error::SourceClosed`], or
    /// [`crate::Error::PendingRevision`] once the source publishes another revision.
    /// [`crate::TerminalSourcePolicy::RetainFinal`] does not replace the watcher: it
    /// keeps the last converted revision only until the source publishes another
    /// revision or the SVID expires; after that, new handshakes fail and do not
    /// recover.
    pub fn build(self) -> Result<ServerConfig> {
        self.build_with_status().map(|(config, _)| config)
    }

    /// Sets behavior after terminal source/watcher closure.
    ///
    /// Defaults to [`crate::TerminalSourcePolicy::FailClosed`]: after the source is
    /// shut down or fails permanently, new handshakes fail. Pass
    /// [`crate::TerminalSourcePolicy::RetainFinal`] to keep using the final material.
    /// Neither policy permits withdrawal, failed conversion, or superseded trust.
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: crate::TerminalSourcePolicy) -> Self {
        self.tls.terminal_source_policy = policy;
        self
    }

    /// Builds a configuration and a material and refresh status subscription.
    ///
    /// # Errors
    /// Returns the same initialization errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(ServerConfig, crate::TlsStatus)> {
        self.tls
            .build_with_client_verification(Some((self.authorizer, self.trust_domain_policy)))
    }
}

/// Builds a one-way TLS server configuration backed by a live SPIFFE source.
///
/// The server presents the current workload X.509 SVID and does not request
/// a client certificate. Create this builder with [`crate::tls_server`].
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
    /// Creates a one-way TLS server builder from an `X509Source`.
    ///
    /// Equivalent to [`crate::tls_server`].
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
    /// The provider is used for the TLS configuration and for loading every SVID
    /// private key, including rotated ones. Without this setting, `build()` uses
    /// the process default ([`rustls::crypto::CryptoProvider::get_default`]), then
    /// the provider of the single enabled `ring` or `aws-lc-rs` feature, used for this
    /// configuration only. `spiffe-rustls` never installs a process default.
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.crypto_provider = Some(provider);
        self
    }

    /// Sets the ALPN protocols in preference order. The default is empty.
    #[must_use]
    pub fn alpn_protocols<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn_protocols = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Applies a customizer after all builder settings have been applied.
    ///
    /// Replacing the certificate resolver takes over SPIFFE credential selection
    /// and rotation from this builder.
    #[must_use]
    pub fn config_customizer<F>(mut self, customizer: F) -> Self
    where
        F: FnOnce(&mut ServerConfig) + Send + Sync + 'static,
    {
        self.config_customizer = Some(Box::new(customizer));
        self
    }

    /// Sets behavior after terminal source or watcher closure.
    ///
    /// Defaults to [`crate::TerminalSourcePolicy::FailClosed`]: after the source is
    /// shut down or fails permanently, new handshakes fail. Pass
    /// [`crate::TerminalSourcePolicy::RetainFinal`] to keep serving the final SVID.
    #[must_use]
    pub const fn terminal_source_policy(mut self, policy: crate::TerminalSourcePolicy) -> Self {
        self.terminal_source_policy = policy;
        self
    }

    /// Builds the rustls server configuration with session resumption disabled
    /// by default so new handshakes use the current SVID.
    ///
    /// # Errors
    ///
    /// Returns an error if the source or its current material cannot initialize
    /// the TLS material watcher, if no Tokio runtime is available, or if no
    /// crypto provider is available ([`crate::Error::NoCryptoProvider`], or
    /// [`crate::Error::AmbiguousCryptoProvider`] with both backend features enabled) or rustls
    /// rejects the chosen one ([`crate::Error::CryptoProvider`]); see
    /// [`Self::crypto_provider`].
    ///
    /// # Runtime
    ///
    /// The TLS material watcher runs on the Tokio runtime that is current when
    /// `build` is called. It only converts new source revisions ahead of time: a
    /// handshake that finds a revision the watcher hasn't converted yet converts it
    /// itself. Handshakes therefore don't wait for the watcher to be scheduled, and a
    /// config built under a runtime that is entered but never driven still follows
    /// rotations. The `X509Source` needs a driven runtime of its own to receive them.
    ///
    /// The build-time runtime must outlive the config. If it shuts down, the watcher
    /// stops, which ends refresh: under the default
    /// [`crate::TerminalSourcePolicy::FailClosed`], new handshakes fail. The handshake
    /// reports a generic rustls error, not the cause: use `build_with_status` and read
    /// `TlsStatus::current().error()`, which reports [`crate::Error::SourceClosed`], or
    /// [`crate::Error::PendingRevision`] once the source publishes another revision.
    /// [`crate::TerminalSourcePolicy::RetainFinal`] does not replace the watcher: it
    /// keeps the last converted revision only until the source publishes another
    /// revision or the SVID expires; after that, new handshakes fail and do not
    /// recover.
    pub fn build(self) -> Result<ServerConfig> {
        self.build_with_status().map(|(config, _)| config)
    }

    /// Builds a configuration and a material and refresh status subscription.
    ///
    /// # Errors
    ///
    /// Returns the same initialization errors as [`Self::build`].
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

        // Disable session resumption by default: rustls does not re-run the
        // client cert verifier on a resumed handshake, so a resumed session
        // would silently bypass SVID expiry and bundle/authorizer changes.
        // See the `build` doc for rationale and how to opt back in.
        crate::disable_server_resumption(&mut cfg);

        // Apply customizer last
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
    /// Each handshake gets the SVID of the source's current revision, so rotation
    /// needs no reconfiguration. It ignores the client's server name indication: the
    /// server is identified by its SPIFFE ID. While no usable material is available
    /// (a withdrawn or unconvertible SVID, a revision published after the material
    /// watcher stopped, or a closed source under
    /// [`crate::TerminalSourcePolicy::FailClosed`]), it resolves no certificate and
    /// rustls fails the handshake.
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
