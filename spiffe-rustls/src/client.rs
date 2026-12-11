use crate::authorizer::Authorizer;
use crate::error::{CryptoProviderError, Error, Result};
use crate::policy::TrustDomainPolicy;
use crate::verifier::SpiffeServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::ClientConfig;
use spiffe::X509Source;
use std::sync::Arc;

/// Function type for customizing a `ClientConfig`.
type ClientConfigCustomizer = Box<dyn FnOnce(&mut ClientConfig) + Send + Sync>;

/// Builds a [`rustls::ClientConfig`] backed by a live SPIFFE `X509Source`.
///
/// The resulting client configuration:
///
/// * presents the current SPIFFE X.509 SVID as the client certificate in mTLS mode
/// * validates the server certificate chain against trust bundles from the Workload API
/// * authorizes the server by SPIFFE ID (URI SAN)
///
/// The builder retains an `Arc<X509Source>`. When the underlying SVID or trust
/// bundle is rotated by the SPIRE agent, **new TLS handshakes automatically use
/// the updated material**.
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
/// Server authorization is performed by invoking the provided [`Authorizer`] with
/// a [`crate::PeerContext`] holding the server's SPIFFE ID (from the certificate's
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
/// **Security:** authentication validates the server certificate against the
/// trust bundle for the peer's SPIFFE ID trust domain. With
/// [`crate::authorizer::any`] and the default [`TrustDomainPolicy::any_in_bundle_set`],
/// any server whose certificate validates is allowed. Production deployments
/// should normally pass a specific [`Authorizer`] and an appropriate
/// [`TrustDomainPolicy`] (via [`Self::trust_domain_policy`]);
/// [`TrustDomainPolicy::own_trust_domain`] is suitable when federation is not required.
///
/// </div>
///
/// # Examples
///
/// ```no_run
/// use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
///
/// // Pass string literals directly - exact() and trust_domains() will convert them
/// let allowed_server_ids = [
///     "spiffe://example.org/myservice",
///     "spiffe://example.org/myservice2",
/// ];
///
/// let client_config = mtls_client(source, authorizer::exact(allowed_server_ids)?)
///     .trust_domain_policy(TrustDomainPolicy::allow_list(["example.org"])?)
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub struct ClientConfigBuilder {
    source: Arc<X509Source>,
    client_auth: bool,
    authorizer: Arc<dyn Authorizer>,
    trust_domain_policy: TrustDomainPolicy,
    alpn_protocols: Vec<Vec<u8>>,
    terminal_source_policy: crate::TerminalSourcePolicy,
    crypto_provider: Option<Arc<CryptoProvider>>,
    config_customizer: Option<ClientConfigCustomizer>,
}

impl std::fmt::Debug for ClientConfigBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfigBuilder")
            .field("source", &"<Arc<X509Source>>")
            .field("client_auth", &self.client_auth)
            .field("authorizer", &"<Arc<dyn Authorizer>>")
            .field("trust_domain_policy", &self.trust_domain_policy)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("config_customizer", &self.config_customizer.is_some())
            .field("terminal_source_policy", &self.terminal_source_policy)
            .field("crypto_provider", &self.crypto_provider.is_some())
            .finish()
    }
}

impl ClientConfigBuilder {
    /// Creates a new mTLS builder from an `X509Source` and an authorizer.
    ///
    /// The authorizer decides which server SPIFFE IDs are accepted. It is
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
    /// use spiffe_rustls::{authorizer, ClientConfigBuilder};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    ///
    /// // Pass string literals directly
    /// let config = ClientConfigBuilder::new(
    ///     source.clone(),
    ///     authorizer::exact(["spiffe://example.org/service"])?,
    /// )
    /// .build()?;
    ///
    /// // Using a closure
    /// let config = ClientConfigBuilder::new(
    ///     source.clone(),
    ///     |id: &spiffe::SpiffeId| {
    ///         id.trust_domain_name() == "example.org" && id.path().starts_with("/api/")
    ///     },
    /// )
    /// .build()?;
    ///
    /// // Accepting any authenticated SPIFFE ID, explicitly
    /// let config = ClientConfigBuilder::new(source, authorizer::any()).build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            source: Arc::new(source),
            client_auth: true,
            authorizer: Arc::new(authorizer),
            trust_domain_policy: TrustDomainPolicy::default(),
            alpn_protocols: Vec::new(),
            config_customizer: None,
            terminal_source_policy: crate::TerminalSourcePolicy::default(),
            crypto_provider: None,
        }
    }

    pub(crate) fn without_client_auth<A: Authorizer>(source: X509Source, authorizer: A) -> Self {
        Self {
            client_auth: false,
            ..Self::new(source, authorizer)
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
    ///
    /// Use this to choose a provider per configuration, for example a FIPS
    /// provider, with default features disabled.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(feature = "aws-lc-rs")]
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use spiffe_rustls::{authorizer, mtls_client};
    /// use std::sync::Arc;
    ///
    /// let source = spiffe::X509Source::new().await?;
    /// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    /// let config = mtls_client(source, authorizer::any())
    ///     .crypto_provider(provider)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.crypto_provider = Some(provider);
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
    /// use spiffe_rustls::{authorizer, mtls_client};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    /// let config = mtls_client(source, authorizer::any())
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
        self.alpn_protocols = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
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

    /// Applies a customizer function to the `ClientConfig` after it's built.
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
    /// use spiffe_rustls::{authorizer, mtls_client};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let source = spiffe::X509Source::new().await?;
    /// let config = mtls_client(source, authorizer::any())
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
        F: FnOnce(&mut ClientConfig) + Send + Sync + 'static,
    {
        self.config_customizer = Some(Box::new(customizer));
        self
    }

    /// Deprecated name for [`Self::config_customizer`].
    #[deprecated(since = "0.12.0", note = "renamed to `config_customizer`")]
    #[must_use]
    pub fn with_config_customizer<F>(self, customizer: F) -> Self
    where
        F: FnOnce(&mut ClientConfig) + Send + Sync + 'static,
    {
        self.config_customizer(customizer)
    }

    /// Builds the `rustls::ClientConfig`.
    ///
    /// The returned configuration:
    ///
    /// * presents the current SPIFFE X.509 SVID as the client certificate in mTLS mode
    /// * validates the server certificate chain against trust bundles from the Workload API
    /// * authorizes the server by SPIFFE ID (URI SAN)
    ///
    /// The configuration is backed by a live [`X509Source`]. When the underlying
    /// SVID or trust bundle is rotated by the SPIRE agent, **new TLS handshakes
    /// automatically use the updated material**.
    ///
    /// TLS session resumption is **disabled by default**. rustls does not
    /// re-invoke the server certificate verifier on a resumed handshake, so
    /// with resumption the client would keep accepting a server past its
    /// (deliberately short) SVID expiry and past any bundle or authorizer
    /// change (e.g. defederation, a tightened allow list) for as long as it
    /// keeps resuming. The session does not age out: a server issues new TLS
    /// 1.3 tickets, and new TLS 1.2 tickets if it has a ticketer, on every
    /// resumed handshake, so a client that reconnects before its latest ticket
    /// expires never verifies the server again.
    /// SPIRE's own TLS server endpoint disables session tickets for the same
    /// reason. Re-enabling resumption through [`Self::config_customizer`], by
    /// setting `cfg.resumption`, accepts that exposure.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    ///
    /// * no crypto provider is available ([`crate::Error::NoCryptoProvider`], or
    ///   [`crate::Error::AmbiguousCryptoProvider`] with both backend features enabled), or
    ///   rustls rejects the chosen one ([`crate::Error::CryptoProvider`]); see
    ///   [`Self::crypto_provider`]
    /// * no current X.509 SVID is available from the `X509Source`, also for a
    ///   one-way [`crate::tls_client`], which presents none
    /// * building the underlying Rustls certificate verifier fails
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
    pub fn build(self) -> Result<ClientConfig> {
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
        self.terminal_source_policy = policy;
        self
    }

    /// Builds a configuration and a material and refresh status subscription.
    ///
    /// # Errors
    /// Returns the same initialization errors as [`Self::build`].
    pub fn build_with_status(self) -> Result<(ClientConfig, crate::TlsStatus)> {
        let (crypto, watcher) = crate::cert_verifier::watch_source(
            self.source,
            self.terminal_source_policy,
            self.crypto_provider,
        )?;
        let status = watcher.status();
        let builder = ClientConfig::builder_with_provider(Arc::clone(&crypto))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::CryptoProvider(CryptoProviderError::rustls(e)))?;

        let verifier = Arc::new(SpiffeServerCertVerifier::new(
            Arc::new(watcher.clone()),
            crypto,
            self.authorizer,
            self.trust_domain_policy,
        ));

        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut cfg = if self.client_auth {
            builder.with_client_cert_resolver(Arc::new(
                resolve_client::SpiffeClientCertResolver::new(watcher),
            ))
        } else {
            builder.with_no_client_auth()
        };

        cfg.alpn_protocols = self.alpn_protocols;

        // Disable session resumption by default: rustls does not re-run the
        // server cert verifier on a resumed handshake, so a resumed session
        // would silently bypass SVID expiry and bundle/authorizer changes.
        // See the `build` doc for rationale and how to opt back in.
        crate::disable_client_resumption(&mut cfg);

        // Apply customizer last
        if let Some(customizer) = self.config_customizer {
            customizer(&mut cfg);
        }

        Ok((cfg, status))
    }
}

pub(crate) mod resolve_client {
    use crate::resolve::MaterialWatcher;
    use rustls::client::ResolvesClientCert;
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    /// A rustls [`ResolvesClientCert`] that presents the source's current X.509-SVID.
    ///
    /// This is the resolver [`crate::mtls_client`] installs. Build one with
    /// [`crate::client_cert_resolver`] to install it in a [`rustls::ClientConfig`]
    /// you build yourself.
    ///
    /// Each handshake gets the SVID of the source's current revision, so rotation
    /// needs no reconfiguration. While no usable material is available (a withdrawn
    /// or unconvertible SVID, a revision published after the material watcher
    /// stopped, or a closed source under [`crate::TerminalSourcePolicy::FailClosed`]),
    /// it presents no certificate, and a server that requires client authentication
    /// rejects the handshake.
    ///
    /// Clones share their source material.
    #[derive(Clone)]
    pub struct SpiffeClientCertResolver {
        watcher: MaterialWatcher,
    }

    impl SpiffeClientCertResolver {
        pub(crate) const fn new(watcher: MaterialWatcher) -> Self {
            Self { watcher }
        }
    }

    impl std::fmt::Debug for SpiffeClientCertResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SpiffeClientCertResolver").finish()
        }
    }

    impl ResolvesClientCert for SpiffeClientCertResolver {
        fn resolve(
            &self,
            _acceptable_issuers: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            self.watcher
                .current()
                .ok()
                .map(|material| Arc::clone(&material.certified_key))
        }

        fn has_certs(&self) -> bool {
            self.watcher.current().is_ok()
        }
    }
}
