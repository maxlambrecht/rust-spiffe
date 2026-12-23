use crate::authorizer::Authorizer;
use crate::error::{CryptoProviderError, Error, Result};
use crate::policy::TrustDomainPolicy;
use crate::verifier::SpiffeServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::ClientConfig;
use spiffe::X509Source;
use std::sync::Arc;

/// Changes the finished `ClientConfig`.
type ClientConfigCustomizer = Box<dyn FnOnce(&mut ClientConfig) + Send + Sync>;

/// Builds a [`rustls::ClientConfig`] from an [`X509Source`].
///
/// Create it with [`crate::mtls_client`] or [`crate::tls_client`]. The configuration:
///
/// * presents the workload's X.509-SVID as the client certificate, in mTLS mode;
/// * verifies the server's chain against the bundle of the trust domain in its SPIFFE ID, if
///   the [`TrustDomainPolicy`] allows that trust domain;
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
/// every server whose certificate verifies is accepted, from any trust domain in the source.
/// In production, pass a specific [`Authorizer`] and narrow the policy with
/// [`Self::trust_domain_policy`]; without federation, use
/// [`TrustDomainPolicy::own_trust_domain`].
///
/// </div>
///
/// # Examples
///
/// ```no_run
/// use spiffe_rustls::{authorizer, mtls_client, TrustDomainPolicy};
///
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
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
    /// Creates an mTLS builder. Equivalent to [`crate::mtls_client`].
    ///
    /// `authorizer` decides which server SPIFFE IDs are accepted. Pass
    /// [`crate::authorizer::any`] only to accept any authenticated SPIFFE ID on purpose.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, ClientConfigBuilder};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// // An exact SPIFFE ID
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

    /// Sets which trust domains' bundles verify the server.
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
    /// It is used for the TLS configuration, for verifying the peer's certificate chain and
    /// handshake signatures, and for loading every SVID private key, including rotated ones.
    /// Without this setting, `build()` chooses one as described in
    /// [Crypto provider](crate#crypto-provider).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(feature = "aws-lc-rs")]
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// use spiffe_rustls::{authorizer, mtls_client};
    /// use std::sync::Arc;
    ///
    /// let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    /// let config = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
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

    /// Sets the ALPN protocols to offer, most preferred first. The default is none.
    ///
    /// Use `b"h2"` for HTTP/2, which gRPC requires, and `b"http/1.1"` for HTTP/1.1.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_client};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// let config = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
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

    /// Deprecated. Change the `ClientConfig` that [`Self::build`] returns instead.
    ///
    /// Runs `customizer` last, on the finished configuration. Replacing the verifier or the
    /// resolver, or turning resumption back on, removes SPIFFE authentication guarantees;
    /// build your own `rustls` configuration for that instead.
    ///
    /// ```no_run
    /// use spiffe_rustls::{authorizer, mtls_client};
    ///
    /// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut config = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
    ///     .build()?;
    /// // Cap the size of TLS records this side sends.
    /// config.max_fragment_size = Some(4096);
    /// # Ok(())
    /// # }
    /// ```
    #[deprecated(
        since = "0.12.0",
        note = "change the `ClientConfig` returned by `build` instead"
    )]
    #[must_use]
    pub fn with_config_customizer<F>(mut self, customizer: F) -> Self
    where
        F: FnOnce(&mut ClientConfig) + Send + Sync + 'static,
    {
        self.config_customizer = Some(Box::new(customizer));
        self
    }

    /// Builds the [`rustls::ClientConfig`].
    ///
    /// Session resumption is disabled, because rustls doesn't call the server certificate
    /// verifier on a resumed handshake. Setting `resumption` on the returned configuration
    /// turns it back on and accepts the exposure that
    /// [`disable_server_resumption`](crate::disable_server_resumption#why-disable-it)
    /// describes.
    ///
    /// # Errors
    ///
    /// * [`Error::NoCryptoProvider`], [`Error::AmbiguousCryptoProvider`] or
    ///   [`Error::CryptoProvider`] if there is no usable crypto provider; see
    ///   [`Self::crypto_provider`].
    /// * [`Error::NoTokioRuntime`] outside a Tokio runtime.
    /// * [`Error::SourceClosed`] or [`Error::Source`] if the source is closed or has no current
    ///   X.509-SVID. [`crate::tls_client`] needs one too, although it presents none.
    /// * [`Error::CertifiedKey`] or [`Error::NoUsableRootStores`] if the SVID or the bundles
    ///   can't be converted to TLS material.
    ///
    /// # Runtime
    ///
    /// A material watcher converts new source revisions to TLS material ahead of time, on the
    /// Tokio runtime that is current when `build` is called. That runtime must outlive the
    /// configuration, but it doesn't have to be driven: a handshake that finds a revision the
    /// watcher hasn't converted yet converts it itself. The `X509Source` does need a driven
    /// runtime to receive updates.
    ///
    /// If the build-time runtime shuts down, the watcher stops and refresh ends:
    ///
    /// * Under the default [`FailClosed`](crate::TerminalSourcePolicy::FailClosed), new
    ///   handshakes fail.
    /// * Under [`RetainFinal`](crate::TerminalSourcePolicy::RetainFinal), the last converted
    ///   revision stays in use only until the source publishes another revision or the SVID
    ///   expires. After that, new handshakes fail and don't recover.
    ///
    /// The handshake error may omit the cause. To inspect it, build with
    /// [`Self::build_with_status`] and use `current().error()` of the
    /// [`TlsStatus`](crate::TlsStatus) it returns.
    pub fn build(self) -> Result<ClientConfig> {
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
        self.terminal_source_policy = policy;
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

        // rustls doesn't call the verifier on a resumed handshake; see `build`.
        crate::disable_client_resumption(&mut cfg);

        // Last, so it sees the finished configuration.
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
    /// Each handshake gets the SVID of the source's current revision. While no usable
    /// material is available (a withdrawn or unconvertible SVID, a revision published after
    /// the material watcher stopped, or a closed source under
    /// [`crate::TerminalSourcePolicy::FailClosed`]), it presents no certificate, and a server
    /// that requires client authentication rejects the handshake.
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
