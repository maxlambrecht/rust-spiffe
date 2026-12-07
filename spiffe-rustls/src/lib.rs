//! # spiffe-rustls
//!
//! `spiffe-rustls` integrates [`rustls`] with SPIFFE/SPIRE using a live
//! [`spiffe::X509Source`] (SPIFFE Workload API).
//!
//! Provides builders for [`rustls::ClientConfig`] and
//! [`rustls::ServerConfig`] backed by an `X509Source`. When the SPIRE
//! agent rotates X.509 SVIDs or trust bundles, **new TLS handshakes automatically
//! use the updated material**, without restarting the application.
//!
//! Focuses on TLS authentication and **connection-level authorization
//! via SPIFFE IDs**, while delegating all cryptography and TLS mechanics to
//! `rustls`.
//!
//! When SPIFFE federation is configured, the crate automatically selects the correct
//! trust domain bundle based on the peer's SPIFFE ID. Authorization is applied **after**
//! cryptographic verification succeeds.
//!
//! Every peer-authenticating builder requires an explicit [`Authorizer`]; there is no
//! implicit default. Use [`authorizer::exact`], [`authorizer::id_prefix`] or
//! [`authorizer::trust_domains`] to match the peer identities your application
//! expects, or [`authorizer::any`] to accept any authenticated SPIFFE ID on purpose.
//!
//! By default, builders use [`TrustDomainPolicy::any_in_bundle_set`], which accepts any
//! trust domain present in the source bundle set. For non-federated deployments, use
//! [`TrustDomainPolicy::own_trust_domain`]; [`TrustDomainPolicy::only`] pins a named
//! trust domain instead.
//!
//! Applications that build their own rustls configuration can install only the SPIFFE
//! pieces: [`server_cert_verifier`] and [`client_cert_verifier`] build the verifiers, and
//! [`server_cert_resolver`] and [`client_cert_resolver`] the SVID resolvers, that the
//! configuration builders install, with the same checks, rotation and source lifecycle.
//! Pass that configuration through [`disable_client_resumption`] or
//! [`disable_server_resumption`], because rustls does not call the verifier on a resumed
//! handshake. To add a check of your own, wrap a verifier as shown in
//! [`SpiffeServerCertVerifier`].
//!
//! For outbound TLS, peer identity is the SPIFFE ID in the URI SAN, not the TLS server name.
//! Connecting to `localhost` or an IP is supported even when the X.509-SVID has no matching DNS SAN.
//!
//! Accepted source revisions immediately gate both resolvers and verifiers. New material
//! acquisitions fail while conversion is pending or blocked; old verifier caches cannot
//! authorize a superseded revision. Temporary transport failures retain accepted material.
//! After terminal closure, the default [`TerminalSourcePolicy::FailClosed`] denies new
//! acquisitions; [`TerminalSourcePolicy::RetainFinal`] is an opt-in that keeps the final
//! permitted material.
//! Withdrawal always blocks under either policy. Builders' `build_with_status` methods
//! expose revision, availability, conversion errors, refresh lifecycle status, and the
//! source's diagnostics for rejected Workload API responses.
//! Existing connections and previously acquired credentials are not revoked.
//!
//! ## Crypto provider
//!
//! Each built configuration uses one `rustls` [`CryptoProvider`], chosen at `build()`,
//! for the TLS configuration, for verifying peer certificates and for loading the
//! SVID private key. The builder uses, in order:
//!
//! 1. the provider passed to its `crypto_provider` method, for example
//!    [`ClientConfigBuilder::crypto_provider`];
//! 2. the process default, [`CryptoProvider::get_default`];
//! 3. the provider of the single enabled `ring` or `aws-lc-rs` feature, used for that
//!    configuration only.
//!
//! If none is available, `build()` returns [`Error::NoCryptoProvider`]. With both
//! backend features enabled and no explicit or process-default provider, it returns
//! [`Error::AmbiguousCryptoProvider`]: `spiffe-rustls` does not pick one for you.
//! `spiffe-rustls` never installs a process-default provider.
//!
//! [`CryptoProvider`]: rustls::crypto::CryptoProvider
//! [`CryptoProvider::get_default`]: rustls::crypto::CryptoProvider::get_default
//!
//! ## Feature flags
//!
//! * `aws-lc-rs` (default): fall back to the `aws-lc-rs` provider, the same
//!   backend `rustls` and `tokio-rustls` enable by default. Building it needs a C
//!   compiler; see the [aws-lc-rs requirements]. With rustls's `fips` feature
//!   enabled by the application, this provider runs in FIPS mode.
//! * `ring`: fall back to the `ring` provider. To use it instead of `aws-lc-rs`,
//!   set `default-features = false, features = ["ring"]`.
//!
//! * `logging`, `tracing`: emit diagnostics through `log` or `tracing`.
//!
//! The backend features are additive: enabling both compiles, but then the
//! builders have no single fallback and return [`Error::AmbiguousCryptoProvider`]
//! unless a provider is passed to them or installed as the process default. The
//! fallback sees only these two features: a backend another crate enables on
//! `rustls` directly does not count, and rustls's `custom-provider` feature does
//! not turn the fallback off. To use another provider, such as a FIPS provider from
//! another crate, or to keep `spiffe-rustls` from using a compiled-in backend,
//! disable default features and pass the provider to the builder or install it as
//! the process default; no `ring` or `aws-lc-rs` code is then linked through
//! `spiffe-rustls`.
//!
//! Libraries built on `spiffe-rustls` should depend on it with
//! `default-features = false` and leave the backend to the application, optionally
//! forwarding `ring` and `aws-lc-rs` features of their own. A library that keeps the
//! default compiles aws-lc-rs into every application that uses it.
//!
//! [aws-lc-rs requirements]: https://aws.github.io/aws-lc-rs/requirements/index.html

#![cfg_attr(
    test,
    allow(
        unused_crate_dependencies,
        reason = "dev-dependencies are used by integration tests and examples"
    )
)]
#![expect(clippy::multiple_crate_versions, reason = "transitive")]

pub mod authorizer;

mod cert_resolver;
mod cert_verifier;
mod crypto;
mod error;
mod material;

mod observability;
mod prelude;

mod client;
mod policy;
mod resolve;
mod resumption;
mod server;
mod trust_domain_entry;
mod verifier;

// Public re-exports
pub use authorizer::{Authorizer, PeerContext, PeerRole};
pub use cert_resolver::{ClientCertResolverBuilder, ServerCertResolverBuilder};
pub use cert_verifier::{ClientCertVerifierBuilder, ServerCertVerifierBuilder};
pub use client::{resolve_client::SpiffeClientCertResolver, ClientConfigBuilder};
pub use error::{
    AuthorizationError, AuthorizerConfigError, CertParseError, CertifiedKeyError,
    CryptoProviderError, Error, InternalError, InvalidLeafError, InvalidLeafErrorKind,
    InvalidSpiffeIdError, Result, TrustDomainEntryError, TrustDomainPolicyError,
    VerifierBuilderError,
};
pub use policy::TrustDomainPolicy;
pub use resolve::{TerminalSourcePolicy, TlsStatus, TlsStatusSnapshot};
pub use resumption::{disable_client_resumption, disable_server_resumption};
pub use server::{
    resolve_server::SpiffeServerCertResolver, ServerConfigBuilder, TlsServerConfigBuilder,
};
pub use spiffe::{SpiffeId, TrustDomain};
pub use trust_domain_entry::TrustDomainEntry;
pub use verifier::{peer_spiffe_id, SpiffeClientCertVerifier, SpiffeServerCertVerifier};

/// Builds one-way TLS client configurations from a live SPIFFE source.
///
/// Uses the same server verification, authorization, and source policies as
/// [`mtls_client`], without presenting a client certificate. The `authorizer`
/// decides which server SPIFFE IDs are accepted and is required.
///
/// The source must still have a usable X.509-SVID, although none is presented:
/// TLS material is built from the source's SVID and bundles together. Without
/// one, [`ClientConfigBuilder::build`] fails and, after the source loses it,
/// new handshakes fail.
///
/// ```no_run
/// use spiffe_rustls::{authorizer, tls_client};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let config = tls_client(
///     source,
///     authorizer::exact(["spiffe://example.org/myservice"])?,
/// )
/// .build()?;
/// # Ok(())
/// # }
/// ```
///
/// Omitting the authorizer does not compile:
///
/// ```compile_fail,E0061
/// # async fn example(source: spiffe::X509Source) {
/// let _ = spiffe_rustls::tls_client(source);
/// # }
/// ```
pub fn tls_client<A: Authorizer>(source: spiffe::X509Source, authorizer: A) -> ClientConfigBuilder {
    ClientConfigBuilder::without_client_auth(source, authorizer)
}

/// Builds one-way TLS server configurations from a live SPIFFE source.
///
/// The server presents its current X.509 SVID. It does not request a client
/// certificate. Use [`mtls_server`] to authenticate clients by SPIFFE ID.
/// Equivalent to [`TlsServerConfigBuilder::new`].
pub fn tls_server(source: spiffe::X509Source) -> TlsServerConfigBuilder {
    TlsServerConfigBuilder::new(source)
}

/// Constructor for the mTLS client builder.
///
/// The `authorizer` decides which server SPIFFE IDs are accepted and is required.
/// Pass [`authorizer::any`] to accept any authenticated SPIFFE ID on purpose.
///
/// The trust-domain policy defaults to [`TrustDomainPolicy::any_in_bundle_set`], which
/// accepts any trust domain present in the source bundle set. Non-federated
/// deployments should usually configure [`TrustDomainPolicy::own_trust_domain`].
///
/// # Examples
///
/// ```no_run
/// use spiffe_rustls::{authorizer, mtls_client};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
///
/// // Clones share one source; keep one to shut it down.
/// let client_config = mtls_client(
///     source.clone(),
///     authorizer::exact(["spiffe://example.org/myservice"])?,
/// )
/// .build()?;
///
/// // ... use `client_config` ...
///
/// source.shutdown_configured().await?;
/// # Ok(())
/// # }
/// ```
///
/// The builder takes ownership of an [`spiffe::X509Source`] handle. Clones share one
/// supervisor, so a retained clone is the handle for stopping background updates with
/// [`spiffe::X509Source::shutdown_configured`]. Established TLS sessions are not
/// affected. New handshakes then fail under the default
/// [`TerminalSourcePolicy::FailClosed`]; configure
/// [`TerminalSourcePolicy::RetainFinal`] to keep using the final material.
///
/// Omitting the authorizer does not compile:
///
/// ```compile_fail,E0061
/// # async fn example(source: spiffe::X509Source) {
/// let _ = spiffe_rustls::mtls_client(source);
/// # }
/// ```
pub fn mtls_client<A: Authorizer>(
    source: spiffe::X509Source,
    authorizer: A,
) -> ClientConfigBuilder {
    ClientConfigBuilder::new(source, authorizer)
}

/// Constructor for the mTLS server builder.
///
/// The `authorizer` decides which client SPIFFE IDs are accepted and is required.
/// Pass [`authorizer::any`] to accept any authenticated SPIFFE ID on purpose.
///
/// The trust-domain policy defaults to [`TrustDomainPolicy::any_in_bundle_set`], which
/// accepts any trust domain present in the source bundle set. Non-federated
/// deployments should usually configure [`TrustDomainPolicy::own_trust_domain`].
///
/// # Examples
///
/// ```no_run
/// use spiffe_rustls::{authorizer, mtls_server};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
///
/// // Clones share one source; keep one to shut it down.
/// let server_config = mtls_server(
///     source.clone(),
///     authorizer::trust_domains(["example.org"])?,
/// )
/// .build()?;
///
/// // ... serve with `server_config` ...
///
/// source.shutdown_configured().await?;
/// # Ok(())
/// # }
/// ```
///
/// The builder takes ownership of an [`spiffe::X509Source`] handle. Clones share one
/// supervisor, so a retained clone is the handle for stopping background updates with
/// [`spiffe::X509Source::shutdown_configured`]. Established TLS sessions are not
/// affected. New handshakes then fail under the default
/// [`TerminalSourcePolicy::FailClosed`]; configure
/// [`TerminalSourcePolicy::RetainFinal`] to keep using the final material.
///
/// Omitting the authorizer does not compile:
///
/// ```compile_fail,E0061
/// # async fn example(source: spiffe::X509Source) {
/// let _ = spiffe_rustls::mtls_server(source);
/// # }
/// ```
pub fn mtls_server<A: Authorizer>(
    source: spiffe::X509Source,
    authorizer: A,
) -> ServerConfigBuilder {
    ServerConfigBuilder::new(source, authorizer)
}

/// Builds a server certificate verifier to install in your own [`rustls::ClientConfig`].
///
/// The verifier is the one [`mtls_client`] and [`tls_client`] install: it
/// authenticates the server's X509-SVID against the bundle of its trust domain
/// from the live source, then runs `authorizer`. Use it when your application
/// owns the rest of the TLS configuration, for example its cipher suites,
/// client certificate resolver or crypto provider.
///
/// Pass that configuration through [`disable_client_resumption`]; see
/// [`ServerCertVerifierBuilder`] for this and the other requirements.
///
/// ```no_run
/// use spiffe_rustls::{authorizer, server_cert_verifier};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let verifier = server_cert_verifier(source, authorizer::exact(["spiffe://example.org/api"])?)
///     .build()?;
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
///
/// Omitting the authorizer does not compile:
///
/// ```compile_fail,E0061
/// # async fn example(source: spiffe::X509Source) {
/// let _ = spiffe_rustls::server_cert_verifier(source);
/// # }
/// ```
pub fn server_cert_verifier<A: Authorizer>(
    source: spiffe::X509Source,
    authorizer: A,
) -> ServerCertVerifierBuilder {
    ServerCertVerifierBuilder::new(source, authorizer)
}

/// Builds a client certificate verifier to install in your own [`rustls::ServerConfig`].
///
/// The verifier is the one [`mtls_server`] installs: it requires a client
/// certificate, authenticates the client's X509-SVID against the bundle of its
/// trust domain from the live source, then runs `authorizer`.
///
/// Pass that configuration through [`disable_server_resumption`]; see
/// [`ClientCertVerifierBuilder`] for this and the other requirements.
///
/// ```no_run
/// use spiffe_rustls::{authorizer, client_cert_verifier};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let verifier = client_cert_verifier(source, authorizer::trust_domains(["example.org"])?)
///     .build()?;
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
///
/// Omitting the authorizer does not compile:
///
/// ```compile_fail,E0061
/// # async fn example(source: spiffe::X509Source) {
/// let _ = spiffe_rustls::client_cert_verifier(source);
/// # }
/// ```
pub fn client_cert_verifier<A: Authorizer>(
    source: spiffe::X509Source,
    authorizer: A,
) -> ClientCertVerifierBuilder {
    ClientCertVerifierBuilder::new(source, authorizer)
}

/// Builds a server certificate resolver to install in your own [`rustls::ServerConfig`].
///
/// The resolver is the one [`mtls_server`] and [`tls_server`] install: it presents
/// the server's current X.509-SVID from the live source and follows rotation. Pair
/// it with [`client_cert_verifier`] in the same configuration to authenticate
/// clients. See [`ServerCertResolverBuilder`] for the requirements on your
/// configuration.
///
/// ```no_run
/// use spiffe_rustls::server_cert_resolver;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let resolver = server_cert_resolver(source).build()?;
/// # let _ = resolver;
/// # Ok(())
/// # }
/// ```
pub fn server_cert_resolver(source: spiffe::X509Source) -> ServerCertResolverBuilder {
    ServerCertResolverBuilder::new(source)
}

/// Builds a client certificate resolver to install in your own [`rustls::ClientConfig`].
///
/// The resolver is the one [`mtls_client`] installs: it presents the client's
/// current X.509-SVID from the live source and follows rotation. Pair it with
/// [`server_cert_verifier`] in the same configuration to authenticate the server.
/// See [`ClientCertResolverBuilder`] for the requirements on your configuration.
///
/// ```no_run
/// use spiffe_rustls::client_cert_resolver;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = spiffe::X509Source::new().await?;
/// let resolver = client_cert_resolver(source).build()?;
/// # let _ = resolver;
/// # Ok(())
/// # }
/// ```
pub fn client_cert_resolver(source: spiffe::X509Source) -> ClientCertResolverBuilder {
    ClientCertResolverBuilder::new(source)
}
