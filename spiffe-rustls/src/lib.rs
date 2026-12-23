//! SPIFFE-based mutual TLS integration for rustls.
//!
//! The crate builds [`rustls::ClientConfig`] and [`rustls::ServerConfig`] values from a
//! [`spiffe::X509Source`]. A configuration presents the workload's X.509-SVID, verifies the
//! peer's chain against the bundle of the peer's trust domain, and accepts the peer only if
//! an [`Authorizer`] you supply accepts its SPIFFE ID. Each new handshake uses the source's
//! current SVID and bundles, so rotation needs no restart. Cryptography and the TLS
//! protocol are left to [`rustls`].
//!
//! ## Quick start
//!
//! An mTLS server that accepts clients of its own trust domain, and a client that
//! accepts only one server SPIFFE ID, over [`tokio-rustls`]. Both read their SVID and
//! bundles from the SPIFFE Workload API at `SPIFFE_ENDPOINT_SOCKET`.
//!
//! ```no_run
//! use rustls::pki_types::ServerName;
//! use spiffe::X509Source;
//! use spiffe_rustls::{authorizer, mtls_client, mtls_server, peer_spiffe_id, TrustDomainPolicy};
//! use std::error::Error;
//! use std::sync::Arc;
//! use std::time::Duration;
//! use tokio::net::{TcpListener, TcpStream};
//! use tokio::time::timeout;
//! use tokio_rustls::{TlsAcceptor, TlsConnector};
//!
//! type BoxError = Box<dyn Error + Send + Sync>;
//!
//! /// Accepts one client from the trust domain `example.org`. For a server that keeps
//! /// running, with a connection limit, see the integration recipes linked below.
//! async fn serve(source: X509Source, listener: TcpListener) -> Result<(), BoxError> {
//!     let config = mtls_server(source, authorizer::trust_domains(["example.org"])?)
//!         .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
//!         .build()?;
//!     let acceptor = TlsAcceptor::from(Arc::new(config));
//!
//!     let (tcp, _) = listener.accept().await?;
//!     // Fails if the client's SVID doesn't verify, the authorizer rejects it, or the
//!     // handshake takes more than 10 seconds.
//!     let tls = timeout(Duration::from_secs(10), acceptor.accept(tcp)).await??;
//!     let client = peer_spiffe_id(tls.get_ref().1.peer_certificates().unwrap_or_default())?;
//!     println!("accepted {client}");
//!     Ok(())
//! }
//!
//! /// Connects to the server `spiffe://example.org/api`.
//! async fn connect(source: X509Source) -> Result<(), BoxError> {
//!     let config = mtls_client(source, authorizer::exact(["spiffe://example.org/api"])?)
//!         .trust_domain_policy(TrustDomainPolicy::own_trust_domain())
//!         .build()?;
//!     let connector = TlsConnector::from(Arc::new(config));
//!
//!     // The server is identified by its SPIFFE ID, not by this name.
//!     let server_name = ServerName::try_from("127.0.0.1")?;
//!     // Bounds the TCP connection and the handshake.
//!     let tls = timeout(Duration::from_secs(10), async {
//!         let tcp = TcpStream::connect("127.0.0.1:8443").await?;
//!         connector.connect(server_name, tcp).await
//!     })
//!     .await??;
//!     # drop(tls);
//!     Ok(())
//! }
//!
//! # async fn example() -> Result<(), BoxError> {
//! // Waits for the agent to deliver an SVID. `X509Source::new()` waits with no timeout,
//! // as go-spiffe does; this fails after 30 seconds instead.
//! let source = X509Source::builder()
//!     .initial_sync_timeout(Duration::from_secs(30))
//!     .build()
//!     .await?;
//! // Bind first so the client can connect, then serve in a task of its own: the
//! // handshake needs both sides running. Clones share one source; keep one to
//! // shut it down.
//! let listener = TcpListener::bind("127.0.0.1:8443").await?;
//! let server = tokio::spawn(serve(source.clone(), listener));
//! connect(source.clone()).await?;
//! server.await??;
//! source.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! Each new handshake uses the source's current SVID and bundles, so rotation needs no
//! restart. The configurations work with any rustls 0.23 stack:
//! [`spiffe-rustls-tokio`] adds an acceptor and connector that return the peer's
//! SPIFFE ID, and the [integration recipes] cover tokio-rustls, axum, hyper, reqwest and
//! tonic.
//!
//! ## Main types
//!
//! * [`mtls_client`], [`mtls_server`], [`tls_client`] and [`tls_server`] start the
//!   [`ClientConfigBuilder`], [`ServerConfigBuilder`] and [`TlsServerConfigBuilder`],
//!   which build the rustls configurations.
//! * [`Authorizer`] decides which peer SPIFFE IDs are accepted. The [`authorizer`]
//!   module has the common ones; implement the trait, or use [`authorizer::from_fn`],
//!   for your own rules over a [`PeerContext`].
//! * [`TrustDomainPolicy`] limits which trust domains' bundles verify peers.
//! * [`TerminalSourcePolicy`] decides what happens after the source closes, and
//!   [`TlsStatus`], from `build_with_status`, reports the material in use.
//! * [`Error`] is returned by the builders and carried in handshake errors; its
//!   docs map each rejection to its rustls error and TLS alert.
//! * [`server_cert_verifier`], [`client_cert_verifier`], [`server_cert_resolver`] and
//!   [`client_cert_resolver`] build the SPIFFE pieces alone, for rustls
//!   configurations you build yourself.
//! * [Crypto provider](#crypto-provider) explains which `rustls` provider a
//!   configuration uses, and [Feature flags](#feature-flags) lists the features.
//!
//! Upgrading from 0.11? See the [migration guide].
//!
//! [`tokio-rustls`]: https://docs.rs/tokio-rustls
//! [`spiffe-rustls-tokio`]: https://docs.rs/spiffe-rustls-tokio
//! [integration recipes]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-0.12.0/docs/spiffe-rustls-integrations.md
//! [migration guide]: https://github.com/maxlambrecht/rust-spiffe/blob/spiffe-rustls-0.12.0/docs/migration-spiffe-rustls-0.12.md
//!
//! ## Behavior
//!
//! A peer is verified against the bundle of the trust domain in its SPIFFE ID, so
//! federation needs no configuration here. Authorization runs after the chain has been
//! verified.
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
//! Accepted source revisions immediately gate both resolvers and verifiers. A background
//! watcher converts each new revision ahead of time, and an acquisition that finds a
//! revision not yet converted converts it itself, so handshakes don't wait for the
//! watcher. New material acquisitions fail while the current revision's material is
//! blocked; old verifier caches cannot authorize a superseded revision. Temporary
//! transport failures retain accepted material.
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
//! * `logging`, `tracing`: emit diagnostics through [`log`] or [`tracing`], and
//!   enable the same feature of `spiffe`. Off by default. With both, `tracing`
//!   is used. Handshake rejections are not logged; they are returned as errors.
//!
//! [`log`]: https://docs.rs/log
//! [`tracing`]: https://docs.rs/tracing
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

// Feature labels on docs.rs (`--cfg docsrs` comes from the manifest).
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(
        unused_crate_dependencies,
        reason = "dev-dependencies are used by integration tests and examples"
    )
)]
#![expect(clippy::multiple_crate_versions, reason = "transitive")]

// With `logging` and `tracing` both on, `observability` emits through `tracing`
// and `log` is not referenced.
#[cfg(all(feature = "logging", feature = "tracing"))]
use log as _;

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
#[cfg(test)]
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
mod test_clock;
mod trust_domain_entry;
mod verifier;

// Hooks for `spiffe-rustls/fuzz`. `cargo fuzz` sets `--cfg fuzzing`; no other
// build compiles this module, so it is not public API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;

// Public re-exports
#[doc(inline)]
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

/// Starts a TLS client configuration that authorizes the server and presents no
/// certificate.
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
/// use spiffe::X509Source;
/// use spiffe_rustls::{authorizer, tls_client};
/// use std::time::Duration;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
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

/// Starts a TLS server configuration that presents the workload's X.509-SVID and
/// requests no client certificate.
///
/// The server presents its current X.509 SVID. It does not request a client
/// certificate. Use [`mtls_server`] to authenticate clients by SPIFFE ID.
/// Equivalent to [`TlsServerConfigBuilder::new`].
pub fn tls_server(source: spiffe::X509Source) -> TlsServerConfigBuilder {
    TlsServerConfigBuilder::new(source)
}

/// Starts an mTLS client configuration that presents the workload's X.509-SVID and
/// authorizes the server.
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
/// use spiffe::X509Source;
/// use spiffe_rustls::{authorizer, mtls_client};
/// use std::time::Duration;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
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
/// source.shutdown().await?;
/// # Ok(())
/// # }
/// ```
///
/// The builder takes ownership of an [`spiffe::X509Source`] handle. Clones share one
/// supervisor, so a retained clone is the handle for stopping background updates with
/// [`spiffe::X509Source::shutdown`]. Established TLS sessions are not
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

/// Starts an mTLS server configuration that presents the workload's X.509-SVID and
/// requires and authorizes a client certificate.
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
/// use spiffe::X509Source;
/// use spiffe_rustls::{authorizer, mtls_server};
/// use std::time::Duration;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let source = X509Source::builder()
///     .initial_sync_timeout(Duration::from_secs(30))
///     .build()
///     .await?;
///
/// // Accepts every client in the trust domain `example.org`. Clones share one source;
/// // keep one to shut it down.
/// let server_config = mtls_server(
///     source.clone(),
///     authorizer::trust_domains(["example.org"])?,
/// )
/// .build()?;
///
/// // ... serve with `server_config` ...
///
/// source.shutdown().await?;
/// # Ok(())
/// # }
/// ```
///
/// The builder takes ownership of an [`spiffe::X509Source`] handle. Clones share one
/// supervisor, so a retained clone is the handle for stopping background updates with
/// [`spiffe::X509Source::shutdown`]. Established TLS sessions are not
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
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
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
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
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
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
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
/// # async fn example(source: spiffe::X509Source) -> Result<(), Box<dyn std::error::Error>> {
/// let resolver = client_cert_resolver(source).build()?;
/// # let _ = resolver;
/// # Ok(())
/// # }
/// ```
pub fn client_cert_resolver(source: spiffe::X509Source) -> ClientCertResolverBuilder {
    ClientCertResolverBuilder::new(source)
}
