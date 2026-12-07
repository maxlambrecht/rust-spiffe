//! Public builder and configuration types are `Send + Sync`.
//!
//! Losing either auto trait is a breaking change: it stops these types from
//! being stored in an `Arc`, a `static` or a struct shared between threads.
#![allow(unused_crate_dependencies, reason = "used in library or other tests")]

#[cfg(test)]
mod auto_traits {
    use spiffe_rustls::authorizer::{Any, Exact, FromFn, IdPrefix, TrustDomainAllowList};
    use spiffe_rustls::{
        AuthorizationError, ClientCertResolverBuilder, ClientCertVerifierBuilder,
        ClientConfigBuilder, PeerContext, ServerCertResolverBuilder, ServerCertVerifierBuilder,
        ServerConfigBuilder, SpiffeClientCertResolver, SpiffeClientCertVerifier,
        SpiffeServerCertResolver, SpiffeServerCertVerifier, TerminalSourcePolicy,
        TlsServerConfigBuilder, TlsStatus, TlsStatusSnapshot, TrustDomainPolicy,
    };

    const fn assert_send_sync<T: Send + Sync>() {}

    type AuthorizeFn = fn(&PeerContext<'_>) -> Result<(), AuthorizationError>;

    // Checked at compile time; the test only gives the checks a home.
    const _: () = {
        // Builders.
        assert_send_sync::<ClientConfigBuilder>();
        assert_send_sync::<ServerConfigBuilder>();
        assert_send_sync::<TlsServerConfigBuilder>();
        assert_send_sync::<ClientCertResolverBuilder>();
        assert_send_sync::<ServerCertResolverBuilder>();
        assert_send_sync::<ClientCertVerifierBuilder>();
        assert_send_sync::<ServerCertVerifierBuilder>();

        // Configuration.
        assert_send_sync::<TrustDomainPolicy>();
        assert_send_sync::<TerminalSourcePolicy>();
        assert_send_sync::<Any>();
        assert_send_sync::<Exact>();
        assert_send_sync::<IdPrefix>();
        assert_send_sync::<TrustDomainAllowList>();
        assert_send_sync::<FromFn<AuthorizeFn>>();

        // What the builders produce.
        assert_send_sync::<TlsStatus>();
        assert_send_sync::<TlsStatusSnapshot>();
        assert_send_sync::<SpiffeClientCertResolver>();
        assert_send_sync::<SpiffeServerCertResolver>();
        assert_send_sync::<SpiffeClientCertVerifier>();
        assert_send_sync::<SpiffeServerCertVerifier>();
    };

    #[test]
    fn public_builders_and_configuration_are_send_and_sync() {}
}
