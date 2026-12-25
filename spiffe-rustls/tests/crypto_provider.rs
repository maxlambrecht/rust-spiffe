//! Which rustls crypto provider a built configuration uses.
//!
//! This binary checks the process default, so no test here may install one
//! except `resolution_order_never_installs_a_process_default`, which runs its
//! steps in order. The other tests pass every provider explicitly.
#![allow(
    unused_crate_dependencies,
    reason = "used in library or generated wire module"
)]

/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
#[cfg(feature = "ring")]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
#[path = "support/loopback.rs"]
mod loopback;

#[cfg(test)]
mod provider {
    use crate::loopback;
    use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom};
    use rustls::pki_types::PrivateKeyDer;
    use spiffe::X509Source;
    use spiffe_rustls::{
        authorizer, client_cert_resolver, client_cert_verifier, mtls_client, mtls_server,
        server_cert_resolver, server_cert_verifier, tls_server, Error,
    };
    use std::sync::Arc;
    use tokio::task::JoinHandle;

    async fn source() -> (X509Source, JoinHandle<()>) {
        let (source, _updates, server) = loopback::source(loopback::SERVICE).await;
        (source, server)
    }

    #[derive(Debug)]
    struct NoRandom;
    impl SecureRandom for NoRandom {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            Err(GetRandomFailed)
        }
    }

    /// Rejects every key with its own message, so an error names the provider used.
    #[derive(Debug)]
    struct MarkedKeys(&'static str);
    impl KeyProvider for MarkedKeys {
        fn load_private_key(
            &self,
            _key_der: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            Err(rustls::Error::General(self.0.into()))
        }
    }

    /// A provider with no algorithms; usable without a backend feature.
    fn marked(keys: &'static MarkedKeys) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: Vec::new(),
            kx_groups: Vec::new(),
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all: &[],
                mapping: &[],
            },
            secure_random: &NoRandom,
            key_provider: keys,
        })
    }

    /// Builds the client, server and one-way server configs, the verifiers and the
    /// resolvers, and returns the message of the key provider that rejected the
    /// SVID key in each.
    fn rejecting_provider_marks(
        source: &X509Source,
        explicit: Option<&Arc<CryptoProvider>>,
    ) -> Vec<String> {
        let mut client = mtls_client(source.clone(), authorizer::any());
        let mut server = mtls_server(source.clone(), authorizer::any());
        let mut one_way = tls_server(source.clone());
        let mut server_verifier = server_cert_verifier(source.clone(), authorizer::any());
        let mut client_verifier = client_cert_verifier(source.clone(), authorizer::any());
        let mut server_resolver = server_cert_resolver(source.clone());
        let mut client_resolver = client_cert_resolver(source.clone());
        if let Some(provider) = explicit {
            client = client.crypto_provider(Arc::clone(provider));
            server = server.crypto_provider(Arc::clone(provider));
            one_way = one_way.crypto_provider(Arc::clone(provider));
            server_verifier = server_verifier.crypto_provider(Arc::clone(provider));
            client_verifier = client_verifier.crypto_provider(Arc::clone(provider));
            server_resolver = server_resolver.crypto_provider(Arc::clone(provider));
            client_resolver = client_resolver.crypto_provider(Arc::clone(provider));
        }
        [
            client.build().map(drop),
            server.build().map(drop),
            one_way.build().map(drop),
            server_verifier.build().map(drop),
            client_verifier.build().map(drop),
            server_resolver.build().map(drop),
            client_resolver.build().map(drop),
        ]
        .into_iter()
        .map(|result| match result {
            Err(Error::CertifiedKey(payload)) => {
                match std::error::Error::source(&payload)
                    .and_then(|source| source.downcast_ref::<rustls::Error>())
                {
                    Some(rustls::Error::General(mark)) => mark.clone(),
                    other => panic!("expected a marked key rejection, got {other:?}"),
                }
            }
            other => panic!("expected Error::CertifiedKey, got {other:?}"),
        })
        .collect()
    }

    #[tokio::test]
    async fn resolution_order_never_installs_a_process_default() {
        static EXPLICIT: MarkedKeys = MarkedKeys("explicit provider");
        static PROCESS: MarkedKeys = MarkedKeys("process default");

        let (source, server) = source().await;
        assert!(CryptoProvider::get_default().is_none());

        // 1. Neither an explicit provider nor a process default: the one enabled
        //    backend, `NoCryptoProvider` with none and `AmbiguousCryptoProvider`
        //    with both.
        #[cfg(any(
            all(feature = "ring", not(feature = "aws-lc-rs")),
            all(feature = "aws-lc-rs", not(feature = "ring"))
        ))]
        {
            let client = mtls_client(source.clone(), authorizer::any())
                .build()
                .unwrap();
            let server = mtls_server(source.clone(), authorizer::any())
                .build()
                .unwrap();
            tls_server(source.clone()).build().unwrap();
            server_cert_verifier(source.clone(), authorizer::any())
                .build()
                .unwrap();
            client_cert_verifier(source.clone(), authorizer::any())
                .build()
                .unwrap();
            server_cert_resolver(source.clone()).build().unwrap();
            client_cert_resolver(source.clone()).build().unwrap();
            let backend = backend::backend();
            assert_eq!(
                client.crypto_provider().cipher_suites,
                backend.cipher_suites
            );
            assert_eq!(
                server.crypto_provider().cipher_suites,
                backend.cipher_suites
            );
            loopback::handshake(Arc::new(client), Arc::new(server)).unwrap();
        }
        #[cfg(not(any(
            all(feature = "ring", not(feature = "aws-lc-rs")),
            all(feature = "aws-lc-rs", not(feature = "ring"))
        )))]
        for result in [
            mtls_client(source.clone(), authorizer::any())
                .build()
                .map(drop),
            mtls_server(source.clone(), authorizer::any())
                .build()
                .map(drop),
            tls_server(source.clone()).build().map(drop),
            server_cert_verifier(source.clone(), authorizer::any())
                .build()
                .map(drop),
            client_cert_verifier(source.clone(), authorizer::any())
                .build()
                .map(drop),
            server_cert_resolver(source.clone()).build().map(drop),
            client_cert_resolver(source.clone()).build().map(drop),
        ] {
            #[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
            assert!(
                matches!(result, Err(Error::NoCryptoProvider)),
                "expected Error::NoCryptoProvider, got {result:?}"
            );
            #[cfg(all(feature = "ring", feature = "aws-lc-rs"))]
            {
                assert!(
                    matches!(result, Err(Error::AmbiguousCryptoProvider)),
                    "expected Error::AmbiguousCryptoProvider, got {result:?}"
                );
                // The message names the cause and the fixes that work when another
                // crate enabled the second backend: not a feature change.
                let message = result.unwrap_err().to_string();
                for expected in ["ring", "aws-lc-rs", "crypto_provider", "install_default"] {
                    assert!(
                        message.contains(expected),
                        "{expected:?} missing: {message}"
                    );
                }
                assert!(
                    !message.contains("enable"),
                    "suggests a feature change: {message}"
                );
            }
        }
        assert!(
            CryptoProvider::get_default().is_none(),
            "building and handshaking must not install a process default"
        );

        // 2. An explicit provider is used when there is no process default.
        let explicit = marked(&EXPLICIT);
        assert_eq!(
            rejecting_provider_marks(&source, Some(&explicit)),
            [EXPLICIT.0; 7]
        );
        assert!(CryptoProvider::get_default().is_none());

        // 3. The process default comes before the backend feature.
        Arc::unwrap_or_clone(marked(&PROCESS))
            .install_default()
            .unwrap();
        assert_eq!(rejecting_provider_marks(&source, None), [PROCESS.0; 7]);

        // 4. An explicit provider comes before the process default.
        assert_eq!(
            rejecting_provider_marks(&source, Some(&explicit)),
            [EXPLICIT.0; 7]
        );

        source.shutdown().await.unwrap();
        server.abort();
    }

    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    mod backend {
        use super::*;
        use rustls::SignatureScheme;

        /// The enabled backend's provider; `aws-lc-rs` when both are enabled.
        pub(super) fn backend() -> CryptoProvider {
            #[cfg(feature = "aws-lc-rs")]
            return rustls::crypto::aws_lc_rs::default_provider();
            #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
            return crate::ring_provider();
        }

        /// The backend's Ed25519 entry of the scheme mapping.
        fn ed25519_mapping(
            full: &CryptoProvider,
        ) -> &'static [(
            SignatureScheme,
            &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
        )] {
            let mapping = full.signature_verification_algorithms.mapping;
            mapping
                .iter()
                .position(|(scheme, _)| *scheme == SignatureScheme::ED25519)
                .and_then(|at| mapping.get(at..=at))
                .expect("the backend verifies Ed25519")
        }

        /// The Ed25519 verification algorithms of an Ed25519 mapping entry.
        fn ed25519_algorithms(
            ed25519: &'static [(
                SignatureScheme,
                &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
            )],
        ) -> &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm] {
            ed25519
                .first()
                .map(|(_, algorithms)| *algorithms)
                .expect("the Ed25519 mapping entry")
        }

        /// The backend provider, verifying only Ed25519 signatures, both on the
        /// certificate chain (`all`) and on the handshake (`mapping`). The SVID
        /// key is ECDSA P-256, so a peer verifying with it cannot accept that SVID.
        fn ed25519_only() -> Arc<CryptoProvider> {
            let full = backend();
            let ed25519 = ed25519_mapping(&full);
            Arc::new(CryptoProvider {
                signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                    all: ed25519_algorithms(ed25519),
                    mapping: ed25519,
                },
                ..full
            })
        }

        /// The backend provider with the full handshake mapping, but only Ed25519
        /// for certificate chains (`all`). The SVID chain is signed with ECDSA
        /// P-256, so only the chain check can reject it.
        fn ed25519_chain_only() -> Arc<CryptoProvider> {
            let full = backend();
            let ed25519 = ed25519_mapping(&full);
            Arc::new(CryptoProvider {
                signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                    all: ed25519_algorithms(ed25519),
                    mapping: full.signature_verification_algorithms.mapping,
                },
                ..full
            })
        }

        #[tokio::test]
        async fn verifiers_use_the_explicit_provider() {
            let (source, api) = source().await;
            let full = Arc::new(backend());
            let reduced = ed25519_only();
            let client = |provider: &Arc<CryptoProvider>| {
                let config = mtls_client(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(provider))
                    .build()
                    .unwrap();
                assert!(Arc::ptr_eq(config.crypto_provider(), provider));
                Arc::new(config)
            };
            let server = |provider: &Arc<CryptoProvider>| {
                let config = mtls_server(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(provider))
                    .build()
                    .unwrap();
                assert!(Arc::ptr_eq(config.crypto_provider(), provider));
                Arc::new(config)
            };

            loopback::handshake(client(&full), server(&full)).expect("control handshake");
            loopback::handshake(client(&reduced), server(&full))
                .expect_err("client verifier must use the explicit provider's algorithms");
            loopback::handshake(client(&full), server(&reduced))
                .expect_err("server verifier must use the explicit provider's algorithms");

            let chain_reduced = ed25519_chain_only();
            loopback::handshake(client(&chain_reduced), server(&full))
                .expect_err("client verifier must check the chain with the explicit provider");
            loopback::handshake(client(&full), server(&chain_reduced))
                .expect_err("server verifier must check the chain with the explicit provider");

            source.shutdown().await.unwrap();
            api.abort();
        }

        /// With both backends enabled, an explicit provider from either one builds
        /// working configurations, and the two interoperate.
        #[cfg(all(feature = "ring", feature = "aws-lc-rs"))]
        #[tokio::test]
        async fn both_backends_build_with_an_explicit_provider() {
            let (source, api) = source().await;
            let ring = Arc::new(crate::ring_provider());
            let aws_lc = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let client = |provider: &Arc<CryptoProvider>| {
                let config = mtls_client(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(provider))
                    .build()
                    .unwrap();
                assert!(Arc::ptr_eq(config.crypto_provider(), provider));
                Arc::new(config)
            };
            let server = |provider: &Arc<CryptoProvider>| {
                let config = mtls_server(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(provider))
                    .build()
                    .unwrap();
                assert!(Arc::ptr_eq(config.crypto_provider(), provider));
                Arc::new(config)
            };

            loopback::handshake(client(&ring), server(&aws_lc))
                .expect("ring client, aws-lc-rs server");
            loopback::handshake(client(&aws_lc), server(&ring))
                .expect("aws-lc-rs client, ring server");

            source.shutdown().await.unwrap();
            api.abort();
        }

        #[tokio::test]
        async fn a_provider_rustls_rejects_is_a_typed_error() {
            let (source, server) = source().await;
            let no_suites = Arc::new(CryptoProvider {
                cipher_suites: Vec::new(),
                ..backend()
            });
            for result in [
                mtls_client(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(&no_suites))
                    .build()
                    .map(drop),
                mtls_server(source.clone(), authorizer::any())
                    .crypto_provider(Arc::clone(&no_suites))
                    .build()
                    .map(drop),
                tls_server(source.clone())
                    .crypto_provider(Arc::clone(&no_suites))
                    .build()
                    .map(drop),
            ] {
                let Err(Error::CryptoProvider(payload)) = &result else {
                    panic!("expected Error::CryptoProvider, got {result:?}");
                };
                let cause = std::error::Error::source(payload)
                    .and_then(|source| source.downcast_ref::<rustls::Error>());
                assert!(
                    matches!(cause, Some(rustls::Error::General(_))),
                    "expected the rustls error as the source, got {cause:?}"
                );
            }
            source.shutdown().await.unwrap();
            server.abort();
        }
    }
}
