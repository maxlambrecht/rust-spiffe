//! mTLS handshakes with OpenSSL as the crypto provider, in a build without a built-in one.

#[cfg(test)]
#[path = "../../tests/support/loopback.rs"]
mod loopback;

#[cfg(test)]
mod openssl {
    use crate::loopback::{handshake, source, Svid, OTHER, SERVICE, SERVICE_ROTATED};
    use rustls::{pki_types::CertificateDer, CertificateError, ClientConfig, ServerConfig};
    use spiffe::X509Source;
    use spiffe_rustls::{authorizer, mtls_client, mtls_server, Error, TlsStatus};
    use std::{sync::Arc, time::Duration};

    /// Both roles of a workload that accepts only `peer`.
    struct Workload {
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
        statuses: [TlsStatus; 2],
    }

    impl Workload {
        fn new(source: &X509Source, peer: &str) -> Self {
            let provider = Arc::new(rustls_openssl::default_provider());
            let authorizer = authorizer::exact([peer]).unwrap();
            let (client, client_status) = mtls_client(source.clone(), authorizer.clone())
                .crypto_provider(Arc::clone(&provider))
                .build_with_status()
                .unwrap();
            let (server, server_status) = mtls_server(source.clone(), authorizer)
                .crypto_provider(provider)
                .build_with_status()
                .unwrap();
            Self {
                client: Arc::new(client),
                server: Arc::new(server),
                statuses: [client_status, server_status],
            }
        }

        /// Connects to `peer`, then accepts a connection from it. Each side has to see the
        /// other's current certificate.
        fn exchange(&self, own: Svid, peer: &Self, peer_svid: Svid) {
            for (client, server, client_svid, server_svid) in [
                (&self.client, &peer.server, own, peer_svid),
                (&peer.client, &self.server, peer_svid, own),
            ] {
                let (client, server) = handshake(Arc::clone(client), Arc::clone(server)).unwrap();
                let leaf = |svid: Svid| [CertificateDer::from(svid.leaf)];
                assert_eq!(client.peer_certificates().unwrap(), leaf(server_svid));
                assert_eq!(server.peer_certificates().unwrap(), leaf(client_svid));
            }
        }
    }

    fn assert_unauthorized(error: &rustls::Error, id: &str) {
        assert!(
            matches!(error, rustls::Error::InvalidCertificate(CertificateError::Other(cause))
                if matches!(cause.0.downcast_ref(),
                    Some(Error::UnauthorizedSpiffeId { spiffe_id, .. }) if spiffe_id.to_string() == id)),
            "expected {id} to be unauthorized, got {error:?}"
        );
    }

    #[tokio::test]
    async fn authorizes_peers_and_follows_a_rotation() {
        let (service_source, updates, service_api) = source(SERVICE).await;
        let (other_source, _updates, other_api) = source(OTHER).await;
        let mut service = Workload::new(&service_source, OTHER.id);
        let other = Workload::new(&other_source, SERVICE.id);

        service.exchange(SERVICE, &other, OTHER);

        // `other` accepts this workload, which rejects `other` as a client and as a server.
        let strict = Workload::new(&service_source, "spiffe://example.org/expected");
        for (client, server) in [
            (&strict.client, &other.server),
            (&other.client, &strict.server),
        ] {
            let error = handshake(Arc::clone(client), Arc::clone(server)).unwrap_err();
            assert_unauthorized(&error, OTHER.id);
        }

        let _previous = updates.send_replace(SERVICE_ROTATED);
        for status in &mut service.statuses {
            tokio::time::timeout(Duration::from_secs(5), async {
                while status.current().applied_revision() == 0 {
                    status.changed().await.unwrap();
                }
            })
            .await
            .expect("the TLS configuration applies the rotation");
        }
        service.exchange(SERVICE_ROTATED, &other, OTHER);

        for (source, api) in [(service_source, service_api), (other_source, other_api)] {
            source.shutdown().await.unwrap();
            api.abort();
        }
    }
}
