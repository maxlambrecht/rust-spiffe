#![expect(missing_docs, reason = "integration test")]
#![allow(
    unused_crate_dependencies,
    reason = "used in library or generated wire module"
)]
// Builds configs without passing a provider, so it needs a backend feature.
#![cfg(any(feature = "ring", feature = "aws-lc-rs"))]
/// The rustls `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange and offers no replacement.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    #![allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates its ring provider and has no replacement"
    )]
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod lifecycle {
    use futures::Stream;
    use spiffe_rustls::{TerminalSourcePolicy, TlsStatus};
    use std::{
        io,
        pin::Pin,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    #[expect(dead_code, reason = "shared wire module; JWT messages unused here")]
    mod wire {
        include!("support/workload_wire.rs");
    }
    use wire::{X509svid, X509svidRequest, X509svidResponse};

    const LEAF: &[u8] = include_bytes!("fixtures/withdrawal/a.der");
    const KEY: &[u8] = include_bytes!("fixtures/withdrawal/a.pkcs8");
    const CA: &[u8] = include_bytes!("fixtures/withdrawal/a-ca.der");

    fn ensure_provider() {
        #[cfg(feature = "aws-lc-rs")]
        let _previous = rustls::crypto::aws_lc_rs::default_provider().install_default();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        let _previous = crate::ring_provider().install_default();
    }

    /// Counts a live resource of the fake agent until dropped.
    struct Open(Arc<AtomicUsize>);

    impl Open {
        fn new(count: &Arc<AtomicUsize>) -> Self {
            count.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(count))
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// An accepted agent connection, counted while the server holds it.
    struct Conn {
        io: tokio::net::TcpStream,
        _open: Open,
    }

    impl tonic::transport::server::Connected for Conn {
        type ConnectInfo = tonic::transport::server::TcpConnectInfo;

        fn connect_info(&self) -> Self::ConnectInfo {
            self.io.connect_info()
        }
    }

    impl AsyncRead for Conn {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Conn {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
        }
    }

    #[derive(Clone, Default)]
    struct Agent {
        connections: Arc<AtomicUsize>,
        streams: Arc<AtomicUsize>,
        streams_opened: Arc<AtomicUsize>,
    }

    impl Agent {
        /// Open connections and open streams.
        fn open(&self) -> (usize, usize) {
            (
                self.connections.load(Ordering::SeqCst),
                self.streams.load(Ordering::SeqCst),
            )
        }
    }

    type Updates = Pin<Box<dyn Stream<Item = Result<X509svidResponse, tonic::Status>> + Send>>;

    /// A loopback Workload API that answers each X.509-SVID stream with one response
    /// and then keeps it open, counting open connections and streams.
    async fn agent(response: X509svidResponse) -> (String, Agent, tokio::task::JoinHandle<()>) {
        let agent = Agent::default();
        let streams = Arc::clone(&agent.streams);
        let opened = Arc::clone(&agent.streams_opened);
        let svc = tower::service_fn(
            move |req: tonic::codegen::http::Request<tonic::body::Body>| {
                let streams = Arc::clone(&streams);
                let opened = Arc::clone(&opened);
                let response = response.clone();
                async move {
                    let handler = tower::service_fn(move |_: tonic::Request<X509svidRequest>| {
                        opened.fetch_add(1, Ordering::SeqCst);
                        let open = Open::new(&streams);
                        let first = response.clone();
                        async move {
                            let updates: Updates = Box::pin(futures::stream::unfold(
                                (Some(first), open),
                                async |(first, open)| match first {
                                    Some(first) => Some((Ok(first), (None, open))),
                                    None => std::future::pending().await,
                                },
                            ));
                            Ok::<_, tonic::Status>(tonic::Response::new(updates))
                        }
                    });
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    Ok::<_, std::convert::Infallible>(grpc.server_streaming(handler, req).await)
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::clone(&agent.connections);
        let incoming = futures::stream::unfold(listener, move |listener| {
            let connections = Arc::clone(&connections);
            async move {
                let accepted = listener.accept().await.map(|(io, _peer)| Conn {
                    io,
                    _open: Open::new(&connections),
                });
                Some((accepted, listener))
            }
        });
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .serve_with_incoming(svc, incoming)
                .await
                .unwrap();
        });
        (format!("tcp://{addr}"), agent, task)
    }

    fn response() -> X509svidResponse {
        X509svidResponse {
            svids: vec![X509svid {
                spiffe_id: "spiffe://example.org/service".into(),
                x509_svid: LEAF.to_vec().into(),
                x509_svid_key: KEY.to_vec().into(),
                bundle: CA.to_vec().into(),
                hint: String::new(),
            }],
            ..Default::default()
        }
    }

    async fn wait_until(agent: &Agent, what: &str, done: impl Fn(&Agent) -> bool + Sync) {
        let polled = tokio::time::timeout(Duration::from_secs(5), async {
            while !done(agent) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            polled.is_ok(),
            "{what}: (connections, streams) = {:?}",
            agent.open()
        );
    }

    /// Builds a source on the fake agent, bounded so a broken agent fails the test.
    async fn source(endpoint: String) -> spiffe::X509Source {
        spiffe::X509Source::builder()
            .endpoint(endpoint)
            .initial_sync_timeout(Duration::from_secs(5))
            .build()
            .await
            .unwrap()
    }

    fn server(
        source: spiffe::X509Source,
        policy: TerminalSourcePolicy,
    ) -> (rustls::ServerConfig, TlsStatus) {
        spiffe_rustls::mtls_server(source, spiffe_rustls::authorizer::any())
            .terminal_source_policy(policy)
            .build_with_status()
            .unwrap()
    }

    /// Waits until the initial sync's stream and connection have ended and the
    /// supervisor's stream, the second one, is open.
    async fn wait_subscribed(agent: &Agent) {
        wait_until(agent, "source subscribed", |agent| {
            agent.streams_opened.load(Ordering::SeqCst) == 2 && agent.open() == (1, 1)
        })
        .await;
    }

    const POLICIES: [TerminalSourcePolicy; 2] = [
        TerminalSourcePolicy::FailClosed,
        TerminalSourcePolicy::RetainFinal,
    ];

    /// Characterizes current behavior, not a guarantee: a retained `TlsStatus` keeps
    /// the `X509Source` it was built from, so its Workload API connection and stream
    /// stay open after the configuration and every other source handle are dropped.
    /// Dropping the status releases them. See the `TlsStatus` rustdoc.
    #[tokio::test]
    async fn retained_status_currently_keeps_source_subscribed_until_dropped() {
        ensure_provider();
        let (endpoint, agent, server_task) = agent(response()).await;
        let (config, status) = server(source(endpoint).await, TerminalSourcePolicy::FailClosed);
        wait_subscribed(&agent).await;

        drop(config);

        let snapshot = status.current();
        assert!(!snapshot.is_refreshing());
        assert!(
            matches!(snapshot.error(), Some(spiffe_rustls::Error::SourceClosed)),
            "{snapshot:?}"
        );
        // The same connection and stream stay open: no reconnect, no new stream.
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert_eq!(agent.open(), (1, 1), "status retained");
            assert_eq!(agent.streams_opened.load(Ordering::SeqCst), 2);
        }

        drop(status);

        wait_until(&agent, "status dropped", |agent| agent.open() == (0, 0)).await;
        server_task.abort();
    }

    /// A retained status doesn't keep the source running: an explicit shutdown
    /// through another handle still closes its stream and connection.
    #[tokio::test]
    async fn explicit_shutdown_closes_the_source_of_a_retained_status() {
        ensure_provider();
        for policy in POLICIES {
            let (endpoint, agent, server_task) = agent(response()).await;
            let source = source(endpoint).await;
            let (config, status) = server(source.clone(), policy);
            wait_subscribed(&agent).await;
            drop(config);

            tokio::time::timeout(Duration::from_secs(5), source.shutdown())
                .await
                .expect("shutdown within the deadline")
                .unwrap();

            wait_until(&agent, "source shut down", |agent| agent.open() == (0, 0)).await;
            assert!(!status.current().is_refreshing(), "{policy:?}");
            drop(status);
            server_task.abort();
        }
    }

    /// The material watcher stops when its last owner drops, which can be a retained
    /// resolver rather than the configuration.
    #[tokio::test]
    async fn retained_resolver_keeps_refreshing_until_dropped() {
        ensure_provider();
        for policy in POLICIES {
            let (endpoint, agent, server_task) = agent(response()).await;
            let (config, status) = server(source(endpoint).await, policy);
            wait_subscribed(&agent).await;
            let resolver = Arc::clone(&config.cert_resolver);

            drop(config);

            let snapshot = status.current();
            assert!(snapshot.is_refreshing(), "{policy:?}: {snapshot:?}");
            assert!(snapshot.is_available(), "{policy:?}: {snapshot:?}");

            drop(resolver);

            let snapshot = status.current();
            assert!(!snapshot.is_refreshing(), "{policy:?}: {snapshot:?}");
            match policy {
                TerminalSourcePolicy::FailClosed => assert!(
                    matches!(snapshot.error(), Some(spiffe_rustls::Error::SourceClosed)),
                    "{snapshot:?}"
                ),
                _ => assert!(snapshot.is_available(), "{policy:?}: {snapshot:?}"),
            }
            drop(status);
            server_task.abort();
        }
    }
}
