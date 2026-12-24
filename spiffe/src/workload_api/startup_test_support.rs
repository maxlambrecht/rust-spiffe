//! Scripted wire responses for terminal startup and recovery regressions.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "Test setup and assertions"
)]

use super::pb::workload::{JwtBundlesResponse, X509svid, X509svidResponse};
use futures::StreamExt as _;
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;
use tonic::codegen::http;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Step {
    Headers(tonic::Code),
    Trailers(tonic::Code),
    ValidThenTrailers(tonic::Code),
    ValidThenEof,
    ValidThenBundleKeyWithPath,
    NoIdentity,
    NoIdentityTrailers,
    Eof,
    Valid,
    Malformed,
}

pub(crate) struct Server {
    pub endpoint: String,
    pub calls: mpsc::Receiver<String>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn watchdog<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(3), f)
        .await
        .expect("startup test watchdog")
}

fn status(code: tonic::Code, stage: &'static str) -> tonic::Status {
    let mut s = tonic::Status::with_details(
        code,
        "required RPC unavailable",
        b"startup-probe".as_slice().into(),
    );
    s.metadata_mut()
        .insert("failure-stage", stage.parse().unwrap());
    s
}

#[derive(Clone, PartialEq, prost::Message)]
#[expect(clippy::empty_structs_with_brackets, reason = "prost empty message")]
struct Empty {}

async fn reply<T>(
    req: http::Request<tonic::body::Body>,
    step: Step,
    valid: T,
    with_bundle_key_path: fn(T) -> T,
) -> http::Response<tonic::body::Body>
where
    T: prost::Message + Default + Clone + Send + Sync + 'static,
{
    let handler = tower::service_fn(move |_: tonic::Request<Empty>| {
        let valid = valid.clone();
        async move {
            type Stream<T> = Pin<Box<dyn futures::Stream<Item = Result<T, tonic::Status>> + Send>>;
            let stream: Stream<T> = match step {
                Step::Headers(code) => return Err(status(code, "headers")),
                Step::NoIdentity => {
                    return Err(tonic::Status::permission_denied("no identity issued"))
                }
                Step::NoIdentityTrailers => Box::pin(futures::stream::iter([Err(
                    tonic::Status::permission_denied("no identity issued"),
                )])),
                Step::Trailers(code) => {
                    Box::pin(futures::stream::iter([Err(status(code, "trailers"))]))
                }
                Step::ValidThenTrailers(code) => Box::pin(futures::stream::iter([
                    Ok(valid),
                    Err(status(code, "trailers")),
                ])),
                Step::ValidThenEof => Box::pin(futures::stream::iter([Ok(valid)])),
                Step::ValidThenBundleKeyWithPath => {
                    let invalid = with_bundle_key_path(valid.clone());
                    Box::pin(futures::stream::iter([Ok(valid), Ok(invalid)]))
                }
                Step::Eof => Box::pin(futures::stream::empty()),
                Step::Valid => {
                    Box::pin(futures::stream::iter([Ok(valid)]).chain(futures::stream::pending()))
                }
                Step::Malformed => Box::pin(futures::stream::iter([Ok(T::default())])),
            };
            Ok(tonic::Response::new(stream))
        }
    });
    tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
        .server_streaming(handler, req)
        .await
}

pub(crate) fn x509_response() -> X509svidResponse {
    X509svidResponse {
        svids: vec![X509svid {
            spiffe_id: "spiffe://example.org/service".into(),
            x509_svid: include_bytes!("../../tests/testdata/svid/x509/1-svid-chain.der")
                .to_vec()
                .into(),
            x509_svid_key: include_bytes!("../../tests/testdata/svid/x509/1-key.der")
                .to_vec()
                .into(),
            bundle: include_bytes!("../../tests/testdata/bundle/x509/cert1.der")
                .to_vec()
                .into(),
            hint: String::new(),
        }],
        ..Default::default()
    }
}

pub(crate) fn jwt_response() -> JwtBundlesResponse {
    JwtBundlesResponse {
        bundles: std::collections::HashMap::from([(
            "example.org".into(),
            br#"{"keys":[{"kid":"probe","kty":"EC","crv":"P-256","x":"unused","y":"unused"}]}"#
                .to_vec()
                .into(),
        )]),
    }
}

pub(crate) fn serve(listener: tokio::net::TcpListener, steps: Vec<Step>) -> Server {
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    serve_incoming(
        endpoint,
        tonic::transport::server::TcpIncoming::from(listener),
        steps,
    )
}

fn serve_incoming<I, S>(endpoint: String, incoming: S, steps: Vec<Step>) -> Server
where
    I: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + tonic::transport::server::Connected
        + Unpin
        + Send
        + 'static,
    S: futures::Stream<Item = Result<I, std::io::Error>> + Send + 'static,
{
    let (tx, calls) = mpsc::channel(128);
    let steps = Arc::new(Mutex::new(VecDeque::from(steps)));
    let svc = tower::service_fn(move |req: http::Request<tonic::body::Body>| {
        let path = req.uri().path().to_owned();
        tx.try_send(path.clone()).unwrap();
        let step = {
            let mut steps = steps.lock().unwrap();
            if steps.len() > 1 {
                steps.pop_front().unwrap()
            } else {
                *steps.front().unwrap()
            }
        };
        async move {
            let response = match path.as_str() {
                "/SpiffeWorkloadAPI/FetchX509SVID" => {
                    reply(req, step, x509_response(), |mut response| {
                        let bundle = response.svids.first().unwrap().bundle.clone();
                        response
                            .federated_bundles
                            .insert("spiffe://foreign.example/service".into(), bundle);
                        response
                    })
                    .await
                }
                "/SpiffeWorkloadAPI/FetchJWTBundles" => {
                    reply(req, step, jwt_response(), |mut response| {
                        let bundle = response.bundles.remove("example.org").unwrap();
                        response
                            .bundles
                            .insert("spiffe://foreign.example/service".into(), bundle);
                        response
                    })
                    .await
                }
                // Records lazy JWT-SVID client use; the reply itself is not asserted.
                "/SpiffeWorkloadAPI/FetchJWTSVID" => {
                    tonic::Status::permission_denied("no identity issued").into_http()
                }
                _ => panic!("unexpected RPC: {path}"),
            };
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .serve_with_incoming(svc, incoming)
            .await
            .unwrap();
    });
    Server {
        endpoint,
        calls,
        task,
    }
}

pub(crate) async fn server(steps: Vec<Step>) -> Server {
    serve(
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        steps,
    )
}

/// Serves `steps` over in-process duplex connections and returns a client factory for them.
///
/// No OS socket is involved, so tests can run it under paused tokio time: the runtime
/// only auto-advances the clock when no task can make progress.
pub(crate) fn serve_duplex(steps: Vec<Step>) -> (Server, super::lifecycle_test_support::Factory) {
    let (incoming, factory) = duplex_transport();
    let server = serve_incoming("duplex".to_owned(), incoming, steps);
    (server, factory)
}

/// A client factory, and the server's side of the in-process connections its clients open.
pub(crate) fn duplex_transport() -> (
    impl futures::Stream<Item = Result<tokio::io::DuplexStream, std::io::Error>> + Send + 'static,
    super::lifecycle_test_support::Factory,
) {
    let (tx, rx) = mpsc::unbounded_channel::<tokio::io::DuplexStream>();
    let incoming = futures::stream::unfold(rx, async |mut rx| {
        rx.recv().await.map(|io| (Ok::<_, std::io::Error>(io), rx))
    });
    let factory: super::lifecycle_test_support::Factory = Arc::new(move || {
        let tx = tx.clone();
        Box::pin(async move {
            let channel = tonic::transport::Endpoint::from_static("http://localhost")
                .connect_with_connector(tower::service_fn(move |_| {
                    let tx = tx.clone();
                    async move {
                        let (client, server) = tokio::io::duplex(64 * 1024);
                        tx.send(server).unwrap();
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(client))
                    }
                }))
                .await
                .unwrap();
            Ok(super::WorkloadApiClient::from_channel(
                "tcp://127.0.0.1:1".parse().unwrap(),
                channel,
                None,
            ))
        })
    });
    (incoming, factory)
}

#[cfg(feature = "jwt-source")]
/// A loopback TCP connection to the fake agent, counted while it is open.
pub(crate) struct CountedTcp {
    io: tokio::net::TcpStream,
    open: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(feature = "jwt-source")]
impl Drop for CountedTcp {
    fn drop(&mut self) {
        self.open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "jwt-source")]
impl tonic::transport::server::Connected for CountedTcp {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

#[cfg(feature = "jwt-source")]
impl tokio::io::AsyncRead for CountedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[cfg(feature = "jwt-source")]
impl tokio::io::AsyncWrite for CountedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(feature = "jwt-source")]
/// Serves `steps` on IPv4 loopback and counts the agent's open connections.
///
/// The count drops when the server releases a connection, which follows the client closing
/// it, so poll it rather than reading it once.
pub(crate) async fn counted_server(
    steps: Vec<Step>,
) -> (Server, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&open);
    let incoming = futures::stream::unfold(listener, move |listener| {
        let open = Arc::clone(&counter);
        async move {
            let io = listener.accept().await.map(|(io, _)| {
                open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                CountedTcp { io, open }
            });
            Some((io, listener))
        }
    });
    (serve_incoming(endpoint, incoming, steps), open)
}

/// Serializes unavailable endpoints, the only listeners on IPv6 loopback.
static UNAVAILABLE_TCP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A TCP address with nothing listening until the owning test binds it.
///
/// Clients keep retrying this address while its port is released, and the OS may
/// assign that port number to another test. Mock servers listen on IPv4 loopback,
/// so an IPv6 loopback address keeps those retries from consuming their scripted
/// steps. Hold this value until every client dialing the address is gone.
pub(crate) struct UnavailableTcp {
    addr: std::net::SocketAddr,
    _exclusive: tokio::sync::MutexGuard<'static, ()>,
}

impl UnavailableTcp {
    pub(crate) async fn new() -> Self {
        let exclusive = UNAVAILABLE_TCP.lock().await;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
            .await
            .unwrap();
        Self {
            addr: listener.local_addr().unwrap(),
            _exclusive: exclusive,
        }
    }
    pub(crate) const fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }
}

#[cfg(unix)]
pub(crate) struct UnixSocket(pub std::path::PathBuf);
#[cfg(unix)]
impl UnixSocket {
    pub(crate) fn new() -> Self {
        Self(std::path::PathBuf::from(format!(
            "/tmp/spiffe-startup-{}-{}.sock",
            std::process::id(),
            fastrand::u64(..)
        )))
    }
    pub(crate) fn endpoint(&self) -> String {
        format!("unix:{}", self.0.display())
    }
}
#[cfg(unix)]
impl Drop for UnixSocket {
    fn drop(&mut self) {
        let _result = std::fs::remove_file(&self.0);
    }
}
#[cfg(unix)]
pub(crate) fn serve_unix(socket: &UnixSocket) -> Server {
    serve_unix_steps(socket, vec![Step::Valid])
}
#[cfg(unix)]
pub(crate) fn serve_unix_steps(socket: &UnixSocket, steps: Vec<Step>) -> Server {
    let listener = tokio::net::UnixListener::bind(&socket.0).unwrap();
    let incoming = futures::stream::unfold(listener, async |listener| {
        let io = listener.accept().await.map(|(io, _)| io);
        Some((io, listener))
    });
    serve_incoming(socket.endpoint(), incoming, steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unavailable_tcp_endpoint_cannot_reach_a_mock_server_with_the_same_port() {
        // Bind the released port number where mock servers listen, as the OS may.
        let (unavailable, mock) = loop {
            let unavailable = UnavailableTcp::new().await;
            let port = unavailable.addr().port();
            match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
                Ok(listener) => break (unavailable, listener),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse),
            }
        };
        mock.set_nonblocking(true).unwrap();
        // Only routing matters here: a completed handshake would be queued on `mock`.
        let _outcome = tokio::net::TcpStream::connect(unavailable.addr()).await;
        assert_eq!(
            mock.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let server = server(vec![Step::Valid]).await;
        assert!(server.endpoint.starts_with("tcp://127.0.0.1:"));
        drop(unavailable);
    }
}
