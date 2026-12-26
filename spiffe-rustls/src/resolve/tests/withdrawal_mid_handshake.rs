//! Changes of the source during a handshake: while the verifier lists its signature
//! schemes, or between the certificate and signature callbacks.
//!
//! The source changes on rustls's own call stack, and nothing here awaits, so the watcher
//! task never runs: each callback has to notice the new revision itself.

use super::*;
use crate::verifier::{MaterialProvider, SpiffeClientCertVerifier, SpiffeServerCertVerifier};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme,
    SupportedProtocolVersion,
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/withdrawal/",
            $name
        ))
    };
}

const LOCAL_CA: &[u8] = fixture!("a-ca.der");
const LOCAL_LEAF: &[u8] = fixture!("a.der");
const LOCAL_KEY: &[u8] = fixture!("a.pkcs8");
const FOREIGN_CA: &[u8] = fixture!("b-ca.der");
const FOREIGN_LEAF: &[u8] = fixture!("foreign.der");
const FOREIGN_KEY: &[u8] = fixture!("b.pkcs8");

const POLICIES: [TerminalSourcePolicy; 2] = [
    TerminalSourcePolicy::FailClosed,
    TerminalSourcePolicy::RetainFinal,
];

/// The trust domain of the peer, relative to the source's SVID.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Peer {
    Local,
    Foreign,
}

const PEERS: [Peer; 2] = [Peer::Local, Peer::Foreign];

impl Peer {
    fn trust_domain(self) -> TrustDomain {
        TrustDomain::new(match self {
            Self::Local => "example.org",
            Self::Foreign => "foreign.example",
        })
        .unwrap()
    }

    fn bundle(self) -> spiffe::X509Bundle {
        let ca = match self {
            Self::Local => LOCAL_CA,
            Self::Foreign => FOREIGN_CA,
        };
        spiffe::X509Bundle::parse_from_der(self.trust_domain(), ca).unwrap()
    }

    fn identity(self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let (leaf, key) = match self {
            Self::Local => (LOCAL_LEAF, LOCAL_KEY),
            Self::Foreign => (FOREIGN_LEAF, FOREIGN_KEY),
        };
        (
            vec![CertificateDer::from(leaf)],
            PrivateKeyDer::Pkcs8(key.into()),
        )
    }

    /// The bundles once this peer's is withdrawn.
    fn withdrawn_bundles(self) -> X509BundleSet {
        bundles_of(match self {
            Self::Local => &[Self::Foreign],
            Self::Foreign => &[Self::Local],
        })
    }
}

/// The bundles of `peers`. Without `Local`, this models an SVID delivered with an empty
/// bundle, for which `X509Source` holds a bundle without authorities. Without `Foreign`, it
/// models a complete update that omits the federated bundle, not one that delivers it empty.
fn bundles_of(peers: &[Peer]) -> X509BundleSet {
    let mut bundles = X509BundleSet::new();
    bundles.add_bundle(spiffe::X509Bundle::new(Peer::Local.trust_domain()));
    for peer in peers {
        bundles.add_bundle(peer.bundle());
    }
    bundles
}

fn all_bundles() -> X509BundleSet {
    bundles_of(&PEERS)
}

fn publish(source: &FakeSource, bundles: X509BundleSet) {
    source.material.lock().unwrap().2 = bundles;
    source.notify_update();
}

/// What happens to the source during the handshake.
#[derive(Debug, Default)]
struct Change {
    /// Published as a new revision, also when the bundles are the current ones.
    publish: Option<X509BundleSet>,
    close: bool,
}

impl Change {
    fn apply(self, source: &FakeSource) {
        if let Some(bundles) = self.publish {
            publish(source, bundles);
        }
        if self.close {
            source.close_updates();
        }
    }
}

/// Reads through the watcher, and applies the armed change right after the next read.
struct ChangingMaterial {
    watcher: MaterialWatcher,
    source: Arc<FakeSource>,
    armed: Mutex<Option<Change>>,
}

impl MaterialProvider for ChangingMaterial {
    #[expect(clippy::unwrap_in_result, reason = "test locks are not poisoned")]
    fn current_material(&self) -> Result<Arc<MaterialSnapshot>> {
        let current = self.watcher.current();
        if let Some(change) = self.armed.lock().unwrap().take() {
            change.apply(&self.source);
        }
        current
    }
}

/// Delegates to the SPIFFE verifier, records each callback, and applies the armed change
/// once the certificate callback has accepted the peer.
#[derive(Debug)]
struct ChangingVerifier<V> {
    inner: V,
    source: Arc<FakeSource>,
    armed: Mutex<Change>,
    callbacks: Mutex<Vec<&'static str>>,
}

impl<V> ChangingVerifier<V> {
    fn record(&self, callback: &'static str) {
        self.callbacks.lock().unwrap().push(callback);
    }

    fn certificate_accepted(&self) {
        self.record("certificate");
        std::mem::take(&mut *self.armed.lock().unwrap()).apply(&self.source);
    }
}

impl ServerCertVerifier for ChangingVerifier<SpiffeServerCertVerifier> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.certificate_accepted();
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.record("TLS 1.2 signature");
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.record("TLS 1.3 signature");
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl ClientCertVerifier for ChangingVerifier<SpiffeClientCertVerifier> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        self.certificate_accepted();
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.record("TLS 1.2 signature");
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.record("TLS 1.3 signature");
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A SPIFFE verifier and a plain rustls peer. Only the verifier reads the source.
struct Fixture<V> {
    source: Arc<FakeSource>,
    material: Arc<ChangingMaterial>,
    verifier: Arc<ChangingVerifier<V>>,
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    version: &'static SupportedProtocolVersion,
}

fn watched_verifier<V>(
    policy: TerminalSourcePolicy,
    verifier: impl FnOnce(Arc<ChangingMaterial>) -> V,
) -> (
    Arc<FakeSource>,
    Arc<ChangingMaterial>,
    Arc<ChangingVerifier<V>>,
) {
    ensure_provider();
    let svid = spiffe::X509Svid::parse_from_der(LOCAL_LEAF, LOCAL_KEY).unwrap();
    let source = Arc::new(FakeSource::new(Some(Arc::new(svid)), None));
    source.material.lock().unwrap().2 = all_bundles();
    let watcher = MaterialWatcher::spawn_watching(
        Arc::clone(&source),
        policy,
        crate::crypto::test_provider(),
    )
    .unwrap();
    let material = Arc::new(ChangingMaterial {
        watcher,
        source: Arc::clone(&source),
        armed: Mutex::new(None),
    });
    let verifier = Arc::new(ChangingVerifier {
        inner: verifier(Arc::clone(&material)),
        source: Arc::clone(&source),
        armed: Mutex::new(Change::default()),
        callbacks: Mutex::new(Vec::new()),
    });
    (source, material, verifier)
}

fn verifying_client(
    policy: TerminalSourcePolicy,
    peer: Peer,
    version: &'static SupportedProtocolVersion,
) -> Fixture<SpiffeServerCertVerifier> {
    let (source, material, verifier) = watched_verifier(policy, |material| {
        SpiffeServerCertVerifier::for_test(
            material,
            crate::authorizer::any(),
            crate::TrustDomainPolicy::default(),
        )
    });
    let mut client = rustls::ClientConfig::builder_with_provider(crate::crypto::test_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::<ChangingVerifier<_>>::clone(&verifier))
        .with_no_client_auth();
    crate::disable_client_resumption(&mut client);
    let (chain, key) = peer.identity();
    let server = rustls::ServerConfig::builder_with_provider(crate::crypto::test_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    Fixture {
        source,
        material,
        verifier,
        client: Arc::new(client),
        server: Arc::new(server),
        version,
    }
}

fn verifying_server(
    policy: TerminalSourcePolicy,
    peer: Peer,
    version: &'static SupportedProtocolVersion,
) -> Fixture<SpiffeClientCertVerifier> {
    let (source, material, verifier) = watched_verifier(policy, |material| {
        SpiffeClientCertVerifier::for_test(
            material,
            crate::authorizer::any(),
            crate::TrustDomainPolicy::default(),
        )
    });
    let (chain, key) = Peer::Local.identity();
    let mut server = rustls::ServerConfig::builder_with_provider(crate::crypto::test_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(Arc::<ChangingVerifier<_>>::clone(&verifier))
        .with_single_cert(chain, key)
        .unwrap();
    crate::disable_server_resumption(&mut server);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(LOCAL_CA)).unwrap();
    let (chain, key) = peer.identity();
    let client = rustls::ClientConfig::builder_with_provider(crate::crypto::test_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    Fixture {
        source,
        material,
        verifier,
        client: Arc::new(client),
        server: Arc::new(server),
        version,
    }
}

impl<V> Fixture<V> {
    /// Runs a handshake that reaches the signature callback, with `change` applied just
    /// before it.
    #[expect(
        clippy::unwrap_in_result,
        clippy::panic_in_result_fn,
        reason = "test locks are not poisoned; protocol errors are returned"
    )]
    fn handshake(&self, change: Change) -> std::result::Result<(), rustls::Error> {
        *self.verifier.armed.lock().unwrap() = change;
        self.verifier.callbacks.lock().unwrap().clear();
        let result = handshake(Arc::clone(&self.client), Arc::clone(&self.server));
        let signature = if self.version.version == rustls::ProtocolVersion::TLSv1_2 {
            "TLS 1.2 signature"
        } else {
            "TLS 1.3 signature"
        };
        assert_eq!(
            *self.verifier.callbacks.lock().unwrap(),
            ["certificate", signature],
            "{result:?}"
        );
        result
    }
}

/// The crate error in a rejection. The peer is plain rustls, so only the SPIFFE verifier
/// can have produced one.
fn rejection(result: std::result::Result<(), rustls::Error>) -> Arc<dyn std::error::Error> {
    match result {
        Err(
            rustls::Error::InvalidCertificate(CertificateError::Other(other))
            | rustls::Error::Other(other),
        ) => other.0,
        other => panic!("expected a rejection by the SPIFFE verifier, got {other:?}"),
    }
}

fn assert_no_bundle(result: std::result::Result<(), rustls::Error>, peer: Peer) {
    let error = rejection(result);
    assert!(
        matches!(error.downcast_ref(), Some(Error::NoBundle(td)) if *td == peer.trust_domain()),
        "{peer:?}: {error:?}"
    );
}

fn assert_source_closed(result: std::result::Result<(), rustls::Error>) {
    let error = rejection(result);
    assert!(
        matches!(error.downcast_ref(), Some(Error::SourceClosed)),
        "{error:?}"
    );
}

fn check<V>(setup: impl Fn(TerminalSourcePolicy, Peer) -> Fixture<V>) {
    for policy in POLICIES {
        for peer in PEERS {
            // Both runs warm the verifier cache and publish revisions at the same points. Only the
            // bundles published between the callbacks differ.
            let [withdrawn, trusted] = [peer.withdrawn_bundles(), all_bundles()].map(|bundles| {
                let tls = setup(policy, peer);
                // The unchanged handshake succeeds, and caches a verifier for the peer.
                tls.handshake(Change::default()).unwrap();
                let open = tls.handshake(Change {
                    publish: Some(bundles.clone()),
                    close: false,
                });
                publish(&tls.source, all_bundles());
                tls.handshake(Change::default()).unwrap();
                let closed = tls.handshake(Change {
                    publish: Some(bundles),
                    close: true,
                });
                (open, closed)
            });
            let only_closed = setup(policy, peer).handshake(Change {
                publish: None,
                close: true,
            });

            assert_no_bundle(withdrawn.0, peer);
            trusted.0.unwrap();
            // After closure, retaining the final revision does not undo its withdrawal.
            if policy == TerminalSourcePolicy::RetainFinal {
                assert_no_bundle(withdrawn.1, peer);
                trusted.1.unwrap();
                only_closed.unwrap();
            } else {
                assert_source_closed(withdrawn.1);
                assert_source_closed(trusted.1);
                assert_source_closed(only_closed);
            }
        }
    }
}

#[tokio::test]
async fn server_withdrawn_before_its_tls12_signature_is_rejected() {
    check(|policy, peer| verifying_client(policy, peer, &rustls::version::TLS12));
}

#[tokio::test]
async fn server_withdrawn_before_its_tls13_signature_is_rejected() {
    check(|policy, peer| verifying_client(policy, peer, &rustls::version::TLS13));
}

#[tokio::test]
async fn client_withdrawn_before_its_tls12_signature_is_rejected() {
    check(|policy, peer| verifying_server(policy, peer, &rustls::version::TLS12));
}

#[tokio::test]
async fn client_withdrawn_before_its_tls13_signature_is_rejected() {
    check(|policy, peer| verifying_server(policy, peer, &rustls::version::TLS13));
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Accepted,
    NoBundle,
    SourceClosed,
    Failed(rustls::Error),
}

impl Outcome {
    fn of(result: std::result::Result<(), rustls::Error>, peer: Peer) -> Self {
        let error = match result {
            Ok(()) => return Self::Accepted,
            Err(error) => error,
        };
        let (rustls::Error::InvalidCertificate(CertificateError::Other(other))
        | rustls::Error::Other(other)) = &error
        else {
            return Self::Failed(error);
        };
        match other.0.downcast_ref() {
            Some(Error::NoBundle(td)) if *td == peer.trust_domain() => Self::NoBundle,
            Some(Error::SourceClosed) => Self::SourceClosed,
            _ => Self::Failed(error),
        }
    }
}

/// Changes the source right after a new verifier reads the material to list its signature
/// schemes. The material that the later callbacks read decides the outcome.
fn check_while_listing_schemes<V>(setup: impl Fn(TerminalSourcePolicy, Peer) -> Fixture<V>) {
    use Outcome::{Accepted, NoBundle, SourceClosed};
    use Peer::{Foreign, Local};

    let run = |policy, old, change, peer| {
        let tls = setup(policy, peer);
        publish(&tls.source, bundles_of(old));
        *tls.material.armed.lock().unwrap() = Some(change);
        let result = handshake(Arc::clone(&tls.client), Arc::clone(&tls.server));
        assert!(tls.material.armed.lock().unwrap().is_none());
        Outcome::of(result, peer)
    };

    let transitions: [(&[Peer], &[Peer], Peer, Outcome); 7] = [
        (&[Local], &[Foreign], Foreign, Accepted),
        (&[Local], &[Foreign], Local, NoBundle),
        (&[Local], &[], Local, NoBundle),
        (&[], &[Local], Local, Accepted),
        (&[Local], &PEERS, Foreign, Accepted),
        (&PEERS, &[Local], Foreign, NoBundle),
        (&PEERS, &[Local], Local, Accepted),
    ];
    let (actual, expected): (Vec<_>, Vec<_>) = transitions
        .into_iter()
        .map(|(old, new, peer, expected)| {
            let change = Change {
                publish: Some(bundles_of(new)),
                close: false,
            };
            let actual = run(TerminalSourcePolicy::FailClosed, old, change, peer);
            ((old, new, peer, actual), (old, new, peer, expected))
        })
        .unzip();
    assert_eq!(actual, expected);

    let closed = POLICIES.map(|policy| {
        let change = Change {
            publish: None,
            close: true,
        };
        run(policy, &PEERS, change, Local)
    });
    assert_eq!(closed, [SourceClosed, Accepted]);
}

#[tokio::test]
async fn client_source_changes_while_listing_tls12_schemes() {
    check_while_listing_schemes(|policy, peer| {
        verifying_client(policy, peer, &rustls::version::TLS12)
    });
}

#[tokio::test]
async fn client_source_changes_while_listing_tls13_schemes() {
    check_while_listing_schemes(|policy, peer| {
        verifying_client(policy, peer, &rustls::version::TLS13)
    });
}

#[tokio::test]
async fn server_source_changes_while_listing_tls12_schemes() {
    check_while_listing_schemes(|policy, peer| {
        verifying_server(policy, peer, &rustls::version::TLS12)
    });
}

#[tokio::test]
async fn server_source_changes_while_listing_tls13_schemes() {
    check_while_listing_schemes(|policy, peer| {
        verifying_server(policy, peer, &rustls::version::TLS13)
    });
}
