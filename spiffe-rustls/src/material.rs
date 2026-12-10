use crate::error::{CertifiedKeyError, Error, Result};
use crate::prelude::{debug, warn};
use crate::verifier::{trust_anchor_constraints, AnchorConstraints};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, TrustAnchor, UnixTime};
use rustls::RootCertStore;
use spiffe::TrustDomain;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Snapshot of rustls material with federation support.
///
/// Contains the current SVID and a map of trust domain -> root cert store
/// for federation-aware verification.
#[derive(Clone, Debug)]
pub(crate) struct MaterialSnapshot {
    pub generation: u64,
    pub certified_key: Arc<rustls::sign::CertifiedKey>,
    /// Trust domain of the SVID in `certified_key`.
    pub local_trust_domain: TrustDomain,
    /// Map of trust domain to the trust anchors of its bundle.
    ///
    /// This enables federation: we can verify certificates from any
    /// trust domain for which we have a bundle.
    pub roots_by_td: BTreeMap<TrustDomain, Arc<TrustAnchors>>,
}

/// The trust anchors of one bundle, with the constraints of each.
///
/// rustls trust anchors carry no validity period and no path length, so they
/// are kept here and applied at each handshake.
#[derive(Debug)]
pub(crate) struct TrustAnchors {
    store: Arc<RootCertStore>,
    /// The constraints of each anchor in `store.roots`, in the same order.
    constraints: Vec<AnchorConstraints>,
}

impl TrustAnchors {
    /// Returns every anchor.
    pub(crate) const fn all(&self) -> &Arc<RootCertStore> {
        &self.store
    }

    /// Returns every anchor with its constraints.
    pub(crate) fn anchors(&self) -> Anchors<'_> {
        Anchors {
            roots: &self.store.roots,
            constraints: &self.constraints,
        }
    }

    /// Returns `None` if every anchor is valid at `now`, so [`Self::anchors`]
    /// applies; otherwise the anchors that are, which may be none.
    pub(crate) fn valid_at(
        &self,
        trust_domain: &TrustDomain,
        now: UnixTime,
    ) -> Option<ValidAnchors> {
        if self
            .constraints
            .iter()
            .all(|constraints| constraints.valid_at(now))
        {
            return None;
        }
        let (roots, constraints): (Vec<_>, Vec<_>) = self
            .store
            .roots
            .iter()
            .zip(&self.constraints)
            .filter(|(_, constraints)| constraints.valid_at(now))
            .map(|(anchor, constraints)| (anchor.clone(), *constraints))
            .unzip();
        debug!(
            "trust domain {trust_domain}: {} of {} bundle authorities are outside their validity period at the handshake time",
            self.constraints.len().saturating_sub(roots.len()),
            self.constraints.len()
        );
        Some(ValidAnchors { roots, constraints })
    }

    /// Anchors that no handshake can use, for tests of verifier build failures.
    #[cfg(test)]
    #[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
    pub(crate) fn empty() -> Arc<Self> {
        Arc::new(Self {
            store: Arc::new(RootCertStore::empty()),
            constraints: Vec::new(),
        })
    }
}

/// The anchors of a bundle that are valid at a handshake time, when some are not.
#[derive(Debug)]
pub(crate) struct ValidAnchors {
    roots: Vec<TrustAnchor<'static>>,
    constraints: Vec<AnchorConstraints>,
}

impl ValidAnchors {
    /// Returns the anchors with their constraints.
    pub(crate) fn anchors(&self) -> Anchors<'_> {
        Anchors {
            roots: &self.roots,
            constraints: &self.constraints,
        }
    }
}

/// Trust anchors with their constraints, in the same order.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Anchors<'a> {
    roots: &'a [TrustAnchor<'static>],
    constraints: &'a [AnchorConstraints],
}

impl<'a> Anchors<'a> {
    /// Returns the anchors, to pass to webpki.
    pub(crate) const fn roots(self) -> &'a [TrustAnchor<'static>] {
        self.roots
    }

    /// Returns the constraints of `anchor`, which must be an element of
    /// [`Self::roots`] that webpki borrowed, or `None` if it is not one.
    pub(crate) fn constraints_of(self, anchor: &TrustAnchor<'_>) -> Option<AnchorConstraints> {
        let index = self
            .roots
            .iter()
            .position(|root| std::ptr::eq(root, anchor))?;
        self.constraints.get(index).copied()
    }
}

/// Log events recorded while building material, emitted later with [`Self::emit`].
///
/// The material watcher builds material while holding a lock that
/// `TlsStatus::current` takes, so a log subscriber that reads the status must not
/// run until the lock is released.
#[derive(Debug, Default)]
pub(crate) struct Diagnostics(Vec<(DiagnosticLevel, String)>);

#[derive(Debug)]
enum DiagnosticLevel {
    Debug,
    Warn,
}

impl Diagnostics {
    pub(crate) fn debug(&mut self, message: std::fmt::Arguments<'_>) {
        self.0.push((DiagnosticLevel::Debug, message.to_string()));
    }

    pub(crate) fn warn(&mut self, message: std::fmt::Arguments<'_>) {
        self.0.push((DiagnosticLevel::Warn, message.to_string()));
    }

    /// Logs the recorded events in order.
    pub(crate) fn emit(self) {
        for (level, message) in self.0 {
            match level {
                DiagnosticLevel::Debug => {
                    debug!("{message}");
                }
                DiagnosticLevel::Warn => {
                    warn!("{message}");
                }
            }
        }
    }
}

/// Builds the trust anchors of a trust domain's bundle from its DER-encoded
/// authorities.
///
/// An authority that may not anchor a path at any time (see
/// [`trust_anchor_constraints`]) or that rustls cannot parse is skipped and
/// recorded in `diagnostics` with the trust domain and the reason. Returns `None`
/// if no authority is left.
pub(crate) fn roots_from_certs(
    trust_domain: &TrustDomain,
    certs: &[CertificateDer<'static>],
    diagnostics: &mut Diagnostics,
) -> Option<Arc<TrustAnchors>> {
    let mut store = RootCertStore::empty();
    let mut constraints = Vec::with_capacity(certs.len());
    for (index, cert) in certs.iter().enumerate() {
        match trust_anchor_constraints(cert) {
            Err(reason) => {
                diagnostics.debug(format_args!(
                    "trust domain {trust_domain}: bundle authority {index} skipped: {reason}"
                ));
            }
            Ok(anchor_constraints) => {
                if store.add(cert.clone()).is_ok() {
                    constraints.push(anchor_constraints);
                } else {
                    diagnostics.debug(format_args!(
                        "trust domain {trust_domain}: bundle authority {index} skipped: rustls cannot use it as a trust anchor"
                    ));
                }
            }
        }
    }

    diagnostics.debug(format_args!(
        "trust domain {trust_domain}: loaded {} bundle authorities as trust anchors, skipped {}",
        constraints.len(),
        certs.len().saturating_sub(constraints.len())
    ));

    (!store.is_empty()).then(|| {
        Arc::new(TrustAnchors {
            store: Arc::new(store),
            constraints,
        })
    })
}

/// Build a rustls `CertifiedKey` from a cert chain and a PKCS#8 private key.
///
/// The key is loaded with `provider`. This verifies that the private key matches
/// the leaf certificate's SPKI (via `CertifiedKey::from_der`'s `keys_match`
/// check), so mismatched material fails here at build time instead of later,
/// opaquely, at handshake/signing time.
///
/// ## Errors
///
/// Returns [`Error::CertifiedKey`] if the provider cannot load the key, or the
/// key does not match the leaf certificate.
pub(crate) fn certified_key_from_chain_and_key(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key_pkcs8_der: &[u8],
    provider: &CryptoProvider,
) -> Result<Arc<rustls::sign::CertifiedKey>> {
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_pkcs8_der.to_vec()));

    let certified_key = rustls::sign::CertifiedKey::from_der(cert_chain, key_der, provider)
        .map_err(|e| Error::CertifiedKey(CertifiedKeyError::rustls(e)))?;

    Ok(Arc::new(certified_key))
}

/// Helper: build owned DER certificates from an iterator of DER bytes.
///
/// This prevents higher layers from passing around `Vec<Vec<u8>>`.
fn owned_certs_from_der_bytes<'a, I>(ders: I) -> Vec<CertificateDer<'static>>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    ders.into_iter()
        .map(|b| CertificateDer::from(b.to_vec()))
        .collect()
}

/// Helper: build an owned cert chain from an iterator of DER bytes.
///
/// Alias of [`certs_from_der_bytes`] kept for readability at call sites
/// that build a leaf-to-root chain rather than a root store.
pub(crate) fn cert_chain_from_der_bytes<'a, I>(ders: I) -> Vec<CertificateDer<'static>>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    owned_certs_from_der_bytes(ders)
}

/// Helper: build owned root certs from an iterator of DER bytes.
pub(crate) fn certs_from_der_bytes<'a, I>(ders: I) -> Vec<CertificateDer<'static>>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    owned_certs_from_der_bytes(ders)
}
