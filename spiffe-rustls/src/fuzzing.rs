//! Entry points for the fuzz targets in `spiffe-rustls/fuzz/`.
//!
//! Compiled only with `--cfg fuzzing`, which `cargo fuzz` sets, so nothing here
//! is part of the public API.

use crate::material::{roots_from_certs, Diagnostics, MaterialSnapshot};
use crate::verifier::MaterialProvider;
use crate::{authorizer, SpiffeClientCertVerifier, SpiffeServerCertVerifier, TrustDomainPolicy};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use spiffe::TrustDomain;
use std::collections::BTreeMap;
use std::sync::Arc;

/// One material snapshot that never changes.
struct StaticMaterial(Arc<MaterialSnapshot>);

impl MaterialProvider for StaticMaterial {
    fn current_material(&self) -> crate::Result<Arc<MaterialSnapshot>> {
        Ok(Arc::clone(&self.0))
    }
}

/// Builds a server and a client verifier over fixed material.
///
/// Each bundle's authorities become trust anchors as the material watcher
/// makes them, so a bundle with no usable authority leaves its trust domain
/// out. The verifiers accept any SPIFFE ID from a trust domain in `bundles`
/// (`authorizer::any`, `TrustDomainPolicy::any_in_bundle_set`).
/// `certified_key` only fills the snapshot; verification never reads it.
pub fn verifiers(
    crypto: Arc<CryptoProvider>,
    certified_key: Arc<CertifiedKey>,
    local_trust_domain: TrustDomain,
    bundles: &[(TrustDomain, Vec<CertificateDer<'static>>)],
) -> (SpiffeServerCertVerifier, SpiffeClientCertVerifier) {
    let roots_by_td: BTreeMap<_, _> = bundles
        .iter()
        .filter_map(|(trust_domain, authorities)| {
            roots_from_certs(trust_domain, authorities, &mut Diagnostics::default())
                .map(|roots| (trust_domain.clone(), roots))
        })
        .collect();
    let material: Arc<dyn MaterialProvider> =
        Arc::new(StaticMaterial(Arc::new(MaterialSnapshot {
            generation: 0,
            certified_key,
            local_trust_domain,
            roots_by_td,
        })));
    let policy = TrustDomainPolicy::any_in_bundle_set();
    (
        SpiffeServerCertVerifier::new(
            Arc::clone(&material),
            Arc::clone(&crypto),
            Arc::new(authorizer::any()),
            policy.clone(),
        ),
        SpiffeClientCertVerifier::new(material, crypto, Arc::new(authorizer::any()), policy),
    )
}
