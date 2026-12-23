//! Peer identity extraction from TLS connections.

use crate::error::{CertParseError, Error};
use rustls::client::ClientConnection;
use rustls::server::ServerConnection;
use spiffe::cert::error::CertificateError as CE;
use spiffe::SpiffeId;

/// The peer's SPIFFE ID, read from its leaf certificate after a TLS handshake.
///
/// Reading it verifies nothing: the ID is only as trustworthy as the verifier of the rustls
/// configuration. With one that is not from `spiffe-rustls`, it can be an ID that no
/// trust-domain bundle vouched for and no authorizer checked.
///
/// - The ID is present when the leaf has a single URI SAN that parses as a SPIFFE ID, which
///   the `spiffe-rustls` verifiers require.
/// - It is absent when there is no peer certificate, or the leaf carries no SPIFFE ID:
///   it has no SAN extension, or its SANs contain no SPIFFE URI.
/// - Otherwise, for example when the leaf cannot be parsed or has several URI SAN entries,
///   the acceptor or connector returns [`Error::CertParse`].
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    spiffe_id: Option<SpiffeId>,
}

impl PeerIdentity {
    /// Creates a `PeerIdentity` with the given SPIFFE ID, for example in a test.
    pub const fn new(spiffe_id: Option<SpiffeId>) -> Self {
        Self { spiffe_id }
    }

    /// Returns the peer's SPIFFE ID, if present.
    pub const fn spiffe_id(&self) -> Option<&SpiffeId> {
        self.spiffe_id.as_ref()
    }

    /// Returns the peer's SPIFFE ID, or an error if it is absent, to fail closed when a SPIFFE
    /// ID is required.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingSpiffeId`] when the peer has no SPIFFE ID.
    pub fn require_spiffe_id(&self) -> Result<&SpiffeId, Error> {
        self.spiffe_id.as_ref().ok_or(Error::MissingSpiffeId)
    }
}

/// Extracts the SPIFFE ID from a server connection's peer certificates.
pub(crate) fn extract_peer_identity_from_server(
    connection: &ServerConnection,
) -> Result<PeerIdentity, Error> {
    let peer_certs = connection.peer_certificates();
    extract_peer_identity_impl(peer_certs)
}

/// Extracts the SPIFFE ID from a client connection's peer certificates.
pub(crate) fn extract_peer_identity_from_client(
    connection: &ClientConnection,
) -> Result<PeerIdentity, Error> {
    let peer_certs = connection.peer_certificates();
    extract_peer_identity_impl(peer_certs)
}

/// Object identifier of the X.509 subject alternative name extension.
const SUBJECT_ALT_NAME_OID: &str = "2.5.29.17";

/// Applies the post-handshake extraction policy documented on [`PeerIdentity`].
fn extract_peer_identity_impl(
    peer_certs: Option<&[rustls::pki_types::CertificateDer<'_>]>,
) -> Result<PeerIdentity, Error> {
    let Some([leaf_cert, ..]) = peer_certs else {
        // For example with a server that requests no client certificate. The `spiffe-rustls`
        // mTLS verifiers require one.
        return Ok(PeerIdentity::new(None));
    };

    // Malformed leaves and several URI SANs stay errors. The `spiffe-rustls` verifiers
    // reject them, and leaves without a SPIFFE ID, before the handshake ends.
    match spiffe::cert::spiffe_id_from_der(leaf_cert.as_ref()) {
        Ok(spiffe_id) => Ok(PeerIdentity::new(Some(spiffe_id))),
        Err(CE::MissingSpiffeId) => Ok(PeerIdentity::new(None)),
        Err(CE::MissingX509Extension(extension)) if extension.as_str() == SUBJECT_ALT_NAME_OID => {
            Ok(PeerIdentity::new(None))
        }
        Err(e) => Err(Error::CertParse(CertParseError::new(e))),
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_peer_identity_impl, PeerIdentity};
    use rustls::pki_types::CertificateDer;

    #[test]
    fn test_peer_identity_none_when_no_certs() {
        let identity = extract_peer_identity_impl(None).unwrap();
        assert!(identity.spiffe_id().is_none());
    }

    #[test]
    fn test_peer_identity_none_when_empty_certs() {
        let empty: &[CertificateDer<'_>] = &[];
        let identity = extract_peer_identity_impl(Some(empty)).unwrap();
        assert!(identity.spiffe_id().is_none());
    }

    #[test]
    fn test_peer_identity_uri_san_outcomes() {
        let [spiffe_uri, non_spiffe_uri, multiple_uri, no_san] = [
            CertificateDer::from(include_bytes!("../tests/fixtures/spiffe-uri.der").as_slice()),
            CertificateDer::from(include_bytes!("../tests/fixtures/non-spiffe-uri.der").as_slice()),
            CertificateDer::from(include_bytes!("../tests/fixtures/multiple-uri.der").as_slice()),
            CertificateDer::from(include_bytes!("../tests/fixtures/no-san.der").as_slice()),
        ];
        let expected = spiffe::SpiffeId::new("spiffe://example.org/workload").unwrap();
        assert_eq!(
            extract_peer_identity_impl(Some(std::slice::from_ref(&spiffe_uri)))
                .unwrap()
                .spiffe_id(),
            Some(&expected)
        );
        for cert in [&non_spiffe_uri, &no_san] {
            assert!(extract_peer_identity_impl(Some(std::slice::from_ref(cert)))
                .unwrap()
                .spiffe_id()
                .is_none());
        }
        let error =
            extract_peer_identity_impl(Some(std::slice::from_ref(&multiple_uri))).unwrap_err();
        let crate::Error::CertParse(payload) = &error else {
            panic!("expected Error::CertParse, got {error:?}");
        };
        let source = std::error::Error::source(payload)
            .and_then(|source| source.downcast_ref::<spiffe::cert::error::CertificateError>());
        assert!(
            matches!(
                source,
                Some(spiffe::cert::error::CertificateError::MultipleUriSanEntries)
            ),
            "got {source:?}"
        );
        assert_eq!(
            error.to_string(),
            "failed parsing peer certificate: cannot read the SPIFFE ID: certificate contains \
             multiple URI SAN entries"
        );
        assert!(std::error::Error::source(&error).is_none());
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x01, 0x01, 0x00]);
        assert!(matches!(
            extract_peer_identity_impl(Some(std::slice::from_ref(&garbage))),
            Err(crate::Error::CertParse(_))
        ));
    }

    #[test]
    fn test_peer_identity_creation() {
        let identity = PeerIdentity::new(None);
        assert!(identity.spiffe_id().is_none());

        let spiffe_id = spiffe::SpiffeId::try_from("spiffe://example.org/test").unwrap();
        let identity = PeerIdentity::new(Some(spiffe_id.clone()));
        assert_eq!(identity.spiffe_id(), Some(&spiffe_id));
    }

    #[test]
    fn test_require_spiffe_id_ok_when_present() {
        let spiffe_id = spiffe::SpiffeId::try_from("spiffe://example.org/test").unwrap();
        let identity = PeerIdentity::new(Some(spiffe_id.clone()));
        assert_eq!(identity.require_spiffe_id().unwrap(), &spiffe_id);
    }

    #[test]
    fn test_require_spiffe_id_err_when_absent() {
        let identity = PeerIdentity::new(None);
        assert!(matches!(
            identity.require_spiffe_id(),
            Err(crate::error::Error::MissingSpiffeId)
        ));
    }
}
