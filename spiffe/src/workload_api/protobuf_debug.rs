//! Redacted `Debug` for the generated Workload API messages that hold a secret.
//!
//! These messages skip the derived `Debug`, so their private key or token never reaches a
//! log, including through a containing response. Only the length of the key or token shows.

use super::pb::workload::{Jwtsvid, ValidateJwtsvidRequest, X509svid};
use std::fmt;

impl fmt::Debug for X509svid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Require an explicit diagnostic policy if generation adds fields.
        let Self {
            spiffe_id,
            x509_svid,
            x509_svid_key,
            bundle,
            hint,
        } = self;
        f.debug_struct("X509svid")
            .field("spiffe_id", spiffe_id)
            .field("x509_svid", x509_svid)
            .field(
                "x509_svid_key",
                &Redacted("PrivateKey", x509_svid_key.len()),
            )
            .field("bundle", bundle)
            .field("hint", hint)
            .finish()
    }
}

impl fmt::Debug for Jwtsvid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            spiffe_id,
            svid,
            hint,
        } = self;
        f.debug_struct("Jwtsvid")
            .field("spiffe_id", spiffe_id)
            .field("svid", &Redacted("Token", svid.len()))
            .field("hint", hint)
            .finish()
    }
}

impl fmt::Debug for ValidateJwtsvidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { audience, svid } = self;
        f.debug_struct("ValidateJwtsvidRequest")
            .field("audience", audience)
            .field("svid", &Redacted("Token", svid.len()))
            .finish()
    }
}

// Match the Broker API's length-only credential placeholders.
struct Redacted(&'static str, usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(self.0).field("len", &self.1).finish()
    }
}
