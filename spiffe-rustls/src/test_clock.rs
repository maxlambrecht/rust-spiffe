//! A fixed clock for the unit tests that verify `spiffe_leaf.der` and related fixtures.

use rustls::pki_types::UnixTime;
use std::time::Duration;

/// 2026-10-01 00:00:00 UTC, when the certificates these tests verify are all valid.
/// `spiffe_leaf.der` expired on 2026-12-22, so they can't use the current time.
pub(crate) const fn fixture_time() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_790_812_800))
}

/// Runs rustls handshakes at [`fixture_time`].
#[derive(Debug)]
pub(crate) struct FixedTime;

impl rustls::time_provider::TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(fixture_time())
    }
}
