use super::builder::ResourceLimits;
use super::errors::{LimitKind, MetricsErrorKind, X509SourceError};
use super::metrics::MetricsRecorder;
use crate::workload_api::x509_context::X509Context;
use crate::x509_source::types::SvidPicker;
use crate::X509Svid;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn validate_limits(
    ctx: &X509Context,
    limits: ResourceLimits,
) -> Result<(), X509SourceError> {
    if let Some(max_svids) = limits.max_svids {
        let actual = ctx.svids().len();
        if actual > max_svids {
            return Err(X509SourceError::ResourceLimitExceeded {
                kind: LimitKind::MaxSvids,
                limit: max_svids,
                actual,
            });
        }
    }

    if let Some(max_bundles) = limits.max_bundles {
        let actual = ctx.bundle_set().len();
        if actual > max_bundles {
            return Err(X509SourceError::ResourceLimitExceeded {
                kind: LimitKind::MaxBundles,
                limit: max_bundles,
                actual,
            });
        }
    }

    if let Some(max_bundle_der_bytes) = limits.max_bundle_der_bytes {
        for (_, bundle) in ctx.bundle_set().iter() {
            // Definition: sum of DER bytes of all authority certificates in the bundle.
            let actual: usize = bundle
                .authorities()
                .iter()
                .map(|cert| cert.as_bytes().len())
                .sum();

            if actual > max_bundle_der_bytes {
                return Err(X509SourceError::ResourceLimitExceeded {
                    kind: LimitKind::MaxBundleDerBytes,
                    limit: max_bundle_der_bytes,
                    actual,
                });
            }
        }
    }

    Ok(())
}

/// Validates initial context resource limits and records the metric if a limit is exceeded.
///
/// # Arguments
///
/// * `ctx` - The X.509 context to validate
/// * `limits` - The resource limits to enforce
/// * `metrics` - Optional metrics recorder for recording limit violations
///
/// # Returns
///
/// Returns `Ok(())` if all limits are satisfied, or `Err(X509SourceError::ResourceLimitExceeded)`
/// if any limit is exceeded. When a limit is exceeded, the corresponding metric is recorded
/// (e.g., `LimitMaxSvids`, `LimitMaxBundles`, `LimitMaxBundleDerBytes`).
fn validate_limits_and_record_metric(
    ctx: &X509Context,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
) -> Result<(), X509SourceError> {
    if let Err(e) = validate_limits(ctx, limits) {
        if let X509SourceError::ResourceLimitExceeded { kind, .. } = &e {
            if let Some(m) = metrics {
                m.record_error(metric_kind_for_limit(*kind));
            }
        }
        return Err(e);
    }
    Ok(())
}

/// Maps a `LimitKind` to the corresponding `MetricsErrorKind` for limit violations.
///
/// This is the single authoritative mapping used throughout the codebase to ensure
/// consistent metric recording for limit violations.
pub(super) const fn metric_kind_for_limit(kind: LimitKind) -> MetricsErrorKind {
    match kind {
        LimitKind::MaxSvids => MetricsErrorKind::LimitMaxSvids,
        LimitKind::MaxBundles => MetricsErrorKind::LimitMaxBundles,
        LimitKind::MaxBundleDerBytes => MetricsErrorKind::LimitMaxBundleDerBytes,
    }
}

/// Selects an SVID from the context using the picker (if provided) or default selection.
///
/// This is the single authoritative function for SVID selection, ensuring consistent
/// logic across validation, health checks, and SVID retrieval.
///
/// Returns `Some(Arc<X509Svid>)` if a valid SVID can be selected, `None` otherwise.
pub(super) fn select_svid(
    ctx: &X509Context,
    picker: Option<&dyn SvidPicker>,
) -> Option<Arc<X509Svid>> {
    if let Some(p) = picker {
        // Picker must return a valid index that maps to an actual SVID.
        p.pick_svid(ctx.svids())
            .and_then(|idx| ctx.svids().get(idx))
            .cloned()
    } else {
        ctx.default_svid().cloned()
    }
}

/// Validates initial readiness: resource limits and a selectable unexpired identity.
///
/// Steady-state publication validates limits independently of selection and expiry,
/// so local identity usability cannot retain superseded trust bundles.
///
/// An expired selected SVID is logged with its SPIFFE ID and expiry, at WARN if `warn`,
/// else at DEBUG.
pub(super) fn validate_context(
    ctx: &X509Context,
    picker: Option<&dyn SvidPicker>,
    limits: ResourceLimits,
    metrics: Option<&dyn MetricsRecorder>,
    warn: bool,
) -> Result<Arc<X509Svid>, X509SourceError> {
    // Validate limits and record specific limit metrics if exceeded.
    validate_limits_and_record_metric(ctx, limits, metrics)?;

    // Ensure the context is usable for callers (picker or default can select).
    match select_svid(ctx, picker) {
        Some(svid) if selected_svid_is_not_expired(&svid) => Ok(svid),
        Some(svid) => {
            log_unusable_identity("initial", &svid, warn);
            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::NoSuitableSvid);
            }
            Err(X509SourceError::NoSuitableSvid)
        }
        None => {
            if let Some(m) = metrics {
                m.record_error(MetricsErrorKind::NoSuitableSvid);
            }
            Err(X509SourceError::NoSuitableSvid)
        }
    }
}

/// Logs that the selected SVID is expired per the local clock, at WARN or else DEBUG.
/// `stage` is `initial` or `updated`. Logs only the SPIFFE ID and expiry, never the
/// certificate or key.
pub(super) fn log_unusable_identity(stage: &str, svid: &X509Svid, warn: bool) {
    if warn {
        crate::prelude::warn!(
            "x509 source: {} identity (spiffe_id={}, expiry_unix={}) is unavailable \
             per local clock; check for clock skew if it should still be valid",
            stage,
            svid.spiffe_id(),
            svid.expiry_unix(),
        );
    } else {
        crate::prelude::debug!(
            "x509 source: {} identity (spiffe_id={}, expiry_unix={}) is unavailable \
             per local clock (repeated)",
            stage,
            svid.spiffe_id(),
            svid.expiry_unix(),
        );
    }
}

fn selected_svid_is_not_expired(svid: &X509Svid) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).ok())
        .ok()
        .flatten();

    now.is_some_and(|now| svid.expiry_unix() > now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::X509BundleSet;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct TestMetricsRecorder {
        counts: Mutex<HashMap<MetricsErrorKind, u64>>,
    }

    impl TestMetricsRecorder {
        fn new() -> Self {
            Self {
                counts: Mutex::new(HashMap::new()),
            }
        }

        fn count(&self, kind: MetricsErrorKind) -> u64 {
            *self.counts.lock().unwrap().get(&kind).unwrap_or(&0)
        }
    }

    impl MetricsRecorder for TestMetricsRecorder {
        fn record_update(&self) {}
        fn record_reconnect(&self) {}
        fn record_error(&self, kind: MetricsErrorKind) {
            *self.counts.lock().unwrap().entry(kind).or_insert(0) += 1;
        }
    }

    #[test]
    fn validate_context_rejects_expired_selected_svid_once() {
        let cert_bytes = include_bytes!("../../tests/testdata/svid/x509/expired-svid-chain.der");
        let key_bytes = include_bytes!("../../tests/testdata/svid/x509/expired-key.der");
        let svid = Arc::new(
            X509Svid::parse_from_der(cert_bytes, key_bytes)
                .expect("expired fixture should parse as an X509-SVID"),
        );
        let ctx = X509Context::new([svid], Arc::new(X509BundleSet::new()));
        let metrics = TestMetricsRecorder::new();

        let result = validate_context(&ctx, None, ResourceLimits::default(), Some(&metrics), true);

        assert!(matches!(result, Err(X509SourceError::NoSuitableSvid)));
        assert_eq!(metrics.count(MetricsErrorKind::NoSuitableSvid), 1);
    }
}
