//! JWT-SVID temporal policy shared by offline verification and the Workload API
//! client's `validate_jwt_token`: one clock observation at nanosecond precision,
//! no leeway, and fail-closed parsing of a present `nbf`.

use super::claims::{numeric_date, MAX_TIMESTAMP_NANOS};
use super::JwtSvidError;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

#[derive(Deserialize)]
struct NotBeforeClaim<'a> {
    // Default applies only to omission. A present null is retained for rejection.
    #[serde(default, borrow, deserialize_with = "present_raw_value")]
    nbf: Option<&'a RawValue>,
}

fn present_raw_value<'de, D: Deserializer<'de>>(de: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(de).map(Some)
}

pub(super) fn parse_not_before(json: &[u8]) -> Result<Option<OffsetDateTime>, JwtSvidError> {
    let claim: NotBeforeClaim<'_> =
        serde_json::from_slice(json).map_err(|_json_error| JwtSvidError::InvalidNotBefore)?;
    claim
        .nbf
        .map(|raw| numeric_date(raw.get()).ok_or(JwtSvidError::InvalidNotBefore))
        .transpose()
}

/// Converts one observation of the clock. A pre-epoch or out-of-range clock
/// fails closed.
pub(super) fn clock_timestamp(now: SystemTime) -> Result<OffsetDateTime, JwtSvidError> {
    let elapsed = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_time_error| JwtSvidError::InvalidVerificationTime)?;
    let nanos = i128::try_from(elapsed.as_nanos())
        .map_err(|_time_error| JwtSvidError::InvalidVerificationTime)?;
    if nanos > MAX_TIMESTAMP_NANOS {
        return Err(JwtSvidError::InvalidVerificationTime);
    }
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_time_error| JwtSvidError::InvalidVerificationTime)
}
