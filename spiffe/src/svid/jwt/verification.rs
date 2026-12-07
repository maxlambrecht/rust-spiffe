//! Offline JWT-SVID header, audience, and temporal policy.

use super::claims::{numeric_date, MAX_TIMESTAMP_NANOS};
use super::{Header, JwtSvidError, JwtSvidJsonError, JwtVerificationError};
use jsonwebtoken::errors::ErrorKind;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    typ: Option<String>,
}

fn present_string<'de, D: Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

pub(super) fn parse_header(json: &[u8]) -> Result<Header, JwtSvidError> {
    let header: VerificationHeader = super::from_json_object(json)
        .map_err(|source| JwtSvidError::InvalidJoseHeader(JwtSvidJsonError::new(&source)))?;
    Ok(Header {
        alg: header.alg,
        kid: header.kid,
        typ: header.typ,
    })
}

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

pub(super) fn validate_audience(expected: &[&str], actual: &[String]) -> Result<(), JwtSvidError> {
    if actual
        .iter()
        .any(|value| expected.contains(&value.as_str()))
    {
        return Ok(());
    }
    Err(JwtSvidError::InvalidAudience(
        expected.iter().map(|value| (*value).to_owned()).collect(),
        actual.to_vec(),
    ))
}

pub(super) fn validate_times(
    expiration: OffsetDateTime,
    not_before: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<(), JwtSvidError> {
    let failure = if now >= expiration {
        Some(ErrorKind::ExpiredSignature)
    } else if not_before.is_some_and(|activation| now < activation) {
        Some(ErrorKind::ImmatureSignature)
    } else {
        None
    };
    match failure {
        Some(kind) => Err(JwtSvidError::InvalidToken(JwtVerificationError::new(
            kind.into(),
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_local_audience_accepts_exact_match() {
        let actual = ["expected".to_owned()];
        validate_audience(&["expected"], &actual).unwrap();

        let actual = ["other".to_owned(), "expected".to_owned()];
        validate_audience(&["unused", "expected"], &actual).unwrap();
    }

    #[test]
    fn jwt_local_audience_rejects_without_exact_match() {
        let cases: [(&[&str], &str); 3] = [
            (&["expected"], "other"),
            (&["expected"], "Expected"),
            (&[], "expected"),
        ];
        for (expected, value) in cases {
            let actual = [value.to_owned()];
            let error = validate_audience(expected, &actual).unwrap_err();
            let JwtSvidError::InvalidAudience(reported_expected, reported_actual) = error else {
                panic!("expected InvalidAudience, got {error:?}");
            };
            assert_eq!(reported_expected, expected);
            assert_eq!(reported_actual, actual);
        }
    }
}
