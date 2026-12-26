//! Offline JWT-SVID header, audience, and temporal policy.

use super::{
    Header, JwtSvidError, JwtSvidJsonError, JwtVerificationError, JwtVerificationErrorKind,
};
use serde::{Deserialize, Deserializer};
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

/// Rejects a claims set that is not valid UTF-8 (RFC 7519 §7.2).
///
/// `serde_json` checks only the strings it returns, not those in a claim it skips.
pub(super) fn require_utf8(claims_json: &[u8]) -> Result<(), JwtSvidError> {
    match std::str::from_utf8(claims_json) {
        Ok(_) => Ok(()),
        Err(error) => {
            let (valid, _) = claims_json.split_at(error.valid_up_to());
            Err(JwtSvidError::InvalidJson(JwtSvidJsonError::syntax_after(
                valid,
            )))
        }
    }
}

pub(super) fn validate_audience(expected: &[&str], actual: &[String]) -> Result<(), JwtSvidError> {
    if actual
        .iter()
        .any(|value| expected.contains(&value.as_str()))
    {
        return Ok(());
    }
    Err(JwtSvidError::InvalidAudience {
        expected: expected.iter().map(|value| (*value).to_owned()).collect(),
        actual: actual.to_vec(),
    })
}

pub(super) fn validate_times(
    expiration: OffsetDateTime,
    not_before: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<(), JwtSvidError> {
    let failure = if now >= expiration {
        Some(JwtVerificationErrorKind::Expired)
    } else if not_before.is_some_and(|activation| now < activation) {
        Some(JwtVerificationErrorKind::NotYetValid)
    } else {
        None
    };
    match failure {
        Some(kind) => Err(JwtSvidError::InvalidToken(JwtVerificationError::from_kind(
            kind,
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
            let JwtSvidError::InvalidAudience {
                expected: reported_expected,
                actual: reported_actual,
            } = error
            else {
                panic!("expected InvalidAudience, got {error:?}");
            };
            assert_eq!(reported_expected, expected);
            assert_eq!(reported_actual, actual);
        }
    }
}
