//! The retained JWT-SVID claim set.
//!
//! The required-claims parser decides whether a token is accepted. This module
//! reads the same decoded payload a second time and never rejects. A claim that
//! cannot be read reliably is recorded as such, and its accessor reports an error.

use std::cell::Cell;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Number, Value};
use thiserror::Error;
use time::OffsetDateTime;

// Fixed independently of downstream time/large-dates feature unification.
const MIN_TIMESTAMP_NANOS: i128 = -377_705_116_800_000_000_000;
pub(super) const MAX_TIMESTAMP_NANOS: i128 = 253_402_300_799_999_999_999;

/// An error reading a claim from a JWT-SVID claim set.
///
/// A claim that is present but cannot be read reliably returns this error rather
/// than `None`. Callers that depend on the claim should reject the token. The
/// error names the claim but never includes its value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JwtClaimError {
    /// The claim name appears more than once in the claim set.
    #[error("JWT claim '{0}' appears more than once")]
    Duplicate(String),

    /// The claim's value contains an object, at any depth, with a repeated member
    /// name. The value is not read, since picking one of the members would hide
    /// the other. The error names only the top-level claim.
    #[error("JWT claim '{0}' contains an object with a repeated member name")]
    DuplicateMember(String),

    /// The claim value cannot be held by [`serde_json::Value`]: a number outside
    /// the `f64` range, a lone UTF-16 surrogate escape, or nesting deeper than
    /// 128 levels.
    #[error("JWT claim '{0}' cannot be represented as a JSON value")]
    Unrepresentable(String),

    /// A registered claim has the wrong JSON type for RFC 7519 (including
    /// `null`), or a `NumericDate` outside the supported range or precision.
    #[error("JWT claim '{0}' has an invalid type or value")]
    InvalidValue(String),

    /// The claim set is not a JSON object of valid UTF-8, so no claim can be read
    /// by name. The required `sub`, `aud` and `exp` claims are still available.
    #[error("JWT claim set cannot be read as a JSON object")]
    UnreadableClaimSet,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum ClaimSet {
    Retained(RetainedClaims),
    Unreadable,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct RetainedClaims {
    claims: BTreeMap<String, ClaimEntry>,
    // Converted from the original JSON text, so they match the offline `nbf` check exactly.
    nbf: Option<OffsetDateTime>,
    iat: Option<OffsetDateTime>,
}

#[derive(Clone, PartialEq, Eq)]
enum ClaimEntry {
    Value(Value),
    Duplicate,
    DuplicateMember,
    Unrepresentable,
}

// Claim values may carry data the caller did not expect to log; show names only.
impl fmt::Debug for ClaimSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retained(retained) => f
                .debug_tuple("Retained")
                .field(&retained.claims.keys().collect::<Vec<_>>())
                .finish(),
            Self::Unreadable => f.write_str("Unreadable"),
        }
    }
}

impl ClaimSet {
    /// Reads every claim of an already accepted payload. Never fails: problems are
    /// recorded per claim, or for the whole set when it cannot be split into claims.
    pub(super) fn from_json(json: &[u8]) -> Self {
        // `RawValue` skips a value with the same leniency as the required-claims
        // parser, so one unusual claim cannot hide the others.
        let Ok(RawClaims(raw_claims)) = serde_json::from_slice::<RawClaims<'_>>(json) else {
            return Self::Unreadable;
        };
        let mut retained = RetainedClaims {
            claims: BTreeMap::new(),
            nbf: None,
            iat: None,
        };
        for (name, raw) in raw_claims {
            match retained.claims.entry(name) {
                Entry::Occupied(mut entry) => {
                    entry.insert(ClaimEntry::Duplicate);
                }
                Entry::Vacant(entry) => {
                    match entry.key().as_str() {
                        "nbf" => retained.nbf = numeric_date(raw.get()),
                        "iat" => retained.iat = numeric_date(raw.get()),
                        _ => {}
                    }
                    entry.insert(claim_value(raw.get()));
                }
            }
        }
        Self::Retained(retained)
    }

    const fn retained(&self) -> Result<&RetainedClaims, JwtClaimError> {
        match self {
            Self::Retained(retained) => Ok(retained),
            Self::Unreadable => Err(JwtClaimError::UnreadableClaimSet),
        }
    }

    pub(super) fn get(&self, name: &str) -> Result<Option<&Value>, JwtClaimError> {
        match self.retained()?.claims.get(name) {
            None => Ok(None),
            Some(ClaimEntry::Value(value)) => Ok(Some(value)),
            Some(ClaimEntry::Duplicate) => Err(JwtClaimError::Duplicate(name.to_owned())),
            Some(ClaimEntry::DuplicateMember) => {
                Err(JwtClaimError::DuplicateMember(name.to_owned()))
            }
            Some(ClaimEntry::Unrepresentable) => {
                Err(JwtClaimError::Unrepresentable(name.to_owned()))
            }
        }
    }

    pub(super) fn string(&self, name: &str) -> Result<Option<&str>, JwtClaimError> {
        self.get(name)?
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| JwtClaimError::InvalidValue(name.to_owned()))
            })
            .transpose()
    }

    pub(super) fn not_before(&self) -> Result<Option<SystemTime>, JwtClaimError> {
        self.numeric_date("nbf", |retained| retained.nbf)
    }

    pub(super) fn issued_at(&self) -> Result<Option<SystemTime>, JwtClaimError> {
        self.numeric_date("iat", |retained| retained.iat)
    }

    fn numeric_date(
        &self,
        name: &str,
        date: impl FnOnce(&RetainedClaims) -> Option<OffsetDateTime>,
    ) -> Result<Option<SystemTime>, JwtClaimError> {
        if self.get(name)?.is_none() {
            return Ok(None);
        }
        self.retained()
            .map(date)?
            .and_then(system_time)
            .map(Some)
            .ok_or_else(|| JwtClaimError::InvalidValue(name.to_owned()))
    }
}

// The claim set split into one raw JSON value per claim, in payload order.
struct RawClaims<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for RawClaims<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawClaimsVisitor;

        impl<'de> Visitor<'de> for RawClaimsVisitor {
            type Value = RawClaims<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut claims = Vec::new();
                while let Some(claim) = map.next_entry()? {
                    claims.push(claim);
                }
                Ok(RawClaims(claims))
            }
        }

        deserializer.deserialize_map(RawClaimsVisitor)
    }
}

/// Converts an instant to `SystemTime`, or `None` if the platform's `SystemTime`
/// cannot represent it (on Windows, anything before 1601).
pub(super) fn system_time(instant: OffsetDateTime) -> Option<SystemTime> {
    const NANOS_PER_SEC: u128 = 1_000_000_000;
    let nanos = instant.unix_timestamp_nanos();
    let magnitude = nanos.unsigned_abs();
    let secs = u64::try_from(magnitude / NANOS_PER_SEC).ok()?;
    let subsec = u32::try_from(magnitude % NANOS_PER_SEC).ok()?;
    let offset = Duration::new(secs, subsec);
    if nanos < 0 {
        UNIX_EPOCH.checked_sub(offset)
    } else {
        UNIX_EPOCH.checked_add(offset)
    }
}

// Convert the original JSON decimal to exact nanoseconds, without f64 rounding.
// Only numbers exactly representable at nanosecond precision in years
// -9999..=9999 are supported. `text` is one JSON value already checked by the
// JSON parser; anything other than a number returns `None`.
pub(super) fn numeric_date(text: &str) -> Option<OffsetDateTime> {
    let (negative, unsigned) = text.strip_prefix('-').map_or((false, text), |s| (true, s));
    if !unsigned.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>().ok()?),
        None => (unsigned, 0),
    };
    let fractional_digits = mantissa
        .split_once('.')
        .map_or(0, |(_, fraction)| fraction.len());
    let Some(last_nonzero) = mantissa
        .bytes()
        .rposition(|b| b.is_ascii_digit() && b != b'0')
    else {
        return OffsetDateTime::from_unix_timestamp_nanos(0).ok();
    };
    let significant = mantissa.get(..=last_nonzero)?;
    let trailing_zeros = mantissa
        .get(last_nonzero + 1..)?
        .bytes()
        .filter(u8::is_ascii_digit)
        .count();
    let mut coefficient = 0i128;
    for digit in significant.bytes().filter(|b| *b != b'.') {
        coefficient = coefficient
            .checked_mul(10)?
            .checked_add(i128::from(digit - b'0'))?;
    }
    let power = 9i32
        .checked_add(exponent)?
        .checked_sub(i32::try_from(fractional_digits).ok()?)?
        .checked_add(i32::try_from(trailing_zeros).ok()?)?;
    // Trailing zeros have been removed, so a negative power loses precision.
    let nanos = coefficient.checked_mul(10i128.checked_pow(u32::try_from(power).ok()?)?)?;
    let nanos = if negative {
        nanos.checked_neg()?
    } else {
        nanos
    };
    if !(MIN_TIMESTAMP_NANOS..=MAX_TIMESTAMP_NANOS).contains(&nanos) {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

/// Builds a claim's value as `serde_json::from_str` would, except that an object
/// with a repeated member name, at any depth, is reported instead of resolved.
/// `serde_json::Value` keeps the last member, which would hide the others.
fn claim_value(text: &str) -> ClaimEntry {
    let duplicate = Cell::new(false);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = StrictValue {
        duplicate: &duplicate,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    match value {
        Ok(value) => ClaimEntry::Value(value),
        Err(_) if duplicate.get() => ClaimEntry::DuplicateMember,
        Err(_) => ClaimEntry::Unrepresentable,
    }
}

/// Deserializes a JSON value like `serde_json::Value`, failing on a repeated
/// object member name and recording that in `duplicate`.
#[derive(Clone, Copy)]
struct StrictValue<'a> {
    duplicate: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for StrictValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    // As `serde_json::Value`: a value `Number` cannot hold becomes `null`.
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                self.duplicate.set(true);
                return Err(serde::de::Error::custom("repeated object member name"));
            }
            let value = map.next_value_seed(self)?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_value_matches_serde_json_without_repeated_members() {
        for text in [
            "null",
            "true",
            "0",
            "-1",
            "18446744073709551615",
            "-9223372036854775808",
            "1.5",
            "1e300",
            "-0.0",
            r#""plain""#,
            r#""esc\u00e9\n\"q\"""#,
            "[]",
            "{}",
            r#"[1,"a",{"k":[null,{"k":true}]}]"#,
            r#"{"a":{"x":1},"b":{"x":2},"c":[{"x":3},{"x":4}]}"#,
        ] {
            let expected: Value = serde_json::from_str(text).unwrap();
            assert!(
                claim_value(text) == ClaimEntry::Value(expected),
                "differs for {text}"
            );
        }
    }

    #[test]
    fn claim_value_reports_a_repeated_member_at_any_depth() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"{"x":{"a":1,"a":2}}"#,
            r#"[{"a":1},{"b":1,"b":2}]"#,
            r#"{"x":[[{"a":{"b":1,"b":1}}]]}"#,
        ] {
            assert!(
                claim_value(text) == ClaimEntry::DuplicateMember,
                "not reported for {text}"
            );
        }
    }
}
