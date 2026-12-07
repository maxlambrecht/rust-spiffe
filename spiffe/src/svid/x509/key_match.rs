//! Checks that an X.509-SVID private key belongs to the leaf certificate.
//!
//! The public key is read from the private key's own encoding, so no crypto
//! backend is needed: the RSA modulus and public exponent from `RSAPrivateKey`
//! (RFC 8017), and the EC point from `ECPrivateKey` (RFC 5915) or from the
//! PKCS#8 v2 `publicKey` field (RFC 5958), which must agree when the key holds
//! both. A key whose public key can't be read
//! this way, such as Ed25519 or an EC key without its public key, can't be
//! checked and is rejected.

use crate::cert::error::{CertificateError, Pkcs8DecodeError, PrivateKeyError, X509ParseError};
use crate::svid::x509::X509SvidError;
use pkcs8::der::asn1::{BitStringRef, OctetStringRef, UintRef};
use pkcs8::der::{Decode as _, Reader as _, SliceReader, TagMode, TagNumber};
use pkcs8::{KeyError, ObjectIdentifier, PrivateKeyInfoRef, SubjectPublicKeyInfoRef};

/// `rsaEncryption` (RFC 8017).
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// `id-ecPublicKey` (RFC 5480).
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// Checks that `private_key_der`, a PKCS#8 private key, belongs to the public
/// key in `spki_der`, the leaf certificate's `SubjectPublicKeyInfo`.
pub(super) fn ensure_private_key_matches(
    spki_der: &[u8],
    private_key_der: &[u8],
) -> Result<(), X509SvidError> {
    let key = PrivateKeyInfoRef::from_der(private_key_der).map_err(malformed_key)?;
    let spki =
        SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_unparsable| malformed_spki())?;

    if key.algorithm.oid != spki.algorithm.oid {
        return Err(X509SvidError::PrivateKeyMismatch);
    }
    let spki_key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(malformed_spki)?;

    let matches = match key.algorithm.oid {
        RSA_ENCRYPTION => {
            rsa_private_key_public_part(key.private_key)?
                == rsa_public_key(spki_key).ok_or_else(malformed_spki)?
        }
        EC_PUBLIC_KEY => {
            let ec_key = EcPrivateKey::decode(key.private_key)?;
            let key_curve = match (named_curve(key.algorithm.parameters), ec_key.curve) {
                (Some(outer), Some(inner)) if outer != inner => {
                    return Err(malformed_key(KeyError::Invalid));
                }
                (Some(curve), _) | (None, Some(curve)) => curve,
                (None, None) => return Err(X509SvidError::UnsupportedPrivateKey),
            };
            let spki_curve = named_curve(spki.algorithm.parameters)
                .ok_or(X509SvidError::UnsupportedPrivateKey)?;
            if key_curve != spki_curve {
                return Err(X509SvidError::PrivateKeyMismatch);
            }
            // The point may be in the ECPrivateKey, in the PKCS#8 v2 publicKey
            // field, or in both, where they must agree.
            let key_point = match (ec_key.public_key, key.public_key) {
                (Some(inner), Some(outer)) => {
                    let (inner, outer) = (ec_point(inner)?, ec_point(outer)?);
                    if !ec_points_equal(inner, outer) {
                        return Err(malformed_key(KeyError::Invalid));
                    }
                    inner
                }
                (Some(only), None) | (None, Some(only)) => ec_point(only)?,
                (None, None) => return Err(X509SvidError::UnsupportedPrivateKey),
            };
            ec_points_equal(key_point, spki_key)
        }
        _ => return Err(X509SvidError::UnsupportedPrivateKey),
    };

    if matches {
        Ok(())
    } else {
        Err(X509SvidError::PrivateKeyMismatch)
    }
}

/// An RSA public key as its modulus and public exponent, without leading zeros.
type RsaPublicKey<'a> = (&'a [u8], &'a [u8]);

/// Reads the modulus and public exponent from an `RSAPrivateKey` (RFC 8017, A.1.2).
fn rsa_private_key_public_part(
    private_key: &OctetStringRef,
) -> Result<RsaPublicKey<'_>, X509SvidError> {
    decode_all(private_key.as_bytes(), |reader| {
        reader.sequence(|seq| {
            let _version = seq.decode::<UintRef<'_>>()?;
            let modulus = seq.decode::<UintRef<'_>>()?;
            let public_exponent = seq.decode::<UintRef<'_>>()?;
            // The private fields don't take part in the comparison.
            seq.read_slice(seq.remaining_len())?;
            Ok((modulus.as_bytes(), public_exponent.as_bytes()))
        })
    })
    .map_err(malformed_key)
}

/// Reads an `RSAPublicKey` (RFC 8017, A.1.1).
fn rsa_public_key(spki_key: &[u8]) -> Option<RsaPublicKey<'_>> {
    decode_all(spki_key, |reader| {
        reader.sequence(|seq| {
            let modulus = seq.decode::<UintRef<'_>>()?;
            let public_exponent = seq.decode::<UintRef<'_>>()?;
            Ok((modulus.as_bytes(), public_exponent.as_bytes()))
        })
    })
    .ok()
}

/// The fields of an `ECPrivateKey` (RFC 5915, section 3) that identify its public key.
struct EcPrivateKey<'a> {
    curve: Option<ObjectIdentifier>,
    public_key: Option<BitStringRef<'a>>,
}

impl<'a> EcPrivateKey<'a> {
    fn decode(private_key: &'a OctetStringRef) -> Result<Self, X509SvidError> {
        decode_all(private_key.as_bytes(), |reader| {
            reader.sequence(|seq| {
                if seq.decode::<UintRef<'_>>()?.as_bytes() != [1] {
                    return Err(pkcs8::Error::KeyMalformed(KeyError::Invalid));
                }
                let _private_key = seq.decode::<&OctetStringRef>()?;
                let curve =
                    seq.context_specific::<ObjectIdentifier>(TagNumber(0), TagMode::Explicit)?;
                let public_key =
                    seq.context_specific::<BitStringRef<'_>>(TagNumber(1), TagMode::Explicit)?;
                Ok(Self { curve, public_key })
            })
        })
        .map_err(malformed_key)
    }
}

/// The SEC1 encoded point of an EC public key bit string.
fn ec_point(public_key: BitStringRef<'_>) -> Result<&[u8], X509SvidError> {
    public_key
        .as_bytes()
        .ok_or_else(|| malformed_key(KeyError::Invalid))
}

/// The `namedCurve` of EC algorithm parameters (RFC 5480, section 2.1.1).
fn named_curve(parameters: Option<pkcs8::der::AnyRef<'_>>) -> Option<ObjectIdentifier> {
    parameters?.decode_as::<ObjectIdentifier>().ok()
}

/// Compares two SEC1 encoded points (SEC 1, section 2.3.3) of the same curve.
///
/// An uncompressed point equals a compressed one with the same x-coordinate and
/// y-coordinate parity.
fn ec_points_equal(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    let (compressed, uncompressed) = match (a.first(), b.first()) {
        (Some(2 | 3), Some(4)) => (a, b),
        (Some(4), Some(2 | 3)) => (b, a),
        _ => return false,
    };
    let (Some((&prefix, x)), Some((_, coordinates))) =
        (compressed.split_first(), uncompressed.split_first())
    else {
        return false;
    };
    if x.is_empty() || coordinates.len() != x.len() * 2 {
        return false;
    }
    let (uncompressed_x, y) = coordinates.split_at(x.len());
    let y_is_odd = y.last().is_some_and(|byte| byte & 1 == 1);
    x == uncompressed_x && (prefix == 3) == y_is_odd
}

/// Decodes `bytes` with `f`, which must consume all of them.
fn decode_all<'a, T>(
    bytes: &'a [u8],
    f: impl FnOnce(&mut SliceReader<'a>) -> Result<T, pkcs8::Error>,
) -> Result<T, pkcs8::Error> {
    let mut reader = SliceReader::new(bytes)?;
    let value = f(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

fn malformed_key(error: impl Into<pkcs8::Error>) -> X509SvidError {
    X509SvidError::PrivateKey(PrivateKeyError::DecodePkcs8(Pkcs8DecodeError::new(
        error.into(),
    )))
}

const fn malformed_spki() -> X509SvidError {
    X509SvidError::Certificate(CertificateError::ParseX509Certificate(X509ParseError::new(
        x509_parser::error::X509Error::InvalidSPKI,
    )))
}

#[cfg(test)]
mod tests {
    use super::ec_points_equal;

    #[test]
    fn ec_points_compare_across_encodings() {
        let uncompressed_even = [4, 1, 2, 3, 4];
        let uncompressed_odd = [4, 1, 2, 3, 5];
        assert!(ec_points_equal(&uncompressed_even, &uncompressed_even));
        assert!(ec_points_equal(&uncompressed_even, &[2, 1, 2]));
        assert!(ec_points_equal(&[3, 1, 2], &uncompressed_odd));
        assert!(ec_points_equal(&[2, 1, 2], &[2, 1, 2]));

        assert!(!ec_points_equal(&uncompressed_even, &uncompressed_odd));
        assert!(!ec_points_equal(&uncompressed_even, &[3, 1, 2]));
        assert!(!ec_points_equal(&uncompressed_odd, &[2, 1, 2]));
        assert!(!ec_points_equal(&uncompressed_even, &[2, 1, 9]));
        assert!(!ec_points_equal(&uncompressed_even, &[2, 1]));
        assert!(!ec_points_equal(&[2, 1, 2], &[3, 1, 2]));
        assert!(!ec_points_equal(&[4], &[2]));
        assert!(!ec_points_equal(&[], &[2, 1, 2]));
    }
}
