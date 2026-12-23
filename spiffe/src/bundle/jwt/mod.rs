//! JWT bundle types.

use crate::bundle::BundleSource;
use crate::spiffe_id::TrustDomain;
use crate::JsonError;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// A single JWT authority (public key material) stored as a JWK JSON object.
///
/// `Debug` shows the key ID and the length of the JWK JSON, not the JWK itself. Parsing
/// keeps every JWK member, so a misconfigured bundle can hold private (`d`, `p`, `q`,
/// `dp`, `dq`, `qi`, `oth`) or symmetric (`k`) key material.
#[derive(Clone, Eq, PartialEq)]
pub struct JwtAuthority {
    kid: Arc<str>,
    jwk_json: Arc<[u8]>,
}

impl fmt::Debug for JwtAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Require an explicit diagnostic policy if a field is added.
        let Self { kid, jwk_json } = self;
        f.debug_struct("JwtAuthority")
            .field("kid", kid)
            .field("jwk_json", &RedactedJwk(jwk_json.len()))
            .finish()
    }
}

// Matches the length-only placeholders of `PrivateKey` and the JWT `Token`.
struct RedactedJwk(usize);

impl fmt::Debug for RedactedJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwk").field("len", &self.0).finish()
    }
}

impl JwtAuthority {
    /// Returns the key ID (`kid`)
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// Returns the JWK JSON bytes representing this authority.
    pub fn jwk_json(&self) -> &[u8] {
        &self.jwk_json
    }

    #[cfg_attr(
        not(feature = "jwt-verify"),
        doc = crate::doc_links::docs_rs_link!("`crate::JwtSvid::parse_and_validate`", "struct.JwtSvid.html#method.parse_and_validate")
    )]
    /// Constructs a new [`JwtAuthority`] from a JSON Web Key (JWK) in JSON format.
    ///
    /// The JSON must be a **single JWK object**, not a JWK Set. Its `kid` identifies the authority
    /// when validating JWT signatures.
    ///
    /// Only the `kid` is read. The JWK is stored re-serialized, so [`Self::jwk_json`] may not
    /// return the input byte for byte. The key material is **not** checked until
    /// [`crate::JwtSvid::parse_and_validate`] verifies a token with it, so an authority that parses
    /// may still be unusable.
    ///
    /// # Errors
    ///
    /// Returns [`JwtBundleError`] if:
    /// - the JSON is invalid or cannot be deserialized,
    /// - the JWK does not contain a `kid` field, or the field is not a string.
    pub fn from_jwk_json(jwk_json: &[u8]) -> Result<Self, JwtBundleError> {
        let value: Value = serde_json::from_slice(jwk_json)
            .map_err(|source| JwtBundleError::Deserialize(JsonError::new(source)))?;

        let kid = value
            .get("kid")
            .and_then(|v| v.as_str())
            .ok_or(JwtBundleError::MissingKeyId)?;

        let jwk_json = serde_json::to_vec(&value)
            .map_err(|source| JwtBundleError::Deserialize(JsonError::new(source)))?;

        Ok(Self {
            kid: Arc::<str>::from(kid),
            jwk_json: Arc::<[u8]>::from(jwk_json),
        })
    }
}

#[cfg_attr(
    not(any(feature = "workload-api-x509", feature = "workload-api-jwt")),
    doc = crate::doc_links::docs_rs_link!("crate::WorkloadApiClient", "struct.WorkloadApiClient.html")
)]
/// The trusted JWT authorities (public keys) of a [`TrustDomain`].
///
/// They verify the signatures of [`crate::JwtSvid`] tokens.
/// Obtain bundles from the [Workload API][crate::WorkloadApiClient].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct JwtBundle {
    trust_domain: TrustDomain,
    jwt_authorities: HashMap<String, Arc<JwtAuthority>>,
}

/// A set of [`JwtBundle`]s, keyed by [`TrustDomain`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct JwtBundleSet {
    bundles: BTreeMap<TrustDomain, Arc<JwtBundle>>,
}

/// An error that can arise creating a new [`JwtBundle`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JwtBundleError {
    /// The JWK has no `kid`, or it is not a string.
    #[error("missing key ID")]
    MissingKeyId,
    /// The bytes are not the expected JSON.
    #[error("cannot deserialize json jwk set")]
    Deserialize(#[source] JsonError),
}

impl JwtBundle {
    /// Creates an empty `JwtBundle` for the given `TrustDomain`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle};
    ///
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain);
    /// assert!(bundle.find_jwt_authority("some-kid").is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(trust_domain: TrustDomain) -> Self {
        Self {
            trust_domain,
            jwt_authorities: HashMap::new(),
        }
    }

    /// Returns the [`TrustDomain`] associated to the bundle.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle};
    ///
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain.clone());
    /// assert_eq!(bundle.trust_domain(), &trust_domain);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    /// Parses the bundle of `trust_domain` from an RFC 7517 JWK Set.
    ///
    /// The set must hold only JWT-SVID signing keys, as the ones that the Workload API
    /// `FetchJWTBundles` RPC returns do. This method does not filter by `use`, which those keys may
    /// omit. To load a full SPIFFE bundle document, first keep only its keys with
    /// `use == "jwt-svid"`.
    ///
    /// # Errors
    ///
    /// Returns [`JwtBundleError`] if `jwks` is not a JSON object with a `keys` array, or if a key
    /// has no string `kid`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{JwtBundle, TrustDomain};
    ///
    /// let jwt_authorities = r#"{
    ///     "keys": [
    ///         {
    ///             "kty": "EC",
    ///             "kid": "C6vs25welZOx6WksNYfbMfiw9l96pMnD",
    ///             "crv": "P-256",
    ///             "x": "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
    ///             "y": "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM"
    ///         }
    ///     ]
    ///  }"#
    /// .as_bytes();
    /// let trust_domain = TrustDomain::new("example.org").unwrap();
    /// let jwt_bundle = JwtBundle::from_jwt_authorities(trust_domain, jwt_authorities).unwrap();
    ///
    /// assert!(
    ///     jwt_bundle
    ///         .find_jwt_authority("C6vs25welZOx6WksNYfbMfiw9l96pMnD")
    ///         .is_some()
    /// );
    /// ```
    pub fn from_jwt_authorities(
        trust_domain: TrustDomain,
        jwks: &[u8],
    ) -> Result<Self, JwtBundleError> {
        use serde::de::Error as _;

        let value: Value = serde_json::from_slice(jwks)
            .map_err(|source| JwtBundleError::Deserialize(JsonError::new(source)))?;

        let keys = value
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| serde_json::Error::custom("jwks must contain a 'keys' array"))
            .map_err(|source| JwtBundleError::Deserialize(JsonError::new(source)))?;

        let mut authorities: HashMap<String, Arc<JwtAuthority>> = HashMap::new();

        for key in keys {
            let jwk_json = serde_json::to_vec(key)
                .map_err(|source| JwtBundleError::Deserialize(JsonError::new(source)))?;
            let authority = JwtAuthority::from_jwk_json(&jwk_json)?;
            authorities.insert(authority.key_id().to_owned(), Arc::new(authority));
        }

        Ok(Self {
            trust_domain,
            jwt_authorities: authorities,
        })
    }

    /// Returns the [`JwtAuthority`] with the given key ID.
    ///
    /// A JWT-SVID names the authority that signed it in its `kid` header.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle};
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain);
    /// # let kid = "test-kid";
    /// if let Some(authority) = bundle.find_jwt_authority(kid) {
    ///     // Use authority to verify JWT signature
    ///     let _jwk_json = authority.jwk_json();
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn find_jwt_authority(&self, key_id: &str) -> Option<&Arc<JwtAuthority>> {
        self.jwt_authorities.get(key_id)
    }

    /// Adds a JWT authority to the bundle. It replaces an authority with the same key ID.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle};
    /// use spiffe::bundle::jwt::JwtAuthority;
    ///
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let mut bundle = JwtBundle::new(trust_domain);
    ///
    /// let jwk_json = br#"{"kty":"EC","kid":"test","crv":"P-256","x":"","y":""}"#;
    /// let authority = JwtAuthority::from_jwk_json(jwk_json)?;
    ///
    /// bundle.add_jwt_authority(authority);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn add_jwt_authority(&mut self, authority: JwtAuthority) {
        self.jwt_authorities
            .insert(authority.key_id().to_owned(), Arc::new(authority));
    }

    /// Parses a JWT authority with [`JwtAuthority::from_jwk_json`] and adds it to the bundle.
    ///
    /// # Errors
    ///
    /// Returns the [`JwtBundleError`] of [`JwtAuthority::from_jwk_json`].
    pub fn add_jwk_authority_json(&mut self, jwk_json: &[u8]) -> Result<(), JwtBundleError> {
        let authority = JwtAuthority::from_jwk_json(jwk_json)?;
        self.add_jwt_authority(authority);
        Ok(())
    }

    /// Returns an iterator over all JWT authorities in this bundle.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle};
    ///
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain);
    ///
    /// for authority in bundle.jwt_authorities() {
    ///     println!("Key ID: {}", authority.key_id());
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn jwt_authorities(&self) -> impl Iterator<Item = &Arc<JwtAuthority>> {
        self.jwt_authorities.values()
    }
}

impl JwtBundleSet {
    /// Creates an empty JWT bundle set.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle, JwtBundleSet};
    ///
    /// let mut set = JwtBundleSet::new();
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain.clone());
    /// set.add_bundle(bundle);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn new() -> Self {
        Self {
            bundles: BTreeMap::new(),
        }
    }

    /// Adds a new [`JwtBundle`] into the set. If a bundle already exists for the
    /// trust domain, the existing bundle is replaced.
    pub fn add_bundle(&mut self, bundle: JwtBundle) {
        let trust_domain = bundle.trust_domain().clone();
        self.bundles.insert(trust_domain, Arc::new(bundle));
    }

    /// Returns the bundle for a trust domain.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use spiffe::{TrustDomain, JwtBundle, JwtBundleSet};
    ///
    /// let mut set = JwtBundleSet::new();
    /// let trust_domain = TrustDomain::new("example.org")?;
    /// let bundle = JwtBundle::new(trust_domain.clone());
    /// set.add_bundle(bundle);
    ///
    /// let retrieved = set.get(&trust_domain);
    /// assert!(retrieved.is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn get(&self, trust_domain: &TrustDomain) -> Option<Arc<JwtBundle>> {
        self.bundles.get(trust_domain).cloned()
    }

    /// Returns a reference to the bundle for a trust domain.
    pub fn get_ref(&self, trust_domain: &TrustDomain) -> Option<&Arc<JwtBundle>> {
        self.bundles.get(trust_domain)
    }

    /// Returns an iterator over `(TrustDomain, JwtBundle)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (&TrustDomain, &Arc<JwtBundle>)> {
        self.bundles.iter()
    }

    /// Returns the number of bundles in the set.
    pub fn len(&self) -> usize {
        self.bundles.len()
    }

    /// Returns `true` if the set contains no bundles.
    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }
}

impl Default for JwtBundleSet {
    fn default() -> Self {
        Self::new()
    }
}

impl BundleSource for JwtBundleSet {
    type Item = JwtBundle;
    type Error = Infallible;

    fn bundle_for_trust_domain(
        &self,
        trust_domain: &TrustDomain,
    ) -> Result<Option<Arc<Self::Item>>, Self::Error> {
        Ok(self.get(trust_domain))
    }
}

impl Extend<JwtBundle> for JwtBundleSet {
    fn extend<T: IntoIterator<Item = JwtBundle>>(&mut self, iter: T) {
        for b in iter {
            self.add_bundle(b);
        }
    }
}

impl FromIterator<JwtBundle> for JwtBundleSet {
    fn from_iter<T: IntoIterator<Item = JwtBundle>>(iter: T) -> Self {
        let mut set = Self::new();
        set.extend(iter);
        set
    }
}

#[cfg(test)]
mod jwt_bundle_test {
    use super::*;

    fn td(s: &str) -> TrustDomain {
        TrustDomain::new(s).unwrap()
    }

    fn jwk_with_kid(kid: &str) -> JwtAuthority {
        let json = format!(
            r#"{{
                "kty": "oct",
                "kid": "{kid}",
                "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
            }}"#
        );
        JwtAuthority::from_jwk_json(json.as_bytes()).expect("valid JWK JSON")
    }

    #[test]
    fn test_new_bundle_is_empty_and_has_trust_domain() {
        let trust_domain = td("example.org");
        let bundle = JwtBundle::new(trust_domain.clone());

        assert_eq!(bundle.trust_domain(), &trust_domain);
        assert!(bundle.jwt_authorities.is_empty());
    }

    #[test]
    fn test_parse_workload_api_jwks_keeps_authority_without_use() {
        let bundle_bytes = r#"{
            "keys": [
                {
                    "kty": "EC",
                    "kid": "C6vs25welZOx6WksNYfbMfiw9l96pMnD",
                    "crv": "P-256",
                    "x": "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
                    "y": "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM"
                }
            ]
        }"#
        .as_bytes();

        let trust_domain = td("example.org");
        let jwt_bundle = JwtBundle::from_jwt_authorities(trust_domain, bundle_bytes).unwrap();

        let authority = jwt_bundle
            .find_jwt_authority("C6vs25welZOx6WksNYfbMfiw9l96pMnD")
            .expect("authority without 'use' must remain selectable");
        let jwk: Value = serde_json::from_slice(authority.jwk_json()).unwrap();
        assert!(jwk.get("use").is_none());
    }

    #[test]
    fn test_parse_bundle_from_json_multiple_authorities() {
        let bundle_bytes = r#"{
            "keys": [
                {
                    "kty": "EC",
                    "kid": "C6vs25welZOx6WksNYfbMfiw9l96pMnD",
                    "crv": "P-256",
                    "x": "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
                    "y": "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM"
                },
                {
                    "kty": "EC",
                    "kid": "gHTCunJbefYtnZnTctd84xeRWyMrEsWD",
                    "crv": "P-256",
                    "x": "7MGOl06DP9df2u8oHY6lqYFIoQWzCj9UYlp-MFeEYeY",
                    "y": "PSLLy5Pg0_kNGFFXq_eeq9kYcGDM3MPHJ6ncteNOr6w"
                }
            ]
        }"#
        .as_bytes();

        let trust_domain = td("example.org");
        let jwt_bundle = JwtBundle::from_jwt_authorities(trust_domain, bundle_bytes).unwrap();

        assert!(jwt_bundle
            .find_jwt_authority("C6vs25welZOx6WksNYfbMfiw9l96pMnD")
            .is_some());
        assert!(jwt_bundle
            .find_jwt_authority("gHTCunJbefYtnZnTctd84xeRWyMrEsWD")
            .is_some());
    }

    #[test]
    fn test_parse_jwks_with_empty_keys_array() {
        let bundle_bytes = br#"{"keys": []}"#;
        let trust_domain = td("domain.test");

        let jwt_bundle = JwtBundle::from_jwt_authorities(trust_domain, bundle_bytes)
            .expect("failed to parse JWKS with empty keys array");

        assert!(jwt_bundle.jwt_authorities.is_empty());
    }

    #[test]
    fn test_parse_bundle_missing_kid_returns_missing_key_id() {
        let bundle_bytes = r#"{
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
                    "y": "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM"
                }
            ]
        }"#
        .as_bytes();

        let trust_domain = td("example.org");
        let err = JwtBundle::from_jwt_authorities(trust_domain, bundle_bytes).unwrap_err();

        assert!(matches!(err, JwtBundleError::MissingKeyId));
    }

    #[test]
    fn test_parse_bundle_invalid_json_returns_deserialize() {
        // Deliberately malformed JSON (extra '{')
        let bundle_bytes = br#"{{ "keys": [] }"#;

        let trust_domain = td("example.org");
        let err = JwtBundle::from_jwt_authorities(trust_domain, bundle_bytes).unwrap_err();

        let JwtBundleError::Deserialize(error) = err else {
            panic!("invalid JSON should return a deserialize error");
        };

        let displayed = error.to_string();
        assert_ne!(displayed, "");
        if let Some(cause) = std::error::Error::source(&error) {
            assert_ne!(cause.to_string(), displayed);
        }
    }

    #[test]
    fn test_add_jwt_authority_success_and_find() {
        let trust_domain = td("example.org");
        let mut bundle = JwtBundle::new(trust_domain);

        bundle.add_jwt_authority(jwk_with_kid("kid-1"));

        assert!(bundle.find_jwt_authority("kid-1").is_some());
        assert!(bundle.find_jwt_authority("missing").is_none());
    }

    #[test]
    fn test_debug_hides_private_and_symmetric_jwk_parameters() {
        // A bundle should hold public keys only, but parsing keeps whatever the JWK holds.
        let ec_private = r#"{
            "kty": "EC",
            "kid": "ec-kid",
            "crv": "P-256",
            "x": "ngLYQnlfF6GsojUwqtcEE3WgTNG2RUlsGhK73RNEl5k",
            "y": "tKbiDSUSsQ3F1P7wteeHNXIcU-cx6CgSbroeQrQHTLM",
            "d": "ec-private-d-canary"
        }"#;
        let rsa_private = r#"{
            "kty": "RSA",
            "kid": "rsa-kid",
            "n": "rsa-public-n",
            "e": "AQAB",
            "d": "rsa-private-d-canary",
            "p": "rsa-private-p-canary",
            "q": "rsa-private-q-canary",
            "dp": "rsa-private-dp-canary",
            "dq": "rsa-private-dq-canary",
            "qi": "rsa-private-qi-canary",
            "oth": [{"r": "rsa-oth-r-canary", "d": "rsa-oth-d-canary", "t": "rsa-oth-t-canary"}]
        }"#;
        let symmetric = r#"{"kty": "oct", "kid": "oct-kid", "k": "oct-secret-k-canary"}"#;
        let jwks = format!(r#"{{"keys": [{ec_private}, {rsa_private}, {symmetric}]}}"#);

        let bundle = JwtBundle::from_jwt_authorities(td("example.org"), jwks.as_bytes()).unwrap();
        let set: JwtBundleSet = std::iter::once(bundle.clone()).collect();

        for (kid, jwk) in [
            ("ec-kid", ec_private),
            ("rsa-kid", rsa_private),
            ("oct-kid", symmetric),
        ] {
            let authority = JwtAuthority::from_jwk_json(jwk.as_bytes()).unwrap();
            let len = authority.jwk_json().len();
            assert_eq!(
                format!("{authority:?}"),
                format!(r#"JwtAuthority {{ kid: "{kid}", jwk_json: Jwk {{ len: {len} }} }}"#)
            );
            assert_eq!(bundle.find_jwt_authority(kid), Some(&Arc::new(authority)));
        }

        let formatted = [
            format!("{bundle:?}"),
            format!("{bundle:#?}"),
            format!("{set:?}"),
            format!("{set:#?}"),
        ];
        for output in &formatted {
            // The derived `Debug` printed the JWK as a list of byte values, which a text
            // search for the canaries would miss. Require one placeholder per authority.
            assert_eq!(output.matches("Jwk {").count(), 3, "{output}");
            assert!(!output.contains("canary"), "{output}");
            assert!(!output.contains("rsa-public-n"), "{output}");
            for kid in ["ec-kid", "rsa-kid", "oct-kid"] {
                assert!(output.contains(kid), "{output}");
            }
        }
    }

    #[test]
    fn test_authority_from_jwk_json_missing_kid() {
        // Build a JWK without kid via JSON parsing.
        let jwk_json = br#"{
        "kty": "oct",
        "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
    }"#;

        let err = JwtAuthority::from_jwk_json(jwk_json).unwrap_err();
        assert!(matches!(err, JwtBundleError::MissingKeyId));
    }

    #[test]
    fn test_set_new_default_len_is_empty() {
        let set = JwtBundleSet::new();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);

        let set2 = JwtBundleSet::default();
        assert!(set2.is_empty());
        assert_eq!(set2.len(), 0);
    }

    #[test]
    fn test_set_add_and_get() {
        let td1 = td("a.test");
        let td2 = td("b.test");

        let mut set = JwtBundleSet::new();
        set.add_bundle(JwtBundle::new(td1.clone()));
        set.add_bundle(JwtBundle::new(td2.clone()));

        assert_eq!(set.len(), 2);
        assert!(set.get(&td1).is_some());
        assert!(set.get(&td2).is_some());
        assert!(set.get(&td("missing.test")).is_none());

        // get_ref returns same bundle Arc contents
        let a1 = set.get(&td1).unwrap();
        let a2 = set.get_ref(&td1).unwrap();
        assert_eq!(a1, *a2);
    }

    #[test]
    fn test_set_add_replaces_existing_bundle_for_same_trust_domain() {
        let trust_domain = td("replace.test");

        let mut b1 = JwtBundle::new(trust_domain.clone());
        b1.add_jwt_authority(jwk_with_kid("kid-old"));

        let mut b2 = JwtBundle::new(trust_domain.clone());
        b2.add_jwt_authority(jwk_with_kid("kid-new"));

        let mut set = JwtBundleSet::new();
        set.add_bundle(b1);
        assert!(set
            .get(&trust_domain)
            .unwrap()
            .find_jwt_authority("kid-old")
            .is_some());

        set.add_bundle(b2); // replace
        let bundle = set.get(&trust_domain).unwrap();
        assert!(bundle.find_jwt_authority("kid-old").is_none());
        assert!(bundle.find_jwt_authority("kid-new").is_some());
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_set_iter_returns_all_entries() {
        let td1 = td("a.test");
        let td2 = td("b.test");

        let mut set = JwtBundleSet::new();
        set.add_bundle(JwtBundle::new(td1.clone()));
        set.add_bundle(JwtBundle::new(td2.clone()));

        let trust_domains: Vec<TrustDomain> = set.iter().map(|(td, _)| (*td).clone()).collect();
        assert_eq!(trust_domains.len(), 2);
        assert!(trust_domains.contains(&td1));
        assert!(trust_domains.contains(&td2));
    }

    #[test]
    fn test_bundle_source_impl_matches_get() {
        let td1 = td("a.test");
        let mut set = JwtBundleSet::new();
        set.add_bundle(JwtBundle::new(td1.clone()));

        let via_get = set.get(&td1);
        let via_trait = set.bundle_for_trust_domain(&td1).expect("infallible");

        assert_eq!(via_get, via_trait);
    }

    #[test]
    fn test_extend_and_from_iterator() {
        let td1 = td("a.test");
        let td2 = td("b.test");

        let b1 = JwtBundle::new(td1.clone());
        let b2 = JwtBundle::new(td2.clone());

        let mut set = JwtBundleSet::new();
        set.extend([b1.clone(), b2.clone()]);
        assert_eq!(set.len(), 2);
        assert!(set.get(&td1).is_some());
        assert!(set.get(&td2).is_some());

        let set2: JwtBundleSet = vec![b1, b2].into_iter().collect();
        assert_eq!(set2.len(), 2);
        assert!(set2.get(&td1).is_some());
        assert!(set2.get(&td2).is_some());
    }
}
