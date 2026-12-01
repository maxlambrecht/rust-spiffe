//! Trust-domain entries accepted by allow-lists.

use crate::error::TrustDomainEntryError;
use spiffe::{spiffe_id::SPIFFE_SCHEME, TrustDomain};

/// A value that names one trust domain in an allow-list.
///
/// Accepted by [`crate::authorizer::trust_domains`],
/// [`crate::authorizer::TrustDomainAllowList::new`] and
/// [`crate::TrustDomainPolicy::allow_list`].
///
/// Implemented for bare trust-domain names and pathless SPIFFE IDs as `&str`,
/// `&&str`, `String` and `&String`, and for [`TrustDomain`] and `&TrustDomain`.
/// A SPIFFE ID with a path, including a trailing slash, is rejected. To use a
/// trust domain taken from a workload SPIFFE ID on purpose, pass the result of
/// [`TrustDomain::new`].
///
/// This trait is sealed: convert other types to a [`TrustDomain`] first.
///
/// ```compile_fail,E0277
/// struct Custom;
/// impl spiffe_rustls::TrustDomainEntry for Custom {}
/// ```
pub trait TrustDomainEntry: sealed::Sealed {}

mod sealed {
    use crate::error::TrustDomainEntryError;
    use spiffe::TrustDomain;

    #[expect(
        unnameable_types,
        reason = "sealed: callers can use TrustDomainEntry but cannot implement it"
    )]
    pub trait Sealed {
        /// Converts the entry, or explains why it names no trust domain.
        fn into_trust_domain(self) -> Result<TrustDomain, TrustDomainEntryError>;
    }
}

/// Converts an allow-list entry to a trust domain, or explains why it is invalid.
pub(crate) fn parse_entry<E: TrustDomainEntry>(
    entry: E,
) -> Result<TrustDomain, TrustDomainEntryError> {
    sealed::Sealed::into_trust_domain(entry)
}

fn parse_str(entry: &str) -> Result<TrustDomain, TrustDomainEntryError> {
    if entry
        .split_once("://")
        .is_some_and(|(scheme, authority_and_path)| {
            scheme.eq_ignore_ascii_case(SPIFFE_SCHEME) && authority_and_path.contains('/')
        })
    {
        return Err(TrustDomainEntryError::spiffe_id_with_path());
    }
    TrustDomain::new(entry).map_err(TrustDomainEntryError::parse)
}

macro_rules! str_entry {
    ($($ty:ty),*) => {$(
        impl TrustDomainEntry for $ty {}
        impl sealed::Sealed for $ty {
            fn into_trust_domain(self) -> Result<TrustDomain, TrustDomainEntryError> {
                parse_str(self.as_ref())
            }
        }
    )*};
}

str_entry!(&str, &&str, String, &String);

impl TrustDomainEntry for TrustDomain {}
impl sealed::Sealed for TrustDomain {
    fn into_trust_domain(self) -> Result<TrustDomain, TrustDomainEntryError> {
        Ok(self)
    }
}

impl TrustDomainEntry for &TrustDomain {}
impl sealed::Sealed for &TrustDomain {
    fn into_trust_domain(self) -> Result<TrustDomain, TrustDomainEntryError> {
        Ok(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn owned_and_borrowed_entries_convert_alike() {
        let td = TrustDomain::new("example.org").unwrap();
        let name = String::from("example.org");
        let ids = ["spiffe://EXAMPLE.org"];
        assert_eq!(parse_entry("example.org").unwrap(), td);
        for borrowed in &ids {
            assert_eq!(parse_entry(borrowed).unwrap(), td);
        }
        assert_eq!(parse_entry(name.clone()).unwrap(), td);
        assert_eq!(parse_entry(&name).unwrap(), td);
        assert_eq!(parse_entry(&td).unwrap(), td);
        assert_eq!(parse_entry(td.clone()).unwrap(), td);
    }

    #[test]
    fn spiffe_ids_with_a_path_are_rejected_in_every_form() {
        let owned = String::from("spiffe://example.org/workload");
        let names = ["SpIfFe://EXAMPLE.ORG/workload"];
        let borrowed = names.iter().map(parse_entry).next().unwrap();
        for result in [
            parse_entry("spiffe://example.org/"),
            borrowed,
            parse_entry(owned.clone()),
            parse_entry(&owned),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.to_string(), "SPIFFE ID contains a path");
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn invalid_entries_keep_the_spiffe_id_error_as_source() {
        let expected = TrustDomain::new("not a td").unwrap_err();
        let error = parse_entry("not a td").unwrap_err();
        assert_eq!(
            error.to_string(),
            "not a trust domain name or pathless SPIFFE ID"
        );
        let source = error
            .source()
            .and_then(|source| source.downcast_ref::<spiffe::SpiffeIdError>())
            .expect("the SPIFFE ID parse error is the source");
        assert_eq!(source, &expected);
    }
}
