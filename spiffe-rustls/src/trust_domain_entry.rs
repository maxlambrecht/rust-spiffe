//! Trust-domain entries accepted by allow-lists.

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
    use spiffe::TrustDomain;

    #[expect(
        unnameable_types,
        reason = "sealed: callers can use TrustDomainEntry but cannot implement it"
    )]
    pub trait Sealed {
        /// Converts the entry, or explains why it names no trust domain.
        fn into_trust_domain(self) -> Result<TrustDomain, String>;
    }
}

/// Converts an allow-list entry to a trust domain, or explains why it is invalid.
pub(crate) fn parse_entry<E: TrustDomainEntry>(entry: E) -> Result<TrustDomain, String> {
    sealed::Sealed::into_trust_domain(entry)
}

fn parse_str(entry: &str) -> Result<TrustDomain, String> {
    if entry
        .split_once("://")
        .is_some_and(|(scheme, authority_and_path)| {
            scheme.eq_ignore_ascii_case(SPIFFE_SCHEME) && authority_and_path.contains('/')
        })
    {
        return Err("SPIFFE ID contains a path".into());
    }
    TrustDomain::new(entry).map_err(|e| e.to_string())
}

macro_rules! str_entry {
    ($($ty:ty),*) => {$(
        impl TrustDomainEntry for $ty {}
        impl sealed::Sealed for $ty {
            fn into_trust_domain(self) -> Result<TrustDomain, String> {
                parse_str(self.as_ref())
            }
        }
    )*};
}

str_entry!(&str, &&str, String, &String);

impl TrustDomainEntry for TrustDomain {}
impl sealed::Sealed for TrustDomain {
    fn into_trust_domain(self) -> Result<TrustDomain, String> {
        Ok(self)
    }
}

impl TrustDomainEntry for &TrustDomain {}
impl sealed::Sealed for &TrustDomain {
    fn into_trust_domain(self) -> Result<TrustDomain, String> {
        Ok(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_and_borrowed_entries_convert_alike() {
        let td = TrustDomain::new("example.org").unwrap();
        let name = String::from("example.org");
        let ids = ["spiffe://EXAMPLE.org"];
        assert_eq!(parse_entry("example.org"), Ok(td.clone()));
        for borrowed in &ids {
            assert_eq!(parse_entry(borrowed), Ok(td.clone()));
        }
        assert_eq!(parse_entry(name.clone()), Ok(td.clone()));
        assert_eq!(parse_entry(&name), Ok(td.clone()));
        assert_eq!(parse_entry(&td), Ok(td.clone()));
        assert_eq!(parse_entry(td.clone()), Ok(td));
    }

    #[test]
    fn spiffe_ids_with_a_path_are_rejected_in_every_form() {
        let owned = String::from("spiffe://example.org/workload");
        let names = ["SpIfFe://EXAMPLE.ORG/workload"];
        let borrowed = names.iter().map(parse_entry).next().unwrap();
        for error in [
            parse_entry("spiffe://example.org/"),
            borrowed,
            parse_entry(owned.clone()),
            parse_entry(&owned),
        ] {
            assert_eq!(error, Err("SPIFFE ID contains a path".into()));
        }
        parse_entry("not a td").unwrap_err();
    }
}
