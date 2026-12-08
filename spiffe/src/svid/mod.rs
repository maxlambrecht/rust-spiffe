//! X.509-SVID and JWT-SVID types.

use std::error::Error;
use std::sync::Arc;

#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "x509")]
pub mod x509;

/// Represents a source of SVIDs.
///
/// This trait returns an `Arc` to avoid forcing either:
/// - cloning large SVID structs, or
/// - exposing borrowing lifetimes in the public API.
///
/// Implementations are free to internally cache and rotate SVIDs.
pub trait SvidSource {
    /// The type of the SVIDs provided by the source.
    type Item: Send + Sync + 'static;

    /// The error type returned by the source.
    type Error: Error + Send + Sync + 'static;

    /// Returns the current SVID.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the SVID cannot be retrieved.
    fn svid(&self) -> Result<Arc<Self::Item>, Self::Error>;
}

impl<T: SvidSource + ?Sized> SvidSource for &T {
    type Item = T::Item;
    type Error = T::Error;

    fn svid(&self) -> Result<Arc<Self::Item>, Self::Error> {
        (**self).svid()
    }
}

impl<T: SvidSource + ?Sized> SvidSource for Box<T> {
    type Item = T::Item;
    type Error = T::Error;

    fn svid(&self) -> Result<Arc<Self::Item>, Self::Error> {
        (**self).svid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    struct Fixed(Arc<u8>);

    impl SvidSource for Fixed {
        type Item = u8;
        type Error = Infallible;

        fn svid(&self) -> Result<Arc<u8>, Infallible> {
            Ok(Arc::clone(&self.0))
        }
    }

    fn current<S: SvidSource>(source: S) -> Result<Arc<S::Item>, S::Error> {
        source.svid()
    }

    // `&T`, `Box<T>` and `Box<dyn SvidSource>` can be passed where a source is taken by
    // value, and return what the inner source returns.
    #[test]
    fn borrowed_and_boxed_sources_forward_to_the_inner_source() {
        let source = Fixed(Arc::new(7));
        let boxed: Box<dyn SvidSource<Item = u8, Error = Infallible>> =
            Box::new(Fixed(Arc::new(8)));

        assert_eq!(*current(&source).unwrap(), 7);
        assert_eq!(*current(&boxed).unwrap(), 8);
        assert_eq!(*current(boxed).unwrap(), 8);
        assert_eq!(*current(Box::new(source)).unwrap(), 7);
    }
}
