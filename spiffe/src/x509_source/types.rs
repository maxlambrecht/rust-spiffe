use crate::workload_api::error::WorkloadApiError;
use crate::workload_api::WorkloadApiClient;
use crate::X509Svid;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Chooses which X.509 SVID an [`X509Source`](crate::X509Source) presents when the
/// Workload API delivers more than one.
///
/// A picker is a preference among the SVIDs the Workload API already authorized for this
/// workload. It is not an authorization control: the source can present an SVID before
/// the picker has been consulted about the current response, so don't use a picker to
/// keep an SVID from being presented.
///
/// The source calls the picker during the initial synchronization, for each accepted response,
/// and after a rejected response with an [empty certificate or
/// key](crate::X509Source#empty-values) removed an SVID. After the initial synchronization:
///
/// - The source publishes what the response changed before it calls the picker, so a slow
///   picker doesn't delay a removal.
/// - Until the picker returns, the current selection stays only if the source still holds an
///   equal SVID (same certificate chain, private key and hint). Otherwise nothing is selected,
///   and [`X509Source::svid`](crate::X509Source::svid) returns `NoSuitableSvid`.
/// - If the picker's selection differs from the current one, the source publishes a further
///   revision.
/// - If the source closes while the picker runs, the selection is discarded, and what was
///   published before stays.
/// - A withdrawn source doesn't call the picker. A response that reauthorizes it restores
///   trust and, until the picker returns, the selection made before the withdrawal, if the
///   response still contains it and no empty value removed it in the meantime.
///
/// Implementations must not panic, and must be deterministic for a given slice of SVIDs,
/// because the selection and its expiry are cached. Returning `None` or an out-of-range index
/// selects nothing: the source never falls back to another SVID, and still publishes valid
/// trust updates.
///
/// # Example
///
/// ```no_run
/// use spiffe::X509Svid;
/// use std::sync::Arc;
/// use spiffe::x509_source::SvidPicker;
///
/// #[derive(Debug)]
/// struct HintPicker {
///     hint: String,
/// }
///
/// impl SvidPicker for HintPicker {
///     fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
///         svids.iter()
///             .position(|svid| svid.hint() == Some(&self.hint))
///     }
/// }
/// ```
pub trait SvidPicker: Send + Sync + 'static {
    /// Returns the index in `svids` of the SVID to present, or `None` if none is suitable.
    fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize>;
}

/// A `'static` borrow of a picker picks what the picker picks. The supertrait bound
/// `'static` rules out shorter borrows.
impl<T: SvidPicker + ?Sized> SvidPicker for &'static T {
    fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
        (**self).pick_svid(svids)
    }
}

/// A boxed picker picks what the inner picker picks, so a `Box<dyn SvidPicker>` chosen
/// at runtime can be passed to [`X509SourceBuilder::picker`](crate::X509SourceBuilder::picker).
impl<T: SvidPicker + ?Sized> SvidPicker for Box<T> {
    fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
        (**self).pick_svid(svids)
    }
}

pub(super) type ClientFuture =
    Pin<Box<dyn Future<Output = Result<WorkloadApiClient, WorkloadApiError>> + Send + 'static>>;
pub(super) type ClientFactory = Arc<dyn Fn() -> ClientFuture + Send + Sync + 'static>;
