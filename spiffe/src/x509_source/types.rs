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
/// When an accepted response changes the source's material, the source publishes that
/// material before it calls the picker. Until the picker returns, the current selection
/// stays selected only if the response contains an equal SVID (same certificate chain,
/// private key and hint); otherwise nothing is selected and
/// [`X509Source::svid`](crate::X509Source::svid) returns `NoSuitableSvid`. The source
/// publishes a further revision only if the picker selects a different SVID. A rejected
/// response with an empty certificate or key works the same way: the source publishes
/// the drop, keeping the selection only if it wasn't dropped, then calls the picker on
/// the SVIDs left. If the source closes while the picker runs, its selection is discarded.
///
/// A withdrawn source doesn't call the picker. A response that reauthorizes it restores
/// trust and, until the picker returns, the selection made before the withdrawal, if the
/// response still contains it and no empty value removed it in the meantime. The picker
/// then runs as above.
///
/// Implementations must not panic. Implementations must be deterministic for a given
/// slice of SVIDs, because the selection and its expiry are cached with that context.
/// Returning `None` or an out-of-range index makes the identity unavailable; the source
/// never falls back to another SVID. Valid trust updates are still published when
/// selection fails.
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
    /// Selects an SVID from the provided slice by returning its index.
    ///
    /// Returning `None` indicates that no suitable SVID could be selected.
    /// Returning `Some(index)` selects the SVID at the given index in the slice.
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
