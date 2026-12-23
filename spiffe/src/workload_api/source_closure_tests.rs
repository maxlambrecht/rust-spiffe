// Included by both source modules, so the order of updates and closure is checked for each.
// The including module provides `new_source`, `WRITERS`, `ROTATE`, `material`, `stored`,
// `store_unnotified` and `notify`.

use std::pin::pin;
use std::sync::atomic::AtomicUsize;
use std::sync::{Barrier, Mutex as StdMutex};
use std::task::{Context, Poll, Wake, Waker};

/// How a test closes a source. The supervisor's reference to `Inner` outlives each of them.
#[derive(Clone, Copy, Debug)]
enum Closer {
    /// The first poll of `shutdown()`.
    Shutdown,
    /// The drop of the last source handle.
    LastOwner,
    /// The end of the supervisor task, however it ends.
    Supervisor,
}

const CLOSERS: [Closer; 3] = [Closer::Shutdown, Closer::LastOwner, Closer::Supervisor];

impl Closer {
    /// Closes the source and returns its handle, unless closing dropped it.
    fn close(self, source: Source) -> Option<Source> {
        match self {
            Self::Shutdown => {
                // Closed by this poll, whether or not a supervisor is left to join.
                let _joined = poll_with(pin!(source.shutdown()), Waker::noop());
            }
            Self::LastOwner => {
                drop(source);
                return None;
            }
            Self::Supervisor => {
                drop(SupervisorTerminationGuard::new(Arc::clone(&source.inner)));
            }
        }
        Some(source)
    }
}

fn poll_with<F: Future>(future: std::pin::Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

/// Polls `changed()` once. `None` means that it waits.
fn changed_now(updates: &mut Updates) -> Option<Result<u64, SourceError>> {
    match poll_with(pin!(updates.changed()), Waker::noop()) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

#[track_caller]
fn assert_closed(updates: &mut Updates, context: &str) {
    let changed = changed_now(updates);
    assert!(
        matches!(changed, Some(Err(SourceError::Closed))),
        "{context}: changed() returned {changed:?}"
    );
}

/// Runs `test` on its own thread and fails if it doesn't finish.
fn without_deadlock(what: &str, test: impl FnOnce() + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        let _sent = done.send(());
    });
    match finished.recv_timeout(Duration::from_secs(10)) {
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("{what}: deadlock"),
        // Disconnected: `test` panicked, and the join reports it.
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => thread.join().unwrap(),
    }
}

#[derive(Default)]
struct UpdateCount(AtomicUsize);

impl UpdateCount {
    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl MetricsRecorder for UpdateCount {
    fn record_update(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn record_reconnect(&self) {}
    fn record_error(&self, _kind: MetricsErrorKind) {}
}

/// Every way the supervisor changes the state finds the source closed, however it closed.
#[test]
fn nothing_is_published_after_any_closure() {
    let mut violations = Vec::new();
    for closer in CLOSERS {
        for (name, write) in WRITERS {
            let metrics = Arc::new(UpdateCount::default());
            let source = new_source(Some(Arc::<UpdateCount>::clone(&metrics)));
            let inner = Arc::clone(&source.inner);
            let mut updates = source.updated();
            let source = closer.close(source);
            assert_closed(&mut updates, name);
            let before = material(&stored(&inner));

            write(&inner);

            let mut violation = |what: &str| violations.push(format!("{closer:?}, {name}: {what}"));
            if material(&stored(&inner)) != before {
                violation("the state changed");
            }
            if source.is_some_and(|source| material(&source.state()) != before) {
                violation("state() changed");
            }
            if !matches!(changed_now(&mut updates), Some(Err(SourceError::Closed))) {
                violation("changed() no longer returns Closed");
            }
            if updates.last() != 0 {
                violation("last() advanced");
            }
            if metrics.get() != 0 {
                violation("an update was recorded");
            }
        }
    }
    assert!(violations.is_empty(), "{violations:#?}");
}

/// Closes the source on one thread while another publishes, for every pair of them.
/// Whichever comes first, an observer of the closure sees nothing change after it, and a
/// stored update is returned exactly once.
#[test]
fn an_update_racing_the_closure_is_stored_before_it_or_discarded() {
    for closer in CLOSERS {
        for (name, write) in WRITERS {
            for round in 0..200 {
                let context = format!("{closer:?}, {name}, round {round}");
                let source = new_source(None);
                let inner = Arc::clone(&source.inner);
                let mut updates = source.updated();
                let mut late = updates.clone();
                let start = Barrier::new(3);
                std::thread::scope(|scope| {
                    let _writer = scope.spawn(|| {
                        start.wait();
                        write(&inner);
                    });
                    let _closer = scope.spawn(|| {
                        start.wait();
                        closer.close(source)
                    });
                    start.wait();
                    // Sees the closure through `changed()` alone, possibly before the
                    // writer or `close` has returned.
                    let mut returned = Vec::new();
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    loop {
                        match changed_now(&mut updates) {
                            Some(Ok(seq)) => returned.push(seq),
                            Some(Err(_)) => break,
                            None => std::thread::yield_now(),
                        }
                        assert!(std::time::Instant::now() < deadline, "{context}: not closed");
                    }
                    let at_closure = material(&stored(&inner));
                    let last = updates.last();
                    for _ in 0..50 {
                        assert_closed(&mut updates, &context);
                        assert_eq!(material(&stored(&inner)), at_closure, "{context}");
                        std::thread::yield_now();
                    }
                    let expected: Vec<u64> = (1..=last).collect();
                    assert_eq!(returned, expected, "{context}");
                });
                let last = updates.last();
                assert_closed(&mut updates, &context);
                assert_eq!(stored(&inner).revision(), last, "{context}");
                // A handle that never looked returns the final update once.
                if last > 0 {
                    let changed = changed_now(&mut late);
                    assert!(matches!(changed, Some(Ok(seq)) if seq == last), "{context}: {changed:?}");
                }
                assert_closed(&mut late, &context);
            }
        }
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl WakeCount {
    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// An update is stored before the closure, and its subscribers are woken only after it.
#[test]
fn an_update_whose_notification_is_late_is_returned_once_before_closed() {
    for closer in CLOSERS {
        let context = format!("{closer:?}");
        let source = new_source(None);
        let inner = Arc::clone(&source.inner);
        let mut updates = source.updated();
        let mut waiting = source.updated();
        let mut late = source.updated();
        {
            let woken = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&woken));
            let mut changed = pin!(waiting.changed());
            assert!(poll_with(changed.as_mut(), &waker).is_pending());

            store_unnotified(&inner);
            assert_eq!(woken.get(), 0, "{context}: the store wakes nobody");
            let source = closer.close(source);
            assert!(woken.get() > 0, "{context}: the closure must wake the task");

            for changed in [
                changed_now(&mut updates).expect("closed"),
                match poll_with(changed.as_mut(), &waker) {
                    Poll::Ready(changed) => changed,
                    Poll::Pending => panic!("{context}: closed, but still waiting"),
                },
            ] {
                assert!(matches!(changed, Ok(1)), "{context}: {changed:?}");
            }
            assert_closed(&mut updates, &context);
            drop(source);
        }
        assert_closed(&mut waiting, &context);
        let before = material(&stored(&inner));

        notify(&inner);

        assert_closed(&mut updates, &context);
        assert_closed(&mut waiting, &context);
        assert_eq!(updates.last(), 1, "{context}");
        // The late notification comes first for this handle.
        let changed = changed_now(&mut late);
        assert!(matches!(changed, Some(Ok(1))), "{context}: {changed:?}");
        assert_closed(&mut late, &context);
        assert_eq!(material(&stored(&inner)), before, "{context}");
    }
}

/// A handle made between an update's store and its notification has already seen it.
#[test]
fn a_late_notification_returns_nothing_to_a_handle_subscribed_after_the_store() {
    let source = new_source(None);
    store_unnotified(&source.inner);
    let mut updates = source.updated();
    assert_eq!(updates.last(), 1);

    notify(&source.inner);

    let mut changed = pin!(updates.changed());
    assert!(poll_with(changed.as_mut(), Waker::noop()).is_pending());
    store_unnotified(&source.inner);
    notify(&source.inner);
    let changed = poll_with(changed.as_mut(), Waker::noop());
    assert!(matches!(changed, Poll::Ready(Ok(2))), "{changed:?}");
}

/// `wait_for` reports the closure first, as documented, and leaves the last update to
/// `changed()`.
#[test]
fn wait_for_after_the_closure_leaves_the_last_update_to_changed() {
    let source = new_source(None);
    let mut updates = source.updated();
    ROTATE(&source.inner);
    let source = Closer::Shutdown.close(source);
    for _ in 0..2 {
        let waited = poll_with(pin!(updates.wait_for(|_| true)), Waker::noop());
        assert!(
            matches!(waited, Poll::Ready(Err(SourceError::Closed))),
            "{waited:?}"
        );
    }
    assert!(matches!(changed_now(&mut updates), Some(Ok(1))));
    assert_closed(&mut updates, "after the last update");
    drop(source);
}

/// Closes the source, by `shutdown()` or the drop of its last handle, from caller code.
struct CloseFromCallback {
    source: StdMutex<Option<Source>>,
    closer: Closer,
    closed: AtomicUsize,
}

impl CloseFromCallback {
    fn new(closer: Closer) -> Arc<Self> {
        Arc::new(Self {
            source: StdMutex::new(None),
            closer,
            closed: AtomicUsize::new(0),
        })
    }

    fn hold(&self, source: Source) {
        *self.source.lock().unwrap() = Some(source);
    }

    /// Closes the held source. Returns `false` if none is held (any more).
    fn close(&self) -> bool {
        // Taken first: closing may call back into this.
        let source = self.source.lock().unwrap().take();
        let Some(source) = source else {
            return false;
        };
        self.closed.fetch_add(1, Ordering::SeqCst);
        drop(self.closer.close(source));
        true
    }

    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) > 0
    }
}

impl Wake for CloseFromCallback {
    fn wake(self: Arc<Self>) {
        let _closed = self.close();
    }
}

impl MetricsRecorder for CloseFromCallback {
    fn record_update(&self) {
        let _closed = self.close();
    }
    fn record_reconnect(&self) {}
    fn record_error(&self, _kind: MetricsErrorKind) {
        let _closed = self.close();
    }
}

/// A waker runs while the source notifies, and while it closes.
#[test]
fn a_waker_can_close_the_source() {
    for closer in CLOSERS {
        without_deadlock("waker", move || {
            for by_update in [true, false] {
                let source = new_source(None);
                let inner = Arc::clone(&source.inner);
                let mut updates = source.updated();
                let callback = CloseFromCallback::new(closer);
                callback.hold(source);
                {
                    let mut changed = pin!(updates.changed());
                    let waker = Waker::from(Arc::clone(&callback));
                    assert!(poll_with(changed.as_mut(), &waker).is_pending());
                    if by_update {
                        ROTATE(&inner);
                    } else {
                        // Another closure wakes it, and the waker closes again.
                        drop(SupervisorTerminationGuard::new(Arc::clone(&inner)));
                    }
                }
                assert!(callback.closed());
                if by_update {
                    assert!(matches!(changed_now(&mut updates), Some(Ok(1))));
                }
                assert_closed(&mut updates, "closed by the waker");
                let before = material(&stored(&inner));
                ROTATE(&inner);
                assert_eq!(material(&stored(&inner)), before);
            }
        });
    }
}

#[test]
fn a_metrics_recorder_can_close_the_source() {
    for closer in CLOSERS {
        without_deadlock("metrics recorder", move || {
            let callback = CloseFromCallback::new(closer);
            let source = new_source(Some(Arc::<CloseFromCallback>::clone(&callback)));
            let inner = Arc::clone(&source.inner);
            let mut updates = source.updated();
            callback.hold(source);
            ROTATE(&inner);
            assert!(callback.closed());
            assert!(matches!(changed_now(&mut updates), Some(Ok(1))));
            assert_closed(&mut updates, "closed by the metrics recorder");
        });
    }
}

struct PanicOnUpdate;

impl MetricsRecorder for PanicOnUpdate {
    fn record_update(&self) {
        panic!("controlled metrics failure");
    }
    fn record_reconnect(&self) {}
    fn record_error(&self, _kind: MetricsErrorKind) {}
}

/// The supervisor's task panics after it stored an update, or is aborted after it did.
#[tokio::test]
async fn a_supervisor_that_panics_or_is_aborted_closes_after_its_last_update() {
    for panics in [true, false] {
        let source = if panics {
            new_source(Some(Arc::new(PanicOnUpdate)))
        } else {
            new_source(None)
        };
        let inner = Arc::clone(&source.inner);
        let mut updates = source.updated();
        let mut waiting = source.updated();
        let guard = SupervisorTerminationGuard::new(Arc::clone(&inner));
        let (stored_tx, stored_rx) = tokio::sync::oneshot::channel();
        let task_inner = Arc::clone(&inner);
        let task = tokio::spawn(async move {
            let _guard = guard;
            ROTATE(&task_inner);
            let _sent = stored_tx.send(());
            std::future::pending::<()>().await;
        });
        // Fails when the task panicked instead.
        assert_eq!(stored_rx.await.is_err(), panics);
        task.abort();
        assert_eq!(task.await.unwrap_err().is_panic(), panics);

        assert!(source.state().is_closed());
        assert_eq!(source.state().revision(), 1);
        let bounded = tokio::time::timeout(Duration::from_secs(5), waiting.changed());
        assert_eq!(bounded.await.unwrap().unwrap(), 1);
        assert!(matches!(changed_now(&mut updates), Some(Ok(1))));
        let before = material(&stored(&inner));
        for (name, write) in WRITERS {
            write(&inner);
            assert_eq!(material(&source.state()), before, "{name}");
            assert_closed(&mut updates, name);
            assert_closed(&mut waiting, name);
        }
    }
}

/// Runs `on_write` with the number of each write, from 0.
struct WriteHook<F> {
    writes: usize,
    on_write: F,
}

impl<F: FnMut(usize)> std::fmt::Write for WriteHook<F> {
    fn write_str(&mut self, _text: &str) -> std::fmt::Result {
        (self.on_write)(self.writes);
        self.writes += 1;
        Ok(())
    }
}

/// Formats `value` and returns how many writes that took.
#[expect(clippy::use_debug, reason = "the `Debug` output is what is under test")]
fn format_with(value: &impl Debug, on_write: impl FnMut(usize)) -> usize {
    use std::fmt::Write as _;
    let mut hook = WriteHook {
        writes: 0,
        on_write,
    };
    write!(hook, "{value:?}").unwrap();
    hook.writes
}

/// A formatter's writer is caller code: `Debug` holds no lock that a closure or a
/// publication takes while it writes.
#[test]
fn a_debug_writer_can_close_the_source() {
    for closer in CLOSERS {
        without_deadlock("Debug writer", move || {
            for of_source in [false, true] {
                let writes = {
                    let source = new_source(None);
                    if of_source {
                        format_with(&source, |_| {})
                    } else {
                        format_with(&source.updated(), |_| {})
                    }
                };
                for close_at in 0..writes {
                    let source = new_source(None);
                    let mut updates = source.updated();
                    let formatted = of_source.then(|| source.clone());
                    let callback = CloseFromCallback::new(closer);
                    callback.hold(source);
                    let close = |write| {
                        if write == close_at {
                            assert!(callback.close());
                        }
                    };
                    let _writes = match &formatted {
                        Some(source) => format_with(source, close),
                        None => format_with(&updates, close),
                    };
                    assert!(callback.closed());
                    // Dropping one of two handles closes nothing; dropping the other does.
                    drop(formatted);
                    assert_closed(&mut updates, "closed by the writer");
                }
            }
        });
    }
}

#[test]
fn a_publication_does_not_wait_for_a_debug_writer() {
    without_deadlock("publication during Debug", || {
        let source = new_source(None);
        let updates = source.updated();
        // As if the supervisor published on another thread during each write.
        let publish = |_| {
            store_unnotified(&source.inner);
            notify(&source.inner);
        };
        let mut writes = format_with(&updates, publish);
        writes += format_with(&source, publish);
        assert_eq!(updates.last(), u64::try_from(writes).unwrap());
    });
}
