//! Publication of a source's state, shared by `X509Source` and `JwtSource`, and its order
//! against the source's closure.
//!
//! A publication and the closure take the same lock, so an update is either stored before
//! the closure or discarded. Whoever observes the closure therefore sees the final state.
//! Readers never take that lock.
//!
//! No caller code runs under the lock: wakers may close the source or drop its last
//! handle, so waiting tasks are woken after it is released. The writer behind a `Debug`
//! formatter may do the same, so the `Debug` implementations here hold no lock either.

use crate::prelude::debug;
use arc_swap::ArcSwap;
use std::fmt::{self, Debug};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The source has closed, and nothing is left to return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceClosed;

/// The closure of one source, shared by its handles, its supervisor and its subscribers.
#[derive(Default)]
pub(crate) struct Lifecycle {
    // Set under `order`, and never cleared.
    closed: AtomicBool,
    order: Mutex<()>,
    // Only wakes: it stops the supervisor and ends the waits of subscribers. Cancelled
    // after `closed` is set, so `closed` is what decides whether the source is closed.
    cancel: CancellationToken,
}

impl Lifecycle {
    /// Closes the source: nothing is published after this. Every way a source closes goes
    /// through here.
    pub(crate) fn close(&self) {
        {
            let _order = self.lock();
            self.closed.store(true, Ordering::Release);
        }
        self.cancel.cancel();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Cancelled by [`Self::close`]. Once the source is built, nothing else may cancel it.
    pub(crate) const fn token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Runs `store` before any closure, or returns `None` if the source has closed.
    /// `store` runs under the lock, so it must not run caller code.
    fn while_open<R>(&self, store: impl FnOnce() -> R) -> Option<R> {
        let _order = self.lock();
        (!self.is_closed()).then(store)
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        // The guarded data is `()`, so a poisoned lock carries no broken state.
        self.order.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// Not derived: a mutex and a `watch` channel hold their lock while they format their value.
impl Debug for Lifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lifecycle")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

/// The current state of a source and the sequence number of its updates. There is one
/// writer, the supervisor.
pub(crate) struct Published<S> {
    snapshot: ArcSwap<S>,
    // Holds the number of updates stored. Written with the snapshot, under the lifecycle's
    // lock; subscribers are woken afterwards.
    sequence: watch::Sender<u64>,
    lifecycle: Arc<Lifecycle>,
}

impl<S> Published<S> {
    pub(crate) fn new(initial: S, lifecycle: Arc<Lifecycle>) -> Self {
        let (sequence, _receiver) = watch::channel(0);
        Self {
            snapshot: ArcSwap::from_pointee(initial),
            sequence,
            lifecycle,
        }
    }

    pub(crate) const fn lifecycle(&self) -> &Arc<Lifecycle> {
        &self.lifecycle
    }

    /// The current snapshot, which is the final one if the source was seen closed before
    /// this call.
    pub(crate) fn load(&self) -> Arc<S> {
        self.snapshot.load_full()
    }

    pub(crate) fn subscribe(&self) -> UpdateReceiver {
        UpdateReceiver::new(self.sequence.subscribe(), Arc::clone(&self.lifecycle))
    }

    /// Publishes `next`, as a new update if `notify`. Returns `false` if the source has
    /// closed: `next` is then discarded and nothing changes.
    #[must_use]
    pub(crate) fn publish(&self, next: S, notify: bool) -> bool {
        if !self.store(next, notify) {
            debug!("Source closed; discarding an update that arrived too late");
            return false;
        }
        if notify {
            self.wake_subscribers();
        }
        true
    }

    /// The part of [`Self::publish`] that holds the lock. The new sequence number is
    /// visible at once to anyone who reads it, but wakes nobody.
    pub(crate) fn store(&self, next: S, notify: bool) -> bool {
        let next = Arc::new(next);
        let superseded = self.lifecycle.while_open(|| {
            let superseded = self.snapshot.swap(next);
            if notify {
                let _woken = self.sequence.send_if_modified(|sequence| {
                    *sequence += 1;
                    false
                });
            }
            superseded
        });
        // The superseded snapshot, and its private keys, drop here, without the lock.
        superseded.is_some()
    }

    /// Makes subscribers read the sequence number again. They return only one they haven't
    /// returned yet, so waking them after the closure is harmless.
    pub(crate) fn wake_subscribers(&self) {
        self.sequence.send_modify(|_sequence| {});
    }
}

/// Returns each source update at most once, and then the closure.
#[derive(Clone)]
pub(crate) struct UpdateReceiver {
    // The value is the source's sequence number. Its change notification may come late,
    // even after the closure, so it only means that the value should be read again.
    rx: watch::Receiver<u64>,
    lifecycle: Arc<Lifecycle>,
    // The last sequence number returned or passed to a `wait_for` predicate, or the current
    // one when subscribing.
    seen: u64,
}

impl UpdateReceiver {
    pub(crate) fn new(rx: watch::Receiver<u64>, lifecycle: Arc<Lifecycle>) -> Self {
        let seen = *rx.borrow();
        Self {
            rx,
            lifecycle,
            seen,
        }
    }

    /// The current sequence number, returned by [`Self::changed`] or not.
    pub(crate) fn last(&self) -> u64 {
        *self.rx.borrow()
    }

    pub(crate) async fn changed(&mut self) -> Result<u64, SourceClosed> {
        loop {
            if let Some(result) = self.next_unseen(|| {}) {
                return result;
            }
            // Either wakeup, and the end of the channel, only lead to another read.
            tokio::select! {
                _changed = self.rx.changed() => {}
                () = self.lifecycle.token().cancelled() => {}
            }
        }
    }

    /// The update or the closure to return now, or `None` to wait. Runs `before_read`
    /// between the closed check and the read, so tests can publish and close the source
    /// there.
    pub(crate) fn next_unseen(
        &mut self,
        before_read: impl FnOnce(),
    ) -> Option<Result<u64, SourceClosed>> {
        // Checked before reading: the sequence number read after the closure is final.
        let closed = self.is_closed();
        before_read();
        self.read()
            .map(Ok)
            .or_else(|| closed.then_some(Err(SourceClosed)))
    }

    /// Reads the current sequence number and marks it seen, unless it already was.
    fn read(&mut self) -> Option<u64> {
        let sequence = *self.rx.borrow_and_update();
        let unseen = sequence != self.seen;
        self.seen = sequence;
        unseen.then_some(sequence)
    }

    /// Reports the closure first, and otherwise the first sequence number, from the
    /// current one on, that satisfies `predicate`.
    pub(crate) async fn wait_for(
        &mut self,
        mut predicate: impl FnMut(&u64) -> bool,
    ) -> Result<u64, SourceClosed> {
        if self.is_closed() {
            return Err(SourceClosed);
        }
        let _unseen = self.read();
        let mut sequence = self.seen;
        while !predicate(&sequence) {
            sequence = self.changed().await?;
        }
        Ok(sequence)
    }

    fn is_closed(&self) -> bool {
        self.lifecycle.is_closed() || self.sender_is_gone()
    }

    /// Whether everything that could publish has been dropped.
    pub(crate) fn sender_is_gone(&self) -> bool {
        self.rx.has_changed().is_err()
    }
}

impl Debug for UpdateReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateReceiver")
            .field("last", &self.last())
            .field("seen", &self.seen)
            .field("lifecycle", &self.lifecycle)
            .finish_non_exhaustive()
    }
}
