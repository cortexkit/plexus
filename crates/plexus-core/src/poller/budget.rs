//! Limits a scheduler pass places on the poll running on the current thread:
//! the pass deadline, and the scheduler's shutdown signal.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

thread_local! {
    static LIMITS: RefCell<PollLimits> = RefCell::new(PollLimits::default());
    /// The scheduler work running on this thread outside a poll, and what it
    /// is for. Empty everywhere else, so calls made for agents or operators
    /// are never recorded.
    static WATCHED_WORK: RefCell<Option<WatchedWork>> = const { RefCell::new(None) };
}

#[derive(Clone)]
struct WatchedWork {
    legs: VendorLegWatch,
    purpose: &'static str,
}

/// What the running poll must respect. Cloned onto a probe's action worker
/// thread so a leg sent from there obeys the same limits.
#[derive(Clone, Default)]
pub(crate) struct PollLimits {
    pub(crate) deadline: Option<Instant>,
    pub(crate) shutdown: Option<Arc<PollShutdown>>,
}

/// The scheduler's stop flag as one poll sees it.
///
/// Created fresh for each poll, so `refused_leg` reports only legs this poll
/// held back.
pub(crate) struct PollShutdown {
    requested: Arc<AtomicBool>,
    refused_leg: AtomicBool,
    subscription_id: String,
    legs: VendorLegWatch,
}

impl PollShutdown {
    pub(crate) fn new(
        requested: Arc<AtomicBool>,
        subscription_id: &str,
        legs: VendorLegWatch,
    ) -> Self {
        Self {
            requested,
            refused_leg: AtomicBool::new(false),
            subscription_id: subscription_id.to_string(),
            legs,
        }
    }
}

pub(super) fn current() -> PollLimits {
    LIMITS.with(|limits| limits.borrow().clone())
}

pub(super) fn deadline() -> Option<Instant> {
    LIMITS.with(|limits| limits.borrow().deadline)
}

pub(super) fn expired() -> bool {
    deadline().is_some_and(|until| Instant::now() >= until)
}

/// Whether the scheduler that runs this poll has been asked to stop.
pub(super) fn shutdown_requested() -> bool {
    LIMITS.with(|limits| {
        limits
            .borrow()
            .shutdown
            .as_ref()
            .is_some_and(|shutdown| shutdown.requested.load(Ordering::Relaxed))
    })
}

/// Called right before a leg is authorized and sent. Returns true, and
/// remembers that this poll held a leg back, when the scheduler is stopping.
pub(super) fn refuse_leg_for_shutdown() -> bool {
    LIMITS.with(|limits| {
        let limits = limits.borrow();
        let Some(shutdown) = limits.shutdown.as_ref() else {
            return false;
        };
        let stopping = shutdown.requested.load(Ordering::Relaxed);
        if stopping {
            shutdown.refused_leg.store(true, Ordering::Relaxed);
        }
        stopping
    })
}

/// Whether this poll held back a leg because the scheduler is stopping. A
/// poll that did must not commit: whatever it gathered is incomplete.
pub(super) fn shutdown_refused_a_leg() -> bool {
    LIMITS.with(|limits| {
        limits
            .borrow()
            .shutdown
            .as_ref()
            .is_some_and(|shutdown| shutdown.refused_leg.load(Ordering::Relaxed))
    })
}

/// Mark a vendor leg as in flight for as long as the returned guard lives, so
/// shutdown can tell a task blocked on a vendor from one stuck elsewhere.
/// Returns `None` outside a scheduler poll.
pub(super) fn enter_leg(connection_id: &str, action: &str) -> Option<LegMarker> {
    LIMITS.with(|limits| {
        let limits = limits.borrow();
        let shutdown = limits.shutdown.as_ref()?;
        Some(
            shutdown
                .legs
                .enter(&shutdown.subscription_id, connection_id, action),
        )
    })
}

/// Run `work` with every vendor call it sends on this thread recorded in
/// `legs` under `purpose` while that call is on the wire.
///
/// This is for scheduler work other than polls (which record their legs
/// through [`enter_leg`]): health probes, write reconciliation read-backs,
/// public rechecks, approval retries. Shutdown reads the record to tell a
/// scheduler blocked on a vendor from one stuck elsewhere. The previous
/// setting is restored even if `work` unwinds.
pub fn watch_vendor_calls<R>(
    legs: &VendorLegWatch,
    purpose: &'static str,
    work: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<WatchedWork>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            WATCHED_WORK.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let watched = WatchedWork {
        legs: legs.clone(),
        purpose,
    };
    let _restore = Restore(WATCHED_WORK.with(|slot| slot.replace(Some(watched))));
    work()
}

/// Record a vendor call as in flight for as long as the returned guard lives,
/// when it runs inside [`watch_vendor_calls`]. Returns `None` anywhere else.
pub(crate) fn enter_watched_call(connection_id: &str, action: &str) -> Option<LegMarker> {
    WATCHED_WORK.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|work| work.legs.enter_for(work.purpose, connection_id, action))
    })
}

/// Restore the caller's limits even if a nested poll unwinds.
pub(crate) fn with_limits<R>(limits: PollLimits, run: impl FnOnce() -> R) -> R {
    struct Restore(Option<PollLimits>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                LIMITS.with(|slot| *slot.borrow_mut() = previous);
            }
        }
    }
    let _restore = Restore(Some(LIMITS.with(|slot| slot.replace(limits))));
    run()
}

/// [`with_limits`] with only a pass deadline and no shutdown signal.
#[cfg(test)]
pub(super) fn with_deadline<R>(until: Option<Instant>, run: impl FnOnce() -> R) -> R {
    with_limits(
        PollLimits {
            deadline: until,
            shutdown: None,
        },
        run,
    )
}

#[cfg(test)]
pub(super) fn expire_deadline() {
    LIMITS.with(|limits| limits.borrow_mut().deadline = Some(Instant::now()));
}

/// One vendor leg the scheduler is waiting on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegInFlight {
    /// What the leg is for: `subscription <id>` for a poll leg, otherwise the
    /// scheduler work that sent it, such as `health probe`.
    pub purpose: String,
    pub connection_id: String,
    pub action: String,
    pub started: Instant,
}

/// Shared view of the vendor leg a scheduler is currently waiting on, if any.
///
/// Vendor transports block their thread until the vendor answers or the
/// request times out, so a stop signal cannot interrupt a leg already sent.
/// Shutdown reads this to report such a wait as what it is rather than as a
/// task that failed to stop.
#[derive(Clone, Default)]
pub struct VendorLegWatch(Arc<Mutex<Option<(u64, LegInFlight)>>>);

/// Distinguishes one leg's entry from the next, so a probe action leg still
/// finishing after its poll moved on cannot clear a newer leg's entry.
static NEXT_LEG: AtomicU64 = AtomicU64::new(0);

impl VendorLegWatch {
    /// The leg in flight right now, if any.
    pub fn current(&self) -> Option<LegInFlight> {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .map(|(_, leg)| leg.clone())
    }

    /// Record a poll leg for `subscription_id` as in flight until the returned
    /// marker is dropped.
    pub fn enter(&self, subscription_id: &str, connection_id: &str, action: &str) -> LegMarker {
        self.enter_for(
            &format!("subscription {subscription_id}"),
            connection_id,
            action,
        )
    }

    /// Record a leg sent for `purpose` as in flight until the returned marker
    /// is dropped.
    pub fn enter_for(&self, purpose: &str, connection_id: &str, action: &str) -> LegMarker {
        let token = NEXT_LEG.fetch_add(1, Ordering::Relaxed);
        *self.0.lock().unwrap_or_else(|poison| poison.into_inner()) = Some((
            token,
            LegInFlight {
                purpose: purpose.to_string(),
                connection_id: connection_id.to_string(),
                action: action.to_string(),
                started: Instant::now(),
            },
        ));
        LegMarker {
            watch: self.clone(),
            token,
        }
    }
}

/// Clears its leg from the [`VendorLegWatch`] when dropped.
#[must_use]
pub struct LegMarker {
    watch: VendorLegWatch,
    token: u64,
}

impl Drop for LegMarker {
    fn drop(&mut self) {
        let mut slot = self
            .watch
            .0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if slot.as_ref().is_some_and(|(token, _)| *token == self.token) {
            *slot = None;
        }
    }
}
