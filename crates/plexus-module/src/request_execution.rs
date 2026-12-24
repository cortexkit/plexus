//! Capacity held by a synchronous route request, separate from its admission.
use plexus_core::web_search::{CardWaitCancellation, WEB_SEARCH_REPLY_MAX_MS};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use std::time::Instant;

pub(crate) struct RequestBudget {
    pub(crate) deadline: Instant,
    /// Set when the caller sends CANCEL for this request. A web search's card
    /// wait and a flow's plugin read stop on it. Another held call goes on, but
    /// doesn't file a card again that Approvals lost.
    pub(crate) cancel: Option<Arc<CardWaitCancellation>>,
    expired: std::sync::atomic::AtomicBool,
}
impl RequestBudget {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new() -> Arc<Self> {
        Self::until(Instant::now() + plexus_core::consent_card::HELD_CALL_BUDGET)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn until(deadline: Instant) -> Arc<Self> {
        Arc::new(Self {
            deadline,
            cancel: None,
            expired: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) fn for_tool(started: Instant, web_search: bool) -> Arc<Self> {
        let deadline = if web_search {
            started + std::time::Duration::from_millis(WEB_SEARCH_REPLY_MAX_MS)
        } else {
            started + plexus_core::consent_card::HELD_CALL_BUDGET
        };
        Arc::new(Self {
            deadline,
            cancel: Some(Arc::default()),
            expired: std::sync::atomic::AtomicBool::new(false),
        })
    }
    /// Whether the caller can still receive this request's reply on `route`.
    pub(crate) fn caller_waits(
        &self,
        routes: &crate::RouteBindings,
        (channel, epoch): (u16, u32),
    ) -> bool {
        !self.expired()
            && !self
                .cancel
                .as_ref()
                .is_some_and(|token| token.is_cancelled())
            && matches!(routes.binding(channel, epoch), Ok(Some(_)))
    }
    pub(crate) fn expired(&self) -> bool {
        self.expired.load(std::sync::atomic::Ordering::Relaxed) || Instant::now() >= self.deadline
    }
}

type Coordinates = (u16, u32, u64);

#[derive(Default)]
pub(crate) struct SearchWaits(Mutex<HashMap<Coordinates, Arc<CardWaitCancellation>>>);

pub(crate) struct SearchWaitRegistration {
    waits: Arc<SearchWaits>,
    key: Coordinates,
    token: Arc<CardWaitCancellation>,
}

impl SearchWaits {
    pub(crate) fn register(
        self: &Arc<Self>,
        key: Coordinates,
        token: Arc<CardWaitCancellation>,
    ) -> SearchWaitRegistration {
        // Register before spawning the worker so a CANCEL that overtakes the
        // blocking queue still reaches the correct wait. A caller can reuse a
        // correlation as soon as its reply arrives, before the worker unwinds.
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, token.clone());
        SearchWaitRegistration {
            waits: self.clone(),
            key,
            token,
        }
    }

    pub(crate) fn cancel(&self, key: Coordinates) {
        if let Some(token) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            token.cancel();
        }
    }
}

impl Drop for SearchWaitRegistration {
    fn drop(&mut self) {
        let mut waits = self.waits.0.lock().unwrap_or_else(|e| e.into_inner());
        if waits
            .get(&self.key)
            .is_some_and(|token| Arc::ptr_eq(token, &self.token))
        {
            waits.remove(&self.key);
        }
    }
}

struct Slot {
    budget: Arc<RequestBudget>,
    semaphore: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

thread_local! {
    static SLOT: RefCell<Option<Slot>> = const { RefCell::new(None) };
}

pub(crate) struct RequestSlot;
impl RequestSlot {
    pub(crate) fn enter(
        semaphore: Arc<Semaphore>,
        permit: OwnedSemaphorePermit,
        budget: Arc<RequestBudget>,
    ) -> Self {
        SLOT.with(|slot| {
            assert!(slot.borrow().is_none(), "request work slots cannot nest");
            *slot.borrow_mut() = Some(Slot {
                budget,
                semaphore,
                permit: Some(permit),
            });
        });
        Self
    }
}
impl Drop for RequestSlot {
    fn drop(&mut self) {
        SLOT.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

/// A parked consent call retains admission but does not occupy a work slot.
/// Resuming reacquires capacity before governance rechecks or dispatches it.
pub(crate) struct ConsentWaitCapacity;
impl plexus_core::governance::ConsentWaitHook for ConsentWaitCapacity {
    fn before_wait(&self) {
        SLOT.with(|state| {
            if let Some(slot) = state.borrow_mut().as_mut() {
                drop(slot.permit.take());
            }
        });
    }

    fn after_wait(&self) {
        let semaphore = SLOT.with(|state| {
            state
                .borrow()
                .as_ref()
                .filter(|slot| slot.permit.is_none())
                .map(|slot| (slot.semaphore.clone(), slot.budget.clone()))
        });
        if let Some((semaphore, budget)) = semaphore {
            let permit = crate::blocking_section(|| {
                tokio::runtime::Handle::current().block_on(tokio::time::timeout_at(
                    tokio::time::Instant::from_std(budget.deadline),
                    semaphore.acquire_owned(),
                ))
            })
            .ok()
            .and_then(Result::ok);
            if permit.is_none() {
                budget
                    .expired
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            SLOT.with(|state| {
                state
                    .borrow_mut()
                    .as_mut()
                    .expect("request slot lives across consent wait")
                    .permit = permit;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reused_correlation_survives_the_previous_workers_cleanup() {
        let waits = Arc::new(SearchWaits::default());
        let key = (1, 2, 3);
        let old = waits.register(key, Arc::default());
        let token = Arc::new(CardWaitCancellation::default());
        let current = waits.register(key, token.clone());
        drop(old);
        assert!(Arc::ptr_eq(&waits.0.lock().unwrap()[&key], &token));
        drop(current);
        assert!(waits.0.lock().unwrap().is_empty());
    }
}
