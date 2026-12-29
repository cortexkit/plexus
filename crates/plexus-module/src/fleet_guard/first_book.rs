//! Wait for Connected Devices to report this computer's fleet, without holding a store transaction.

use std::future::Future as _;
use std::sync::Arc;
use std::task::{Context, Wake, Waker};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::{blocking_section, request_execution::RequestBudget, ModuleState};

const GRACE: Duration = Duration::from_secs(5);
const HEALTH_AFTER: Duration = Duration::from_secs(5 * 60);

pub(crate) struct FirstBook {
    awaits: watch::Sender<bool>,
}

impl Default for FirstBook {
    fn default() -> Self {
        Self {
            awaits: watch::channel(false).0,
        }
    }
}

impl FirstBook {
    pub(super) fn saved(&self, waiting: bool) {
        self.awaits.send_if_modified(|previous| {
            if *previous == waiting {
                return false;
            }
            *previous = waiting;
            true
        });
    }

    pub(super) fn overdue(&self, started: Instant) -> bool {
        *self.awaits.borrow() && started.elapsed() >= HEALTH_AFTER
    }
}

fn waiting(state: &ModuleState, agent: Option<&str>, connection: Option<&str>) -> bool {
    let first = &state.runtime.fleet_guard.first_book;
    let awaits = *first.awaits.borrow();
    Instant::now() < state.health.permission_wait_origin() + GRACE
        && awaits
        && blocking_section(|| state.store().awaits_book_for_permissions(agent, connection))
            .unwrap_or(false)
}

pub(crate) async fn page(state: &ModuleState, agent: Option<&str>, connection: Option<&str>) {
    if waiting(state, agent, connection) {
        let first = &state.runtime.fleet_guard.first_book;
        let mut book = first.awaits.subscribe();
        let end = state.health.permission_wait_origin() + GRACE;
        let _ = tokio::time::timeout_at(end.into(), book.wait_for(|waiting| !waiting)).await;
    }
}

struct WakeThread(std::thread::Thread);

impl Wake for WakeThread {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// A facade call already runs on a blocking worker, and a flow read runs on its own thread.
/// Poll the watch there so both can stop on the same cancellation token without another task.
pub(crate) fn call(
    state: &ModuleState,
    agent: Option<&str>,
    connection: &str,
    budget: &RequestBudget,
    deadline: Instant,
) -> bool {
    let running = || !budget.cancelled() && !budget.expired() && Instant::now() < deadline;
    if agent.is_none() || !waiting(state, agent, Some(connection)) {
        return true;
    }
    let first = &state.runtime.fleet_guard.first_book;
    let end = (state.health.permission_wait_origin() + GRACE).min(deadline);
    let mut book = first.awaits.subscribe();
    let mut changed = std::pin::pin!(book.wait_for(|waiting| !waiting));
    let thread = std::thread::current();
    let waker = Waker::from(Arc::new(WakeThread(thread.clone())));
    let mut context = Context::from_waker(&waker);
    if let Some(cancel) = &budget.cancel {
        cancel.on_cancel(move || thread.unpark());
    }
    while running() && Instant::now() < end {
        if changed.as_mut().poll(&mut context).is_ready() {
            break;
        }
        std::thread::park_timeout(end.saturating_duration_since(Instant::now()));
    }
    running()
}
