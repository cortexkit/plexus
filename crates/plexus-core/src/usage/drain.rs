use std::sync::Arc;
use std::time::Duration;

use cortexkit_store::StoreError;
use serde_json::Value;
use tokio::time::Instant;

use super::INGEST;
use crate::clock::is_due;
use crate::github_identity::{ModuleCallError, SubcPrefrontalRoutePeer};
use crate::storage::PlexusStore;

const CATALOG_TIMEOUT: Duration = Duration::from_millis(300);
/// The Tracker writes one thing at a time, and on a busy computer a report can wait for more than a
/// second. Giving up early only sends it again later. Nobody waits for a report except the module's
/// stop, whose grace for a background task is 5 seconds.
const INGEST_TIMEOUT: Duration = Duration::from_secs(4);
const BATCH: u32 = 8;

const LONGEST_RETRY_MS: u64 = 60_000;

fn retry_ms(failures: u32) -> u64 {
    crate::backoff::doubling_ms(1_000, failures, 6, LONGEST_RETRY_MS)
}

trait Peer: Send + Sync {
    fn owner(&self) -> Result<String, MissingOwner>;
    fn ingest(&self, owner: &str, params: Value) -> Result<Value, ModuleCallError>;
}

enum MissingOwner {
    NotInstalled,
    Unavailable,
}

impl Peer for SubcPrefrontalRoutePeer {
    fn owner(&self) -> Result<String, MissingOwner> {
        let catalog = self
            .catalog_for_discovery(CATALOG_TIMEOUT)
            .map_err(|_| MissingOwner::Unavailable)?;
        if !catalog.tracker_installed {
            return Err(MissingOwner::NotInstalled);
        }
        crate::web_search::routing::catalog_owner(&catalog.modules, cortexkit_role_budget::CONTRACT)
            .map_err(|_| MissingOwner::Unavailable)
    }

    fn ingest(&self, owner: &str, params: Value) -> Result<Value, ModuleCallError> {
        self.call_module(owner, INGEST, params, None, INGEST_TIMEOUT)
    }
}

/// The one consumer of the durable usage reports.
pub struct UsageDrain {
    store: Arc<PlexusStore>,
    peer: Arc<dyn Peer>,
    next: Option<Instant>,
    /// Consecutive times the Tracker was missing or didn't answer. While it is
    /// not zero, the whole queue waits and new reports don't wake it.
    unreachable_failures: u32,
    outage_warned: bool,
}

impl UsageDrain {
    pub fn new(store: Arc<PlexusStore>, peer: Arc<SubcPrefrontalRoutePeer>) -> Self {
        Self::with_peer(store, peer)
    }

    /// A consumer whose Tracker records every report and passes it to
    /// `recorded`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recording_for_test(
        store: Arc<PlexusStore>,
        recorded: impl Fn(Value) + Send + Sync + 'static,
    ) -> Self {
        struct Recording<F>(F);
        impl<F: Fn(Value) + Send + Sync> Peer for Recording<F> {
            fn owner(&self) -> Result<String, MissingOwner> {
                Ok("tracker-for-test".into())
            }
            fn ingest(&self, _: &str, params: Value) -> Result<Value, ModuleCallError> {
                (self.0)(params);
                Ok(serde_json::json!({"result": {"disposition": "recorded"}}))
            }
        }
        Self::with_peer(store, Arc::new(Recording(recorded)))
    }

    fn with_peer(store: Arc<PlexusStore>, peer: Arc<dyn Peer>) -> Self {
        Self {
            store,
            peer,
            next: Some(Instant::now()),
            unreachable_failures: 0,
            outage_warned: false,
        }
    }

    /// Once the initial scan has found no work, only a committed insert wakes
    /// it, so an empty outbox costs no reads.
    pub async fn ready(&self) {
        tokio::select! {
            _ = self.store.usage_outbox.ready.notified(), if self.unreachable_failures == 0 => {},
            _ = async {
                match self.next {
                    Some(next) => tokio::time::sleep_until(next).await,
                    None => std::future::pending().await,
                }
            } => {},
        }
    }

    /// Run one bounded pass. It reads the store and waits for the Tracker, so
    /// call it where blocking is allowed.
    pub fn drain(&mut self, now_ms: impl Fn() -> i64) {
        self.next = match self.pass(&now_ms) {
            Ok(delay) => delay.map(|delay| Instant::now() + delay),
            Err(error) => {
                tracing::error!(
                    target: "scheduler",
                    %error,
                    "Spending Tracker usage outbox could not be drained"
                );
                Some(Instant::now() + Duration::from_secs(1))
            }
        };
    }

    fn note_outage(&mut self) {
        if !self.outage_warned {
            tracing::warn!(
                target: "scheduler",
                "Spending Tracker unavailable; holding pending usage reports for retry"
            );
            self.outage_warned = true;
        }
    }

    fn pass(&mut self, now_ms: &impl Fn() -> i64) -> Result<Option<Duration>, StoreError> {
        let rows = self.store.pending_usage(BATCH)?;
        let Some(first) = rows.first() else {
            self.unreachable_failures = 0;
            return Ok(None);
        };
        let now = now_ms();
        if first.next_attempt_at_ms > now {
            if !is_due(first.next_attempt_at_ms, LONGEST_RETRY_MS as i64, now) {
                // Every queued report waits for its own retry. A new one may wake
                // the queue.
                self.unreachable_failures = 0;
                return Ok(Some(delay_until(first.next_attempt_at_ms, now)));
            }
            // Its time was set with a wrong clock.
            self.store
                .hasten_misdated_usage(LONGEST_RETRY_MS as i64, now)?;
            return self.pass(now_ms);
        }

        // Do not wait on the owner while holding a store transaction. When no
        // owner is running, back off discovery for the whole queue.
        let owner = match self.peer.owner() {
            Ok(owner) => owner,
            Err(reason) => {
                if matches!(reason, MissingOwner::Unavailable) {
                    self.note_outage();
                }
                let delay = Duration::from_millis(retry_ms(self.unreachable_failures));
                self.unreachable_failures = self.unreachable_failures.saturating_add(1);
                return Ok(Some(delay));
            }
        };

        let mut more_possible = rows.len() == BATCH as usize;
        let mut next = None;
        for row in rows {
            if row.next_attempt_at_ms > now_ms() {
                next = earlier(next, row.next_attempt_at_ms);
                more_possible = false;
                break;
            }
            let Ok(params) = serde_json::from_str(&row.params_json) else {
                tracing::error!(
                    target: "scheduler",
                    producer = %row.producer_ref,
                    "Spending Tracker usage payload is unreadable"
                );
                self.store.remove_usage(&row.producer_ref)?;
                continue;
            };
            // Send the stored body exactly as queued. Rows written by older
            // versions may still carry the optional `charge_basis` member,
            // which the Tracker accepts. Rewriting them could make a
            // redelivery differ from an already recorded first delivery, and
            // the Tracker would quarantine it instead of acknowledging it.
            let reply = self.peer.ingest(&owner, params);
            if matches!(reply, Err(ModuleCallError::NoAnswer)) {
                // Don't let every queued report wait out its own timeout.
                // Moving this one back lets the next pass begin with another
                // report.
                self.note_outage();
                let retry_at = now_ms().saturating_add(retry_ms(row.failures) as i64);
                self.store.reschedule_usage(&row, retry_at)?;
                let delay = Duration::from_millis(retry_ms(self.unreachable_failures));
                self.unreachable_failures = self.unreachable_failures.saturating_add(1);
                return Ok(Some(delay));
            }
            self.outage_warned = false;
            self.unreachable_failures = 0;
            // An acknowledged first delivery and an exact redelivery are both
            // durable. Quarantine means Plexus reused an ID with different
            // content, which retrying cannot repair.
            match reply
                .as_ref()
                .ok()
                .and_then(|body| body.pointer("/result/disposition"))
                .and_then(Value::as_str)
            {
                Some("recorded" | "exact_redelivery") => {
                    self.store.remove_usage(&row.producer_ref)?
                }
                Some("quarantined_redelivery") => {
                    tracing::error!(
                        target: "scheduler",
                        producer = %row.producer_ref,
                        "Spending Tracker quarantined conflicting usage"
                    );
                    self.store.remove_usage(&row.producer_ref)?;
                }
                _ => {
                    // Retry other refusals independently so an individual row
                    // cannot prevent later reports reaching the owner.
                    let retry_at = now_ms().saturating_add(retry_ms(row.failures) as i64);
                    self.store.reschedule_usage(&row, retry_at)?;
                    next = earlier(next, retry_at);
                }
            }
        }
        Ok(if more_possible {
            Some(Duration::ZERO)
        } else {
            next.map(|at| delay_until(at, now_ms()))
        })
    }
}

/// Never longer than a retry takes, so that a wrong time is found by the next pass.
fn delay_until(at: i64, now: i64) -> Duration {
    let wait = at.saturating_sub(now).clamp(0, LONGEST_RETRY_MS as i64);
    Duration::from_millis(wait as u64)
}

fn earlier(current: Option<i64>, at: i64) -> Option<i64> {
    Some(current.map_or(at, |current| current.min(at)))
}

#[cfg(test)]
mod tests;
