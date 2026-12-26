//! Turn the person's GitHub key in the vault into GitHub watching.
//!
//! It runs beside the search keys on their vault watch. The store decides what
//! a key may change ([`plexus_core::storage::github_key_auto`]); this part
//! reads the list, finishes discovery and wakes the scheduler.

use std::collections::BTreeSet;
use std::sync::Arc;

use cortexkit_store::StoreError;
use plexus_core::clock::is_due;
use plexus_core::storage::github_key_auto::{GithubKey, CREDENTIAL_ID};
use serde_json::Value;

use crate::web_search_auto::{lists_category, retry_delay_ms, retry_due};
use crate::{composite_admin, ModuleState};

const OWNER: &str = "direct";
const CATEGORY: &str = "connector";
/// How often to look for connections the person removed, to end their watches, and
/// for refused repositories that are due for another try. It uses only the local
/// store.
const FOLLOW_UP_MS: i64 = 60_000;

/// What a scoped vault list says about the key.
#[derive(Debug, PartialEq, Eq)]
enum Listed {
    Usable(GithubKey),
    /// The record is there, but GitHub refused it or the person signed it out.
    Refused(Option<GithubKey>),
    Absent,
    /// The list can't answer: it wasn't made with the permission on the whole
    /// category, which is also the case shortly after a start, or the row is
    /// incomplete.
    Unknown,
}

fn listed(reply: &Value) -> Listed {
    let Some(rows) = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
    else {
        return Listed::Unknown;
    };
    let Some(row) = rows.iter().find(|row| row["id"] == CREDENTIAL_ID) else {
        return if lists_category(reply, CATEGORY) {
            Listed::Absent
        } else {
            Listed::Unknown
        };
    };
    let in_category = row["categories"]
        .as_array()
        .is_some_and(|categories| categories.iter().any(|category| category == CATEGORY));
    if !in_category {
        return Listed::Unknown;
    }
    let incarnation = row["incarnation"]
        .as_str()
        .filter(|value| !value.is_empty());
    let version = row["record_version"].as_u64().filter(|value| *value > 0);
    let key = incarnation
        .zip(version)
        .map(|(incarnation, record_version)| GithubKey {
            incarnation: incarnation.into(),
            record_version,
        });
    match (row["state"].as_str(), key) {
        (Some("active"), Some(key)) => Listed::Usable(key),
        (Some("needs_reauth" | "retired" | "corrupt"), key) => Listed::Refused(key),
        _ => Listed::Unknown,
    }
}

#[derive(Default)]
pub(crate) struct Reconciler {
    /// When to read the list again although nothing changed in the vault, and
    /// the wait before that.
    retry: Option<(i64, i64)>,
    next_follow_up: i64,
    /// Connections that discovery reached with the current key.
    discovered: BTreeSet<String>,
    /// The key is new or was replaced: check every connection with it, also the
    /// ones whose schemas are pinned already.
    check_all: bool,
}

impl Reconciler {
    /// Whether to read the vault's list again.
    pub(crate) fn due(&self, now: i64) -> bool {
        self.retry.is_some_and(|(next, _)| retry_due(next, now))
    }

    pub(crate) fn follow_up_due(&self, now: i64) -> bool {
        is_due(self.next_follow_up, FOLLOW_UP_MS, now)
    }

    /// `notice` says that the vault reported a change, which ends any wait.
    pub(crate) fn reconcile(
        &mut self,
        state: &Arc<ModuleState>,
        reply: &Value,
        now: i64,
        notice: bool,
    ) {
        if self.retry.is_some() && !notice && !self.due(now) {
            return;
        }
        let finished = self.apply(state, reply).unwrap_or_else(|error| {
            tracing::warn!(
                target: "catalog",
                %error,
                "the GitHub key's connections could not be read or changed in the store"
            );
            false
        });
        self.retry = (!finished).then(|| {
            let delay = retry_delay_ms(self.retry.map(|(_, delay)| delay));
            tracing::warn!(
                target: "catalog",
                retry_after_ms = delay,
                "GitHub watching could not be set up completely; retrying after a delay or on the next vault notice"
            );
            (now.saturating_add(delay), delay)
        });
    }

    /// `false` when something is left that a later try may finish.
    fn apply(&mut self, state: &Arc<ModuleState>, reply: &Value) -> Result<bool, StoreError> {
        let store = state.store();
        match listed(reply) {
            Listed::Unknown => return Ok(true),
            Listed::Refused(key) => {
                if let Some(key) = key {
                    store.reconcile_restored_github_key(&key)?;
                }
                store.github_key_needs_attention()?;
                return Ok(true);
            }
            Listed::Absent => {
                if store.restored_key_pending(CREDENTIAL_ID)? {
                    store.github_key_needs_attention()?;
                    return Ok(true);
                }
                // Without the key this computer may lose the role at once, and
                // then it couldn't end the shared watches any more.
                let watched_github = state.runtime.watch_github.held();
                for id in store.remove_github_key()? {
                    state.runtime.mcp_transport.unregister_connection(&id);
                    state.runtime.rest_transport.unregister_connection(&id);
                    plexus_core::poller::forget_credential_repair(OWNER, &id);
                }
                self.discovered.clear();
                store.end_github_key_watches(watched_github)?;
                return Ok(true);
            }
            Listed::Usable(key) => {
                let applied = match store.apply_github_key(&key)? {
                    Ok(applied) => applied,
                    Err(refusal) => {
                        tracing::warn!(
                            target: "catalog",
                            refusal_code = refusal.code,
                            reason = %refusal.message,
                            "the GitHub key's connections could not be made yet"
                        );
                        return Ok(false);
                    }
                };
                if applied.renewed {
                    self.discovered.clear();
                    self.check_all = true;
                    state.runtime.scheduler_wakes.credentials_repaired();
                }
                if !applied.usable.is_empty() {
                    tracing::info!(
                        target: "catalog",
                        connection_count = applied.usable.len(),
                        "the person's GitHub key serves GitHub watching"
                    );
                }
                for id in &applied.usable {
                    self.register(state, id);
                }
            }
        }
        self.discover(state)
    }

    /// Discovery replaces the open schemas a new connection starts with. Until
    /// then no watch is made on it, and a failure is only a wait.
    fn discover(&mut self, state: &Arc<ModuleState>) -> Result<bool, StoreError> {
        let mut finished = true;
        let mut progress = false;
        for (id, app_key, pinned) in state.store().github_key_connections()? {
            if (pinned && !self.check_all) || self.discovered.contains(&id) {
                continue;
            }
            let discovery = composite_admin::rediscover(state, OWNER, &id, &app_key);
            if discovery.outcome == "complete" {
                self.discovered.insert(id);
                progress = true;
            } else {
                finished = false;
            }
        }
        if finished {
            self.check_all = false;
        }
        if progress {
            // Watches for the projects' repositories can exist now; don't let
            // them wait for the hourly pass.
            state.runtime.scheduler_wakes.reconcile_ownership();
        }
        Ok(finished)
    }

    fn register(&self, state: &Arc<ModuleState>, id: &str) {
        if let Err(error) = state.runtime.reconciler.register_connection_transport(
            OWNER,
            id,
            state.runtime.endpoint_override.as_deref(),
        ) {
            // Discovery and every health probe register it again.
            tracing::warn!(
                target: "transport",
                connection_id = %id,
                %error,
                "a GitHub watching connection was made but its transport could not be registered"
            );
        }
    }

    pub(crate) fn follow_up(&mut self, state: &Arc<ModuleState>, now: i64) {
        self.next_follow_up = now.saturating_add(FOLLOW_UP_MS);
        if let Err(error) = self.end_watches(state) {
            tracing::warn!(
                target: "catalog",
                %error,
                "watches on removed GitHub connections could not be ended yet"
            );
        }
        if state.runtime.watch_github.held() {
            if let Err(error) = state.store().retry_stopped_watches(now) {
                tracing::warn!(
                    target: "catalog",
                    %error,
                    "GitHub watches that failed too often could not be looked at again yet"
                );
            }
        }
    }

    fn end_watches(&self, state: &Arc<ModuleState>) -> Result<(), StoreError> {
        state
            .store()
            .end_github_key_watches(state.runtime.watch_github.held())
    }
}

#[cfg(test)]
#[path = "github_key_auto_tests.rs"]
mod tests;
