//! Reconcile scoped vault listings into search connections, attested App
//! handles and GitHub watching.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use plexus_core::clock::is_due;
use plexus_core::credentials::{vault_start, CkcredRoutePeer};
use plexus_core::storage::web_search_auto::SearchKey;
use plexus_core::web_search::providers::provider_for_vault_service;
use plexus_core::web_search::VaultChargeMetadata;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::catalog_consumer::activation::vault::category_granted;
use crate::{blocking_section, web_search_provider_admin, ModuleState};

#[path = "web_search_auto_app_import.rs"]
mod app_import;
#[cfg(test)]
pub(crate) use app_import::conflict_finding;

const OWNER: &str = "direct";
const CATEGORY: &str = "web-search";
const MIN_RETRY_MS: i64 = 60_000;
const MAX_RETRY_MS: i64 = 3_600_000;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);

/// The wait after a failed try, given the wait before it: one minute, doubling
/// to one hour. Every connection Plexus makes by itself uses these waits.
pub(crate) fn retry_delay_ms(previous: Option<i64>) -> i64 {
    previous.map_or(MIN_RETRY_MS, |delay| (delay * 2).min(MAX_RETRY_MS))
}

/// Whether such a wait, which ends at `next`, is over.
pub(crate) fn retry_due(next: i64, now: i64) -> bool {
    is_due(next, MAX_RETRY_MS, now)
}

fn unknown_method(reply: &Value) -> bool {
    ["/code", "/error/code", "/result/error/code"]
        .iter()
        .any(|path| reply.pointer(path).and_then(Value::as_str) == Some("unknown_method"))
}

/// Whether this list would have shown every record of `category`, so that a
/// record's absence says something. Without a permission on the whole category
/// it doesn't: right after a start the vault answers before the service has
/// attested the permissions this module declares. The vault lists a category's
/// records to a holder of either operation.
pub(crate) fn lists_category(reply: &Value, category: &str) -> bool {
    ["read", "list"]
        .iter()
        .any(|operation| category_granted(reply, category, operation) == Some(true))
}

fn charge_metadata(row: &Value) -> Result<VaultChargeMetadata, ()> {
    Ok(VaultChargeMetadata {
        basis: row
            .get("charge_basis")
            .map(Deserialize::deserialize)
            .transpose()
            .map_err(|_| ())?,
        source: row
            .get("charge_basis_source")
            .map(Deserialize::deserialize)
            .transpose()
            .map_err(|_| ())?,
        has_monthly_allowance: ["/charge_allowance/amount", "/charge_allowance/unit"]
            .into_iter()
            .all(|field| {
                row.pointer(field)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            }),
    })
}

#[derive(Default)]
struct ListedSearchKeys {
    active: BTreeMap<SearchKey, VaultChargeMetadata>,
    present: BTreeMap<SearchKey, bool>,
}

fn listed_search_keys(reply: &Value) -> Result<ListedSearchKeys, ()> {
    let rows = reply
        .pointer("/result/credentials")
        .and_then(Value::as_array)
        .ok_or(())?;
    let mut keys = ListedSearchKeys::default();
    for row in rows {
        // Presence distinguishes an older vault from an unmapped service.
        // A current vault can legitimately return a null provider.
        if row.get("provider").is_none() {
            return Err(());
        }
        let incarnation = row["incarnation"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(())?;
        let Some(provider) = row["provider"]
            .as_str()
            .and_then(provider_for_vault_service)
        else {
            continue;
        };
        if row["state"] == "retired"
            || !row["categories"]
                .as_array()
                .is_some_and(|categories| categories.iter().any(|category| category == CATEGORY))
        {
            continue;
        }
        let id = row["id"]
            .as_str()
            .filter(|id| plexus_core::credentials::valid_credential_id(id))
            .ok_or(())?;
        let version = row["record_version"]
            .as_u64()
            .filter(|version| *version > 0 && *version <= i64::MAX as u64)
            .ok_or(())?;
        let key = SearchKey {
            provider: provider.name.into(),
            credential_id: id.into(),
            incarnation: incarnation.into(),
            record_version: version,
        };
        keys.present
            .insert(key.clone(), row["state"] == "needs_reauth");
        if row["state"] == "active" {
            keys.active.insert(key, charge_metadata(row)?);
        }
    }
    Ok(keys)
}

pub(crate) fn listed_app_id(metadata: &Value, slug: &str) -> Option<i64> {
    if metadata["slug"].as_str() != Some(slug) {
        return None;
    }
    plexus_core::storage::relay::canonical_app_id(metadata["app_id"].as_str()?)
}

fn listed_app_ids(reply: &Value) -> Option<BTreeMap<String, i64>> {
    let rows = reply.pointer("/result/credentials")?.as_array()?;
    Some(
        rows.iter()
            .filter_map(|row| {
                let id = row["id"].as_str()?;
                let slug = id
                    .strip_prefix("github_app:")
                    .filter(|slug| !slug.is_empty())?;
                Some((id.into(), listed_app_id(&row["github_app"], slug)?))
            })
            .collect(),
    )
}

#[derive(Default)]
struct Reconciler {
    retries: BTreeMap<SearchKey, (i64, i64)>,
    /// When to ask again after the list failed or was refused, and the wait
    /// before that. A list that failed for a passing reason, such as a locked
    /// vault, changes nothing the vault would send a notice about.
    relist: Option<(i64, i64)>,
    /// The same for the search keys, after the store failed them.
    store_retry: Option<(i64, i64)>,
    warned_unsupported: bool,
    apps: app_import::Reconciler,
    github: crate::github_key_auto::Reconciler,
}

impl Reconciler {
    fn unsupported(&mut self) {
        if !self.warned_unsupported {
            tracing::warn!(
                target: "search",
                "vault scoped search metadata is unsupported or incomplete; automatic connection is disabled until a complete snapshot is available"
            );
            self.warned_unsupported = true;
        }
    }

    /// Whether a re-list is due.
    ///
    /// Every retry here begins with the vault's list. While the vault refuses
    /// it, only the list's own wait counts: a retry whose time has passed would
    /// otherwise ask again every second. The same goes for single search keys
    /// while the store fails them.
    fn due(&self, now: i64) -> bool {
        let over = |(next, _): &(i64, i64)| retry_due(*next, now);
        if let Some(relist) = &self.relist {
            return over(relist);
        }
        let search = match &self.store_retry {
            Some(retry) => over(retry),
            None => self.retries.values().any(over),
        };
        search || self.apps.due(now) || self.github.due(now)
    }

    fn list_and_reconcile(
        &mut self,
        state: &Arc<ModuleState>,
        peer: &dyn CkcredRoutePeer,
        now: i64,
        notice: bool,
    ) {
        match peer.call("credential.list_scoped", json!({})) {
            // A refusal can also arrive as an ordinary reply without a list.
            Ok(reply) if reply.pointer("/result/credentials").is_some() => {
                self.relist = None;
                state.health.relay.app().observe_vault_list(&reply);
                if self
                    .reconcile_with_app_clock(
                        state,
                        &reply,
                        now,
                        notice,
                        &plexus_core::storage::now_ms,
                    )
                    .is_ok()
                {
                    self.store_retry = None;
                } else {
                    let delay = retry_delay_ms(self.store_retry.map(|(_, delay)| delay));
                    self.store_retry = Some((now.saturating_add(delay), delay));
                    tracing::warn!(
                        target: "search",
                        "search key reconciliation could not read or write its store; it will retry"
                    );
                }
                // Last, because discovery at GitHub may take a while and the
                // search keys shouldn't wait for it.
                self.github.reconcile(state, &reply, now, notice);
            }
            _ => {
                let delay = retry_delay_ms(self.relist.map(|(_, delay)| delay));
                self.relist = Some((now.saturating_add(delay), delay));
                tracing::warn!(
                    target: "search",
                    retry_after_ms = delay,
                    "scoped search key list is unavailable; no connections changed"
                )
            }
        }
    }

    #[cfg(test)]
    fn reconcile(
        &mut self,
        state: &Arc<ModuleState>,
        reply: &Value,
        now: i64,
        notice: bool,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.reconcile_with_app_clock(state, reply, now, notice, &|| now)
    }

    fn reconcile_with_app_clock(
        &mut self,
        state: &Arc<ModuleState>,
        reply: &Value,
        now: i64,
        notice: bool,
        app_clock: &dyn Fn() -> i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        // Everything here uses this computer's own vault and store. The App
        // import itself takes only Apps whose Fonso lives here.
        if let Some(ids) = listed_app_ids(reply) {
            if let Err(error) = state.health.relay.observe_app_ids(state.store(), ids) {
                tracing::warn!(target: "relay", %error, "could not cross-check vault App IDs");
            }
        }
        self.apps.reconcile(state, reply, app_clock);
        let ListedSearchKeys { active, present } = match listed_search_keys(reply) {
            Ok(keys) => keys,
            Err(()) => {
                // An unsupported listing cannot confirm that any key is still plan-covered.
                state.runtime.web_search.replace_vault_charge_metadata([]);
                state.runtime.web_search.note_listed_keys([]);
                // Trying again helps only once the vault lists more. The vault
                // then sends a notice, which starts the next try.
                self.retries.clear();
                self.unsupported();
                return Ok(());
            }
        };
        state.runtime.web_search.replace_vault_charge_metadata(
            active
                .iter()
                .map(|(key, metadata)| (key.credential_id.clone(), *metadata)),
        );
        state
            .runtime
            .web_search
            .note_listed_keys(present.keys().map(|key| {
                (
                    key.credential_id.clone(),
                    key.incarnation.clone(),
                    key.record_version,
                )
            }));
        // Revoking is final for a key, so it needs a list that would have
        // shown the key.
        let complete = lists_category(reply, CATEGORY);
        self.retries.retain(|key, _| active.contains_key(key));
        let store = state.store();
        for key in present.keys() {
            store.reconcile_restored_search_key(OWNER, key)?;
        }
        for row in store.auto_search_connections(OWNER)? {
            let replaced = present.keys().find(|key| {
                key.provider == row.key.provider
                    && key.credential_id == row.key.credential_id
                    && key.incarnation == row.key.incarnation
                    && key.record_version != row.key.record_version
            });
            if let (None, Some(key)) = (row.revoked_at_ms, replaced) {
                store.auto_search_key_replaced(OWNER, key)?;
            }
        }
        let recorded = store.auto_search_connections(OWNER)?;
        for row in &recorded {
            if row.revoked_at_ms.is_some() {
                if complete
                    && active.contains_key(&row.key)
                    && row.ended_reason.as_deref() == Some("legacy_key_removed")
                    && store.restore_legacy_auto_search_connection(OWNER, &row.connection_id)?
                {
                    state
                        .runtime
                        .reconciler
                        .register_connection_transport(OWNER, &row.connection_id, None)
                        .map_err(|error| cortexkit_store::StoreError::Backend(error.to_string()))?;
                }
                continue;
            }
            let connection = store.connection(OWNER, &row.connection_id)?;
            let person_revoked = connection
                .as_ref()
                .is_some_and(|connection| connection.status == "revoked")
                || (connection.is_none() && row.appended_at_ms.is_some());
            let removed = complete
                && !present.contains_key(&row.key)
                && !store.restored_key_pending(&row.key.credential_id)?;
            if removed || person_revoked {
                if let Some(id) = store.revoke_auto_search_connection(
                    OWNER,
                    &row.key,
                    removed && !person_revoked,
                )? {
                    state.runtime.routes.remove(&id);
                }
            } else if let Some(connection) = &connection {
                // Nearly always the state is right already, and then nothing has
                // to wait for the writer.
                let refused = present.get(&row.key) == Some(&true);
                let waits = connection.status == "auth_required";
                if refused != waits && (refused || active.contains_key(&row.key)) {
                    store.set_auto_search_key_refused(OWNER, &row.connection_id, refused)?;
                }
            }
        }
        let recorded = store.auto_search_connections(OWNER)?;
        for key in active.keys() {
            let prior = recorded.iter().find(|row| row.key == *key);
            if prior.is_some_and(|row| row.revoked_at_ms.is_some() || row.appended_at_ms.is_some())
            {
                // Nothing is left to try, so an earlier failure must not go on
                // asking for the vault's list.
                self.retries.remove(key);
                continue;
            }
            if store.auto_search_key_removed(OWNER, key)? {
                self.retries.remove(key);
                continue;
            }
            if !notice
                && self
                    .retries
                    .get(key)
                    .is_some_and(|(next, _)| !retry_due(*next, now))
            {
                continue;
            }
            let provider = plexus_core::web_search::providers::provider_named(&key.provider)
                .expect("mapped provider");
            let applied = web_search_provider_admin::auto_plan_and_apply(
                state,
                OWNER,
                provider,
                &key.credential_id,
                |id| {
                    // The association cannot move to a different connection on a
                    // retry: doing so would erase a person's final revoke.
                    if prior.is_some_and(|row| row.connection_id != id) {
                        return Err(json!({"error":{"code":"auto_connection_changed"}}));
                    }
                    store
                        .remember_auto_search_connection(OWNER, key, id)
                        .map_err(|_| json!({"error":{"code":"auto_connection_store"}}))
                },
            );
            let complete = applied.as_ref().is_ok_and(|(_, reply)| {
                reply.pointer("/result/applied") == Some(&Value::Bool(true))
            });
            if complete {
                if store.complete_auto_search_connection(OWNER, key)? {
                    let empty = applied
                        .as_ref()
                        .ok()
                        .and_then(|(_, reply)| reply.pointer("/result/grants"))
                        .and_then(Value::as_array)
                        .is_some_and(Vec::is_empty);
                    if empty {
                        tracing::info!(
                            target: "search",
                            provider = %key.provider,
                            "connected search provider without minting per-connection grants"
                        );
                    }
                }
                self.retries.remove(key);
            } else {
                let delay = retry_delay_ms(self.retries.get(key).map(|(_, delay)| *delay));
                self.retries
                    .insert(key.clone(), (now.saturating_add(delay), delay));
                tracing::warn!(
                    target: "search",
                    provider = %key.provider,
                    retry_after_ms = delay,
                    "search provider did not complete discovery/enrollment; retrying after a delay or on the next vault notice"
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    spawn_with_reconnect_delay(state, stop, MAX_RECONNECT_DELAY)
}

/// The wait before opening the watch again, `away` after the last one that
/// lasted. The first waits are short, because the service closes the first route
/// shortly after a start and only the next one has the declared permissions. A
/// vault that stays away is asked once a minute.
fn reconnect_delay(away: Duration) -> Duration {
    vault_start::next_check(away).map_or(MAX_RECONNECT_DELAY, |check| check - away)
}

fn spawn_with_reconnect_delay(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
    longest_delay: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(peer) = state.runtime.vault_peer.clone() else {
            return;
        };
        let mut reconcile = Reconciler::default();
        let mut away_since = tokio::time::Instant::now();
        loop {
            let asked = Arc::clone(&peer);
            let Some(watch) = crate::unless_stopped(&mut stop, move || asked.watch_scoped()).await
            else {
                return;
            };
            let opened = tokio::time::Instant::now();
            if let Ok(mut watch) = watch {
                if let Some(mail) = &state.runtime.mail {
                    mail.invalidate();
                }
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = stop.recv() => return,
                        event = watch.events.recv() => {
                            let Some(event) = event else { break };
                            if unknown_method(&event) { reconcile.unsupported(); break; }
                            if event["kind"] != "changed" { break; }
                            // Plugins share this vault watch and re-list their
                            // own scoped view.
                            state.runtime.catalog_plugin_wakes.vault.notify_one();
                            if let Some(mail) = &state.runtime.mail { mail.invalidate(); }
                            blocking_section(|| reconcile.list_and_reconcile(&state, peer.as_ref(), plexus_core::storage::now_ms(), true));
                        }
                        _ = state.runtime.app_import_wake.notified() => {
                            blocking_section(|| reconcile.list_and_reconcile(&state, peer.as_ref(), plexus_core::storage::now_ms(), false));
                        }
                        _ = tick.tick() => {
                            let now = plexus_core::storage::now_ms();
                            if reconcile.due(now) {
                                blocking_section(|| reconcile.list_and_reconcile(&state, peer.as_ref(), now, false));
                            }
                            if reconcile.github.follow_up_due(now) {
                                blocking_section(|| reconcile.github.follow_up(&state, now));
                            }
                        }
                    }
                }
            }
            if opened.elapsed() >= MAX_RECONNECT_DELAY {
                away_since = tokio::time::Instant::now();
            }
            let wait = reconnect_delay(away_since.elapsed());
            tokio::select! {
                _ = stop.recv() => return,
                _ = tokio::time::sleep(wait.min(longest_delay)) => {}
            }
        }
    })
}

#[cfg(test)]
#[path = "web_search_auto_tests.rs"]
mod tests;
