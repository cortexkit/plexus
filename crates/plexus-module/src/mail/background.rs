use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use plexus_core::mail_limit::{OwnerSnapshot, OwnerState};
use plexus_mail::{
    look::{self, Clock, LookResult},
    store::MatchChange,
};
use serde_json::{json, Value};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::ModuleState;

use super::{registry::Residence, Binding, Feature, Service};

const REFRESH_RETRY: Duration = Duration::from_secs(3);
const REFRESH_FALLBACK: Duration = Duration::from_secs(30);
const LOOK_FALLBACK: Duration = Duration::from_secs(30);

pub(crate) fn spawn(state: Arc<ModuleState>, mut stop: mpsc::Receiver<()>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(mail) = state.runtime.mail.clone() else {
            return;
        };
        tokio::select! {
            _ = stop.recv() => {},
            _ = refresh(&mail) => {},
            _ = looks(&mail, &state) => {},
        }
    })
}

async fn refresh(mail: &Arc<Service>) {
    loop {
        let service = mail.clone();
        let current = tokio::task::spawn_blocking(move || service.refresh_once())
            .await
            .unwrap_or(false);
        tokio::select! {
            _ = mail.refresh.notified() => {},
            _ = tokio::time::sleep(if current { REFRESH_FALLBACK } else { REFRESH_RETRY }) => {},
        }
    }
}

async fn looks(mail: &Arc<Service>, state: &ModuleState) {
    let mut changed = mail.changed.subscribe();
    let mut previous = mail.clock.now_ms();
    loop {
        let service = mail.clone();
        let (delay, changes) = tokio::task::spawn_blocking(move || service.look_once(previous))
            .await
            .unwrap_or((LOOK_FALLBACK, Vec::new()));
        previous = mail.clock.now_ms();
        for change in changes {
            let _ = state
                .runtime
                .route_facts
                .publish_mail_matches(&mail.identity.module_id, &hint(&change))
                .await;
        }
        tokio::select! {
            _ = changed.changed() => {},
            _ = tokio::time::sleep(delay) => {},
        }
    }
}

pub(super) fn hint(change: &MatchChange) -> Value {
    json!({"change_id": change.change_id, "assignment_id": change.assignment_id, "revision": change.revision})
}

impl Service {
    pub(super) fn refresh_once(&self) -> bool {
        let Ok(book) = self.book.lock() else {
            return false;
        };
        let generation = book.generation;
        drop(book);
        let feature = self.registry.feature();
        let Ok(mut book) = self.book.lock() else {
            return false;
        };
        if book.generation != generation {
            return false;
        }
        book.feature = feature;
        if feature != Feature::Advertised {
            book.ready.clear();
            drop(book);
            self.signal();
            return feature == Feature::Absent
                && self
                    .engine
                    .apply_mail_limits(OwnerSnapshot::NoFeature)
                    .is_ok();
        }
        drop(book);

        // Limits are applied and confirmed below without the plugin, too, and
        // also when nobody can say whether it's there. Only the sign-ins
        // aren't needed then.
        let present = self.plugin_present();
        let sign_ins = match present {
            Ok(true) => self.sign_ins(),
            Ok(false) => Ok(Vec::new()),
            Err(why) => Err(why),
        };
        let bound = sign_ins
            .as_ref()
            .map_err(|why| *why)
            .and_then(|rows| match present {
                Ok(true) => self.bound_account(rows),
                _ => Ok(None),
            });
        // A proven replacement can erase old account data even while the
        // registry is stale. An absent or failed vault answer proves nothing.
        if let Ok(Some(bound)) = &bound {
            let inventory = self.store.lock().ok().and_then(|store| store.clone());
            if let Some(store) = inventory {
                if self.remove_replaced(&store, bound).is_err() {
                    self.clear_ready(generation);
                    return false;
                }
            }
        }

        let Ok(group) = self.engine.store().fleet_last_group() else {
            self.clear_ready(generation);
            return false;
        };
        let (restrictions, position, state) = self.registry.restrictions(group.as_deref());
        let complete = position.is_some();
        if self
            .engine
            .apply_mail_limits(OwnerSnapshot::Restrictions {
                entries: &restrictions,
                // A list that isn't current has all its pages only when the
                // owner is offline.
                complete: complete || state == OwnerState::Offline,
                state,
                group: group.as_deref(),
            })
            .is_err()
        {
            self.clear_ready(generation);
            return false;
        }
        let acknowledged: BTreeSet<_> = restrictions
            .iter()
            .filter(|row| {
                (row.broad_access_restricted || complete)
                    && self.local_limit(
                        &row.agent_id,
                        &row.restriction_revision,
                        row.broad_access_restricted,
                    )
                    && self.registry.ack(row)
            })
            .map(|row| row.agent_id.as_str())
            .collect();
        let Ok(present) = present else {
            self.clear_ready(generation);
            return false;
        };
        if let Ok(mut book) = self.book.lock() {
            if book.generation != generation {
                return false;
            }
            book.plugin_present = present;
            if !present {
                book.ready.clear();
            }
        } else {
            return false;
        }
        if !present {
            self.signal();
            return self.erase_uninstalled();
        }
        let Some(position) = position else {
            self.clear_ready(generation);
            return false;
        };
        let Ok(store) = self.open_store() else {
            self.clear_ready(generation);
            return false;
        };
        let mut complete = true;
        let mut ready = BTreeSet::new();
        let mut routes = BTreeMap::new();
        for restriction in &restrictions {
            let Some(access) = self.registry.access(&restriction.agent_id) else {
                complete = false;
                continue;
            };
            if access.log_position != position {
                // A fresh answer at a different registry log position cannot finish this round.
                // In particular, do not remove an assignment while the owner is moving it.
                self.clear_ready(generation);
                return false;
            }
            if access.restriction_revision != restriction.restriction_revision
                || access.broad_access_restricted != restriction.broad_access_restricted
                || (!access.broad_access_restricted && !access.assignments.is_empty())
            {
                complete = false;
                continue;
            }
            let mut agent_routes = BTreeMap::new();
            let residence = access.residence();
            for assignment in access.assignments {
                let active = assignment.state == "active";
                let history = assignment.history();
                if !assignment
                    .row
                    .here(&self.identity.computer_id, &self.identity.module_id)
                    || (active && history.is_none())
                    || routes.contains_key(&assignment.row.assignment_id)
                {
                    self.clear_ready(generation);
                    return false;
                }
                let Ok(account) = store.account_for_address(&assignment.address_id) else {
                    self.clear_ready(generation);
                    return false;
                };
                let signed_in = account.as_ref().is_some_and(|id| {
                    bound.as_ref().is_ok_and(|bound| bound.as_ref() == Some(id))
                        && sign_ins.as_ref().is_ok_and(|rows| {
                            rows.iter().any(|sign_in| {
                                sign_in.account_id.as_ref() == Some(id)
                                    && sign_in.address.as_ref().is_some_and(|address| {
                                        address.eq_ignore_ascii_case(&assignment.row.address)
                                    })
                            })
                        })
                });
                agent_routes.insert(
                    assignment.row.assignment_id.clone(),
                    Binding {
                        row: assignment.row,
                        address_id: assignment.address_id,
                        history,
                        account,
                        active,
                        state_code: assignment.state,
                        residence,
                        signed_in,
                    },
                );
            }
            routes.extend(agent_routes);
            if acknowledged.contains(restriction.agent_id.as_str()) && bound.is_ok() {
                ready.insert(restriction.agent_id.clone());
            }
        }

        let Ok(mut book) = self.book.lock() else {
            return false;
        };
        if book.generation != generation {
            return false;
        }
        if let Ok(Some(bound)) = &bound {
            if self.remove_replaced(&store, bound).is_err() {
                book.ready.clear();
                return false;
            }
        }
        let Ok(inventory) = store.assignments() else {
            book.ready.clear();
            return false;
        };
        let prior: BTreeMap<_, _> = inventory
            .iter()
            .map(|row| (row.assignment_id.as_str(), row))
            .collect();
        if complete && bound.is_ok() {
            for binding in &inventory {
                if !routes
                    .get(&binding.assignment_id)
                    .is_some_and(|route| route.account.as_ref() == Some(&binding.account_id))
                    && store
                        .end_assignment(&binding.assignment_id, &binding.revision)
                        .is_err()
                {
                    book.ready.clear();
                    return false;
                }
            }
        }
        for route in routes.values_mut() {
            if !route.active || !route.signed_in || !ready.contains(&route.row.agent_id) {
                continue;
            }
            let (Some(account), Some(history)) = (&route.account, &route.history) else {
                continue;
            };
            let previous = prior
                .get(route.row.assignment_id.as_str())
                .filter(|row| row.account_id == *account);
            if store
                .apply_assignment(
                    account,
                    &route.row.assignment_id,
                    previous.map(|row| row.revision.as_str()),
                    history,
                    self.clock.now_ms(),
                )
                .is_err()
            {
                ready.remove(&route.row.agent_id);
            }
        }
        if complete {
            book.ever_complete = true;
        } else {
            // Stale users keep their old rows for looking, never for releasing.
            // A current user does not inherit obsolete offers for its old routes.
            for (id, route) in &book.routes {
                if !ready.contains(&route.row.agent_id) {
                    routes.entry(id.clone()).or_insert_with(|| route.clone());
                }
            }
        }
        if book.routes != routes || book.ready != ready {
            book.generation = book.generation.wrapping_add(1);
            book.routes = routes;
            book.ready = ready;
            drop(book);
            self.signal();
        }
        complete && bound.is_ok() && acknowledged.len() == restrictions.len()
    }

    fn remove_replaced(
        &self,
        store: &plexus_mail::store::Store,
        current_account: &str,
    ) -> Result<(), plexus_mail::store::StoreError> {
        let inventory = store.assignments()?;
        let gone: BTreeSet<_> = inventory
            .iter()
            .map(|row| &row.account_id)
            .filter(|account| account.as_str() != current_account)
            .collect();
        for account in gone {
            store.remove_account(account)?;
        }
        Ok(())
    }

    fn erase_uninstalled(&self) -> bool {
        // Do not reopen an erased file. Let any operation holding an old store
        // finish before unlinking it, while the plugin-present gate is closed.
        if self.directory.join(plexus_mail::store::FILE_NAME).exists() && self.open_store().is_err()
        {
            return false;
        }
        let Ok(mut store) = self.store.lock() else {
            return false;
        };
        let Some(opened) = store.take() else {
            return true;
        };
        match Arc::try_unwrap(opened) {
            Ok(opened) => opened.delete_everything().is_ok(),
            Err(in_use) => {
                *store = Some(in_use);
                false
            }
        }
    }

    fn clear_ready(&self, generation: u64) {
        if let Ok(mut book) = self.book.lock() {
            if book.generation == generation && !book.ready.is_empty() {
                book.ready.clear();
                book.generation = book.generation.wrapping_add(1);
                drop(book);
                self.signal();
            }
        }
    }

    pub(super) fn look_once(&self, last_pass_ms: i64) -> (Duration, Vec<MatchChange>) {
        let Ok(store) = self.read_store() else {
            return (LOOK_FALLBACK, Vec::new());
        };
        let Ok(book) = self.book.lock() else {
            return (LOOK_FALLBACK, Vec::new());
        };
        let generation = book.generation;
        let mut accounts = BTreeMap::<_, Vec<_>>::new();
        for binding in book.routes.values() {
            if let Some(account) = binding.account.as_ref().filter(|_| {
                binding.active
                    && binding.signed_in
                    && binding.residence == Residence::Here
                    && book.ready.contains(&binding.row.agent_id)
            }) {
                accounts
                    .entry(account.clone())
                    .or_default()
                    .push(binding.clone());
            }
        }
        drop(book);
        let now = self.clock.now_ms();
        // A sleeping computer misses repeated short wakes. Do one catch-up
        // pass; look::run still honors a project quota refusal.
        let woke = now.saturating_sub(last_pass_ms) > 90_000;
        let mut next = now.saturating_add(LOOK_FALLBACK.as_millis() as i64);
        let mut changes = Vec::new();
        let mut changed_state = false;
        for (account, bindings) in accounts {
            let Ok(Some(status)) = store.status(&account) else {
                continue;
            };
            if let Some(at) = status.next_look_ms.filter(|at| *at > now && !woke) {
                next = next.min(at);
                continue;
            }
            let Ok(sign_ins) = self.sign_ins() else {
                continue;
            };
            match self.bound_account(&sign_ins) {
                Ok(Some(ref id)) if id == &account => {}
                Ok(Some(id)) => {
                    self.invalidate();
                    let _ = self.remove_replaced(&store, &id);
                    continue;
                }
                _ => continue,
            }
            let selected: BTreeMap<_, _> = bindings
                .iter()
                .filter_map(|binding| {
                    let proof = self.fresh(binding, generation, true).ok()?;
                    Some((binding.row.assignment_id.as_str(), (binding, proof)))
                })
                .collect();
            let Some((assignment_id, _)) = selected.first_key_value() else {
                continue;
            };
            let mut client = self.client(assignment_id, false);
            let still_current = || {
                self.book
                    .lock()
                    .is_ok_and(|book| book.generation == generation)
            };
            client.allowed = Some(&still_current);
            match look::run_selected(
                &store,
                &mut client,
                &self.clock,
                &account,
                woke,
                |id, rev| {
                    selected
                        .get(id)
                        .is_some_and(|(binding, _)| binding.row.revision == rev)
                },
                || {
                    selected.values().all(|(binding, before)| {
                        self.fresh(binding, generation, true)
                            .is_ok_and(|after| &after == before)
                    })
                },
            ) {
                Ok(LookResult::Finished {
                    changes: committed, ..
                }) => {
                    if let Ok(book) = self.book.lock() {
                        changes.extend(committed.into_iter().filter(|change| {
                            if book.generation != generation {
                                return false;
                            }
                            book.routes.get(&change.assignment_id).is_some_and(|route| {
                                book.ready.contains(&route.row.agent_id)
                                    && route.row.revision == change.revision
                            })
                        }));
                    }
                }
                Err(look::Error::AccountGone) => self.account_gone(&account, &store),
                _ => {}
            }
            if let Ok(Some(updated)) = store.status(&account) {
                changed_state |= status != updated;
                if let Some(at) = updated.next_look_ms {
                    next = next.min(at);
                }
            }
        }
        if changed_state {
            self.signal();
        }
        let delay = Duration::from_millis(next.saturating_sub(self.clock.now_ms()).max(250) as u64);
        (delay, changes)
    }
}
