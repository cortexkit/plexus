//! Keep this computer's GitHub bots in line with the vault: read its view of
//! which bot has which repository, and give each bot what it lacks here.

use crate::{blocking_section, ModuleState};
use plexus_core::agent_registry::BotResidence;
use plexus_core::credentials::{CkcredRoutePeer, CkcredWatch};
use plexus_core::github::bot_permissions::vault_view::{
    self, ActiveBotGrants, ReadFailure, WatchNotice,
};
use plexus_core::github::bot_permissions::{check_github, ApplyPlan, CheckedGitHub};
use plexus_core::github::vocabulary;
use plexus_core::manifest::AppManifest;
use plexus_core::storage::github_bot_grants::{BindingsKept, VaultView};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

mod tokens;
pub(crate) use tokens::configure_tokens;

pub(crate) const BACKSTOP_INTERVAL: Duration = Duration::from_secs(15 * 60);
const WATCH_RETRY: Duration = Duration::from_secs(30);
/// A restart of Agents and Projects takes some seconds and is no news.
const RESIDENCE_NOTE_AFTER: Duration = Duration::from_secs(120);
const GITHUB_CATALOG: &str = "github_rest";
const HEALTH_PLAN_MAX_BYTES: usize = 16 * 1024;
const VAULT_TOO_OLD: &str = "GitHub bots don't work on this computer: Credential Vault is too old \
                             for this version. Update it.";

#[derive(Default)]
pub(crate) struct Wakes {
    pub(crate) read: Notify,
    pub(crate) catalog: Notify,
}

/// The carried rules compared with the installed GitHub catalog. What they
/// don't serve is known when Plexus is built, so health shows it and no line is
/// logged.
struct Checked {
    github: CheckedGitHub,
    catalog: Arc<AppManifest>,
}

impl Checked {
    fn new(catalog: &Arc<AppManifest>) -> Self {
        Self {
            github: check_github(vocabulary::rules(), &catalog.actions_baseline),
            catalog: Arc::clone(catalog),
        }
    }
}

#[derive(Default)]
pub(crate) struct Snapshot {
    view: VaultView,
    /// The generation of the last view that the vault gave.
    generation: Option<u64>,
    checked: Option<Checked>,
    catalog_unreadable: bool,
    /// Why the vault's last answer couldn't be read, as a code.
    vault_unreadable: Option<String>,
    /// What is still to do for the bots here, as health shows it.
    plan: Option<Value>,
    apply_failed: bool,
    logged_conflicts: BTreeSet<String>,
    view_error: Option<String>,
    /// What a person should know about the vault's view, or none for something
    /// that goes away by itself.
    view_note: Option<crate::health::Finding>,
    /// The last view waits for Agents and Projects to say where a listed Fonso
    /// lives.
    residence_unknown: bool,
    /// A Fonso whose bot was refused because Agents and Projects couldn't say
    /// where it lives, and since when.
    unplaced: Option<(String, Instant)>,
    token_legs: tokens::LegCounts,
    pub(crate) imports: ImportStatus,
}

#[derive(Default, Serialize)]
pub(crate) struct ImportStatus {
    /// How many Apps the vault's last list had. The lists below have ten names
    /// at most, so only this tells whether one is missing.
    pub(crate) listed: usize,
    pub(crate) imported: Vec<String>,
    pub(crate) pending: Vec<ImportIssue>,
    pub(crate) conflicts: Vec<ImportIssue>,
    /// What a person should know about them, a sentence each.
    #[serde(skip)]
    pub(crate) notes: Vec<crate::health::Finding>,
}

#[derive(Serialize)]
pub(crate) struct ImportIssue {
    pub(crate) slug: String,
    pub(crate) reason: &'static str,
}

impl Snapshot {
    pub(crate) fn findings(&self) -> impl Iterator<Item = crate::health::Finding> + '_ {
        self.view_note
            .iter()
            .chain(&self.imports.notes)
            .cloned()
            .chain(
                self.unplaced
                    .as_ref()
                    .map(|(_, since)| since.elapsed())
                    .filter(|elapsed| *elapsed >= RESIDENCE_NOTE_AFTER)
                    .map(residence_note),
            )
    }

    pub(crate) fn status(&self) -> Value {
        let mut status = json!({
            "state": self.view,
            "generation": self.generation,
            "rules": self.checked.as_ref().map(|checked| json!({
                "sha256": vocabulary::rules().sha256,
                "unserved": checked.github.unserved,
            })),
            "plan": self.plan.clone().unwrap_or_else(|| json!({"agents": [], "unchanged_agents": 0})),
            "imports": self.imports,
            "token_legs": self.token_legs,
            "notes": self.findings().map(|finding| finding.text).collect::<Vec<_>>(),
        });
        if self.apply_failed {
            status["error"] = json!("store_failure");
        }
        if let Some(code) = &self.vault_unreadable {
            status["vault_refusal"] = json!(code);
        }
        status
    }

    /// Returns whether the store recovered and a fresh vault read is due.
    fn observe_catalog(&mut self, catalog: Option<&Arc<AppManifest>>) -> bool {
        let was_unreadable = std::mem::replace(&mut self.catalog_unreadable, catalog.is_none());
        let Some(catalog) = catalog else {
            if !was_unreadable {
                tracing::warn!(
                    target: "governance",
                    "stored GitHub catalog is unreadable; keeping the last check of the bot rules, if any"
                );
            }
            return false;
        };
        // cached_manifest checks the stored content hash on every call and
        // reuses the Arc while the hash is unchanged.
        if !self
            .checked
            .as_ref()
            .is_some_and(|checked| Arc::ptr_eq(&checked.catalog, catalog))
        {
            self.checked = Some(Checked::new(catalog));
        }
        was_unreadable
    }

    /// Log a new error about the vault's view, and tell the person if they can
    /// do something about it.
    fn view_failed(&mut self, error: Option<String>, note: Option<crate::health::Finding>) {
        if error != self.view_error {
            if let Some(error) = &error {
                tracing::warn!(
                    target: "governance",
                    %error,
                    "could not reconcile vault bot grants"
                );
            }
            self.view_error = error;
        }
        self.view_note = note;
    }

    fn serves_kind(&self, kind: &str) -> Option<bool> {
        self.checked
            .as_ref()
            .map(|checked| checked.github.serves_kind(kind))
    }
}

fn snapshot(state: &ModuleState) -> std::sync::MutexGuard<'_, Snapshot> {
    state
        .health
        .bot_permissions
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Give the bots what they lack here, if the vault's view allows it now, and
/// show health what is left.
fn update_apply(state: &ModuleState) {
    let (served, ready) = {
        let snapshot = snapshot(state);
        (
            snapshot
                .checked
                .as_ref()
                .map(|checked| checked.github.clone()),
            snapshot.view == VaultView::Current && !snapshot.catalog_unreadable,
        )
    };
    let Some(served) = served else { return };
    let mut plan = state.store().bot_permissions_preview(&served);
    let attempted = ready && plan.as_ref().is_ok_and(ApplyPlan::has_eligible_agents);
    let mut left = None;
    if attempted {
        left = plan.ok();
        plan = state.store().apply_bot_permissions(&served);
    }
    let mut snapshot = snapshot(state);
    let failed = match plan {
        Ok(plan) => {
            if attempted || !plan.has_eligible_agents() {
                snapshot.apply_failed = false;
            }
            left = Some(plan);
            None
        }
        Err(error) => Some(error),
    };
    if let Some(plan) = left {
        let conflicts: BTreeSet<_> = plan
            .agents
            .iter()
            .flat_map(|agent| {
                agent
                    .conflicts
                    .iter()
                    .map(|conflict| format!("agent {:?}: {:?}", agent.agent, conflict))
            })
            .collect();
        for conflict in conflicts.difference(&snapshot.logged_conflicts) {
            tracing::warn!(target: "governance", %conflict, "a GitHub bot can't get its permissions here");
        }
        snapshot.logged_conflicts = conflicts;
        snapshot.plan = Some(health_plan(&plan));
    }
    if let Some(error) = failed {
        if !snapshot.apply_failed {
            tracing::warn!(target: "governance", %error, "could not give the GitHub bots their permissions");
        }
        snapshot.apply_failed = true;
    }
}

fn health_plan(plan: &ApplyPlan) -> Value {
    let mut agents = Vec::new();
    let mut remaining = HEALTH_PLAN_MAX_BYTES;
    let mut omitted = 0;
    for row in plan.agents.iter().filter(|row| row.changed()) {
        let entry = json!({
            "agent": row.agent, "handle": row.handle, "add_selectors": row.add_selectors,
            "allow_policies": row.allow_policies, "held": row.held, "conflicts": row.conflicts,
        });
        let bytes = entry.to_string().len() + 1;
        if let Some(left) = remaining.checked_sub(bytes) {
            agents.push(entry);
            remaining = left;
        } else {
            omitted += 1;
        }
    }
    let mut status = json!({"agents": agents, "unchanged_agents": plan.unchanged_agents});
    if omitted != 0 {
        status["omitted_agents"] = json!(omitted);
    }
    status
}

fn read_catalog(state: &ModuleState) -> Option<Arc<AppManifest>> {
    state.store().cached_manifest(GITHUB_CATALOG).ok()
}

/// What a person has to know when bots have been refused for this long. It
/// doesn't degrade: the fault isn't here, and Agents and Projects doesn't give
/// the GitHub watching role to a degraded computer.
pub(super) fn residence_note(elapsed: Duration) -> crate::health::Finding {
    crate::health::Finding::note(
        format!(
            "at least one GitHub bot can't write on this computer: for {} s Agents and Projects \
             hasn't said where its Fonso lives",
            elapsed.as_secs()
        ),
        plexus_core::causes::Why::BotHomeUnknown {
            elapsed_ms: elapsed.as_millis() as u64,
        },
    )
}

/// What a person has to know when the vault's view wasn't applied in full.
pub(super) fn grants_note(kept: &BindingsKept) -> Option<crate::health::Finding> {
    use crate::health::Finding;
    use plexus_core::causes::{Names, Thing, Why};

    match kept {
        // It is asked again within half a minute.
        BindingsKept::ResidenceUnknown { .. } => None,
        BindingsKept::Refused(reason) => Some(Finding::note(
            format!(
                "new permissions for GitHub bots don't take effect on this computer yet: {reason}"
            ),
            Why::BotPermissionsWaiting,
        )),
        BindingsKept::SeveralOwners { agent, owners } => Some(Finding::note(
            format!(
            "the GitHub bot of {agent} has permissions for repositories of several owners ({}), \
             so nothing changes for it; remove the ones that are no longer right on the \
             Permissions page",
            owners.join(", ")
        ),
            Why::BotHasSeveralOwners {
                fonso: Thing {
                    id: agent.clone(),
                    name: None,
                },
                owners: Names::from_names(owners.iter().map(String::as_str)),
            },
        )),
    }
}

/// Read this computer's vault and apply the result to this computer's store.
/// Fonsos can live on any computer, so every computer does this for its own.
/// Returns whether the vault can also announce changes.
fn refresh(state: &ModuleState, peer: &dyn CkcredRoutePeer) -> bool {
    let reply = vault_view::read_active(peer);
    let supported = !matches!(reply, Err(ReadFailure::Unsupported));
    let catalog = read_catalog(state);
    snapshot(state).observe_catalog(catalog.as_ref());
    let unreadable = match &reply {
        Err(ReadFailure::Unreadable(code)) => Some(code.clone()),
        _ => None,
    };
    match reply {
        Ok(active) => apply_view(state, &active),
        Err(ReadFailure::Unsupported | ReadFailure::NotInGrantsMode) => lose_view(state),
        // The last view goes on until the vault answers again.
        Err(ReadFailure::Unreadable(_)) => {}
    }
    {
        let mut snapshot = snapshot(state);
        if let Some(code) = unreadable
            .as_ref()
            .filter(|_| unreadable != snapshot.vault_unreadable)
        {
            tracing::warn!(
                target: "governance",
                refusal_code = %code,
                "vault bot grants read failed; keeping the last view, if any"
            );
        }
        snapshot.vault_unreadable = unreadable;
    }
    update_apply(state);
    supported
}

fn apply_view(state: &ModuleState, active: &ActiveBotGrants) {
    const WORK: &str = "binding from the vault";
    let placements = crate::bot_setup::Placements::new(state, WORK);
    let kept = match state.store().observe_github_bot_grants(active, &|agent| {
        let residence = placements.residence(agent);
        let skipped = match residence {
            BotResidence::Local => None,
            BotResidence::Unavailable => Some("its residence is unknown"),
            BotResidence::NotHere => Some("Agents and Projects doesn't list it here"),
            _ => Some("it lives elsewhere"),
        };
        crate::bot_setup::note(state, WORK, agent, skipped);
        residence
    }) {
        Ok(result) => result.err(),
        Err(error) => Some(BindingsKept::Refused(error.to_string())),
    };
    let mut snapshot = snapshot(state);
    snapshot.view = state.store().github_vault_view();
    snapshot.generation = Some(active.generation);
    snapshot.residence_unknown = matches!(kept, Some(BindingsKept::ResidenceUnknown { .. }));
    let note = kept.as_ref().and_then(grants_note);
    snapshot.view_failed(kept.map(|kept| kept.to_string()), note);
}

/// The vault has no view to give. That is a fault only where a bot waits for
/// it, so a computer without one stays quiet.
fn lose_view(state: &ModuleState) {
    state.store().lose_github_vault_view();
    let has_bot = state
        .store()
        .github_manifest_handles()
        .is_ok_and(|bots| !bots.is_empty());
    let mut snapshot = snapshot(state);
    snapshot.view = VaultView::Waiting;
    snapshot.generation = None;
    snapshot.residence_unknown = false;
    snapshot.view_failed(
        has_bot.then(|| "the vault doesn't answer with its bot grants".to_owned()),
        has_bot.then(vault_too_old_note),
    );
}

/// This Fonso's bot was refused because nobody could say where the Fonso lives.
/// Most likely that goes for every bot here, so asking again for one is enough.
pub(crate) fn residence_missing(state: &ModuleState, agent: &str) {
    snapshot(state)
        .unplaced
        .get_or_insert_with(|| (agent.to_owned(), Instant::now()));
}

/// Ask again where that Fonso lives. A bot that is still refused afterwards
/// brings the next question itself.
fn recheck_residence(state: &ModuleState) {
    let Some((agent, _)) = snapshot(state).unplaced.clone() else {
        return;
    };
    // The answer can take seconds, so health isn't locked meanwhile.
    if state.runtime.agent_registry.bot_residence(&agent) != BotResidence::Unavailable {
        snapshot(state).unplaced = None;
    }
}

pub(super) fn vault_too_old_note() -> crate::health::Finding {
    crate::health::Finding::note(VAULT_TOO_OLD, plexus_core::causes::Why::VaultTooOld)
}

/// The 30-second maintenance check. Returns whether to read the vault again:
/// the stored catalog recovered, or the last view still waits for an answer
/// from Agents and Projects.
fn recheck_catalog(state: &ModuleState) -> bool {
    let catalog = read_catalog(state);
    let mut snapshot = snapshot(state);
    let recovered = snapshot.observe_catalog(catalog.as_ref());
    recovered || snapshot.residence_unknown
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    stop: mpsc::Receiver<()>,
    wakes: Arc<Wakes>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run(state, stop, wakes))
}

async fn run(state: Arc<ModuleState>, mut stop: mpsc::Receiver<()>, wakes: Arc<Wakes>) {
    let Some(shared_peer) = state.runtime.vault_peer.clone() else {
        return;
    };
    let peer = shared_peer.as_ref();
    let mut watch: Option<CkcredWatch> = None;
    let mut next_watch_attempt = Instant::now();
    let mut subscribe = blocking_section(|| refresh(&state, peer));

    loop {
        tokio::select! {
            biased;
            _ = stop.recv() => return,
            _ = wakes.read.notified() => {
                subscribe = blocking_section(|| refresh(&state, peer));
                if !subscribe { watch = None; }
            },
            _ = wakes.catalog.notified() => {
                blocking_section(|| recheck_residence(&state));
                if blocking_section(|| recheck_catalog(&state)) {
                    wakes.read.notify_one();
                } else { blocking_section(|| update_apply(&state)); }
            },
            _ = state.health.bot_permissions_wake.notified() => {
                blocking_section(|| update_apply(&state));
            },
            event = async {
                match watch.as_mut() {
                    Some(watch) => watch.events.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match event.map(WatchNotice::decode) {
                    Some(Ok(_)) => {
                        // The notice carries no bindings, and the first one
                        // comes without a change, so always read again.
                        subscribe = blocking_section(|| refresh(&state, peer));
                        if !subscribe { watch = None; }
                        // What the vault refused before may be possible now.
                        if state.store().github_vault_view() == VaultView::Current {
                            state.runtime.manifest_binding_wake.notify_one();
                        }
                    }
                    Some(Err(ReadFailure::Unsupported)) => {
                        // Keep reading at the backstop, in case this vault can
                        // answer before it can announce.
                        watch = None;
                        subscribe = false;
                    }
                    Some(Err(_)) | None => watch = None,
                }
            },
            _ = tokio::time::sleep_until(next_watch_attempt), if subscribe && watch.is_none() => {
                next_watch_attempt = Instant::now() + WATCH_RETRY;
                // The watch also ends when plexus is stopped, just before this
                // task hears of the stop.
                let peer = Arc::clone(&shared_peer);
                let Some(opened) =
                    crate::unless_stopped(&mut stop, move || peer.watch_bot_grants()).await
                else {
                    return;
                };
                watch = opened.ok();
            },
        }
    }
}

#[cfg(test)]
mod tests;
