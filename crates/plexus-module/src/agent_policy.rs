//! Read and check the signed policy, and reconcile eligible GitHub agents when enabled.

use crate::{blocking_section, ModuleState};
use plexus_core::agent_registry::BotResidence;
use plexus_core::credentials::{CkcredRoutePeer, CkcredWatch};
use plexus_core::github::agent_policy::bot_grants;
use plexus_core::github::agent_policy::{
    check_github, read_active, ActivePolicy, ApplyPlan, CheckedGitHub, PolicyRollout, ReadFailure,
    WatchNotice,
};
use plexus_core::github::vocabulary;
use plexus_core::manifest::AppManifest;
use plexus_core::storage::github_bot_grants::{BindingsKept, RoutingMode};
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
const GITHUB_CATALOG: &str = "github_rest";
const HEALTH_PLAN_MAX_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub(crate) struct Wakes {
    pub(crate) read: Notify,
    pub(crate) catalog: Notify,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Observation {
    Absent,
    None,
    Loaded,
    #[default]
    Unreadable,
}

struct Checked {
    active: Arc<ActivePolicy>,
    github: CheckedGitHub,
    catalog: Arc<AppManifest>,
    logged_unserved: BTreeSet<String>,
}

impl Checked {
    fn new(active: ActivePolicy, catalog: Arc<AppManifest>) -> Self {
        let github = check_github(&active.policy, &catalog.actions_baseline);
        Self {
            active: Arc::new(active),
            github,
            catalog,
            logged_unserved: BTreeSet::new(),
        }
    }

    fn check_new_catalog(&mut self, catalog: &Arc<AppManifest>) {
        // cached_manifest checks the stored content hash on every call and
        // reuses the Arc while the hash is unchanged.
        if !Arc::ptr_eq(&self.catalog, catalog) {
            self.github = check_github(&self.active.policy, &catalog.actions_baseline);
            self.catalog = Arc::clone(catalog);
        }
    }

    fn log_unserved(&mut self) {
        let version = self.active.policy.version;
        for unserved in &self.github.unserved {
            if self.logged_unserved.insert(unserved.name.clone()) {
                tracing::warn!(
                    target: "governance",
                    version,
                    name = %unserved.name,
                    reason = unserved.reason,
                    "agent policy version does not serve an entry"
                );
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Snapshot {
    observation: Observation,
    checked: Option<Checked>,
    /// The carried GitHub vocabulary, checked like a policy. It gives the rules
    /// once the vault decides by its own bot grants. What it doesn't serve is
    /// known when Plexus is built, so health shows it and no line is logged.
    vocabulary: Option<Checked>,
    catalog_unreadable: bool,
    logged_absence: bool,
    last_reply_was_none: bool,
    last_rollout: Option<PolicyRollout>,
    current_reply: bool,
    apply: Option<Value>,
    apply_failed: bool,
    logged_conflicts: BTreeSet<String>,
    grants_apply_error: Option<String>,
    /// `grants_apply_error` as a sentence for health, or none for an error that
    /// goes away by itself.
    grants_note: Option<String>,
    /// The last vault view waits for Agents and Projects to say where a listed
    /// Fonso lives.
    residence_unknown: bool,
    token_legs: tokens::LegCounts,
    pub(crate) imports: ImportStatus,
}

#[derive(Default, Serialize)]
pub(crate) struct ImportStatus {
    pub(crate) imported: Vec<String>,
    pub(crate) pending: Vec<ImportIssue>,
    pub(crate) conflicts: Vec<ImportIssue>,
    /// What a person should know about them, a sentence each.
    #[serde(skip)]
    pub(crate) notes: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct ImportIssue {
    pub(crate) slug: String,
    pub(crate) reason: &'static str,
}

impl Snapshot {
    pub(crate) fn status(&self) -> Value {
        let checked = self.checked.as_ref();
        let state = if self.catalog_unreadable {
            Observation::Unreadable
        } else {
            self.observation
        };
        json!({
            "state": state,
            "version": checked.map(|c| c.active.policy.version),
            "policy_sha256": checked.map(|c| &c.active.policy_sha256),
            "served": checked.map_or(&[][..], |c| c.github.served.as_slice()),
            "unserved": checked.map_or(&[][..], |c| c.github.unserved.as_slice()),
            "vocabulary": self.vocabulary.as_ref().map(|carried| json!({
                "sha256": carried.active.policy_sha256,
                "unserved": carried.github.unserved,
            })),
            "apply": self.apply.clone().unwrap_or_else(empty_apply_status),
            "imports": self.imports,
            "token_legs": self.token_legs,
            "notes": self.grants_note.iter().chain(&self.imports.notes).collect::<Vec<_>>(),
        })
    }

    fn observe(
        &mut self,
        reply: Result<Option<ActivePolicy>, ReadFailure>,
        catalog: Option<&Arc<AppManifest>>,
    ) {
        self.observe_vault(reply, catalog);
        // The catalog can change even when the vault returns older policy data
        // or no readable reply. Recheck only the retained version in that case.
        self.observe_catalog(catalog);
    }

    fn observe_vault(
        &mut self,
        reply: Result<Option<ActivePolicy>, ReadFailure>,
        catalog: Option<&Arc<AppManifest>>,
    ) {
        self.current_reply = false;
        let previously_none =
            std::mem::replace(&mut self.last_reply_was_none, matches!(reply, Ok(None)));
        match reply {
            Err(ReadFailure::Unsupported) => {
                if !self.logged_absence {
                    tracing::info!(target: "governance", "vault does not serve agent policy");
                    self.logged_absence = true;
                }
                self.observation = Observation::Absent;
            }
            Err(ReadFailure::Unreadable) => self.unreadable(),
            Ok(None) => {
                if let Some(checked) = &self.checked {
                    if !previously_none {
                        let version = checked.active.policy.version;
                        tracing::warn!(
                            target: "governance",
                            version,
                            "vault reports no active policy; keeping the last version"
                        );
                    }
                } else {
                    self.observation = Observation::None;
                }
            }
            Ok(Some(active)) => {
                let version = active.policy.version;
                if let Some(checked) = &self.checked {
                    let previous = &checked.active;
                    if version < previous.policy.version {
                        return;
                    }
                    if version == previous.policy.version {
                        if active.policy_sha256 == previous.policy_sha256
                            && active.manifest_version == previous.manifest_version
                        {
                            self.observe_rollout(&active);
                            self.observation = Observation::Loaded;
                            self.current_reply = true;
                        } else {
                            self.unreadable();
                        }
                        return;
                    }
                }
                if let Some(catalog) = catalog {
                    self.observe_rollout(&active);
                    self.checked = Some(Checked::new(active, Arc::clone(catalog)));
                    self.observation = Observation::Loaded;
                    self.current_reply = true;
                } else {
                    // The catalog must be readable before a version becomes
                    // retained state. Read policy.active again after recovery.
                    self.observation = Observation::Unreadable;
                }
            }
        }
    }

    fn observe_rollout(&mut self, active: &ActivePolicy) {
        let previous = std::mem::replace(&mut self.last_rollout, active.rollout);
        if active.rollout == previous {
            return;
        }
        if let Some(newest) = active.rollout {
            tracing::info!(
                target: "governance",
                active_manifest_version = active.manifest_version,
                active_policy_version = active.policy.version,
                newest_manifest_version = newest.manifest_version,
                newest_policy_version = newest.policy_version,
                "policy rollout in progress"
            );
        } else {
            tracing::info!(target: "governance", "policy rollout cleared");
        }
    }

    /// Returns whether the store recovered and a fresh vault read is due.
    fn observe_catalog(&mut self, catalog: Option<&Arc<AppManifest>>) -> bool {
        let was_unreadable = std::mem::replace(&mut self.catalog_unreadable, catalog.is_none());
        if let Some(catalog) = catalog {
            if let Some(checked) = &mut self.checked {
                checked.check_new_catalog(catalog);
                checked.log_unserved();
            }
            match &mut self.vocabulary {
                Some(vocabulary) => vocabulary.check_new_catalog(catalog),
                None => {
                    let rules = vocabulary::rules();
                    self.vocabulary = Some(Checked::new(rules, Arc::clone(catalog)));
                }
            }
            was_unreadable
        } else {
            if !was_unreadable {
                tracing::warn!(
                    target: "governance",
                    "stored GitHub catalog is unreadable; keeping the last agent policy check, if any"
                );
            }
            false
        }
    }

    fn unreadable(&mut self) {
        if self.observation != Observation::Unreadable {
            tracing::warn!(
                target: "governance",
                "vault policy read failed; keeping the last checked policy, if any"
            );
        }
        self.observation = Observation::Unreadable;
    }

    /// The rules that say which GitHub requests exist in this mode.
    fn rules(&self, mode: RoutingMode) -> Option<&Checked> {
        match mode {
            RoutingMode::Grants => self.vocabulary.as_ref(),
            RoutingMode::Policy | RoutingMode::Fenced => self.checked.as_ref(),
        }
    }

    fn plan_input(&self, mode: RoutingMode) -> Option<(Arc<ActivePolicy>, CheckedGitHub)> {
        self.rules(mode)
            .map(|checked| (Arc::clone(&checked.active), checked.github.clone()))
    }
}

pub(crate) fn preview(state: &ModuleState) -> Result<ApplyPlan, Value> {
    let mode = state.store().github_bot_routing_mode();
    let checked = state
        .health
        .agent_policy
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .plan_input(mode);
    state
        .store()
        .github_policy_preview(
            checked
                .as_ref()
                .map(|(active, github)| (active.as_ref(), github)),
        )
        .map_err(|error| {
            crate::wire::store_failure(
                "agent policy preview",
                "the Fonso policy plan could not be read",
                &error,
            )
        })
}

pub(crate) fn set_enabled(state: &ModuleState, enabled: bool) -> Value {
    match state.store().set_github_policy_apply(enabled) {
        Ok(()) => {
            update_apply(state, false);
            state.health.agent_policy_wake.notify_one();
            json!({"result":{"enabled":enabled}})
        }
        Err(error) => crate::wire::store_failure(
            "agent policy switch",
            "the Fonso policy switch could not be stored",
            &error,
        ),
    }
}

fn update_apply(state: &ModuleState, apply: bool) {
    let mode = state.store().github_bot_routing_mode();
    let (checked, current) = {
        let snapshot = state
            .health
            .agent_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        (
            snapshot.plan_input(mode),
            (snapshot.current_reply || mode == RoutingMode::Grants) && !snapshot.catalog_unreadable,
        )
    };
    let checked = checked
        .as_ref()
        .map(|(active, github)| (active.as_ref(), github));
    let plan = state.store().github_policy_preview(checked);
    let mut failed = None;
    let mut attempted = false;
    let plan = match plan {
        Ok(mut plan) => {
            if let Some(checked) = checked.filter(|_| {
                apply
                    && mode != RoutingMode::Fenced
                    && current
                    && plan.enabled
                    && plan.has_eligible_agents()
            }) {
                attempted = true;
                match state.store().apply_github_policy(checked) {
                    Ok(remaining) => plan = remaining,
                    Err(error) => failed = Some(error),
                }
            }
            Some(plan)
        }
        Err(error) => {
            failed = Some(error);
            None
        }
    };
    let mut snapshot = state
        .health
        .agent_policy
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(plan) = plan {
        if failed.is_none() && (attempted || !plan.enabled || !plan.has_eligible_agents()) {
            snapshot.apply_failed = false;
        }
        let conflicts: BTreeSet<_> = plan
            .agents
            .iter()
            .flat_map(|agent| {
                agent.conflicts.iter().map(|conflict| {
                    format!(
                        "version {:?} agent {:?}: {:?}",
                        plan.version, agent.agent, conflict
                    )
                })
            })
            .collect();
        for conflict in conflicts.difference(&snapshot.logged_conflicts) {
            tracing::warn!(target: "governance", %conflict, "agent policy conflict");
        }
        snapshot.logged_conflicts = conflicts;
        snapshot.apply = Some(health_plan(&plan));
    }
    if let Some(error) = failed {
        if !snapshot.apply_failed {
            tracing::warn!(target: "governance", %error, "could not reconcile agent policy");
        }
        snapshot.apply_failed = true;
    }
    if snapshot.apply_failed {
        snapshot.apply.get_or_insert_with(empty_apply_status)["error"] = json!("store_failure");
    }
}

fn empty_apply_status() -> Value {
    json!({"enabled": false, "applied_version": null,
        "plan": {"agents": [], "unchanged_agents": 0}})
}

fn health_plan(plan: &ApplyPlan) -> Value {
    let mut agents = Vec::new();
    let mut remaining = HEALTH_PLAN_MAX_BYTES;
    let mut omitted = 0;
    for row in plan.agents.iter().filter(|row| row.changed()) {
        let entry = json!({
            "agent": row.agent, "handle": row.handle, "add_selectors": row.add_selectors,
            "remove_selectors": row.remove_selectors, "add_repos": row.add_repos,
            "remove_repos": row.remove_repos, "revoke_grant_ids": row.revoke_grant_ids,
            "held": row.held, "conflicts": row.conflicts,
        });
        let bytes = entry.to_string().len() + 1;
        if let Some(left) = remaining.checked_sub(bytes) {
            agents.push(entry);
            remaining = left;
        } else {
            omitted += 1;
        }
    }
    let mut status = json!({
        "enabled": plan.enabled, "applied_version": plan.applied_version,
        "plan": {"agents": agents, "unchanged_agents": plan.unchanged_agents},
    });
    if omitted != 0 {
        status["plan"]["omitted_agents"] = json!(omitted);
    }
    if !plan.module_layer.is_empty() {
        status["plan"]["module_layer"] = json!(plan.module_layer);
    }
    status
}

fn read_catalog(state: &ModuleState) -> Option<Arc<AppManifest>> {
    state.store().cached_manifest(GITHUB_CATALOG).ok()
}

#[cfg(test)]
fn refresh(state: &ModuleState, peer: &dyn CkcredRoutePeer) -> bool {
    refresh_modes(state, peer).0
}

/// What a person has to know when the vault's view wasn't applied in full.
fn grants_note(kept: &BindingsKept) -> Option<String> {
    match kept {
        // It is asked again within half a minute.
        BindingsKept::ResidenceUnknown { .. } => None,
        BindingsKept::Refused(reason) => Some(format!(
            "new permissions for GitHub bots don't take effect on this computer yet: {reason}"
        )),
        BindingsKept::SeveralOwners { agent, owners } => Some(format!(
            "the GitHub bot of {agent} has permissions for repositories of several owners ({}), \
             so nothing changes for it; remove the ones that are no longer right on the \
             Permissions page",
            owners.join(", ")
        )),
    }
}

/// Read this computer's vault and apply the result to this computer's store.
/// Fonsos can live on any computer, so every computer does this for its own.
fn refresh_modes(state: &ModuleState, peer: &dyn CkcredRoutePeer) -> (bool, bool) {
    let reply = read_active(peer);
    let supported = !matches!(reply, Err(ReadFailure::Unsupported));
    let grants = bot_grants::read_active(peer);
    let grants_supported = !matches!(grants, Err(ReadFailure::Unsupported));
    let catalog = read_catalog(state);
    let policy = {
        let mut snapshot = state
            .health
            .agent_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        snapshot.observe(reply, catalog.as_ref());
        snapshot
            .checked
            .as_ref()
            .map(|checked| Arc::clone(&checked.active))
    };
    if let Ok(grants) = grants {
        const WORK: &str = "binding from the vault";
        let placements = crate::bot_setup::Placements::new(state, WORK);
        let error = match state.store().observe_github_bot_grants(
            &grants,
            policy.as_ref().map(|active| &active.policy),
            &|agent| {
                let residence = placements.residence(agent);
                let skipped = match residence {
                    BotResidence::Local => None,
                    BotResidence::Unavailable => Some("its residence is unknown"),
                    BotResidence::NotHere => Some("Agents and Projects doesn't list it here"),
                    _ => Some("it lives elsewhere"),
                };
                crate::bot_setup::note(state, WORK, agent, skipped);
                residence
            },
        ) {
            Ok(result) => result.err(),
            Err(error) => Some(BindingsKept::Refused(error.to_string())),
        };
        let residence_unknown = matches!(error, Some(BindingsKept::ResidenceUnknown { .. }));
        let note = error.as_ref().and_then(grants_note);
        let error = error.map(|error| error.to_string());
        let mut snapshot = state
            .health
            .agent_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        snapshot.residence_unknown = residence_unknown;
        snapshot.grants_note = note;
        if error != snapshot.grants_apply_error {
            if let Some(error) = &error {
                tracing::warn!(
                    target: "governance",
                    %error,
                    "could not reconcile vault bot grants"
                );
            }
            snapshot.grants_apply_error = error;
        }
    }
    update_apply(state, true);
    (supported, grants_supported)
}

/// The 30-second maintenance check. Returns whether to read the vault again:
/// the stored catalog recovered, or the last view still waits for an answer
/// from Agents and Projects.
fn recheck_catalog(state: &ModuleState) -> bool {
    let catalog = read_catalog(state);
    let mut snapshot = state
        .health
        .agent_policy
        .lock()
        .unwrap_or_else(|p| p.into_inner());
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
    blocking_section(|| update_apply(&state, false));
    let Some(peer) = state.runtime.vault_peer.as_deref() else {
        return;
    };
    let mut watch: Option<CkcredWatch> = None;
    let mut grants_watch: Option<CkcredWatch> = None;
    let mut next_watch_attempt = Instant::now();
    let mut next_grants_watch_attempt = Instant::now();
    let (mut subscribe, mut subscribe_grants) = blocking_section(|| refresh_modes(&state, peer));

    loop {
        tokio::select! {
            biased;
            _ = stop.recv() => return,
            _ = wakes.read.notified() => {
                (subscribe, subscribe_grants) = blocking_section(|| refresh_modes(&state, peer));
                if !subscribe { watch = None; }
                if !subscribe_grants { grants_watch = None; }
            },
            _ = wakes.catalog.notified() => {
                if blocking_section(|| recheck_catalog(&state)) {
                    wakes.read.notify_one();
                } else { blocking_section(|| update_apply(&state, true)); }
            },
            _ = state.health.agent_policy_wake.notified() => {
                blocking_section(|| update_apply(&state, true));
            },
            event = async {
                match watch.as_mut() {
                    Some(watch) => watch.events.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match event.map(WatchNotice::decode) {
                    Some(Ok(_)) => {
                        // The notice is a wakeup, not a policy source. Re-read
                        // even on the opening snapshot or a repeated version.
                        (subscribe, subscribe_grants) = blocking_section(|| refresh_modes(&state, peer));
                        if !subscribe { watch = None; }
                        if !subscribe_grants { grants_watch = None; }
                    }
                    Some(Err(ReadFailure::Unsupported)) => {
                        // Keep polling policy.active at the backstop in case
                        // this vault can read before it can serve the watch.
                        watch = None;
                        subscribe = false;
                    }
                    Some(Err(ReadFailure::Unreadable)) | None => watch = None,
                }
            },
            event = async {
                match grants_watch.as_mut() {
                    Some(watch) => watch.events.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match event.map(bot_grants::WatchNotice::decode) {
                    Some(Ok(_)) => {
                        // The watch carries mode and generation but not bindings.
                        (subscribe, subscribe_grants) = blocking_section(|| refresh_modes(&state, peer));
                        // What the vault refused before may be possible now.
                        if state.store().github_bot_routing_mode() == RoutingMode::Grants {
                            state.runtime.manifest_binding_wake.notify_one();
                        }
                        if !subscribe { watch = None; }
                        if !subscribe_grants { grants_watch = None; }
                    }
                    Some(Err(ReadFailure::Unsupported)) => {
                        grants_watch = None;
                        subscribe_grants = false;
                    }
                    Some(Err(ReadFailure::Unreadable)) | None => grants_watch = None,
                }
            },
            _ = tokio::time::sleep_until(next_watch_attempt), if subscribe && watch.is_none() => {
                next_watch_attempt = Instant::now() + WATCH_RETRY;
                watch = blocking_section(|| peer.watch_policy()).ok();
            },
            _ = tokio::time::sleep_until(next_grants_watch_attempt), if subscribe_grants && grants_watch.is_none() => {
                next_grants_watch_attempt = Instant::now() + WATCH_RETRY;
                grants_watch = blocking_section(|| peer.watch_bot_grants()).ok();
            },
        }
    }
}

#[cfg(test)]
mod tests;
