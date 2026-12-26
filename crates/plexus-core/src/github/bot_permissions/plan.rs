//! Compute what a bot still lacks here, without reading or changing the store.

use super::{
    rules::{Binding, Service},
    CheckedGitHub,
};
use crate::github::{
    bot_action::BotAction, canonical_repository, control::invoke_selectors,
    facade::effects::vocabulary_kind,
};
use crate::storage::github_store::GithubHandle;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const GITHUB_APP: &str = "github_app:";

pub(crate) const BOUND_TO_ANOTHER_HANDLE: &str = "repository_bound_to_another_handle";
pub(crate) const SEVERAL_OWNERS: &str = "binding_owner_mismatch";

#[derive(Default)]
pub(crate) struct StoreView {
    pub handles: Vec<GithubHandle>,
    pub bindings: BTreeMap<String, String>,
    pub grants: Vec<StoredGrant>,
    pub policies: BTreeMap<(String, String, String), StoredPolicy>,
}

pub(crate) struct StoredGrant {
    pub principal: String,
    pub connection: String,
    pub id: String,
    pub agent: String,
    pub selectors: BTreeSet<String>,
    pub expires_at: Option<i64>,
}

pub(crate) struct StoredPolicy {
    pub effect: String,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ApplyPlan {
    pub agents: Vec<AgentChange>,
    pub unchanged_agents: usize,
}

impl ApplyPlan {
    pub fn has_eligible_agents(&self) -> bool {
        self.agents.iter().any(|row| row.target.is_some())
    }
}

#[derive(Debug, Serialize)]
pub struct AgentChange {
    pub agent: String,
    pub handle: Option<String>,
    pub add_selectors: Vec<String>,
    pub add_repos: Vec<String>,
    pub remove_repos: Vec<String>,
    pub held: Option<&'static str>,
    pub conflicts: Vec<PermissionConflict>,
    pub derived_grant: Option<DerivedGrant>,
    pub allow_policies: Vec<String>,
    #[serde(skip)]
    pub(crate) target: Option<Target>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PermissionConflict {
    pub reason: &'static str,
    pub resource: Option<String>,
    pub handle: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DerivedGrant {
    pub(crate) id: String,
    pub(crate) selectors: BTreeSet<String>,
    pub(crate) insert: bool,
}

#[derive(Debug)]
pub(crate) struct Target {
    pub principal: String,
    pub connection: String,
    /// Every action the rules give this Fonso, granted here before or not.
    pub selectors: BTreeSet<String>,
}

impl AgentChange {
    pub fn changed(&self) -> bool {
        self.held.is_some()
            || !self.conflicts.is_empty()
            || !self.add_selectors.is_empty()
            || !self.add_repos.is_empty()
            || !self.remove_repos.is_empty()
            || !self.allow_policies.is_empty()
            || self
                .derived_grant
                .as_ref()
                .is_some_and(|grant| grant.insert)
    }
}

impl StoreView {
    /// The bots with a repository here. The store's bindings are the vault's
    /// view for the Fonsos of this computer.
    pub fn bound_bots(&self) -> Vec<Binding> {
        self.handles
            .iter()
            .filter_map(|handle| {
                let resources: Vec<_> = self
                    .bindings
                    .iter()
                    .filter(|(_, bound)| **bound == handle.app_handle_id)
                    .map(|(repository, _)| repository.clone())
                    .collect();
                (!resources.is_empty()).then(|| Binding {
                    service: Service::Github,
                    agent: handle.agent_id.clone(),
                    identity: handle.credential_reference.clone(),
                    resources,
                })
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// The vault's view, which decides the bindings.
    Grants(&'a [Binding]),
    /// The served requests for the bots that have a binding. The vault decides
    /// which of them a bot may make, so a bot gets every one here and loses
    /// none.
    Granted(&'a CheckedGitHub, &'a [Binding]),
}

pub(crate) fn derive(source: Source<'_>, store: &StoreView, now: i64) -> ApplyPlan {
    let mut plan = ApplyPlan {
        agents: Vec::new(),
        unchanged_agents: 0,
    };
    let (bindings, wanted) = match source {
        Source::Grants(bindings) => (bindings, None),
        Source::Granted(checked, bindings) => (bindings, Some(agent_selectors(checked))),
    };

    let mut agents = BTreeMap::<_, Vec<_>>::new();
    let mut identities = BTreeMap::<_, BTreeSet<_>>::new();
    let mut resources = BTreeMap::<_, BTreeSet<_>>::new();
    for binding in bindings {
        agents.entry(&binding.agent).or_default().push(binding);
        identities
            .entry(&binding.identity)
            .or_default()
            .insert(&binding.agent);
        for resource in &binding.resources {
            resources
                .entry(canonical_repository(resource))
                .or_default()
                .insert(&binding.agent);
        }
    }
    for (agent, bindings) in agents {
        let mut row = AgentChange {
            agent: agent.clone(),
            handle: None,
            add_selectors: Vec::new(),
            add_repos: Vec::new(),
            remove_repos: Vec::new(),
            held: None,
            conflicts: Vec::new(),
            derived_grant: None,
            allow_policies: Vec::new(),
            target: None,
        };
        let binding = bindings[0];
        let handle = store
            .handles
            .iter()
            .find(|handle| handle.credential_reference == binding.identity);
        row.handle = handle.map(|handle| handle.app_handle_id.clone());
        let mut conflict = |reason, resource, handle| {
            row.conflicts.push(PermissionConflict {
                reason,
                resource,
                handle,
            })
        };
        if agent.is_empty()
            || binding
                .identity
                .strip_prefix(GITHUB_APP)
                .is_none_or(str::is_empty)
        {
            conflict("invalid_binding_identity", None, None);
        }
        if bindings.len() != 1 || identities[&binding.identity].len() != 1 {
            conflict("duplicate_policy_binding", None, None);
        }
        if let Some(handle) = handle.filter(|handle| handle.agent_id != *agent) {
            conflict(
                "handle_belongs_to_another_agent",
                None,
                Some(handle.app_handle_id.clone()),
            );
        }
        let desired: BTreeSet<_> = binding
            .resources
            .iter()
            .map(|repo| canonical_repository(repo))
            .collect();
        let owners: BTreeSet<_> = desired
            .iter()
            .filter_map(|repo| repo.split_once('/').map(|(owner, _)| owner))
            .collect();
        if owners.len() > 1 {
            conflict(SEVERAL_OWNERS, None, row.handle.clone());
        }
        for repo in &desired {
            if crate::github::resolver::split_repository(repo).is_err() {
                conflict("invalid_repository", Some(repo.clone()), None);
            } else if resources[repo].len() != 1 {
                conflict("duplicate_policy_repository", Some(repo.clone()), None);
            }
            if let Some(other) = store
                .bindings
                .get(repo)
                .filter(|id| Some(*id) != row.handle.as_ref())
            {
                conflict(
                    BOUND_TO_ANOTHER_HANDLE,
                    Some(repo.clone()),
                    Some(other.clone()),
                );
            }
        }
        let enabled = handle.filter(|handle| handle.status == "enabled");
        if enabled.is_none() {
            row.held = Some(if handle.is_some() {
                "handle_disabled"
            } else {
                "handle_not_imported"
            });
        }
        if let Some(handle) = enabled.filter(|_| row.conflicts.is_empty()) {
            plan_bindings(&mut row, store, handle, &desired);
            if let Some(wanted) = &wanted {
                plan_granted(&mut row, store, handle, wanted, now);
            }
        }
        if !row.changed() {
            plan.unchanged_agents += 1;
        }
        plan.agents.push(row);
    }
    plan
}

/// The actions a Fonso's own grant names: the served writes with their lookups.
fn agent_selectors(checked: &CheckedGitHub) -> BTreeSet<String> {
    invoke_selectors(
        checked
            .served
            .iter()
            .filter_map(|action| BotAction::named(action))
            .map(|action| action.description().write),
    )
    .into_iter()
    .filter(|action| checked.served_kinds.contains(vocabulary_kind(action)))
    .map(str::to_owned)
    .collect()
}

/// Whether an action changes something at GitHub. The reads have GitHub's name
/// in front.
pub(crate) fn is_write(action: &str) -> bool {
    !action.starts_with("github.")
}

/// Add what a bot doesn't have yet. The person's own narrowing stays: a policy
/// row that is already there keeps its effect, and a revoked id isn't reused.
fn plan_granted(
    row: &mut AgentChange,
    store: &StoreView,
    handle: &GithubHandle,
    wanted: &BTreeSet<String>,
    now: i64,
) {
    // Only a bot that replaced one with the same slug has another credential
    // generation than the first. The old bot's grant is revoked under the plain
    // id, and that says nothing about the new App.
    let bot = match handle.credential_generation {
        0 => String::new(),
        generation => format!(":bot{generation}"),
    };
    let id = format!(
        "policy:github:{}:{}{bot}:grants",
        row.agent, handle.connection_id
    );
    let grants = || {
        store.grants.iter().filter(|grant| {
            grant.agent == row.agent
                && grant.principal == handle.connection_principal
                && grant.connection == handle.connection_id
        })
    };
    let held: BTreeSet<_> = grants()
        .filter(|grant| grant.expires_at.is_none_or(|at| at > now))
        .flat_map(|grant| &grant.selectors)
        .collect();
    let missing: Vec<_> = wanted
        .iter()
        .filter(|action| !held.contains(action))
        .cloned()
        .collect();
    let rule_for = |action: &str| {
        store.policies.get(&(
            row.agent.clone(),
            handle.connection_id.clone(),
            action.to_owned(),
        ))
    };
    // An allow that names the action counts more than a rule for all actions,
    // so it would lift one with which the person holds this Fonso back.
    let held_back = rule_for("*")
        .is_some_and(|rule| rule.effect != "allow" && rule.expires_at.is_none_or(|at| at > now));
    let allow: Vec<_> = wanted
        .iter()
        .filter(|action| is_write(action) && !held_back && rule_for(action).is_none())
        .cloned()
        .collect();
    if missing.is_empty() && allow.is_empty() {
        return;
    }
    if !missing.is_empty() {
        let own = grants().find(|grant| grant.id == id);
        let mut selectors = own.map_or_else(BTreeSet::new, |grant| grant.selectors.clone());
        selectors.extend(missing.iter().cloned());
        row.derived_grant = Some(DerivedGrant {
            insert: own.is_none(),
            id,
            selectors,
        });
    }
    row.add_selectors = missing;
    row.allow_policies = allow;
    row.target = Some(Target {
        principal: handle.connection_principal.clone(),
        connection: handle.connection_id.clone(),
        selectors: wanted.clone(),
    });
}

fn plan_bindings(
    row: &mut AgentChange,
    store: &StoreView,
    handle: &GithubHandle,
    desired: &BTreeSet<String>,
) {
    let current: BTreeSet<_> = store
        .bindings
        .iter()
        .filter(|(_, bound)| *bound == &handle.app_handle_id)
        .map(|(repo, _)| repo.clone())
        .collect();
    row.add_repos = desired.difference(&current).cloned().collect();
    row.remove_repos = current.difference(desired).cloned().collect();
}
