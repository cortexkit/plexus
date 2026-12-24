//! Compute the GitHub policy diff without reading or changing the store.

use super::{
    model::{Binding, Class, Service},
    ActivePolicy, CheckedGitHub,
};
use crate::github::{
    canonical_repository,
    control::invoke_selectors,
    facade::effects::{primary_action, vocabulary_kind},
};
use crate::storage::github_store::GithubHandle;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const GITHUB_APP: &str = "github_app:";

pub(crate) const BOUND_TO_ANOTHER_HANDLE: &str = "repository_bound_to_another_handle";
pub(crate) const SEVERAL_OWNERS: &str = "binding_owner_mismatch";

#[derive(Default)]
pub(crate) struct StoreView {
    pub enabled: bool,
    pub applied: BTreeMap<String, Applied>,
    pub handles: Vec<GithubHandle>,
    pub bindings: BTreeMap<String, String>,
    pub grants: Vec<StoredGrant>,
    pub policies: BTreeMap<(String, String, String), StoredPolicy>,
}

pub(crate) struct Applied {
    pub version: i64,
    pub sha256: String,
    pub manifest_version: i64,
    pub grant_ids: Vec<String>,
}

pub(crate) struct StoredGrant {
    pub principal: String,
    pub connection: String,
    pub id: String,
    pub agent: String,
    pub selectors: BTreeSet<String>,
    pub expires_at: Option<i64>,
    pub generation: i64,
}

pub(crate) struct StoredPolicy {
    pub id: String,
    pub effect: String,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ApplyPlan {
    pub enabled: bool,
    pub applied_version: Option<i64>,
    pub version: Option<i64>,
    /// GitHub reads the policy allows that no bot write runs as a lookup first
    /// (for example `github.repo.get` or `github.actions.job_log`). Plexus
    /// authorizes those reads by the calling module's grant alone, so they get
    /// no agent selector here; they are listed so a preview shows they were
    /// kept on the module grants, not dropped.
    pub module_layer: Vec<String>,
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
    pub remove_selectors: Vec<String>,
    pub add_repos: Vec<String>,
    pub remove_repos: Vec<String>,
    pub revoke_grant_ids: Vec<String>,
    pub held: Option<&'static str>,
    pub conflicts: Vec<PolicyConflict>,
    pub derived_grant: Option<DerivedGrant>,
    pub allow_policies: Vec<String>,
    #[serde(skip)]
    pub(crate) target: Option<Target>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PolicyConflict {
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
    pub revoke: Vec<(String, String)>,
    pub next_grant_generation: Option<i64>,
}

impl AgentChange {
    pub fn changed(&self) -> bool {
        self.held.is_some()
            || !self.conflicts.is_empty()
            || !self.add_selectors.is_empty()
            || !self.remove_selectors.is_empty()
            || !self.add_repos.is_empty()
            || !self.remove_repos.is_empty()
            || !self.revoke_grant_ids.is_empty()
            || !self.allow_policies.is_empty()
            || self
                .derived_grant
                .as_ref()
                .is_some_and(|grant| grant.insert)
    }
}

impl StoreView {
    /// The bots with a repository here. In grants mode the store's bindings are
    /// the vault's view for the Fonsos of this computer.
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
    Policy(Option<(&'a ActivePolicy, &'a CheckedGitHub)>),
    /// The served requests for the bots the vault's grants bind. The vault
    /// decides which of them a bot may make, so a bot gets every one here and
    /// loses none.
    Granted(&'a CheckedGitHub, &'a [Binding]),
    Grants(&'a [Binding]),
    Rollback(&'a [Binding]),
}

pub(crate) fn derive(source: Source<'_>, store: &StoreView, now: i64) -> ApplyPlan {
    let checked = match source {
        Source::Policy(checked) => checked,
        _ => None,
    };
    let mut plan = ApplyPlan {
        enabled: store.enabled,
        applied_version: store.applied.values().map(|row| row.version).max(),
        version: checked.map(|(active, _)| active.policy.version),
        module_layer: Vec::new(),
        agents: Vec::new(),
        unchanged_agents: 0,
    };
    let selectors;
    let writes;
    let (bindings, wanted) = match source {
        Source::Policy(None) => return plan,
        Source::Granted(checked, bindings) => {
            selectors = agent_selectors(checked);
            writes = writes_of(&selectors);
            let wanted = Wanted {
                selectors: &selectors,
                writes: &writes,
                version: None,
                now,
            };
            (bindings, Some(wanted))
        }
        Source::Policy(Some((active, checked))) => {
            let Some(rules) = &active.policy.rule_sets.github else {
                return plan;
            };
            selectors = agent_selectors(checked);
            writes = writes_of(&selectors);
            plan.module_layer = rules
                .kinds
                .iter()
                .filter(|kind| {
                    kind.class == Class::Read
                        && checked.served_kinds.contains(&kind.kind)
                        && !selectors.contains(&kind.kind)
                })
                .map(|kind| kind.kind.clone())
                .collect();
            plan.module_layer.sort_unstable();
            (
                active.policy.bindings.as_slice(),
                Some(Wanted {
                    selectors: &selectors,
                    writes: &writes,
                    version: Some(active.policy.version),
                    now,
                }),
            )
        }
        Source::Grants(bindings) | Source::Rollback(bindings) => (bindings, None),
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
    let older = plan
        .applied_version
        .zip(plan.version)
        .is_some_and(|(applied, version)| version < applied);
    let changed_bytes = checked.is_some_and(|(active, _)| {
        store.applied.values().any(|row| {
            row.version == active.policy.version
                && (row.sha256 != active.policy_sha256
                    || row.manifest_version != active.manifest_version)
        })
    });
    for (agent, bindings) in agents {
        let previous = store.applied.get(agent);
        if older
            || previous
                .zip(plan.version)
                .is_some_and(|(row, version)| version <= row.version)
        {
            plan.unchanged_agents += 1;
            continue;
        }
        let mut row = AgentChange {
            agent: agent.clone(),
            handle: None,
            add_selectors: Vec::new(),
            remove_selectors: Vec::new(),
            add_repos: Vec::new(),
            remove_repos: Vec::new(),
            revoke_grant_ids: Vec::new(),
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
            row.conflicts.push(PolicyConflict {
                reason,
                resource,
                handle,
            })
        };
        if changed_bytes {
            conflict("policy_version_content_changed", None, None);
        }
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
            if let Some(other) = store.bindings.get(repo).filter(|id| {
                Some(*id) != row.handle.as_ref() && !matches!(source, Source::Rollback(_))
            }) {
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
                match wanted.version {
                    Some(version) => plan_agent(&mut row, store, handle, wanted, version),
                    None => plan_granted(&mut row, store, handle, wanted),
                }
            } else if matches!(source, Source::Rollback(_)) && !store.enabled {
                row.add_repos.clear();
            }
        }
        if !row.changed() {
            plan.unchanged_agents += 1;
        }
        plan.agents.push(row);
    }
    plan
}

struct Wanted<'a> {
    selectors: &'a BTreeSet<String>,
    writes: &'a [&'a String],
    /// The signed policy's version, or none when the vault's grants bind.
    version: Option<i64>,
    now: i64,
}

/// The actions a Fonso's own grant names: the served writes with their lookups.
fn agent_selectors(checked: &CheckedGitHub) -> BTreeSet<String> {
    invoke_selectors(
        checked
            .served
            .iter()
            .filter_map(|action| primary_action(action)),
    )
    .into_iter()
    .filter(|action| checked.served_kinds.contains(vocabulary_kind(action)))
    .map(str::to_owned)
    .collect()
}

fn writes_of(selectors: &BTreeSet<String>) -> Vec<&String> {
    selectors
        .iter()
        .filter(|name| !name.starts_with("github."))
        .collect()
}

/// Add what a bot doesn't have yet. The person's own narrowing stays: a policy
/// row that is already there keeps its effect, and a revoked id isn't reused.
fn plan_granted(
    row: &mut AgentChange,
    store: &StoreView,
    handle: &GithubHandle,
    wanted: &Wanted<'_>,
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
        .filter(|grant| grant.expires_at.is_none_or(|at| at > wanted.now))
        .flat_map(|grant| &grant.selectors)
        .collect();
    let missing: Vec<_> = wanted
        .selectors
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
    let held_back = rule_for("*").is_some_and(|rule| {
        rule.effect != "allow" && rule.expires_at.is_none_or(|at| at > wanted.now)
    });
    let allow: Vec<_> = wanted
        .writes
        .iter()
        .filter(|action| !held_back && rule_for(action).is_none())
        .map(|action| (*action).clone())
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
        selectors: wanted.selectors.clone(),
        revoke: Vec::new(),
        next_grant_generation: Some(1),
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

fn plan_agent(
    row: &mut AgentChange,
    store: &StoreView,
    handle: &GithubHandle,
    wanted: &Wanted<'_>,
    version: i64,
) {
    let applies_here = |grant: &StoredGrant| {
        grant.principal == handle.connection_principal && grant.connection == handle.connection_id
    };
    let current_agent = store.grants.iter().filter(|grant| grant.agent == row.agent);
    let previous_ids = store
        .applied
        .get(&row.agent)
        .map(|record| &record.grant_ids);
    let was_derived = |grant: &StoredGrant| previous_ids.is_some_and(|ids| ids.contains(&grant.id));
    let is_hand = |grant: &StoredGrant| {
        grant.id.starts_with("github-import:")
            || grant.id.starts_with("github-grant:")
            // Left by a time when the vault decided by its own grants.
            || (grant.id.starts_with("policy:github:") && grant.id.ends_with(":grants"))
    };
    row.allow_policies = wanted
        .writes
        .iter()
        .filter(|action| {
            store
                .policies
                .get(&(
                    row.agent.clone(),
                    handle.connection_id.clone(),
                    (*action).to_string(),
                ))
                .is_none_or(|policy| policy.effect != "allow" || policy.expires_at.is_some())
        })
        .map(|action| (*action).clone())
        .collect();
    let keep = current_agent.clone().find(|grant| {
        was_derived(grant)
            && applies_here(grant)
            && grant.expires_at.is_none()
            && grant.selectors == *wanted.selectors
            && row.allow_policies.is_empty()
    });
    let revoke: BTreeSet<_> = current_agent
        .clone()
        .filter(|grant| {
            !keep.is_some_and(|keep| keep.id == grant.id && keep.principal == grant.principal)
                && (was_derived(grant) || (applies_here(grant) && is_hand(grant)))
        })
        .map(|grant| (grant.principal.clone(), grant.id.clone()))
        .collect();
    row.revoke_grant_ids = revoke.iter().map(|(_, id)| id.clone()).collect();
    row.revoke_grant_ids.sort_unstable();
    let live_grants = current_agent
        .filter(|grant| applies_here(grant) && grant.expires_at.is_none_or(|at| at > wanted.now));
    let before: BTreeSet<_> = live_grants
        .clone()
        .flat_map(|grant| grant.selectors.iter().cloned())
        .collect();
    let mut after = wanted.selectors.clone();
    after.extend(
        live_grants
            .filter(|grant| !revoke.contains(&(grant.principal.clone(), grant.id.clone())))
            .flat_map(|grant| grant.selectors.iter().cloned()),
    );
    row.add_selectors = after.difference(&before).cloned().collect();
    row.remove_selectors = before.difference(&after).cloned().collect();
    if !wanted.selectors.is_empty() {
        row.derived_grant = Some(DerivedGrant {
            id: keep.map(|grant| grant.id.clone()).unwrap_or_else(|| {
                format!(
                    "policy:github:{}:{}:v{}",
                    row.agent, handle.connection_id, version
                )
            }),
            selectors: wanted.selectors.clone(),
            insert: keep.is_none(),
        });
    }
    row.target = Some(Target {
        principal: handle.connection_principal.clone(),
        connection: handle.connection_id.clone(),
        selectors: wanted.selectors.clone(),
        // A planned bot write records the highest authorizing agent-grant
        // generation and checks it again before dispatch. Invalidate that
        // receipt even if the replacement grant differs only by id.
        next_grant_generation: store
            .grants
            .iter()
            .filter(|grant| revoke.contains(&(grant.principal.clone(), grant.id.clone())))
            .map(|grant| grant.generation)
            .max()
            .unwrap_or_default()
            .checked_add(1),
        revoke: revoke.into_iter().collect(),
    });
}
