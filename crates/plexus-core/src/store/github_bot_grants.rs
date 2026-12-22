//! Reconcile the vault's binding view without changing local grants or policies.

use super::{
    epoch_to_sql,
    github_store::{agent_move, policy_apply, rewrite_filters},
    PlexusStore, StoreError,
};
use crate::agent_registry::BotResidence;
use crate::github::agent_policy::{
    bot_grants::ActiveBotGrants,
    plan::{self, Source, StoreView},
    AgentPolicy, Binding,
};
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RoutingMode {
    #[default]
    Policy,
    Fenced,
    Grants,
}

/// Why a vault view left this computer's repository bindings unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingsKept {
    /// Agents and Projects couldn't say whether a listed bot that isn't set up
    /// here should be. The view is still good, so read it again soon.
    ResidenceUnknown { agent: String },
    /// The view itself, or a bot that lives here, isn't ready.
    Refused(String),
}

impl std::fmt::Display for BindingsKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResidenceUnknown { agent } => write!(
                f,
                "agent {agent:?} has no usable bot here and Agents and Projects can't say where it lives"
            ),
            Self::Refused(reason) => f.write_str(reason),
        }
    }
}

/// Where the Fonso of a listed bot lives, asked only for a bot with no enabled
/// handle here.
enum Home {
    Here,
    Elsewhere,
    Unknown,
}

pub(super) fn last_seen_grants(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_bot_grants_observation WHERE mode='grants')",
        [],
        |r| r.get(0),
    )
}

impl PlexusStore {
    pub fn github_bot_routing_mode(&self) -> RoutingMode {
        *self
            .github_bot_routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Apply the vault's current bindings to this computer's store.
    ///
    /// The vault can list a bot whose Fonso lives on another computer. Such a
    /// bot isn't set up here, and it doesn't stop the others from updating.
    /// `residence` answers where the Fonso of a listed bot without an enabled
    /// handle lives now. It is asked before any store lock is taken.
    pub fn observe_github_bot_grants(
        &self,
        active: &ActiveBotGrants,
        policy: Option<&AgentPolicy>,
        residence: &dyn Fn(&str) -> BotResidence,
    ) -> Result<Result<(), BindingsKept>, StoreError> {
        let homes = self.homes_of_unusable_bots(active, policy, residence)?;
        let mut routing = self
            .github_bot_routing
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if matches!(active, ActiveBotGrants::Grants { .. }) || *routing != RoutingMode::Policy {
            *routing = RoutingMode::Fenced;
        }
        let (mode, applied, changed) = self.inner.with_overview_write_if(|conn| {
            let (mode, applied, changed) = match active {
                ActiveBotGrants::Grants {
                    generation,
                    bindings,
                } => {
                    record_mode(conn, "grants", Some(epoch_to_sql(*generation)))?;
                    let before = policy_apply::read_view(conn)?;
                    let (applied, changed) =
                        reconcile(conn, Source::Grants(bindings), &before, &homes)?;
                    if applied.is_ok() {
                        super::github_manifest_binding::close_grants_bound(conn)?;
                    }
                    (RoutingMode::Grants, applied, changed)
                }
                ActiveBotGrants::Policy => {
                    let mut changed = false;
                    if last_seen_grants(conn)? {
                        let Some(policy) = policy else {
                            // Leave the durable fence in place until the signed policy can
                            // replace the grants cache, including across another restart.
                            return Ok((
                                (
                                    RoutingMode::Fenced,
                                    Err(BindingsKept::Refused(
                                        "waiting for signed policy after vault rollback".into(),
                                    )),
                                    false,
                                ),
                                false,
                            ));
                        };
                        let before = policy_apply::read_view(conn)?;
                        // A rollback can return the policy version already applied before
                        // the switch. Rebase bindings without replaying its grant changes.
                        let (applied, rebased) =
                            reconcile(conn, Source::Rollback(&policy.bindings), &before, &homes)?;
                        if let Err(error) = applied {
                            return Ok(((RoutingMode::Fenced, Err(error), false), false));
                        }
                        changed = rebased;
                        super::github_manifest_binding::reset_grants_proposals(conn)?;
                    }
                    record_mode(conn, "policy", None)?;
                    (RoutingMode::Policy, Ok(()), changed)
                }
            };
            Ok(((mode, applied, changed), changed))
        })?;
        *routing = mode;
        if changed {
            self.wake_github_bot_package();
        }
        Ok(applied)
    }

    fn homes_of_unusable_bots(
        &self,
        active: &ActiveBotGrants,
        policy: Option<&AgentPolicy>,
        residence: &dyn Fn(&str) -> BotResidence,
    ) -> Result<BTreeMap<String, Home>, StoreError> {
        let listed: &[Binding] = match (active, policy) {
            (ActiveBotGrants::Grants { bindings, .. }, _) => bindings,
            (ActiveBotGrants::Policy, Some(policy)) => &policy.bindings,
            (ActiveBotGrants::Policy, None) => &[],
        };
        let unusable = self.inner.with_read(|conn| {
            // Policy mode rebuilds bindings only on the way back from grants.
            if matches!(active, ActiveBotGrants::Policy) && !last_seen_grants(conn)? {
                return Ok(BTreeSet::new());
            }
            let mut enabled = conn.prepare(
                "SELECT EXISTS(SELECT 1 FROM github_app_handle
                  WHERE credential_reference=?1 AND status='enabled')",
            )?;
            let mut unusable = BTreeSet::new();
            for binding in listed {
                if !enabled.query_row([&binding.identity], |row| row.get(0))? {
                    unusable.insert(binding.agent.as_str());
                }
            }
            Ok(unusable)
        })?;
        Ok(unusable
            .into_iter()
            .map(|agent| {
                let home = match residence(agent) {
                    BotResidence::Local => Home::Here,
                    BotResidence::Remote(_)
                    | BotResidence::Archived(_)
                    | BotResidence::Moving
                    | BotResidence::NotHere => Home::Elsewhere,
                    BotResidence::Unavailable => Home::Unknown,
                };
                (agent.to_owned(), home)
            })
            .collect())
    }
}

fn record_mode(conn: &Connection, mode: &str, generation: Option<i64>) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_bot_grants_observation VALUES (1,?1,?2)
         ON CONFLICT(singleton) DO UPDATE SET mode=excluded.mode,generation=excluded.generation
         WHERE mode IS NOT excluded.mode OR generation IS NOT excluded.generation",
        params![mode, generation],
    )?;
    Ok(())
}

fn reconcile(
    conn: &Connection,
    source: Source<'_>,
    before: &StoreView,
    homes: &BTreeMap<String, Home>,
) -> rusqlite::Result<(Result<(), BindingsKept>, bool)> {
    let plan = plan::derive(source, before, super::now_ms());
    let mut desired = BTreeMap::new();
    for row in plan.agents {
        // Activating, aborting or releasing the move decides this bot's
        // bindings. Until then they stay as they are, and the view is read
        // again when the move settles.
        if matches!(
            agent_move::bot_setup_gate(conn, &row.agent)?,
            Some(agent_move::BotMoveGate::Moving)
        ) {
            if let Some(handle) = &row.handle {
                let kept = before.bindings.iter().filter(|(_, held)| *held == handle);
                desired.extend(kept.map(|(repo, _)| (repo.clone(), handle.clone())));
            }
            continue;
        }
        let home = match row.held {
            // A handle disabled after its Fonso was looked up has no answer.
            Some(_) => homes.get(&row.agent).unwrap_or(&Home::Unknown),
            None => &Home::Here,
        };
        // A repository this view hands to a bot elsewhere can still be bound
        // to a local bot. That binding goes, because the view no longer lists
        // it under the local bot. Any other conflict makes the view unusable.
        let refused = row.conflicts.iter().any(|conflict| {
            matches!(home, Home::Here) || conflict.reason != plan::BOUND_TO_ANOTHER_HANDLE
        });
        if refused || (row.held.is_some() && matches!(home, Home::Here)) {
            return Ok((
                Err(BindingsKept::Refused(format!(
                    "agent {:?}: {:?} {:?}",
                    row.agent, row.held, row.conflicts
                ))),
                false,
            ));
        }
        match home {
            Home::Here => {}
            Home::Elsewhere => continue,
            Home::Unknown => {
                return Ok((
                    Err(BindingsKept::ResidenceUnknown { agent: row.agent }),
                    false,
                ));
            }
        }
        let Some(handle) = row.handle else { continue };
        desired.extend(
            before
                .bindings
                .iter()
                .filter(|(repo, previous)| *previous == &handle && !row.remove_repos.contains(repo))
                .map(|(repo, _)| (repo.clone(), handle.clone())),
        );
        desired.extend(row.add_repos.into_iter().map(|repo| (repo, handle.clone())));
    }
    let mut changed = BTreeSet::new();
    // Drop bindings absent from the complete view, including whole bots that
    // lost their last repository. Delete before inserting so a policy rollback
    // can restore a repository that the grants cache routed to a different bot.
    for (repo, handle) in &before.bindings {
        if desired.get(repo) != Some(handle) {
            policy_apply::unbind_repository(conn, repo, handle)?;
            changed.insert(handle);
        }
    }
    for (repo, handle) in &desired {
        if before.bindings.get(repo) != Some(handle) {
            policy_apply::bind_repository(conn, repo, handle)?;
            changed.insert(handle);
        }
    }
    for handle in &changed {
        rewrite_filters(conn, handle)?;
    }
    Ok((Ok(()), !changed.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_82_is_forward_and_idempotent_and_preserves_a_startup_fence() {
        let scratch = crate::test_scratch::Scratch::database("bot-grants-migration");
        let descriptor = super::super::plexus_store_descriptor(scratch.to_str().unwrap());
        let all = super::super::MIGRATIONS;
        let index = all.iter().position(|m| m.version == 82).unwrap();
        let previous = &all[..index];
        let migrations = &all[..=index];
        let legacy = cortexkit_store::open_sqlite(&descriptor).unwrap();
        legacy.migrate("plexus", previous).unwrap();
        let applied = legacy.migrate("plexus", migrations).unwrap();
        assert_eq!(applied.applied, 1);
        assert_eq!(applied.recorded, 82);
        legacy
            .with_conn_fenced(|conn| record_mode(conn, "grants", Some(epoch_to_sql(u64::MAX))))
            .unwrap();
        let repeated = legacy.migrate("plexus", migrations).unwrap();
        assert_eq!(repeated.applied, 0);
        let generation = legacy
            .with_read(|conn| {
                conn.query_row(
                    "SELECT generation FROM github_bot_grants_observation WHERE singleton=1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .unwrap();
        assert_eq!(generation, -1);
        drop(legacy);
        assert_eq!(
            PlexusStore::open(&descriptor)
                .unwrap()
                .github_bot_routing_mode(),
            RoutingMode::Fenced
        );
    }
}
