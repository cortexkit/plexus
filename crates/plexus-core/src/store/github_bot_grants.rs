//! Reconcile the vault's binding view without changing local grants or policies.

use super::{
    epoch_to_sql,
    github_store::{policy_apply, rewrite_filters},
    PlexusStore, StoreError,
};
use crate::github::agent_policy::{
    bot_grants::ActiveBotGrants,
    plan::{self, Source, StoreView},
    AgentPolicy,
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

    pub fn observe_github_bot_grants(
        &self,
        active: &ActiveBotGrants,
        policy: Option<&AgentPolicy>,
        connector_home: impl Fn() -> bool,
    ) -> Result<Result<(), String>, StoreError> {
        let mut routing = self
            .github_bot_routing
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if matches!(active, ActiveBotGrants::Grants { .. }) || *routing != RoutingMode::Policy {
            *routing = RoutingMode::Fenced;
        }
        let (mode, applied, changed) = self.inner.with_overview_write_if(|conn| {
            ensure_home(&connector_home)?;
            let (mode, applied, changed) = match active {
                ActiveBotGrants::Grants {
                    generation,
                    bindings,
                } => {
                    record_mode(conn, "grants", Some(epoch_to_sql(*generation)))?;
                    let before = policy_apply::read_view(conn)?;
                    let (applied, changed) = reconcile(conn, Source::Grants(bindings), &before)?;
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
                                    Err("waiting for signed policy after vault rollback".into()),
                                    false,
                                ),
                                false,
                            ));
                        };
                        let before = policy_apply::read_view(conn)?;
                        // A rollback can return the policy version already applied before
                        // the switch. Rebase bindings without replaying its grant changes.
                        let (applied, rebased) =
                            reconcile(conn, Source::Rollback(&policy.bindings), &before)?;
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
            ensure_home(&connector_home)?;
            Ok(((mode, applied, changed), changed))
        })?;
        *routing = mode;
        if changed {
            self.wake_github_bot_package();
        }
        Ok(applied)
    }
}

fn ensure_home(held: impl Fn() -> bool) -> rusqlite::Result<()> {
    if held() {
        Ok(())
    } else {
        Err(rusqlite::Error::InvalidParameterName(
            "connector home lost during bot grants read".into(),
        ))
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
) -> rusqlite::Result<(Result<(), String>, bool)> {
    let plan = plan::derive(source, before, super::now_ms());
    let mut desired = BTreeMap::new();
    for row in plan.agents {
        if row.held.is_some() || !row.conflicts.is_empty() {
            return Ok((
                Err(format!(
                    "agent {:?}: {:?} {:?}",
                    row.agent, row.held, row.conflicts
                )),
                false,
            ));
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
