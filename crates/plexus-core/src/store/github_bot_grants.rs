//! Reconcile the vault's binding view without changing local grants or policies.

use super::{
    epoch_to_sql,
    github_store::{agent_move, bot_permissions, rewrite_filters},
    PlexusStore, StoreError,
};
use crate::agent_registry::BotResidence;
use crate::github::bot_permissions::{
    plan::{self, Source, StoreView},
    vault_view::ActiveBotGrants,
    Binding,
};
use rusqlite::Connection;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Whether this process has the vault's view of which bot has which repository.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultView {
    /// The vault hasn't given it since the start, or no longer gives one. The
    /// stored bindings may be out of date, so no bot works until it does.
    #[default]
    Waiting,
    Current,
}

/// Why a vault view left repository bindings of this computer unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingsKept {
    /// Agents and Projects couldn't say whether a listed bot that isn't set up
    /// here should be. The view is still good, so read it again soon.
    ResidenceUnknown { agent: String },
    /// The view itself, or a bot that lives here, isn't ready.
    Refused(String),
    /// The view gives one bot repositories of several owners, and an App has only
    /// one. That bot keeps what it had; all others follow the view.
    SeveralOwners { agent: String, owners: Vec<String> },
}

impl std::fmt::Display for BindingsKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResidenceUnknown { agent } => write!(
                f,
                "agent {agent:?} has no usable bot here and Agents and Projects can't say where it lives"
            ),
            Self::Refused(reason) => f.write_str(reason),
            Self::SeveralOwners { agent, owners } => write!(
                f,
                "agent {agent:?} has repositories of several owners: {}",
                owners.join(", ")
            ),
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

/// Whether the vault ever gave this store its view.
pub(crate) fn view_was_seen(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_bot_grants_observation WHERE mode='grants')",
        [],
        |r| r.get(0),
    )
}

impl PlexusStore {
    pub fn github_vault_view(&self) -> VaultView {
        *self
            .github_vault_view
            .read()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// The vault answered that it has no view. The bindings stay as they are,
    /// and every bot waits until the vault has one again.
    pub fn lose_github_vault_view(&self) {
        *self
            .github_vault_view
            .write()
            .unwrap_or_else(|p| p.into_inner()) = VaultView::Waiting;
    }

    /// Let the bots work with the bindings that a test stored, as they do once
    /// the vault has given a view that says the same.
    #[cfg(any(test, feature = "test-support"))]
    pub fn assume_github_vault_view(&self) {
        *self
            .github_vault_view
            .write()
            .unwrap_or_else(|p| p.into_inner()) = VaultView::Current;
    }

    /// Apply the vault's current bindings to this computer's store.
    ///
    /// The vault can list a bot whose Fonso lives on another computer. Such a
    /// bot isn't set up here, and it doesn't stop the others from updating.
    /// `residence` answers where the Fonso of a listed bot without an enabled
    /// handle lives now. It is asked before any store lock is taken.
    ///
    /// The view counts as current even if it can't be applied yet: the bots go
    /// on with the bindings from before, so that one unfinished bot doesn't
    /// stop the others. The vault checks every key request anyway.
    pub fn observe_github_bot_grants(
        &self,
        active: &ActiveBotGrants,
        residence: &dyn Fn(&str) -> BotResidence,
    ) -> Result<Result<(), BindingsKept>, StoreError> {
        let homes = self.homes_of_unusable_bots(&active.bindings, residence)?;
        let mut view = self
            .github_vault_view
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *view = VaultView::Waiting;
        let (applied, changed) = self.inner.with_overview_write_if(|conn| {
            record_generation(conn, epoch_to_sql(active.generation))?;
            let before = bot_permissions::read_view(conn)?;
            let bindings = of_current_owner(conn, &active.bindings)?;
            let (applied, changed) = reconcile(conn, &bindings, &before, &homes)?;
            if matches!(applied, Ok(()) | Err(BindingsKept::SeveralOwners { .. })) {
                super::github_manifest_binding::close_bound(conn)?;
            }
            Ok(((applied, changed), changed))
        })?;
        *view = VaultView::Current;
        if changed {
            self.wake_github_bot_package();
        }
        Ok(applied)
    }

    fn homes_of_unusable_bots(
        &self,
        listed: &[Binding],
        residence: &dyn Fn(&str) -> BotResidence,
    ) -> Result<BTreeMap<String, Home>, StoreError> {
        let unusable = self.inner.with_read(|conn| {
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

/// `mode` has one value here. An older version reads it at its start.
fn record_generation(conn: &Connection, generation: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_bot_grants_observation VALUES (1,'grants',?1)
         ON CONFLICT(singleton) DO UPDATE SET mode=excluded.mode,generation=excluded.generation
         WHERE mode IS NOT excluded.mode OR generation IS NOT excluded.generation",
        [generation],
    )?;
    Ok(())
}

/// An account can change its name on GitHub. The person then approves its
/// repositories again under the new name, and the vault keeps the old ones. The
/// App's own list has only the names of today, so the others are left out.
fn of_current_owner(conn: &Connection, bindings: &[Binding]) -> rusqlite::Result<Vec<Binding>> {
    let mut shown = conn.prepare(
        "SELECT DISTINCT lower(substr(m.repository,1,instr(m.repository,'/')-1))
         FROM github_manifest_binding m JOIN github_app_handle h USING(app_handle_id)
         WHERE h.credential_reference=?1 AND h.agent_id=?2 AND m.present=1",
    )?;
    let mut current = bindings.to_vec();
    for binding in &mut current {
        if owners(&binding.resources).len() < 2 {
            continue;
        }
        let shown: Vec<String> = shown
            .query_map([&binding.identity, &binding.agent], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let [owner] = shown.as_slice() {
            if owners(&binding.resources).contains(owner) {
                binding
                    .resources
                    .retain(|repository| owner_of(repository) == *owner);
            }
        }
    }
    Ok(current)
}

fn owner_of(repository: &str) -> String {
    let owner = repository.split_once('/').map_or("", |(owner, _)| owner);
    owner.to_ascii_lowercase()
}

fn owners(repositories: &[String]) -> BTreeSet<String> {
    repositories.iter().map(|name| owner_of(name)).collect()
}

fn reconcile(
    conn: &Connection,
    bindings: &[Binding],
    before: &StoreView,
    homes: &BTreeMap<String, Home>,
) -> rusqlite::Result<(Result<(), BindingsKept>, bool)> {
    let plan = plan::derive(Source::Grants(bindings), before, super::now_ms());
    let mut desired = BTreeMap::new();
    let mut kept = Ok(());
    let keep = |desired: &mut BTreeMap<String, String>, handle: Option<&String>| {
        if let Some(handle) = handle {
            let held = before.bindings.iter().filter(|(_, held)| *held == handle);
            desired.extend(held.map(|(repo, _)| (repo.clone(), handle.clone())));
        }
    };
    for row in plan.agents {
        // Activating, aborting or releasing the move decides this bot's
        // bindings. Until then they stay as they are, and the view is read
        // again when the move settles.
        if matches!(
            agent_move::bot_setup_gate(conn, &row.agent)?,
            Some(agent_move::BotMoveGate::Moving)
        ) {
            keep(&mut desired, row.handle.as_ref());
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
        // Repositories of several owners concern only the bot that has them.
        let several_owners = row
            .conflicts
            .iter()
            .any(|conflict| conflict.reason == plan::SEVERAL_OWNERS)
            .then(|| bindings.iter().find(|binding| binding.agent == row.agent))
            .flatten();
        let refused = row.conflicts.iter().any(|conflict| {
            !(several_owners.is_some() && conflict.reason == plan::SEVERAL_OWNERS)
                && (matches!(home, Home::Here) || conflict.reason != plan::BOUND_TO_ANOTHER_HANDLE)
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
        if let Some(binding) = several_owners {
            keep(&mut desired, row.handle.as_ref());
            kept = Err(BindingsKept::SeveralOwners {
                agent: row.agent,
                owners: owners(&binding.resources).into_iter().collect(),
            });
            continue;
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
    // lost their last repository.
    for (repo, handle) in &before.bindings {
        if desired.get(repo) != Some(handle) {
            bot_permissions::unbind_repository(conn, repo, handle)?;
            changed.insert(handle);
        }
    }
    for (repo, handle) in &desired {
        if before.bindings.get(repo) != Some(handle) {
            bot_permissions::bind_repository(conn, repo, handle)?;
            changed.insert(handle);
        }
    }
    for handle in &changed {
        rewrite_filters(conn, handle)?;
    }
    Ok((kept, !changed.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_82_is_forward_and_idempotent_and_every_start_waits_for_the_view() {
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
            .with_conn_fenced(|conn| record_generation(conn, epoch_to_sql(u64::MAX)))
            .unwrap();
        let repeated = legacy.migrate("plexus", migrations).unwrap();
        assert_eq!(repeated.applied, 0);
        // An older version reads from this row whether the vault decides by its
        // grants, so the row must always say so.
        let stored = legacy
            .with_read(|conn| {
                conn.query_row(
                    "SELECT mode,generation FROM github_bot_grants_observation WHERE singleton=1",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
            })
            .unwrap();
        assert_eq!(stored, ("grants".to_owned(), -1));
        drop(legacy);
        let store = PlexusStore::open(&descriptor).unwrap();
        assert_eq!(store.github_vault_view(), VaultView::Waiting);
    }

    #[test]
    fn a_new_store_waits_and_a_view_makes_it_current_until_the_vault_has_none() {
        let store = crate::test_scratch::open_store(&super::super::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        assert_eq!(store.github_vault_view(), VaultView::Waiting);
        let view = ActiveBotGrants {
            generation: 1,
            bindings: vec![],
        };
        let observe = || store.observe_github_bot_grants(&view, &|_| BotResidence::Local);
        observe().unwrap().unwrap();
        assert_eq!(store.github_vault_view(), VaultView::Current);
        store.lose_github_vault_view();
        assert_eq!(store.github_vault_view(), VaultView::Waiting);
        observe().unwrap().unwrap();
        assert_eq!(store.github_vault_view(), VaultView::Current);
    }
}
