//! Durable decisions owned by the connector-home GitHub bot reconciler.

use super::{now_ms, PlexusStore, StoreError};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Ensure,
    Remove,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ensure => "ensure",
            Self::Remove => "remove",
        }
    }
}

impl FromSql for Decision {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "ensure" => Ok(Self::Ensure),
            "remove" => Ok(Self::Remove),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRow {
    pub decision: Decision,
    pub version: u32,
    pub generation: i64,
    pub acked: bool,
    pub last_code: Option<String>,
}

impl PlexusStore {
    /// Wait for a committed binding or enabled-state change. Several changes
    /// can share a wake because the reconciler always reads the current state.
    pub async fn github_bot_binding_changed(&self) {
        self.github_bot_binding_changed.notified().await;
    }

    pub(super) fn wake_github_bot_package(&self) {
        self.github_bot_binding_changed.notify_one();
    }

    #[cfg(test)]
    pub(super) fn take_github_bot_binding_wake(&self) -> bool {
        use std::{
            future::Future,
            pin::pin,
            task::{Context, Waker},
        };

        pin!(self.github_bot_binding_changed())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    }

    /// Agents with at least one linked repository on an enabled GitHub bot.
    pub fn github_bot_package_linked_agents(&self) -> Result<BTreeSet<String>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT DISTINCT h.agent_id FROM github_repo_binding b
                 JOIN github_app_handle h ON h.app_handle_id = b.app_handle_id
                 WHERE h.status = 'enabled'",
            )?;
            let agents = query.query_map([], |row| row.get(0))?.collect();
            agents
        })
    }

    pub fn github_bot_package_decisions(
        &self,
    ) -> Result<BTreeMap<String, DecisionRow>, StoreError> {
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT agent_id, decision, version, generation, acked, last_code
                 FROM github_bot_package_decision",
            )?;
            let decisions = query
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        DecisionRow {
                            decision: row.get(1)?,
                            version: row.get(2)?,
                            generation: row.get(3)?,
                            acked: row.get(4)?,
                            last_code: row.get(5)?,
                        },
                    ))
                })?
                .collect();
            decisions
        })
    }

    pub fn save_github_bot_package_decision(
        &self,
        agent_id: &str,
        row: &DecisionRow,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO github_bot_package_decision
                    (agent_id, decision, version, generation, acked, last_code, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(agent_id) DO UPDATE SET decision=excluded.decision,
                    version=excluded.version, generation=excluded.generation, acked=excluded.acked,
                    last_code=excluded.last_code, updated_at_ms=excluded.updated_at_ms",
                rusqlite::params![
                    agent_id,
                    row.decision.as_str(),
                    row.version,
                    row.generation,
                    row.acked,
                    row.last_code,
                    now_ms()
                ],
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{plexus_store_descriptor, MIGRATIONS},
        test_scratch::Scratch,
    };

    #[test]
    fn migration_72_adds_empty_decisions_to_an_existing_store() {
        let scratch = Scratch::database("github-bot-package-migration");
        let descriptor = plexus_store_descriptor(scratch.to_string_lossy());
        let inner = cortexkit_store::open_sqlite(&descriptor).unwrap();
        let boundary = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 72)
            .unwrap();
        inner.migrate("plexus", &MIGRATIONS[..boundary]).unwrap();
        inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO github_app_handle (app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
                 VALUES ('old','agent-old',1,'github_app:old','enabled','direct','github-handle-old')",
                [],
            )?;
            conn.execute("INSERT INTO github_repo_binding VALUES ('org/old','old')", [])?;
            Ok(())
        }).unwrap();
        assert_eq!(
            inner
                .migrate("plexus", &MIGRATIONS[..=boundary])
                .unwrap()
                .applied,
            1
        );
        drop(inner);
        let store = PlexusStore::open(&descriptor).unwrap();
        assert!(store.github_bot_package_decisions().unwrap().is_empty());
        assert_eq!(
            store.github_bot_package_linked_agents().unwrap(),
            BTreeSet::from(["agent-old".into()])
        );
    }
}
