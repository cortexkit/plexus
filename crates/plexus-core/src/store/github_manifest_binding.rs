//! What the vault last answered about each repository that a bot's App can see.
//! The vault files the cards and remembers a "no", so its answer to each look
//! replaces the record. Failed or partial lists change nothing.
//!
//! The columns `manifest_version`, `manifest_sha256`, `statement_b64url`,
//! `expires_at_ms` and `card_approved` have no use here. Every write clears
//! them, because an older version takes a row without them for the vault's own.

use super::{append_audit_on_conn, AuditRecord, PlexusStore, StoreError};
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingRecord {
    pub app_handle_id: String,
    pub repository: String,
    pub agent_id: String,
    pub proposal_id: Option<String>,
    pub state: String,
    pub card_id: Option<String>,
    pub present: bool,
    pub revision: i64,
    /// Why the vault refused to ask the person for this repository. Set only
    /// with state `observed`.
    pub refusal_code: Option<String>,
}

impl BindingRecord {
    pub(crate) fn observed(handle: &super::github_store::GithubHandle, repository: &str) -> Self {
        Self {
            app_handle_id: handle.app_handle_id.clone(),
            repository: repository.into(),
            agent_id: handle.agent_id.clone(),
            proposal_id: None,
            state: "observed".into(),
            card_id: None,
            present: true,
            revision: -1,
            refusal_code: None,
        }
    }
}

const COLUMNS: &str = "m.app_handle_id,m.repository,m.agent_id,m.proposal_id,m.state,
    m.card_id,m.present,m.revision,m.refusal_code";

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BindingRecord> {
    Ok(BindingRecord {
        app_handle_id: row.get(0)?,
        repository: row.get(1)?,
        agent_id: row.get(2)?,
        proposal_id: row.get(3)?,
        state: row.get(4)?,
        card_id: row.get(5)?,
        present: row.get(6)?,
        revision: row.get(7)?,
        refusal_code: row.get(8)?,
    })
}

pub(super) fn audit(
    conn: &Connection,
    record: &BindingRecord,
    event: &str,
) -> rusqlite::Result<()> {
    let mut audit = AuditRecord::ceremony(
        "reserved:plexus",
        Some("github"),
        None,
        event,
        "write",
        None,
    );
    audit.actor = "module".into();
    audit.agent_id = Some(record.agent_id.clone());
    audit.app_handle_id = Some(record.app_handle_id.clone());
    audit.gate = Some("manifest_binding".into());
    audit.reason_code = event.into();
    audit.request_id = record.proposal_id.clone();
    audit.args_redaction_summary = Some(format!("repository={}", record.repository));
    append_audit_on_conn(conn, &audit, None, None, None, None)
}

impl PlexusStore {
    pub fn github_manifest_handles(
        &self,
    ) -> Result<Vec<super::github_store::GithubHandle>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare("SELECT app_handle_id,agent_id,app_id,installation_id,credential_reference,credential_generation,status,proven_at,connection_principal,connection_id FROM github_app_handle WHERE status='enabled' ORDER BY app_handle_id")?
                .query_map([], |r| Ok(super::github_store::GithubHandle {
                    app_handle_id:r.get(0)?, agent_id:r.get(1)?, app_id:r.get(2)?, installation_id:r.get(3)?,
                    credential_reference:r.get(4)?, credential_generation:r.get(5)?, status:r.get(6)?, proven_at:r.get(7)?,
                    connection_principal:r.get(8)?, connection_id:r.get(9)?,
                }))?.collect()
        })
    }

    pub fn github_manifest_repository_handle(
        &self,
        repository: &str,
    ) -> Result<Option<String>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT app_handle_id FROM github_repo_binding WHERE repository=?1",
                [repository],
                |r| r.get(0),
            )
            .optional()
        })
    }

    pub fn github_manifest_bindings(&self) -> Result<Vec<BindingRecord>, StoreError> {
        self.inner.with_read(|conn| {
            conn.prepare(&format!(
                "SELECT {COLUMNS} FROM github_manifest_binding m ORDER BY app_handle_id,repository"
            ))?
            .query_map([], row)?
            .collect()
        })
    }

    pub fn observe_github_manifest_installation(
        &self,
        handle: &super::github_store::GithubHandle,
        repositories: &[String],
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            // Mark only actual removals. A full but unchanged list must not
            // reset a declined proposal or invalidate in-flight progress.
            let mut statement = conn.prepare("SELECT repository FROM github_manifest_binding WHERE app_handle_id=?1 AND present=1")?;
            let old: Vec<String> = statement.query_map([&handle.app_handle_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            for repository in old {
                if !repositories.contains(&repository) {
                    conn.execute("UPDATE github_manifest_binding SET present=0,revision=revision+1 WHERE app_handle_id=?1 AND repository=?2", params![handle.app_handle_id, repository])?;
                }
            }
            for repository in repositories {
                conn.execute("UPDATE github_manifest_binding SET agent_id=?3,proposal_id=NULL,manifest_version=NULL,manifest_sha256=NULL,statement_b64url=NULL,expires_at_ms=NULL,state='observed',card_id=NULL,present=1,revision=revision+1,card_approved=0,refusal_code=NULL
                    WHERE app_handle_id=?1 AND repository=?2 AND present=0", params![handle.app_handle_id, repository, handle.agent_id])?;
            }
            Ok(())
        })
    }

    /// Remember whether a complete look at the bot's installation found anything
    /// to ask the person about. A look without news writes nothing.
    pub(crate) fn note_github_installation_look(
        &self,
        app_handle_id: &str,
        nothing_to_ask: bool,
    ) -> Result<(), StoreError> {
        let row = params![app_handle_id, nothing_to_ask];
        let known = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM github_installation_look
                  WHERE app_handle_id=?1 AND nothing_to_ask=?2)",
                row,
                |row| row.get(0),
            )
        })?;
        if known {
            return Ok(());
        }
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO github_installation_look(app_handle_id,nothing_to_ask)
                 SELECT app_handle_id,?2 FROM github_app_handle
                  WHERE app_handle_id=?1 AND status='enabled'
                 ON CONFLICT(app_handle_id) DO UPDATE SET nothing_to_ask=excluded.nothing_to_ask",
                row,
            )?;
            Ok(())
        })
    }

    /// Compare-and-set a record and its audit event in one transaction. The
    /// revision also fences an answer that was read before the repository was
    /// removed from the App and added again.
    pub fn save_github_manifest_binding(
        &self,
        record: &BindingRecord,
        event: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            let changed = if record.revision == -1 {
                conn.execute(
                    "INSERT INTO github_manifest_binding(app_handle_id,repository,agent_id,proposal_id,state,card_id,present,revision,refusal_code)
                     SELECT ?1,?2,?3,?4,?5,?6,1,0,?7
                     WHERE EXISTS(SELECT 1 FROM github_app_handle WHERE app_handle_id=?1 AND agent_id=?3 AND status='enabled')
                     ON CONFLICT(app_handle_id,repository) DO NOTHING",
                    params![record.app_handle_id, record.repository, record.agent_id, record.proposal_id,
                        record.state, record.card_id, record.refusal_code],
                )? == 1
            } else {
                conn.execute(
                    "UPDATE github_manifest_binding SET proposal_id=?4,state=?5,card_id=?6,refusal_code=?7,revision=revision+1,
                        manifest_version=NULL,manifest_sha256=NULL,statement_b64url=NULL,expires_at_ms=NULL,card_approved=0
                     WHERE app_handle_id=?1 AND repository=?2 AND revision=?3 AND present=1 AND agent_id=?8",
                    params![record.app_handle_id, record.repository, record.revision, record.proposal_id,
                        record.state, record.card_id, record.refusal_code, record.agent_id],
                )? == 1
            };
            if changed {
                if let Some(event) = event {
                    audit(conn, record, event)?;
                }
                close_bound(conn)?;
            }
            Ok(changed)
        })
    }
}

/// Settle the records of the repositories that the vault's view has bound.
pub(super) fn close_bound(conn: &Connection) -> rusqlite::Result<()> {
    let records = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM github_manifest_binding m
             JOIN github_repo_binding b USING (app_handle_id,repository)
             WHERE m.present=1 AND m.state IN ('pending','awaiting_active')"
        ))?
        .query_map([], row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for record in records {
        conn.execute(
            "UPDATE github_manifest_binding SET state='bound',revision=revision+1
              WHERE app_handle_id=?1 AND repository=?2",
            params![record.app_handle_id, record.repository],
        )?;
        audit(conn, &record, "github_manifest_bound")?;
    }
    Ok(())
}

pub(super) fn reset_grants_proposals(conn: &Connection) -> rusqlite::Result<()> {
    // Vault card IDs must never be treated as our own card IDs after rollback.
    conn.execute("UPDATE github_manifest_binding SET state='observed',proposal_id=NULL,card_id=NULL,refusal_code=NULL,revision=revision+1
                  WHERE manifest_version IS NULL AND (state IN ('pending','awaiting_active','bound') OR refusal_code IS NOT NULL)", [])?;
    // Policy mode asks about repositories in another way and leaves no note.
    conn.execute("DELETE FROM github_installation_look", [])?;
    Ok(())
}

#[cfg(test)]
#[path = "github_manifest_binding_tests.rs"]
mod tests;
