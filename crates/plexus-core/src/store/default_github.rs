//! Built-in GitHub grants for Automations. Shared polling, CI reads and event
//! consumption follow the GitHub label; bot actions stay on the individual handle.

use super::*;
use default_grants::{DefaultGrant, Target};

#[cfg(test)]
#[path = "default_github_tests.rs"]
mod tests;

const OWNER: &str = "direct";
pub(crate) const BASAL: &str = "reserved:basal";
pub(crate) const BOT_ACTIONS: &[&str] = &[
    "github.issue.get",
    "github.issue.search",
    "github.issue_comment.get",
    "github.issue_comments.list",
    "add_reaction",
];

const HANDLE_GRANT_PREFIX: &str = "github-default:basal:github-handle-";
const POLL: &str = r#"["list_issues","list_pull_requests","get_latest_release","issue_read","pull_request_read","get_repository"]"#;
const INVOKE: &str = r#"["get_job","github.actions.job_log","list_workflow_run_artifacts","github.actions.artifact_file","get_workflow_run_metadata","list_workflow_runs_for_workflow"]"#;
const EVENTS: &str =
    r#"["list_issues","list_pull_requests","list_workflow_runs","get_latest_release"]"#;
const LABEL_GRANTS: &[(&str, &str, &str)] = &[
    ("lg_default-github:basal:poll", "poll", POLL),
    ("lg_default-github:basal:invoke", "invoke", INVOKE),
    (
        "lg_default-github:basal:events_consume",
        "events_consume",
        EVENTS,
    ),
];

pub(super) fn handle_grant_id(connection: &str) -> Option<String> {
    let suffix = connection.strip_prefix(connections_store::GITHUB_HANDLE_CONNECTION_PREFIX)?;
    Some(format!("{HANDLE_GRANT_PREFIX}{suffix}"))
}

// Ordinary grant replay snapshots a row only if it exists. Keep a tombstone
// even when the restored store predates the first creation of the default.
pub(super) fn remember_handle_revocation(
    conn: &Connection,
    entry: &crate::grant_journal::Revocation,
) -> rusqlite::Result<()> {
    if entry.principal == OWNER && entry.grant_id.starts_with(HANDLE_GRANT_PREFIX) {
        conn.execute(
            "INSERT INTO label_grant_revocations(principal,grant_id,revoked_at_ms)
             VALUES (?1,?2,?3) ON CONFLICT(principal,grant_id) DO NOTHING",
            (&entry.principal, &entry.grant_id, entry.revoked_at_ms),
        )?;
    }
    Ok(())
}

/// Whether the default of this bot is noted as revoked, here or on the
/// computer it came from.
pub(super) fn handle_default_revoked(
    conn: &Connection,
    owner: &str,
    connection: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
        (owner, handle_grant_id(connection)),
        |row| row.get(0),
    )
}

/// Both handle import paths create the same bot default grant in the import
/// transaction. `replacement` is the unique id of an import that replaces a
/// bot. A bot with the new one's slug may have been here before. Its default is
/// in the revocation journal, which every start applies again, so the new
/// default then needs an id of its own.
pub(super) fn seed_imported_bot(
    conn: &Connection,
    handle: &github_store::GithubHandle,
    replacement: Option<&str>,
) -> rusqlite::Result<()> {
    if handle.connection_principal == OWNER && !moved_default_decided(conn, &handle.app_handle_id)?
    {
        if let Some(mut id) = handle_grant_id(&handle.connection_id) {
            if let Some(replacement) = replacement {
                if bot_default(&id, &handle.connection_id, "write").has_history(conn)? {
                    id = format!("{id}:{replacement}");
                }
            }
            bot_default(&id, &handle.connection_id, "write")
                .seed(conn, &serde_json::json!(BOT_ACTIONS).to_string())?;
        }
    }
    Ok(())
}

fn moved_default_decided(conn: &Connection, handle: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_moves WHERE step='activated' AND app_handle_id=?1)",
        [handle],
        |row| row.get(0),
    )
}

fn bot_default<'a>(id: &'a str, connection: &'a str, risk: &'a str) -> DefaultGrant<'a> {
    DefaultGrant {
        owner: OWNER,
        id,
        grantee: BASAL,
        target: Target::Handle(connection, risk),
    }
}

pub(crate) struct GithubBotDefault {
    pub grant_id: String,
    pub principal: String,
    pub connection_id: String,
    pub credential_reference: String,
    pub created_at_ms: i64,
}

struct CeilingWarning {
    connection: String,
    missing: Vec<&'static str>,
}

impl PlexusStore {
    /// Run after journal replay and catalog ingestion, before serving routes.
    pub fn ensure_default_grants(&self) -> Result<(), StoreError> {
        self.ensure_default_search_grants()?;
        self.ensure_default_github_grants()
    }

    fn ensure_default_github_grants(&self) -> Result<(), StoreError> {
        let warnings = self.inner.with_conn_fenced(|conn| {
            for &(id, kind, actions) in LABEL_GRANTS {
                let grant = DefaultGrant {
                    owner: OWNER,
                    id,
                    grantee: BASAL,
                    target: Target::GithubLabel(kind),
                };
                if grant.seed(conn, actions)? {
                    self.retire_github_fleet_grants(conn, kind, id)?;
                }
                // A store seeded by an earlier version keeps that version's list.
                // Nobody can edit it, only revoke it, so a difference always means
                // that this version's list is newer. The generation stays, because
                // calls in flight read a changed one as a revocation.
                conn.execute(
                    "UPDATE label_grants SET action_selectors=?3
                     WHERE principal=?1 AND grant_id=?2 AND is_default_github=1
                       AND action_selectors<>?3",
                    (OWNER, id, actions),
                )?;
            }
            self.seed_existing_github_bots(conn)
        })?;
        for CeilingWarning {
            connection,
            missing,
        } in warnings
        {
            tracing::warn!(
                target: "storage",
                %connection,
                missing_actions = %missing.join(", "),
                "GitHub default omitted actions outside the connection ceiling"
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn github_bot_defaults(&self) -> Result<Vec<GithubBotDefault>, StoreError> {
        self.inner.with_read(Self::github_bot_defaults_on)
    }

    pub(crate) fn github_bot_defaults_on(
        conn: &Connection,
    ) -> rusqlite::Result<Vec<GithubBotDefault>> {
        let mut query = conn.prepare(
                "SELECT g.grant_id, g.principal, g.connection_id, h.credential_reference, g.created_at_ms
                 FROM grants g JOIN github_app_handle h
                   ON h.connection_principal=g.principal AND h.connection_id=g.connection_id
                 WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.authority_kind='invoke'
                   AND g.agent_id IS NULL AND g.expires_at IS NULL
                   AND g.connection_id GLOB 'github-handle-*'
                   AND (g.grant_id = ?3 || substr(g.connection_id, length('github-handle-')+1)
                     OR instr(g.grant_id, ?3 || substr(g.connection_id, length('github-handle-')+1) || ':')=1)
                 ORDER BY g.connection_id",
            )?;
        let rows = query.query_map((OWNER, BASAL, HANDLE_GRANT_PREFIX), |row| {
            Ok(GithubBotDefault {
                grant_id: row.get(0)?,
                principal: row.get(1)?,
                connection_id: row.get(2)?,
                credential_reference: row.get(3)?,
                created_at_ms: row.get(4)?,
            })
        })?;
        rows.collect()
    }

    fn seed_existing_github_bots(
        &self,
        conn: &Connection,
    ) -> rusqlite::Result<Vec<CeilingWarning>> {
        let mut handles = conn.prepare(
            "SELECT h.connection_id FROM github_app_handle h JOIN connections c
               ON h.connection_principal=c.principal AND h.connection_id=c.connection_id
             WHERE h.connection_principal=?1 AND h.status='enabled' AND c.status<>'revoked'
               AND NOT EXISTS (SELECT 1 FROM agent_moves m WHERE m.app_handle_id=h.app_handle_id AND m.step='activated')
             ORDER BY h.connection_id",
        )?;
        let mut legacy = conn.prepare(
            "SELECT g.grant_id FROM grants g
             WHERE g.principal=?1 AND g.connection_id=?2 AND g.grantee_principal=?3
               AND g.grant_id<>?4 AND g.authority_kind='invoke' AND g.agent_id IS NULL AND g.expires_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM plugin_grant_sources p WHERE p.grant_id=g.grant_id)
             ORDER BY g.grant_id",
        )?;
        let mut warnings = Vec::new();
        for connection in handles.query_map([OWNER], |row| row.get::<_, String>(0))? {
            let connection = connection?;
            let Some(id) = handle_grant_id(&connection) else {
                continue;
            };
            let ceiling = grant_ceiling_on_conn(conn, OWNER, &connection)?.ok();
            let (actions, missing): (Vec<_>, Vec<_>) =
                BOT_ACTIONS.iter().copied().partition(|&action| {
                    let risk = if action == "add_reaction" {
                        Risk::Write
                    } else {
                        Risk::Read
                    };
                    ceiling.as_ref().is_some_and(|ceiling| {
                        risk.within(ceiling.risk)
                            && ceiling
                                .action_selectors
                                .iter()
                                .any(|selector| selector == action || selector == "*")
                    })
                });
            let risk = if actions.contains(&"add_reaction") {
                "write"
            } else {
                "read"
            };
            if !bot_default(&id, &connection, risk)
                .seed(conn, &serde_json::json!(actions).to_string())?
            {
                continue;
            }
            let rows = legacy
                .query_map((OWNER, &connection, BASAL, &id), |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for retired in rows {
                self.retire_module_grant(conn, OWNER, &retired)?;
            }
            if !missing.is_empty() {
                warnings.push(CeilingWarning {
                    connection,
                    missing,
                });
            }
        }
        Ok(warnings)
    }

    fn retire_github_fleet_grants(
        &self,
        conn: &Connection,
        kind: &str,
        id: &str,
    ) -> rusqlite::Result<()> {
        if kind == "poll" {
            let mut query = conn.prepare(
                "SELECT old.grant_id FROM label_grants old
                 WHERE old.principal=?1 AND old.grantee_principal=?2 AND old.label='github'
                   AND old.authority_kind='poll' AND old.expires_at IS NULL AND old.is_default_github=0
                   AND json_array_length(old.action_selectors)=json_array_length(?3)
                   AND NOT EXISTS (SELECT value FROM json_each(?3)
                                   EXCEPT SELECT value FROM json_each(old.action_selectors))
                 ORDER BY old.grant_id",
            )?;
            let rows = query
                .query_map((OWNER, BASAL, POLL), |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for retired in rows {
                let mut audit =
                    AuditRecord::ceremony(OWNER, None, None, "revoke_label_grant", "read", None);
                audit.acting_principal = "system".into();
                audit.args_redaction_summary =
                    Some(format!("retired label grant {retired} in favor of {id}"));
                self.revoke_label_grant_on_conn(conn, OWNER, &retired, &audit)?;
            }
            return Ok(());
        }
        let legacy: &[(&str, &str)] = if kind == "invoke" {
            &[("conn-github-actions", INVOKE)]
        } else {
            &[
                ("conn-github", r#"["list_issues"]"#),
                ("conn-github-prs", r#"["list_pull_requests"]"#),
                ("conn-github-actions", r#"["list_workflow_runs"]"#),
            ]
        };
        let mut query = conn.prepare(
            "SELECT g.grant_id FROM grants g
             WHERE g.principal=?1 AND g.grantee_principal=?2 AND g.authority_kind=?3 AND g.connection_id=?4
               AND g.expires_at IS NULL AND g.agent_id IS NULL
               AND NOT EXISTS (SELECT 1 FROM plugin_grant_sources p WHERE p.grant_id=g.grant_id)
               AND json_array_length(g.action_selectors)=json_array_length(?5)
               AND NOT EXISTS (SELECT value FROM json_each(?5) EXCEPT SELECT value FROM json_each(g.action_selectors))
               AND EXISTS (SELECT 1 FROM call_grants projected
                           WHERE projected.principal=g.principal AND projected.connection_id=g.connection_id
                             AND projected.grant_id=?6 AND projected.label_priority=1
                             AND NOT EXISTS (SELECT value FROM json_each(?5)
                                 EXCEPT SELECT value FROM json_each(projected.action_selectors)))
             ORDER BY g.grant_id",
        )?;
        for &(connection, expected) in legacy {
            let rows = query
                .query_map((OWNER, BASAL, kind, connection, expected, id), |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for retired in rows {
                self.retire_module_grant(conn, OWNER, &retired)?;
            }
        }
        Ok(())
    }
}
