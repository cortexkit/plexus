//! Tools of the remote servers that Plexus connected by itself: the GitHub
//! watching connections, public code search, and the search providers whose key
//! the person stored.
//!
//! Nobody reviews a change of such a tool, so it is used as it is now while it
//! takes what Plexus sends ([`crate::own_requests`]). Otherwise it is held as on
//! any other connection, and health says so.

use super::*;
use crate::github_watch::OWNER;

/// Why a tool is held whose server changed it.
pub(super) const TOOL_CHANGED: &str = "schema_changed_requires_review";

/// A tool Plexus needs and can't use since its server changed or omitted it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HeldTool {
    pub app_key: String,
    pub connection_id: String,
    pub action: String,
    pub missing: bool,
}

/// Whether Plexus made this connection by itself and still answers for it. One
/// that an operator made or took over is reviewed by them.
pub(super) fn made_by_plexus(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_key_connections
                       WHERE ?1=?3 AND connection_id=?2 AND state='live')
             OR EXISTS(SELECT 1 FROM built_in_connections WHERE ?1=?3 AND connection_id=?2)
             OR EXISTS(SELECT 1 FROM web_search_auto_connections
                       WHERE principal=?1 AND connection_id=?2 AND revoked_at_ms IS NULL)",
        (principal, connection_id, OWNER),
        |row| row.get(0),
    )
}

/// Repin the watches of a tool to `schema_hash`, and resume the ones that only
/// its change or absence had stopped. A watch stopped for another reason stays stopped,
/// with its cursor.
pub(super) fn repin_watches(
    conn: &Connection,
    principal: &str,
    connection_id: &str,
    action: &str,
    schema_hash: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE trigger_subscriptions
         SET schema_hash = ?1,
             status = CASE
                 WHEN status = 'suspended' AND suspended_reason IN ('schema_changed', 'disabled')
                     THEN 'active'
                 ELSE status
             END,
             suspended_reason = CASE
                 WHEN status = 'suspended' AND suspended_reason IN ('schema_changed', 'disabled')
                     THEN NULL
                 ELSE suspended_reason
             END,
             generation = generation + 1
         WHERE principal = ?2 AND connection_id = ?3 AND action = ?4
           AND (schema_hash IS NOT ?1
                 OR (status = 'suspended' AND suspended_reason IN ('schema_changed', 'disabled')))",
        (schema_hash, principal, connection_id, action),
    )
}

/// Record that a changed tool is used as it is now.
pub(super) fn record_accepted(
    conn: &Connection,
    input: &CatalogActionInput,
    watches: usize,
) -> rusqlite::Result<()> {
    let mut audit = AuditRecord::ceremony(
        &input.principal,
        None,
        Some(&input.connection_id),
        "accept_changed_tool",
        "read",
        None,
    );
    audit.actor = "plexus".into();
    audit.gate = Some("takes_own_requests".into());
    audit.args_redaction_summary =
        Some(serde_json::json!({"tool": input.name, "schema_hash": input.schema_hash}).to_string());
    append_audit_on_conn(conn, &audit, None, None, None, None)?;
    tracing::info!(
        target: "catalog",
        connection_id = %input.connection_id,
        action = %input.name,
        watch_count = watches,
        "a tool changed at its service and still takes what Service Connections sends; using it as it is now"
    );
    Ok(())
}

/// A shared watch carries the pin of the computer that wrote it. Each computer
/// reads the tools by itself, so on a connection of its own the watch gets the
/// pin this computer has. The caller has turned publishing off.
pub(super) fn pin_shared_watch(conn: &Connection, subscription_id: &str) -> rusqlite::Result<()> {
    let watch: Option<(String, String)> = conn
        .query_row(
            "SELECT principal, connection_id FROM trigger_subscriptions
             WHERE subscription_id=?1 AND cursor_kind<>'probe'",
            [subscription_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((principal, connection_id)) = watch else {
        return Ok(());
    };
    if made_by_plexus(conn, &principal, &connection_id)? {
        conn.execute(
            "UPDATE trigger_subscriptions SET schema_hash=a.schema_hash
             FROM catalog_actions a
             WHERE trigger_subscriptions.subscription_id=?1
               AND a.principal=trigger_subscriptions.principal
               AND a.connection_id=trigger_subscriptions.connection_id
               AND a.name=trigger_subscriptions.action AND a.status='active'
               AND a.schema_hash IS NOT trigger_subscriptions.schema_hash",
            [subscription_id],
        )?;
    }
    Ok(())
}

impl PlexusStore {
    /// The tools Plexus can't use since their servers changed or omitted them, on the
    /// connections it made by itself.
    pub fn held_own_tools(&self) -> Result<Vec<HeldTool>, StoreError> {
        let held: Vec<HeldTool> = self.inner.with_read(|conn| {
            let rows = conn
                .prepare(
                    "SELECT c.app_key, a.connection_id, a.name, a.status='disabled' FROM catalog_actions a
                     JOIN connections c ON c.principal=a.principal AND c.connection_id=a.connection_id
                     WHERE a.principal=?1 AND (a.status='disabled'
                       OR (a.status='quarantined' AND a.quarantine_reason=?2))
                       AND c.status IN ('active','degraded') ORDER BY 1,2,3",
                )?
                .query_map((OWNER, TOOL_CHANGED), |row| {
                    Ok(HeldTool {
                        app_key: row.get(0)?,
                        connection_id: row.get(1)?,
                        action: row.get(2)?,
                        missing: row.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut own = Vec::new();
            for tool in rows {
                if made_by_plexus(conn, OWNER, &tool.connection_id)? {
                    own.push(tool);
                }
            }
            Ok(own)
        })?;
        let mut needed = Vec::new();
        for tool in held {
            let Some(Ok(manifest)) = self.parsed_manifest(CATALOG_PRINCIPAL, &tool.app_key)? else {
                continue;
            };
            if manifest.actions_baseline.iter().any(|action| {
                action.name == tool.action && crate::own_requests::sends(&tool.app_key, action)
            }) {
                needed.push(tool);
            }
        }
        Ok(needed)
    }
}

#[cfg(test)]
#[path = "own_tools_tests.rs"]
pub(super) mod tests;
