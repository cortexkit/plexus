//! Connections Plexus makes by itself, once on each computer.
//!
//! Only public, credential-free services with a single reviewed read action
//! belong here: nobody is asked before one is connected. What the person or an
//! operator does with the connection is final, so their decision is kept beside
//! the database and outlives the connection. That Plexus finished one is only
//! noted in the database: when that is lost, the connection is made again.

use super::*;
use crate::label_journal::Narrowing;

/// Built-in search permissions cover connections of this owner.
pub const OWNER: &str = "direct";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltInConnection {
    pub app_key: &'static str,
    pub action: &'static str,
    pub connection_id: &'static str,
}

/// A constant rather than a catalog field, because an older Plexus refuses to
/// start with a manifest field it doesn't know.
pub const BUILT_IN_CONNECTIONS: &[BuiltInConnection] = &[BuiltInConnection {
    app_key: crate::code_search::BACKEND,
    action: crate::code_search::ACTION,
    connection_id: "conn-grep-app",
}];

/// What is left to do for an undecided built-in connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltInStep {
    /// Issue a binding ticket and redeem it.
    Connect,
    /// The connection exists; only discovery has to finish.
    Discover,
}

/// The decision is kept as the revocation of a grant that never existed. That
/// record already has what a one-time decision needs: a journal beside the
/// database that replays into a restored older store, the import and backup
/// paths, and older Plexus versions that accept it. The name cannot match a
/// real grant, whose id is random or starts with `lg_default-`.
fn decision_id(app_key: &str) -> String {
    format!("lg_built-in-connection:{app_key}")
}

fn decided(conn: &Connection, app_key: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM label_grant_revocations WHERE principal=?1 AND grant_id=?2)",
        (OWNER, decision_id(app_key)),
        |row| row.get(0),
    )
}

/// Whether there is nothing left to do in this database, because somebody
/// decided or because Plexus has finished.
fn settled(conn: &Connection, app_key: &str) -> rusqlite::Result<bool> {
    let finished = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM built_in_connections WHERE app_key=?1 AND finished=1)",
        [app_key],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(finished || decided(conn, app_key)?)
}

/// The connection id Plexus started with, if it has started.
fn started(conn: &Connection, app_key: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT connection_id FROM built_in_connections WHERE app_key=?1",
        [app_key],
        |row| row.get(0),
    )
    .optional()
}

/// The step an undecided entry needs, or `None` when the person or an operator
/// has already decided: they made their own connection for this service, or
/// revoked, disabled or deleted the one Plexus had not finished.
fn next_step(
    conn: &Connection,
    built_in: &BuiltInConnection,
) -> rusqlite::Result<Option<BuiltInStep>> {
    let connections = conn
        .prepare("SELECT connection_id, status FROM connections WHERE principal=?1 AND app_key=?2")?
        .query_map((OWNER, built_in.app_key), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
    let started = started(conn, built_in.app_key)?;
    Ok(match (started, connections.as_slice()) {
        (None, []) => Some(BuiltInStep::Connect),
        // Plexus may have stopped before the connection row was written. Only
        // the audit row of a deletion says that someone removed it.
        (Some(id), []) => {
            let deleted: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_journal
                 WHERE principal=?1 AND connection_id=?2 AND action='delete_connection')",
                (OWNER, id),
                |row| row.get(0),
            )?;
            (!deleted).then_some(BuiltInStep::Connect)
        }
        (Some(id), [(only, status)]) if id == *only => match status.as_str() {
            "pending" => Some(BuiltInStep::Connect),
            "revoked" | "disabled" => None,
            _ => Some(BuiltInStep::Discover),
        },
        _ => None,
    })
}

/// Whether discovery has replaced the open schema a new connection starts with.
pub(super) fn action_pinned(
    conn: &Connection,
    connection_id: &str,
    action: &str,
) -> rusqlite::Result<bool> {
    let schema: Option<String> = conn
        .query_row(
            "SELECT schema_json FROM catalog_actions
             WHERE principal=?1 AND connection_id=?2 AND name=?3 AND status='active'",
            (OWNER, connection_id, action),
            |row| row.get(0),
        )
        .optional()?;
    Ok(match schema {
        Some(schema) => {
            parse_json_column::<Value>(&schema)? != catalog_store::placeholder_catalog_schema()
        }
        None => false,
    })
}

impl PlexusStore {
    fn decide_built_in_connection(&self, conn: &Connection, app_key: &str) -> rusqlite::Result<()> {
        self.journal_label_narrowing(
            conn,
            &Narrowing::RevokeGrant {
                principal: OWNER.into(),
                grant_id: decision_id(app_key),
                at_ms: now_ms(),
            },
        )?;
        Ok(())
    }

    /// What Plexus still has to do for `built_in`, or `None` when there is
    /// nothing to do on this computer. A service that already has a connection
    /// is recorded as decided here, and that connection is left as it is.
    pub fn built_in_connection_step(
        &self,
        built_in: &BuiltInConnection,
    ) -> Result<Option<BuiltInStep>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            if settled(conn, built_in.app_key)?
                || default_search::reviewed_search_action(conn, OWNER, built_in.app_key)?
                    != Some(built_in.action)
            {
                return Ok(None);
            }
            let step = next_step(conn, built_in)?;
            if step.is_some() {
                // Written before the connection exists, so that after a restart
                // an unfinished one isn't mistaken for the operator's own.
                conn.execute(
                    "INSERT INTO built_in_connections(app_key, connection_id) VALUES (?1, ?2)
                     ON CONFLICT(app_key) DO NOTHING",
                    (built_in.app_key, built_in.connection_id),
                )?;
            } else {
                self.decide_built_in_connection(conn, built_in.app_key)?;
            }
            Ok(step)
        })
    }

    /// Keep the decision of whoever revoked or deleted this connection, so that
    /// a store from before doesn't make it again.
    pub(super) fn note_built_in_removal(
        &self,
        conn: &Connection,
        principal: &str,
        connection_id: &str,
    ) -> rusqlite::Result<()> {
        let ours = BUILT_IN_CONNECTIONS
            .iter()
            .find(|built_in| principal == OWNER && built_in.connection_id == connection_id);
        match ours {
            Some(built_in) if !decided(conn, built_in.app_key)? => {
                self.decide_built_in_connection(conn, built_in.app_key)
            }
            _ => Ok(()),
        }
    }

    /// Record a finished connection, with its audit row. `false`
    /// when it cannot serve yet: it isn't active, or its action isn't pinned.
    pub fn finish_built_in_connection(
        &self,
        built_in: &BuiltInConnection,
    ) -> Result<bool, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            if settled(conn, built_in.app_key)?
                || next_step(conn, built_in)? != Some(BuiltInStep::Discover)
                || !action_pinned(conn, built_in.connection_id, built_in.action)?
            {
                return Ok(false);
            }
            conn.execute(
                "UPDATE built_in_connections SET finished=1 WHERE app_key=?1",
                [built_in.app_key],
            )?;
            let mut audit = AuditRecord::ceremony(
                OWNER,
                Some(built_in.app_key),
                Some(built_in.connection_id),
                "auto_connected",
                "read",
                None,
            );
            audit.actor = "plexus".into();
            audit.gate = Some("built_in_connection".into());
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            Ok(true)
        })
    }

    /// Whether a refused search is refused only because Plexus has not finished
    /// connecting the service. `caller` must hold search permission by label,
    /// so that a module without permission is still told exactly that; `None`
    /// is a paired caller, whose consent is checked separately.
    pub(crate) fn built_in_connection_unfinished(
        &self,
        app_key: &str,
        caller: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let Some(built_in) = BUILT_IN_CONNECTIONS
            .iter()
            .find(|built_in| built_in.app_key == app_key)
        else {
            return Ok(false);
        };
        self.inner.with_read(|conn| {
            if settled(conn, app_key)?
                || default_search::reviewed_search_action(conn, OWNER, app_key)?
                    != Some(built_in.action)
                || next_step(conn, built_in)?.is_none()
                || action_pinned(conn, built_in.connection_id, built_in.action)?
            {
                return Ok(false);
            }
            let Some(caller) = caller else {
                return Ok(true);
            };
            default_search::permitted_by_label(conn, caller, built_in.action, now_ms)
        })
    }
}

#[cfg(test)]
#[path = "built_in_connections_tests.rs"]
mod tests;
