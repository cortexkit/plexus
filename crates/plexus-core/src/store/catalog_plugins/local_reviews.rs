//! What a person reviewed of a local server's settings entry, and how they
//! accept a changed one.
//!
//! The connection's own record has the program as it is now and the digest of
//! the reviewed entry. The table `local_server_reviews` adds what a page needs
//! to say what changed. It has a row for the reviewed entry and, while the
//! present entry isn't the reviewed one, a row for that. Each is found by the
//! entry's digest, so rows that an older version left behind are never taken
//! for the entry of another digest. A row has the entry without `env` and the
//! names of its variables. Neither their values nor digests of them are kept.

use super::added::local_server_on_conn;
use super::*;
use crate::mcp_route::LocalServerSettings;
use crate::storage::catalog_store::let_tools_return_with_accepted_program;
use crate::storage::AuditActor;
use serde_json::{json, Map, Value};

/// Owner and connection id.
type Key<'a> = (&'a str, &'a str);

/// What a person's yes to a changed program did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptLocalChange {
    /// The connection is gone or its record can't be read.
    Missing,
    /// The recorded entry isn't the one the person confirmed.
    ServerChanged,
    /// The recorded entry is already the reviewed one.
    Unchanged,
    Accepted,
}

/// The overview's `change`: the server's program waits to be accepted. Each
/// member is missing when it isn't known.
#[derive(serde::Serialize)]
pub(in crate::storage) struct LocalServerChange {
    #[serde(skip_serializing_if = "Option::is_none")]
    reviewed: Option<ReviewedProgram>,
    #[serde(skip_serializing_if = "Option::is_none")]
    differs: Option<Vec<String>>,
}

#[derive(serde::Serialize)]
struct ReviewedProgram {
    command: String,
    args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env_names: Option<Vec<String>>,
}

struct ReviewRow {
    /// The entry without `env`. When `env_names` is `None`, it has only the
    /// program and its arguments.
    entry: Map<String, Value>,
    env_names: Option<Vec<String>>,
    differs: Option<Vec<String>>,
}

fn encode(value: &Value) -> rusqlite::Result<String> {
    serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
}

fn read_row(conn: &Connection, key: Key<'_>, digest: &str) -> rusqlite::Result<Option<ReviewRow>> {
    conn.query_row(
        "SELECT entry, env_names, differs FROM local_server_reviews
         WHERE principal=?1 AND connection_id=?2 AND server_digest=?3",
        (key.0, key.1, digest),
        |row| {
            let names = |index| -> rusqlite::Result<Option<Vec<String>>> {
                row.get::<_, Option<String>>(index)?
                    .map(|text| parse_json_column(&text))
                    .transpose()
            };
            Ok(ReviewRow {
                entry: parse_json_column(&row.get::<_, String>(0)?)?,
                env_names: names(1)?,
                differs: names(2)?,
            })
        },
    )
    .optional()
}

/// The row for an entry that was just read whole.
fn write_read_entry(
    conn: &Connection,
    key: Key<'_>,
    settings: &LocalServerSettings,
    differs: Option<Vec<String>>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO local_server_reviews
             (principal, connection_id, server_digest, entry, env_names, differs)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(principal, connection_id, server_digest) DO UPDATE SET
             entry=excluded.entry, env_names=excluded.env_names, differs=excluded.differs
         WHERE entry IS NOT excluded.entry OR env_names IS NOT excluded.env_names
            OR differs IS NOT excluded.differs",
        params![
            key.0,
            key.1,
            settings.entry().server_digest,
            encode(&json!(settings.members()))?,
            encode(&json!(settings.env_names()))?,
            differs.map(|names| encode(&json!(names))).transpose()?,
        ],
    )?;
    Ok(())
}

/// A row for the recorded entry, unless it has one. The record knows no more
/// than the program and its arguments.
fn keep_recorded_program(
    conn: &Connection,
    key: Key<'_>,
    record: &LocalServerRecord,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO local_server_reviews (principal, connection_id, server_digest, entry)
         VALUES (?1,?2,?3,?4) ON CONFLICT(principal, connection_id, server_digest) DO NOTHING",
        (
            key.0,
            key.1,
            &record.server_digest,
            encode(&json!({"command": record.command, "args": record.args}))?,
        ),
    )?;
    Ok(())
}

/// Delete the rows of every entry other than these two.
fn keep_only(
    conn: &Connection,
    key: Key<'_>,
    reviewed: &str,
    present: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM local_server_reviews WHERE principal=?1 AND connection_id=?2
             AND server_digest NOT IN (?3, ?4)",
        (key.0, key.1, reviewed, present),
    )?;
    Ok(())
}

pub(super) fn remember_added(
    conn: &Connection,
    key: Key<'_>,
    settings: &LocalServerSettings,
) -> rusqlite::Result<()> {
    write_read_entry(conn, key, settings, None)
}

/// Follow the adapter's entry. `recorded` is the connection's record before
/// this read.
pub(super) fn follow_entry(
    conn: &Connection,
    key: Key<'_>,
    recorded: &LocalServerRecord,
    settings: &LocalServerSettings,
) -> rusqlite::Result<()> {
    let reviewed = &recorded.reviewed_digest;
    let present = &settings.entry().server_digest;
    if present != reviewed {
        if recorded.reviewed() {
            // A server that an older version added has no row yet. Its record
            // is about to be overwritten with the changed program.
            keep_recorded_program(conn, key, recorded)?;
        }
        let differs = read_row(conn, key, reviewed)?
            .filter(|row| row.env_names.is_some())
            .map(|row| settings.differs_from(&row.entry, reviewed));
        write_read_entry(conn, key, settings, differs)?;
    }
    keep_only(conn, key, reviewed, present)
}

/// Make the recorded entry the reviewed one.
pub(in crate::storage) fn accept_recorded_entry(
    conn: &Connection,
    key: Key<'_>,
) -> rusqlite::Result<()> {
    if let LocalServer::Record(record) = local_server_on_conn(conn, key.0, key.1)? {
        let present = &record.server_digest;
        keep_recorded_program(conn, key, &record)?;
        keep_only(conn, key, present, present)?;
        conn.execute(
            "UPDATE local_server_reviews SET differs=NULL WHERE principal=?1 AND connection_id=?2",
            key,
        )?;
    }
    conn.execute(
        "UPDATE connections SET transport_config=json_set(transport_config,
            '$.reviewed_digest', json_extract(transport_config,'$.server_digest'))
         WHERE principal=?1 AND connection_id=?2 AND json_valid(transport_config)
           AND json_type(transport_config,'$.server_digest')='text'
           AND json_type(transport_config,'$.reviewed_digest')='text'",
        key,
    )?;
    Ok(())
}

/// What a page says about the changed program, or `None` while the present
/// entry is the reviewed one.
pub(in crate::storage) fn change_on_conn(
    conn: &Connection,
    key: Key<'_>,
    transport_config: &str,
) -> rusqlite::Result<Option<LocalServerChange>> {
    let Some(record) = serde_json::from_str::<LocalServerRecord>(transport_config)
        .ok()
        .filter(|record| !record.reviewed())
    else {
        return Ok(None);
    };
    let reviewed = read_row(conn, key, &record.reviewed_digest)?.map(|row| ReviewedProgram {
        command: row.entry["command"].as_str().unwrap_or_default().to_owned(),
        args: row.entry["args"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|arg| arg.as_str().map(str::to_owned))
            .collect(),
        env_names: row.env_names,
    });
    let differs = read_row(conn, key, &record.server_digest)?.and_then(|row| row.differs);
    Ok(Some(LocalServerChange { reviewed, differs }))
}

impl PlexusStore {
    /// The agents (Fonsos) that may use an added server now, by id.
    pub fn added_server_agents(&self, connection_id: &str) -> Result<Vec<String>, StoreError> {
        self.inner.with_read(|conn| {
            Ok(access::agents_with_access_on_conn(conn, connection_id)?
                .into_keys()
                .collect())
        })
    }

    /// Accept a local server's changed program at the digest the person
    /// confirmed. The permissions given for the program before end here. The
    /// tools stay held until the accepted program's own list has been read;
    /// that list brings back each one that was in use and is defined as
    /// approved. The tool list counts as not read until then, so a page can tell
    /// an answer of the accepted program from an earlier one.
    pub fn accept_local_server_change(
        &self,
        principal: &str,
        connection_id: &str,
        confirmed_digest: &str,
        actor: AuditActor<'_>,
    ) -> Result<AcceptLocalChange, StoreError> {
        self.accept_local_server_change_with_history(
            principal,
            connection_id,
            confirmed_digest,
            actor,
            None,
        )
    }

    pub fn accept_local_server_change_with_history(
        &self,
        principal: &str,
        connection_id: &str,
        confirmed_digest: &str,
        actor: AuditActor<'_>,
        history: Option<(
            crate::storage::history_reports::PressPlace,
            &crate::storage::history_reports::RuleNames,
        )>,
    ) -> Result<AcceptLocalChange, StoreError> {
        use crate::storage::history_reports::{self, Press};
        let key = (principal, connection_id);
        let (outcome, reported) = self.inner.with_overview_write(|conn| {
            let LocalServer::Record(record) = local_server_on_conn(conn, principal, connection_id)?
            else {
                return Ok((AcceptLocalChange::Missing, false));
            };
            if record.server_digest != confirmed_digest {
                return Ok((AcceptLocalChange::ServerChanged, false));
            }
            if record.reviewed() {
                return Ok((AcceptLocalChange::Unchanged, false));
            }
            let now = now_ms();
            let mut reported = false;
            if let Some((place, names)) = history {
                if let Some(rows) = history_reports::snapshot(|| {
                    let tools = Self::tools_of_accepted_program(conn, principal, connection_id)?;
                    crate::permissions::connection_removal_rows(
                        self,
                        conn,
                        principal,
                        connection_id,
                        now,
                        names,
                        Some(&tools),
                    )
                }) {
                    reported = history_reports::enqueue(
                        conn,
                        now,
                        Press::ServerChangeAccepted,
                        place,
                        false,
                        rows,
                    )?;
                }
            }
            let_tools_return_with_accepted_program(
                conn,
                principal,
                connection_id,
                &record.reviewed_digest,
                &record.server_digest,
            )?;
            accept_recorded_entry(conn, key)?;
            conn.execute(
                "UPDATE connections SET tool_listing='pending', generation=generation+1,
                    updated_at_ms=?3 WHERE principal=?1 AND connection_id=?2",
                (principal, connection_id, now),
            )?;
            // The recorded failure is about the program that was there before.
            crate::storage::connections_store::clear_connection_degraded_on_conn(
                conn,
                principal,
                connection_id,
                now,
            )?;
            let app_key: String = conn.query_row(
                "SELECT app_key FROM connections WHERE principal=?1 AND connection_id=?2",
                key,
                |row| row.get(0),
            )?;
            let mut audit = AuditRecord::ceremony(
                principal,
                Some(&app_key),
                Some(connection_id),
                "accept_mcp_change",
                "write",
                None,
            );
            audit.actor = actor.kind.into();
            audit.acting_principal = actor.principal.into();
            append_audit_on_conn(conn, &audit, None, None, None, None)?;
            self.withdraw_permissions_for_accepted_program(conn, principal, connection_id)?;
            Ok((AcceptLocalChange::Accepted, reported))
        })?;
        self.wake_history_reports(reported);
        Ok(outcome)
    }
}

#[cfg(test)]
#[path = "local_review_tests.rs"]
mod tests;
