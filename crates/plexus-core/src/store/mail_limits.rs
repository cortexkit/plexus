//! Revisioned restrictions and their copy outside the replaceable database.

use super::{now_ms, PlexusStore, SqliteStore, CATALOG_PRINCIPAL};
use crate::mail_limit::{self, Entry, OwnerSnapshot, OwnerState, Refusal};
use cortexkit_store::StoreError;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::Ordering;

pub(crate) const JOURNAL: &str = "mail-limits.jsonl";
/// Names the group of computers in which this one last had the owner's current
/// list. It isn't part of a backup: a computer that a backup was brought to has
/// to read the list first.
pub(crate) const READ_IN: &str = "mail-limits.group";
const FLOOR: &str = "format-floor.json";
const FORMAT: &str = "mail-restriction";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    agent_id: String,
    restriction_revision: String,
    limited: bool,
    since_ms: i64,
}

fn revision(text: &str) -> Result<u64, &'static str> {
    let value = text
        .parse::<u64>()
        .map_err(|_| "invalid mail restriction revision")?;
    if value.to_string() != text {
        return Err("non-canonical mail restriction revision");
    }
    Ok(value)
}

fn sql_error(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(error.into())
}

pub(crate) fn parse(line: &[u8]) -> Result<Record, String> {
    let record: Record = serde_json::from_slice(line).map_err(|err| err.to_string())?;
    revision(&record.restriction_revision)?;
    if record.agent_id.is_empty() || record.since_ms < 0 {
        return Err("invalid mail restriction record".into());
    }
    Ok(record)
}

/// Equal but conflicting decisions cannot authorize wider access.
fn supersedes(incoming: &Record, stored: &Record) -> Result<bool, &'static str> {
    let new = revision(&incoming.restriction_revision)?;
    let old = revision(&stored.restriction_revision)?;
    if new == old && incoming.limited != stored.limited {
        tracing::warn!(
            target: "storage",
            agent_id = %stored.agent_id,
            restriction_revision = %old,
            "mail restriction decisions disagree at the same revision; keeping the limit"
        );
    }
    Ok(new > old || (new == old && incoming.limited && !stored.limited))
}

pub(super) fn read_journal(
    path: &Path,
) -> Result<BTreeMap<String, Record>, crate::grant_journal::ScanError> {
    let mut records = BTreeMap::<String, Record>::new();
    crate::grant_journal::scan_records(path, parse, |record| {
        if let Some(stored) = records.get(&record.agent_id) {
            if !supersedes(&record, stored)? {
                return Ok(());
            }
        }
        records.insert(record.agent_id.clone(), record);
        Ok(())
    })?;
    Ok(records)
}

fn ensure_floor(journal: &Path) -> std::io::Result<()> {
    use serde_json::{json, Value};
    use std::io::{Error, ErrorKind};

    let path = journal
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(FLOOR);
    let malformed = || Error::new(ErrorKind::InvalidData, "invalid format-floor.json");
    let mut book: Value = if crate::restore::file_exists(&path)? {
        serde_json::from_reader(std::fs::File::open(&path)?)?
    } else {
        json!({"floors": {}})
    };
    let floors = book
        .get_mut("floors")
        .and_then(Value::as_object_mut)
        .ok_or_else(malformed)?;
    if let Some(number) = floors.get(FORMAT) {
        if number
            .as_u64()
            .is_some_and(|number| (1..=i32::MAX as u64).contains(&number))
        {
            return Ok(());
        }
        return Err(malformed());
    }
    floors.insert(FORMAT.into(), json!(1));
    crate::restore::exchange::atomic_json(&path, &book)
}

fn write_mark(path: &Path, group: &str) -> std::io::Result<()> {
    let new = path.with_extension("group.new");
    std::fs::write(&new, group)?;
    std::fs::rename(new, path)
}

fn row_on_conn(conn: &Connection, agent_id: &str) -> rusqlite::Result<Option<Record>> {
    conn.query_row(
        "SELECT restriction_revision, limited, since_ms FROM mail_limits WHERE agent_id=?1",
        [agent_id],
        |row| {
            Ok(Record {
                agent_id: agent_id.to_owned(),
                restriction_revision: row.get(0)?,
                limited: row.get(1)?,
                since_ms: row.get(2)?,
            })
        },
    )
    .optional()
}

fn write_on_conn(conn: &Connection, row: &Record) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO mail_limits(agent_id, restriction_revision, limited, since_ms)
         VALUES (?1,?2,?3,?4) ON CONFLICT(agent_id) DO UPDATE SET
         restriction_revision=excluded.restriction_revision, limited=excluded.limited,
         since_ms=excluded.since_ms",
        (
            &row.agent_id,
            &row.restriction_revision,
            row.limited,
            row.since_ms,
        ),
    )?;
    Ok(())
}

pub(super) fn restore(
    store: &SqliteStore,
    journal: &Path,
    saved: BTreeMap<String, Record>,
) -> Result<(), StoreError> {
    let (replay, backfill) = store.with_read(|conn| {
        let mut replay = Vec::new();
        for row in saved.values() {
            let stored = row_on_conn(conn, &row.agent_id)?;
            if stored
                .as_ref()
                .map(|old| supersedes(row, old))
                .transpose()
                .map_err(sql_error)?
                .unwrap_or(true)
            {
                replay.push(row.clone());
            }
        }
        let mut backfill = Vec::new();
        let mut agents = conn.prepare("SELECT agent_id FROM mail_limits")?;
        for agent in agents.query_map([], |row| row.get::<_, String>(0))? {
            let row = row_on_conn(conn, &agent?)?.expect("agent read in the same transaction");
            if saved
                .get(&row.agent_id)
                .map(|old| supersedes(&row, old))
                .transpose()
                .map_err(sql_error)?
                .unwrap_or(true)
            {
                backfill.push(row);
            }
        }
        Ok((replay, backfill))
    })?;
    if !saved.is_empty() || !backfill.is_empty() {
        ensure_floor(journal).map_err(|error| StoreError::Backend(error.to_string()))?;
    }
    if !replay.is_empty() || !backfill.is_empty() {
        store.with_conn_fenced(|conn| {
            for row in &replay {
                let stored = row_on_conn(conn, &row.agent_id)?;
                if stored
                    .as_ref()
                    .map(|old| supersedes(row, old))
                    .transpose()
                    .map_err(sql_error)?
                    .unwrap_or(true)
                {
                    write_on_conn(conn, row)?;
                    if row.limited {
                        end_mail_questions_on_conn(conn, &row.agent_id)?;
                    }
                }
            }
            append(journal, &backfill)
        })?;
    }
    Ok(())
}

fn append(journal: &Path, rows: &[Record]) -> rusqlite::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    crate::grant_journal::ensure(journal).map_err(sql_error)?;
    crate::grant_journal::append_records(journal, rows, |tail| parse(tail).is_ok())
}

const CONNECTION_ADDRESS: &str = "CASE
    WHEN json_extract(m.manifest_json,'$.transport.url_from_connection') THEN c.instance_url
    ELSE json_extract(m.manifest_json,'$.transport.url') END";
const MANIFEST_JOIN: &str = "FROM connections c LEFT JOIN app_manifests m
    ON m.principal=:catalog AND m.key=c.app_key";
const LEGACY_SCOPE_UNKNOWN: &str = "mail_scope_recorded=0 AND scope_owner IS NOT NULL
    AND (agent_id IS NULL OR agent_id='' OR scope_owner_authorized IS NOT 1)";

pub(in crate::storage) fn connection_is_gmail_on_conn(
    conn: &Connection,
    owner: &str,
    connection_id: &str,
) -> rusqlite::Result<bool> {
    let address: Option<Option<String>> = conn.query_row(
        &format!("SELECT {CONNECTION_ADDRESS} {MANIFEST_JOIN}
                  WHERE c.principal=:owner AND c.connection_id=:connection"),
        rusqlite::named_params! {":owner": owner, ":connection": connection_id, ":catalog": CATALOG_PRINCIPAL},
        |row| row.get(0),
    ).optional()?;
    Ok(address
        .flatten()
        .as_deref()
        .is_some_and(mail_limit::is_gmail))
}

pub(super) fn is_limited_on_conn(conn: &Connection, agent_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM mail_limits WHERE agent_id=?1 AND limited=1)",
        [agent_id],
        |row| row.get(0),
    )
}

/// A pending/approved request may have a card or a waiting program or both.
fn end_mail_questions_on_conn(conn: &Connection, agent_id: &str) -> rusqlite::Result<()> {
    // Older scoped requests didn't record who their worker served. When the
    // request itself doesn't identify a Fonso, end it rather than guess. This
    // fallback stops finding requests once the old approvals expire (at most a day).
    let requests = conn
        .prepare_cached(&format!(
            "SELECT principal, request_id, connection_id FROM action_requests
         WHERE status IN ('pending','approved') AND (
           (agent_id=?1 AND scope_owner_authorized) OR
           ({LEGACY_SCOPE_UNKNOWN}) OR
           CASE WHEN json_valid(routing_context)
             THEN json_extract(routing_context,'$.on_behalf_of_agent')=?1 END OR
           EXISTS(SELECT 1 FROM held_program_calls h
             WHERE h.principal=action_requests.principal AND h.request_id=action_requests.request_id
               AND h.state='waiting' AND h.agent_id=?1 AND h.scope_owner_authorized))",
        ))?
        .query_map([agent_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (owner, id, connection) in requests {
        if connection_is_gmail_on_conn(conn, &owner, &connection)? {
            super::open_questions::end_question_on_conn(
                conn,
                &owner,
                &id,
                mail_limit::LIMITED_NOT_RUN,
            )?;
        }
    }
    Ok(())
}

impl PlexusStore {
    pub fn connection_is_gmail(
        &self,
        owner: &str,
        connection_id: &str,
    ) -> Result<bool, StoreError> {
        self.inner
            .with_read(|conn| connection_is_gmail_on_conn(conn, owner, connection_id))
    }

    pub(crate) fn mail_refusal_on_conn(
        &self,
        conn: &Connection,
        owner: &str,
        connection: &str,
        agents: &[String],
        approval: Option<&str>,
    ) -> rusqlite::Result<Option<Refusal>> {
        if (agents.is_empty() && approval.is_none())
            || !connection_is_gmail_on_conn(conn, owner, connection)?
        {
            return Ok(None);
        }
        let (approving_agent, approving_worker, legacy_scope_unknown) =
            if let Some(approval) = approval {
                conn.query_row(
                    &format!(
                        "SELECT CASE WHEN scope_owner_authorized THEN agent_id END,
                        CASE WHEN json_valid(routing_context)
                             THEN json_extract(routing_context,'$.on_behalf_of_agent') END,
                        ({LEGACY_SCOPE_UNKNOWN})
                 FROM action_requests WHERE principal=?1 AND request_id=?2 AND connection_id=?3"
                    ),
                    (owner, approval, connection),
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()?
                .unwrap_or_default()
            } else {
                (None, None, false)
            };
        // An older scoped approval with no Fonso might outlast an address
        // change to Gmail, so its original address can't be used to exempt it.
        if legacy_scope_unknown
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM mail_limits WHERE limited=1)",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(Some(Refusal::Limited));
        }
        let mut named = legacy_scope_unknown;
        for agent in agents
            .iter()
            .chain(approving_agent.iter())
            .chain(approving_worker.iter())
            .filter(|id| !id.is_empty())
        {
            named = true;
            if is_limited_on_conn(conn, agent)? {
                return Ok(Some(Refusal::Limited));
            }
        }
        Ok(
            (named && !self.inner.mail_limits_known.load(Ordering::Acquire))
                .then_some(Refusal::Unknown),
        )
    }

    pub(crate) fn mail_refusal(
        &self,
        owner: &str,
        connection: &str,
        agents: &[String],
        approval: Option<&str>,
    ) -> Result<Option<Refusal>, StoreError> {
        self.inner
            .with_read(|conn| self.mail_refusal_on_conn(conn, owner, connection, agents, approval))
    }

    /// State to pin in an agent's tool catalog, and the connection IDs to omit.
    /// Keep a lifted revision in the pin even though nothing needs hiding then.
    pub fn catalog_mail_limit(
        &self,
        agent_id: &str,
    ) -> Result<Option<mail_limit::CatalogLimit>, StoreError> {
        self.inner.with_read(|conn| {
            let Some(row) = row_on_conn(conn, agent_id)? else {
                return Ok(None);
            };
            let mut hidden = BTreeSet::new();
            if row.limited {
                let mut connections = conn.prepare_cached(&format!(
                    "SELECT c.connection_id, {CONNECTION_ADDRESS} {MANIFEST_JOIN}
                     WHERE c.principal=:owner AND c.status<>'revoked'",
                ))?;
                for entry in connections.query_map(
                    rusqlite::named_params! {
                        ":owner": super::catalog_plugins::OWNER, ":catalog": CATALOG_PRINCIPAL,
                    },
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                )? {
                    let (id, address) = entry?;
                    if address.as_deref().is_some_and(mail_limit::is_gmail) {
                        hidden.insert(id);
                    }
                }
            }
            Ok(Some(mail_limit::CatalogLimit {
                revision: row.restriction_revision,
                limited: row.limited,
                hidden,
            }))
        })
    }

    /// Apply only facts the owner included. Absence and incomplete reads never lift access.
    /// The caller can confirm enforcement only after this method succeeds.
    pub(crate) fn apply_mail_limits(&self, snapshot: OwnerSnapshot<'_>) -> Result<(), StoreError> {
        let OwnerSnapshot::Restrictions {
            entries,
            complete,
            state,
            group,
        } = snapshot
        else {
            self.inner.mail_limits_known.store(true, Ordering::Release);
            return Ok(());
        };
        let open = complete && state == OwnerState::Current;
        let journal = self
            .grant_journal
            .as_ref()
            .map(|path| path.with_file_name(JOURNAL));
        let result = self.inner.with_conn_fenced_after(
            |conn| {
                let mut changes = BTreeMap::<String, Record>::new();
                for Entry {
                    agent_id,
                    restriction_revision,
                    broad_access_restricted,
                } in entries
                {
                    if agent_id.is_empty() {
                        return Err(sql_error("empty agent ID in mail restriction"));
                    }
                    revision(restriction_revision).map_err(sql_error)?;
                    if !broad_access_restricted && !open {
                        continue;
                    }
                    let mut row = Record {
                        agent_id: agent_id.clone(),
                        restriction_revision: restriction_revision.clone(),
                        limited: *broad_access_restricted,
                        since_ms: now_ms(),
                    };
                    let original = row_on_conn(conn, agent_id)?;
                    if let Some(old) = changes.get(agent_id).or(original.as_ref()) {
                        if !supersedes(&row, old).map_err(sql_error)? {
                            continue;
                        }
                        if let Some(original) =
                            original.as_ref().filter(|old| old.limited == row.limited)
                        {
                            row.since_ms = original.since_ms;
                        }
                    }
                    changes.insert(agent_id.clone(), row);
                }
                let changes: Vec<_> = changes.into_values().collect();
                if let Some(journal) = &journal {
                    if !changes.is_empty() {
                        ensure_floor(journal).map_err(sql_error)?;
                    }
                }
                for row in &changes {
                    write_on_conn(conn, row)?;
                    if row.limited {
                        end_mail_questions_on_conn(conn, &row.agent_id)?;
                    }
                }
                if let Some(journal) = &journal {
                    append(journal, &changes)?;
                }
                Ok(())
            },
            |()| {
                if open {
                    self.inner.mail_limits_known.store(true, Ordering::Release);
                }
            },
        );
        if result.is_err() {
            // A failed local write may have left a restrictive journal record but
            // no committed row. Don't serve unrestricted calls on that evidence.
            self.inner.mail_limits_known.store(false, Ordering::Release);
            return result;
        }
        if let Some(mark) = self
            .grant_journal
            .as_ref()
            .filter(|_| complete && state != OwnerState::Stale)
            .map(|path| path.with_file_name(READ_IN))
        {
            let unchanged = self.fleet_last_group()?.as_deref() == group;
            let group = group.unwrap_or_default();
            let read = std::fs::read_to_string(&mark).ok();
            let same = read.as_deref() == Some(group);
            if state == OwnerState::Current && !same {
                if let Err(error) = write_mark(&mark, group) {
                    tracing::warn!(target: "storage", %error, "could not note that the mail limits were read");
                }
            } else if state == OwnerState::Offline && same && unchanged {
                // The hub that connects a person's computers may be away for
                // hours. An address on another of them starts
                // only after this computer confirmed the limit, so without an
                // answer from there the last limits are the ones that count.
                self.inner.mail_limits_known.store(true, Ordering::Release);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "mail_limits_tests.rs"]
mod tests;
