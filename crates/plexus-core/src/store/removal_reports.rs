//! History waiting to be acknowledged by Approvals. A press adds its snapshot
//! in the same transaction that ends the permissions.

use super::PlexusStore;
use cortexkit_store::StoreError;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ROWS: usize = 64;
const MAX_PRESS_COUNT: i64 = 200;
const MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy)]
pub enum PressPlace {
    ThisComputer,
    PairedComputer,
}

#[derive(Clone, Copy)]
pub(crate) enum Press {
    PluginOff,
    ServerRemoved,
    ServerChangeAccepted,
    CommandLine,
}

#[derive(Default)]
pub struct RuleNames {
    pub agents: BTreeMap<String, String>,
    pub pairings: BTreeMap<(String, String), String>,
    pub computer: Option<String>,
}

#[derive(Default)]
pub struct RuleHolders {
    pub agents: BTreeSet<String>,
    pub pairings: BTreeSet<(String, String)>,
}

#[derive(Debug)]
pub struct PendingReport {
    pub id: String,
    pub body: String,
    pub try_at_ms: i64,
    pub tries: u32,
}

pub(crate) fn snapshot<T>(read: impl FnOnce() -> rusqlite::Result<T>) -> Option<T> {
    match read() {
        Ok(rows) => Some(rows),
        Err(_) => {
            tracing::warn!(target: "consent", "Permission history could not be read before the removal");
            None
        }
    }
}

/// A listed row as the history gets it. `plugin` and `service` only choose a logo on the
/// Permissions page, and the history shows none.
pub(crate) fn as_reported(mut row: Value) -> Value {
    if let Some(row) = row.as_object_mut() {
        row.remove("plugin");
        row.remove("service");
    }
    row
}

fn report_body(
    id: &str,
    now: i64,
    press: &str,
    place: PressPlace,
    shared: bool,
    rows: Vec<Value>,
) -> Value {
    let more = rows.len().saturating_sub(MAX_ROWS);
    let rows: Vec<Value> = rows.into_iter().take(MAX_ROWS).map(as_reported).collect();
    // This queued message keeps the English and words as they were at removal.
    // Neither text is written back to the permission store.
    let mut body = json!({
        "id": id,
        "removed_at_ms": now,
        "scope": if shared { "all_computers" } else { "this_computer" },
        "pressed": press,
        "by": {"place": match place {
            PressPlace::ThisComputer => "this_computer",
            PressPlace::PairedComputer => "paired_computer",
        }},
        "rows": rows,
    });
    if more > 0 {
        body["more"] = json!(more);
    }
    body
}

pub(crate) fn enqueue(
    conn: &Connection,
    now: i64,
    press: Press,
    place: PressPlace,
    shared: bool,
    rows: Vec<Value>,
) -> rusqlite::Result<bool> {
    if rows.is_empty() {
        return Ok(false);
    }
    let mut nonce = [0; 16];
    if getrandom::fill(&mut nonce).is_err() {
        tracing::warn!(target: "consent", "Permission history could not get an identifier for the removal");
        return Ok(false);
    }
    let id = hex::encode(nonce);
    let press = match press {
        Press::PluginOff => "plugin_off",
        Press::ServerRemoved => "server_removed",
        Press::ServerChangeAccepted => "server_change_accepted",
        Press::CommandLine => "command_line",
    };
    let body = report_body(&id, now, press, place, shared, rows).to_string();
    conn.execute(
        "INSERT INTO removal_reports (press_id, removed_at_ms, body, try_at_ms, tries)
         VALUES (?1, ?2, ?3, ?2, 0)",
        (id, now, body),
    )?;
    prune(conn, now)?;
    Ok(true)
}

fn prune(conn: &Connection, now: i64) -> rusqlite::Result<()> {
    let count = conn.execute(
        "DELETE FROM removal_reports WHERE removed_at_ms <= ?1 OR press_id IN (
            SELECT press_id FROM removal_reports ORDER BY removed_at_ms DESC, rowid DESC
            LIMIT -1 OFFSET ?2
        )",
        (now.saturating_sub(MAX_AGE_MS), MAX_PRESS_COUNT),
    )?;
    if count > 0 {
        tracing::warn!(target: "consent", count = %count, "Old permission removal reports were dropped");
    }
    Ok(())
}

impl PlexusStore {
    /// Only ids are read ahead of time; the rows themselves are read during removal.
    pub fn rule_holders_before_removal(&self, connection: &str) -> Result<RuleHolders, StoreError> {
        use super::target_rules::RuleHolder;
        self.inner.with_read(|conn| {
            let mut holders = RuleHolders::default();
            for row in
                super::target_rules::live_rules_on_conn(conn, "direct", Some(connection), None)?
            {
                match row.rule.holder {
                    RuleHolder::Agent(id) => {
                        holders.agents.insert(id);
                    }
                    RuleHolder::Paired { caller, .. } => {
                        holders
                            .pairings
                            .insert((caller.peer_fingerprint, caller.pairing_id));
                    }
                    RuleHolder::AnyLocal | RuleHolder::Module => {}
                }
            }
            let mut query = conn.prepare(
                "SELECT DISTINCT agent_id FROM email_rules
                WHERE owner='direct' AND connection_id=?1 AND revoked_at_ms IS NULL",
            )?;
            for agent in query.query_map([connection], |row| row.get::<_, String>(0))? {
                holders.agents.insert(agent?);
            }
            Ok(holders)
        })
    }

    pub(crate) fn wake_removal_reports(&self, added: bool) {
        if added {
            self.inner.removal_reports_ready.notify_one();
        }
    }

    pub async fn removal_report_ready(&self) {
        self.inner.removal_reports_ready.notified().await;
    }

    pub fn first_removal_report(&self, now: i64) -> Result<Option<PendingReport>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            prune(conn, now)?;
            conn.query_row(
                "SELECT press_id, body, try_at_ms, tries FROM removal_reports
                 ORDER BY removed_at_ms, rowid LIMIT 1",
                [],
                |row| {
                    Ok(PendingReport {
                        id: row.get(0)?,
                        body: row.get(1)?,
                        try_at_ms: row.get(2)?,
                        tries: row.get(3)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn retry_removal_report(&self, id: &str, try_at_ms: i64) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE removal_reports SET try_at_ms=?2, tries=MIN(tries+1, 4) WHERE press_id=?1",
                (id, try_at_ms),
            )?;
            Ok(())
        })
    }

    pub fn finish_removal_report(&self, id: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM removal_reports WHERE press_id=?1", [id])?;
            Ok(())
        })
    }

    pub fn discard_removal_reports(&self) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM removal_reports", [])?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_history_retains_only_the_newest_200_presses_for_30_days() {
        let store = crate::test_scratch::open_store(&super::super::plexus_store_descriptor(
            crate::test_scratch::store_path(),
        ))
        .unwrap();
        let now = MAX_AGE_MS * 2;
        let (old_id, keep_id) = store.sql_for_test(|conn| {
            let add = |at| {
                enqueue(
                    conn,
                    at,
                    Press::PluginOff,
                    PressPlace::ThisComputer,
                    false,
                    vec![json!({"id":"row"})],
                )
            };
            add(now - MAX_AGE_MS)?;
            let newest = || {
                conn.query_row(
                    "SELECT press_id FROM removal_reports ORDER BY rowid DESC LIMIT 1",
                    [],
                    |row| row.get::<_, String>(0),
                )
            };
            let old = newest()?;
            add(now - MAX_AGE_MS + 1)?;
            let keep = newest()?;
            // Age is tested before the size cap can remove the borderline press.
            prune(conn, now)?;
            Ok((old, keep))
        });
        let oldest = store.first_removal_report(now).unwrap().unwrap();
        assert_ne!(oldest.id, old_id);
        assert_eq!(oldest.id, keep_id);
        store.sql_for_test(|conn| {
            for n in 0..201 {
                enqueue(
                    conn,
                    now + n,
                    Press::PluginOff,
                    PressPlace::ThisComputer,
                    false,
                    vec![json!({"id":n})],
                )?;
            }
            let count: i64 =
                conn.query_row("SELECT count(*) FROM removal_reports", [], |row| row.get(0))?;
            assert_eq!(count, 200);
            Ok(())
        });
        let first = store.first_removal_report(now + 200).unwrap().unwrap();
        let body: Value = serde_json::from_str(&first.body).unwrap();
        assert_eq!(body["rows"][0]["id"], 1);
    }
}
