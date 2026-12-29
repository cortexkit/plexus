//! History waiting to be acknowledged by Approvals. A press adds its snapshot
//! in the same transaction that gives or ends the permissions.
//!
//! What was given waits in a table of its own. Versions of Plexus before 0.1.15
//! can open this store, too, and send every row of `removal_reports` as a removal.

use super::PlexusStore;
use cortexkit_store::StoreError;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ROWS: usize = 64;
const MAX_PRESS_COUNT: i64 = 200;
const MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportKind {
    Removed,
    Given,
}

impl ReportKind {
    pub const ALL: [Self; 2] = [Self::Removed, Self::Given];

    fn table(self) -> &'static str {
        match self {
            Self::Removed => "removal_reports",
            Self::Given => "given_reports",
        }
    }

    /// The member of the report that has the time of the press, also its column.
    fn time(self) -> &'static str {
        match self {
            Self::Removed => "removed_at_ms",
            Self::Given => "given_at_ms",
        }
    }
}

/// The fingerprint of a paired device. It comes from the route's stamp, never
/// from what the caller sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressDevice(u128);

impl PressDevice {
    /// Takes 32 lowercase hexadecimal characters.
    pub fn parse(fingerprint: &str) -> Option<Self> {
        let written = fingerprint
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        (fingerprint.len() == 32 && written)
            .then(|| u128::from_str_radix(fingerprint, 16).ok().map(Self))
            .flatten()
    }
}

#[derive(Clone, Copy)]
pub enum PressPlace {
    ThisComputer,
    PairedComputer(Option<PressDevice>),
    Phone(Option<PressDevice>),
}

/// Where the press happened and whether the daemon checked it with the person.
#[derive(Clone, Copy)]
pub struct PressBy {
    pub place: PressPlace,
    pub verified: bool,
}

impl PressBy {
    pub fn new(place: PressPlace, verified: bool) -> Self {
        Self { place, verified }
    }

    pub fn command(verified: bool) -> Self {
        Self::new(PressPlace::ThisComputer, verified)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Press {
    PluginOff,
    ServerRemoved,
    ServerChangeAccepted,
    CommandTook,
    PluginOn,
    ServerAdded,
    RuleAdded,
    CommandGave,
}

impl Press {
    fn kind(self) -> ReportKind {
        match self {
            Self::PluginOff
            | Self::ServerRemoved
            | Self::ServerChangeAccepted
            | Self::CommandTook => ReportKind::Removed,
            Self::PluginOn | Self::ServerAdded | Self::RuleAdded | Self::CommandGave => {
                ReportKind::Given
            }
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::PluginOff => "plugin_off",
            Self::ServerRemoved => "server_removed",
            Self::ServerChangeAccepted => "server_change_accepted",
            Self::PluginOn => "plugin_on",
            Self::ServerAdded => "server_added",
            Self::RuleAdded => "rule_added",
            Self::CommandTook | Self::CommandGave => "command_line",
        }
    }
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
            tracing::warn!(target: "consent", "Permission history could not be read for a report");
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
    press: Press,
    by: PressBy,
    shared: bool,
    rows: Vec<Value>,
) -> Value {
    let more = rows.len().saturating_sub(MAX_ROWS);
    let rows: Vec<Value> = rows.into_iter().take(MAX_ROWS).map(as_reported).collect();
    // This queued message keeps the English and words as they were at the press.
    // Neither text is written back to the permission store.
    let (place, device) = match by.place {
        PressPlace::ThisComputer => ("this_computer", None),
        PressPlace::PairedComputer(device) => ("paired_computer", device),
        PressPlace::Phone(device) => ("phone", device),
    };
    let mut body = json!({
        "id": id,
        press.kind().time(): now,
        "scope": if shared { "all_computers" } else { "this_computer" },
        "pressed": press.word(),
        "by": {"place": place},
        "rows": rows,
    });
    if let Some(PressDevice(fingerprint)) = device {
        body["by"]["device"] = json!(format!("{fingerprint:032x}"));
    }
    if by.verified {
        body["by"]["verified"] = json!(true);
    }
    if more > 0 {
        body["more"] = json!(more);
    }
    body
}

/// Queue one press. The caller wakes the task that sends reports after its commit.
pub(crate) fn enqueue(
    conn: &Connection,
    now: i64,
    press: Press,
    by: PressBy,
    shared: bool,
    rows: Vec<Value>,
) -> rusqlite::Result<bool> {
    if rows.is_empty() {
        return Ok(false);
    }
    let mut nonce = [0; 16];
    if getrandom::fill(&mut nonce).is_err() {
        tracing::warn!(target: "consent", "Permission history could not get an identifier for a report");
        return Ok(false);
    }
    let id = hex::encode(nonce);
    let body = report_body(&id, now, press, by, shared, rows).to_string();
    let kind = press.kind();
    conn.execute(
        &format!(
            "INSERT INTO {} (press_id, {}, body, try_at_ms, tries) VALUES (?1, ?2, ?3, ?2, 0)",
            kind.table(),
            kind.time()
        ),
        (id, now, body),
    )?;
    prune(conn, kind, now)?;
    Ok(true)
}

fn prune(conn: &Connection, kind: ReportKind, now: i64) -> rusqlite::Result<()> {
    let (table, time) = (kind.table(), kind.time());
    let count = conn.execute(
        &format!(
            "DELETE FROM {table} WHERE {time} <= ?1 OR press_id IN (
                SELECT press_id FROM {table} ORDER BY {time} DESC, rowid DESC
                LIMIT -1 OFFSET ?2
            )"
        ),
        (now.saturating_sub(MAX_AGE_MS), MAX_PRESS_COUNT),
    )?;
    if count > 0 {
        tracing::warn!(target: "consent", count = %count, "Old permission history reports were dropped");
    }
    Ok(())
}

/// Queue what a person's command gave: every row that is new or lasts longer than `before`.
pub(crate) fn enqueue_given_by_command(
    store: &PlexusStore,
    conn: &Connection,
    before: Option<crate::permissions::ListedBefore>,
    now: i64,
    by: PressBy,
) -> rusqlite::Result<bool> {
    let rows = before.and_then(|before| snapshot(|| before.given(store, conn, now)));
    enqueue(
        conn,
        now,
        Press::CommandGave,
        by,
        false,
        rows.unwrap_or_default(),
    )
}

/// Keep the waiting reports of a backup from another computer, but not where
/// the person pressed: "this computer" would now be the wrong one.
pub(crate) fn forget_places_on_conn(conn: &Connection) -> rusqlite::Result<()> {
    for kind in ReportKind::ALL {
        conn.execute(
            &format!(
                "UPDATE {} SET body=json_remove(body, '$.by') WHERE json_valid(body)",
                kind.table()
            ),
            [],
        )?;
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

    pub(crate) fn wake_history_reports(&self, added: bool) {
        if added {
            self.inner.history_reports_ready.notify_one();
        }
    }

    pub async fn history_report_ready(&self) {
        self.inner.history_reports_ready.notified().await;
    }

    pub fn first_history_report(
        &self,
        kind: ReportKind,
        now: i64,
    ) -> Result<Option<PendingReport>, StoreError> {
        self.inner.with_conn_fenced(|conn| {
            prune(conn, kind, now)?;
            conn.query_row(
                &format!(
                    "SELECT press_id, body, try_at_ms, tries FROM {} ORDER BY {}, rowid LIMIT 1",
                    kind.table(),
                    kind.time()
                ),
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

    pub fn retry_history_report(
        &self,
        kind: ReportKind,
        id: &str,
        try_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                &format!(
                    "UPDATE {} SET try_at_ms=?2, tries=MIN(tries+1, 4) WHERE press_id=?1",
                    kind.table()
                ),
                (id, try_at_ms),
            )?;
            Ok(())
        })
    }

    pub fn finish_history_report(&self, kind: ReportKind, id: &str) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(
                &format!("DELETE FROM {} WHERE press_id=?1", kind.table()),
                [id],
            )?;
            Ok(())
        })
    }

    pub fn discard_history_reports(&self, kind: ReportKind) -> Result<(), StoreError> {
        self.inner.with_conn_fenced(|conn| {
            conn.execute(&format!("DELETE FROM {}", kind.table()), [])?;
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
                    PressBy::command(false),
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
            prune(conn, ReportKind::Removed, now)?;
            Ok((old, keep))
        });
        let oldest = store
            .first_history_report(ReportKind::Removed, now)
            .unwrap()
            .unwrap();
        assert_ne!(oldest.id, old_id);
        assert_eq!(oldest.id, keep_id);
        store.sql_for_test(|conn| {
            for n in 0..201 {
                enqueue(
                    conn,
                    now + n,
                    Press::PluginOff,
                    PressBy::command(false),
                    false,
                    vec![json!({"id":n})],
                )?;
            }
            let count: i64 =
                conn.query_row("SELECT count(*) FROM removal_reports", [], |row| row.get(0))?;
            assert_eq!(count, 200);
            Ok(())
        });
        let first = store
            .first_history_report(ReportKind::Removed, now + 200)
            .unwrap()
            .unwrap();
        let body: Value = serde_json::from_str(&first.body).unwrap();
        assert_eq!(body["rows"][0]["id"], 1);
    }
}
