//! Durable state for scans and delivery. A stored admission is only a candidate
//! for a live check, not permission to release message content or a count.

mod delivery;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};

use cortexkit_store::{SqliteStore, StorageDescriptor};
use cortexkit_store_types::{Isolation, StorageBackend};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use uuid::Uuid;

use crate::{google, rule::History};

pub use delivery::{
    Batch, BatchRequest, BatchResult, ListScope, PreviousDisposition, PreviousSettlement,
};
pub(crate) use delivery::{BatchCheck, BatchWork, Candidate, changed};

pub const FILE_NAME: &str = "mail-gmail.db";
pub(crate) const MINUTE: i64 = 60_000;
pub(crate) const DAY: i64 = 24 * 60 * MINUTE;
pub(crate) const RETENTION: i64 = 30 * DAY;
const NEW_ASSIGNMENT: i64 = 10 * MINUTE;
const DAILY_UNITS: u32 = 2_500;

pub struct Store {
    db: SqliteStore,
    path: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Storage,
    Stale,
    Invalid,
    InvalidCursor,
    FileRemoval,
}

impl From<cortexkit_store::StoreError> for StoreError {
    fn from(_: cortexkit_store::StoreError) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum State {
    Starting = 0,
    Ready = 1,
    ClockWrong = 2,
    LimitReached = 3,
    TemporaryFailure = 4,
    SignInNeeded = 5,
    PermissionMissing = 6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub last_finished_ms: Option<i64>,
    pub next_look_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub id: String,
    pub from_ms: i64,
    pub until_ms: i64,
}

pub struct AssignmentBinding {
    pub assignment_id: String,
    pub revision: String,
    pub account_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MatchChange {
    pub assignment_id: String,
    pub revision: String,
    pub change_id: String,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Route {
    pub id: String,
    pub account: String,
    pub generation: String,
    pub history: History,
    pub floor_ms: i64,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Scan {
    pub routes: Vec<Route>,
    pub watermarks: BTreeMap<String, Option<i64>>,
    pub status: Status,
    pub failures: u32,
}

impl Scan {
    pub fn retain(&mut self, keep: impl Fn(&Route) -> bool) {
        self.routes.retain(keep);
        self.watermarks
            .retain(|id, _| self.routes.iter().any(|route| &route.id == id));
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct Admission {
    pub assignment: String,
    pub message: String,
    pub receipt_ms: i64,
    pub allowance_ms: u32,
}

pub(crate) struct Finish<'a> {
    pub started_ms: i64,
    pub next_ms: i64,
    pub state: State,
    pub unreadable: bool,
    pub coverage_cut_ms: Option<i64>,
    pub admissions: &'a [Admission],
}

impl Store {
    /// Open a separate owned store. A separate namespace keeps its writer
    /// lease independent of the main Plexus database.
    pub fn open(directory: &Path) -> Result<Self, StoreError> {
        let path = directory.join(FILE_NAME);
        let db = cortexkit_store::open_sqlite(&descriptor(&path)?)?;
        db.with_conn(|conn| {
            conn.busy_timeout(Duration::from_secs(5))?;
            conn.pragma_update(None, "foreign_keys", true)?;
            conn.pragma_update(None, "secure_delete", true)
        })?;
        db.with_conn_fenced(|tx| tx.execute_batch(include_str!("store/schema.sql")))?;
        Ok(Self { db, path })
    }

    /// Keep the many simulated arrivals cheap without changing transactions,
    /// matching, or reopen tests, which still use a normally synced store.
    #[cfg(feature = "test-support")]
    pub fn skip_disk_sync_for_model(&self) -> Result<(), StoreError> {
        Ok(self
            .db
            .with_conn(|conn| conn.pragma_update(None, "synchronous", "OFF"))?)
    }

    /// Install a fresh, currently authorized assignment. Updating a different
    /// revision requires the revision the caller actually replaced.
    pub fn apply_assignment(
        &self,
        account: &str,
        id: &str,
        previous_revision: Option<&str>,
        history: &History,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if !google::valid_id(account) || !google::valid_id(id) || history.start_ms() > now_ms {
            return Err(StoreError::Invalid);
        }
        let encoded = serde_json::to_string(history).map_err(|_| StoreError::Invalid)?;
        self.db.with_conn_fenced(|tx| {
            if let Some(route) = load_route(tx, id)? {
                if route.account != account || !route.history.same_route(history) { return Ok(false); }
                if route.history.revision() == history.revision() { return Ok(route.history == *history); }
                if previous_revision != Some(route.history.revision()) { return Ok(false); }
                tx.execute("UPDATE assignments SET revision=?2, history=?3 WHERE id=?1", params![id, history.revision(), encoded])?;
                tx.execute("UPDATE batches SET changed=1 WHERE assignment=?1 AND NOT settled", [id])?;
                tx.execute("DELETE FROM batches WHERE assignment=?1 AND settled", [id])?;
                tx.execute("DELETE FROM batch_positions WHERE assignment=?1", [id])?;
                tx.execute("DELETE FROM message_refs WHERE assignment=?1", [id])?;
                tx.execute("DELETE FROM page_refs WHERE assignment=?1", [id])?;
            } else {
                if previous_revision.is_some() { return Ok(false); }
                let start = history.start_ms();
                let floor = if now_ms.saturating_sub(start) <= NEW_ASSIGNMENT { start } else { now_ms };
                tx.execute("INSERT OR IGNORE INTO accounts(id,generation) VALUES (?1,?2)", params![account, reference()])?;
                tx.execute("INSERT INTO assignments (id,account,revision,history,floor_ms,settlement_lost) VALUES (?1,?2,?3,?4,?5,?6)",
                    params![id, account, history.revision(), encoded, floor, floor > start])?;
                if floor > start { note_gap(tx, id, start, floor)?; }
            }
            Ok(true)
        })?.then_some(()).ok_or(StoreError::Stale)
    }

    pub fn end_assignment(&self, id: &str, revision: &str) -> Result<bool, StoreError> {
        Ok(self.db.with_conn_fenced(|tx| {
            tx.execute(
                "DELETE FROM assignments WHERE id=?1 AND revision=?2",
                [id, revision],
            )
        })? == 1)
    }

    /// Only binding metadata is needed to reconcile removals after restart.
    pub fn assignments(&self) -> Result<Vec<AssignmentBinding>, StoreError> {
        Ok(self.db.with_read(|conn| {
            let mut rows =
                conn.prepare("SELECT id,revision,account FROM assignments ORDER BY id")?;
            rows.query_map([], |row| {
                Ok(AssignmentBinding {
                    assignment_id: row.get(0)?,
                    revision: row.get(1)?,
                    account_id: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()
        })?)
    }

    /// Picker references outlive sign-ins but cannot be reconstructed from a
    /// mailbox address. Inserting and reading in one transaction makes two
    /// concurrent picker reads return the same reference for that account.
    pub fn address_id(&self, account_id: &str) -> Result<String, StoreError> {
        Ok(self.db.with_conn_fenced(|tx| {
            // A version-4 UUID reserves six bits. Use two so a picker reference
            // has more than 128 random bits without deriving it from the account.
            let id = format!("adr-{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            tx.execute("INSERT INTO address_ids (account,reference) VALUES (?1,?2) ON CONFLICT(account) DO NOTHING",
                params![account_id, id])?;
            tx.query_row("SELECT reference FROM address_ids WHERE account=?1", [account_id], |row| row.get(0))
        })?)
    }

    pub fn account_for_address(&self, address_id: &str) -> Result<Option<String>, StoreError> {
        Ok(self.db.with_read(|conn| {
            conn.query_row(
                "SELECT account FROM address_ids WHERE reference=?1",
                [address_id],
                |row| row.get(0),
            )
            .optional()
        })?)
    }

    /// Use for both removal and replacement of a sign-in. Nothing is carried
    /// over to the new account, including its last scan watermark.
    pub fn remove_account(&self, account: &str) -> Result<(), StoreError> {
        self.db
            .with_conn_fenced(|tx| tx.execute("DELETE FROM accounts WHERE id=?1", [account]))?;
        Ok(())
    }

    /// Uninstallation must stop users of this store before removing its file.
    pub fn delete_everything(self) -> Result<(), StoreError> {
        self.db.with_conn_fenced(|tx| {
            tx.execute_batch(
                "DELETE FROM accounts; DELETE FROM address_ids; DELETE FROM daily_budget;",
            )
        })?;
        self.db.with_conn(|conn| {
            let busy: i64 =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
            if busy == 0 {
                Ok(())
            } else {
                Err(rusqlite::Error::ExecuteReturnedResults)
            }
        })?;
        drop(self.db);
        // SQLite must be closed before unlinking, but another writer must not
        // be allowed to open the file while it is being removed.
        let _lease = cortexkit_store::acquire_store_lease(&descriptor(&self.path)?)?;
        std::fs::remove_file(self.path).map_err(|_| StoreError::FileRemoval)
    }

    pub fn status(&self, account: &str) -> Result<Option<Status>, StoreError> {
        Ok(self.db.with_read(|conn| {
            load_status(conn, account).map(|status| status.map(|(status, _)| status))
        })?)
    }

    pub fn last_checked(
        &self,
        assignment_id: &str,
        revision: &str,
    ) -> Result<Option<i64>, StoreError> {
        Ok(self.db.with_read(|conn| {
            conn.query_row(
                "SELECT last_finished_ms FROM assignments WHERE id=?1 AND revision=?2",
                [assignment_id, revision],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()
            .map(Option::flatten)
        })?)
    }

    pub fn gap(&self, id: &str, revision: &str) -> Result<Option<Gap>, StoreError> {
        Ok(self.db.with_read(|conn| conn.query_row(
            "SELECT g.reference,g.from_ms,g.until_ms FROM gaps g JOIN assignments a ON a.id=g.assignment WHERE a.id=?1 AND a.revision=?2",
            [id, revision], |row| Ok(Gap { id: row.get(0)?, from_ms: row.get(1)?, until_ms: row.get(2)? }),
        ).optional())?)
    }

    pub fn gap_seen(&self, id: &str, revision: &str, gap_id: &str) -> Result<bool, StoreError> {
        Ok(self.db.with_conn_fenced(|tx| tx.execute(
            "DELETE FROM gaps WHERE assignment=?1 AND reference=?3 AND EXISTS(SELECT 1 FROM assignments WHERE id=?1 AND revision=?2)",
            [id, revision, gap_id],
        ))? == 1)
    }

    pub(crate) fn route(&self, id: &str, revision: &str) -> Result<Route, StoreError> {
        self.db
            .with_read(|conn| load_route(conn, id))?
            .filter(|r| r.history.revision() == revision)
            .ok_or(StoreError::Stale)
    }

    pub(crate) fn scan(&self, account: &str) -> Result<Option<Scan>, StoreError> {
        Ok(self.db.with_read(|conn| load_scan(conn, account))?)
    }

    pub(crate) fn finish(
        &self,
        account: &str,
        snapshot: &Scan,
        result: Finish<'_>,
    ) -> Result<Vec<MatchChange>, StoreError> {
        self.db.with_conn_fenced(|tx| {
            let Some(mut live) = load_scan(tx, account)? else {return Ok(None);};
            live.retain(|row| snapshot.watermarks.contains_key(&row.id));
            if &live != snapshot { return Ok(None); }
            let ready = result.state == State::Ready;
            tx.execute("UPDATE accounts SET last_finished_ms=CASE WHEN ?2 THEN ?3 ELSE last_finished_ms END,
                next_look_ms=?4, state=?5, failures=CASE WHEN ?2 THEN 0 ELSE failures+1 END WHERE id=?1",
                params![account, ready, result.started_ms, result.next_ms, result.state as i64])?;
            for route in &snapshot.routes {
                let last = snapshot.watermarks[&route.id].unwrap_or(route.floor_ms).max(route.floor_ms);
                if let Some(cut) = result.coverage_cut_ms.filter(|cut| last < *cut) {
                    note_gap(tx, &route.id, last, cut)?;
                }
                if result.unreadable {
                    note_gap(tx, &route.id, last.min(result.started_ms), result.started_ms)?;
                }
                if ready {
                    tx.execute("UPDATE assignments SET last_finished_ms=?2 WHERE id=?1", params![route.id,result.started_ms])?;
                }
                tx.execute("DELETE FROM admissions WHERE assignment=?1 AND receipt_ms<=?2", params![route.id, result.started_ms - RETENTION])?;
                tx.execute("DELETE FROM batches WHERE assignment=?1 AND settled AND created_ms<=?2", params![route.id, result.started_ms - RETENTION])?;
                tx.execute("DELETE FROM page_refs WHERE assignment=?1 AND deadline_ms<=?2", params![route.id, result.started_ms])?;
            }
            let mut changed = BTreeSet::new();
            if ready {
                for admission in result.admissions {
                    if admit(tx, admission)? { changed.insert(admission.assignment.as_str()); }
                }
            }
            Ok(Some(snapshot.routes.iter().filter(|route| changed.contains(route.id.as_str()))
                .map(|route| MatchChange {
                    assignment_id: route.id.clone(), revision: route.history.revision().to_owned(), change_id: reference(),
                }).collect()))
        })?.ok_or(StoreError::Stale)
    }

    /// Reserve before sending so a failed page or a crash cannot refund quota.
    /// The budget is shared by every account and by live delivery rechecks.
    pub(crate) fn charge(&self, ends_ms: i64, units: u32) -> Result<bool, StoreError> {
        Ok(self.db.with_conn_fenced(|tx| {
            tx.execute("INSERT INTO daily_budget VALUES (1,?1,0,0)
                ON CONFLICT(singleton) DO UPDATE SET ends_ms=excluded.ends_ms,units=0,refused=0 WHERE ends_ms<excluded.ends_ms", [ends_ms])?;
            tx.execute("UPDATE daily_budget SET units=units+?2 WHERE singleton=1 AND ends_ms=?1 AND NOT refused AND units+?2<=?3", params![ends_ms,units,DAILY_UNITS]).map(|rows| rows == 1)
        })?)
    }

    pub(crate) fn quota_refused(&self, ends_ms: i64) -> Result<(), StoreError> {
        self.db.with_conn_fenced(|tx| tx.execute("INSERT INTO daily_budget VALUES (1,?1,0,1)
            ON CONFLICT(singleton) DO UPDATE SET ends_ms=excluded.ends_ms,refused=1,
            units=CASE WHEN ends_ms=excluded.ends_ms THEN units ELSE 0 END WHERE ends_ms<=excluded.ends_ms", [ends_ms]))?;
        Ok(())
    }
}

fn descriptor(path: &Path) -> Result<StorageDescriptor, StoreError> {
    Ok(StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: "mail-gmail".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().ok_or(StoreError::Invalid)?.into(),
        },
    })
}

fn load_route(conn: &Connection, id: &str) -> rusqlite::Result<Option<Route>> {
    conn.query_row("SELECT a.account,a.history,a.floor_ms,s.generation FROM assignments a JOIN accounts s ON s.id=a.account WHERE a.id=?1", [id], |row| {
        let encoded: String = row.get(1)?;
        let history = serde_json::from_str(&encoded).map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(Route { id: id.into(), account: row.get(0)?, history, floor_ms: row.get(2)?, generation: row.get(3)? })
    }).optional()
}

fn load_status(conn: &Connection, account: &str) -> rusqlite::Result<Option<(Status, u32)>> {
    conn.query_row(
        "SELECT state,last_finished_ms,next_look_ms,failures FROM accounts WHERE id=?1",
        [account],
        |row| {
            let state = match row.get::<_, i64>(0)? {
                0 => State::Starting,
                1 => State::Ready,
                2 => State::ClockWrong,
                3 => State::LimitReached,
                4 => State::TemporaryFailure,
                5 => State::SignInNeeded,
                6 => State::PermissionMissing,
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            Ok((
                Status {
                    state,
                    last_finished_ms: row.get(1)?,
                    next_look_ms: row.get(2)?,
                },
                row.get(3)?,
            ))
        },
    )
    .optional()
}

fn load_scan(conn: &Connection, account: &str) -> rusqlite::Result<Option<Scan>> {
    let Some((status, failures)) = load_status(conn, account)? else {
        return Ok(None);
    };
    let mut statement =
        conn.prepare("SELECT id,last_finished_ms FROM assignments WHERE account=?1 ORDER BY id")?;
    let watermarks = statement
        .query_map([account], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?))
        })?
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let routes = watermarks
        .keys()
        .map(|id| load_route(conn, id)?.ok_or(rusqlite::Error::InvalidQuery))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Scan {
        routes,
        watermarks,
        status,
        failures,
    }))
}

fn admit(tx: &Transaction<'_>, row: &Admission) -> rusqlite::Result<bool> {
    let written = tx.execute("INSERT INTO admissions (assignment,message,receipt_ms,allowance_ms,position)
        SELECT id,?2,?3,?4,high+1 FROM assignments WHERE id=?1
        ON CONFLICT(assignment,message) DO UPDATE SET receipt_ms=excluded.receipt_ms,allowance_ms=excluded.allowance_ms,
            position=excluded.position,gone=0
        WHERE gone AND position>(SELECT accepted FROM assignments WHERE id=?1)",
        params![row.assignment,row.message,row.receipt_ms,row.allowance_ms])?;
    if written != 0 {
        tx.execute(
            "UPDATE assignments SET high=high+1 WHERE id=?1",
            [&row.assignment],
        )?;
    }
    Ok(written != 0)
}

fn note_gap(tx: &Transaction<'_>, assignment: &str, from: i64, until: i64) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO gaps VALUES (?1,?2,?3,?4) ON CONFLICT(assignment) DO UPDATE SET
         reference=excluded.reference,from_ms=min(from_ms,excluded.from_ms),until_ms=max(until_ms,excluded.until_ms)
         WHERE from_ms>excluded.from_ms OR until_ms<excluded.until_ms", params![assignment,reference(),from,until])?;
    Ok(())
}

fn reference() -> String {
    Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_is_durable_and_daily_not_per_account() {
        let scratch = tempfile::tempdir().unwrap();
        let mut store = Store::open(scratch.path()).unwrap();
        assert!(store.charge(DAY, DAILY_UNITS - 1).unwrap());
        assert!(!store.charge(DAY, 2).unwrap());
        drop(store);
        store = Store::open(scratch.path()).unwrap();
        assert!(store.charge(DAY, 1).unwrap());
        assert!(!store.charge(DAY, 1).unwrap());
        store.quota_refused(2 * DAY).unwrap();
        assert!(!store.charge(2 * DAY, 1).unwrap());
        assert!(store.charge(3 * DAY, 1).unwrap());
        assert!(!store.charge(DAY, 1).unwrap());
    }

    #[test]
    fn secure_delete_enabled_and_uninstall_removes_file() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::open(scratch.path()).unwrap();
        assert!(
            store
                .db
                .with_conn(|conn| conn
                    .pragma_query_value(None, "secure_delete", |row| row.get::<_, bool>(0)))
                .unwrap()
        );
        assert!(scratch.path().join(FILE_NAME).is_file());
        store.delete_everything().unwrap();
        assert!(!scratch.path().join(FILE_NAME).exists());
    }
}
