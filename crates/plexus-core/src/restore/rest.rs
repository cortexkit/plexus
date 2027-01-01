//! Put work from the backup to rest before the restored database can be opened live.
//! The old command and arguments of a local server are kept only to show what the
//! person reviewed; the adapter's settings are the only source of programs to run.

use super::*;
use crate::restore::{Backup, Counts, Error, Work};
use crate::{federated_journal, grant_journal, label_journal, paired_deny_journal};
use crate::{restriction_journal, rule_journal, shared_deny_journal, shared_removal_journal};
use github_store::agent_move::restored;

pub(crate) const JOURNALS: [&str; 10] = [
    grant_journal::NAME,
    federated_journal::NAME,
    label_journal::NAME,
    rule_journal::NAME,
    restriction_journal::NAME,
    limits_journal::NAME,
    mail_limits::JOURNAL,
    shared_deny_journal::NAME,
    paired_deny_journal::NAME,
    shared_removal_journal::NAME,
];

pub(crate) fn journal_parser(name: &str) -> fn(&[u8]) -> Result<(), String> {
    match name {
        grant_journal::NAME => |line| grant_journal::parse_record(line).map(drop),
        federated_journal::NAME => |line| federated_journal::parse_record(line).map(drop),
        label_journal::NAME => |line| label_journal::parse(line).map(drop),
        rule_journal::NAME => |line| rule_journal::parse_record(line).map(drop),
        restriction_journal::NAME => |line| restriction_journal::parse(line).map(drop),
        limits_journal::NAME => |line| limits_journal::parse(line).map(drop),
        mail_limits::JOURNAL => |line| mail_limits::parse(line).map(drop),
        shared_deny_journal::NAME => |line| shared_deny_journal::parse(line).map(drop),
        paired_deny_journal::NAME => |line| paired_deny_journal::parse(line).map(drop),
        shared_removal_journal::NAME => |line| shared_removal_journal::parse(line).map(drop),
        _ => unreachable!("portable journal names are validated against the replay parsers"),
    }
}

#[derive(Default)]
pub(crate) struct Inspected {
    pub counts: Counts,
    pub group: Option<String>,
    pub unreadable: bool,
    /// The Fonsos that came here from another computer with their bots.
    pub arrived: Vec<String>,
    sent: Sent,
}

/// What a store that is replaced has sent. The store that takes its place must
/// know it: a paid search still has to be reported, and a module may ask once
/// more for a GitHub write that was done already.
#[derive(Default)]
struct Sent {
    usage: Vec<UsageRow>,
    receipts: Vec<Vec<rusqlite::types::Value>>,
}

fn read_only(path: &Path, immutable: bool, work: &Work) -> rusqlite::Result<Connection> {
    let url = reqwest::Url::from_file_path(path)
        .map_err(|()| rusqlite::Error::InvalidPath(path.to_owned()))?;
    let mode = if immutable { "immutable=1" } else { "mode=ro" };
    let mut conn = Connection::open_with_flags(
        format!("{url}?{mode}"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    work.sqlite(&mut conn)?;
    Ok(conn)
}

pub(crate) fn inspect_backup(
    path: &Path,
    backup: &Backup,
    group: Option<&str>,
    work: &Work,
) -> Result<Counts, Error> {
    let conn = read_only(path, true, work).map_err(|_| Error::DamagedBackup)?;
    let invalid = |_| Error::DamagedBackup;
    let version = conn
        .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
        .map_err(invalid)?;
    let steps = CHAIN
        .check(&conn, "plexus")
        .map_err(|_| Error::DamagedBackup)?;
    if version > steps.migrated.chain_max || !steps.can_serve() {
        return Err(Error::UpdateRequired);
    }
    let check = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))
        .map_err(invalid)?;
    if check != "ok" {
        return Err(Error::DamagedBackup);
    }
    Ok(counts(
        &conn,
        !backup.this_computer && !same_group(&conn, group),
        !backup.this_computer,
    ))
}

/// Read what is here now. With `replace`, it's about to be replaced: then the
/// caller has the only right to write to it, and what it has sent must be read.
pub(crate) fn inspect_existing(path: &Path, replace: bool, work: &Work) -> Inspected {
    use crate::restore::file_exists;
    if only_its_log_is_left(path) {
        return Inspected {
            unreadable: true,
            ..Inspected::default()
        };
    }
    match file_exists(path) {
        Ok(true) => {}
        Ok(false) => return Inspected::default(),
        Err(_) => {
            return Inspected {
                unreadable: true,
                ..Inspected::default()
            }
        }
    }
    let Some(immutable) = existing_mode(path).or(replace.then_some(false)) else {
        return Inspected::default();
    };
    match read_only(path, immutable, work).and_then(|conn| {
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
            r.get::<_, i64>(0)
        })?;
        let sent = if replace {
            sent(&conn)?
        } else {
            Sent::default()
        };
        Ok((conn, sent))
    }) {
        Ok((conn, sent)) => Inspected {
            counts: counts(&conn, false, false),
            group: group(&conn),
            // A store from before bots could move has no such table.
            arrived: restored::arrived(&conn).unwrap_or_default(),
            sent,
            unreadable: false,
        },
        Err(error) => Inspected {
            unreadable: !matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ),
            ..Inspected::default()
        },
    }
}

/// The database is gone or empty while its log still holds data. Opening it
/// would make SQLite drop the log without a word, so that isn't "nothing here".
fn only_its_log_is_left(path: &Path) -> bool {
    let holds_data = |path: &Path| std::fs::metadata(path).is_ok_and(|meta| meta.len() > 0);
    let mut log = path.as_os_str().to_os_string();
    log.push("-wal");
    !holds_data(path) && holds_data(Path::new(&log))
}

fn existing_mode(path: &Path) -> Option<bool> {
    let sidecar = |suffix: &str| {
        let mut path = path.as_os_str().to_os_string();
        path.push(suffix);
        crate::restore::file_exists(Path::new(&path)).ok()
    };
    // Opening in immutable mode does not start a write-ahead log (WAL). Do not use it to
    // count a running store's committed changes. Use its already open WAL only
    // when both sidecars exist; otherwise omit counts rather than create one.
    // A concurrent daemon shutdown can remove them between this check and open.
    match (sidecar("-wal"), sidecar("-shm"), sidecar("-journal")) {
        (Some(false), _, Some(false)) => Some(true),
        (Some(true), Some(true), Some(false)) => Some(false),
        _ => None,
    }
}

type UsageRow = (String, String, i64, i64);

fn sent(conn: &Connection) -> rusqlite::Result<Sent> {
    // A store from before one of these tables has nothing to say there.
    let has_table = |name: &str| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [name],
            |r| r.get::<_, bool>(0),
        )
    };
    let mut sent = Sent::default();
    if has_table("usage_outbox")? {
        sent.usage = conn
            .prepare("SELECT producer_ref,params_json,next_attempt_at_ms,failures FROM usage_outbox ORDER BY sequence")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
    }
    if has_table("github_bot_receipt")? {
        // Nothing was sent for one that still waits for a person.
        let mut query = conn.prepare(&format!(
            "SELECT {} FROM github_bot_receipt WHERE state<>'pending_approval'",
            github_store::RECEIPT_COLUMNS
        ))?;
        let columns = query.column_count();
        sent.receipts = query
            .query_map([], |r| (0..columns).map(|i| r.get(i)).collect())?
            .collect::<rusqlite::Result<_>>()?;
    }
    Ok(sent)
}

fn insert_sent(conn: &Connection, sent: &Sent) -> rusqlite::Result<bool> {
    let mut inserted = false;
    let insert_receipt = format!(
        "INSERT OR REPLACE INTO github_bot_receipt ({})
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13
         WHERE NOT EXISTS (SELECT 1 FROM github_bot_receipt r
             WHERE r.agent_id=?1 AND r.request_nonce=?2 AND r.updated_at>=?13)",
        github_store::RECEIPT_COLUMNS
    );
    for row in &sent.receipts {
        inserted |= conn
            .prepare_cached(&insert_receipt)?
            .execute(rusqlite::params_from_iter(row))?
            != 0;
    }
    for (producer_ref, params_json, next_attempt, failures) in &sent.usage {
        inserted |= conn.execute(
            "INSERT INTO usage_outbox(producer_ref,params_json,next_attempt_at_ms,failures)
             VALUES (?1,?2,?3,?4) ON CONFLICT(producer_ref) DO NOTHING",
            (producer_ref, params_json, next_attempt, failures),
        )? != 0;
    }
    Ok(inserted)
}

/// A store that cannot be read stays in the undo folder; it must not prevent
/// the old files from coming back. Do not start either store or replay journals.
pub(crate) fn carry_back_sent(taken: &Path, live: &Path, work: &Work) -> Result<bool, Error> {
    if !crate::restore::file_exists(taken)? {
        return Ok(false);
    }
    let immutable = existing_mode(taken).unwrap_or(false);
    let Ok(sent) = read_only(taken, immutable, work).and_then(|conn| sent(&conn)) else {
        return Ok(true);
    };
    if sent.usage.is_empty() && sent.receipts.is_empty() {
        return Ok(false);
    }
    let Ok(mut conn) =
        Connection::open_with_flags(live, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
    else {
        return Ok(true);
    };
    let Ok(transaction) = conn.transaction() else {
        return Ok(true);
    };
    let inserted = match insert_sent(&transaction, &sent) {
        Ok(inserted) => inserted,
        Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
            return Err(Error::no_room());
        }
        Err(_) => return Ok(true),
    };
    if inserted {
        transaction.commit().map_err(|error| {
            if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
                Error::no_room()
            } else {
                Error::Failed(error.to_string())
            }
        })?;
        work.after_change()?;
    }
    Ok(false)
}

fn group(conn: &Connection) -> Option<String> {
    conn.query_row("SELECT fleet_id FROM fleet_guard", [], |row| row.get(0))
        .ok()
        .flatten()
}

fn same_group(conn: &Connection, here: Option<&str>) -> bool {
    here.is_some() && group(conn).as_deref() == here
}

fn counts(conn: &Connection, changing_group: bool, another_computer: bool) -> Counts {
    let connections = conn.query_row(
        "SELECT count(*) FROM connections c WHERE c.status<>'revoked'
         AND NOT EXISTS (SELECT 1 FROM github_app_handle b
                         WHERE b.connection_id=c.connection_id AND b.connection_principal=c.principal)",
        [], |r| r.get::<_, i64>(0),
    ).ok().and_then(|n| n.try_into().ok());
    let permissions = || -> rusqlite::Result<u64> {
        let pairs = catalog_plugins::pairs_with_access_on_conn(conn, now_ms())?.len() as u64;
        let rules: i64 = conn.query_row(
            "SELECT
               (SELECT count(*) FROM target_rules WHERE revoked_at_ms IS NULL
                 AND NOT (?2 AND holder_kind='paired' AND effect='allow')) +
               (SELECT count(*) FROM email_rules WHERE revoked_at_ms IS NULL) +
               (SELECT count(*) FROM policies p WHERE (p.expires_at IS NULL OR p.expires_at > ?3)
                 AND NOT (p.effect='allow' AND EXISTS (SELECT 1 FROM github_app_handle b
                     WHERE b.connection_id=p.connection_id
                       AND p.principal IN (b.connection_principal, b.agent_id)))) +
               (SELECT count(DISTINCT deny_id) FROM fleet_denies) +
               (SELECT count(*) FROM (SELECT DISTINCT package, agent_id, action, account, resource_kind, resource_key
                  FROM fleet_allows WHERE NOT ?1)) +
               (SELECT count(*) FROM federated_rows WHERE effect='deny' OR NOT ?2)",
            (changing_group, another_computer, now_ms()),
            |r| r.get(0),
        )?;
        let converted = if changing_group {
            let rules = crate::fleet_guard::PluginRules::new(
                catalog_plugins::described_plugins_on_conn(conn)?,
            );
            fleet_guard::count_new_local_tools(conn, &rules)?
        } else {
            0
        };
        Ok(pairs + rules as u64 + converted)
    };
    Counts {
        connections,
        permissions: permissions().ok(),
    }
}

pub(crate) fn prepare_database(
    database: &Path,
    lease: &cortexkit_store::StoreLease,
    backup: &Backup,
    here: &Inspected,
    work: &Work,
) -> Result<(Counts, Vec<String>), Error> {
    let directory = database.parent().expect("staged database directory");
    let store = PlexusStore::open_with(Some(directory.join(grant_journal::NAME)), || {
        let store = lease.open_scratch(database, Default::default())?;
        store.with_conn_mut(|conn| {
            work.sqlite(conn)?;
            restored::end_unfinished_moves(conn)
        })?;
        let work = work.clone();
        store.set_reader_init(move |conn| work.sqlite(conn))?;
        Ok(SqliteStore::new(store))
    })
    .map_err(StoreError::from)?;
    let value = store
        .inner
        .with_conn_fenced(|conn| rest(&store, conn, backup, here))?;
    store.inner.offline_connection(|conn| {
        let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, u32>(0)
        })?;
        if busy == 0 {
            Ok(())
        } else {
            Err(rusqlite::Error::ExecuteReturnedResults)
        }
    })?;
    drop(store);
    Ok(value)
}

fn rest(
    store: &PlexusStore,
    conn: &Connection,
    backup: &Backup,
    here: &Inspected,
) -> rusqlite::Result<(Counts, Vec<String>)> {
    let now = now_ms();
    // Nobody waits for these answers any more: the calls and programs are gone.
    conn.execute(
        "UPDATE action_requests SET status='expired', scope_outcome='restored',
             settled_outcome='restored', settled_at_ms=?1, card_caller='detached'
         WHERE status IN ('pending','approved')",
        [now],
    )?;
    conn.execute_batch(
        "DELETE FROM held_program_calls;
         DELETE FROM late_results;
         DELETE FROM web_search_card_wait;
         DELETE FROM cards_to_close;
         DELETE FROM access_request_askers;
         DELETE FROM access_requests;
         DELETE FROM access_card_closings;
         DELETE FROM access_unanswered_filings;
         DELETE FROM access_notices;",
    )?;
    // The same computer can have lost its data folder, too. Then its vault lists
    // each key under a new incarnation, and its group counts leases from the start.
    conn.execute_batch(
        "DELETE FROM connector_home_generation;
         INSERT OR IGNORE INTO restored_keys
             SELECT credential_id FROM web_search_auto_connections;
         INSERT OR IGNORE INTO restored_keys SELECT credential_id FROM github_key_setups;",
    )?;
    // The backup may say "no limits" from before the person set one. Without that
    // note a paid search waits for the Spending Tracker's answer.
    conn.execute("DELETE FROM web_search_spend_memory", [])?;
    // Before the marks, because a write of a bot takes its mark away, and these
    // were made before the backup came here.
    insert_sent(conn, &here.sent)?;
    restored::mark(conn)?;
    conn.execute("UPDATE fleet_guard SET awaits_book=0, hold=NULL", [])?;
    conn.execute("DELETE FROM fleet_left WHERE kind<>'deny'", [])?;
    let mut email_allows_dropped = 0i64;
    if !backup.this_computer {
        conn.execute_batch(
            "DELETE FROM federated_rows WHERE effect='allow';
             DELETE FROM federated_card_records WHERE state='pending';
             DELETE FROM target_rules WHERE holder_kind='paired' AND effect='allow';
             DELETE FROM fleet_left;",
        )?;
        history_reports::forget_places_on_conn(conn)?;
        if !same_group(conn, here.group.as_deref()) {
            // A rule for email needs the vault to say which sign-in has the address,
            // and there is no vault here. So these end, and the Fonso asks again.
            email_allows_dropped = conn.query_row(
                "SELECT count(*) FROM (
                     SELECT DISTINCT package,agent_id,action,account,resource_kind,resource_key
                     FROM fleet_allows WHERE account IS NOT NULL)",
                [],
                |r| r.get(0),
            )?;
            let rules = crate::fleet_guard::PluginRules::new(
                catalog_plugins::described_plugins_on_conn(conn)?,
            );
            store.keep_after_move_on_conn(conn, &rules, fleet_guard::FleetMoment::at(now))?;
            fleet_allows::end_on_conn(conn)?;
            // What a person forbade goes on counting, and the new group hears it again.
            conn.execute_batch(
                "DELETE FROM fleet_guard;
                 DELETE FROM fleet_keep_records;
                 DELETE FROM fleet_keep_cards;
                 DELETE FROM fleet_keep;
                 DELETE FROM fleet_keep_groups;
                 DELETE FROM fleet_revoke_requests;
                 DELETE FROM fleet_deny_origins;
                 UPDATE fleet_denies SET restored=1;",
            )?;
        } else {
            conn.execute("UPDATE fleet_guard SET machine_id=NULL", [])?;
        }
    }
    let mut row = AuditRecord::ceremony(
        catalog_plugins::OWNER,
        None,
        None,
        "store_restore",
        "read",
        None,
    );
    row.actor = "plexus".into();
    row.reason_code = "restored".into();
    row.gate = None;
    row.request_id = Some(backup.run.clone());
    row.args_redaction_summary = Some(
        serde_json::json!({
            "computer": backup.computer_name,
            "machine_id": backup.machine_id,
            "made_at_ms": backup.made_at_ms,
            "shared_email_allows_dropped": email_allows_dropped,
        })
        .to_string(),
    );
    append_audit_on_conn(conn, &row, None, None, None, None)?;
    let names = if backup.this_computer {
        Vec::new()
    } else {
        crate::storage::connections_overview::local_servers_in_use(conn)?
    };
    Ok((counts(conn, false, false), names))
}
