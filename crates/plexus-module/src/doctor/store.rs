use std::path::Path;

use cortexkit_doctor::store::{NotRead, Store, READ_PRAGMAS};
use cortexkit_store::StoreError;
use plexus_core::storage::{CHAIN, MIGRATIONS};
use rusqlite::{config::DbConfig, Connection, ErrorCode, OpenFlags};

use super::*;

/// What a check reads from the database.
struct Inspected {
    version: u64,
    /// Whether this program can use the database, although a newer one wrote it.
    can_serve: bool,
    /// SQLite's words for the first damage it met.
    damage: Option<String>,
}

pub(super) fn check(
    mode: Mode,
    path: &Path,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    let full = matches!(mode, Mode::Full);
    let inspected = match Store::new(path).read(|uri| inspect(uri, full)) {
        Ok(None) => return Ok(()),
        Ok(Some(inspected)) => inspected.map_err(|_| CheckError)?,
        Err(not_read) => {
            findings.push(unchecked(not_read, path)?);
            return Ok(());
        }
    };
    if !inspected.can_serve {
        let supported = u64::from(MIGRATIONS.last().ok_or(CheckError)?.version);
        findings.push(finding(
            "store.newer_than_program",
            Severity::Error,
            STORE_NEWER_THAN_PROGRAM,
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                count_evidence("store_version", inspected.version)?,
                count_evidence("supported_version", supported)?,
            ],
            Some(cortexkit_store::causes::database_newer(DEFAULT_MODULE_ID)),
        )?);
    }
    if let Some(problem) = inspected.damage {
        let damaged = finding(
            "store.corrupt",
            Severity::Error,
            &store_corrupt(),
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                detail_evidence("first_problem", &problem)?,
            ],
            Some(StoreError::Damaged(problem).cause(DEFAULT_MODULE_ID)),
        )?;
        findings.push(with_steps(damaged, STORE_AFTER)?);
    }
    Ok(())
}

pub(super) fn unchecked(not_read: NotRead, path: &Path) -> Result<Finding, CheckError> {
    let standard = not_read.finding();
    if matches!(not_read, NotRead::InUse) {
        finding(
            "store.in_use",
            Severity::Info,
            STORE_IN_USE,
            vec![path_evidence("store_file", PathCategory::Data, path)?],
            standard.causes().first().cloned(),
        )
    } else {
        Ok(standard)
    }
}

/// Damage is an answer here, too: SQLite may meet it with the first page.
fn inspect(uri: &str, full: bool) -> rusqlite::Result<Inspected> {
    match read(uri, full) {
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ) =>
        {
            Ok(Inspected {
                version: 0,
                can_serve: true,
                damage: Some(error.to_string()),
            })
        }
        read => read,
    }
}

fn read(uri: &str, full: bool) -> rusqlite::Result<Inspected> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let mut connection = Connection::open_with_flags(uri, flags)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    connection.execute_batch(READ_PRAGMAS)?;
    let steps = CHAIN
        .check(&connection, DEFAULT_MODULE_ID)
        .map_err(|error| match error {
            StoreError::Damaged(problem) => rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(problem),
            ),
            error => rusqlite::Error::ToSqlConversionFailure(error.into()),
        })?;
    // cortexkit-store has its own list of steps and leaves user_version at 0.
    let header: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let damage = first_damage(&mut connection, full)?;
    let version = header.max(i64::from(steps.migrated.recorded));
    Ok(Inspected {
        version: u64::try_from(version).unwrap_or(0),
        can_serve: header <= i64::from(steps.migrated.chain_max) && steps.can_serve(),
        damage,
    })
}

/// Health sends a person with a damaged database to the plain `ck doctor`, which runs the quick
/// check. So that one looks, too, but only as long as its time limit allows. What it doesn't
/// reach by then is left to the full check.
fn first_damage(connection: &mut Connection, full: bool) -> rusqlite::Result<Option<String>> {
    const QUICK: Duration = Duration::from_secs(5);
    if !full {
        let started = std::time::Instant::now();
        connection.progress_handler(10_000, Some(move || started.elapsed() > QUICK))?;
    }
    let result: rusqlite::Result<String> =
        connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0));
    match result {
        Err(error) if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => {
            Ok(None)
        }
        result => result.map(|said| (said != "ok").then_some(said)),
    }
}
