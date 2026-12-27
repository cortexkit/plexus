use std::path::Path;

use cortexkit_doctor::store::{NotRead, Store, READ_PRAGMAS};
use rusqlite::{config::DbConfig, Connection, ErrorCode, OpenFlags};

use super::*;

/// What a check reads from the database.
struct Inspected {
    version: u64,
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
    let supported = u64::from(
        plexus_core::storage::MIGRATIONS
            .last()
            .ok_or(CheckError)?
            .version,
    );
    if inspected.version > supported {
        findings.push(finding(
            "store.newer_than_program",
            Severity::Warning,
            STORE_NEWER_THAN_PROGRAM,
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                count_evidence("store_version", inspected.version)?,
                count_evidence("supported_version", supported)?,
            ],
            Some(cortexkit_store::causes::database_newer(DEFAULT_MODULE_ID)),
        )?);
    }
    if let Some(problem) = inspected.damage.filter(|_| full) {
        let damaged = finding(
            "store.corrupt",
            Severity::Error,
            &store_corrupt(),
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                detail_evidence("first_problem", &problem)?,
            ],
            Some(cortexkit_store::StoreError::Damaged(problem).cause(DEFAULT_MODULE_ID)),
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
                damage: Some(error.to_string()),
            })
        }
        read => read,
    }
}

fn read(uri: &str, full: bool) -> rusqlite::Result<Inspected> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(uri, flags)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    connection.execute_batch(READ_PRAGMAS)?;
    // cortexkit-store has its own migration ledger and leaves user_version at 0.
    let has_ledger: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'cortexkit_schema_version' AND type = 'table')",
        [],
        |row| row.get(0),
    )?;
    let ledger: i64 = if has_ledger {
        connection.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = 'plexus'",
            [],
            |row| row.get(0),
        )?
    } else {
        0
    };
    let header: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let damage = if full {
        let result: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        (result != "ok").then_some(result)
    } else {
        None
    };
    Ok(Inspected {
        version: u64::try_from(ledger.max(header)).unwrap_or(0),
        damage,
    })
}
