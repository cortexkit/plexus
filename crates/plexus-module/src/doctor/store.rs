use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::*;

pub(super) fn check(
    mode: Mode,
    path: &Path,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    if report_sidecar(path, findings)? {
        return Ok(());
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(CheckError),
    };
    if !metadata.is_file() {
        return Err(CheckError);
    }
    let header = header_version(path).map_err(|_| CheckError)?;
    if report_sidecar(path, findings)? {
        return Ok(());
    }
    let full = matches!(mode, Mode::Full);
    let inspected = if header.is_some() || full {
        inspect_sqlite(path, full)
    } else {
        Ok((0, None))
    };
    // A daemon can start between the sidecar check and the immutable open.
    // Discard observations if it did; SQLite did not lock or write either way.
    if report_sidecar(path, findings)? {
        return Ok(());
    }
    let (ledger, corrupt) = match inspected {
        Ok(result) => result,
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ) =>
        {
            (0, Some(error.to_string()))
        }
        Err(_) => return Err(CheckError),
    };
    let version = ledger.max(u64::from(header.unwrap_or_default()));
    let supported = u64::from(
        plexus_core::storage::MIGRATIONS
            .last()
            .ok_or(CheckError)?
            .version,
    );
    if version > supported {
        findings.push(finding(
            "store.newer_than_program",
            Severity::Warning,
            STORE_NEWER_THAN_PROGRAM,
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                count_evidence("store_version", version)?,
                count_evidence("supported_version", supported)?,
            ],
        )?);
    }
    if let Some(problem) = corrupt.filter(|_| full) {
        findings.push(finding(
            "store.corrupt",
            Severity::Error,
            &store_corrupt(),
            vec![
                path_evidence("store_file", PathCategory::Data, path)?,
                detail_evidence("first_problem", &problem)?,
            ],
        )?);
        findings.push(finding(
            "store.corrupt.after",
            Severity::Error,
            STORE_AFTER,
            Vec::new(),
        )?);
    }
    Ok(())
}

fn report_sidecar(path: &Path, findings: &mut Vec<Finding>) -> Result<bool, CheckError> {
    // Even a read-only WAL connection can write read marks in the shared-memory file.
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match fs::symlink_metadata(PathBuf::from(sidecar)) {
            Ok(_) => {
                findings.push(finding(
                    "store.in_use",
                    Severity::Info,
                    STORE_IN_USE,
                    vec![path_evidence("store_file", PathCategory::Data, path)?],
                )?);
                return Ok(true);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(_) => return Err(CheckError),
        }
    }
    Ok(false)
}

fn header_version(path: &Path) -> io::Result<Option<u32>> {
    let mut header = [0; 64];
    match File::open(path)?.read_exact(&mut header) {
        Ok(()) if header.starts_with(b"SQLite format 3\0") => Ok(Some(
            i32::from_be_bytes([header[60], header[61], header[62], header[63]]).max(0) as u32,
        )),
        Ok(()) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

fn inspect_sqlite(path: &Path, full: bool) -> rusqlite::Result<(u64, Option<String>)> {
    let uri = immutable_uri(path);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(uri, flags)?;
    // cortexkit-store has its own migration ledger and leaves user_version at 0.
    let has_ledger: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'cortexkit_schema_version' AND type = 'table')",
        [],
        |row| row.get(0),
    )?;
    let version = if has_ledger {
        connection.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = 'plexus'",
            [],
            |row| row.get::<_, i64>(0),
        )?.max(0) as u64
    } else {
        0
    };
    let corrupt = if full {
        let result =
            connection.query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))?;
        (result != "ok").then_some(result)
    } else {
        None
    };
    Ok((version, corrupt))
}

fn immutable_uri(path: &Path) -> String {
    let mut uri = String::from("file:");
    let path = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    {
        // SQLite accepts drive paths directly. A Windows network path needs
        // an empty file URI authority before its two leading separators.
        if path.starts_with(b"\\\\") {
            uri.push_str("//");
        } else {
            uri.push('/');
        }
    }
    for &byte in path {
        match byte {
            #[cfg(windows)]
            b'\\' => uri.push('/'),
            b'/' | b':' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                uri.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write;
                write!(uri, "%{byte:02X}").expect("writing to String cannot fail");
            }
        }
    }
    uri.push_str("?immutable=1&mode=ro");
    uri
}
