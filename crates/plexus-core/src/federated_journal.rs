//! Federated deletions survive replacement of the database, not loss of both files.
//! Follow `grant_journal.rs`: fsync complete newline-delimited records before
//! committing a delete, and refuse replay of malformed newline-terminated lines.

use std::path::Path;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

pub(crate) const NAME: &str = "federated-deletions.jsonl";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Deletion {
    pub row_id: Option<String>,
    pub card_refs: Vec<String>,
    pub deleted_at_ms: i64,
}

pub(crate) fn parse_record(line: &[u8]) -> Result<Deletion, String> {
    let entry: Deletion = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    if entry.row_id.as_ref().is_some_and(String::is_empty)
        || (entry.row_id.is_none() && entry.card_refs.is_empty())
        || entry.card_refs.iter().any(String::is_empty)
    {
        return Err("a deletion must name a row or card refs, with no empty ids or refs".into());
    }
    Ok(entry)
}

/// Reject malformed complete lines before any database writes. An unparseable,
/// unterminated tail was never acknowledged and is skipped; a parseable tail is
/// applied conservatively, just as in the local revocation journal.
pub(crate) fn scan(
    path: &Path,
    visit: impl FnMut(Deletion) -> Result<(), String>,
) -> Result<usize, String> {
    crate::grant_journal::scan_records(path, parse_record, visit).map_err(|error| error.message)
}

pub(crate) fn append(path: &Path, entry: &Deletion) -> rusqlite::Result<()> {
    crate::grant_journal::append_records(path, std::slice::from_ref(entry), |tail| {
        parse_record(tail).is_ok()
    })
}

/// Replay targets only the old stored id, never its key. Fresh re-grants survive.
/// Processed refs are inserted even when the row is already absent.
pub(crate) fn apply(conn: &Connection, entry: &Deletion) -> rusqlite::Result<usize> {
    for card_ref in &entry.card_refs {
        conn.execute(
            "INSERT OR IGNORE INTO federated_processed_cards (card_ref) VALUES (?1)",
            [card_ref],
        )?;
    }
    match &entry.row_id {
        Some(id) => conn.execute("DELETE FROM federated_rows WHERE id=?1", [id]),
        None => Ok(0),
    }
}

#[cfg(test)]
#[path = "federated_journal/tests.rs"]
mod tests;
