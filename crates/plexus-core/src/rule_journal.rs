//! Allow-rule revocations that survive replacement of the SQLite database.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub(crate) const NAME: &str = "rule-revocations.jsonl";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Revocation {
    pub rule_id: String,
    pub revoked_at_ms: i64,
}

pub(crate) fn parse_record(line: &[u8]) -> Result<Revocation, String> {
    let entry: Revocation = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if entry.rule_id.is_empty() {
        return Err("rule_id must not be empty".into());
    }
    Ok(entry)
}

#[cfg(test)]
pub(crate) fn scan(
    path: &Path,
    visit: impl FnMut(Revocation) -> Result<(), String>,
) -> Result<usize, String> {
    crate::grant_journal::scan_records(path, parse_record, visit).map_err(|error| error.message)
}

pub(crate) fn append(path: &Path, entries: &[Revocation]) -> rusqlite::Result<()> {
    crate::grant_journal::append_records(path, entries, |tail| parse_record(tail).is_ok())
}
