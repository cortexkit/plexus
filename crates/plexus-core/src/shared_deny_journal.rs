//! What a person doesn't allow on several computers, recorded beside the replaceable database.
//!
//! The records themselves are in the database, so an older one from a backup lacks the newer
//! ones until Connected Devices delivers them again, and one that nobody has signed yet never
//! comes. Each line gives one record's new state: what it forbids, or `null` once it stopped
//! counting here. Only the last line for a record counts.
//!
//! It isn't a kind of line in `restrictions.jsonl`, because the readers of that file refuse a
//! kind they don't know, and an older version of the program couldn't start any more.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::restriction_journal::required;

pub(crate) const NAME: &str = "shared-denies.jsonl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SharedRestriction {
    pub record_digest: String,
    /// The JSON text that was signed, or that waits for its signature.
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub deny_id: String,
    #[serde(deserialize_with = "required")]
    pub restriction: Option<SharedRestriction>,
    pub at_ms: i64,
}

/// A line that the check of a call couldn't read later has to be found at the start instead.
fn valid(entry: &Entry) -> bool {
    let hex = |text: &str, length| {
        text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    hex(&entry.deny_id, 32)
        && entry.restriction.as_ref().is_none_or(|set| {
            hex(&set.record_digest, 64)
                && crate::storage::fleet_denies::readable(&entry.deny_id, &set.payload)
        })
}

pub(crate) fn parse(line: &[u8]) -> Result<Entry, String> {
    let entry = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if !valid(&entry) {
        return Err("invalid shared \"Don't allow\"".into());
    }
    Ok(entry)
}

pub(crate) fn scan(
    path: &Path,
    visit: impl FnMut(Entry) -> Result<(), String>,
) -> Result<usize, String> {
    crate::grant_journal::scan_records(path, parse, visit).map_err(|error| error.message)
}

pub(crate) fn append(path: &Path, entries: &[Entry]) -> rusqlite::Result<()> {
    if !entries.iter().all(valid) {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            "this shared \"Don't allow\" can't be recorded".into(),
        ));
    }
    crate::grant_journal::append_records(path, entries, |line| parse(line).is_ok())
}

/// The last recorded state by record; `None` marks one that ended.
pub(crate) type LastWords = BTreeMap<String, Option<SharedRestriction>>;

pub(crate) fn read(path: &Path) -> Result<LastWords, String> {
    let mut last = LastWords::new();
    scan(path, |entry| {
        last.insert(entry.deny_id, entry.restriction);
        Ok(())
    })?;
    Ok(last)
}
