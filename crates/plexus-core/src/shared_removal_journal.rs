//! Own removals that Connected Devices hasn't taken over, beside the replaceable database.
//! The last line for an id wins; `null` ends a removal's stay in the journal.

use std::collections::BTreeMap;
use std::path::Path;

use cortexkit_fleet_guard::cortexkit_fleet_records::{Computers, Record, Revoke};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::restriction_journal::required;

pub(crate) const NAME: &str = "shared-removals.jsonl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub removal_id: String,
    #[serde(deserialize_with = "required")]
    pub record: Option<Value>,
    pub at_ms: i64,
}

pub(crate) fn decode(record: &Value) -> Option<Revoke> {
    let Record::Revoke(removal) = Record::decode(&crate::jcs::canonicalize(record).ok()?).ok()?
    else {
        return None;
    };
    // The guard can make a removal for the whole group or just its own computer.
    let local_scope = match &removal.computers {
        Computers::Fleet => true,
        Computers::Listed(ids) => ids.len() == 1,
    };
    (removal.issuer == crate::fleet_guard::ISSUER && local_scope).then_some(removal)
}

fn valid(entry: &Entry) -> bool {
    entry.removal_id.len() == 32
        && entry
            .removal_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && entry.record.as_ref().is_none_or(|record| {
            decode(record).is_some_and(|removal| removal.id == entry.removal_id)
        })
}

pub(crate) fn parse(line: &[u8]) -> Result<Entry, String> {
    let entry = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if !valid(&entry) {
        return Err("invalid shared removal".into());
    }
    Ok(entry)
}

pub(crate) fn append(path: &Path, entries: &[Entry]) -> rusqlite::Result<()> {
    if !entries.iter().all(valid) {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            "this shared removal can't be recorded".into(),
        ));
    }
    crate::grant_journal::append_records(path, entries, |line| parse(line).is_ok())
}

pub(crate) type Waiting = BTreeMap<String, Value>;

pub(crate) fn read(path: &Path) -> Result<Waiting, String> {
    let mut waiting = Waiting::new();
    crate::grant_journal::scan_records(path, parse, |entry| {
        if let Some(record) = entry.record {
            waiting.insert(entry.removal_id, record);
        } else {
            waiting.remove(&entry.removal_id);
        }
        Ok(())
    })
    .map_err(|error| error.message)?;
    Ok(waiting)
}
