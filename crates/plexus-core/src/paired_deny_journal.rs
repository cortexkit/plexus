//! What a person refused a caller on a paired computer for good ("Never"), recorded beside the
//! replaceable database.
//!
//! `federated-deletions.jsonl` keeps what was taken away from paired callers, so that restoring an
//! older database can't give it back. This one keeps what was refused them, so that restoring one
//! can't drop it. Each line gives one refusal's new state: the refusal, or `null` once it was
//! lifted. Only the last line for a caller and what it asked for counts.
//!
//! It is a file of its own because the readers of the other journals refuse a line they don't
//! know, and an older version of the program couldn't start any more.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use subc_protocol::scope::RemoteClaim;

use crate::restriction_journal::required;

pub(crate) const NAME: &str = "paired-denies.jsonl";

/// Who was refused what. The fields are those that make a row in `federated_rows` unique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Subject {
    pub peer_fingerprint: String,
    pub pairing_id: String,
    pub peer_class: String,
    pub selector: String,
    pub claim_kind: String,
    pub canonical_claim_identity: String,
    pub owner_principal: String,
    pub subject: String,
    pub scope: String,
    /// Tells the refused connection from a later one with the same id. `null` when the refusal
    /// isn't about a connection, as for a search.
    #[serde(deserialize_with = "required")]
    pub connection_created_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Refusal {
    pub row_id: String,
    /// The caller's claim as the database has it.
    #[serde(deserialize_with = "required")]
    pub claim_json: Option<String>,
    pub peer_name: String,
    pub granted_at_ms: i64,
    pub card_ref: String,
    pub card_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub subject: Subject,
    #[serde(deserialize_with = "required")]
    pub refusal: Option<Refusal>,
    pub at_ms: i64,
}

/// A line that the store couldn't hold, or that no check of a call could read, has to be found
/// before anything is written.
pub(crate) fn valid(entry: &Entry) -> bool {
    let subject = &entry.subject;
    let named = [
        &subject.peer_fingerprint,
        &subject.pairing_id,
        &subject.peer_class,
        &subject.subject,
    ]
    .into_iter()
    .all(|text| !text.is_empty());
    let exact = match subject.selector.as_str() {
        "exact_claim" => true,
        "claimless" | "all_claims" => false,
        _ => return false,
    };
    named
        && matches!(subject.scope.as_str(), "read" | "write")
        && entry.refusal.as_ref().is_none_or(|refusal| {
            refusal.row_id.starts_with("plxf_")
                && !refusal.card_ref.is_empty()
                && refusal.card_refs.iter().all(|card| !card.is_empty())
                && refusal.claim_json.is_some() == exact
                && refusal
                    .claim_json
                    .as_deref()
                    .is_none_or(|claim| names(claim, subject))
        })
}

fn names(claim: &str, subject: &Subject) -> bool {
    serde_json::from_str::<RemoteClaim>(claim)
        .ok()
        .and_then(|claim| crate::federated::canonicalize_claim(Some(&claim)).ok())
        .is_some_and(|claim| {
            claim.claim_kind == subject.claim_kind
                && claim.canonical_claim_identity == subject.canonical_claim_identity
        })
}

pub(crate) fn parse(line: &[u8]) -> Result<Entry, String> {
    let entry = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if !valid(&entry) {
        return Err("invalid refusal of a paired caller".into());
    }
    Ok(entry)
}

pub(crate) fn append(path: &Path, entries: &[Entry]) -> rusqlite::Result<()> {
    if !entries.iter().all(valid) {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            "this refusal of a paired caller can't be recorded".into(),
        ));
    }
    crate::grant_journal::append_records(path, entries, |line| parse(line).is_ok())
}

/// The last recorded state of each refusal; `None` marks a lifted one.
pub(crate) type LastWords = BTreeMap<Subject, Option<Refusal>>;

pub(crate) fn read(path: &Path) -> Result<LastWords, String> {
    let mut last = LastWords::new();
    crate::grant_journal::scan_records(path, parse, |entry| {
        last.insert(entry.subject, entry.refusal);
        Ok(())
    })
    .map_err(|error| error.message)?;
    Ok(last)
}
