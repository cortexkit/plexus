//! Replay label removals and label-grant revocations after a store restore.
//! Older binaries read only the separate journal for per-connection grants.

use std::path::Path;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

pub(crate) const NAME: &str = "label-narrowings.jsonl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Narrowing {
    RevokeGrant {
        principal: String,
        grant_id: String,
        at_ms: i64,
    },
    RemoveLabel {
        principal: String,
        connection_id: String,
        label: String,
        membership_id: String,
        at_ms: i64,
    },
}

pub(crate) fn parse(line: &[u8]) -> Result<Narrowing, String> {
    let entry = serde_json::from_slice(line).map_err(|e| e.to_string())?;
    let valid = match &entry {
        Narrowing::RevokeGrant {
            principal,
            grant_id,
            ..
        } => {
            !principal.is_empty()
                && grant_id
                    .strip_prefix("lg_")
                    .is_some_and(|id| !id.is_empty())
        }
        Narrowing::RemoveLabel {
            principal,
            connection_id,
            label,
            membership_id,
            ..
        } => {
            !principal.is_empty()
                && !connection_id.is_empty()
                && !membership_id.is_empty()
                && crate::manifest::valid_connection_label(label)
        }
    };
    if !valid {
        return Err("invalid label narrowing".into());
    }
    Ok(entry)
}

pub(crate) fn scan(
    path: &Path,
    visit: impl FnMut(Narrowing) -> Result<(), String>,
) -> Result<usize, String> {
    crate::grant_journal::scan_records(path, parse, visit).map_err(|error| error.message)
}

pub(crate) fn append(path: &Path, entries: &[Narrowing]) -> rusqlite::Result<()> {
    crate::grant_journal::append_records(path, entries, |line| parse(line).is_ok())
}

impl Narrowing {
    pub(crate) fn table(&self) -> &'static str {
        match self {
            Self::RevokeGrant { .. } => "label_grants",
            Self::RemoveLabel { .. } => "connection_labels",
        }
    }

    pub(crate) fn apply(&self, conn: &Connection) -> rusqlite::Result<usize> {
        match self {
            Self::RevokeGrant {
                principal,
                grant_id,
                at_ms,
            } => {
                // A restored snapshot may predate creation of the default
                // grant. Record its revoke even if there is no row to delete.
                conn.execute(
                    "INSERT INTO label_grant_revocations(principal,grant_id,revoked_at_ms)
                     VALUES (?1,?2,?3) ON CONFLICT(principal,grant_id) DO NOTHING",
                    (principal, grant_id, at_ms),
                )?;
                conn.execute(
                    "DELETE FROM label_grants WHERE principal=?1 AND grant_id=?2",
                    (principal, grant_id),
                )
            }
            Self::RemoveLabel {
                principal,
                connection_id,
                label,
                membership_id,
                at_ms,
            } => {
                // A later confirmed re-add creates a new membership. Replay may
                // remove the old one from a restored store, never the new one.
                let removed = conn.execute(
                    "DELETE FROM connection_labels WHERE principal=?1 AND connection_id=?2
                     AND label=?3 AND membership_id=?4",
                    (principal, connection_id, label, membership_id),
                )?;
                if removed != 0 {
                    conn.execute(
                        "UPDATE connections SET generation=generation+1, updated_at_ms=max(updated_at_ms, ?3)
                         WHERE principal=?1 AND connection_id=?2",
                        (principal, connection_id, at_ms),
                    )?;
                }
                Ok(removed)
            }
        }
    }
}
