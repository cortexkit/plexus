//! The history of changes to a server-listed connection's tool list.

use super::*;
use std::collections::BTreeSet;

/// How many changes are kept for each connection.
const KEPT_CHANGES: i64 = 20;

/// The tools one listing added, changed and removed, by name.
#[derive(Default)]
pub(super) struct ToolNames<'a> {
    pub added: BTreeSet<&'a str>,
    pub changed: BTreeSet<&'a str>,
    pub removed: BTreeSet<&'a str>,
}

/// One change of a connection's tool list, with how many tools it touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolListChange {
    pub at_ms: i64,
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
}

/// When a service removed one of its tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRemoval {
    pub at_ms: i64,
    /// The day in the caller's time zone, as `21 December`, with the year
    /// added when it is not the current one.
    pub day: String,
}

/// Add one row for a listing that differs from the one before it, and drop
/// the connection's oldest rows beyond [`KEPT_CHANGES`]. A listing that
/// changed nothing writes nothing.
pub(super) fn record_tool_list_change(
    conn: &rusqlite::Connection,
    principal: &str,
    connection: &str,
    names: &ToolNames<'_>,
    now: i64,
) -> rusqlite::Result<Option<ToolListChange>> {
    let count = |names: &BTreeSet<&str>| u32::try_from(names.len()).unwrap_or(u32::MAX);
    let change = ToolListChange {
        at_ms: now,
        added: count(&names.added),
        changed: count(&names.changed),
        removed: count(&names.removed),
    };
    if names.added.is_empty() && names.changed.is_empty() && names.removed.is_empty() {
        return Ok(None);
    }
    let list = |names: &BTreeSet<&str>| {
        serde_json::to_string(names)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
    };
    conn.execute(
        "INSERT INTO connection_tool_changes
            (principal, connection_id, changed_at_ms, added, changed, removed)
         VALUES (?1,?2,?3,?4,?5,?6)",
        rusqlite::params![
            principal,
            connection,
            now,
            list(&names.added)?,
            list(&names.changed)?,
            list(&names.removed)?
        ],
    )?;
    conn.execute(
        "DELETE FROM connection_tool_changes WHERE principal=?1 AND connection_id=?2
            AND change_id NOT IN (SELECT change_id FROM connection_tool_changes
                WHERE principal=?1 AND connection_id=?2 ORDER BY change_id DESC LIMIT ?3)",
        (principal, connection, KEPT_CHANGES),
    )?;
    Ok(Some(change))
}

fn day_in_words(date: &str, current_year: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let mut parts = date.splitn(3, '-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    let month = MONTHS.get(month.parse::<usize>().ok()?.checked_sub(1)?)?;
    let day: u8 = day.parse().ok()?;
    Some(if year == current_year {
        format!("{day} {month}")
    } else {
        format!("{day} {month} {year}")
    })
}

impl PlexusStore {
    /// The newest recorded change of a connection's tool list, or `None` when
    /// it has not changed since its first listing.
    pub fn latest_tool_list_change(
        &self,
        principal: &str,
        connection: &str,
    ) -> Result<Option<ToolListChange>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT changed_at_ms, json_array_length(added), json_array_length(changed),
                    json_array_length(removed)
                 FROM connection_tool_changes WHERE principal=?1 AND connection_id=?2
                 ORDER BY change_id DESC LIMIT 1",
                (principal, connection),
                |row| {
                    Ok(ToolListChange {
                        at_ms: row.get(0)?,
                        added: row.get(1)?,
                        changed: row.get(2)?,
                        removed: row.get(3)?,
                    })
                },
            )
            .optional()
        })
    }

    /// When the service removed this tool, if it is still gone and the kept
    /// changes say so. `zone` is the SQLite time zone modifier the day is
    /// written in.
    pub fn tool_removal(
        &self,
        principal: &str,
        connection: &str,
        name: &str,
        now: i64,
        zone: &str,
    ) -> Result<Option<ToolRemoval>, StoreError> {
        let row: Option<(i64, Option<String>, Option<String>)> = self.inner.with_read(|conn| {
            conn.query_row(
                "SELECT changed_at_ms, date(changed_at_ms / 1000.0,'unixepoch',?5),
                    strftime('%Y',?4 / 1000.0,'unixepoch',?5)
                 FROM connection_tool_changes c WHERE principal=?1 AND connection_id=?2
                   AND EXISTS(SELECT 1 FROM json_each(c.removed) WHERE value=?3)
                   AND EXISTS(SELECT 1 FROM catalog_actions a WHERE a.principal=?1
                        AND a.connection_id=?2 AND a.name=?3 AND a.status='disabled')
                 ORDER BY change_id DESC LIMIT 1",
                rusqlite::params![principal, connection, name, now, zone],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
        })?;
        Ok(row.and_then(|(at_ms, date, year)| {
            Some(ToolRemoval {
                at_ms,
                day: day_in_words(&date?, &year?)?,
            })
        }))
    }
}

#[cfg(test)]
#[path = "tool_changes_tests.rs"]
mod tests;
