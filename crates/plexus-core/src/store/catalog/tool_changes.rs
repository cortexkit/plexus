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
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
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

/// Reads a [`ToolListChange`] from the columns of [`CHANGE_COLUMNS`], which
/// start at `first`.
fn read_change(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<ToolListChange> {
    Ok(ToolListChange {
        at_ms: row.get(first)?,
        added: row.get(first + 1)?,
        changed: row.get(first + 2)?,
        removed: row.get(first + 3)?,
    })
}

const CHANGE_COLUMNS: &str = "changed_at_ms, json_array_length(added),
    json_array_length(changed), json_array_length(removed)";

const REMOVALS_FOR_CONNECTIONS: &str = concat!(
    "SELECT c.connection_id, removed.value, c.changed_at_ms,
            date(c.changed_at_ms / 1000.0, 'unixepoch', ?4),
            strftime('%Y', ?3 / 1000.0, 'unixepoch', ?4)
     FROM json_each(?2) AS eligible
     CROSS JOIN connection_tool_changes AS c
     CROSS JOIN json_each(c.removed) AS removed
     CROSS JOIN catalog_actions
     WHERE c.principal=?1 AND c.connection_id=eligible.value
       AND catalog_actions.principal=c.principal AND catalog_actions.connection_id=c.connection_id
       AND catalog_actions.name=removed.value AND catalog_actions.status='disabled'
       AND catalog_actions.quarantine_reason IS NULL AND NOT ",
    tool_off_predicate!(),
    " ORDER BY c.changed_at_ms DESC, c.change_id DESC, removed.key"
);

/// The newest change of every connection that has one, by principal and
/// connection id.
pub(in crate::storage) fn latest_tool_list_changes(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<std::collections::BTreeMap<(String, String), ToolListChange>> {
    conn.prepare(&format!(
        "SELECT principal, connection_id, {CHANGE_COLUMNS} FROM connection_tool_changes
         WHERE change_id IN (SELECT MAX(change_id) FROM connection_tool_changes
             GROUP BY principal, connection_id)"
    ))?
    .query_map([], |row| {
        Ok(((row.get(0)?, row.get(1)?), read_change(row, 2)?))
    })?
    .collect()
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
    /// Give every recorded change the same time, so a recorded sample does
    /// not depend on when the test ran.
    #[cfg(any(test, feature = "test-support"))]
    pub fn date_tool_list_changes_for_test(&self, at_ms: i64) -> Result<(), StoreError> {
        self.inner.with_overview_write(|conn| {
            conn.execute(
                "UPDATE connection_tool_changes SET changed_at_ms=?1",
                [at_ms],
            )?;
            Ok(())
        })
    }

    /// The newest recorded change of a connection's tool list, or `None` when
    /// it has not changed since its first listing.
    pub fn latest_tool_list_change(
        &self,
        principal: &str,
        connection: &str,
    ) -> Result<Option<ToolListChange>, StoreError> {
        self.inner.with_read(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {CHANGE_COLUMNS} FROM connection_tool_changes
                     WHERE principal=?1 AND connection_id=?2 ORDER BY change_id DESC LIMIT 1"
                ),
                (principal, connection),
                |row| read_change(row, 0),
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

    /// Recorded removals across the supplied connections, newest first. A tool
    /// still listed by the service, held when it disappeared, or switched off
    /// by the person was not removed from the callable catalog.
    pub fn tool_removals_for_connections(
        &self,
        principal: &str,
        connections: &[&str],
        now: i64,
        zone: &str,
    ) -> Result<Vec<(String, String, ToolRemoval)>, StoreError> {
        if connections.is_empty() {
            return Ok(Vec::new());
        }
        let connections = serde_json::to_string(connections).expect("connection names serialize");
        self.inner.with_read(|conn| {
            let mut query = conn.prepare(REMOVALS_FOR_CONNECTIONS)?;
            let rows = query.query_map((principal, connections, now, zone), |row| {
                let date: Option<String> = row.get(3)?;
                let year: Option<String> = row.get(4)?;
                let day = date
                    .zip(year)
                    .and_then(|(date, year)| day_in_words(&date, &year));
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, day))
            })?;
            let mut removals = Vec::new();
            for row in rows {
                let (connection, name, at_ms, day) = row?;
                if let Some(day) = day {
                    removals.push((connection, name, ToolRemoval { at_ms, day }));
                }
            }
            Ok(removals)
        })
    }
}

#[cfg(test)]
#[path = "tool_changes_tests.rs"]
mod tests;
