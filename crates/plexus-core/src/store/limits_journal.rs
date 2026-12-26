//! Limits kept beside SQLite so an older database cannot relax them.

use super::{connections_store, now_ms, web_search_store, PlexusStore, SqliteStore, StoreError};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

pub(super) const NAME: &str = "limits.jsonl";

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Entry {
    SearchAllowance {
        provider: String,
        allowance: Option<u32>,
    },
    ConnectionFilters {
        principal: String,
        connection_id: String,
        created_at_ms: i64,
        /// The connection's generation after this change. Only a database from
        /// before the change has a lower one.
        generation: i64,
        filters: Value,
    },
}

fn valid(entry: &Entry) -> bool {
    match entry {
        Entry::SearchAllowance {
            provider,
            allowance,
        } => {
            crate::web_search::providers::provider_named(provider).is_some()
                && allowance.is_none_or(|value| {
                    (1..=web_search_store::MAX_WEB_SEARCH_ALLOWANCE).contains(&value)
                })
        }
        Entry::ConnectionFilters {
            principal,
            connection_id,
            filters,
            ..
        } => {
            !principal.is_empty()
                && !connection_id.is_empty()
                && filters.as_object().is_some_and(|object| {
                    object.iter().all(|(name, value)| match name.as_str() {
                        "required" | "write_enabling" => value
                            .as_array()
                            .is_some_and(|values| values.iter().all(Value::is_string)),
                        "values" => value.is_object(),
                        _ => false,
                    })
                })
        }
    }
}

pub(super) fn parse(line: &[u8]) -> Result<Entry, String> {
    let entry = serde_json::from_slice(line).map_err(|error| error.to_string())?;
    if !valid(&entry) {
        return Err("invalid limit journal entry".into());
    }
    Ok(entry)
}

impl PlexusStore {
    pub(super) fn record_limit(&self, entry: Entry) -> rusqlite::Result<()> {
        let Some(path) = self.grant_journal.as_ref() else {
            return Ok(());
        };
        if !valid(&entry) {
            return Err(rusqlite::Error::ToSqlConversionFailure(
                "this limit cannot be recorded".into(),
            ));
        }
        crate::grant_journal::append_records(&path.with_file_name(NAME), &[entry], |line| {
            parse(line).is_ok()
        })
    }
}

#[derive(Default)]
pub(super) struct LastWords {
    allowances: BTreeMap<String, Option<u32>>,
    filters: BTreeMap<(String, String, i64), (i64, Value)>,
}

impl LastWords {
    pub(super) fn read(path: &Path) -> Result<Self, String> {
        let mut last = Self::default();
        crate::grant_journal::scan_records(path, parse, |entry| {
            match entry {
                Entry::SearchAllowance {
                    provider,
                    allowance,
                } => {
                    last.allowances.insert(provider, allowance);
                }
                Entry::ConnectionFilters {
                    principal,
                    connection_id,
                    created_at_ms,
                    generation,
                    filters,
                } => {
                    last.filters.insert(
                        (principal, connection_id, created_at_ms),
                        (generation, filters),
                    );
                }
            }
            Ok(())
        })
        .map_err(|error| error.message)?;
        Ok(last)
    }

    pub(super) fn restore(&self, store: &SqliteStore) -> Result<(), StoreError> {
        if self.allowances.is_empty() && self.filters.is_empty() {
            return Ok(());
        }
        if store.with_read(|conn| self.writes(conn))?.is_empty() {
            // A healthy start should not take the writer fence just to compare limits.
            return Ok(());
        }
        store.with_conn_fenced(|conn| {
            for entry in self.writes(conn)? {
                match entry {
                    Entry::SearchAllowance {
                        provider,
                        allowance,
                    } => {
                        web_search_store::write_allowance_on_conn(
                            conn, &provider, allowance, None,
                        )?;
                    }
                    Entry::ConnectionFilters {
                        principal,
                        connection_id,
                        filters,
                        ..
                    } => {
                        connections_store::set_connection_filters_on_conn(
                            conn,
                            &principal,
                            &connection_id,
                            &filters.to_string(),
                            now_ms(),
                        )?;
                    }
                }
            }
            Ok(())
        })
    }

    fn writes(&self, conn: &Connection) -> rusqlite::Result<Vec<Entry>> {
        let mut writes = Vec::new();
        for (provider, allowance) in &self.allowances {
            if let Some(cap) = allowance {
                if web_search_store::allowance_on_conn(conn, provider)?
                    .is_none_or(|current| current > *cap)
                {
                    writes.push(Entry::SearchAllowance {
                        provider: provider.clone(),
                        allowance: Some(*cap),
                    });
                }
            }
        }
        // A plugin's update and a bot's new repositories change filters, too, and
        // aren't written here. A database that has the person's change already
        // is therefore left alone, whatever its filters are by now.
        for ((principal, connection_id, created_at_ms), (generation, saved)) in &self.filters {
            let current = conn.query_row(
                "SELECT c.app_key,c.resource_filters,
                        EXISTS (SELECT 1 FROM catalog_actions a WHERE a.principal=c.principal
                                AND a.connection_id=c.connection_id AND a.tool_label IS NOT NULL)
                 FROM connections c WHERE c.principal=?1 AND c.connection_id=?2 AND c.created_at_ms=?3
                   AND c.generation<?4",
                (principal, connection_id, created_at_ms, generation),
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?)),
            ).optional()?;
            if let Some((app, current, server_tools)) = current {
                let current: Value = super::parse_json_column(&current)?;
                let filters = intersect_filters(&app, &current, saved, server_tools);
                if filters != current {
                    writes.push(Entry::ConnectionFilters {
                        principal: principal.clone(),
                        connection_id: connection_id.clone(),
                        created_at_ms: *created_at_ms,
                        generation: *generation,
                        filters,
                    });
                }
            }
        }
        Ok(writes)
    }
}

fn keys(filters: &Value, name: &str) -> Vec<String> {
    filters
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn allowed_values(value: &Value) -> &[Value] {
    value
        .as_array()
        .map_or_else(|| std::slice::from_ref(value), Vec::as_slice)
}

/// Keep both sets of requirements. An empty write-enabling list already
/// blocks writes to a reviewed REST connection; server-listed tools instead
/// need the union of any configured requirements.
fn intersect_filters(app: &str, stored: &Value, saved: &Value, server_tools: bool) -> Value {
    let mut result = stored.as_object().cloned().unwrap_or_default();
    for name in ["required", "write_enabling"] {
        let current = keys(stored, name);
        let other = keys(saved, name);
        let mut combined = current.clone();
        if name == "write_enabling" && !server_tools && (current.is_empty() || other.is_empty()) {
            combined.clear();
        } else {
            for key in other {
                if !combined.contains(&key) {
                    combined.push(key);
                }
            }
        }
        if combined != current {
            result.insert(name.into(), serde_json::json!(combined));
        }
    }
    if let Some(other) = saved
        .get("values")
        .and_then(Value::as_object)
        .filter(|map| !map.is_empty())
    {
        let mut values = result
            .get("values")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, saved) in other {
            if let Some(current) = values.get_mut(key) {
                let allowed = allowed_values(current);
                let common: Vec<_> = allowed
                    .iter()
                    .filter(|value| {
                        allowed_values(saved).iter().any(|candidate| {
                            crate::governance::filter_value_matches(app, key, candidate, value)
                        })
                    })
                    .cloned()
                    .collect();
                if common.len() < allowed.len() {
                    *current = Value::Array(common);
                }
            } else {
                values.insert(key.clone(), saved.clone());
            }
        }
        result.insert("values".into(), Value::Object(values));
    }
    Value::Object(result)
}
