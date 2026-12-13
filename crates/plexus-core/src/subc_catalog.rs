use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use serde_json::{Map, Value};

// Peers reading the same daemon catalog share observations, but identically
// named modules in catalogs from different connection files do not.
static DISCOVERY_MARKS: LazyLock<Mutex<HashMap<PathBuf, CatalogMarks>>> =
    LazyLock::new(Mutex::default);

const MARKS: [&str; 6] = [
    "nonce_verified",
    "first_party",
    "origin",
    "incarnation",
    "requested_declarations_digest",
    "approved_declarations_digest",
];

#[derive(Default)]
struct CatalogMarks(HashMap<String, Map<String, Value>>);

impl CatalogMarks {
    /// Project a complete catalog for discovery. Kept marks are not proof that
    /// a module accepts routes now; the daemon still authorizes each route.
    fn apply(&mut self, entries: &mut Vec<Value>) {
        // Keep only modules present in the new snapshot. An omitted or absent
        // module must establish its marks again before it can be discovered.
        let mut previous = std::mem::take(&mut self.0);
        entries.retain_mut(|entry| {
            if !catalog_entry_present(entry) {
                return false;
            }
            let Some(entry) = entry.as_object_mut() else {
                return true;
            };
            let Some(id) = entry
                .get("module_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                return true;
            };
            let kept = match entry.get("state").and_then(Value::as_str) {
                // Replace, rather than merge, the old marks: a new incarnation
                // must not inherit anything its own running entry didn't report.
                Some("running") => MARKS
                    .into_iter()
                    .filter_map(|key| Some((key.to_owned(), entry.get(key)?.clone())))
                    .collect(),
                Some("restarting" | "starting") => {
                    let kept = previous.remove(&id).unwrap_or_default();
                    for key in MARKS {
                        entry.remove(key);
                    }
                    entry.extend(kept.clone());
                    kept
                }
                // Older catalogs omit state. Their marks still work for this
                // read but are not evidence of an observed running entry.
                _ => previous.remove(&id).unwrap_or_default(),
            };
            if !kept.is_empty() {
                self.0.insert(id, kept);
            }
            true
        });
    }
}

pub(crate) fn project_for_discovery(connection_file: &Path, entries: &mut Vec<Value>) {
    DISCOVERY_MARKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(connection_file.to_owned())
        .or_default()
        .apply(entries);
}

/// Whether a daemon catalog entry counts as present for discovery. `running`,
/// `restarting`, `starting`, and missing state count as present even when the
/// daemon may refuse a route open. Every other state counts as absent.
pub fn catalog_entry_present(entry: &Value) -> bool {
    entry
        .get("state")
        .is_none_or(|state| matches!(state.as_str(), Some("running" | "restarting" | "starting")))
}

#[cfg(test)]
mod tests;
