//! Journal own removals while the guard waits for Connected Devices to take them over.

use cortexkit_fleet_guard::cortexkit_fleet_records::Computers;
use cortexkit_fleet_guard::OwnKind;

use super::*;
use crate::shared_removal_journal::{self as journal, Entry};

#[derive(Default)]
pub(in crate::storage) struct Journal {
    path: Option<PathBuf>,
    committed: Waiting,
    // An append can succeed before the SQL commit fails, or fail after writing some lines.
    attempted: Vec<Entry>,
}

#[derive(Clone, Default)]
pub(super) struct Waiting {
    records: journal::Waiting,
    said: BTreeSet<String>,
}

impl Journal {
    pub(in crate::storage) fn restore(
        store: &SqliteStore,
        path: Option<PathBuf>,
        records: journal::Waiting,
    ) -> Result<Self, StoreError> {
        let said = if records.is_empty() {
            BTreeSet::new()
        } else {
            store.with_read(|conn| match Document::read(conn) {
                Ok(document) => Ok(unsigned_removals(&document)
                    .filter_map(|own| records.contains_key(&own.id).then_some(own.id))
                    .collect()),
                Err(error) if !is_unreadable(&error) => Err(error),
                // A damaged guard stops shared access. Keep the journal for a database whose
                // guard document can be read.
                Err(_) => Ok(BTreeSet::new()),
            })?
        };
        Ok(Self {
            path,
            committed: Waiting { records, said },
            attempted: Vec::new(),
        })
    }

    pub(super) fn waiting(&self) -> &Waiting {
        &self.committed
    }

    pub(super) fn follow(
        &mut self,
        document: &Document,
        ended: &BTreeSet<String>,
    ) -> rusqlite::Result<Option<Waiting>> {
        let Some(path) = self.path.as_deref() else {
            return Ok(None);
        };
        let now = now_ms();
        if !self.attempted.is_empty() {
            let mut undo: Vec<_> = self
                .attempted
                .iter()
                .map(|entry| Entry {
                    removal_id: entry.removal_id.clone(),
                    record: self.committed.records.get(&entry.removal_id).cloned(),
                    at_ms: now,
                })
                .collect();
            append(path, &mut undo)?;
            self.attempted.clear();
        }

        let mut next = self.committed.clone();
        let mut entries = Vec::new();
        let mut said = BTreeSet::new();
        for own in unsigned_removals(document) {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                next.records.entry(own.id.clone())
            {
                // A backup may still have the unsigned removal after the journal recorded that
                // Connected Devices took it. Offer the original id again: Connected Devices
                // recognizes it, or may itself have been restored and need the record again.
                let record: serde_json::Value =
                    serde_json::from_slice(&own.record).map_err(backend)?;
                slot.insert(record.clone());
                entries.push(Entry {
                    removal_id: own.id.clone(),
                    record: Some(record),
                    at_ms: now,
                });
            }
            said.insert(own.id);
        }
        for id in self.committed.records.keys() {
            let was_taken = self.committed.said.contains(id)
                && !said.contains(id)
                && journal::decode(&next.records[id]).is_some_and(|record| {
                    Some(&record.fleet_id) == document.fleet_id.as_ref()
                        && (matches!(record.computers, Computers::Fleet)
                            || document.machine_id.is_some())
                });
            if ended.contains(id) || was_taken {
                next.records.remove(id);
                said.remove(id);
                entries.push(Entry {
                    removal_id: id.clone(),
                    record: None,
                    at_ms: now,
                });
            }
        }
        next.said = said;
        self.attempted = entries;
        append(path, &mut self.attempted)?;
        Ok(Some(next))
    }

    pub(super) fn committed(&mut self, next: Option<Waiting>) {
        if let Some(next) = next {
            self.committed = next;
            self.attempted.clear();
        }
    }
}

fn append(path: &Path, entries: &mut [Entry]) -> rusqlite::Result<()> {
    // Write new removals before any nulls, so an interrupted append can't end an old removal
    // before its replacement is recorded.
    entries.sort_by_key(|entry| entry.record.is_none());
    journal::append(path, entries)
}

fn signing_env(document: &Document) -> Env<'_> {
    let mut env = document.env(FleetMoment::at(0));
    // During a hold the guard also offers removals that Connected Devices already took, while
    // the journal only tracks the ones it hasn't taken.
    env.hold = None;
    env
}

fn unsigned_removals(document: &Document) -> impl Iterator<Item = RecordToSign> {
    Guard::new(AnyRow)
        .records_to_sign(&document.state, &signing_env(document))
        .into_iter()
        .filter(|own| own.kind == OwnKind::Removal)
}

impl Waiting {
    /// Apply a missing removal before the step's permissions are saved. The old line stays
    /// until the replacement can be written, or until a verified delivery makes replay unnecessary.
    pub(super) fn replay(
        &self,
        document: &Document,
        guard: &Guard<PluginRules>,
        moment: FleetMoment<'_>,
        ended: &mut BTreeSet<String>,
    ) -> rusqlite::Result<Option<Step<String>>> {
        let Some(fleet) = &document.fleet_id else {
            return Ok(None);
        };
        let waiting: Vec<_> = self
            .records
            .iter()
            .filter(|(id, _)| !self.said.contains(*id))
            .filter_map(|(id, value)| {
                journal::decode(value)
                    .filter(|record| record.fleet_id == *fleet)
                    .map(|record| (id, value, record))
            })
            .collect();
        if waiting.is_empty() {
            return Ok(None);
        }
        let env = document.env(moment);
        let state = &document.state;
        let own: BTreeSet<_> = unsigned_removals(document).map(|own| own.id).collect();
        // Guard::record cannot look up a removal, so ask for all answers on a copy: only an
        // applied answer for these exact bytes proves delivery.
        let checked: BTreeSet<_> = guard
            .opened(state, None, &env, &mut random)
            .answers
            .into_iter()
            .filter(|answer| answer.state == AnswerState::Applied)
            .map(|answer| (answer.record_id, answer.record_digest))
            .collect();
        let mut last: Option<Step<String>> = None;
        for (id, value, record) in waiting {
            let reach = match &record.computers {
                Computers::Fleet => Scope::Fleet,
                Computers::Listed(ids) => {
                    let Some(here) = &document.machine_id else {
                        continue;
                    };
                    if !ids.contains(here) {
                        ended.insert(id.clone());
                        continue;
                    }
                    Scope::ThisComputer
                }
            };
            let bytes = crate::jcs::canonicalize(value).map_err(backend)?;
            if checked.contains(&(id.clone(), fingerprint(&bytes))) {
                ended.insert(id.clone());
                continue;
            }
            if own.contains(id) {
                continue;
            }
            let replayed = guard
                .remove(
                    last.as_ref()
                        .and_then(|step| step.state.as_ref())
                        .unwrap_or(state),
                    record.cancels,
                    reach,
                    &env,
                    &mut random,
                )
                .map_err(backend)?;
            last = Some(replayed);
            ended.insert(id.clone());
        }
        Ok(last)
    }
}
