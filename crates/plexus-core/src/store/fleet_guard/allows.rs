//! "Always allow" from records: what the pages say about one, and taking one away here.

use std::collections::BTreeMap;

use super::*;
use crate::fleet_guard::SeenGrant;
use crate::permissions::WaitingRemoval;
use crate::storage::fleet_allows::{allows_in, fold_twins_on_conn, record_removal_on_conn};

/// What a removal on this computer did.
pub(crate) struct AllowRemoved {
    pub outcome: DurableRevokeOutcome,
    pub pair_changes: Vec<PluginPairChange>,
}

impl PlexusStore {
    /// The computers and the date of each grant that counts here.
    pub(crate) fn seen_grants_on_conn(
        &self,
        conn: &Connection,
        now: i64,
    ) -> rusqlite::Result<BTreeMap<String, SeenGrant>> {
        // Without the document the rows are still listed.
        let Ok(document) = Document::read(conn) else {
            return Ok(BTreeMap::new());
        };
        let rules = PluginRules::new(described_plugins_on_conn(conn)?);
        let guard = Guard::new(rules);
        let moment = FleetMoment::at(now);
        let in_effect = guard
            .recheck(&document.state, &document.env(moment))
            .in_effect
            .unwrap_or_default();
        Ok(in_effect
            .rows
            .iter()
            .flat_map(|row| &row.grants)
            .filter_map(|grant| Some((grant.id.clone(), guard.rules().seen(&grant.id)?)))
            .collect())
    }

    /// Take the "Always allow" of this row away on this computer, whatever records give it: also
    /// one that doesn't fit the tool as it is now, because it would come back with the tool, and
    /// one that waits for the person's check.
    ///
    /// `asked` says when the person asked, if that was earlier. What they allowed after that
    /// stays.
    pub(crate) fn remove_allow_here(
        &self,
        row_id: &str,
        actor: AuditActor<'_>,
        asked: Option<WaitingRemoval>,
        now: i64,
    ) -> Result<AllowRemoved, StoreError> {
        let moment = FleetMoment::at(now);
        self.fleet_write(|conn| {
            moving::forget_allow_on_conn(conn, row_id)?;
            let not_found = AllowRemoved {
                outcome: DurableRevokeOutcome::NotFound,
                pair_changes: Vec::new(),
            };
            let mut document = match Document::read(conn) {
                Ok(document) => document,
                // Nothing from records counts then.
                Err(error) if is_unreadable(&error) => return Ok(not_found),
                Err(error) => return Err(error),
            };
            let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
            let here = guard
                .recheck(&document.state, &document.env(moment))
                .in_effect
                .unwrap_or_default();
            let waiting = document.waiting_rows(&guard, moment);
            let counts_here = |id: &str, key: &str| guard.rules().counts_here(id, key);
            // Also while the records are paused: the row comes back once this computer has
            // caught up.
            let Some((named, _)) = allows_in(&here.rows, counts_here)
                .into_iter()
                .chain(allows_in(&waiting.rows, counts_here))
                .find(|(allow, _)| allow.id() == row_id)
            else {
                return Ok(not_found);
            };
            let shared = fleet_allows::read_on_conn(conn)?;
            fold_twins_on_conn(self, conn, &shared, now)?;

            let anywhere = Guard::new(AnyGrant::default());
            let mut all = here.rows;
            all.extend(waiting.rows);
            // One that was given with a tap can wait here and count on another computer.
            for tap in [moment.tap, Tap::Allowed] {
                let moment = FleetMoment { tap, ..moment };
                let step = anywhere.recheck(&document.state, &document.env(moment));
                all.extend(step.in_effect.unwrap_or_default().rows);
            }
            let too_new = |grant_id: &str| {
                let issued = anywhere.rules().issued_at_ms(grant_id);
                asked.is_some_and(|asked| issued.is_none_or(|at| asked.given_again_since(at)))
            };
            let mut cancels = BTreeSet::from([(named.grant_id.clone(), named.row_key.clone())]);
            let others = allows_in(&all, |_, _| true)
                .into_iter()
                .map(|(allow, _)| allow)
                .filter(|allow| allow.unasked.same_permission(&named.unasked));
            for allow in others.filter(|allow| !too_new(&allow.grant_id)) {
                cancels.insert((allow.grant_id, allow.row_key));
            }
            let cancels: Vec<_> = cancels.into_iter().collect();
            let mut pair_changes = Vec::new();
            for cancels in cancels.chunks(MAX_CANCELS) {
                let cancels = cancels.iter().map(|(id, key)| cancel(id, key)).collect();
                let step = guard
                    .remove(
                        &document.state,
                        cancels,
                        Scope::ThisComputer,
                        &document.env(moment),
                        &mut random,
                    )
                    .map_err(backend)?;
                let (_, applied) = self.apply_step_on_conn(
                    conn,
                    &mut document,
                    guard.rules(),
                    step,
                    false,
                    moment,
                )?;
                pair_changes.extend(applied.pair_changes);
            }
            record_removal_on_conn(conn, &named, actor, now)?;
            // The next step sends the removal and what became of the grants.
            self.wake_fleet_recheck();
            Ok(AllowRemoved {
                outcome: DurableRevokeOutcome::Revoked,
                pair_changes,
            })
        })
    }
}

/// Lets every row count, and remembers when each grant was signed.
#[derive(Default)]
struct AnyGrant(std::cell::RefCell<BTreeMap<String, i64>>);

impl AnyGrant {
    fn issued_at_ms(&self, grant_id: &str) -> Option<i64> {
        self.0.borrow().get(grant_id).copied()
    }
}

impl Rules for AnyGrant {
    const ISSUER: &'static str = crate::fleet_guard::ISSUER;

    fn review(&self, grant: &cortexkit_fleet_guard::Grant) -> cortexkit_fleet_guard::Review {
        let issued = i64::try_from(grant.issued_at_ms()).unwrap_or(i64::MAX);
        self.0.borrow_mut().insert(grant.id().to_owned(), issued);
        cortexkit_fleet_guard::Review::Known
    }
}
