//! Permissions that a person signs once for all of their computers, and what they don't allow
//! on any of them.
//!
//! `plexus_core::fleet_guard` draws the records up. This file says whether there is any point in
//! offering one now, also to the engine for the "Always allow" of its cards, and takes in what
//! was signed on a page of an app: access to a plugin, or an "Always allow".

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cortexkit_fleet_guard::CarrierBook;
use cortexkit_store::StoreError;
use plexus_core::email::SignIn;
use plexus_core::fleet_guard::PlaceForRecords;
use plexus_core::storage::fleet_guard::{
    FleetStep, GrantRefused, PageAllow, PageAllowRefused, PlaceForDenies,
};
use plexus_core::storage::AuditActor;
use plexus_core::{OtherComputers, PersonsComputers, PlexusStore};
use serde_json::{json, Value};

use super::{carrier, run_step, tap, Computers};
use crate::{blocking_section, ModuleState};

/// Whether Plexus offers permissions for several computers at all, and shares what a person
/// doesn't allow.
///
/// Turn it on only once every program that reads these records runs on people's computers. That
/// includes a Connected Devices that lets Plexus call `callosum.computers_read`: with an older
/// one a person would sign for "Unknown computer" instead of a name. From the first shared "Don't
/// allow" on, a version that can't read one can't read the stored records at all.
const WRITES_SHARED_PERMISSIONS: bool = false;

/// The most computers that one record can name.
const MAX_COMPUTERS: usize = 64;
const NAMES_BOUND: Duration = Duration::from_secs(3);

/// The constant above, where tests can turn it on.
pub(crate) struct Switch(AtomicBool);

impl Default for Switch {
    fn default() -> Self {
        Self(AtomicBool::new(WRITES_SHARED_PERMISSIONS))
    }
}

impl Switch {
    pub(crate) fn is_on(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn turn_on(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn turn_off(&self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// The group that the last key book named, with the computers in it that are paired here.
#[derive(Clone)]
pub(super) struct Group {
    here: String,
    place: PlaceForRecords,
}

impl Group {
    /// `None` when the book doesn't name a group or doesn't say which computer this is.
    pub(super) fn of(fleet_id: Option<&str>, computers: &Computers) -> Option<Self> {
        let fleet_id = fleet_id?.to_owned();
        let here = computers.here.clone()?;
        let mut computers = computers.paired.clone();
        computers.insert(here.clone());
        Some(Self {
            here,
            place: PlaceForRecords {
                fleet_id,
                computers,
            },
        })
    }
}

impl super::Shared {
    /// Whether a person's yes can be offered for several computers at all.
    pub(crate) fn writes(&self) -> bool {
        self.writes.is_on()
    }

    pub(crate) fn new_record_id(&self) -> String {
        self.record_ids()()
    }

    /// Gives a fresh id for a record each time.
    #[cfg(not(test))]
    pub(crate) fn record_ids(&self) -> Box<dyn FnMut() -> String + Send> {
        Box::new(plexus_core::fleet_guard::new_record_id)
    }

    #[cfg(test)]
    pub(crate) fn record_ids(&self) -> Box<dyn FnMut() -> String + Send> {
        let fixed = std::sync::Arc::clone(&self.fixed_ids);
        Box::new(move || match &mut *fixed.lock().unwrap() {
            Some(last) => {
                *last += 1;
                format!("{last:032x}")
            }
            None => plexus_core::fleet_guard::new_record_id(),
        })
    }
}

impl super::Shared {
    /// The person's other computers and this one, while permissions for several computers are on.
    ///
    /// `None` for this computer alone: a permission names its computers, so one for this computer
    /// would give nothing that a permission stored here doesn't, and would reach no later one.
    fn several_computers(&self) -> Option<Group> {
        if !self.writes() {
            return None;
        }
        self.group_with_others()
    }

    fn group_with_others(&self) -> Option<Group> {
        let group = self.group.lock().unwrap().clone()?;
        (group.place.computers.len() > 1).then_some(group)
    }

    /// Whether the person has other computers in the group of this one, also while permissions
    /// for several computers are off.
    pub(crate) fn has_other_computers(&self) -> bool {
        self.group_with_others().is_some()
    }

    /// Where a permission for this group counts that is signed now, if it counts at all.
    fn place_in(&self, group: Group, store: &PlexusStore) -> Option<PlaceForRecords> {
        if group.place.computers.len() > MAX_COMPUTERS {
            return None;
        }
        // A record for another group than the one that the store follows wouldn't count, and
        // while this computer has to catch up with its group nothing new does either.
        let known = match blocking_section(|| store.fleet_place_here(self.now_ms())) {
            Ok(known) => known?,
            Err(error) => {
                tracing::warn!(
                    target: "governance",
                    %error,
                    "shared permissions could not be read; a new one counts on this computer only"
                );
                return None;
            }
        };
        (known == (group.place.fleet_id.clone(), group.here)).then_some(group.place)
    }
}

/// The group and the computers for which a person can sign now, or `None` when a permission can
/// only be for this computer.
///
/// Whether the person signs with a tap or with "Verify it's you" makes no difference for that.
pub(crate) fn place(state: &ModuleState) -> Option<PlaceForRecords> {
    let shared = &state.runtime.fleet_guard;
    let place = shared.place_in(shared.several_computers()?, state.store())?;
    let approvals = state.runtime.engine.consent_card_client()?;
    blocking_section(|| approvals.takes_grants()).then_some(place)
}

/// Whether the person can keep the permissions of this computer on others now.
pub(crate) enum Standing {
    In {
        place: PlaceForRecords,
        /// This computer.
        here: String,
    },
    /// That can't be said now, or this computer has to catch up with its group first. An open
    /// card stays.
    Waits,
    /// There's no other computer, or permissions for several computers are off.
    Alone,
}

pub(crate) fn standing(state: &ModuleState) -> Standing {
    let shared = &state.runtime.fleet_guard;
    if !shared.writes() {
        return Standing::Alone;
    }
    let Some(book) = shared.book() else {
        return Standing::Waits;
    };
    let group = shared.group.lock().unwrap().clone();
    match group {
        Some(group) if group.place.computers.len() > 1 => {
            let here = group.here.clone();
            match shared.place_in(group, state.store()) {
                Some(place) => Standing::In { place, here },
                None => Standing::Waits,
            }
        }
        // A key book that doesn't say which computer this is names no computers either.
        None if book.fleet_id().is_some() => Standing::Waits,
        _ => Standing::Alone,
    }
}

/// This computer's id, as the key book or the daemon names it.
pub(crate) fn here(state: &ModuleState) -> String {
    let group = state.runtime.fleet_guard.group.lock().unwrap();
    let here = group.as_ref().map(|group| group.here.clone());
    here.or_else(|| state.runtime.machine_id.clone())
        .unwrap_or_default()
}

/// What the engine asks when a card offers "Always allow".
pub(crate) struct OnCards(pub(crate) Arc<super::Shared>);

impl PersonsComputers for OnCards {
    fn others(&self, store: &PlexusStore) -> Option<OtherComputers> {
        let group = self.0.several_computers()?;
        Some(OtherComputers {
            place: self.0.place_in(group, store),
        })
    }

    fn key_book(&self) -> Option<Arc<CarrierBook>> {
        self.0.book()
    }

    fn new_record_id(&self) -> String {
        self.0.new_record_id()
    }

    fn now_ms(&self) -> i64 {
        self.0.now_ms()
    }
}

/// The group in which a "Don't allow" counts on all computers, or `None` when it has to stay on
/// this one.
///
/// It could never be taken back without an Approvals that can prepare that and a Connected
/// Devices that has it signed. The store also checks the group, and that nothing is paused.
pub(crate) fn place_for_denies(state: &ModuleState) -> Option<PlaceForDenies> {
    let shared = &state.runtime.fleet_guard;
    if !shared.writes() {
        return None;
    }
    let group = shared.group.lock().unwrap().clone()?;
    let modules = state.runtime.engine.consent_card_client()?;
    blocking_section(|| modules.can_sign_on_the_page() && modules.can_sign_shared_denies()).then(
        || PlaceForDenies {
            fleet_id: group.place.fleet_id,
            machine_id: group.here,
            now_ms: shared.now_ms(),
            new_id: shared.record_ids(),
        },
    )
}

/// The names of these computers, as far as Connected Devices knows and tells them.
pub(crate) async fn computer_names(
    state: &ModuleState,
    computers: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let reply = tokio::time::timeout(NAMES_BOUND, computers_read(state, computers)).await;
    match reply {
        Ok(Some(reply)) => names_in(&reply, computers),
        _ => BTreeMap::new(),
    }
}

/// A computer without a name isn't in the result. An id is never put in its place.
pub(super) fn names_in(reply: &Value, computers: &BTreeSet<String>) -> BTreeMap<String, String> {
    std::iter::once(&reply["self"])
        .chain(reply["computers"].as_array().into_iter().flatten())
        .filter_map(|computer| {
            let id = computer["machine_id"].as_str()?;
            let name = computer["name"].as_str()?.trim();
            (computers.contains(id) && !name.is_empty()).then(|| (id.to_owned(), name.to_owned()))
        })
        .collect()
}

async fn computers_read(state: &ModuleState, computers: &BTreeSet<String>) -> Option<Value> {
    #[cfg(test)]
    if let Some(reply) = state
        .runtime
        .fleet_guard
        .computer_names
        .lock()
        .unwrap()
        .clone()
    {
        return Some(reply);
    }
    let connection_file = state.runtime.catalog_consumer_connection_file.as_deref()?;
    let params = json!({"machine_ids": computers});
    match carrier::ask(connection_file, carrier::COMPUTERS_READ, params).await {
        Ok(reply) => Some(reply),
        Err(failure) => {
            tracing::info!(
                target: "governance",
                detail = ?failure,
                "Connected Devices didn't name the computers for a shared permission"
            );
            None
        }
    }
}

/// Take in the permission that a person signed at the switch on a plugin's page.
pub(crate) fn take_grant(
    state: &ModuleState,
    container: &[u8],
    agent_id: &str,
    package: &str,
) -> Result<Result<FleetStep, GrantRefused>, StoreError> {
    run_step(state, Some(tap(state)), |store, moment| {
        store.fleet_take_grant(container, agent_id, package, moment)
    })
}

/// Take in the "Always allow" that a person signed on a page of an app. It gives the ids of its
/// rows on the pages, and whether some of it is new.
pub(crate) fn take_page_allow(
    state: &ModuleState,
    container: &[u8],
    allow: &PageAllow,
    sign_ins: &[SignIn],
    actor: AuditActor<'_>,
) -> Result<Result<(Vec<String>, bool), PageAllowRefused>, StoreError> {
    let mut rows = Default::default();
    let step = run_step(state, Some(tap(state)), |store, moment| {
        let taken = store.fleet_take_page_allow(container, allow, sign_ins, actor, moment)?;
        Ok(taken.map(|taken| {
            rows = (taken.row_ids, taken.is_new);
            taken.step
        }))
    })?;
    Ok(step.map(|_| rows))
}

/// Take in one permission that a person signed on the card "Keep these permissions?".
pub(crate) fn take_kept(
    state: &ModuleState,
    grant_id: &str,
) -> Result<Result<FleetStep, GrantRefused>, StoreError> {
    run_step(state, Some(tap(state)), |store, moment| {
        store.fleet_take_kept(grant_id, moment)
    })
}
