//! Permissions that a person signed for several computers, between Connected Devices and the
//! store.
//!
//! Connected Devices delivers the signed records and takes three things back: what each record
//! does here, the removals and the "Don't allow" of a person here, and the request to deliver
//! everything again after a restored store. What counts is decided in `plexus_core::storage::fleet_guard`; this
//! file admits the caller, keeps the key book in memory, and remembers what still has to be
//! sent. `carrier` does the sending.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cortexkit_fleet_records::{DeviceKey, KeyBook};
use cortexkit_fleet_guard::{Answer, Class, OwnKind, PageLimit, Refusal};
use cortexkit_store::StoreError;
use plexus_core::storage::fleet_guard::{CurrentFleet, FleetCall, FleetMoment, FleetStep};
use plexus_core::storage::now_ms;
use plexus_core::PlexusStore;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::{blocking_section, plugin_access, tool_error, ModuleState};

pub(crate) mod carrier;
pub(crate) mod writing;

pub(crate) const RECORD_DELIVER: &str = "fleet.record_deliver";
pub(crate) const RECORDS_HELD: &str = "fleet.records_held";
pub(crate) const RECORDS_CAUGHT_UP: &str = "fleet.records_caught_up";

/// The role that Connected Devices looks for, and the records this module enforces.
pub(crate) const ROLE: &str = "fleet-guard/v1";
pub(crate) const KINDS: [&str; 4] = [
    "fleet-grant/v1",
    "fleet-revoke/v1",
    "fleet-deny/v1",
    "fleet-deny-lift/v1",
];
/// Tells Approvals that a removal request may name all computers.
pub(crate) const REVOKE_CAPABILITY: &str = "grant-revoke-fleet/v1";
/// Tells the other computers that this one obeys a shared "Don't allow".
pub(crate) const DENY_CAPABILITY: &str = "fleet-deny/v1";

/// Health says this for a "Don't allow" that can't be obeyed, because nobody here can tell what
/// it forbids.
pub(crate) const UNREAD_DENY: &str = "A Don't allow from another computer needs a newer version \
     of Service Connections.";

/// Health says this for a "Don't allow" of this computer that nobody has taken for an hour.
pub(crate) const UNSENT_DENY: &str = "A Don't allow you said may not count on your other \
     computers yet, because Connected Devices hasn't passed it on.";

/// How much one page of held records may carry. Base64 adds a third on the way.
const HELD_PAGE: PageLimit = PageLimit {
    containers: 64,
    bytes: 512 * 1024,
};

/// How long something may wait for Connected Devices before a person hears of it.
const OVERDUE_MS: i64 = 60 * 60 * 1_000;

/// The keys that Connected Devices trusts now.
pub(crate) struct Keys {
    devices: BTreeMap<String, DeviceKey>,
    computers: BTreeMap<String, Vec<[u8; 32]>>,
}

impl KeyBook for Keys {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.devices.get(fingerprint).cloned()
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.computers.get(box_id).cloned().unwrap_or_default()
    }
}

/// What the key book says beside the keys.
pub(crate) struct Book {
    pub(crate) keys: Keys,
    /// The computers that are paired with this one now. The book also keeps the keys of others,
    /// for the removals they signed, and a new permission must not name those.
    pub(crate) paired: BTreeSet<String>,
    pub(crate) fleet: CurrentFleet,
    pub(crate) box_id: Option<String>,
}

impl Book {
    pub(crate) fn parse(book: &Value) -> Option<Self> {
        #[derive(Deserialize)]
        struct Wire {
            devices: Vec<Device>,
            computers: Vec<Computer>,
        }
        #[derive(Deserialize)]
        struct Device {
            fingerprint: String,
            public_key_b64url: String,
            registered_at_ms: u64,
            #[serde(default)]
            removed_after: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Computer {
            box_id: String,
            public_keys_b64url: Vec<String>,
            #[serde(default)]
            paired: Option<Value>,
        }

        let wire = Wire::deserialize(book).ok()?;
        // A key that can't be read is left out: its records then wait for a known signer,
        // and all the others still count.
        let devices = wire
            .devices
            .into_iter()
            .filter_map(|device| {
                let key = DeviceKey {
                    public_key: URL_SAFE_NO_PAD.decode(device.public_key_b64url).ok()?,
                    registered_at_ms: device.registered_at_ms,
                    removed_after: device.removed_after,
                };
                Some((device.fingerprint, key))
            })
            .collect();
        let paired = wire
            .computers
            .iter()
            .filter(|computer| computer.paired == Some(Value::Bool(true)))
            .map(|computer| computer.box_id.clone())
            .collect();
        let computers = wire
            .computers
            .into_iter()
            .map(|computer| {
                let keys = computer
                    .public_keys_b64url
                    .into_iter()
                    .filter_map(|key| URL_SAFE_NO_PAD.decode(key).ok()?.try_into().ok())
                    .collect();
                (computer.box_id, keys)
            })
            .collect();
        Some(Self {
            keys: Keys { devices, computers },
            paired,
            fleet: current_fleet(book),
            box_id: book["box_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_owned),
        })
    }
}

/// The group this computer belongs to, as the key book says it.
///
/// A missing `fleet_id` says nothing: Connected Devices doesn't know the group yet, or its
/// version doesn't name it, and the last known group stays. Only `null` means no group.
fn current_fleet(book: &Value) -> CurrentFleet {
    match book.get("fleet_id") {
        Some(Value::Null) => CurrentFleet::None,
        Some(Value::String(id)) if !id.is_empty() => CurrentFleet::Is(id.clone()),
        _ => CurrentFleet::NotSaid,
    }
}

struct Unheard {
    answer: Answer,
    since_ms: i64,
}

/// What the module has to remember between two steps. After a restart, the first step gives
/// every answer again that Connected Devices hasn't taken.
#[derive(Default)]
pub(crate) struct Shared {
    /// Held from a step to the queueing of its answers, so that an older answer can't take
    /// the place of a newer one.
    steps: Mutex<()>,
    keys: Mutex<Option<Arc<Keys>>>,
    writes: writing::Switch,
    group: Mutex<Option<writing::Group>>,
    answers: Mutex<BTreeMap<String, Unheard>>,
    /// The "Don't allow" that Connected Devices said it can never have signed. They count on
    /// this computer, and this process doesn't offer them again.
    never_signed: Mutex<BTreeSet<String>>,
    /// Every record has to be delivered again before the catch-up can be trusted.
    all_records_wanted: AtomicBool,
    in_fleet: AtomicBool,
    next_change_ms: Mutex<Option<i64>>,
    /// Records are dated, so samples made of them need a clock that stands still.
    #[cfg(test)]
    fixed_time: Mutex<Option<i64>>,
    /// The ids of new records count up from here in samples.
    #[cfg(test)]
    fixed_ids: Arc<Mutex<Option<u64>>>,
    /// What Connected Devices would say about the computers' names.
    #[cfg(test)]
    computer_names: Mutex<Option<Value>>,
    /// Counts the reports of this process.
    reports: AtomicU64,
    /// There may be something to send.
    to_send: Notify,
    /// A step may have changed when the next one is due.
    timer: Notify,
    /// Connected Devices called, so it runs and is worth another try at once.
    carrier_seen: Notify,
}

impl Shared {
    fn next_report(&self) -> u64 {
        self.reports.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn all_records_wanted(&self) -> bool {
        self.all_records_wanted.load(Ordering::Acquire)
    }

    #[cfg(not(test))]
    pub(crate) fn now_ms(&self) -> i64 {
        now_ms()
    }

    #[cfg(test)]
    pub(crate) fn now_ms(&self) -> i64 {
        self.fixed_time.lock().unwrap().unwrap_or_else(now_ms)
    }

    /// The keys that a signature is checked with now.
    pub(crate) fn keys(&self) -> Option<Arc<Keys>> {
        self.keys.lock().unwrap().clone()
    }

    fn unheard(&self) -> Vec<Answer> {
        let answers = self.answers.lock().unwrap();
        answers.values().map(|entry| entry.answer.clone()).collect()
    }

    /// Connected Devices has taken this answer. A newer one about the same record stays.
    fn heard(&self, answer: &Answer) {
        let mut answers = self.answers.lock().unwrap();
        if answers
            .get(&answer.record_id)
            .is_some_and(|entry| entry.answer == *answer)
        {
            answers.remove(&answer.record_id);
        }
    }

    fn follow(&self, step: &FleetStep) {
        let now = self.now_ms();
        let mut answers = self.answers.lock().unwrap();
        if step.fleet_changed {
            answers.clear();
        }
        for answer in &step.answers {
            let since_ms = answers
                .get(&answer.record_id)
                .map_or(now, |entry| entry.since_ms);
            answers.insert(
                answer.record_id.clone(),
                Unheard {
                    answer: answer.clone(),
                    since_ms,
                },
            );
        }
        drop(answers);
        if step.all_records_wanted {
            self.all_records_wanted.store(true, Ordering::Release);
        }
        self.in_fleet.store(step.in_fleet, Ordering::Release);
        *self.next_change_ms.lock().unwrap() = step.next_change_ms;
        self.to_send.notify_one();
        self.timer.notify_one();
    }
}

/// Run one step of the guard, tell whoever gained or lost a plugin, and queue the answers.
pub(crate) fn step(
    state: &ModuleState,
    call: FleetCall<'_>,
) -> Result<Result<FleetStep, Refusal>, StoreError> {
    let place = match call {
        FleetCall::KeyBook { .. } | FleetCall::CaughtUp { .. } => writing::place_for_denies(state),
        _ => None,
    };
    run_step(state, |store, moment| {
        store.fleet_step_with_denies(call, moment, place)
    })
}

fn run_step<E>(
    state: &ModuleState,
    work: impl FnOnce(&PlexusStore, FleetMoment<'_>) -> Result<Result<FleetStep, E>, StoreError>,
) -> Result<Result<FleetStep, E>, StoreError> {
    let shared = &state.runtime.fleet_guard;
    let _one_at_a_time = shared.steps.lock().unwrap();
    let keys = shared.keys();
    let result = plugin_access::run_write(state, |store| {
        work(
            store,
            FleetMoment {
                keys: keys.as_deref().map(|keys| keys as &dyn KeyBook),
                now_ms: shared.now_ms(),
            },
        )
    })?;
    if let Ok(step) = &result {
        plugin_access::publish_changes(state, &step.pair_changes);
        shared.follow(step);
    }
    Ok(result)
}

/// The first step, before the module answers any call.
pub(crate) fn opened(state: &ModuleState) -> Result<(), StoreError> {
    let machine_id = state.runtime.machine_id.as_deref();
    step(state, FleetCall::Opened { machine_id }).map(|_| ())
}

/// Take over a new key book.
pub(crate) fn follow_key_book(state: &ModuleState, book: Book) -> Result<(), StoreError> {
    *state.runtime.fleet_guard.group.lock().unwrap() = writing::Group::of(&book);
    *state.runtime.fleet_guard.keys.lock().unwrap() = Some(Arc::new(book.keys));
    let machine_id = book.box_id.or_else(|| state.runtime.machine_id.clone());
    step(
        state,
        FleetCall::KeyBook {
            fleet: &book.fleet,
            machine_id: machine_id.as_deref(),
        },
    )
    .map(|_| ())
}

/// Serve one call of Connected Devices on the route that is only for these three operations.
pub(crate) fn serve(state: &ModuleState, body: Option<&Value>) -> Value {
    let method = body.and_then(|body| body["method"].as_str());
    let empty = json!({});
    let params = body
        .and_then(|body| body.get("params"))
        .filter(|params| !params.is_null())
        .unwrap_or(&empty);
    state.runtime.fleet_guard.carrier_seen.notify_waiters();
    let reply = match method {
        Some(RECORD_DELIVER) => deliver(state, params),
        Some(RECORDS_HELD) => held(state, params, HELD_PAGE),
        Some(RECORDS_CAUGHT_UP) => caught_up(state, params),
        _ => return crate::federated::caller_not_allowed(),
    };
    reply.unwrap_or_else(|error| {
        crate::wire::store_failure(
            "shared permissions",
            "shared permissions could not be read or changed",
            &error,
        )
    })
}

fn invalid(message: &str) -> Value {
    tool_error("invalid_request", message)
}

/// A refusal that the same bytes would get again is taken over like a success, because
/// repeating the delivery is useless. Any other is an error, so that it comes again.
fn refused(refusal: &Refusal) -> Value {
    if refusal.class() == Class::Retry {
        return tool_error(
            refusal.code(),
            "the record can't be taken now; send it again",
        );
    }
    tracing::warn!(
        target: "governance",
        refusal_code = %refusal.code(),
        "a delivered permission record was refused for good"
    );
    json!({"result": {}})
}

fn deliver(state: &ModuleState, params: &Value) -> Result<Value, StoreError> {
    let Some(container) = params["container_b64url"]
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
    else {
        return Ok(invalid("container_b64url must hold one signed record"));
    };
    let call = FleetCall::Deliver {
        container: &container,
    };
    Ok(match step(state, call)? {
        Ok(_) => json!({"result": {}}),
        Err(refusal) => refused(&refusal),
    })
}

fn held(state: &ModuleState, params: &Value, limit: PageLimit) -> Result<Value, StoreError> {
    let cursor = match params.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor.as_str()),
        Some(_) => return Ok(invalid("cursor must be a string")),
    };
    let now = state.runtime.fleet_guard.now_ms();
    Ok(
        match state.store().fleet_records_held(cursor, limit, now)? {
            Ok(page) => {
                let containers: Vec<_> = page
                    .containers
                    .iter()
                    .map(|container| URL_SAFE_NO_PAD.encode(container))
                    .collect();
                let mut result = json!({"containers_b64url": containers});
                if let Some(cursor) = page.next_cursor {
                    result["next_cursor"] = json!(cursor);
                }
                json!({"result": result})
            }
            Err(refusal) => tool_error(refusal.code(), "the page can't be read; start again"),
        },
    )
}

fn caught_up(state: &ModuleState, params: &Value) -> Result<Value, StoreError> {
    let Some(through) = params["through"].as_u64() else {
        return Ok(invalid("through must be a number"));
    };
    // A store that was restored lacks removals that Connected Devices believes to be here.
    // Until it has agreed to deliver everything again, being caught up doesn't cover them.
    if state.runtime.fleet_guard.all_records_wanted() {
        return Ok(tool_error(
            "resync_pending",
            "all records have to be delivered again first",
        ));
    }
    let call = FleetCall::CaughtUp {
        through,
        fleet_id: params["fleet_id"].as_str(),
    };
    Ok(match step(state, call)? {
        Ok(_) => json!({"result": {}}),
        Err(refusal) => refused(&refusal),
    })
}

/// Read what has waited too long into the cached health metrics.
pub(crate) fn read_health(state: &ModuleState, metrics: &mut Value) {
    let now = state.runtime.fleet_guard.now_ms();
    let overdue = |since: Option<i64>| since.is_some_and(|at| now - at > OVERDUE_MS);
    let answers = state.runtime.fleet_guard.answers.lock().unwrap();
    let answers = answers.values().map(|entry| entry.since_ms).min();
    let read = blocking_section(|| {
        let store = state.store();
        Ok::<_, StoreError>((
            store.fleet_records_to_sign()?,
            store.fleet_unread_denies(now)?,
        ))
    });
    match read {
        Ok((own, unread_denies)) => {
            let first = |kind: OwnKind| {
                let made = own.iter().find(|(_, own)| own.kind == kind);
                made.map(|(made_at, _)| *made_at)
            };
            metrics["sharedPermissions"] = json!({
                "removals_overdue": overdue(first(OwnKind::Removal)),
                "denies_overdue": overdue(first(OwnKind::Deny)),
                "answers_overdue": overdue(answers),
                "unread_denies": unread_denies,
            });
        }
        Err(error) => {
            tracing::warn!(target: "health", %error, "shared permission health read failed");
        }
    }
}

/// Whether a "Don't allow" is here that this version can't obey.
pub(crate) fn has_unread_denies(metrics: &Value) -> bool {
    metrics["sharedPermissions"]["unread_denies"]
        .as_u64()
        .is_some_and(|unread| unread > 0)
}

/// The sentences for what [`read_health`] found.
pub(crate) fn health_notes(metrics: &Value) -> Vec<String> {
    let overdue = |name: &str| metrics["sharedPermissions"][name] == true;
    let mut notes = Vec::new();
    if has_unread_denies(metrics) {
        notes.push(UNREAD_DENY.to_owned());
    }
    if overdue("removals_overdue") {
        notes.push(
            "a permission you removed may still count on your other computers, because Connected \
             Devices hasn't passed the removal on for more than an hour; check that Connected \
             Devices is running"
                .to_owned(),
        );
    }
    if overdue("denies_overdue") {
        notes.push(UNSENT_DENY.to_owned());
    }
    if overdue("answers_overdue") {
        notes.push(
            "your other computers can't see which shared permissions count here, because \
             Connected Devices hasn't passed it on for more than an hour; check that Connected \
             Devices is running"
                .to_owned(),
        );
    }
    notes
}

#[cfg(test)]
pub(crate) mod tests;
