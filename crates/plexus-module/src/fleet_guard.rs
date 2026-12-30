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
use cortexkit_fleet_guard::{Answer, CarrierBook, Class, OwnKind, PageLimit, Refusal, Tap};
use cortexkit_store::StoreError;
use plexus_core::email::SignIn;
use plexus_core::storage::fleet_guard::{FleetCall, FleetMoment, FleetMove, FleetStep};
use plexus_core::storage::now_ms;
use plexus_core::PlexusStore;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::{blocking_section, plugin_access, tool_error, ModuleState};

pub(crate) mod carrier;
pub(crate) mod first_book;
pub(crate) mod writing;

pub(crate) const RECORD_DELIVER: &str = "fleet.record_deliver";
pub(crate) const RECORDS_HELD: &str = "fleet.records_held";
pub(crate) const RECOVERY_INVENTORY: &str = "fleet.recovery_inventory";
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
/// Tells Approvals that a permission may be signed together with others in one list. Without it
/// no app offers to approve a card with several permissions of this module.
pub(crate) const SIGNATURE_LIST_CAPABILITY: &str = "signature-list/v1";
/// Has Connected Devices send the keys that sign after a tap. Without it no such key is known
/// here, and what one signed waits for good.
pub(crate) const TAP_CAPABILITY: &str = "fleet-guard-tap/v1";
// Connected Devices must not start recovery with this module until the guard can
// account for own records the carrier cannot sign. That requires fleet-guard 0.3.11.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "not advertised until recovery signing is supported"
    )
)]
const RECORD_HOLD_CAPABILITY: &str = "record-hold/v1";

/// Health says this for a "Don't allow" that can't be obeyed, because nobody here can tell what
/// it forbids.
pub(crate) const UNREAD_DENY: &str = "A Don't allow from another computer needs a newer version \
     of Service Connections.";

/// Health says this for a "Don't allow" of this computer that nobody has taken for an hour.
pub(crate) const UNSENT_DENY: &str = "A Don't allow you said may not count on your other \
     computers yet, because Connected Devices hasn't passed it on.";

/// Health says this for a row of the key book that this version can't read.
pub(crate) const UNREAD_KEYS: &str = "A device or computer of yours can't be checked here until \
     Service Connections is updated.";

/// How much one page of held records may carry. Base64 adds a third on the way.
const HELD_PAGE: PageLimit = PageLimit {
    containers: 64,
    bytes: 512 * 1024,
};

/// How long something may wait for Connected Devices before a person hears of it.
const OVERDUE_MS: i64 = 60 * 60 * 1_000;

/// How long no record may come after the question for all of them before Plexus asks again.
const SILENCE_MS: i64 = 10 * 60 * 1_000;

/// What the key book says beside the keys and the group, which `CarrierBook` reads.
#[derive(Default)]
pub(crate) struct Computers {
    /// This computer.
    pub(crate) here: Option<String>,
    /// The computers that are paired with this one now. The book also keeps the keys of others,
    /// for the removals they signed, and a new permission must not name those.
    pub(crate) paired: BTreeSet<String>,
}

impl Computers {
    pub(crate) fn read(message: &[u8]) -> Self {
        let Ok(book) = serde_json::from_slice::<Value>(message) else {
            return Self::default();
        };
        let text = |value: &Value| {
            let text = value.as_str().filter(|text| !text.is_empty());
            text.map(str::to_owned)
        };
        let rows = book["computers"].as_array();
        Self {
            here: text(&book["box_id"]),
            paired: rows
                .into_iter()
                .flatten()
                .filter(|row| row["paired"] == true)
                .filter_map(|row| text(&row["box_id"]))
                .collect(),
        }
    }
}

struct Unheard {
    answer: Answer,
    since_ms: i64,
}

/// The question for all records, from when Connected Devices took it.
struct Question {
    /// Whether it went out with a name. Its answer then has the same name, whatever Connected
    /// Devices declares by that time.
    named: bool,
    /// When the last record came, or the question itself before any did. Each question starts
    /// the delivery from the beginning, so asking again while records come would never let a
    /// slow one end.
    heard_ms: i64,
}

#[derive(Default)]
struct Questions {
    open: Option<Question>,
    /// Counts what makes an answer worthless or needless: the end of everything that waited for
    /// the records, another group, the end of the key book's watch. A question can be on its way
    /// to Connected Devices while that happens, and it must not count as open afterwards.
    ended: u64,
}

#[derive(Default)]
struct Recovery {
    /// What the store has saved, including before this process can read a book.
    hold: Option<String>,
    /// What the current watch said, which may not have been saved yet.
    heard_hold: Option<String>,
    /// Whether a readable message of the current watch named a hold.
    book_has_hold: Option<String>,
    /// The acknowledgment Connected Devices has taken on this watch.
    acknowledged: Option<String>,
}

impl Questions {
    fn end(&mut self) -> Option<Question> {
        self.ended += 1;
        self.open.take()
    }

    /// When to stop waiting for the answer.
    fn due_ms(&mut self, now: i64) -> Option<i64> {
        let question = self.open.as_mut()?;
        // The clock can be set back, and the wait must not get longer by that.
        question.heard_ms = question.heard_ms.min(now);
        Some(question.heard_ms + SILENCE_MS)
    }
}

/// Why a "caught up" doesn't change anything.
enum Unheeded {
    /// The guard refused it.
    Refused(Refusal),
    /// The open question has a name, and this isn't its answer.
    NotTheAnswer,
    /// All records are wanted, and the question for them hasn't been taken yet.
    Unasked,
}

/// What the module has to remember between two steps. After a restart, the first step gives
/// every answer again that Connected Devices hasn't taken.
#[derive(Default)]
pub(crate) struct Shared {
    pub(crate) first_book: first_book::FirstBook,
    /// Held from a step to the queueing of its answers, so that an older answer can't take
    /// the place of a newer one.
    steps: Mutex<()>,
    /// The keys and the group of each step. `None` before the first key book of this process.
    book: Mutex<Option<Arc<CarrierBook>>>,
    /// Some row of the last key book couldn't be read.
    unread_keys: AtomicBool,
    /// What the person's setting said at the last step that asked for it. It's here to notice
    /// that the setting is another one now, and to show on the Permissions page the same reason
    /// that the other computers were told. No step may accept a permission by it.
    last_tap: Mutex<Tap>,
    waits_for_setting: AtomicBool,
    group: Mutex<Option<writing::Group>>,
    answers: Mutex<BTreeMap<String, Unheard>>,
    /// The "Don't allow" that Connected Devices said it can never have signed. They count on
    /// this computer, and this process doesn't offer them again.
    never_signed: Mutex<BTreeSet<String>>,
    /// Every record has to be delivered again before the catch-up can be trusted, and Connected
    /// Devices hasn't taken the question for that yet.
    all_records_wanted: AtomicBool,
    questions: Mutex<Questions>,
    recovery: Mutex<Recovery>,
    named_after_hold: AtomicBool,
    recovery_changed: Notify,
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
    /// The group, its computers, or whether this one has caught up may be another now.
    place: Notify,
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

    /// Returns when a card about permissions to keep may be possible now, or not any more.
    pub(crate) async fn place_changed(&self) {
        self.place.notified().await;
    }

    /// The keys that a signature is checked with now, and the group.
    pub(crate) fn book(&self) -> Option<Arc<CarrierBook>> {
        self.book.lock().unwrap().clone()
    }

    /// Connected Devices can't tell any more when a device is removed, so its keys are gone until
    /// it sends the next key book. The group stays. An answer to the question for all records
    /// could lack a removal now, so that question has to be asked again.
    fn lose_keys(&self) {
        let _step = self.steps.lock().unwrap();
        if let Some(book) = self.book.lock().unwrap().as_mut() {
            Arc::make_mut(book).lost();
        }
        let mut recovery = self.recovery.lock().unwrap();
        recovery.heard_hold = None;
        recovery.book_has_hold = None;
        recovery.acknowledged = None;
        drop(recovery);
        let mut questions = self.questions.lock().unwrap();
        if questions.end().is_some() {
            self.all_records_wanted.store(true, Ordering::Release);
        }
    }

    /// Connected Devices has taken the question for all records. `ended` is
    /// [`Questions::ended`] from before it was asked.
    fn question_taken(&self, ended: u64, named: bool) {
        let mut questions = self.questions.lock().unwrap();
        if questions.ended != ended {
            return;
        }
        questions.open = Some(Question {
            named,
            heard_ms: self.now_ms(),
        });
        self.all_records_wanted.store(false, Ordering::Release);
        self.timer.notify_one();
    }

    fn record_came(&self) {
        if let Some(question) = &mut self.questions.lock().unwrap().open {
            question.heard_ms = self.now_ms();
        }
    }

    /// Whether a "caught up" with this `request` may go to the guard.
    fn heeds(&self, request: Option<&str>) -> Result<(), Unheeded> {
        if self.recovery.lock().unwrap().hold.is_some()
            || self.book().is_some_and(|book| book.hold().is_some())
        {
            return Err(Unheeded::NotTheAnswer);
        }
        if self.book().is_some_and(|book| book.answered(request)) {
            return Ok(());
        }
        let questions = self.questions.lock().unwrap();
        if self.named_after_hold.load(Ordering::Acquire)
            || questions.open.as_ref().is_some_and(|open| open.named)
        {
            return Err(Unheeded::NotTheAnswer);
        }
        // A store that was restored lacks removals that Connected Devices believes to be here.
        // Until it has agreed to deliver everything again, being caught up doesn't cover them.
        if self.all_records_wanted() {
            return Err(Unheeded::Unasked);
        }
        Ok(())
    }

    /// See whether the records have to be asked for after this step.
    fn follow_need(&self, step: &FleetStep, now: i64, hold_changed: bool) {
        let mut questions = self.questions.lock().unwrap();
        if !step.needs_records || step.fleet_changed || hold_changed {
            questions.end();
        } else if questions.due_ms(now).is_some_and(|due| due <= now) {
            questions.open = None;
        }
        let unasked = step.needs_records && step.in_fleet && questions.open.is_none();
        if step.all_records_wanted || unasked || step.hold.is_some() {
            self.all_records_wanted.store(true, Ordering::Release);
        } else if step.in_fleet && !step.needs_records {
            // A late answer can come while the question waits to be asked again.
            self.all_records_wanted.store(false, Ordering::Release);
        }
    }

    fn follow_hold(&self, hold: Option<&str>) -> bool {
        let mut recovery = self.recovery.lock().unwrap();
        let changed = recovery.hold.as_deref() != hold;
        if changed {
            recovery.hold = hold.map(str::to_owned);
            recovery.acknowledged = None;
            if hold.is_some() {
                self.never_signed.lock().unwrap().clear();
            }
        }
        let book_has_hold = recovery
            .heard_hold
            .as_deref()
            .filter(|heard| Some(*heard) == hold);
        let new_book_hold = recovery.book_has_hold.as_deref() != book_has_hold;
        recovery.book_has_hold = book_has_hold.map(str::to_owned);
        if changed || (new_book_hold && recovery.book_has_hold.is_some()) {
            self.recovery_changed.notify_one();
        }
        changed
    }

    fn on_hold(&self) -> bool {
        self.recovery.lock().unwrap().hold.is_some()
    }

    /// When the next step is due because of time alone.
    fn next_step_ms(&self) -> Option<i64> {
        let change = *self.next_change_ms.lock().unwrap();
        let silence = self.questions.lock().unwrap().due_ms(self.now_ms());
        change.into_iter().chain(silence).min()
    }

    /// Whether some permission was given with a tap and, as the last step found, waits for the
    /// person's check on this computer.
    pub(crate) fn needs_check(&self) -> bool {
        self.waits_for_setting.load(Ordering::Acquire)
            && *self.last_tap.lock().unwrap() == Tap::NeedsCheck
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
        let hold_changed = self.follow_hold(step.hold.as_deref());
        self.follow_need(step, now, hold_changed);
        self.first_book.saved(step.awaits_book);
        self.in_fleet.store(step.in_fleet, Ordering::Release);
        self.waits_for_setting
            .store(step.waits_for_setting, Ordering::Release);
        *self.next_change_ms.lock().unwrap() = step.next_change_ms;
        self.to_send.notify_one();
        self.timer.notify_one();
    }
}

/// Whether a tap is enough on this computer, as the person's setting says now.
///
/// It asks Approvals and can take a second, so never call it inside a transaction.
pub(crate) fn tap(state: &ModuleState) -> Tap {
    let approvals = state.runtime.engine.consent_card_client();
    approvals.map_or(Tap::Unknown, |approvals| {
        blocking_section(|| approvals.tap())
    })
}

/// Run one step of the guard, tell whoever gained or lost a plugin, and queue the answers.
pub(crate) fn step(
    state: &ModuleState,
    call: FleetCall<'_>,
) -> Result<Result<FleetStep, Refusal>, StoreError> {
    let tap = match call {
        // The first one comes before the module answers any call, and no start waits for
        // Approvals. The other two change no permission.
        FleetCall::Opened { .. } | FleetCall::Answered { .. } | FleetCall::Signed { .. } => None,
        _ => Some(tap(state)),
    };
    step_with(state, call, tap)
}

fn step_with(
    state: &ModuleState,
    call: FleetCall<'_>,
    tap: Option<Tap>,
) -> Result<Result<FleetStep, Refusal>, StoreError> {
    let names_place = matches!(call, FleetCall::KeyBook { .. });
    let place = names_place
        .then(|| writing::place_for_denies(state))
        .flatten();
    let consider_move = !matches!(
        call,
        FleetCall::Opened { .. } | FleetCall::Answered { .. } | FleetCall::Signed { .. }
    );
    let stepped = run_step(state, tap, consider_move, |store, moment, moving| {
        store.fleet_step_with_move(call, moment, place, moving)
    });
    if names_place {
        state.runtime.fleet_guard.place.notify_one();
    }
    stepped
}

/// `tap` is what the person's setting says now, or `None` for a step that didn't ask.
fn run_step<E>(
    state: &ModuleState,
    tap: Option<Tap>,
    consider_move: bool,
    work: impl FnOnce(
        &PlexusStore,
        FleetMoment<'_>,
        FleetMove<'_>,
    ) -> Result<Result<FleetStep, E>, StoreError>,
) -> Result<Result<FleetStep, E>, StoreError> {
    let shared = &state.runtime.fleet_guard;
    let _one_at_a_time = shared.steps.lock().unwrap();
    let book = shared.book();
    let next = book.as_deref().and_then(CarrierBook::fleet_id);
    let account_move_asked = consider_move
        && state.store().fleet_move_needs_account_check(next)?
        && carrier::asks_before_account_move(state);
    let sign_ins = if consider_move {
        sign_ins_for_move(state, next, account_move_asked)?
    } else {
        None
    };
    let result = plugin_access::run_write(state, |store| {
        work(
            store,
            FleetMoment {
                book: book.as_deref(),
                tap: tap.unwrap_or_default(),
                sign_ins: sign_ins.as_deref().unwrap_or_default(),
                now_ms: shared.now_ms(),
            },
            FleetMove {
                account_move_asked,
                sign_ins: sign_ins.as_deref(),
            },
        )
    })?;
    if let Ok(step) = &result {
        if let Some(tap) = tap {
            *shared.last_tap.lock().unwrap() = tap;
        }
        plugin_access::publish_changes(state, &step.pair_changes);
        shared.follow(step);
    }
    Ok(result)
}

/// Ask the vault only when an email permission can stay after a move.
fn sign_ins_for_move(
    state: &ModuleState,
    next: Option<&str>,
    account_move_asked: bool,
) -> Result<Option<Vec<SignIn>>, StoreError> {
    if !state
        .store()
        .fleet_move_needs_sign_ins(next, account_move_asked)?
    {
        return Ok(None);
    }
    let sign_ins = blocking_section(|| state.runtime.credential_source().email_sign_ins());
    Ok(sign_ins.inspect_err(|error| {
        tracing::warn!(
            target: "governance",
            %error,
            "the vault didn't name its accounts; email permissions from the old group are still waiting"
        );
    }).ok())
}

/// Look at the records again if the person's setting is another one than at the last step.
///
/// Nobody tells Plexus when the person changes it. So it asks now and then, but only while a
/// permission waits because of the setting. A question without an answer says nothing about the
/// setting and changes nothing.
fn follow_setting(state: &ModuleState) -> Result<(), StoreError> {
    let shared = &state.runtime.fleet_guard;
    if !shared.waits_for_setting.load(Ordering::Acquire) {
        return Ok(());
    }
    let tap = tap(state);
    if tap == Tap::Unknown || tap == *shared.last_tap.lock().unwrap() {
        return Ok(());
    }
    step_with(state, FleetCall::Recheck, Some(tap)).map(|_| ())
}

/// The first step, before the module answers any call.
pub(crate) fn opened(state: &ModuleState) -> Result<(), StoreError> {
    let machine_id = state.runtime.machine_id.as_deref();
    step(state, FleetCall::Opened { machine_id }).map(|_| ())
}

/// Change the key book in its place, so that a change of another task at the same time isn't lost.
fn with_book<T>(
    state: &ModuleState,
    change: impl FnOnce(&mut CarrierBook) -> T,
) -> Result<T, StoreError> {
    let shared = &state.runtime.fleet_guard;
    // Before the first key book, the group is the one from before the start.
    let last_group = match shared.book() {
        Some(_) => None,
        None => state.store().fleet_last_group()?,
    };
    let mut book = shared.book.lock().unwrap();
    let book = book.get_or_insert_with(|| Arc::new(CarrierBook::new(last_group)));
    Ok(change(Arc::make_mut(book)))
}

/// The name for the question for all records. `None` when this computer has left its group and
/// only the step for that is still to come.
fn name_question(state: &ModuleState) -> Result<Option<String>, StoreError> {
    let mut random = |bytes: &mut [u8]| {
        getrandom::fill(bytes).expect("the system random source can't be read");
    };
    with_book(state, |book| book.question(&mut random).map(str::to_owned))
}

/// Whether Connected Devices takes a name with the question for all records. It's read from the
/// daemon's catalog, which can take a moment.
fn names_resync(state: &ModuleState) -> bool {
    if state
        .runtime
        .fleet_guard
        .named_after_hold
        .load(Ordering::Acquire)
    {
        return true;
    }
    let modules = state.runtime.engine.consent_card_client();
    modules.is_some_and(|modules| blocking_section(|| modules.names_resync()))
}

/// Take over a new key book, as Connected Devices sent it. `false` when it can't be read.
pub(crate) fn follow_key_book(state: &ModuleState, message: &[u8]) -> Result<bool, StoreError> {
    let shared = &state.runtime.fleet_guard;
    let computers = Computers::read(message);
    let message_hold = serde_json::from_slice::<Value>(message)
        .ok()
        .and_then(|book| book["hold"].as_str().map(str::to_owned));
    let book_step = shared.steps.lock().unwrap();
    let (taken, group) = with_book(state, |book| {
        let taken = book.take(message);
        (taken, writing::Group::of(book.fleet_id(), &computers))
    })?;
    let taken = match taken {
        Ok(taken) => taken,
        Err(error) => {
            tracing::warn!(
                target: "governance",
                refusal_code = error.code(),
                "the key book from Connected Devices can't be read; no signature can be checked until the next one"
            );
            return Ok(false);
        }
    };
    for unread in &taken.unread {
        tracing::warn!(
            target: "governance",
            detail = %unread,
            "a key from Connected Devices can't be read; what it signed waits"
        );
    }
    let unread = !taken.unread.is_empty();
    shared.unread_keys.store(unread, Ordering::Release);
    *shared.group.lock().unwrap() = group;
    let mut recovery = shared.recovery.lock().unwrap();
    if message_hold.is_some() {
        // A carrier that sends holds can also echo the `request` id in its catch-up answer,
        // even if its catalog entry can't be read right now.
        shared.named_after_hold.store(true, Ordering::Release);
    }
    if message_hold.is_some() || shared.book().is_none_or(|book| book.hold().is_none()) {
        recovery.heard_hold = message_hold;
    }
    drop(recovery);
    drop(book_step);
    let machine_id = computers.here.or_else(|| state.runtime.machine_id.clone());
    let machine_id = machine_id.as_deref();
    step(state, FleetCall::KeyBook { machine_id }).map(|_| true)
}

/// Serve one call of Connected Devices on its record carrier route.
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
        Some(RECOVERY_INVENTORY) => inventory(state, params, HELD_PAGE),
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

fn inventory(state: &ModuleState, params: &Value, limit: PageLimit) -> Result<Value, StoreError> {
    let (Some(hold), Some(fleet_id)) = (params["hold"].as_str(), params["fleet_id"].as_str())
    else {
        return Ok(invalid("hold and fleet_id must be strings"));
    };
    let optional = |name| match params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(invalid("snapshot and cursor must be strings")),
    };
    let (snapshot, cursor) = match (optional("snapshot"), optional("cursor")) {
        (Ok(snapshot), Ok(cursor)) => (snapshot, cursor),
        (Err(reply), _) | (_, Err(reply)) => return Ok(reply),
    };
    let now = state.runtime.fleet_guard.now_ms();
    let mut page = match state
        .store()
        .fleet_recovery_inventory(hold, fleet_id, snapshot, cursor, limit, now)?
    {
        Some(Ok(page)) => page,
        Some(Err(refusal)) => {
            return Ok(tool_error(
                refusal.code(),
                "the page can't be read; start again",
            ))
        }
        None => {
            return Ok(tool_error(
                "hold_unknown",
                "the hold or fleet is not current here",
            ))
        }
    };
    let containers: Vec<_> = page
        .containers
        .drain(..)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .collect();
    let mut result = json!({"snapshot": page.snapshot, "containers_b64url": containers, "to_sign": page.to_sign});
    if let Some(cursor) = page.next_cursor {
        result["next_cursor"] = json!(cursor);
    }
    Ok(json!({"result": result}))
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
    state.runtime.fleet_guard.record_came();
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
    let call = FleetCall::CaughtUp {
        through,
        fleet_id: params["fleet_id"].as_str(),
    };
    let request = params["request"].as_str();
    let tap = tap(state);
    let place = writing::place_for_denies(state);
    let step = run_step(state, Some(tap), true, |store, moment, moving| {
        // Only here no other step can start a pause between this check and the guard.
        if let Err(unheeded) = state.runtime.fleet_guard.heeds(request) {
            return Ok(Err(unheeded));
        }
        let step = store.fleet_step_with_move(call, moment, place, moving)?;
        Ok(step.map_err(Unheeded::Refused))
    });
    state.runtime.fleet_guard.place.notify_one();
    Ok(match step? {
        Ok(_) => json!({"result": {}}),
        Err(Unheeded::Refused(refusal)) => refused(&refusal),
        Err(Unheeded::Unasked) if !names_resync(state) => tool_error(
            "resync_pending",
            "all records have to be delivered again first",
        ),
        // It was on its way before the question. That's no mistake of Connected Devices, and
        // the answer still comes.
        Err(Unheeded::NotTheAnswer | Unheeded::Unasked) => json!({"result": {}}),
    })
}

/// Read what has waited too long into the cached health metrics.
pub(crate) fn read_health(state: &ModuleState, metrics: &mut Value) {
    let now = state.runtime.fleet_guard.now_ms();
    let overdue = |since: Option<i64>| since.is_some_and(|at| now - at > OVERDUE_MS);
    let unread_keys = state
        .runtime
        .fleet_guard
        .unread_keys
        .load(Ordering::Acquire);
    let answers = state.runtime.fleet_guard.answers.lock().unwrap();
    let answers = answers.values().map(|entry| entry.since_ms).min();
    let read = blocking_section(|| {
        let store = state.store();
        Ok::<_, StoreError>((
            store.fleet_records_to_sign()?,
            store.fleet_unread_denies(now)?,
            state
                .runtime
                .fleet_guard
                .first_book
                .overdue(state.health.permission_wait_origin())
                && store.awaits_book_for_permissions(None, None)?,
        ))
    });
    match read {
        Ok((own, unread_denies, waiting_for_book)) => {
            let first = |kind: OwnKind| {
                let made = own.iter().find(|(_, own)| own.kind == kind);
                made.map(|(made_at, _)| *made_at)
            };
            metrics["sharedPermissions"] = json!({
                "removals_overdue": overdue(first(OwnKind::Removal)),
                "denies_overdue": overdue(first(OwnKind::Deny)),
                "answers_overdue": overdue(answers),
                "unread_denies": unread_denies,
                "unread_keys": unread_keys,
            });
            if waiting_for_book {
                metrics["sharedPermissions"]["waiting_for_book"] = json!(true);
            }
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

/// The findings from [`read_health`].
pub(crate) fn health_findings(metrics: &Value) -> Vec<crate::health::Finding> {
    use crate::health::Finding;
    use plexus_core::causes::Why;

    let overdue = |name: &str| metrics["sharedPermissions"][name] == true;
    let mut notes = Vec::new();
    if has_unread_denies(metrics) {
        notes.push(Finding::degrades(UNREAD_DENY, Why::NewerVersionForDenial));
    }
    if metrics["sharedPermissions"]["unread_keys"] == true {
        notes.push(Finding::note(UNREAD_KEYS, Why::NewerVersionForDevice));
    }
    if overdue("removals_overdue") {
        notes.push(Finding::note(
            "a permission you removed may still count on your other computers, because Connected \
             Devices hasn't passed the removal on for more than an hour; check that Connected \
             Devices is running",
            Why::RemovalNotPassedOn,
        ));
    }
    if overdue("denies_overdue") {
        notes.push(Finding::note(UNSENT_DENY, Why::DenialNotPassedOn));
    }
    if overdue("answers_overdue") {
        notes.push(Finding::note(
            "your other computers can't see which shared permissions count here, because \
             Connected Devices hasn't passed it on for more than an hour; check that Connected \
             Devices is running",
            Why::AnswerNotPassedOn,
        ));
    }
    if overdue("waiting_for_book") {
        notes.push(Finding::note(
            "Permissions that you gave for several computers don't count here at the moment, \
             because Connected Devices hasn't answered since the last start; check that \
             Connected Devices is running",
            Why::SharedPermissionsWait,
        ));
    }
    notes
}

#[cfg(test)]
fn health_notes(metrics: &Value) -> Vec<String> {
    health_findings(metrics)
        .into_iter()
        .map(|finding| finding.text)
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
