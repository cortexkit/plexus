//! Calls of code programs that are held while a person decides.
//!
//! The first reply says `held`, and the program goes on waiting. When the person has answered,
//! this module's task sends the call and stores its reply. The carrier, which is Automations,
//! collects it with `late_results`; a notice on the message bus tells it when to look. The rules
//! are those of `cortexkit-role-tool-provider`, sections 4.1, 5 and 7 of its contract.
//!
//! The same task follows every open question, also those of chats: it reads the answers that no
//! call waits for, ends questions whose reason is gone, and closes their cards. All of it follows
//! from the store's rows, so a restart loses no answer and sends nothing twice.

use super::*;
use cortexkit_role_tool_provider::late_results::{
    check_since, kinds, reasons, AckRequest, Cursor, LateEntry, LateResultsReply,
    LateResultsRequest,
};
use cortexkit_role_tool_provider::result::MAX_RESULT_BYTES;
use cortexkit_role_tool_provider::{
    late_result_ready_msg_id, late_result_ready_reader, ops, LateResultReady,
    LATE_RESULT_READY_EVENT,
};
use plexus_core::agent_registry::BotResidence;
use plexus_core::governance::SettledCall;
use plexus_core::storage::held_calls::LateRow;
use plexus_core::storage::open_questions::OpenQuestion;
use plexus_core::web_search::routing::RouteFactPublisher;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Whether Plexus holds the calls of code programs and says so to Automations.
///
/// While this is off, a program's call waits inside its request, and Automations hears nothing
/// of held calls. Automations replayed the samples in `tests/fixtures/held-program-calls-v1`
/// before it was switched on.
pub(crate) const HOLDS_PROGRAM_CALLS: bool = true;

/// How often everything open is looked at, although no notice came.
const LOOK: Duration = Duration::from_secs(60);
/// When a card is read again after a look brought nothing, although Approvals said that the card is
/// settled, or may have restarted. It can be too early then to read a card or to file one. Without
/// these looks the person would wait up to a minute.
const LOOK_AGAIN: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
    Duration::from_secs(30),
];
/// How many answered calls are sent at the same time.
const SENDS_AT_ONCE: usize = 8;
const ENTRIES_PER_PAGE: u32 = 100;
const NOTICES_PER_PASS: usize = 100;

/// What a held call says until its result comes. The program doesn't see it.
const HELD_TEXT: &str =
    "Waiting for the person to approve <service> <action>. The result comes once they have answered.";
/// What a program reads that waited for the person inside its call and got no answer in time.
const PROGRAM_PENDING_TEXT: &str =
    "The person hasn't answered yet. Make the same call again in this program to go on waiting.";

/// The task's wake-ups, and this start's name in a carrier's cursor.
pub(crate) struct LateCalls {
    holds: AtomicBool,
    incarnation: String,
    wake: tokio::sync::Notify,
    /// The daemon's list of modules changed, so Approvals may have restarted. It then loses the
    /// cards whose text it must not store, and sends no notice about that.
    pub(crate) modules_changed: Arc<tokio::sync::Notify>,
    /// Cards to read now, each with the number of looks of [`LOOK_AGAIN`] that it has had.
    settled_cards: Mutex<BTreeMap<String, usize>>,
}

impl Default for LateCalls {
    fn default() -> Self {
        Self {
            holds: AtomicBool::new(HOLDS_PROGRAM_CALLS),
            incarnation: crate::fresh_request_id(),
            wake: tokio::sync::Notify::new(),
            modules_changed: Arc::default(),
            settled_cards: Mutex::default(),
        }
    }
}

impl LateCalls {
    pub(crate) fn holds(&self) -> bool {
        self.holds.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn hold_for_test(&self) {
        self.holds.store(true, Ordering::Relaxed);
    }

    /// Something was decided or left here.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    /// Approvals says that this card is settled. Read it until that has an effect here.
    pub(crate) fn card_settled(&self, card_id: &str) {
        self.note_settled(card_id, 0);
        self.wake();
    }

    /// Read this card once now, because its answer may have come.
    pub(crate) fn card_may_be_settled(&self, card_id: &str) {
        self.note_settled(card_id, LOOK_AGAIN.len());
        self.wake();
    }

    fn note_settled(&self, card_id: &str, looks: usize) {
        self.settled_cards
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(card_id.to_owned())
            .and_modify(|known| *known = looks.min(*known))
            .or_insert(looks);
    }

    fn take_settled_cards(&self) -> BTreeMap<String, usize> {
        std::mem::take(
            &mut *self
                .settled_cards
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }
}

/// Whether a request is one of the two with which a carrier collects late results.
pub(crate) fn is_op(name: &str) -> bool {
    matches!(name, ops::LATE_RESULTS | ops::LATE_RESULTS_ACK)
}

/// The reply that says that a program's call is held.
pub(crate) fn held_reply(service: &str, action: &str, elicitation_id: &str) -> Value {
    let text = HELD_TEXT
        .replace("<service>", &plexus_core::text::refusal_echo(service))
        .replace("<action>", &plexus_core::text::refusal_echo(action));
    json!({
        "content": [{"type": "text", "text": text}],
        "held": {"reason": "consent", "detail": {"elicitation_id": elicitation_id}},
    })
}

/// The refusal of a program's call that waited inside its request until its time was over.
pub(crate) fn program_pending(mut refusal: Value) -> Value {
    refusal["error"]["message"] = json!(PROGRAM_PENDING_TEXT);
    refusal
}

fn invalid(field: &str, message: impl Into<String>) -> ErrorBody {
    cortexkit_role_tool_provider::errors::invalid_request(field, message)
}

fn store_failure(error: &cortexkit_store::StoreError) -> ErrorBody {
    tracing::error!(target: "storage", %error, "could not read or write late results");
    ErrorBody::new(
        "unavailable",
        "the late results can't be read now; try again",
    )
}

/// Serve `late_results` or `late_results.ack` for the carrier `custodian`. Each carrier sees and
/// acknowledges only its own entries.
pub(crate) fn serve(
    state: &ModuleState,
    custodian: &str,
    op: &str,
    arguments: &serde_json::Map<String, Value>,
) -> Result<Value, ErrorBody> {
    let store = state.store();
    let incarnation = &state.runtime.late_calls.incarnation;
    let arguments = Value::Object(arguments.clone());
    let head = store
        .late_results_head(custodian)
        .map_err(|error| store_failure(&error))?;
    if op == ops::LATE_RESULTS_ACK {
        let request: AckRequest = serde_json::from_value(arguments)
            .map_err(|error| invalid("arguments", error.to_string()))?;
        check_since(incarnation, head, Some(&request.through))?;
        store
            .acknowledge_late_results(custodian, request.through.seq)
            .map_err(|error| store_failure(&error))?;
        return Ok(json!({}));
    }
    let request: LateResultsRequest = serde_json::from_value(arguments)
        .map_err(|error| invalid("arguments", error.to_string()))?;
    check_since(incarnation, head, request.since.as_ref())?;
    let since = request.since.map_or(0, |cursor| cursor.seq);
    let limit = request.limit.unwrap_or(ENTRIES_PER_PAGE).clamp(1, 1_000);
    let page = store
        .late_results(custodian, since, limit as usize, MAX_RESULT_BYTES)
        .map_err(|error| store_failure(&error))?;
    let reply = LateResultsReply {
        cursor: Cursor {
            provider_incarnation: incarnation.clone(),
            seq: page.rows.last().map_or(since, |row| row.seq),
        },
        entries: page.rows.into_iter().map(entry).collect(),
        more: page.more,
    };
    Ok(serde_json::to_value(reply).expect("late results are plain JSON"))
}

fn entry(row: LateRow) -> LateEntry {
    let settled_at = u64::try_from(row.settled_at_ms).unwrap_or_default();
    let entry = LateEntry::new(
        row.kind.as_str(),
        row.scope_owner,
        row.scope_ref,
        row.scope_epoch,
        row.custodian,
        row.call_key,
        row.event_id,
        settled_at,
    );
    match (row.kind.as_str(), row.result, row.reason) {
        (kinds::RESULT, Some(result), _) => entry
            .with_result(serde_json::from_str(&result).expect("a stored reply is a JSON object")),
        // The service may have the call, and its reply is lost.
        (kinds::RESULT, None, _) => entry.with_reduced(true).with_outcome(row.outcome),
        (kinds::NOT_STARTED, _, Some(reason)) => {
            let detail = (reason != reasons::SCOPE_ENDED).then(|| {
                // The outcome says more than the reason when the person may be asked again.
                serde_json::Map::from_iter([("detail".to_owned(), json!({"consent": row.outcome}))])
            });
            let entry = entry.with_reason(reason);
            match detail {
                Some(detail) => entry.with_extra(detail),
                None => entry,
            }
        }
        _ => entry,
    }
}

/// Turn the outcome of a held call into the reply that a direct call would have got, and store
/// it for the carrier.
fn store_reply(state: &Arc<ModuleState>, settled: SettledCall) {
    let SettledCall { call, result } = settled;
    let tool = state
        .runtime
        .plugin_tools
        .current_for_store(state.store())
        .tool(&call.tool)
        .cloned();
    let agent = call.scope.agent_id.as_deref();
    let facade = match (&tool, result) {
        // The plugin went away meanwhile. The words for a call without a program don't fit here.
        (None, Err(denial)) => denial_response(&denial),
        (_, result) => facade::plugin_call_reply(state, tool.as_deref(), agent, result),
    };
    if let Some(tool) = &tool {
        plugin_reply::learn(state, tool, &facade);
    }
    let reply = plugin_reply::tool_result(&facade);
    let outcome = reply["errorCode"].as_str().unwrap_or("ok");
    if let Err(error) = state
        .store()
        .finish_held_call(&call, &reply.to_string(), outcome)
    {
        // The next start says that the outcome is unknown, which is true for the program.
        tracing::error!(
            target: "storage",
            call_key = %call.key.call_key,
            %error,
            "could not store the reply of a held call"
        );
    }
}

/// Look at one question. Answers whether it moved on or got another card. Its answer can have
/// decided others, too.
fn follow(state: &Arc<ModuleState>, question: &OpenQuestion) -> bool {
    let status = || {
        state
            .store()
            .action_request(&question.principal, &question.request_id)
            .ok()
            .flatten()
            .map(|request| (request.status, request.elicitation_id))
    };
    let before = status();
    for settled in state.runtime.engine.follow_question(question) {
        store_reply(state, settled);
    }
    before != status()
}

/// End what is overdue, and what has lost its reason without a write here.
fn tidy(state: &ModuleState) -> Result<(), cortexkit_store::StoreError> {
    let store = state.store();
    let now = plexus_core::now_ms();
    let agents: BTreeSet<_> = store
        .open_questions()?
        .into_iter()
        .filter_map(|question| question.agent_id)
        .collect();
    for agent in agents {
        let lives_elsewhere = matches!(
            state.runtime.agent_registry.try_bot_residence(&agent),
            Ok(BotResidence::Remote(_) | BotResidence::Archived(_) | BotResidence::NotHere)
        );
        if lives_elsewhere {
            store.end_questions_of_agent(&agent)?;
        }
    }
    store.end_overdue_questions(now)?;
    store.prune_late_results(now)
}

/// Wake the carriers of new entries. The notice is only a hint: a carrier that misses it finds
/// the entry the next time it asks.
async fn announce(state: &Arc<ModuleState>) {
    let store = state.store().clone();
    let read =
        tokio::task::spawn_blocking(move || store.unannounced_late_results(NOTICES_PER_PASS));
    let Ok(Ok(rows)) = read.await else {
        return;
    };
    for row in rows {
        if let Some(reader) = late_result_ready_reader(&row.custodian) {
            let id = late_result_ready_msg_id(&row.event_id, reader);
            let body = serde_json::to_vec(&LateResultReady::new(&*row.call_key, &*row.outcome))
                .expect("a wake-up is plain JSON");
            let published = state
                .runtime
                .route_facts
                .publish_event(LATE_RESULT_READY_EVENT, 1, Some(reader), &id, &body)
                .await;
            if let Err(reason) = published {
                tracing::debug!(
                    target: "bus",
                    %reason,
                    "could not announce a late result; trying again later"
                );
                return;
            }
        }
        let store = state.store().clone();
        let seq = row.seq;
        let noted = tokio::task::spawn_blocking(move || store.late_result_announced(seq)).await;
        if !matches!(noted, Ok(Ok(()))) {
            return;
        }
    }
}

/// One look at the open questions. Sends run beside it, because a service can take a minute.
struct Follower {
    state: Arc<ModuleState>,
    slots: Arc<tokio::sync::Semaphore>,
    running: tokio::task::JoinSet<()>,
    busy: Arc<Mutex<BTreeSet<String>>>,
    /// The turns taken since the last look at everything. One that brought nothing waits for the
    /// next, so that a vault that is locked isn't asked without a pause.
    taken: BTreeSet<(String, bool)>,
    looked_at: Option<tokio::time::Instant>,
    /// Approvals may have restarted since the last pass, so every open card is read.
    reads_cards: bool,
}

impl Follower {
    fn new(state: Arc<ModuleState>) -> Self {
        Self {
            state,
            slots: Arc::new(tokio::sync::Semaphore::new(SENDS_AT_ONCE)),
            running: tokio::task::JoinSet::new(),
            busy: Arc::default(),
            taken: BTreeSet::new(),
            looked_at: None,
            reads_cards: false,
        }
    }

    async fn pass(&mut self) {
        let settled = self.state.runtime.late_calls.take_settled_cards();
        let reads_cards = std::mem::take(&mut self.reads_cards);
        let looks_at_all = self.looked_at.is_none_or(|at| at.elapsed() >= LOOK);
        let state = Arc::clone(&self.state);
        let read = tokio::task::spawn_blocking(move || {
            if looks_at_all {
                tidy(&state)?;
            }
            state
                .runtime
                .engine
                .close_cards_of_ended_requests(&|| false);
            state.store().open_questions()
        })
        .await;
        let questions = match read {
            Ok(Ok(questions)) => questions,
            Ok(Err(error)) => {
                tracing::warn!(target: "storage", %error, "could not read the open questions");
                return;
            }
            Err(_) => return,
        };
        if looks_at_all {
            self.looked_at = Some(tokio::time::Instant::now());
            self.taken.clear();
        }
        let turn = |question: &OpenQuestion| {
            (question.is_answered || question.is_left)
                .then(|| (question.request_id.clone(), question.is_answered))
        };
        let turns: BTreeSet<_> = questions.iter().filter_map(turn).collect();
        self.taken.retain(|taken| turns.contains(taken));
        for question in questions {
            let has_turn = turn(&question).is_some_and(|turn| self.taken.insert(turn));
            let looks = settled
                .get(&question.card_id)
                .copied()
                .or(reads_cards.then_some(0));
            let card_id = question.card_id.clone();
            if !(looks_at_all || has_turn || looks.is_some()) || self.start(question, looks) {
                continue;
            }
            if let Some(looks) = looks {
                // The look that still runs may have read the card before the answer came. Its
                // end starts the next pass.
                self.state.runtime.late_calls.note_settled(&card_id, looks);
            }
        }
    }

    /// Follow one question in a task of its own. Answers false when one does already. `looks` is
    /// the number of looks that a settled card has had.
    fn start(&mut self, question: OpenQuestion, looks: Option<usize>) -> bool {
        let request_id = question.request_id.clone();
        let card_id = question.card_id.clone();
        let is_new = self
            .busy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(request_id.clone());
        if !is_new {
            return false;
        }
        let (state, slots, busy) = (
            Arc::clone(&self.state),
            Arc::clone(&self.slots),
            Arc::clone(&self.busy),
        );
        self.running.spawn(async move {
            let slot = slots.acquire_owned().await;
            let worker = Arc::clone(&state);
            let moved = tokio::task::spawn_blocking(move || follow(&worker, &question)).await;
            drop(slot);
            if moved.is_err() {
                tracing::error!(
                    target: "consent",
                    %request_id,
                    "following a held call failed; its outcome is unknown"
                );
                let (store, id) = (state.store().clone(), request_id.clone());
                let _ =
                    tokio::task::spawn_blocking(move || store.settle_lost_calls(Some(&id))).await;
            }
            busy.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&request_id);
            if moved.unwrap_or(false) {
                state.runtime.late_calls.wake();
            } else if let Some((looks, wait)) =
                looks.and_then(|looks| Some((looks, LOOK_AGAIN.get(looks)?)))
            {
                tokio::time::sleep(*wait).await;
                let late_calls = &state.runtime.late_calls;
                late_calls.note_settled(&card_id, looks + 1);
                late_calls.wake();
            }
        });
        true
    }
}

/// Follow the open questions until the module stops. What an earlier start left behind is
/// settled before this returns, so no request can come in between.
pub(crate) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    if let Err(error) = blocking_section(|| state.store().recover_held_calls()) {
        tracing::error!(target: "storage", %error, "could not settle the calls of the last start");
    }
    tokio::spawn(async move {
        let mut follower = Follower::new(Arc::clone(&state));
        loop {
            follower.pass().await;
            announce(&state).await;
            tokio::select! {
                _ = stop.recv() => return,
                () = state.runtime.late_calls.wake.notified() => {}
                () = state.runtime.late_calls.modules_changed.notified() => {
                    follower.reads_cards = true;
                }
                Some(_) = follower.running.join_next(), if !follower.running.is_empty() => {}
                () = tokio::time::sleep(LOOK) => {}
            }
        }
    })
}

/// One pass to its end, for tests that move the person and the clock by hand.
#[cfg(test)]
pub(crate) async fn pass_for_test(state: &Arc<ModuleState>) {
    let mut follower = Follower::new(Arc::clone(state));
    follower.pass().await;
    while follower.running.join_next().await.is_some() {}
}
