//! Questions that outlive the call that raised them.
//!
//! A card waits for the person for up to a day, a call only for minutes. So a call that gives up
//! leaves an open question. It belongs to its Fonso, the agent that the daemon's stamp names:
//! whoever makes the same call for this Fonso joins it, and an answer that comes in between is
//! written down for the next call. The call of a code program can be kept instead. Then its
//! result is collected later (`store/held_calls.rs`), and the yes alone is enough to send it.

use super::held_approvals::approving_card;
use super::*;
use crate::consent_card::{
    own_cards::is_forgotten, ApprovalsNow, ElicitationCallError, CONSENT_GET, CONTROL_RPC_TIMEOUT,
};
use crate::scope::ScopeStatus;
use crate::storage::held_calls::{HeldCall, HeldCallKey};
pub(super) use crate::storage::open_questions::{is_over, QUESTION_MS};
use crate::storage::open_questions::{CardCaller, CardPlace, OpenQuestion};
use crate::storage::RequestScope;

/// The refusal of a call whose card was closed because its lasting choice was out of date. It says
/// that the person hasn't decided and that the same call asks again.
pub const CONSENT_OUTDATED: &str = "consent_outdated";
/// How often a call looks at a card on which another session of the same Fonso waits, too.
const LOOK_AT_SHARED_CARD: std::time::Duration = std::time::Duration::from_secs(1);

/// Who gets the outcome of an approved call.
#[derive(Debug, Clone)]
pub(super) enum Caller {
    /// The call that is running now.
    Waits,
    /// A code program that collects it later.
    Program(HeldCallKey),
    /// Nobody, so the yes is only written down.
    Nobody,
}

impl Caller {
    pub(super) fn program(&self) -> Option<&HeldCallKey> {
        match self {
            Self::Program(key) => Some(key),
            Self::Waits | Self::Nobody => None,
        }
    }
}

/// A call of a code program that can be kept.
#[derive(Clone)]
pub(super) struct ProgramCall {
    key: HeldCallKey,
    tool: String,
    scope: RequestScope,
    run_id: String,
}

/// How a held call ended. Its carrier hasn't been told yet.
pub struct SettledCall {
    pub call: HeldCall,
    pub result: Result<DispatchOutcome, Denial>,
}

impl AuthorizationRequest {
    /// Keep this call when it needs the person's answer, instead of waiting inside it. The
    /// caller has to give the reply that says so, and to collect the result later. Without a key
    /// or a run nothing changes.
    ///
    /// [`GovernanceEngine::invoke_held`] then answers [`Denial::AccessPending`] only for a call
    /// that is stored as held.
    pub fn held_for_program(mut self, tool: &str) -> Self {
        self.held_program_tool = Some(tool.to_owned());
        self
    }

    /// The scope as a request stores it.
    fn holding_scope(&self) -> Option<RequestScope> {
        let scope = self.scope.as_ref()?;
        Some(RequestScope {
            owner: scope.owner.clone(),
            scope_ref: scope.scope_ref.clone(),
            scope_epoch: scope.scope_epoch,
            agent_id: scope.agent_id.clone(),
            flow_id: scope.flow_id.clone(),
            delegates: scope.delegates && self.scope_grants_agent,
            owner_authorized: scope.owner_authorized,
        })
    }

    pub(super) fn program_call(&self) -> Option<ProgramCall> {
        Some(ProgramCall {
            tool: self.held_program_tool.clone()?,
            key: HeldCallKey {
                carrier: self.principal.clone(),
                call_key: self.call_key.clone()?,
            },
            scope: self
                .holding_scope()
                .filter(|scope| scope.agent_id.is_some())?,
            run_id: self.plugin_run_id.clone()?,
        })
    }
}

/// The key under which the card of a call is filed. It is the same for the same call of a Fonso
/// in every chat and program, so that Approvals finds the card that is open already. A call
/// without a Fonso has only its own key.
pub(super) fn card_key(
    requester: &str,
    agent: Option<&str>,
    (connection, action): (&str, &str),
    args_hash: &str,
    call_key: Option<&str>,
    request_id: &str,
) -> String {
    let of_the_fonso = agent.and_then(|agent| {
        jcs::jcs_sha256(&json!([requester, agent, connection, action, args_hash])).ok()
    });
    match (of_the_fonso, call_key) {
        (Some(hash), _) => format!("call:{hash}"),
        (None, Some(call_key)) => format!("{requester}:{call_key}"),
        (None, None) => request_id.to_owned(),
    }
}

/// The refusal of a call whose request was ended here, with the change that ended it when the
/// next call would be refused for the same reason.
pub(super) fn ended_here(request: &ActionRequestRecord) -> Denial {
    if request.scope_outcome.as_deref() == Some(crate::mail_limit::LIMITED_NOT_RUN) {
        return Denial::LimitedToAssignedMail;
    }
    if request.is_outdated() {
        return Denial::ConsentRefused {
            code: CONSENT_OUTDATED,
            elicitation_id: request.elicitation_id.clone().unwrap_or_default(),
        };
    }
    Denial::Policy(match request.scope_outcome.as_deref() {
        Some("not_run:target_denied") => PolicyDenial::TargetDenied,
        Some("not_run:blocked") => PolicyDenial::Blocked,
        _ => PolicyDenial::ApprovalWithdrawn,
    })
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    /// How long the card for this call may wait.
    ///
    /// A chat lives on, so its card can be read when the answer comes. The session of a program
    /// or a worker is over soon. Its card waits only if Approvals lets Plexus reach it then;
    /// otherwise a late yes would lead to nothing.
    pub(super) fn question_ms(
        &self,
        approvals: Option<&ApprovalsNow<'_>>,
        call: &AuthorizationRequest,
    ) -> i64 {
        let is_chat = call.plugin_run_id.is_none()
            && call
                .scope
                .as_ref()
                .is_some_and(|scope| scope.kind.as_deref() == Some("head"));
        match approvals {
            Some(approvals) if is_chat || approvals.reaches_own_cards() => QUESTION_MS,
            _ => APPROVAL_TTL_MS,
        }
    }

    pub(super) fn card_of(&self, request: &ActionRequestRecord) -> Option<(CardPlace, CardCaller)> {
        self.store
            .card_place(&request.principal, &request.request_id)
            .ok()
            .flatten()
    }

    fn reload(&self, request: &ActionRequestRecord) -> Result<ActionRequestRecord, Denial> {
        self.store
            .action_request(&request.principal, &request.request_id)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::StoreFailure)
    }

    /// Read the card of a request that a call of the session `scope` has joined.
    pub(super) fn read_card(
        &self,
        cards: &ConsentCards,
        held: &ActionRequestRecord,
        scope: &CallScope,
        id: &str,
    ) -> Result<Value, ElicitationCallError> {
        match self.card_of(held) {
            Some((place, _)) if !place.scope.same_session(scope) => {
                cards.reach(&place, CONSENT_GET)
            }
            _ => cards.get(scope, id),
        }
    }

    /// Whether the card was filed in another session, which an older Approvals needs to show it.
    /// When that session is over, nobody can read the card any more, so a call that can't has to
    /// ask with a card of its own instead of failing until the old one runs out.
    pub(super) fn is_out_of_reach(
        &self,
        cards: &ConsentCards,
        held: &ActionRequestRecord,
        scope: &CallScope,
    ) -> bool {
        self.card_of(held)
            .is_some_and(|(place, _)| !place.scope.same_session(scope))
            && !cards.approvals_now().reaches_own_cards()
    }

    /// Whether this request has a yes that is written down and can still be used.
    pub(super) fn has_recorded_yes(&self, request: &ActionRequestRecord) -> bool {
        RequestStatus::of(&request.status) == RequestStatus::Approved
            && !request.is_over(self.now_ms())
            && request
                .decider
                .as_deref()
                .is_some_and(|decider| decider.starts_with(CONSENT_CARD_DECIDER_PREFIX))
    }

    /// Make this call the holder of an open request that another session of its Fonso raised.
    pub(super) fn take_over(
        &self,
        held: ActionRequestRecord,
        call: &AuthorizationRequest,
    ) -> Result<ActionRequestRecord, Denial> {
        let Some(scope) = call.holding_scope() else {
            return Ok(held);
        };
        let is_ours = held
            .scope
            .as_ref()
            .is_some_and(|held| held.to_call_scope().same_session(&scope.to_call_scope()));
        let is_open = matches!(
            RequestStatus::of(&held.status),
            RequestStatus::Pending | RequestStatus::Approved
        );
        if is_ours || !is_open {
            return Ok(held);
        }
        self.store
            .give_request_to(
                &held.principal,
                &held.request_id,
                &scope,
                call.plugin_run_id.as_deref(),
            )
            .map_err(|_| Denial::StoreFailure)?;
        self.reload(&held)
    }

    /// Go on with a request whose card is still open, for a call that asks the same.
    pub(super) fn join_open_card(
        &self,
        cards: &ConsentCards,
        held: ActionRequestRecord,
        program: Option<ProgramCall>,
        scope: &CallScope,
        deadline: std::time::Instant,
    ) -> Result<DispatchOutcome, Denial> {
        let left = self
            .card_of(&held)
            .filter(|(_, caller)| *caller != CardCaller::Waits);
        let held = match left {
            // Nobody holds the call any more, and Approvals would send the answer to the Fonso
            // as news. Filing the same card again tells it that this call waits.
            Some((place, _)) => self.file_left_card(cards, held, &place, scope)?,
            None => held,
        };
        self.wait_or_keep(cards, held, program, scope, deadline)
    }

    /// File the card of an open question again, for a call of the session `scope`. It stays the
    /// same card in the same session, and when Approvals hands it over from a program that has
    /// ended. Otherwise the old one is closed: two cards for one question must not be open.
    ///
    /// When the person has answered in this moment, nothing is filed, and the answer counts.
    fn file_left_card(
        &self,
        cards: &ConsentCards,
        held: ActionRequestRecord,
        place: &CardPlace,
        scope: &CallScope,
    ) -> Result<ActionRequestRecord, Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: held.action.clone(),
        };
        let is_other_session = !place.scope.same_session(scope);
        let mut hands_over = false;
        if is_other_session {
            if cards.hands_over() && self.filed_by_ended_program(&held, place) {
                // It may have been detached before anybody knew that the program was over.
                match cards.detach(place, true) {
                    Ok(record) if record["state"] == "pending" => hands_over = true,
                    Ok(record) if record["state"] == "answered" => return Ok(held),
                    _ => {}
                }
            }
            if !hands_over {
                match cards.withdraw_for_another(place) {
                    Some(true) => return Ok(held),
                    Some(false) => {}
                    None => return Err(unavailable()),
                }
            }
        }
        self.file_card_again(&held, scope)?;
        let current = self.reload(&held)?;
        let is_same_card = current.elicitation_id.as_ref() == Some(&place.id);
        if is_other_session && !hands_over && is_same_card {
            // The old card is closed, and there is no new one.
            return Err(unavailable());
        }
        if hands_over && !is_same_card {
            // Another project, or other content: Approvals filed a card of its own.
            cards.withdraw(place, false);
        }
        Ok(current)
    }

    /// Whether a card was filed by a code program that is over now.
    fn filed_by_ended_program(&self, request: &ActionRequestRecord, place: &CardPlace) -> bool {
        self.store
            .is_card_of_program(&request.principal, &request.request_id)
            .unwrap_or(false)
            && self
                .scope_reader
                .as_ref()
                .and_then(|reader| {
                    reader
                        .describe(&place.scope.owner, &place.scope.scope_ref)
                        .ok()
                })
                .is_some_and(|scope| match scope.status {
                    ScopeStatus::Ended => true,
                    ScopeStatus::NotLive => scope.owner_synced,
                    ScopeStatus::Live => scope
                        .live
                        .is_some_and(|live| live.scope_epoch != place.scope.scope_epoch),
                })
    }

    fn file_card_again(&self, held: &ActionRequestRecord, scope: &CallScope) -> Result<(), Denial> {
        let connection = self
            .store
            .connection(&held.principal, &held.connection_id)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Connection(ConnectionDenial::NotFound))?;
        let action = self
            .store
            .catalog_action(&held.principal, &held.connection_id, &held.action)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Catalog(CatalogDenial::NotFound))?;
        self.file_consent_card(&connection, &action, Some(scope), &held.request_id)
    }

    /// Keep the call of a program, or wait inside any other call until `deadline`.
    pub(super) fn wait_or_keep(
        &self,
        cards: &ConsentCards,
        held: ActionRequestRecord,
        program: Option<ProgramCall>,
        scope: &CallScope,
        deadline: std::time::Instant,
    ) -> Result<DispatchOutcome, Denial> {
        if let Some(program) = program {
            return Err(self.keep_program_call(held, program));
        }
        let id = held.elicitation_id.clone().ok_or(Denial::StoreFailure)?;
        let shared = self
            .card_of(&held)
            .map(|(place, _)| place)
            .filter(|place| !place.scope.same_session(scope));
        let is_shared = shared.is_some();
        let record = match shared {
            Some(place) => self.look_at_shared_card(cards, &held, &place, deadline),
            None => self.wait_on_card(cards, &held, scope, &id, deadline),
        }?;
        if is_shared && record["state"] == "pending" {
            // The other program still holds the card, so nothing is left behind.
            return Err(self.pending_denial(&held, &id));
        }
        self.finish_consent_until(held, scope, record, deadline)
    }

    /// Wait inside this call. Whatever ends the wait without an answer leaves an open question.
    pub(super) fn wait_on_card(
        &self,
        cards: &ConsentCards,
        request: &ActionRequestRecord,
        scope: &CallScope,
        id: &str,
        deadline: std::time::Instant,
    ) -> Result<Value, Denial> {
        self.wait_for_consent(cards, scope, id, deadline)
            .map_err(|error| {
                self.leave_question(request);
                self.consent_route_denial(&request.action, &error)
            })
    }

    /// Only the session that filed a card can wait for it at Approvals. A call that shares it
    /// with another program of its Fonso reads it from time to time.
    fn look_at_shared_card(
        &self,
        cards: &ConsentCards,
        held: &ActionRequestRecord,
        place: &CardPlace,
        deadline: std::time::Instant,
    ) -> Result<Value, Denial> {
        let look = || -> Result<Value, ElicitationCallError> {
            loop {
                let record = cards.reach(place, CONSENT_GET)?;
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if record["state"] != "pending" || left <= CONTROL_RPC_TIMEOUT {
                    return Ok(record);
                }
                std::thread::sleep(LOOK_AT_SHARED_CARD.min(left));
            }
        };
        self.park_for_consent(look)
            .map_err(|error| self.consent_route_denial(&held.action, &error))
    }

    /// The code for a call whose card was closed without an answer.
    pub(super) fn withdrawal_code(&self, request: &ActionRequestRecord) -> &'static str {
        match self.reload(request) {
            Ok(current) if current.is_outdated() => CONSENT_OUTDATED,
            Ok(current)
                if current.scope_outcome.as_deref() == Some(crate::mail_limit::LIMITED_NOT_RUN) =>
            {
                crate::mail_limit::LIMITED_CODE
            }
            _ => "consent_withdrawn",
        }
    }

    pub(super) fn leave_question(&self, request: &ActionRequestRecord) {
        if let Err(error) = self
            .store
            .leave_question(&request.principal, &request.request_id)
        {
            tracing::warn!(
                target: "consent",
                request_id = %request.request_id,
                %error,
                "could not note that no call waits for a card any more"
            );
        }
    }

    /// The answer of a call that ends before the person's. A call inside this process has told
    /// Approvals so before it came here.
    pub(super) fn pending_denial(&self, request: &ActionRequestRecord, id: &str) -> Denial {
        let service = self
            .store
            .connection(&request.principal, &request.connection_id)
            .ok()
            .flatten()
            .map(|conn| self.service_label(&conn.app_key))
            .unwrap_or_else(|| request.connection_id.clone());
        let action = self
            .store
            .catalog_action(&request.principal, &request.connection_id, &request.action)
            .ok()
            .flatten()
            .and_then(|action| {
                crate::text::short_title(action.title.as_deref()).map(str::to_string)
            })
            .unwrap_or_else(|| request.action.clone());
        Denial::AccessPending {
            elicitation_id: id.to_string(),
            service,
            action,
        }
    }

    /// Store that a program waits for this request. If the request has ended meanwhile, the call
    /// hears that at once instead.
    fn keep_program_call(&self, held: ActionRequestRecord, program: ProgramCall) -> Denial {
        let call = HeldCall {
            key: program.key,
            principal: held.principal.clone(),
            request_id: held.request_id.clone(),
            tool: program.tool,
            scope: program.scope,
            run_id: program.run_id,
        };
        let id = held.elicitation_id.clone().unwrap_or_default();
        match self.store.hold_program_call(&call, self.now_ms()) {
            Ok(true) => return self.pending_denial(&held, &id),
            Ok(false) => {}
            Err(_) => return Denial::StoreFailure,
        }
        let current = match self.reload(&held) {
            Ok(current) => current,
            Err(denial) => return denial,
        };
        match RequestStatus::of(&current.status) {
            RequestStatus::Denied => Denial::ConsentRefused {
                code: "consent_denied",
                elicitation_id: id,
            },
            RequestStatus::Consumed => Denial::Policy(PolicyDenial::ApprovalConsumed),
            RequestStatus::Expired => Denial::Policy(PolicyDenial::ApprovalExpired),
            RequestStatus::Pending | RequestStatus::Approved if current.is_over(self.now_ms()) => {
                Denial::Policy(PolicyDenial::ApprovalExpired)
            }
            _ => ended_here(&current),
        }
    }

    /// Send a call whose yes was written down before.
    pub(super) fn send_recorded_yes(
        &self,
        request: ActionRequestRecord,
    ) -> Result<DispatchOutcome, Denial> {
        self.check_recorded_card(&request)?;
        let card = approving_card(&request);
        let (principal, request_id) = (request.principal.clone(), request.request_id.clone());
        let decider = request
            .decider
            .clone()
            .unwrap_or_else(|| request.principal.clone());
        let dispatched = self.dispatch_approved(request, &decider);
        if let (true, Some((scope, id))) = (dispatched.ended, card) {
            let execution = dispatched
                .result
                .as_ref()
                .map(execution_from_dispatch)
                .unwrap_or(APPROVED_NOT_EXECUTED);
            self.report_to_card(&scope, &id, execution);
        }
        if let Err(denial) = &dispatched.result {
            if !denial.clears_by_waiting() {
                self.store
                    .refuse_scoped_approval(&principal, &request_id, denial.reason_code())
                    .map_err(|_| Denial::StoreFailure)?;
            }
        }
        dispatched.result
    }

    /// Look at one open question: tell Approvals that nobody waits any more, act on an answer,
    /// and let go of programs that are over. Returns the held calls that have ended with it.
    ///
    /// Nothing is sent for a question that no program waits for. Its yes is written down, and
    /// the Fonso's next call uses it.
    pub fn follow_question(&self, question: &OpenQuestion) -> Vec<SettledCall> {
        let Some(cards) = self.consent_cards.as_deref() else {
            return Vec::new();
        };
        let Ok(Some(request)) = self
            .store
            .action_request(&question.principal, &question.request_id)
        else {
            return Vec::new();
        };
        let mut waiting = self.programs_still_running(&request).into_iter();
        let newest = waiting.next();
        let others: Vec<_> = waiting.collect();
        match (RequestStatus::of(&request.status), newest) {
            (RequestStatus::Consumed, newest) => newest
                .into_iter()
                .chain(others)
                .map(|call| SettledCall {
                    call,
                    result: Err(Denial::Policy(PolicyDenial::ApprovalConsumed)),
                })
                .collect(),
            (RequestStatus::Approved, Some(call)) if !request.is_over(self.now_ms()) => self
                .settle_for(call, others, |engine, request| {
                    engine.send_recorded_yes(request)
                }),
            (RequestStatus::Pending, newest) => {
                self.follow_open_card(cards, request, newest, others)
            }
            _ => Vec::new(),
        }
    }

    fn follow_open_card(
        &self,
        cards: &ConsentCards,
        request: ActionRequestRecord,
        newest: Option<HeldCall>,
        others: Vec<HeldCall>,
    ) -> Vec<SettledCall> {
        let Some((place, caller)) = self.card_of(&request) else {
            return Vec::new();
        };
        let read = match (&newest, caller) {
            // A call in this process waits at Approvals itself and acts on the answer.
            (None, CardCaller::Waits) => return Vec::new(),
            (None, CardCaller::Gone) => {
                let is_over = self.filed_by_ended_program(&request, &place);
                cards.detach(&place, is_over).inspect(|record| {
                    if record["state"] == "pending" {
                        self.note_detached(&request);
                    }
                })
            }
            (Some(_), _) | (None, CardCaller::Detached) => cards.reach(&place, CONSENT_GET),
        };
        let record = match read {
            Ok(record) => record,
            Err(error) if is_forgotten(&error) => {
                self.replace_forgotten_card(&request, newest);
                return Vec::new();
            }
            Err(error) => {
                tracing::debug!(
                    target: "consent",
                    card_id = %place.id,
                    error = %error.code(),
                    "could not read an open card; trying again later"
                );
                return Vec::new();
            }
        };
        if record["state"] == "pending" {
            return Vec::new();
        }
        let deadline = std::time::Instant::now() + CONTROL_RPC_TIMEOUT;
        match newest {
            Some(call) => self.settle_for(call, others, |engine, request| {
                let scope = request
                    .scope
                    .as_ref()
                    .ok_or(Denial::StoreFailure)?
                    .to_call_scope();
                engine.finish_consent_until(request, &scope, record, deadline)
            }),
            None => {
                let mut engine = self.clone();
                engine.caller = Caller::Nobody;
                // The answer is in the store now, and nobody waits for more.
                let _ = engine.finish_consent_until(request, &place.scope, record, deadline);
                Vec::new()
            }
        }
    }

    pub(super) fn note_detached(&self, request: &ActionRequestRecord) {
        if let Err(error) = self
            .store
            .card_detached(&request.principal, &request.request_id)
        {
            tracing::warn!(
                target: "consent",
                request_id = %request.request_id,
                %error,
                "could not note that no call waits for a card any more"
            );
        }
    }

    /// Approvals doesn't know this card any more, so nobody can answer it. A program that still
    /// waits gets a new one. An open question ends, and the Fonso can ask again.
    fn replace_forgotten_card(&self, request: &ActionRequestRecord, newest: Option<HeldCall>) {
        let Some(call) = newest else {
            let settled = self.store.settle_consent_request(
                &request.principal,
                &request.request_id,
                "withdrawn",
                &request.requester,
            );
            if settled.is_ok() {
                self.audit_approval_resolution(request, &request.requester, "consent_withdrawn");
            }
            return;
        };
        let given = self.store.give_request_to(
            &call.principal,
            &call.request_id,
            &call.scope,
            Some(&call.run_id),
        );
        if matches!(given, Ok(true)) {
            if let Err(denial) = self.file_card_again(request, &call.scope.to_call_scope()) {
                tracing::warn!(
                    target: "consent",
                    request_id = %request.request_id,
                    reason = %denial.reason_code(),
                    "could not file a forgotten card again; trying again later"
                );
            }
        }
    }

    /// The programs that wait for this request and still run, the newest first. The daemon's
    /// word that a run is over ends its call here, as if its carrier had taken it back.
    fn programs_still_running(&self, request: &ActionRequestRecord) -> Vec<HeldCall> {
        let waiting = self
            .store
            .waiting_program_calls(&request.principal, &request.request_id)
            .unwrap_or_default();
        waiting
            .into_iter()
            .filter(|call| {
                if !self.program_is_over(call, request.expires_at) {
                    return true;
                }
                if let Err(error) = self.store.end_call_of_ended_program(call) {
                    tracing::warn!(
                        target: "consent",
                        call_key = %call.key.call_key,
                        %error,
                        "could not end a held call whose program is over"
                    );
                }
                false
            })
            .collect()
    }

    fn program_is_over(&self, call: &HeldCall, expires_at: i64) -> bool {
        let bound = ApprovalScope {
            request_id: call.request_id.clone(),
            owner: call.scope.owner.clone(),
            scope_ref: call.scope.scope_ref.clone(),
            scope_epoch: call.scope.scope_epoch,
            agent_id: call.scope.agent_id.clone(),
            acted_as_agent: false,
            plugin_run_id: Some(call.run_id.clone()),
            expires_at,
        };
        matches!(
            self.read_approval_scope(&bound).0,
            ApprovalScopeVerdict::Refuse(_)
        )
    }

    /// Act on a yes for the program `call`. Of several that wait for one question, only this one
    /// gets it: a yes is good for one send.
    fn settle_for(
        &self,
        call: HeldCall,
        others: Vec<HeldCall>,
        act: impl FnOnce(&Self, ActionRequestRecord) -> Result<DispatchOutcome, Denial>,
    ) -> Vec<SettledCall> {
        let given = self.store.give_request_to(
            &call.principal,
            &call.request_id,
            &call.scope,
            Some(&call.run_id),
        );
        if !matches!(given, Ok(true)) {
            return Vec::new();
        }
        let read = || self.store.action_request(&call.principal, &call.request_id);
        let Ok(Some(request)) = read() else {
            return Vec::new();
        };
        let mut engine = self.clone();
        engine.caller = Caller::Program(call.key.clone());
        let result = act(&engine, request);
        // Everything but a used approval either ended the calls in the store already, or leaves
        // them waiting for the next look.
        let is_used = matches!(read(), Ok(Some(request))
            if RequestStatus::of(&request.status) == RequestStatus::Consumed);
        if !is_used {
            return Vec::new();
        }
        let for_others = match &result {
            Err(denial) => denial.clone(),
            Ok(_) => Denial::Policy(PolicyDenial::ApprovalConsumed),
        };
        let mut settled = vec![SettledCall { call, result }];
        settled.extend(others.into_iter().map(|call| SettledCall {
            call,
            result: Err(for_others.clone()),
        }));
        settled
    }

    /// Close the cards of requests that have ended here, whether a change took their reason away
    /// or their yes ran out. Closing one also wakes the call that waits for it. Stops when
    /// Approvals can't be reached, and goes on with the next pass.
    pub(super) fn close_cards_left_open(&self, budget_expired: &impl Fn() -> bool) {
        let Some(cards) = self.consent_cards.as_deref() else {
            return;
        };
        while !budget_expired() {
            let card = match self.store.next_card_to_close(self.now_ms()) {
                Ok(Some(card)) => card,
                Ok(None) => return,
                Err(error) => {
                    tracing::warn!(target: "consent", %error, "could not read the cards to close");
                    return;
                }
            };
            let id = &card.place.id;
            let is_closed = if card.approved {
                self.report_to_card(&card.place.scope, id, APPROVED_NOT_EXECUTED)
            } else {
                cards.withdraw(&card.place, card.person_stopped)
            };
            let noted = if is_closed {
                self.store.card_closed(id)
            } else {
                self.store.card_not_closed(id, self.now_ms())
            };
            if noted.is_err() || !is_closed {
                return;
            }
        }
    }
}
