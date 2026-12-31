//! Cards that Plexus reaches after the session that filed them has ended.
//!
//! A card belongs to the session on whose route it was filed, and the daemon opens no route for
//! a session that is over. Newer Approvals lets a module reach all its cards on its own route.

use super::*;
use crate::storage::open_questions::CardPlace;

/// What Approvals declares once a module can read, detach and withdraw its cards without the
/// session that filed them.
const OWN_CARDS_CAPABILITY: &str = "consent-own-cards/v1";
/// What Approvals declares once the same question from another session of the Fonso, in the same
/// project, gets the open card of a program that has ended.
const TAKE_OVER_CAPABILITY: &str = "consent-take-over/v1";
/// What Approvals declares once it can say on a card that the person stopped the program that asked. An older
/// one refuses a withdrawal that names this reason, and the card stays open.
const PERSON_STOPPED_CAPABILITY: &str = "withdraw-person-stopped/v1";

/// Whether Approvals doesn't know the card any more. It says "not owner" for one that it has
/// forgotten altogether, for example after it went back to an older database.
pub(crate) fn is_forgotten(error: &ElicitationCallError) -> bool {
    matches!(error, ElicitationCallError::Refused { code, .. }
        if matches!(code.as_str(), "elicitation_not_found" | "elicitation_not_owner"))
}

/// Whether Approvals itself refused. The daemon refuses a route with codes of its own, and then
/// Approvals hasn't heard anything.
fn is_answered(error: &ElicitationCallError) -> bool {
    matches!(error, ElicitationCallError::Refused { code, .. } if code.starts_with("elicitation_"))
}

impl ApprovalsNow<'_> {
    pub(crate) fn reaches_own_cards(&self) -> bool {
        self.provides(OWN_CARDS_CAPABILITY)
    }
}

impl ConsentCards {
    /// Whether the open card of an ended program goes over to another session of its Fonso.
    pub(crate) fn hands_over(&self) -> bool {
        self.approvals_now().provides(TAKE_OVER_CAPABILITY)
    }

    /// Make one call about a card, from whatever session it was filed.
    pub(crate) fn reach(
        &self,
        place: &CardPlace,
        operation: &str,
    ) -> Result<Value, ElicitationCallError> {
        self.reach_with(place, operation, json!({"elicitation_id": place.id}))
    }

    /// Tell Approvals that no call waits for a card any more. `session_ended` says that its
    /// program is over, and only then the card can go over to the next one. A chat that goes on
    /// hears of the answer itself, so its card must stay its own.
    pub(crate) fn detach(
        &self,
        place: &CardPlace,
        session_ended: bool,
    ) -> Result<Value, ElicitationCallError> {
        let mut params = json!({"elicitation_id": place.id});
        // An older Approvals refuses a member that it doesn't know.
        if session_ended && self.hands_over() {
            params["session_ended"] = json!(true);
        }
        self.reach_with(place, CONSENT_DETACH, params)
    }

    fn reach_with(
        &self,
        place: &CardPlace,
        operation: &str,
        params: Value,
    ) -> Result<Value, ElicitationCallError> {
        if self.approvals_now().reaches_own_cards() {
            self.route
                .call_unscoped(operation, params, CONTROL_RPC_TIMEOUT)
        } else {
            self.route
                .call_scoped(&place.scope, operation, params, CONTROL_RPC_TIMEOUT)
        }
    }

    /// Take an open card back. Answers false when Approvals has to be asked again later.
    pub(crate) fn withdraw(&self, place: &CardPlace, person_stopped: bool) -> bool {
        if person_stopped && self.approvals_now().provides(PERSON_STOPPED_CAPABILITY) {
            let params = json!({"elicitation_id": place.id,
                "reason": crate::withdraw::PERSON_STOPPED});
            // It can have been exchanged for an older one just now, so the plain form follows.
            if self.reach_with(place, CONSENT_WITHDRAW, params).is_ok() {
                return true;
            }
        }
        match self.reach(place, CONSENT_WITHDRAW) {
            Ok(_) => true,
            Err(error) => self.is_closed_after(place, &error),
        }
    }

    fn is_closed_after(&self, place: &CardPlace, error: &ElicitationCallError) -> bool {
        tracing::warn!(
            target: "consent",
            card_id = %place.id,
            error = %error.code(),
            "could not withdraw consent card"
        );
        is_answered(error)
    }

    /// Take a card back so that another can take its place. `None` when it isn't closed.
    /// `Some(true)` says that the person had answered it before.
    pub(crate) fn withdraw_for_another(&self, place: &CardPlace) -> Option<bool> {
        match self.reach(place, CONSENT_WITHDRAW) {
            Ok(record) => Some(record["state"] == "answered"),
            Err(error) => self.is_closed_after(place, &error).then_some(false),
        }
    }

    /// Say on a card what became of the approved call. The session's route is the first choice,
    /// because every version of Approvals takes the report there.
    pub(crate) fn report_execution(
        &self,
        scope: &CallScope,
        id: &str,
        execution: &str,
    ) -> Result<(), ElicitationCallError> {
        let params = json!({"elicitation_id": id, "execution": execution});
        let reported = self.route.call_scoped(
            scope,
            CONSENT_REPORT_EXECUTION,
            params.clone(),
            CONTROL_RPC_TIMEOUT,
        );
        match reported {
            Err(ElicitationCallError::Refused { .. })
                if self.approvals_now().reaches_own_cards() =>
            {
                self.route
                    .call_unscoped(CONSENT_REPORT_EXECUTION, params, CONTROL_RPC_TIMEOUT)
            }
            reported => reported,
        }
        .map(|_| ())
    }
}

/// When the person answered, as Approvals wrote it down, or `now` when it doesn't say.
pub(crate) fn answered_at(record: &Value, now: i64) -> i64 {
    record["answered_at_ms"].as_i64().unwrap_or(now).min(now)
}

/// A lost reply can represent a send just as much as a confirmed execution.
pub(crate) fn execution_used(record: &Value) -> bool {
    matches!(
        record["execution"].as_str(),
        Some(EXECUTED | OUTCOME_UNKNOWN)
    )
}
