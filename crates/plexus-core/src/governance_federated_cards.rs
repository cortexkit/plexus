use super::*;
use crate::federated::card::{choice_options, Context, PreparedCard, Record};
use crate::storage::federated_store::commit::Answer;
use crate::storage::target_rules::{Declaration, ALWAYS_EXACT, ALWAYS_SCOPE};
use crate::targets::Target;
use serde_json::json;

impl<C: CredentialSource + ?Sized, T: Transport + ?Sized> GovernanceEngine<C, T> {
    pub(super) fn federated_live(
        &self,
        caller: &crate::federated::FederatedCaller,
    ) -> Result<(), Denial> {
        crate::storage::federated_store::commit::check_liveness(
            self.scope_reader.as_deref(),
            caller,
        )
    }

    pub(super) fn collect_federated_invoke<'a>(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        declaration: &Declaration,
        uncovered: impl Iterator<Item = &'a Target>,
        held_request_id: &mut Option<String>,
    ) -> Result<(Record, Answer), Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: request.action.clone(),
        };
        let caller = request.federated_caller.as_ref().ok_or_else(unavailable)?;
        if !request.federated_held_reply || matches!(caller.claim.claim_kind, "flow" | "run") {
            return Err(unavailable());
        }
        let scope = request.scope.as_ref().ok_or_else(unavailable)?;
        let prepared = PreparedCard::invoke(
            &self.store,
            &Context {
                caller,
                filed_scope: scope,
                expires_in_ms: APPROVAL_TTL_MS,
                per_call_only: request.federated_row_id.is_some(),
            },
            connection,
            action,
            &request.args,
            declaration.targets.is_some(),
        )
        .map_err(|_| unavailable())?
        .with_invoke_offer(
            declaration,
            uncovered,
            action.tool_label.as_deref() != Some("destructive"),
        );
        let action_label = action_label(action, &action.name);
        self.collect_federated_card(
            request,
            prepared,
            &self.service_label(&connection.app_key),
            action_label.as_ref(),
            Some(held_request_id),
        )
    }

    pub(super) fn collect_federated_card(
        &self,
        request: &AuthorizationRequest,
        prepared: PreparedCard,
        service: &str,
        action: &str,
        held_request_id: Option<&mut Option<String>>,
    ) -> Result<(Record, Answer), Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: action.into(),
        };
        let scope = request.scope.as_ref().ok_or_else(unavailable)?;
        let deadline = request.federated_deadline.ok_or_else(unavailable)?;
        let client = self.consent_cards.as_ref().ok_or_else(unavailable)?;
        let mut record = self
            .store
            .ensure_federated_card(&prepared.record)
            .map_err(|_| unavailable())?;
        if let Some(held_request_id) = held_request_id {
            *held_request_id = Some(record.id.clone());
        }
        if record.card_ref.is_none() {
            let mut body = prepared.body;
            body["requester_ref"] = json!(record.id);
            let mut options = choice_options(record.standing_choices_offered);
            if !record.offered_always_allow() {
                options.retain(|option| option["id"] != "allow_always");
            }
            if let Some(offer) = record
                .rule_offer
                .as_ref()
                .filter(|_| record.standing_choices_offered)
            {
                let caller = request.federated_caller.as_ref().ok_or_else(unavailable)?;
                options.extend(crate::consent_card::standing_rule_options(
                    offer,
                    &caller.attributes.peer_name,
                    action,
                ));
            }
            body["options"] = Value::Array(options);
            // Identical concurrent arrivals file the same requester correlation;
            // The consent service's pending-card dedup keeps filing idempotent.
            let id = client
                .file_federated(
                    scope,
                    body,
                    self.safety_settings.choices().require_card_presence,
                )
                .map_err(|_| unavailable())?;
            self.store
                .attach_federated_card(&record.id, &id)
                .map_err(|_| unavailable())?;
            record.card_ref = Some(id);
        }
        let id = record.card_ref.as_deref().ok_or_else(unavailable)?;
        let mut reply = client.get(scope, id).map_err(|_| unavailable())?;
        if reply["state"] == "pending" {
            reply = self
                .wait_for_consent(client, scope, id, deadline)
                .map_err(|_| unavailable())?;
        }
        if reply["elicitation_id"] != id
            || reply["kind"] != "consent"
            || reply["args_digest"] != record.binding.args_digest
            || reply["requester_ref"] != record.id
        {
            return Err(unavailable());
        }
        let answer = match (
            reply["state"].as_str(),
            reply["answered_choice_id"].as_str(),
        ) {
            (Some("pending"), _) => {
                return Err(Denial::AccessPending {
                    elicitation_id: id.into(),
                    service: service.into(),
                    action: action.into(),
                })
            }
            (Some("answered"), Some("allow_once")) => Answer::AllowOnce,
            (Some("answered"), Some("deny_once")) => Answer::DenyOnce,
            (Some("answered"), Some("allow_always")) if record.offered_always_allow() => {
                Answer::AllowAlways
            }
            (Some("answered"), Some("deny_always")) if record.standing_choices_offered => {
                Answer::DenyAlways
            }
            (Some("answered"), Some(ALWAYS_EXACT))
                if record.offered_target_choice(ALWAYS_EXACT) =>
            {
                Answer::AlwaysExact
            }
            (Some("answered"), Some(ALWAYS_SCOPE))
                if record.offered_target_choice(ALWAYS_SCOPE) =>
            {
                Answer::AlwaysScope
            }
            (Some("expired"), _) => Answer::Expired,
            (Some("withdrawn"), _) => Answer::Withdrawn,
            _ => return Err(unavailable()),
        };
        if reply["state"] == "answered" && reply["answered_choice_id"] != answer.choice_id() {
            return Err(unavailable());
        }
        Ok((record, answer))
    }
}
