use super::*;
use crate::consent_card::CardPreview;
use crate::federated::card::{choice_options, Context, LastingGrants, PreparedCard, Record};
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_federated_invoke<'a>(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        declaration: &Declaration,
        asks_first: bool,
        uncovered: impl Iterator<Item = &'a Target>,
        held_request_id: &mut Option<String>,
        email: Option<&(crate::email::Account, CardPreview)>,
    ) -> Result<(Record, Answer), Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: request.action.clone(),
        };
        let caller = request.federated_caller.as_ref().ok_or_else(unavailable)?;
        if !request.federated_held_reply || matches!(caller.claim.claim_kind, "flow" | "run") {
            return Err(unavailable());
        }
        let scope = request.scope.as_ref().ok_or_else(unavailable)?;
        let cards = self.consent_cards.as_ref().ok_or_else(unavailable)?;
        // A mail send brings its own preview, which shows the mail.
        let (label, preview) = match email {
            Some((_, preview)) => (None, preview.clone()),
            None => {
                let label = self
                    .preview_label(&connection.app_key, action)
                    .map_err(|_| unavailable())?;
                let preview = self
                    .call_preview(&connection.app_key, &action.name, &request.args, &label)
                    .map_err(|_| unavailable())?;
                (Some(label), preview)
            }
        };
        let mut prepared = PreparedCard::invoke(
            &self.store,
            &Context {
                caller,
                filed_scope: scope,
                expires_in_ms: APPROVAL_TTL_MS,
                per_call_only: email.is_some() || request.federated_row_id.is_some(),
                reads_complete: cards.approvals_now().supports_transient_preview_once(),
            },
            connection,
            action,
            &request.args,
            &preview,
        )
        .map_err(|_| unavailable())?
        .with_invoke_offer(
            declaration,
            uncovered,
            LastingGrants::for_action(action, declaration, asks_first),
        );
        let offer = prepared.record.rule_offer.as_mut().expect("invoke offer");
        offer.preview_label = label;
        offer.paired_temporary = Some(true);
        if let Some((sender, _)) = email {
            offer.email_sender = Some(sender.clone());
            // Once the sender changes, a new preview must not reuse an
            // already-filed card for the old sender and identical arguments.
            prepared.body["dedup_key"] =
                json!(
                    crate::jcs::jcs_sha256(&json!([prepared.body["dedup_key"], sender]))
                        .map_err(|_| unavailable())?
                );
            crate::consent_card::email::apply(&mut prepared.body, &request.args, None);
        }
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
        let deadline = request.federated_deadline.ok_or_else(unavailable)?;
        let mut record = self
            .store
            .ensure_federated_card(&prepared.record)
            .map_err(|_| unavailable())?;
        if let Some(held_request_id) = held_request_id {
            *held_request_id = Some(record.id.clone());
        }
        // An older version made this record for a card with a stored preview, but
        // never filed the card, for example because Approvals was away. The card
        // that is filed now has a temporary one.
        let unfiled = record.card_ref.is_none();
        if let Some(offer) = record
            .rule_offer
            .as_mut()
            .filter(|offer| unfiled && offer.paired_temporary != Some(true))
        {
            offer.paired_temporary = Some(true);
            if !self
                .store
                .update_unfiled_federated_offer(&record.id, offer)
                .map_err(|_| unavailable())?
            {
                return Err(unavailable());
            }
        }
        // A later catalog read can report different capabilities, and the
        // tool's title can change. Settle the card we actually filed, not a
        // different one for the same arguments.
        let preview_digest = match &record.rule_offer {
            // An older version filed this card with a stored preview, which has
            // no digest.
            Some(offer) if offer.paired_temporary == Some(false) => None,
            offer => {
                let mut preview = prepared.preview.clone();
                if let Some(offer) = offer {
                    preview.label = offer.filed_label().into();
                }
                Some(preview.digest().map_err(|_| unavailable())?)
            }
        };
        loop {
            let reply =
                self.file_and_read_federated_card(request, &prepared, &mut record, action)?;
            // Approvals lost this card's temporary preview in a restart. Refile
            // the same call once while its approval window is still open and
            // somebody still waits for it; otherwise the withdrawal below ends
            // the call unsent.
            if preview_digest.is_some()
                && crate::consent_card::withdrawn_for_lost_preview(&reply)
                && self.caller_still_waits(deadline)
                && reply["expires_at_ms"].as_i64().is_some_and(|ends| {
                    !open_questions::is_over(ends, APPROVAL_TTL_MS, self.now_ms())
                })
                && request
                    .federated_caller
                    .as_ref()
                    .is_some_and(|caller| self.federated_live(caller).is_ok())
            {
                let card_ref = record.card_ref.clone().ok_or_else(unavailable)?;
                if self
                    .store
                    .claim_federated_preview_refile(&record.id, &card_ref)
                    .map_err(|_| unavailable())?
                {
                    record.card_ref = None;
                    continue;
                }
            }
            // The record of a search doesn't say how its card was filed. Approvals
            // names the digest of every temporary preview, so a card without one
            // is from an older version, too.
            let expected = preview_digest
                .as_deref()
                .filter(|_| record.rule_offer.is_some() || reply.get("preview_digest").is_some());
            return self.federated_answer(&record, reply, service, action, expected);
        }
    }

    /// File the record's card if it has none yet, then read it, waiting while
    /// it is pending, and check that the reply is this record's card.
    fn file_and_read_federated_card(
        &self,
        request: &AuthorizationRequest,
        prepared: &PreparedCard,
        record: &mut Record,
        action: &str,
    ) -> Result<Value, Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: action.into(),
        };
        let scope = request.scope.as_ref().ok_or_else(unavailable)?;
        let deadline = request.federated_deadline.ok_or_else(unavailable)?;
        let client = self.consent_cards.as_ref().ok_or_else(unavailable)?;
        if record.card_ref.is_none() {
            let email = record
                .rule_offer
                .as_ref()
                .is_some_and(|offer| offer.email_sender.is_some());
            let approvals = client.approvals_now();
            if let Some(missing) = approvals.missing_for_temporary_preview(email) {
                tracing::warn!(
                    target: "consent",
                    record_id = %record.id,
                    missing_capability = %missing,
                    "paired computer's consent card was not filed: Approvals can't show its text without storing it"
                );
                return Err(unavailable());
            }
            let mut body = prepared.body.clone();
            body["requester_ref"] = json!(record.id);
            if let Some(offer) = &record.rule_offer {
                body["transient_preview"]["label"] = json!(offer.filed_label());
            }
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
            if record
                .rule_offer
                .as_ref()
                .is_none_or(|offer| offer.email_sender.is_none())
            {
                body["options"] = Value::Array(options);
            }
            // Identical concurrent arrivals file the same requester correlation;
            // The consent service's pending-card dedup keeps filing idempotent.
            let id = client
                .file_federated(&approvals, scope, body)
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
        Ok(reply)
    }

    fn federated_answer(
        &self,
        record: &Record,
        reply: Value,
        service: &str,
        action: &str,
        preview_digest: Option<&str>,
    ) -> Result<(Record, Answer), Denial> {
        let unavailable = || Denial::ConsentUnavailable {
            action: action.into(),
        };
        let id = record.card_ref.as_deref().ok_or_else(unavailable)?;
        let email = record
            .rule_offer
            .as_ref()
            .is_some_and(|offer| offer.email_sender.is_some());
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
            (Some("answered"), Some(crate::consent_card::OPTION_APPROVE)) if email => {
                Answer::AllowOnce
            }
            (Some("answered"), Some(crate::consent_card::OPTION_DENY)) if email => Answer::DenyOnce,
            (Some("answered"), Some("allow_once")) if !email => Answer::AllowOnce,
            (Some("answered"), Some("deny_once")) if !email => Answer::DenyOnce,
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
        // An approval counts only for the exact preview built from this call's
        // arguments; Approvals records its digest, never the text.
        if let Some(expected) = preview_digest {
            if answer.grants() && !crate::consent_card::preview_digest_matches(&reply, expected) {
                tracing::warn!(
                    target: "consent",
                    card_id = %id,
                    "approved paired-computer card does not record the preview built for the held call; nothing was sent"
                );
                return Err(unavailable());
            }
        }
        Ok((record.clone(), answer))
    }
}
