//! Held approval execution, consent-card filing and waits, and consent resolution.

use super::dispatch::DecisionRuleAudit;
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use crate::consent_card::{
    own_cards::{answered_at, execution_used},
    preview, preview_digest_matches, withdrawn_for_lost_preview, ApprovalsNow, CardPreview,
};
use crate::email::Account;
use crate::manifest::TargetKind;
use crate::storage::fleet_guard::{FleetMoment, SignedChoice};
use crate::storage::target_rules::{LocalRuleHolder, OfferedRule, TargetRuleMatches, ALWAYS_EXACT};
use crate::targets::Target;

/// What the person signed with their answer. No entry means that they chose for this computer
/// only. One that can't be decoded stays in as nothing that anybody offered.
fn grant_containers(record: &Value) -> Vec<Vec<u8>> {
    let containers = record["grant_containers"].as_array();
    containers
        .into_iter()
        .flatten()
        .map(|entry| {
            entry["container_b64url"]
                .as_str()
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .unwrap_or_default()
        })
        .collect()
}

/// How sending an approved request went.
pub(super) struct ApprovedDispatch {
    pub(super) result: Result<DispatchOutcome, Denial>,
    /// Whether the call has ended with this attempt. It hasn't while the
    /// approval can still be used, by the scheduler's retry or by a repeat of
    /// the call, or when another attempt has taken it. Then this attempt's
    /// result says nothing about whether the call runs, and the person's card
    /// must not say so either. An approval that nobody uses is reported when it
    /// runs out (`prune_ceremony_history`).
    pub(super) ended: bool,
}

/// The card on which the person approved this request, and the scope that it
/// was filed under. None when an operator approved it, or nobody has yet.
pub(super) fn approving_card(request: &ActionRequestRecord) -> Option<(CallScope, String)> {
    let id = request.elicitation_id.as_ref()?;
    let decider = request.decider.as_deref()?;
    if decider.strip_prefix(CONSENT_CARD_DECIDER_PREFIX) != Some(id.as_str()) {
        return None;
    }
    Some((request.scope.as_ref()?.to_call_scope(), id.clone()))
}

/// What the scheduler still has to know of an approval after its retry took
/// the request itself.
pub(super) struct RetriedApproval {
    principal: String,
    request_id: String,
    card: Option<(CallScope, String)>,
}

fn matches_card(request: &ActionRequestRecord, id: &str, record: &Value) -> bool {
    record["elicitation_id"] == id
        && record["kind"] == "consent"
        && record["args_digest"] == request.args_hash
}

impl RetriedApproval {
    pub(super) fn of(request: &ActionRequestRecord) -> Self {
        Self {
            principal: request.principal.clone(),
            request_id: request.request_id.clone(),
            card: approving_card(request),
        }
    }
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    pub(super) fn wait_for_consent(
        &self,
        cards: &ConsentCards,
        scope: &CallScope,
        id: &str,
        deadline: std::time::Instant,
    ) -> Result<Value, crate::consent_card::ElicitationCallError> {
        self.park_for_consent(|| cards.wait_until(scope, id, deadline))
    }

    pub(crate) fn park_for_consent<R>(&self, wait: impl FnOnce() -> R) -> R {
        struct Restore<'a>(Option<&'a dyn ConsentWaitHook>);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                if let Some(hook) = self.0 {
                    hook.after_wait();
                }
            }
        }
        let hook = self.consent_wait_hook.as_deref();
        if let Some(hook) = hook {
            hook.before_wait();
        }
        let _restore = Restore(hook);
        wait()
    }

    /// A yes in SQLite may predate an execution still recorded on the card.
    /// Read the card before dispatching an approval recorded in an earlier call.
    pub(super) fn check_recorded_card(&self, request: &ActionRequestRecord) -> Result<(), Denial> {
        let Some((scope, id)) = approving_card(request) else {
            return Ok(());
        };
        let unavailable = || Denial::ConsentUnavailable {
            action: request.action.clone(),
        };
        let place = self
            .card_of(request)
            .map(|(place, _)| place)
            .unwrap_or_else(|| crate::storage::open_questions::CardPlace {
                id: id.clone(),
                scope,
            });
        let record = self
            .consent_cards
            .as_ref()
            .ok_or_else(unavailable)?
            .reach(&place, crate::consent_card::CONSENT_GET)
            .map_err(|_| unavailable())?;
        if !matches_card(request, &id, &record) {
            return Err(unavailable());
        }
        self.refuse_used_card(request, &id, &record)
    }

    fn refuse_used_card(
        &self,
        request: &ActionRequestRecord,
        id: &str,
        record: &Value,
    ) -> Result<(), Denial> {
        if execution_used(record) {
            self.store
                .recover_consumed_approval(request, id, record["execution"] == "executed")
                .map_err(|_| Denial::StoreFailure)?;
            return Err(Denial::Policy(PolicyDenial::ApprovalConsumed));
        }
        Ok(())
    }

    /// Re-authorize an approved request in full and dispatch it through the
    /// reservation claim. A request raised under a scope is re-authorized under
    /// that scope, so a call that was made as an agent still needs the
    /// agent's grant, and its scope is re-checked before the claim.
    pub(super) fn dispatch_approved(
        &self,
        request: ActionRequestRecord,
        decider: &str,
    ) -> ApprovedDispatch {
        let request_id = request.request_id.clone();
        let Ok(routing) = self
            .store
            .action_request_routing(&request.principal, &request_id)
        else {
            return ApprovedDispatch {
                result: Err(Denial::StoreFailure),
                ended: false,
            };
        };
        let mut authorization = AuthorizationRequest::new(
            request.requester,
            request.connection_id,
            request.action,
            request.args_snapshot,
        )
        .with_actor(decider)
        .with_schema_hash(request.schema_hash)
        .approved_from(request_id.clone());
        if let Some(routing) = routing.as_ref() {
            authorization.resolved_repository = routing["repository"].as_str().map(str::to_owned);
            authorization.on_behalf_of_agent =
                routing["on_behalf_of_agent"].as_str().map(str::to_owned);
            authorization.diagnostic_tool = routing["tool"].as_str().unwrap_or("invoke").to_owned();
            authorization.supports_per_call_approval = routing["supports_per_call_approval"]
                .as_bool()
                .unwrap_or(true);
        }
        if let Some(scope) = request.scope.as_ref() {
            if let Some(agent_id) = scope.agent_id.as_deref() {
                authorization = authorization.with_attributed_agent(agent_id);
            }
            authorization = if let Some(run_id) = routing
                .as_ref()
                .and_then(|routing| routing["plugin_run_id"].as_str())
            {
                authorization.with_plugin_run_scope(scope.to_call_scope(), run_id.to_owned())
            } else {
                authorization.with_scope(scope.to_call_scope())
            };
        }
        // The decider is the audit actor, not the holder of the call. Restore
        // the route's attribution in case it was stamped outside the scope.
        if let Some(agent) = request
            .rule_offer
            .as_ref()
            .and_then(|offer| offer.holder.agent_id())
        {
            authorization = authorization.with_attributed_agent(agent);
        }
        // The approved send is still the relayed call, so its audit rows name
        // the same original call as the approval request does.
        if let Some(relay_origin) = request.relay_origin {
            authorization = authorization.with_relay_origin(relay_origin);
        }
        let attempt = authorization.request_id.clone();
        let reservation = match self.authorize(authorization) {
            Ok(reservation) => reservation,
            Err(denial) => {
                let ended = if denial.clears_by_waiting() {
                    // A caller's deadline cannot recover in the scheduler.
                    // Preserve the approval for a repeat of the call without
                    // queuing a send after the caller has moved on.
                    if denial != Denial::RequestDeadlineExceeded {
                        self.hold_approval_for_retry(&request.principal, &request_id, &attempt);
                    }
                    false
                } else {
                    denial != Denial::Policy(PolicyDenial::ApprovalConsumed)
                };
                return ApprovedDispatch {
                    result: Err(denial),
                    ended,
                };
            }
        };
        // The target may have changed while the request waited for approval,
        // so it is checked again here, after re-authorization.
        let outcome = if let Some(owner) = request.usage_owner {
            let mut engine = self.clone();
            engine.connector_usage_owner = Some(owner);
            engine.dispatch_checked(&reservation)
        } else {
            self.dispatch_checked(&reservation)
        };
        let ended = match &outcome.outcome {
            // The scope check has held the approval already.
            TransportOutcome::NotSent { code, .. } if code == crate::scope::APPROVED_WAITING => {
                false
            }
            // The claim found a deny and retired the approval permanently.
            TransportOutcome::NotSent { code, .. } if code == TARGET_DENIED_CODE => true,
            // Retry other pre-claim failures from full authorization.
            TransportOutcome::NotSent { .. } => {
                !self.hold_approval_for_retry(&request.principal, &request_id, &attempt)
            }
            _ => true,
        };
        ApprovedDispatch {
            result: Ok(outcome),
            ended,
        }
    }

    pub(super) fn request_admin(
        &self,
        request: &ActionRequestRecord,
        decider: &str,
    ) -> Result<bool, Denial> {
        let action = self
            .store
            .catalog_action(&request.principal, &request.connection_id, &request.action)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::Catalog(CatalogDenial::NotFound))?;
        let now = self.now_ms();
        let grant = self
            .store
            .matching_grant(
                &request.principal,
                &request.connection_id,
                decider,
                &request.action,
                "connection_admin",
                now,
                Some(&action.risk),
            )
            .map_err(|_| Denial::StoreFailure)?;
        Ok(scoped_grant_refusal(grant.as_ref(), &request.action, &action.risk, now).is_none())
    }

    pub(super) fn audit_approval_resolution(
        &self,
        request: &ActionRequestRecord,
        actor: &str,
        reason: &str,
    ) {
        self.audit_approval_resolution_with_rules(request, actor, reason, None);
    }

    fn audit_approval_resolution_with_rules(
        &self,
        request: &ActionRequestRecord,
        actor: &str,
        reason: &str,
        evaluated: Option<(&[Target], &TargetRuleMatches)>,
    ) {
        let mut authorization = AuthorizationRequest::new(
            &request.requester,
            &request.connection_id,
            &request.action,
            request.args_snapshot.clone(),
        )
        .with_actor(actor);
        authorization.request_id = request.request_id.clone();
        authorization.scope = request.scope.as_ref().map(|scope| scope.to_call_scope());
        authorization.relay_origin = request.relay_origin.clone();
        let connection = self
            .store
            .connection(&request.principal, &request.connection_id)
            .ok()
            .flatten();
        let action = self
            .store
            .catalog_action(&request.principal, &request.connection_id, &request.action)
            .ok()
            .flatten();
        let rules =
            evaluated
                .zip(request.rule_offer.as_ref())
                .map(|((targets, winners), offer)| DecisionRuleAudit {
                    agent_id: offer.holder.agent_id(),
                    targets,
                    winners: Some(winners),
                    rule_id: winners.first_deny().map(|deny| deny.rule_id.as_str()),
                    held_request_id: Some(&request.request_id),
                });
        self.audit_decision_with_rules(
            &authorization,
            &request.args_hash,
            connection.as_ref(),
            action.as_ref(),
            None,
            "policy",
            "deny",
            reason,
            None,
            rules,
        );
    }

    pub(super) fn audited_refusal(&self, request: &AuthorizationRequest, denial: Denial) -> Denial {
        let connection = self
            .store
            .connection_for_invoke(&request.principal, &request.connection_id)
            .ok()
            .flatten();
        let action = connection.as_ref().and_then(|connection| {
            self.store
                .catalog_action(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                )
                .ok()
                .flatten()
        });
        if let Ok(hash) = jcs::jcs_sha256(&request.args) {
            self.audit_denial(
                request,
                &hash,
                connection.as_ref(),
                action.as_ref(),
                None,
                &denial,
            );
        }
        denial
    }

    /// Mark an approved request as waiting, so `retry_waiting_approvals` runs
    /// it again (until its own expiry). Only a request still `approved` is
    /// marked; one the claim already consumed is left alone. Answers whether
    /// the call may still run after the attempt that just failed.
    ///
    /// The approval of a held program's call isn't marked: only
    /// `follow_question` knows where its result belongs, and it tries again.
    fn hold_approval_for_retry(&self, principal: &str, request_id: &str, attempt: &str) -> bool {
        if self.caller.program().is_some() {
            return true;
        }
        self.store
            .hold_scoped_approval(principal, request_id, attempt)
            .unwrap_or_else(|error| {
                tracing::error!(
                    target: "governance",
                    %request_id,
                    %error,
                    "could not hold approval for retry"
                );
                true
            })
    }

    /// Retire an approval that waited for a retry and that nothing will send
    /// any more, and say so on the person's card.
    pub(super) fn retire_waiting_approval(&self, request: &RetriedApproval, reason: &str) {
        match self
            .store
            .refuse_scoped_approval(&request.principal, &request.request_id, reason)
        {
            Ok(true) => self.report_retried_approval(request, APPROVED_NOT_EXECUTED),
            // Another attempt has taken the approval and reports how it ends.
            Ok(false) => {}
            Err(error) => {
                tracing::error!(
                    target: "governance",
                    request_id = %request.request_id,
                    %error,
                    "could not retire refused approval"
                );
            }
        }
    }

    pub(super) fn report_retried_approval(&self, request: &RetriedApproval, execution: &str) {
        if let Some((scope, id)) = &request.card {
            self.report_to_card(scope, id, execution);
        }
    }

    /// Say on a card what became of the call. Answers whether Approvals could be
    /// reached, also when it refused.
    pub(super) fn report_to_card(&self, scope: &CallScope, id: &str, execution: &str) -> bool {
        let Some(cards) = self.consent_cards.as_ref() else {
            return false;
        };
        let Err(error) = cards.report_execution(scope, id, execution) else {
            return true;
        };
        tracing::warn!(
            target: "consent",
            card_id = %id,
            error = %error.code(),
            "could not report execution to a consent card"
        );
        matches!(
            error,
            crate::consent_card::ElicitationCallError::Refused { .. }
        )
    }

    /// File the consent card for a call just held for approval, or refresh
    /// the card when the same call is held again under its existing request.
    /// A failure is logged and changes nothing else: the request stays
    /// pending for the operator and the call's reply is the same.
    pub(super) fn file_consent_card(
        &self,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        scope: Option<&CallScope>,
        request_id: &str,
    ) -> Result<(), Denial> {
        let Some(cards) = self.consent_cards.as_ref() else {
            return Ok(());
        };
        let request = match self.store.action_request(&connection.principal, request_id) {
            Ok(Some(request)) => request,
            Ok(None) => return Err(Denial::StoreFailure),
            Err(error) => {
                tracing::warn!(
                    target: "consent",
                    %request_id,
                    %error,
                    "consent card was not filed (store_failure)"
                );
                return Err(Denial::StoreFailure);
            }
        };
        // The call may have reused a request the operator already approved;
        // that request needs no card.
        if RequestStatus::of(&request.status) != RequestStatus::Pending {
            if request.scope_outcome.as_deref() == Some(crate::mail_limit::LIMITED_NOT_RUN) {
                return Err(Denial::LimitedToAssignedMail);
            }
            return Ok(());
        }
        if let Some(refusal) = self
            .store
            .mail_refusal(
                &connection.principal,
                &connection.connection_id,
                &[],
                Some(request_id),
            )
            .map_err(|_| Denial::StoreFailure)?
        {
            return Err(refusal.denial());
        }
        let expires_in_ms = request.expires_at.saturating_sub(self.now_ms());
        if request.is_over(self.now_ms()) {
            return Ok(());
        }
        let service_label = self.service_label(&connection.app_key);
        let service_label =
            crate::text::bounded_label(&service_label, 200).unwrap_or_else(|| "connection".into());
        let action_label =
            crate::text::bounded_label(action_label(action, &request.action).as_ref(), 200)
                .unwrap_or_else(|| "action".into());
        let mut offer = request.rule_offer.clone().ok_or(Denial::StoreFailure)?;
        let Some(scope) = scope else {
            return Ok(());
        };
        let email = offer
            .email_sender
            .as_ref()
            .map(|sender| {
                crate::consent_card::email::build(&request.args_snapshot, sender, &request.action)
                    .map(|(preview, _)| preview)
            })
            .transpose()?;
        let is_email = email.is_some();
        let approvals = cards.approvals_now();
        let preview = match email {
            Some(email) => email,
            None => self.call_preview(
                &connection.app_key,
                &request.action,
                &request.args_snapshot,
                offer.filed_label(),
            )?,
        };
        // Approvals must not store what a call sends, whatever the service. The
        // request was marked when it was stored, unless an older version did
        // that. Mark first: a cancellation below must clear the arguments too.
        if request.transient_preview_refiles.is_none() {
            self.store
                .mark_transient_preview_request(&connection.principal, request_id)
                .map_err(|_| Denial::StoreFailure)?;
        }
        if let Some(missing) = approvals.missing_for_temporary_preview(is_email) {
            tracing::warn!(
                target: "consent",
                %request_id,
                missing_capability = %missing,
                "consent card was not filed: Approvals can't show its text without storing it"
            );
            return Err(self.refuse_unfiled_preview_card(&request));
        }
        // Approvals can change between the offer and this filing. An answer is
        // judged by the stored offer, so it must not allow more than the card.
        if offer.email_rule().is_some() && !approvals.supports_option_presence() {
            offer.choices.remove(ALWAYS_EXACT);
        }
        if let Some(reach) = &mut offer.reach {
            reach.signed.take_if(|_| !approvals.takes_grants());
        }
        offer.preview_digest = Some(preview.digest().map_err(|_| Denial::StoreFailure)?);
        if request.rule_offer.as_ref() != Some(&offer) {
            self.store
                .save_filed_offer(&connection.principal, request_id, &offer)
                .map_err(|_| Denial::StoreFailure)?;
        }
        let parked = ParkedApproval {
            request_id,
            dedup_key: &open_questions::card_key(
                &request.requester,
                offer.holder.agent_id(),
                (request.connection_id.as_str(), request.action.as_str()),
                &request.args_hash,
                request.call_key.as_deref(),
                request_id,
            ),
            action_label: &action_label,
            service_label: &service_label,
            risk: action.risk_shown(),
            args: &request.args_snapshot,
            preview: &preview,
            reads_complete: approvals.supports_transient_preview_once(),
            args_digest: &request.args_hash,
            expires_in_ms,
            email: is_email,
            email_scope: is_email
                .then(|| self.local_email_scope(&request.connection_id))
                .flatten(),
        };
        if let Err(error) = cards.file(
            &approvals,
            &self.store,
            &connection.principal,
            &connection.connection_id,
            scope,
            &parked,
            &offer,
        ) {
            tracing::warn!(
                target: "consent",
                %request_id,
                error = %error.code(),
                "consent card was not filed"
            );
            // There is no operator fallback: without a card the held arguments
            // would wait in the store with nobody to show them.
            if request.elicitation_id.is_none() {
                return Err(self.refuse_unfiled_preview_card(&request));
            }
        }
        Ok(())
    }

    /// The address a send card may offer a lasting email rule for, or None when
    /// the card keeps its two options. The checks that ask other processes come
    /// last, so a call that fails an earlier one costs nothing extra.
    pub(super) fn offered_email_rule(
        &self,
        approvals: Option<&ApprovalsNow<'_>>,
        connection: &ConnectionRecord,
        args: &Value,
        holder: &LocalRuleHolder,
        sender: &crate::email::Account,
    ) -> Option<String> {
        let approvals = approvals?;
        // The Permissions page saves and lists email rules only for this owner,
        // and only once the computer is known. A rule nobody could see or
        // remove there must not come from a card.
        if holder.agent_id().is_none()
            || connection.principal != crate::permissions::RULE_OWNER
            || self.local_email_scope(&connection.connection_id).is_none()
        {
            return None;
        }
        let address = crate::consent_card::email::sole_recipient(args)?;
        crate::consent_card::email::always_option(&address, crate::consent_card::Place::Unsaid)?;
        if !approvals.supports_option_presence() {
            return None;
        }
        let sign_ins = self.credential_source.email_sign_ins().ok()?;
        self.store
            .can_allow_email(
                &connection.principal,
                (&connection.connection_id, sender),
                &sign_ins,
                holder.agent_id()?,
                &crate::email::Recipients::Exact(address.clone()),
            )
            .ok()?
            .then_some(address)
    }

    /// Whether the app's tools come from its server's own list. Nobody reviewed
    /// how the card of such a tool reads, so its heading names the tool.
    fn server_listed(&self, app_key: &str) -> Result<bool, Denial> {
        let manifest = self
            .store
            .cached_manifest(app_key)
            .map_err(|_| Denial::StoreFailure)?;
        Ok(manifest.tools == Some(crate::manifest::Tools::FromServer))
    }

    /// The heading over the arguments on this action's card.
    pub(super) fn preview_label(
        &self,
        app_key: &str,
        action: &CatalogAction,
    ) -> Result<String, Denial> {
        Ok(if self.server_listed(app_key)? {
            preview::tool_label(
                &action_label(action, &action.name),
                &self.service_label(app_key),
            )
        } else {
            preview::LABEL.into()
        })
    }

    pub(super) fn local_preview_label(
        &self,
        app_key: &str,
        action: &CatalogAction,
    ) -> Result<String, Denial> {
        Ok(if self.server_listed(app_key)? {
            preview::local_tool_label(
                &action_label(action, &action.name),
                &self.service_label(app_key),
            )
        } else {
            preview::LABEL.into()
        })
    }

    /// What a card with the heading `label` shows of a call's arguments.
    pub(super) fn call_preview(
        &self,
        app_key: &str,
        action: &str,
        args: &Value,
        label: &str,
    ) -> Result<CardPreview, Denial> {
        let targets = self
            .store
            .target_declarations(app_key, action)
            .map_err(|_| Denial::StoreFailure)?;
        CardPreview::build(label, args, targets.as_deref().unwrap_or_default())
            .map_err(|_| Denial::StoreFailure)
    }

    /// End a held call whose card had to carry a temporary preview and could not
    /// be filed. Nothing was sent; the request is cancelled so its arguments are
    /// cleared, never left for an operator to approve without the preview.
    fn refuse_unfiled_preview_card(&self, request: &ActionRequestRecord) -> Denial {
        if let Err(error) = self.store.settle_consent_request(
            &request.principal,
            &request.request_id,
            "withdrawn",
            &request.requester,
        ) {
            tracing::warn!(
                target: "consent",
                request_id = %request.request_id,
                %error,
                "could not cancel request after its card was refused"
            );
        }
        self.audit_approval_resolution(request, &request.requester, "consent_unavailable");
        Denial::ConsentUnavailable {
            action: request.action.clone(),
        }
    }

    /// The service's catalog name for a card: the app manifest's `name`,
    /// else its key.
    pub(super) fn service_label(&self, app_key: &str) -> String {
        crate::consent_card::service_label(&self.store, app_key)
    }

    /// The refusal of a call whose request was withdrawn while the call waited
    /// for its card. None when no card was filed.
    pub(super) fn refuse_withdrawn_request(&self, request: &ActionRequestRecord) -> Option<Denial> {
        let code = self.withdrawal_code(request);
        let elicitation_id = request.elicitation_id.clone()?;
        self.audit_approval_resolution(request, &request.requester, code);
        Some(Denial::ConsentRefused {
            code,
            elicitation_id,
        })
    }

    /// Close the card of a request that nothing will send. A card that the
    /// person has approved can't be withdrawn any more, so it says instead that
    /// the call wasn't run.
    pub(super) fn withdraw_consent_card(&self, request: &ActionRequestRecord) {
        if let Some((scope, id)) = approving_card(request) {
            self.report_to_card(&scope, &id, APPROVED_NOT_EXECUTED);
        } else if let (Some(cards), Some((place, _))) =
            (self.consent_cards.as_ref(), self.card_of(request))
        {
            if !cards.withdraw(&place, false) {
                if let Err(error) = self.store.close_card_later(request) {
                    tracing::warn!(
                        target: "consent",
                        card_id = %place.id,
                        %error,
                        "could not note a card that is to be closed later"
                    );
                }
            }
        }
    }

    pub(super) fn consent_route_denial(
        &self,
        action: &str,
        error: &crate::consent_card::ElicitationCallError,
    ) -> Denial {
        tracing::warn!(
            target: "consent",
            %action,
            error = %error.code(),
            "consent_unavailable for an action"
        );
        Denial::ConsentUnavailable {
            action: action.into(),
        }
    }

    /// [`Self::finish_consent_until`] with a short deadline, for tests that
    /// settle a card record directly.
    #[cfg(test)]
    pub(super) fn finish_consent(
        &self,
        request: ActionRequestRecord,
        scope: &CallScope,
        record: Value,
    ) -> Result<DispatchOutcome, Denial> {
        let deadline = std::time::Instant::now() + crate::consent_card::CONTROL_RPC_TIMEOUT;
        self.finish_consent_until(request, scope, record, deadline)
    }

    /// Act on a held call's card record. A refiled card is waited on until
    /// `deadline`.
    pub(super) fn finish_consent_until(
        &self,
        request: ActionRequestRecord,
        scope: &CallScope,
        record: Value,
        deadline: std::time::Instant,
    ) -> Result<DispatchOutcome, Denial> {
        self.settle_card(request, scope, record, deadline)
    }

    /// Approvals records the digest of the temporary preview the person read.
    /// Dispatch only when it is the preview that was built from the held
    /// arguments; otherwise the person approved content other than what would
    /// be sent. The digest stored with the offer is the one of the filed card.
    /// Versions up to 0.1.5 stored none, so the preview is built again then.
    fn approved_preview_refusal(
        &self,
        request: &ActionRequestRecord,
        id: &str,
        record: &Value,
    ) -> Option<Denial> {
        let offer = request.rule_offer.as_ref();
        let filed = offer.and_then(|offer| offer.preview_digest.as_deref());
        if filed.is_some_and(|filed| preview_digest_matches(record, filed)) {
            return None;
        }
        let preview = if let Some(sender) = offer.and_then(|offer| offer.email_sender.as_ref()) {
            crate::consent_card::email::build(&request.args_snapshot, sender, &request.action)
                .ok()
                .map(|(preview, _)| preview)
        } else {
            self.store
                .connection(&request.principal, &request.connection_id)
                .ok()
                .flatten()
                .zip(offer)
                .and_then(|(connection, offer)| {
                    self.call_preview(
                        &connection.app_key,
                        &request.action,
                        &request.args_snapshot,
                        offer.filed_label(),
                    )
                    .ok()
                })
        };
        if preview.is_some_and(|preview| preview.is_on(record).unwrap_or(false)) {
            return None;
        }
        // The card id identifies the case; the preview text is never logged.
        tracing::warn!(
            target: "consent",
            card_id = %id,
            request_id = %request.request_id,
            "approved card does not record the preview built for its request; nothing was sent"
        );
        Some(self.refuse_held_preview_call(request, id))
    }

    fn refuse_held_preview_call(&self, request: &ActionRequestRecord, id: &str) -> Denial {
        let decider = format!("{CONSENT_CARD_DECIDER_PREFIX}{id}");
        let settled = self
            .store
            .settle_consent_request(
                &request.principal,
                &request.request_id,
                "withdrawn",
                &decider,
            )
            .and_then(|()| {
                self.store.refuse_scoped_approval(
                    &request.principal,
                    &request.request_id,
                    "consent_unavailable",
                )
            });
        if let Err(error) = settled {
            tracing::warn!(
                target: "consent",
                request_id = %request.request_id,
                card_id = %id,
                %error,
                "could not close request after refusing its card"
            );
        }
        self.audit_approval_resolution(request, &decider, "consent_unavailable");
        Denial::ConsentUnavailable {
            action: request.action.clone(),
        }
    }

    /// How often a card that Approvals lost in a restart is filed again. Each
    /// filing rings the person's phone. A program waits for up to a day, in
    /// which a computer can restart more than once.
    fn allowed_refilings(&self) -> i64 {
        if self.caller.program().is_some() {
            5
        } else {
            1
        }
    }

    /// Approvals withdraws a pending card whose temporary preview it lost in a
    /// restart. File the same call once more while its approval window is
    /// open, and wait for the new card. A program's call also goes on waiting
    /// when Approvals can't take the card yet. Answers None when the call
    /// already had its refilings, the window has closed or the session that
    /// made the call has ended, so the withdrawal ends it.
    fn refile_lost_preview(
        &self,
        request: &ActionRequestRecord,
        scope: &CallScope,
        deadline: std::time::Instant,
    ) -> Option<Result<DispatchOutcome, Denial>> {
        if !self.raised_by_live_session(request) {
            return None;
        }
        let cards = self.consent_cards.as_ref()?;
        // The program's call goes on waiting outside of this process.
        let goes_on_waiting = |request: &ActionRequestRecord| {
            let id = request.elicitation_id.as_deref()?;
            let is_program = self.caller.program().is_some();
            is_program.then(|| Err(self.pending_denial(request, id)))
        };
        if cards.approvals_now().unread() {
            // Filing now would end the call, as if Approvals could never show it.
            if let Some(waits) = goes_on_waiting(request) {
                return Some(waits);
            }
        }
        let claimed = self
            .store
            .claim_transient_preview_refile(
                &request.principal,
                &request.request_id,
                self.allowed_refilings(),
                self.now_ms(),
            )
            .ok()?;
        if !claimed {
            return None;
        }
        let refiled = (|| {
            let connection = self
                .store
                .connection(&request.principal, &request.connection_id)
                .ok()
                .flatten()?;
            let action = self
                .store
                .catalog_action(&request.principal, &request.connection_id, &request.action)
                .ok()
                .flatten()?;
            if let Err(denial) =
                self.file_consent_card(&connection, &action, Some(scope), &request.request_id)
            {
                return Some(Err(denial));
            }
            let current = self
                .store
                .action_request(&request.principal, &request.request_id)
                .ok()
                .flatten()?;
            (current.elicitation_id.is_some() && current.elicitation_id != request.elicitation_id)
                .then_some(Ok(current))
        })();
        let current = match refiled {
            Some(Ok(current)) => current,
            Some(Err(denial)) => return Some(Err(denial)),
            // The next look files it, as long as refilings are left.
            None => return goes_on_waiting(request),
        };
        if let Some(waits) = goes_on_waiting(&current) {
            return Some(waits);
        }
        let id = current.elicitation_id.clone()?;
        Some(
            self.wait_on_card(cards, &current, scope, &id, deadline)
                .and_then(|record| self.settle_card(current, scope, record, deadline)),
        )
    }

    /// Whether an email from this sender to this address runs without a question now.
    fn counts_for_email(&self, (sender, rule, address): &(&Account, &OfferedRule, &str)) -> bool {
        let to = Target {
            kind: TargetKind::Email,
            value: (*address).to_owned(),
        };
        self.store
            .match_email_rules(
                &rule.owner,
                &rule.connection,
                &rule.action,
                rule.holder.agent_id(),
                sender,
                &[to],
                None,
            )
            .is_ok_and(|matches| matches.covers_call())
    }

    fn settle_card(
        &self,
        request: ActionRequestRecord,
        scope: &CallScope,
        record: Value,
        deadline: std::time::Instant,
    ) -> Result<DispatchOutcome, Denial> {
        let id = request
            .elicitation_id
            .as_deref()
            .ok_or(Denial::StoreFailure)?;
        if !matches_card(&request, id, &record) {
            self.audit_approval_resolution(&request, &request.requester, "consent_unavailable");
            return Err(Denial::ConsentUnavailable {
                action: request.action,
            });
        }
        self.refuse_used_card(&request, id, &record)?;
        if record["state"] != "answered" && !matches!(self.caller, Caller::Nobody) {
            // The person said "always" on another card, and that answered this
            // question as well.
            let current = self
                .store
                .action_request(&request.principal, &request.request_id);
            if let Ok(Some(current)) = current {
                if self.has_recorded_yes(&current) {
                    return self.send_recorded_yes(current);
                }
            }
        }
        match (
            record.get("state").and_then(Value::as_str),
            record.get("answered_choice_id").and_then(Value::as_str),
        ) {
            (Some("pending"), _) => {
                // Approvals can still show the card of a request that was ended
                // here. Nobody can approve it any more, so nobody must wait.
                if let Ok(Some(current)) = self
                    .store
                    .action_request(&request.principal, &request.request_id)
                {
                    if RequestStatus::of(&current.status) == RequestStatus::Cancelled {
                        if let Some(denial) = self.refuse_withdrawn_request(&current) {
                            return Err(denial);
                        }
                    }
                }
                if matches!(self.caller, Caller::Waits) {
                    self.note_detached(&request);
                }
                Err(self.pending_denial(&request, id))
            }
            (Some("answered"), Some(choice)) if choice != crate::consent_card::OPTION_DENY => {
                let cards = self.consent_cards.as_ref().ok_or(Denial::StoreFailure)?;
                let decider = format!("{CONSENT_CARD_DECIDER_PREFIX}{id}");
                // A request whose arguments were already cleared has settled;
                // the decision below refuses it without sending anything.
                if request.transient_preview_refiles.is_some() && !request.args_cleared() {
                    if let Some(denial) = self.approved_preview_refusal(&request, id, &record) {
                        self.report_to_card(scope, id, APPROVED_NOT_EXECUTED);
                        return Err(denial);
                    }
                }
                let email_rule_sign_ins = choice == ALWAYS_EXACT
                    && record["presence"] == "verified"
                    && request
                        .rule_offer
                        .as_ref()
                        .is_some_and(|offer| offer.email_rule().is_some());
                let email_rule_sign_ins = if email_rule_sign_ins {
                    match self.credential_source.email_sign_ins() {
                        Ok(sign_ins) => Some(sign_ins),
                        Err(error @ CredentialError::Transient(_)) => {
                            // The answer isn't recorded yet. Let the background
                            // pass retry when the vault can verify the sender.
                            if matches!(self.caller, Caller::Waits) {
                                self.note_detached(&request);
                            }
                            return Err(dispatch::email_sign_ins_denial(error));
                        }
                        Err(_) => Some(Vec::new()),
                    }
                } else {
                    None
                };
                let containers = grant_containers(&record);
                let computers = self.persons_computers.as_ref();
                let book = computers.and_then(|computers| computers.key_book());
                let signed = (!containers.is_empty()).then(|| SignedChoice {
                    containers: &containers,
                    moment: FleetMoment {
                        book: book.as_deref(),
                        tap: cards.tap(),
                        now_ms: computers
                            .map_or_else(|| self.now_ms(), |computers| computers.now_ms()),
                        sign_ins: &[],
                    },
                });
                let refusal = self
                    .store
                    .decide_local_card(
                        &request,
                        choice,
                        &decider,
                        email_rule_sign_ins.as_deref(),
                        signed,
                        answered_at(&record, self.now_ms()),
                    )
                    .map_err(|_| Denial::StoreFailure)?;
                let current = self
                    .store
                    .action_request(&request.principal, &request.request_id)
                    .map_err(|_| Denial::StoreFailure)?
                    .ok_or(Denial::StoreFailure)?;
                if refusal.is_none()
                    && RequestStatus::of(&current.status) == RequestStatus::Consumed
                {
                    return Err(Denial::Policy(PolicyDenial::ApprovalConsumed));
                }
                let mut saved_email_rule = None;
                let mut ended = true;
                let result = if let Some(refusal) = refusal {
                    self.audit_approval_resolution_with_rules(
                        &request,
                        &decider,
                        refusal.denial.reason_code(),
                        refusal
                            .evaluated
                            .as_ref()
                            .map(|(targets, winners)| (targets.as_slice(), winners)),
                    );
                    Err(refusal.denial)
                } else if (current.args_snapshot != request.args_snapshot
                    // A request that ended since the caller read it has no
                    // arguments any more, and its status says how it ended.
                    && !current.holds_args(&request.args_snapshot))
                    || current.args_hash != request.args_hash
                    || current.schema_hash != request.schema_hash
                {
                    Err(Denial::Policy(PolicyDenial::ApprovalShapeMismatch))
                } else if RequestStatus::of(&current.status) == RequestStatus::Approved
                    && current.decider.as_deref() == Some(&decider)
                    && current
                        .rule_offer
                        .as_ref()
                        .is_some_and(|offer| offer.choices.contains_key(choice))
                {
                    if choice == ALWAYS_EXACT {
                        saved_email_rule = current
                            .rule_offer
                            .as_ref()
                            .and_then(|offer| offer.email_rule())
                            // A signed permission can still wait for its check, and the Fonso
                            // must not hear that the next email needs no question then.
                            .filter(|rule| containers.is_empty() || self.counts_for_email(rule))
                            .map(|(_, _, address)| address.to_owned());
                    }
                    if matches!(self.caller, Caller::Nobody) {
                        return Err(self.pending_denial(&request, id));
                    }
                    let dispatched = self.dispatch_approved(current, &decider);
                    ended = dispatched.ended;
                    dispatched.result
                } else {
                    Err(match RequestStatus::of(&current.status) {
                        RequestStatus::Cancelled => open_questions::ended_here(&current),
                        RequestStatus::Expired => Denial::Policy(PolicyDenial::ApprovalExpired),
                        _ if current.is_over(self.now_ms()) => {
                            Denial::Policy(PolicyDenial::ApprovalExpired)
                        }
                        _ => Denial::Policy(PolicyDenial::ApprovalAlreadyDecided),
                    })
                };
                if ended {
                    let execution = result
                        .as_ref()
                        .map(execution_from_dispatch)
                        .unwrap_or(APPROVED_NOT_EXECUTED);
                    self.report_to_card(scope, id, execution);
                }
                if let Err(denial) = &result {
                    if !denial.clears_by_waiting() {
                        self.store
                            .refuse_scoped_approval(
                                &request.principal,
                                &request.request_id,
                                denial.reason_code(),
                            )
                            .map_err(|_| Denial::StoreFailure)?;
                    }
                }
                match (result, saved_email_rule) {
                    (Ok(outcome), saved_email_rule) => Ok(DispatchOutcome {
                        saved_email_rule,
                        ..outcome
                    }),
                    (Err(denial), Some(address)) => Err(Denial::AfterSavedEmailRule {
                        address,
                        denial: Box::new(denial),
                    }),
                    (Err(denial), None) => Err(denial),
                }
            }
            (Some(state @ ("answered" | "expired" | "withdrawn")), choice) => {
                let lost_preview = request.transient_preview_refiles.is_some()
                    && withdrawn_for_lost_preview(&record);
                if lost_preview {
                    // Nobody waits for this call any more. Keep the request, so
                    // that repeating the call while it lives files it again.
                    let nobody_asks = matches!(self.caller, Caller::Nobody);
                    if request.transient_preview_refiles < Some(self.allowed_refilings())
                        && !request.is_over(self.now_ms())
                        && !nobody_asks
                        && !self.caller_still_waits(deadline)
                    {
                        self.leave_question(&request);
                        return Err(Denial::ConsentRefused {
                            code: "consent_withdrawn",
                            elicitation_id: id.to_string(),
                        });
                    }
                    // An open question ends with its card. The Fonso hears so
                    // from Approvals, and asks again if it still matters.
                    let refiled = (!nobody_asks)
                        .then(|| self.refile_lost_preview(&request, scope, deadline))
                        .flatten();
                    if let Some(result) = refiled {
                        return result;
                    }
                }
                // A lost preview that cannot be refiled because the call's
                // approval window closed ends as an expiry, not a withdrawal.
                let state = if lost_preview && request.is_over(self.now_ms()) {
                    "expired"
                } else {
                    state
                };
                let code = match state {
                    "answered" => "consent_denied",
                    "expired" => "consent_expired",
                    _ => self.withdrawal_code(&request),
                };
                if state == "answered" {
                    let Some(crate::consent_card::OPTION_DENY) = choice else {
                        return Err(Denial::ConsentUnavailable {
                            action: request.action,
                        });
                    };
                    if let Some(refusal) = self
                        .store
                        .decide_local_card(
                            &request,
                            crate::consent_card::OPTION_DENY,
                            &format!("{CONSENT_CARD_DECIDER_PREFIX}{id}"),
                            None,
                            None,
                            answered_at(&record, self.now_ms()),
                        )
                        .map_err(|_| Denial::StoreFailure)?
                    {
                        return Err(refusal.denial);
                    }
                } else {
                    self.store
                        .settle_consent_request(
                            &request.principal,
                            &request.request_id,
                            state,
                            &format!("{CONSENT_CARD_DECIDER_PREFIX}{id}"),
                        )
                        .map_err(|_| Denial::StoreFailure)?;
                }
                self.audit_approval_resolution(
                    &request,
                    &format!("{CONSENT_CARD_DECIDER_PREFIX}{id}"),
                    code,
                );
                Err(Denial::ConsentRefused {
                    code,
                    elicitation_id: id.to_string(),
                })
            }
            _ => Err(Denial::ConsentUnavailable {
                action: request.action,
            }),
        }
    }
}
