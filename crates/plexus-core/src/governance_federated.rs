use super::dispatch::DecisionRuleAudit;
use super::*;
use crate::federated::acting_fonso;
use crate::federated::card::{CallBinding, Scope};
use crate::federated::matcher::{Call, Effect};
use crate::storage::federated_store::{FederatedReservationInput, FederatedStandingRow};
use crate::storage::target_rules::{
    Declaration, PairedRuleHolder, RuleCaller, TargetRuleCheck, TargetRuleMatches,
};
use crate::targets::Target;

pub(super) fn federated_read_call<'a>(
    caller: &'a crate::federated::FederatedCaller,
    owner_principal: &'a str,
    subject: &'a str,
) -> Call<'a> {
    federated_invoke_call(caller, owner_principal, subject, "read")
}

pub(super) fn federated_invoke_call<'a>(
    caller: &'a crate::federated::FederatedCaller,
    owner_principal: &'a str,
    subject: &'a str,
    scope: &'a str,
) -> Call<'a> {
    Call {
        peer_fingerprint: &caller.attributes.peer_fingerprint,
        pairing_id: &caller.attributes.pairing_id,
        peer_class: "computer",
        claim: caller.attributes.remote_claim.as_ref(),
        owner_principal,
        subject,
        scope,
    }
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    fn federated_permission(
        &self,
        call: &Call<'_>,
        may_wait: bool,
    ) -> Result<(Option<FederatedStandingRow>, bool), Denial> {
        let read = || {
            self.store
                .matching_federated_row(call, self.now_ms())
                .map_err(|_| Denial::StoreFailure)
        };
        let row = read()?;
        if self.standing_allows_ready() || row.as_ref().is_none_or(|row| row.effect == Effect::Deny)
        {
            return Ok((row, false));
        }
        if may_wait {
            let ready = self.wait_for_standing_allows();
            let row = read()?;
            if ready || row.as_ref().is_none_or(|row| row.effect == Effect::Deny) {
                return Ok((row, false));
            }
        }
        // The separate remote-read setting cannot override a standing row.
        // A held allow goes to consent, not through that fallback.
        Ok((None, true))
    }

    /// Resolve standing authority or collect a search card after the backing gates.
    /// The daemon liveness query does not hold the store's write lock. Re-read
    /// the row afterwards so a revocation committed during that query wins.
    pub(crate) fn apply_federated_search(
        &self,
        request: &AuthorizationRequest,
        authority: &mut crate::web_search::federated::SearchAuthorization,
    ) -> Result<(), Denial> {
        let caller = request
            .federated_caller
            .as_ref()
            .ok_or(Denial::StoreFailure)?;
        let binding = request
            .federated_search
            .as_ref()
            .ok_or(Denial::StoreFailure)?;
        let call = federated_read_call(caller, &binding.owner_principal, &binding.subject);
        let unavailable = || Denial::ConsentUnavailable {
            action: binding.action.clone(),
        };
        if authority.used.is_some() || authority.answer.is_some() || authority.read_setting {
            return Ok(());
        }
        let (row, held_allow) = self.federated_permission(&call, true)?;
        if row.is_none() {
            if !held_allow && self.remote_read_setting_enabled(caller) {
                self.check_remote_read_setting(caller, &call)?;
                authority.read_setting = true;
                return Ok(());
            }
            if !request.federated_held_reply || matches!(caller.claim.claim_kind, "flow" | "run") {
                return Err(unavailable());
            }
            let scope = request.scope.as_ref().ok_or_else(unavailable)?;
            let search = match binding.action.as_str() {
                "web_search" => crate::federated::card::Search::Web,
                "code_search" => crate::federated::card::Search::Code,
                _ => return Err(unavailable()),
            };
            let prepared = crate::federated::card::PreparedCard::search(
                &crate::federated::card::Context {
                    caller,
                    filed_scope: scope,
                    expires_in_ms: APPROVAL_TTL_MS,
                    per_call_only: false,
                    reads_complete: self.consent_cards.as_ref().is_some_and(|cards| {
                        cards.approvals_now().supports_transient_preview_once()
                    }),
                },
                search,
                &authority.arguments,
            )
            .map_err(|_| unavailable())?;
            authority.answer = Some(self.collect_federated_card(
                request,
                prepared,
                if binding.action == "web_search" {
                    "Web search"
                } else {
                    crate::code_search::DISPLAY_LABEL
                },
                &binding.action,
                None,
            )?);
            self.federated_live(caller)?;
            return Ok(());
        }
        self.federated_live(caller)?;
        match self.federated_permission(&call, false)?.0 {
            Some(row) if row.effect == Effect::Allow => Ok(()),
            Some(_) => Err(Denial::FederatedConsentDenied),
            None => Err(unavailable()),
        }
    }

    /// Settle a collected answer only after the search gates pass and the backend
    /// and caller rate buckets are charged together.
    /// Cache hits and all fallback attempts then share this in-memory use.
    pub(crate) fn consume_federated_search(
        &self,
        authority: &mut crate::web_search::federated::SearchAuthorization,
    ) -> Result<(), Denial> {
        use crate::storage::federated_store::commit::{CommitInput, CommitOutcome};
        if authority.read_setting {
            let call = federated_read_call(
                &authority.caller,
                &authority.binding.owner_principal,
                &authority.binding.subject,
            );
            return self.check_remote_read_setting(&authority.caller, &call);
        }
        let Some((mut record, answer)) = authority.answer.take() else {
            if let Some(used) = &authority.used {
                self.federated_live(&authority.caller)?;
                self.store
                    .validate_federated_search_use(&authority.caller, used, self.now_ms())
                    .map_err(|_| Denial::StoreFailure)??;
            }
            return Ok(());
        };
        if answer.standing_effect().is_some() {
            match self
                .store
                .commit_federated_standing_answer(
                    self.scope_reader.as_deref(),
                    &CommitInput {
                        caller: &authority.caller,
                        record: &record,
                        answer,
                        standing_choices_offered: record.standing_choices_offered,
                        now_ms: self.now_ms(),
                        invoke_grant: None,
                    },
                )
                .map_err(|failure| failure.denial)?
            {
                CommitOutcome::Committed {
                    effect: Effect::Deny,
                    ..
                } => return Err(Denial::FederatedConsentDenied),
                CommitOutcome::Committed { .. } => {
                    record.state = crate::federated::card::State::Committed
                }
                _ => {
                    return Err(Denial::ConsentUnavailable {
                        action: authority.binding.action.clone(),
                    })
                }
            }
        }
        self.federated_live(&authority.caller)?;
        authority.used = Some(
            self.store
                .consume_federated_search(&authority.caller, &record, answer, self.now_ms())
                .map_err(|_| Denial::StoreFailure)??,
        );
        Ok(())
    }

    fn remote_read_setting_enabled(&self, caller: &crate::federated::FederatedCaller) -> bool {
        self.safety_settings.choices().allow_remote_reads
            && caller.attributes.peer_class == subc_protocol::scope::FederatedPeerClass::Computer
            && matches!(caller.claim.claim_kind, "agent" | "worker")
    }

    fn check_remote_read_setting(
        &self,
        caller: &crate::federated::FederatedCaller,
        call: &Call<'_>,
    ) -> Result<(), Denial> {
        self.federated_live(caller)?;
        if self.remote_read_setting_enabled(caller)
            && self
                .store
                .allows_federated_read_setting(call, self.now_ms())
                .map_err(|_| Denial::StoreFailure)?
        {
            Ok(())
        } else {
            Err(Denial::FederatedConsentDenied)
        }
    }

    /// Standing rows and call-bound cards replace local grants only after all
    /// non-grant invoke gates have passed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn authorize_federated_invoke(
        &self,
        mut request: AuthorizationRequest,
        connection: ConnectionRecord,
        action: CatalogAction,
        policy: Option<crate::storage::PolicyRecord>,
        policy_effect: &str,
        severity: Severity,
        args_hash: String,
        declaration: &Declaration,
        targets: &[Target],
        email: Option<&(crate::email::Account, crate::consent_card::CardPreview)>,
    ) -> Result<Reservation, Denial> {
        request.federated_row_id = None;
        request.federated_card_ref = None;
        let mut matches = None;
        let mut held_request_id = None;
        let mut reauthorized = false;
        let result = (|| {
            if policy_effect == "block" {
                return Err(Denial::Policy(PolicyDenial::Blocked));
            }
            let caller = request
                .federated_caller
                .clone()
                .ok_or(Denial::StoreFailure)?;
            let call = Call {
                peer_fingerprint: &caller.attributes.peer_fingerprint,
                pairing_id: &caller.attributes.pairing_id,
                peer_class: "computer",
                claim: caller.attributes.remote_claim.as_ref(),
                owner_principal: request
                    .federated_search
                    .as_ref()
                    .map_or(connection.principal.as_str(), |binding| {
                        binding.owner_principal.as_str()
                    }),
                subject: request
                    .federated_search
                    .as_ref()
                    .map_or(connection.connection_id.as_str(), |binding| {
                        binding.subject.as_str()
                    }),
                // Catalog risk, never the tool execution mode, selects scope.
                scope: if request.federated_search.is_some() {
                    "read"
                } else {
                    &action.risk
                },
            };
            let unavailable = || Denial::ConsentUnavailable {
                action: request
                    .federated_search
                    .as_ref()
                    .map_or_else(|| request.action.clone(), |binding| binding.action.clone()),
            };
            let mut card_use = request.federated_answer.take();
            if let Some((record, _)) = &card_use {
                if !record.binds_invoke(&connection, &action, &args_hash) {
                    reauthorized = true;
                    return self.authorize(request.clone());
                }
                if record
                    .rule_offer
                    .as_ref()
                    .and_then(|offer| offer.email_sender.as_ref())
                    != email.map(|(sender, _)| sender)
                {
                    return Err(unavailable());
                }
                request.federated_card_ref = record.card_ref.clone();
                held_request_id = Some(record.id.clone());
            }
            let mut read_setting = false;
            let mut rule_check = None;
            let mut relies_on_gated_grant = false;
            if let Some(used) = &request.federated_search_use {
                if request.federated_search.as_ref() != Some(&used.binding) {
                    return Err(unavailable());
                }
                self.federated_live(&caller)?;
                request.federated_card_ref = Some(used.card_ref.clone());
            } else {
                // Standing row denials decide before target rules or card answers.
                let (row, held_allow) = self.federated_permission(
                    &call,
                    targets.is_empty() && card_use.is_none() && policy_effect != "ask_first",
                )?;
                if row.is_some() {
                    self.federated_live(&caller)?;
                    let row = self
                        .federated_permission(&call, false)?
                        .0
                        .ok_or_else(unavailable)?;
                    if row.effect == Effect::Deny {
                        request.federated_row_id = Some(row.id);
                        return Err(Denial::FederatedConsentDenied);
                    }
                    if email.is_none() && action.tool_label.as_deref() != Some("destructive") {
                        request.federated_row_id = Some(row.id);
                        relies_on_gated_grant = targets.is_empty() && card_use.is_none();
                    }
                } else if !held_allow
                    && targets.is_empty()
                    && card_use.is_none()
                    && action.risk == "read"
                    && policy_effect == "allow"
                    && self.remote_read_setting_enabled(&caller)
                {
                    self.check_remote_read_setting(&caller, &call)?;
                    read_setting = true;
                }
                let holder = PairedRuleHolder::new((&caller).into());
                let rule_holder = holder.as_rule_holder();
                let rule_caller = RuleCaller {
                    holder: &rule_holder,
                    fonso: acting_fonso(caller.attributes.remote_claim.as_ref()),
                    watch: false,
                };
                let check = |email_sender, requires_rule_allow, include_card_allows| {
                    Some(TargetRuleCheck {
                        holder: rule_holder.clone(),
                        fonso: rule_caller.fonso.map(str::to_owned),
                        watch: false,
                        targets: targets.to_vec(),
                        email_sender,
                        requires_rule_allow,
                        include_card_allows,
                    })
                };
                // A card that is still open can't let the call through any more.
                let retire_card = || {
                    let declaration_hash = card_use
                        .as_ref()
                        .and_then(|(record, _)| record.rule_offer.as_ref())
                        .map_or_else(
                            || declaration.hash(),
                            |offer| offer.declaration_hash.clone(),
                        );
                    let scope = if action.risk == "read" {
                        Scope::Read
                    } else {
                        Scope::Write
                    };
                    self.store
                        .retire_denied_federated_card(
                            &CallBinding {
                                caller: holder.caller.clone(),
                                owner_principal: connection.principal.clone(),
                                subject: connection.connection_id.clone(),
                                action: action.name.clone(),
                                args_digest: args_hash.clone(),
                            },
                            scope,
                            &action.schema_hash,
                            &declaration_hash,
                        )
                        .map_err(|_| Denial::StoreFailure)
                };
                if let Some((sender, _)) = email {
                    let denies = self.store.match_generic_denies(
                        &connection.principal,
                        &connection.connection_id,
                        &action.name,
                        rule_caller,
                        targets,
                    )?;
                    if denies.first_deny().is_some() {
                        matches = Some(denies);
                        return Err(Denial::Policy(PolicyDenial::TargetDenied));
                    }
                    rule_check = check(Some(sender.clone()), false, false);
                } else if !targets.is_empty() {
                    let match_rules = |include_card_allows| {
                        self.store.match_target_rules_for_call(
                            &connection.principal,
                            &connection.connection_id,
                            &action.name,
                            rule_caller,
                            targets,
                            include_card_allows,
                        )
                    };
                    let mut include_card_allows = self.standing_allows_ready();
                    let mut live = match_rules(include_card_allows)?;
                    if card_use.is_none()
                        && !include_card_allows
                        && !live.covers_call()
                        && live.first_deny().is_none()
                        && match_rules(true)?.covers_call()
                    {
                        include_card_allows = self.wait_for_standing_allows();
                        live = match_rules(include_card_allows)?;
                    }
                    relies_on_gated_grant = self.grant_revoke_gate().is_some()
                        && card_use.is_none()
                        && live.covers_call()
                        && !match_rules(false)?.covers_call();
                    let denied = live.first_deny().is_some();
                    matches = Some(live);
                    if denied {
                        retire_card()?;
                        return Err(Denial::Policy(PolicyDenial::TargetDenied));
                    }
                    rule_check = check(None, card_use.is_none(), include_card_allows);
                } else if request.federated_search.is_none() {
                    // No rule of this computer speaks about a paired call without a destination,
                    // but a "Don't allow" for the tool from another computer does.
                    let denies = self.store.match_generic_denies(
                        &connection.principal,
                        &connection.connection_id,
                        &action.name,
                        rule_caller,
                        &[],
                    )?;
                    if denies.first_deny().is_some() {
                        matches = Some(denies);
                        retire_card()?;
                        return Err(Denial::Policy(PolicyDenial::TargetDenied));
                    }
                    rule_check = check(None, false, false);
                }
                let covered = matches
                    .as_ref()
                    .is_some_and(|matches| matches.covers_call());
                let needs_card = if email.is_some() {
                    true
                } else if targets.is_empty() {
                    !read_setting
                        && (request.federated_row_id.is_none() || policy_effect == "ask_first")
                } else {
                    !covered
                };
                if card_use.is_none() && needs_card {
                    if request.federated_search.is_some() {
                        return Err(unavailable());
                    }
                    let uncovered = matches.iter().flat_map(|live| live.uncovered(targets));
                    let answer = self.collect_federated_invoke(
                        &request,
                        &connection,
                        &action,
                        declaration,
                        policy_effect == "ask_first",
                        uncovered,
                        &mut held_request_id,
                        email,
                    )?;
                    request.federated_answer = Some(answer);
                    // A held answer must pass fresh catalog, policy and connection
                    // gates before it can create a standing row or authorize execution.
                    reauthorized = true;
                    return self.authorize(request.clone());
                }
                if card_use.is_none() && covered && request.federated_row_id.is_none() {
                    self.federated_live(&caller)?;
                }
            }
            let mut snapshot = SnapshotGenerations {
                connection: connection.generation,
                catalog_action: action.generation,
                // Paired authority is pinned separately from local call grants.
                grant: 0,
                policy: policy.as_ref().map_or(0, |row| row.generation),
                policy_id: policy.as_ref().map(|row| row.policy_id.clone()),
            };
            if let Some((record, answer)) = card_use.as_mut() {
                use crate::storage::federated_store::commit::{
                    CommitInput, CommitOutcome, InvokeGrant,
                };
                let mut needs_live = true;
                if answer.standing_effect().is_some() || answer.target_choice().is_some() {
                    match self
                        .store
                        .commit_federated_standing_answer(
                            self.scope_reader.as_deref(),
                            &CommitInput {
                                caller: &caller,
                                record,
                                answer: *answer,
                                standing_choices_offered: record.standing_choices_offered,
                                now_ms: self.now_ms(),
                                invoke_grant: record.rule_offer.as_ref().map(|offer| InvokeGrant {
                                    offer,
                                    args: &request.args,
                                    fonso: acting_fonso(caller.attributes.remote_claim.as_ref()),
                                    snapshot: &snapshot,
                                }),
                            },
                        )
                        .map_err(|failure| {
                            debug_assert_eq!(failure.transmission, TransmissionState::NotSent);
                            if failure.denied_by.is_some() {
                                matches = failure.denied_by;
                            }
                            failure.denial
                        })? {
                        CommitOutcome::Committed {
                            effect: Effect::Deny,
                            ..
                        } => return Err(Denial::FederatedConsentDenied),
                        CommitOutcome::Committed { .. } => {
                            record.state = crate::federated::card::State::Committed
                        }
                        CommitOutcome::TargetCommitted {
                            connection_generation,
                        } => {
                            record.state = crate::federated::card::State::Committed;
                            snapshot.connection = connection_generation;
                            // The target commit already checked pairing liveness and
                            // dispatch checks it again immediately before claim.
                            needs_live = false;
                        }
                        CommitOutcome::Reask => {
                            reauthorized = true;
                            return self.authorize(request.clone());
                        }
                        CommitOutcome::PerCall(_) => return Err(unavailable()),
                    }
                }
                if needs_live {
                    self.federated_live(&caller)?;
                }
            }
            let credential_fingerprint =
                if card_use.as_ref().is_none_or(|(_, answer)| answer.grants()) {
                    let (fingerprint, credential) =
                        self.resolve_credential(&request, &connection)?;
                    drop(credential);
                    fingerprint
                } else {
                    String::new()
                };
            let now = self.now_ms();
            let expires_at_ms = now.saturating_add(RESERVATION_TTL_MS);
            let input = FederatedReservationInput {
                principal: &connection.principal,
                connection_id: &connection.connection_id,
                action: &action.name,
                snapshot: &snapshot,
                args_hash: &args_hash,
                schema_hash: &action.schema_hash,
                expires_at: expires_at_ms,
                now,
                ask_first: policy_effect == "ask_first",
                include_standing_allow: self.standing_allows_ready(),
                args: &request.args,
                target_rules: rule_check.as_ref(),
            };
            let (row, reservation_id) = if read_setting {
                let id = self
                    .store
                    .reserve_federated_read_setting(&call, &input, &self.safety_settings)
                    .map_err(|_| Denial::StoreFailure)?
                    .ok_or(Denial::FederatedConsentDenied)?;
                (None, Some(id))
            } else if let Some(used) = &request.federated_search_use {
                let (row, id) = self
                    .store
                    .reserve_federated_search_use(&call, &input, used)
                    .map_err(|_| Denial::StoreFailure)??;
                (row, Some(id))
            } else if let Some((record, answer)) = &card_use {
                let (row, id) = self
                    .store
                    .reserve_federated_card(&call, &input, record, *answer, &mut matches)
                    .map_err(|_| Denial::StoreFailure)??;
                (row, Some(id))
            } else {
                self.store
                    .reserve_federated_invoke(&call, &input)
                    .map_err(|_| Denial::StoreFailure)?
                    .map_err(|denied| {
                        matches = Some(denied);
                        Denial::Policy(PolicyDenial::TargetDenied)
                    })?
            };
            request.federated_row_id = row.as_ref().map(|row| row.id.clone());
            if row.as_ref().is_some_and(|row| row.effect == Effect::Deny) {
                return Err(Denial::FederatedConsentDenied);
            }
            let reservation_id = reservation_id.ok_or_else(unavailable)?;
            self.audit_decision_with_rules(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                None,
                "credential",
                "allow",
                if read_setting {
                    "credential_resolved_by_approvals.remote_reads"
                } else {
                    "credential_resolved"
                },
                Some(credential_fingerprint.clone()),
                Some(DecisionRuleAudit {
                    agent_id: None,
                    targets,
                    winners: matches.as_ref(),
                    rule_id: matches
                        .as_ref()
                        .filter(|_| card_use.is_none())
                        .and_then(TargetRuleMatches::first_allow)
                        .map(|rule| rule.rule_id.as_str()),
                    held_request_id: held_request_id.as_deref(),
                }),
            );
            Ok(Reservation {
                reservation_id,
                principal: connection.principal.clone(),
                acting_principal: request.principal.clone(),
                actor: request.actor.clone(),
                attributed_agent_id: None,
                bound_agent_handle: None,
                connection_id: request.connection_id.clone(),
                app_key: connection.app_key.clone(),
                action: request.action.clone(),
                args: request.args.clone(),
                grant_id: String::new(),
                approved_args: request.args.clone(),
                approved_args_hash: args_hash.clone(),
                args_snapshot_hash: args_hash.clone(),
                schema_hash: action.schema_hash.clone(),
                risk: parse_risk(&action.risk),
                severity,
                snapshot,
                expires_at_ms,
                request_id: request.request_id.clone(),
                credential_fingerprint,
                decision_id: None,
                grant_hash: None,
                intent_id: None,
                authority_baseline: None,
                receipt: None,
                origin: RequestOrigin::Ordinary,
                scope: request.scope.clone(),
                relay_origin: request.relay_origin.clone(),
                on_behalf_of_agent: None,
                agent_grant: None,
                approval_scope: None,
                target_rule_check: rule_check,
                relies_on_gated_grant,
                federated_caller: request.federated_caller.clone(),
                federated_row_id: request.federated_row_id.clone(),
                federated_card_ref: request.federated_card_ref.clone(),
                federated_search_use: request.federated_search_use.is_some(),
                federated_read_setting: read_setting
                    .then(|| (call.owner_principal.into(), call.subject.into())),
                // Only an explicit Send answer can satisfy a paired Gmail
                // call's vendor challenge. Older paired grants are not consent.
                consent: if email.is_some()
                    && card_use.as_ref().is_some_and(|(_, answer)| {
                        *answer == crate::storage::federated_store::commit::Answer::AllowOnce
                    }) {
                    crate::transport::DispatchConsent::ApprovedCard
                } else {
                    crate::transport::DispatchConsent::None
                },
                vendor_approval: Default::default(),
            })
        })();
        if reauthorized {
            return result;
        }
        if let Err(denial) = &result {
            self.audit_decision_with_rules(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                None,
                gate_for_denial(denial),
                "deny",
                denial.reason_code(),
                None,
                Some(DecisionRuleAudit {
                    agent_id: None,
                    targets,
                    winners: matches.as_ref(),
                    rule_id: matches
                        .as_ref()
                        .filter(|_| matches!(denial, Denial::Policy(PolicyDenial::TargetDenied)))
                        .and_then(TargetRuleMatches::first_deny)
                        .map(|rule| rule.rule_id.as_str()),
                    held_request_id: held_request_id.as_deref(),
                }),
            );
        }
        result
    }

    pub(super) fn append_reservation_audit(
        &self,
        reservation: &Reservation,
        record: &AuditRecord,
        usage: Option<&crate::usage::Report<'_>>,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.append_reservation_audit_with_rules(reservation, record, Default::default(), usage)
    }

    pub(super) fn append_reservation_audit_with_rules(
        &self,
        reservation: &Reservation,
        record: &AuditRecord,
        rules: crate::storage::RuleAudit<'_>,
        usage: Option<&crate::usage::Report<'_>>,
    ) -> Result<(), cortexkit_store::StoreError> {
        if let Some(caller) = &reservation.federated_caller {
            self.store.append_audit_federated(
                record,
                reservation.scope.as_ref(),
                reservation.relay_origin.as_ref(),
                caller,
                reservation.federated_row_id.as_deref(),
                reservation.federated_card_ref.as_deref(),
                rules,
                usage,
            )
        } else {
            self.store.append_audit_relayed(
                record,
                reservation.scope.as_ref(),
                reservation.relay_origin.as_ref(),
                reservation.on_behalf_of_agent.as_deref(),
                rules,
                usage,
            )
        }
    }
}
