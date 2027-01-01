//! Dispatch preparation, credential resolution, outcome reporting and governance audit records.

use super::*;
use crate::credentials::ConnectionCredentialBinding;
use crate::storage::target_rules::TargetRuleMatches;
use crate::storage::RuleAudit;
use crate::targets::Target;

pub(super) fn email_sign_ins_denial(error: CredentialError) -> Denial {
    match error {
        CredentialError::Transient(reason) => {
            Denial::Credential(CredentialDenial::Transient(reason))
        }
        CredentialError::Permanent(_) | CredentialError::AuthRequired => {
            Denial::EmailSenderUnverified
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct DecisionRuleAudit<'a> {
    pub agent_id: Option<&'a str>,
    pub targets: &'a [Target],
    pub winners: Option<&'a TargetRuleMatches>,
    pub rule_id: Option<&'a str>,
    pub held_request_id: Option<&'a str>,
}

const NON_INVOKE_GATE: &str = "diagnostic";

fn decision_gate(request: &AuthorizationRequest, gate: &str) -> String {
    if request.authority_kind == AUTHORITY_INVOKE
        && request.diagnostic_tool == "invoke"
        && request.origin == RequestOrigin::Ordinary
        && request.federated_search.is_none()
    {
        gate.into()
    } else {
        NON_INVOKE_GATE.into()
    }
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    pub(super) fn verified_email_sender(
        &self,
        connection: &ConnectionRecord,
    ) -> Result<crate::email::Account, Denial> {
        let id = self
            .store
            .connection_credential_reference(&connection.principal, &connection.connection_id)
            .map_err(|_| Denial::StoreFailure)?
            .ok_or(Denial::EmailSenderUnverified)?;
        self.credential_source
            .email_sign_ins()
            .map_err(email_sign_ins_denial)?
            .into_iter()
            .find(|row| row.credential_id.as_deref() == Some(&id))
            .and_then(|row| row.account())
            .ok_or(Denial::EmailSenderUnverified)
    }

    /// Dispatch an authorized reservation after confirming its target is
    /// still current. A failed check refuses the call as not sent, audited
    /// like every other pre-dispatch refusal. Used by facade invokes and by
    /// approved requests, which may run long after they were raised.
    pub(super) fn dispatch_checked(&self, reservation: &Reservation) -> DispatchOutcome {
        if let Err(denial) =
            self.check_bot_dispatch(&reservation.principal, &reservation.connection_id, true)
        {
            return self
                .deny_before_transmit(reservation, denial.reason_code().into())
                .with_read_retryable(denial.clears_by_waiting());
        }
        if let Some(outcome) = self.check_dispatch_plugin_recovery(reservation, false) {
            return outcome;
        }
        if let Some(check) = &self.freshness_check {
            if let Err((code, message)) = check(reservation) {
                let mut outcome = self.refuse_before_transmit(reservation, &code, &message);
                if code == CREDENTIAL_HOME_UNREACHABLE {
                    // The same answer as when the call itself reads the credential.
                    outcome.retryability = Retryability::AutoRetryable;
                }
                return outcome;
            }
        }
        self.revalidate_and_dispatch(reservation)
    }

    pub(super) fn report_unsent_plane_allow(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        args_hash: &str,
        decision_id: &str,
        denial: &Denial,
    ) {
        let Some(plane) = self.decision_plane.as_ref() else {
            return;
        };
        let report = OutcomeReport {
            decision_id: decision_id.into(),
            terminal: OutcomeTerminal::Refused {
                reason: denial.reason_code().into(),
            },
        };
        if !(0..OUTCOME_REPORT_ATTEMPTS).any(|_| plane.report_outcome(&report).is_ok()) {
            self.audit_authorization_decision(
                request,
                args_hash,
                Some(connection),
                Some(action),
                None,
                "decision_plane",
                "deny",
                "outcome_report_failed",
                None,
            );
        }
    }

    /// Nothing was sent, so undo the dispatch marker `pre_transmit` wrote.
    /// Without this a transient credential refusal could not release its
    /// receipt claim for a same-nonce retry.
    pub(super) fn abandon_marked_transmit(&self, reservation: &Reservation) {
        if let Some(seams) = self.seams.as_ref() {
            seams.abandon_transmit(reservation);
        }
    }

    /// Everything dispatch needs before it may claim: the connection, what it
    /// presents to the vendor, and for a vault-bound credential the secret
    /// itself. On a refusal the reservation is abandoned unclaimed, so an
    /// approval behind it is not consumed, and the returned outcome says why.
    pub(super) fn prepare_dispatch_credential(
        &self,
        reservation: &Reservation,
        github_bot: bool,
    ) -> Result<PreparedCredential, Box<DispatchOutcome>> {
        let refuse = |denial: CredentialDenial| {
            self.abandon_unsent_reservation(reservation);
            let reason = denial.reason_code().to_string();
            let outcome = self.dispatch_credential_denial(reservation, denial);
            Box::new(self.maybe_report_decision_outcome(
                reservation,
                outcome,
                OutcomeTerminal::Refused { reason },
            ))
        };
        let connection = match self
            .store
            .connection_for_dispatch(&reservation.principal, &reservation.connection_id)
        {
            Ok(Some((connection, false))) => connection,
            Ok(Some((_, true))) => {
                return Err(Box::new(self.deny_before_transmit(
                    reservation,
                    "aborted_stale_authorization".into(),
                )));
            }
            Ok(None) => return Err(refuse(CredentialDenial::Missing)),
            Err(error) => {
                // A failed read is not a missing credential: the connection
                // may be fine, and a retry can succeed.
                tracing::error!(
                    target: "governance",
                    connection_id = %reservation.connection_id,
                    %error,
                    "connection unreadable at dispatch"
                );
                self.abandon_unsent_reservation(reservation);
                self.audit_dispatch_denial(reservation, "store_failure");
                return Err(Box::new(self.maybe_report_decision_outcome(
                    reservation,
                    DispatchOutcome::not_sent(
                        reservation,
                        "store_failure".to_string(),
                        "the connection could not be read".to_string(),
                        Retryability::AutoRetryable,
                    ),
                    OutcomeTerminal::Refused {
                        reason: "store_failure".to_string(),
                    },
                )));
            }
        };
        let material = self.credential_material(&connection).map_err(refuse)?;
        // A bot whose App handle was removed cannot use the connection's
        // regular vault binding in its place.
        if github_bot && !matches!(material, CredentialMaterial::GithubApp) {
            return Err(refuse(CredentialDenial::Missing));
        }
        let email_sender = reservation
            .target_rule_check
            .as_ref()
            .and_then(|check| check.email_sender.as_ref());
        if let Some(sender) = email_sender {
            if self.verified_email_sender(&connection).as_ref() != Ok(sender)
                || !matches!(&material, CredentialMaterial::Bound(ConnectionCredentialBinding::Reference(id)) if id == &sender.credential_id)
            {
                return Err(Box::new(self.deny_before_transmit(
                    reservation,
                    "email_sender_unverified".into(),
                )));
            }
        }
        let vault_credential = match &material {
            CredentialMaterial::Bound(handle) => {
                match if let Some(sender) = email_sender {
                    self.credential_source.get_for_email_account(sender)
                } else {
                    handle.resolve(self.credential_source.as_ref())
                } {
                    Ok(credential) => Some(credential),
                    Err(error) => {
                        self.abandon_unsent_reservation(reservation);
                        if error
                            == CredentialError::Transient(TransientCredentialError::HomeUnreachable)
                        {
                            // The next check of the connection then tells the
                            // person, long before its regular turn.
                            if let Some(observer) = &self.call_observer {
                                observer(
                                    &reservation.principal,
                                    &reservation.connection_id,
                                    CallEnd::NotSent,
                                );
                            }
                        }
                        let denial = credential_denial(&error);
                        self.audit_dispatch_denial_with_fingerprint(
                            reservation,
                            denial.reason_code(),
                            &handle.fingerprint(),
                            None,
                        );
                        // A transient vault failure is worth retrying: this
                        // runs before the claim, so the approval behind the
                        // reservation, if any, was not consumed and a retry
                        // can still use it. A permanent failure stays terminal.
                        let retryability = if matches!(error, CredentialError::Transient(_)) {
                            Retryability::AutoRetryable
                        } else {
                            Retryability::Terminal
                        };
                        return Err(Box::new(self.maybe_report_decision_outcome(
                            reservation,
                            DispatchOutcome {
                                retry_after_ms: None,
                                error_signal: None,
                                rejected_query: None,
                                service_message: None,
                                scope_challenge: None,
                                unknown_cause: None,
                                reconciliation: None,
                                reservation_id: reservation.reservation_id.clone(),
                                transmission: TransmissionState::NotSent,
                                retryability,
                                read_retry_override: None,
                                saved_email_rule: None,
                                outcome: TransportOutcome::NotSent {
                                    code: denial.reason_code().to_string(),
                                    message: self.store.no_credential_text(
                                        &connection.principal,
                                        &connection.connection_id,
                                        &connection.app_key,
                                        &error,
                                    ),
                                },
                            },
                            OutcomeTerminal::Refused {
                                reason: denial.reason_code().to_string(),
                            },
                        )));
                    }
                }
            }
            CredentialMaterial::Waived | CredentialMaterial::GithubApp => None,
        };
        if email_sender
            .is_some_and(|sender| self.verified_email_sender(&connection).as_ref() != Ok(sender))
        {
            return Err(Box::new(self.deny_before_transmit(
                reservation,
                "email_sender_unverified".into(),
            )));
        }
        Ok(PreparedCredential {
            connection,
            material,
            vault_credential,
        })
    }
    /// Refuse an authorized reservation before anything is transmitted, with
    /// `code` and `message`, audited like every other pre-dispatch refusal.
    /// For checks the caller runs between authorization and dispatch.
    pub(crate) fn refuse_before_transmit(
        &self,
        reservation: &Reservation,
        code: &str,
        message: &str,
    ) -> DispatchOutcome {
        self.deny_before_transmit_with_message(reservation, code.into(), message, None)
    }

    fn check_dispatch_plugin_recovery(
        &self,
        reservation: &Reservation,
        marked_transmit: bool,
    ) -> Option<DispatchOutcome> {
        if reservation.principal != crate::storage::catalog_plugins::OWNER
            || !self
                .store
                .catalog_plugin_awaiting_recovery(&reservation.connection_id)
        {
            return None;
        }
        if marked_transmit {
            self.abandon_marked_transmit(reservation);
        }
        Some(self.deny_before_transmit(
            reservation,
            Denial::PluginToolUnavailable.reason_code().into(),
        ))
    }

    pub(super) fn check_dispatch_fences(
        &self,
        reservation: &Reservation,
        marked_transmit: bool,
    ) -> Option<DispatchOutcome> {
        if let Err(denial) =
            self.check_bot_dispatch(&reservation.principal, &reservation.connection_id, true)
        {
            if marked_transmit {
                self.abandon_marked_transmit(reservation);
            }
            return Some(
                self.deny_before_transmit(reservation, denial.reason_code().into())
                    .with_read_retryable(denial.clears_by_waiting()),
            );
        }
        let Some(denial) = self.dispatch_guard_denial(&reservation.connection_id) else {
            // A reservation can outlive a claim handover while preparing its
            // credential. Do not send on a new session that has not drained.
            if reservation.relies_on_gated_grant && !self.standing_allows_ready() {
                if marked_transmit {
                    self.abandon_marked_transmit(reservation);
                }
                return Some(
                    self.deny_before_transmit(reservation, "aborted_stale_authorization".into()),
                );
            }
            return self.check_dispatch_plugin_recovery(reservation, marked_transmit);
        };
        if marked_transmit {
            self.abandon_marked_transmit(reservation);
        }
        self.abandon_unsent_reservation(reservation);
        let code = denial.reason_code();
        let message = match &denial {
            Denial::GithubWatchNotHeld { state } => {
                format!("GitHub watch role not held: {state}")
            }
            Denial::RequestDeadlineExceeded => REQUEST_DEADLINE_MESSAGE.into(),
            _ => code.into(),
        };
        self.audit_dispatch_denial(reservation, code);
        Some(
            self.maybe_report_decision_outcome(
                reservation,
                DispatchOutcome::not_sent(
                    reservation,
                    code.into(),
                    message,
                    Retryability::Terminal,
                )
                .with_read_retryable(true),
                OutcomeTerminal::Refused {
                    reason: code.into(),
                },
            ),
        )
    }

    /// Judge a claimed call once more, after its wait for the connection and
    /// before anything is sent: the fences, the rows a GitHub facade call
    /// captured, and everything the claim checked. Reads are judged like
    /// writes, as the claim judges them. A refusal undoes the claim, so an
    /// approval behind the call stays usable by a retry with valid authority.
    pub(super) fn recheck_before_send(
        &self,
        reservation: &Reservation,
        connection: &ConnectionRecord,
        run_deadline_ms: Option<u64>,
    ) -> Option<DispatchOutcome> {
        let outcome = self.authority_lost_before_send(reservation, connection, run_deadline_ms)?;
        let target_denied = matches!(&outcome.outcome,
            TransportOutcome::NotSent { code, .. } if code == TARGET_DENIED_CODE);
        let mail_limited = matches!(&outcome.outcome,
            TransportOutcome::NotSent { code, .. } if code == crate::mail_limit::LIMITED_CODE);
        if let Err(error) = self.store.undo_unsent_claim(
            &reservation.principal,
            &reservation.reservation_id,
            &reservation.request_id,
            &reservation.approved_args,
            target_denied,
            mail_limited,
        ) {
            tracing::error!(
                target: "governance",
                reservation_id = %reservation.reservation_id,
                %error,
                "could not undo the claim of an unsent reservation; an approval behind it stays consumed"
            );
        }
        Some(outcome)
    }

    fn authority_lost_before_send(
        &self,
        reservation: &Reservation,
        connection: &ConnectionRecord,
        run_deadline_ms: Option<u64>,
    ) -> Option<DispatchOutcome> {
        // The fences can block on the residence lookup while grants and
        // policies change, so the local rows are judged after them.
        if let Some(outcome) =
            self.check_dispatch_fences(reservation, reservation.receipt.is_some())
        {
            return Some(outcome);
        }
        if let Some(outcome) = self.check_run_deadline(reservation, run_deadline_ms) {
            return Some(outcome);
        }
        if let Some(outcome) = self.revalidate_receipt_authority(reservation, connection) {
            self.abandon_marked_transmit(reservation);
            return Some(outcome);
        }
        if reservation.receipt.is_some() {
            let stale = self
                .store
                .marked_write_staleness(reservation, self.now_ms())
                .unwrap_or(Some("authorization_snapshot_stale"));
            if let Some(dimension) = stale {
                self.abandon_marked_transmit(reservation);
                return Some(
                    self.deny_before_transmit(
                        reservation,
                        format!("stale_authority{{{dimension}}}"),
                    ),
                );
            }
        }
        let loss = self.with_claim_terms(reservation, |terms| {
            self.store.recheck_claimed_reservation(
                &reservation_record(reservation),
                self.now_ms(),
                terms,
            )
        });
        let outcome = match loss {
            Ok(None) => return None,
            Ok(Some(loss)) => self.refuse_lost_authority(reservation, loss, false),
            Err(error) => {
                tracing::error!(
                    target: "governance",
                    reservation_id = %reservation.reservation_id,
                    %error,
                    "reservation authority unreadable before sending"
                );
                self.refuse_store_failure(reservation, "the call's authority could not be read")
            }
        };
        self.abandon_marked_transmit(reservation);
        Some(outcome)
    }

    /// Refuse a call whose run has ended. The run's expiry was read when the
    /// call was admitted, and preparing a token or waiting for the connection
    /// can outlast it.
    pub(super) fn check_run_deadline(
        &self,
        reservation: &Reservation,
        run_deadline_ms: Option<u64>,
    ) -> Option<DispatchOutcome> {
        let deadline = run_deadline_ms?;
        if u64::try_from(self.now_ms()).is_ok_and(|now| now < deadline) {
            return None;
        }
        self.abandon_marked_transmit(reservation);
        Some(self.deny_before_transmit(reservation, crate::scope::SCOPE_ENDED.into()))
    }

    /// Call `judge` with what this reservation is judged against. The claim
    /// and the recheck before sending both use it, so they judge alike.
    pub(super) fn with_claim_terms<R>(
        &self,
        reservation: &Reservation,
        judge: impl FnOnce(crate::storage::ClaimTerms<'_>) -> R,
    ) -> R {
        let read_setting_call =
            reservation
                .federated_read_setting
                .as_ref()
                .map(|(owner, subject)| {
                    federated_invoke::federated_read_call(
                        reservation
                            .federated_caller
                            .as_ref()
                            .expect("federated read reservation has a caller"),
                        owner,
                        subject,
                    )
                });
        let targeted_call = reservation
            .target_rule_check
            .as_ref()
            .and(reservation.federated_caller.as_ref())
            .map(|caller| {
                federated_invoke::federated_invoke_call(
                    caller,
                    &reservation.principal,
                    &reservation.connection_id,
                    if reservation.risk == Risk::Read {
                        "read"
                    } else {
                        "write"
                    },
                )
            });
        judge(crate::storage::ClaimTerms {
            consumed_search_use: reservation.federated_search_use,
            federated: read_setting_call
                .as_ref()
                .map(|call| (call, Some(&self.safety_settings)))
                .or_else(|| targeted_call.as_ref().map(|call| (call, None))),
            target_rules: reservation.target_rule_check.as_ref(),
            held_call: self.caller.program(),
            mail_agents: &crate::mail_limit::agents(
                reservation.scope.as_ref(),
                reservation.on_behalf_of_agent.as_deref(),
                reservation.federated_caller.as_ref(),
            ),
        })
    }

    /// Refuse a call whose reservation no longer has its authority, audited
    /// and reported as not sent. `expired` says the reservation's own window
    /// closed before it was claimed.
    pub(super) fn refuse_lost_authority(
        &self,
        reservation: &Reservation,
        loss: crate::storage::AuthorityLoss,
        expired: bool,
    ) -> DispatchOutcome {
        match loss {
            crate::storage::AuthorityLoss::TargetDenied(rule_id) => {
                return self.deny_before_transmit_with_message(
                    reservation,
                    TARGET_DENIED_CODE.into(),
                    TARGET_DENIED_MESSAGE,
                    Some(rule_id),
                );
            }
            crate::storage::AuthorityLoss::FederatedDenied => {
                return self.refuse_before_transmit(
                    reservation,
                    "consent_denied",
                    "a standing denial forbids this paired call",
                );
            }
            crate::storage::AuthorityLoss::Mail(refusal) => {
                if refusal == crate::mail_limit::Refusal::Unknown {
                    self.audit_dispatch_denial(reservation, refusal.code());
                    return DispatchOutcome::not_sent(
                        reservation,
                        refusal.code().into(),
                        refusal.message().into(),
                        Retryability::AutoRetryable,
                    )
                    .with_read_retryable(true);
                }
                return self.refuse_before_transmit(reservation, refusal.code(), refusal.message());
            }
            crate::storage::AuthorityLoss::Stale => {}
        }
        let (reason, message, terminal) = if expired {
            (
                "reservation_expired",
                "reservation expired",
                OutcomeTerminal::Expired,
            )
        } else {
            (
                "aborted_stale_authorization",
                "authorization changed before dispatch",
                OutcomeTerminal::Refused {
                    reason: "stale_authorization".to_string(),
                },
            )
        };
        self.audit_dispatch_denial(reservation, reason);
        self.maybe_report_decision_outcome(
            reservation,
            DispatchOutcome::not_sent(
                reservation,
                reason.to_string(),
                message.to_string(),
                Retryability::Terminal,
            )
            .with_read_retryable(expired),
            terminal,
        )
    }

    /// Refuse a call whose authority the store could not judge. A retry can
    /// succeed.
    pub(super) fn refuse_store_failure(
        &self,
        reservation: &Reservation,
        message: &str,
    ) -> DispatchOutcome {
        self.abandon_unsent_reservation(reservation);
        self.audit_dispatch_denial(reservation, "store_failure");
        self.maybe_report_decision_outcome(
            reservation,
            DispatchOutcome::not_sent(
                reservation,
                "store_failure".to_string(),
                message.to_string(),
                Retryability::AutoRetryable,
            ),
            OutcomeTerminal::Refused {
                reason: "store_failure".to_string(),
            },
        )
    }

    pub(super) fn deny_before_transmit(
        &self,
        reservation: &Reservation,
        code: String,
    ) -> DispatchOutcome {
        self.deny_before_transmit_with_message(
            reservation,
            code,
            "authority changed before transmission",
            None,
        )
    }

    fn deny_before_transmit_with_message(
        &self,
        reservation: &Reservation,
        code: String,
        message: &str,
        rule_id: Option<String>,
    ) -> DispatchOutcome {
        self.abandon_unsent_reservation(reservation);
        self.audit_dispatch_denial_with_fingerprint(
            reservation,
            &code,
            &reservation.credential_fingerprint,
            rule_id,
        );
        self.maybe_report_decision_outcome(
            reservation,
            DispatchOutcome::not_sent(
                reservation,
                code.clone(),
                message.into(),
                Retryability::Terminal,
            ),
            OutcomeTerminal::Refused { reason: code },
        )
    }

    /// Refuse a call on a bot's connection because there is no key for it.
    /// `action` and `repository` tell the Fonso which permission is missing.
    pub(super) fn deny_without_bot_key(
        &self,
        reservation: &Reservation,
        failure: &BotCredentialFailure,
        action: &str,
        repository: &str,
        app_slug: &str,
    ) -> DispatchOutcome {
        let denial = failure.error;
        let message = match denial {
            BotCredentialDenial::NotGiven => Some(crate::github::credential::permission_not_given(
                action, repository,
            )),
            BotCredentialDenial::AppScopeUnavailable => {
                let reason = failure
                    .vault_refusal
                    .as_ref()
                    .and_then(|refusal| refusal.scope_reason.as_ref());
                Some(crate::github::credential::app_scope_unavailable(
                    reason, app_slug, action, repository,
                ))
            }
            BotCredentialDenial::Transient
                if failure
                    .vault_refusal
                    .as_ref()
                    .is_some_and(|refusal| refusal.code.as_deref() == Some("grant_paused")) =>
            {
                Some(crate::github::credential::permissions_paused(
                    action, repository,
                ))
            }
            _ => None,
        };
        let outcome = match message {
            Some(message) => self.deny_before_transmit_with_message(
                reservation,
                denial.code().into(),
                &message,
                None,
            ),
            None => self.deny_before_transmit(reservation, denial.code().into()),
        };
        outcome.with_read_retryable(denial.read_retryable())
    }

    pub(super) fn maybe_report_decision_outcome(
        &self,
        reservation: &Reservation,
        outcome: DispatchOutcome,
        terminal: OutcomeTerminal,
    ) -> DispatchOutcome {
        let Some(decision_id) = reservation.decision_id.as_ref() else {
            return outcome;
        };
        let Some(plane) = self.decision_plane.as_ref() else {
            return outcome;
        };
        let report = OutcomeReport {
            decision_id: decision_id.clone(),
            terminal,
        };
        // Count what actually happened rather than reporting the constant. The
        // two agree today only because the loop always runs to exhaustion
        // before reaching the audit — a coupling nothing enforces, so the first
        // early `break` (a permanent error not worth retrying, say) would leave
        // the audit claiming three attempts for a report tried once. An audit
        // row is read during reconciliation with the decision plane, where the
        // number of attempts is evidence about how hard the outcome was chased.
        let mut last_error = None;
        let mut attempts = 0_i64;
        for _ in 0..OUTCOME_REPORT_ATTEMPTS {
            attempts += 1;
            match plane.report_outcome(&report) {
                Ok(()) => return outcome,
                Err(error) => last_error = Some(error),
            }
        }
        let detail = last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        if let Err(error) = self.store.append_audit(&AuditRecord {
            risk: Some(risk_str(reservation.risk).to_string()),
            severity: Some(reservation.severity.as_str().to_string()),
            args_redaction_summary: Some(format!("decision_id:{decision_id}; detail:{detail}")),
            outcome: Some("report_failed".to_string()),
            credential_fingerprint: Some(reservation.credential_fingerprint.clone()),
            attempt_no: Some(attempts),
            idempotency_key_fingerprint: self.receipt_request_fingerprint(reservation),
            ..AuditRecord::for_reservation(
                reservation,
                if matches!(
                    report.terminal,
                    OutcomeTerminal::Executed { .. } | OutcomeTerminal::OutcomeUnknown { .. }
                ) {
                    "allow"
                } else {
                    "deny"
                },
                "outcome_report_failed",
                "decision_plane",
            )
        }) {
            tracing::error!(
                target: "governance",
                principal = %reservation.principal,
                actor = %reservation.actor,
                request_id = %reservation.request_id,
                %error,
                "audit append failed: outcome_report_failed"
            );
        }
        outcome
    }

    /// True when the vendor's reviewed manifest declares `auth.mode = none`.
    ///
    /// Delegates to the store rather than re-deriving it, because the ceremony
    /// asks the same question when deciding whether to demand a credential reference. Two
    /// implementations of "does this vendor need a credential" can drift, and
    /// the drift would be silent and asymmetric: an enrollment that skipped the
    /// credential while dispatch still demanded one produces a permanently unusable
    /// connection, and the reverse would call a credentialed vendor
    /// anonymously.
    ///
    /// A manifest that cannot be read or parsed reports `false` — requiring a
    /// credential — so a catalog problem can never widen access.
    fn manifest_is_credential_free(&self, app_key: &str) -> bool {
        self.store
            .manifest_requires_no_credential(app_key)
            .unwrap_or(false)
    }

    /// What a call on this connection must present to the vendor: either the
    /// stored vault reference, or the waiver for a vendor that needs none.
    ///
    /// Authorization and dispatch both ask this question, and this is the only
    /// place either of them answers it. Two implementations would drift, and
    /// the drift is silent in both directions: a dispatch that demanded a
    /// credential an enrollment never stored leaves a connectable vendor
    /// permanently uncallable, and the reverse calls a credentialed vendor
    /// anonymously.
    ///
    /// Only the vendor's REVIEWED MANIFEST may waive the credential. A missing
    /// binding alone never permits anonymous access: the manifest must declare
    /// no auth or an optional key. If an optional key is bound, it must resolve;
    /// a vault failure must not silently downgrade that connection to anonymous.
    pub(super) fn credential_material(
        &self,
        connection: &ConnectionRecord,
    ) -> Result<CredentialMaterial, CredentialDenial> {
        if self.manifest_is_credential_free(&connection.app_key) {
            return Ok(CredentialMaterial::Waived);
        }
        if !connection.has_credential_binding
            && self
                .store
                .manifest_has_optional_credential(&connection.app_key)
                .unwrap_or(false)
        {
            return Ok(CredentialMaterial::Waived);
        }
        if let Some(seams) = &self.seams {
            match seams.handle_row(connection) {
                // A GitHub App uses a key for the specific request, not the
                // connection's vault-reference binding resolver.
                Ok(Some(_)) => return Ok(CredentialMaterial::GithubApp),
                Err(error) => {
                    tracing::error!(target: "governance", ?error, "handle authority unreadable");
                    return Err(CredentialDenial::StoreUnavailable);
                }
                Ok(None) => {}
            }
        }
        match self
            .store
            .connection_credential_binding(&connection.principal, &connection.connection_id)
        {
            Ok(Some(binding)) => Ok(CredentialMaterial::Bound(binding)),
            Ok(None) => Err(CredentialDenial::Missing),
            Err(error) => {
                tracing::error!(
                    target: "governance",
                    %error,
                    "connection credential binding unreadable"
                );
                Err(CredentialDenial::StoreUnavailable)
            }
        }
    }

    pub(super) fn prepare_github_bot_leg(
        &self,
        reservation: &Reservation,
        handle: &HandleAuthority,
        leg: GithubBotLeg<'_>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        let tokens = self
            .github_policy_tokens
            .as_ref()
            .ok_or(BotCredentialDenial::Transient)?;
        let identity = std::str::from_utf8(&handle.credential_reference)
            .map_err(|_| BotCredentialDenial::Permanent)?;
        let suffix = reservation.action == "github.repo.get"
            && reservation
                .args
                .get("path")
                .is_some_and(|path| path.as_str() != Some(""));
        let result = if suffix {
            // The root kind does not cover suffixes. The vault refusal logs
            // the selected policy kind, not the concrete request path.
            tokens.prepare_repo_get_suffix(
                leg.agent,
                identity,
                leg.repository,
                &reservation.args,
                leg.binding,
            )
        } else {
            let kind = if reservation.action == "github.issue.search" {
                crate::github::reads::ISSUE_SEARCH_KIND
            } else {
                crate::github::facade::effects::vocabulary_kind(&reservation.action)
            };
            tokens
                .prepare(leg.agent, identity, kind, leg.repository, leg.binding)
                .map_err(|failure| {
                    crate::github::credential::RepoGetFailure::new(failure, Some(kind.to_owned()))
                })
        };
        result.map_err(|error| {
            // Keep the vault's reason for operators without adding it to
            // the caller's reply.
            if let Some(refusal) = &error.failure.vault_refusal {
                self.github_vault_refusals.log(
                    leg.handle,
                    &reservation.action,
                    error.policy_kind.as_deref(),
                    leg.repository,
                    refusal,
                );
            }
            error.failure
        })
    }

    /// The vocabulary's action for a read on a bot's connection, and the
    /// repository on the authorized wire request.
    pub(super) fn handle_read_target(
        reservation: &Reservation,
    ) -> Result<(&str, String), BotCredentialDenial> {
        use BotCredentialDenial::KindNotServed;
        if reservation.action != "github.issue.search" {
            let owner = reservation.args["owner"].as_str().ok_or(KindNotServed)?;
            let repo = reservation.args["repo"].as_str().ok_or(KindNotServed)?;
            let repository = crate::github::canonical_repository(&format!("{owner}/{repo}"));
            return Ok((&reservation.action, repository));
        }
        // Only a single repository can be narrowed here. The bot search
        // path splits multi-repository searches into explicit bot legs.
        let repositories = reservation.args["repositories"]
            .as_array()
            .ok_or(KindNotServed)?;
        let [repository] = repositories.as_slice() else {
            return Err(KindNotServed);
        };
        let repository = repository.as_str().ok_or(KindNotServed)?;
        Ok((
            crate::github::reads::ISSUE_SEARCH_KIND,
            crate::github::canonical_repository(repository),
        ))
    }

    pub(super) fn prepare_non_bot_handle_read(
        &self,
        reservation: &Reservation,
        connection: &ConnectionRecord,
        handle: &HandleAuthority,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        use BotCredentialDenial::{KindNotServed, Permanent, Transient};
        if !handle.enabled {
            return Err(Permanent.into());
        }
        // Use the repository on the authorized wire request, not the caller's
        // principal or an installation-wide binding. Poll grants do not run
        // the invoke resolver, so check the repository's handle here too.
        let (kind, repository) = Self::handle_read_target(reservation)?;
        crate::github::resolver::split_repository(&repository).map_err(|_| KindNotServed)?;
        let bound = self
            .store
            .github_handle_connection_for_repo(&repository)
            .map_err(|_| Transient)?;
        if !bound.is_some_and(|(principal, id)| {
            principal == connection.principal && id == connection.connection_id
        }) {
            return Err(KindNotServed.into());
        }
        let identity = std::str::from_utf8(&handle.credential_reference).map_err(|_| Permanent)?;
        if identity != crate::github::credential::app_reference(&handle.app_handle_id) {
            return Err(Permanent.into());
        }
        let tokens = self.github_policy_tokens.as_ref().ok_or(Transient)?;
        let token = tokens.prepare_handle_read(
            &handle.agent_id,
            identity,
            kind,
            &repository,
            &reservation.args,
        )?;
        // The mint can outlast the handle or repository binding that selected it.
        let current = self
            .seams
            .as_ref()
            .expect("handle came from seams")
            .handle_row(connection)
            .map_err(|_| Transient)?;
        if current.as_ref() != Some(handle) {
            return Err(Transient.into());
        }
        Ok(token)
    }

    pub(super) fn resolve_credential(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
    ) -> Result<(String, ResolvedCredential), Denial> {
        if let Some(seams) = &self.seams {
            if let Some(handle) = seams.handle_row(connection)? {
                let encoded = serde_json::to_vec(&(
                    &handle.credential_reference,
                    handle.credential_generation,
                ))
                .map_err(|_| Denial::StoreFailure)?;
                return Ok((fingerprint(&encoded), ResolvedCredential::anonymous()));
            }
            if request.origin == RequestOrigin::Facade {
                return Err(Denial::Credential(CredentialDenial::Missing));
            }
        }
        let handle = match self
            .credential_material(connection)
            .map_err(Denial::Credential)?
        {
            CredentialMaterial::GithubApp => {
                return Err(Denial::Credential(CredentialDenial::Missing))
            }
            CredentialMaterial::Waived => {
                return Ok((
                    anonymous_credential_fingerprint(),
                    ResolvedCredential::anonymous(),
                ));
            }
            CredentialMaterial::Bound(handle) => handle,
        };
        let handle_fingerprint = handle.fingerprint();
        // Authorization binds the reservation to the reference, not a token
        // snapshot. Read the vault only at dispatch so rotation or revocation
        // since authorization is observed before sending to the vendor.
        Ok((handle_fingerprint, ResolvedCredential::anonymous()))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn audit_authorization_decision(
        &self,
        request: &AuthorizationRequest,
        args_hash: &str,
        connection: Option<&ConnectionRecord>,
        action: Option<&CatalogAction>,
        grant: Option<&GrantRecord>,
        gate: &str,
        decision: &str,
        reason: &str,
        credential_fingerprint: Option<String>,
    ) {
        self.audit_decision_with_rules(
            request,
            args_hash,
            connection,
            action,
            grant,
            gate,
            decision,
            reason,
            credential_fingerprint,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn audit_decision_with_rules(
        &self,
        request: &AuthorizationRequest,
        args_hash: &str,
        connection: Option<&ConnectionRecord>,
        action: Option<&CatalogAction>,
        grant: Option<&GrantRecord>,
        gate: &str,
        decision: &str,
        reason: &str,
        credential_fingerprint: Option<String>,
        rules: Option<DecisionRuleAudit<'_>>,
    ) {
        let grant_id = grant.map(|value| value.grant_id.as_str());
        let record = AuditRecord {
            principal: connection
                .map(|value| value.principal.clone())
                .unwrap_or_else(|| request.principal.clone()),
            actor: request.actor.clone(),
            acting_principal: request.principal.clone(),
            agent_id: match rules {
                Some(rules) => rules.agent_id.map(str::to_string),
                None => request.local_rule_holder().agent_id().map(str::to_string),
            },
            app_handle_id: if request.origin == RequestOrigin::Facade {
                request.bound_agent_handle.clone()
            } else {
                None
            },
            agent_handle: request.bound_agent_handle.clone(),
            connection_id: connection.map(|value| value.connection_id.clone()),
            app_key: connection.map(|value| value.app_key.clone()),
            action: Some(request.action.clone()),
            risk: action.map(|value| value.risk.clone()),
            severity: action
                .and_then(|action| {
                    connection.and_then(|connection| {
                        effective_severity(action, &connection.app_key, &self.store).ok()
                    })
                })
                .map(|severity| severity.as_str().to_string()),
            decision: decision.to_string(),
            reason_code: reason.to_string(),
            gate: Some(decision_gate(request, gate)),
            args_redaction_summary: Some(target_audit_summary(
                args_hash,
                grant_id,
                rules.map_or(&[], |rules| rules.targets),
                rules.and_then(|rules| rules.winners),
            )),
            outcome: None,
            latency_ms: None,
            request_id: Some(request.request_id.clone()),
            credential_fingerprint,
            provider_account_fingerprint: None,
            attempt_no: Some(1),
            vendor_request_id: None,
            idempotency_key_fingerprint: None,
            response_class: grant.map(|value| value.authority_kind.clone()),
            reconciliation_of: None,
        };
        let answered_card = request.federated_answer.as_ref().filter(|(card, _)| {
            connection.zip(action).is_some_and(|(connection, action)| {
                card.binds_invoke(connection, action, args_hash)
            })
        });
        let pins = RuleAudit {
            rule_id: rules.and_then(|rules| rules.rule_id),
            held_request_id: rules
                .and_then(|rules| rules.held_request_id)
                .or_else(|| answered_card.map(|(card, _)| card.id.as_str())),
        };
        let result = if let Some(caller) = request.federated_caller.as_ref() {
            self.store.append_audit_federated(
                &record,
                request.scope.as_ref(),
                request.relay_origin.as_ref(),
                caller,
                request.federated_row_id.as_deref(),
                request
                    .federated_card_ref
                    .as_deref()
                    .or_else(|| answered_card.and_then(|(card, _)| card.card_ref.as_deref())),
                pins,
                None,
            )
        } else {
            self.store.append_audit_relayed(
                &record,
                request.scope.as_ref(),
                request.relay_origin.as_ref(),
                request.on_behalf_of_agent.as_deref(),
                pins,
                None,
            )
        };
        if let Err(error) = result {
            tracing::error!(
                target: "governance",
                %decision,
                %reason,
                principal = %connection.map(|value| value.principal.as_str()).unwrap_or(&request.principal),
                actor = %request.actor,
                acting_principal = %request.principal,
                request_id = %request.request_id,
                action = %request.action,
                %error,
                "audit append failed: authorization"
            );
        }
    }

    pub(super) fn audit_denial(
        &self,
        request: &AuthorizationRequest,
        args_hash: &str,
        connection: Option<&ConnectionRecord>,
        action: Option<&CatalogAction>,
        grant: Option<&GrantRecord>,
        denial: &Denial,
    ) {
        self.audit_authorization_decision(
            request,
            args_hash,
            connection,
            action,
            grant,
            gate_for_denial(denial),
            "deny",
            denial.reason_code(),
            None,
        );
    }

    pub(super) fn audit_dispatch_denial(&self, reservation: &Reservation, reason: &str) {
        self.audit_dispatch_denial_with_fingerprint(
            reservation,
            reason,
            &reservation.credential_fingerprint,
            None,
        );
    }

    fn audit_dispatch_denial_with_fingerprint(
        &self,
        reservation: &Reservation,
        reason: &str,
        credential_fingerprint: &str,
        rule_id: Option<String>,
    ) {
        if let Err(error) = self.append_reservation_audit_with_rules(
            reservation,
            &AuditRecord {
                risk: Some(risk_str(reservation.risk).to_string()),
                severity: Some(reservation.severity.as_str().to_string()),
                args_redaction_summary: Some(self.dispatch_target_summary(reservation)),
                outcome: Some("not_sent".to_string()),
                credential_fingerprint: Some(credential_fingerprint.to_string()),
                attempt_no: Some(1),
                ..AuditRecord::for_reservation(reservation, "deny", reason, "dispatch")
            },
            RuleAudit {
                rule_id: rule_id.as_deref(),
                held_request_id: None,
            },
            None,
        ) {
            tracing::error!(
                target: "governance",
                %reason,
                principal = %reservation.principal,
                actor = %reservation.actor,
                request_id = %reservation.request_id,
                %error,
                "audit append failed: dispatch denial"
            );
        }
    }

    fn dispatch_credential_denial(
        &self,
        reservation: &Reservation,
        denial: CredentialDenial,
    ) -> DispatchOutcome {
        self.audit_dispatch_denial(reservation, denial.reason_code());
        DispatchOutcome::not_sent(
            reservation,
            denial.reason_code().to_string(),
            "credential could not be resolved".to_string(),
            if matches!(
                denial,
                CredentialDenial::Transient(_) | CredentialDenial::StoreUnavailable
            ) {
                Retryability::AutoRetryable
            } else {
                Retryability::Terminal
            },
        )
    }

    /// The request fingerprint of the GitHub receipt a reservation claimed, for
    /// the audit row's idempotency column. An unreadable receipt is logged and
    /// leaves the column empty rather than failing the audit write.
    fn receipt_request_fingerprint(&self, reservation: &Reservation) -> Option<String> {
        reservation.receipt.as_ref().and_then(|claim| {
            self.store
                .github_receipt(&claim.agent_id, &claim.request_nonce)
                .inspect_err(|error| {
                    tracing::error!(
                        target: "governance",
                        %error,
                        "receipt fingerprint unreadable"
                    )
                })
                .ok()
                .flatten()
                .map(|row| row.request_fingerprint)
        })
    }

    pub(super) fn audit_dispatch_result(
        &self,
        reservation: &Reservation,
        response: &TransportResponse,
        vendor_approval: Option<crate::transport::VendorApprovalEvent>,
        usage: Option<&crate::usage::Report<'_>>,
    ) {
        let outcome = match response.transmission {
            TransmissionState::NotSent => "not_sent",
            TransmissionState::Sent => {
                if response.response.is_some() {
                    "completed"
                } else {
                    "failed"
                }
            }
            TransmissionState::OutcomeUnknown => "unknown",
        };
        // Only the fixed event and the consent basis it relied on are recorded,
        // never the vendor's own approval message or form.
        let mut summary = self.dispatch_target_summary(reservation);
        if let Some(event) = vendor_approval {
            summary.push_str(&format!(
                " vendor_approval:{} consent:{}",
                event.as_str(),
                reservation.consent.as_str()
            ));
        }
        if let Err(error) = self.append_reservation_audit(
            reservation,
            &AuditRecord {
                risk: Some(risk_str(reservation.risk).to_string()),
                severity: Some(reservation.severity.as_str().to_string()),
                args_redaction_summary: Some(summary),
                outcome: Some(outcome.to_string()),
                credential_fingerprint: Some(reservation.credential_fingerprint.clone()),
                attempt_no: Some(1),
                vendor_request_id: response.vendor_request_id.clone(),
                idempotency_key_fingerprint: self.receipt_request_fingerprint(reservation),
                response_class: response.error_code.clone(),
                ..AuditRecord::for_reservation(reservation, "allow", "dispatched", "dispatch")
            },
            usage,
        ) {
            tracing::error!(
                target: "governance",
                result = ?outcome,
                principal = %reservation.principal,
                actor = %reservation.actor,
                request_id = %reservation.request_id,
                %error,
                "audit append failed: dispatch result"
            );
        }
    }

    fn dispatch_target_summary(&self, reservation: &Reservation) -> String {
        target_audit_summary(
            &reservation.approved_args_hash,
            Some(reservation.grant_id.as_str()),
            reservation
                .target_rule_check
                .as_ref()
                .map_or(&[], |check| &check.targets),
            None,
        )
    }
}

/// Only normalized targets go into the journal, never the message text.
fn target_audit_summary(
    hash: &str,
    grant_id: Option<&str>,
    targets: &[Target],
    winners: Option<&TargetRuleMatches>,
) -> String {
    let mut summary = format!("args_hash:{hash}");
    if let Some(id) = grant_id.filter(|id| id.starts_with("lg_")) {
        summary.push_str(&format!(" grant_id:{id}"));
    }
    if targets.is_empty() && !matches!(winners, Some(TargetRuleMatches::Action(Some(_)))) {
        return summary;
    }
    const LIMIT: usize = 20;
    let mut sorted: Vec<_> = targets.iter().enumerate().collect();
    sorted.sort_by(|(_, a), (_, b)| (&a.kind, &a.value).cmp(&(&b.kind, &b.value)));
    let included: Vec<_> = sorted.into_iter().take(LIMIT).map(|(index, target)| {
        let rule_id = match winners {
            Some(TargetRuleMatches::Targets(winners)) => winners[index].as_ref().map(|winner| winner.rule_id.as_str()),
            _ => None,
        };
        serde_json::json!({"kind": target.kind, "value": target.value.chars().take(254).collect::<String>(), "rule_id": rule_id})
    }).collect();
    summary.push_str(&format!(" targets:{}", serde_json::json!(included)));
    if targets.len() > LIMIT {
        summary.push_str(&format!(" targets_omitted:{}", targets.len() - LIMIT));
    }
    summary
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::manifest::TargetKind;

    #[test]
    fn audit_summary_sorts_and_caps_targets_without_moving_winners() {
        let targets: Vec<_> = (0..21)
            .rev()
            .map(|n| Target {
                kind: TargetKind::Email,
                value: format!("{n:02}{}", "🌳".repeat(260)),
            })
            .collect();
        let winners = TargetRuleMatches::Targets(
            (0..21)
                .rev()
                .map(|n| {
                    Some(crate::storage::target_rules::RuleMatch {
                        rule_id: format!("plxr_{n:02}"),
                        effect: crate::storage::target_rules::RuleEffect::Allow,
                    })
                })
                .collect(),
        );
        let summary = target_audit_summary("safe", None, &targets, Some(&winners));
        let array = summary
            .strip_prefix("args_hash:safe targets:")
            .unwrap()
            .strip_suffix(" targets_omitted:1")
            .unwrap();
        let records: Vec<crate::invoke_audit::AuditTarget> = serde_json::from_str(array).unwrap();
        assert_eq!(records.len(), 20);
        for (n, record) in records.iter().enumerate() {
            assert_eq!(record.kind, "email");
            assert_eq!(record.value, format!("{n:02}{}", "🌳".repeat(252)));
            assert_eq!(
                record.rule_id.as_deref(),
                Some(format!("plxr_{n:02}").as_str())
            );
        }
    }

    #[test]
    fn audit_gate_separates_search_and_bot_authorization_from_invoke() {
        let request = AuthorizationRequest::new("owner", "conn", "act", serde_json::json!({}));
        assert_eq!(decision_gate(&request, "credential"), "credential");
        for tool in ["web_search", "code_search", "github"] {
            let request = request.clone().with_diagnostic_tool(tool);
            assert_eq!(decision_gate(&request, "credential"), "diagnostic");
        }
    }
}
