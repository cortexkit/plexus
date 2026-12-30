//! Authorization gates for connection, catalog, grants, policy, resources and the decision plane.

use super::dispatch::DecisionRuleAudit;
use super::*;
use crate::storage::target_rules::{LocalRuleHolder, RuleOffer, TargetRuleCheck};

impl AuthorizationRequest {
    pub(crate) fn local_rule_holder(&self) -> LocalRuleHolder {
        let attributed = self.attributed_agent_id.as_deref();
        let agent = if self.origin == RequestOrigin::Facade {
            attributed
        } else {
            self.acting_agent()
                .or_else(|| {
                    self.scope
                        .as_ref()
                        .and_then(|scope| scope.agent_id.as_deref())
                })
                .or(attributed)
        };
        LocalRuleHolder::new(agent)
    }
}

/// How a connection's plugin grant stands for one Fonso.
enum PluginPair {
    AwaitingBook(String),
    /// The connection is not an installed catalog plugin.
    NotPlugin,
    Granted,
    /// No complete grant. `still_gated` means the store holds a grant that
    /// the standing-allow drain has not released yet.
    Missing {
        still_gated: bool,
    },
    /// The connection is a plugin, but the call names no acting Fonso.
    AgentRequired,
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    /// Read how the plugin installed on `connection_id` stands for `agent_id`.
    /// With `wait`, a grant still held back by the standing-allow drain waits
    /// for that drain; without it, such a grant reports as missing at once.
    fn plugin_pair(
        &self,
        connection_id: &str,
        agent_id: Option<&str>,
        wait: bool,
    ) -> Result<PluginPair, Denial> {
        use crate::storage::catalog_plugins::PluginAccessState;

        let awaiting_recovery = || self.store.catalog_plugin_awaiting_recovery(connection_id);
        if awaiting_recovery() {
            return Err(Denial::PluginToolUnavailable);
        }
        let access = || {
            self.store
                .catalog_plugin_call_access(connection_id, agent_id, wait)
                .map_err(|_| Denial::StoreFailure)
        };
        let mut current = access()?;
        if current.0 == Some(PluginAccessState::Granted) && !self.standing_allows_ready() {
            if !wait || !self.wait_for_standing_allows() {
                // Plugin installation selections have no per-call card. Treat a
                // still-gated selection as missing, but let the caller retry.
                return Ok(PluginPair::Missing { still_gated: true });
            }
            current = access()?;
        }
        if awaiting_recovery() {
            return Err(Denial::PluginToolUnavailable);
        }
        if let Some(plugin) = current.1 {
            return Ok(PluginPair::AwaitingBook(plugin));
        }
        Ok(match current.0 {
            None => PluginPair::NotPlugin,
            Some(_) if agent_id.is_none() => PluginPair::AgentRequired,
            Some(PluginAccessState::None) => PluginPair::Missing { still_gated: false },
            Some(PluginAccessState::Granted) => PluginPair::Granted,
        })
    }

    fn check_plugin_pair(&self, request: &AuthorizationRequest) -> Result<bool, Denial> {
        use crate::grant_refusal::{Cause, Layer};

        match self.plugin_pair(&request.connection_id, request.acting_agent(), true)? {
            PluginPair::NotPlugin => Ok(false),
            PluginPair::Granted => Ok(true),
            PluginPair::AgentRequired => Err(Denial::AgentScopeRequired),
            PluginPair::AwaitingBook(plugin) => Err(Denial::PluginAccessNotCheckedYet { plugin }),
            PluginPair::Missing { still_gated } => {
                let refusal = layered_grant_refusal(request, Layer::Agent, Cause::Missing);
                Err(Denial::PluginAgentGrantAbsent(if still_gated {
                    refusal.while_waiting_for_drain()
                } else {
                    refusal
                }))
            }
        }
    }

    /// Why this connection can't serve a call. A plugin without a sign-in says so
    /// by its name, because the person can repair that in a minute.
    fn connection_refusal(&self, connection: &ConnectionRecord) -> Option<Denial> {
        let reason = connection_denial(connection)?;
        if connection.status != "auth_required" {
            return Some(Denial::Connection(reason));
        }
        match self.store.is_catalog_plugin_connection(
            &connection.principal,
            &connection.connection_id,
            &connection.app_key,
        ) {
            Ok(true) => Some(Denial::Connection(ConnectionDenial::SignInNeeded {
                text: self.store.sign_in_needed_text(&connection.app_key),
            })),
            Ok(false) => Some(Denial::Connection(reason)),
            Err(_) => Some(Denial::StoreFailure),
        }
    }

    /// Whether `agent_id` may use the plugin installed on `connection_id`
    /// right now, judged by the same plugin grant a named plugin call checks
    /// before dispatch. It never waits for the standing-allow drain and
    /// records nothing; a plugin that is recovering or unreadable counts as
    /// not granted. This only describes access: each call is still
    /// authorized on its own.
    pub fn plugin_granted_now(&self, connection_id: &str, agent_id: &str) -> bool {
        matches!(
            self.plugin_pair(connection_id, Some(agent_id), false),
            Ok(PluginPair::Granted)
        )
    }

    /// Pure grant and policy evaluation shared by dispatch and restoration checks.
    pub(super) fn evaluate_authority(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        now: i64,
    ) -> Result<AuthorityEvaluation, Denial> {
        let acting_agent = request.acting_agent();
        let agent = if request.origin == RequestOrigin::Facade {
            request.attributed_agent_id.as_deref()
        } else {
            acting_agent
        };
        if request.origin == RequestOrigin::Facade && agent.is_none() {
            return Err(grant_denial(
                request,
                crate::grant_refusal::Layer::Agent,
                GrantDenial::Missing,
            ));
        }
        let (grant, agent_grant_pin) = if request.federated_caller.is_some() {
            (None, None)
        } else {
            let rows = if request.origin == RequestOrigin::Facade {
                self.seams
                    .as_ref()
                    .ok_or(Denial::StoreFailure)?
                    .grant_rows(connection, request)?
            } else if agent.is_some() {
                self.store
                    .scoped_invoke_grant_rows(connection, &request.principal, agent)
                    .map_err(|_| Denial::StoreFailure)?
            } else {
                Vec::new()
            };
            let module = if request.origin == RequestOrigin::Facade || agent.is_some() {
                scoped_grant(
                    &rows,
                    connection,
                    &request.principal,
                    None,
                    &request.authority_kind,
                    &request.action,
                    now,
                    Some(&action.risk),
                )
            } else {
                self.store
                    .matching_grant(
                        &connection.principal,
                        &request.connection_id,
                        &request.principal,
                        &request.action,
                        &request.authority_kind,
                        now,
                        Some(&action.risk),
                    )
                    .map_err(|_| Denial::StoreFailure)?
            };
            if let Some(reason) =
                scoped_grant_refusal(module.as_ref(), &request.action, &action.risk, now)
            {
                return Err(grant_denial(
                    request,
                    crate::grant_refusal::Layer::Module,
                    reason,
                ));
            }
            let grant = module.ok_or(Denial::StoreFailure)?;
            let mut agent_grant_pin = None;
            if let Some(agent) = agent {
                let row = scoped_grant(
                    &rows,
                    connection,
                    &request.principal,
                    Some(agent),
                    &request.authority_kind,
                    &request.action,
                    now,
                    Some(&action.risk),
                );
                if let Some(reason) =
                    scoped_grant_refusal(row.as_ref(), &request.action, &action.risk, now)
                {
                    return Err(grant_denial(
                        request,
                        crate::grant_refusal::Layer::Agent,
                        reason,
                    ));
                }
                if acting_agent.is_some() {
                    agent_grant_pin = row.map(|row| PinnedGrant {
                        grant_id: row.grant_id,
                        generation: row.generation,
                    });
                }
            }
            (Some(grant), agent_grant_pin)
        };
        let policy = self
            .store
            .matching_policy(
                &connection.principal,
                &request.connection_id,
                &request.action,
                now,
            )
            .map_err(|_| Denial::StoreFailure)?;
        let policy_inputs = if request.origin == RequestOrigin::Facade {
            Some(
                self.seams
                    .as_ref()
                    .ok_or(Denial::StoreFailure)?
                    .policy_inputs(connection, agent.ok_or(Denial::StoreFailure)?, action)?,
            )
        } else {
            None
        };
        let setting = match &policy_inputs {
            // These inputs exist only for GitHub actions, which are reviewed: a
            // setting for every action counts there like one that names it.
            Some(inputs) => inputs
                .module_effect
                .as_deref()
                .map(|effect| PolicySetting::new("*", effect)),
            None => policy
                .as_ref()
                .map(|policy| PolicySetting::new(&policy.action_selector, &policy.effect)),
        };
        let policy_effect = catalog_policy_effect(
            action,
            setting,
            policy_inputs
                .as_ref()
                .and_then(|p| p.agent_effect.as_deref()),
        );
        Ok(AuthorityEvaluation {
            grant,
            agent_grant_pin,
            policy,
            policy_inputs,
            policy_effect,
        })
    }

    /// The grants and the policy for a tool without a catalog row of its own.
    /// It counts as one that changes data, whatever a reviewed label or an
    /// earlier row says about it.
    fn judge_unlisted_tool(
        &self,
        request: &AuthorizationRequest,
        args_hash: &str,
        connection: &ConnectionRecord,
    ) -> Result<(), Denial> {
        let action = CatalogAction {
            connection_id: connection.connection_id.clone(),
            principal: connection.principal.clone(),
            name: request.action.clone(),
            title: None,
            schema: serde_json::json!({"type": "object"}),
            schema_hash: String::new(),
            risk: "write".into(),
            severity: String::new(),
            ask_first: true,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
            generation: 0,
            tool_label: Some("write".into()),
            switched_off: false,
        };
        let judged = match self.evaluate_authority(request, connection, &action, self.now_ms()) {
            Ok(value) if value.policy_effect == "block" => {
                Err((value.grant, Denial::Policy(PolicyDenial::Blocked)))
            }
            Ok(value) => Ok(value.grant),
            Err(denial) => Err((None, denial)),
        };
        match judged {
            Ok(grant) => {
                self.audit_authorization_decision(
                    request,
                    args_hash,
                    Some(connection),
                    Some(&action),
                    grant.as_ref(),
                    "catalog",
                    "deny",
                    "needs_more_access",
                    None,
                );
                Ok(())
            }
            Err((grant, denial)) => {
                self.audit_denial(
                    request,
                    args_hash,
                    Some(connection),
                    Some(&action),
                    grant.as_ref(),
                    &denial,
                );
                Err(denial)
            }
        }
    }

    pub(super) fn check_mail_for_call(
        &self,
        request: &AuthorizationRequest,
        owner: &str,
        approval: Option<&str>,
    ) -> Result<(), Denial> {
        let agents = crate::mail_limit::agents(
            request.scope.as_ref(),
            request.on_behalf_of_agent.as_deref(),
            request.federated_caller.as_ref(),
        );
        if agents.is_empty() && approval.is_none() {
            return Ok(());
        }
        self.store
            .mail_refusal(owner, &request.connection_id, &agents, approval)
            .map_err(|_| Denial::StoreFailure)?
            .map_or(Ok(()), |refusal| Err(refusal.denial()))
    }

    pub(super) fn authorize_inner(
        &self,
        mut request: AuthorizationRequest,
        preflight: bool,
    ) -> Result<Option<Reservation>, Denial> {
        if let Some(denial) = self.dispatch_guard_denial(&request.connection_id) {
            return Err(denial);
        }
        // Early refusals use the submitted arguments only for their audit.
        // The authorization hash is taken after the reviewed overrides run.
        let hash_args = |args: &Value| jcs::jcs_sha256(args).map_err(|_| Denial::StoreFailure);
        if crate::secret_input::contains_secret_input(&request.args) {
            let denial = Denial::CredentialMaterialForbidden;
            self.audit_denial(
                &request,
                &hash_args(&request.args)?,
                None,
                None,
                None,
                &denial,
            );
            return Err(denial);
        }
        if request.authority_kind == AUTHORITY_INVOKE && request.federated_caller.is_none() {
            if let Some(seams) = &self.seams {
                let original_args = request.args.clone();
                if let Err(reason) = seams
                    .prepare_invoke(&mut request)
                    .and_then(|()| seams.resolve_invoke(&request))
                {
                    let denial = Denial::Resolver(reason);
                    let mut unattributed = request.clone();
                    unattributed.attributed_agent_id = None;
                    unattributed.bound_agent_handle = None;
                    self.audit_denial(
                        &unattributed,
                        &hash_args(&original_args)?,
                        None,
                        None,
                        None,
                        &denial,
                    );
                    return Err(denial);
                }
            }
        }
        let connection = if request.federated_caller.is_some() {
            self.store.connection("direct", &request.connection_id)
        } else if let Some(owner) = &request.poll_connection_owner {
            self.store.connection(owner, &request.connection_id)
        } else if request.authority_kind == AUTHORITY_INVOKE {
            self.store
                .connection_for_invoke(&request.principal, &request.connection_id)
        } else {
            self.store
                .connection(&request.principal, &request.connection_id)
        }
        .map_err(|_| Denial::StoreFailure)?;
        if let Some(row) = &connection {
            if let Err(denial) = self.check_mail_for_call(
                &request,
                &row.principal,
                request.approved_request_id.as_deref(),
            ) {
                self.audit_denial(
                    &request,
                    &hash_args(&request.args)?,
                    Some(row),
                    None,
                    None,
                    &denial,
                );
                return Err(denial);
            }
        }
        if request.reject_plugin_connections {
            // Catalog install records also cover revoked plugin connections.
            // The owner alone is not enough: ordinary connectors use it too.
            let is_plugin = self
                .store
                .catalog_plugin_awaiting_recovery(&request.connection_id)
                || match &connection {
                    Some(row) => self.store.is_catalog_plugin_connection(
                        &row.principal,
                        &row.connection_id,
                        &row.app_key,
                    ),
                    // The shared connection lookup can hide a plugin if the
                    // caller has no grant. Generic invoke must still refuse it.
                    None => self
                        .store
                        .has_catalog_plugin_install(&request.connection_id),
                }
                .map_err(|_| Denial::StoreFailure)?;
            if is_plugin {
                return Err(self.audited_refusal(&request, Denial::PluginToolUnavailable));
            }
        }
        // Invoke lookup hides shared connections with no module grant. An
        // installed plugin must still report the missing pair in that case.
        let plugin_grant = if !request.reject_plugin_connections
            && connection
                .as_ref()
                .is_none_or(|row| row.principal == crate::storage::catalog_plugins::OWNER)
        {
            match self.check_plugin_pair(&request) {
                Ok(granted) => granted,
                Err(denial) => {
                    self.audit_denial(
                        &request,
                        &hash_args(&request.args)?,
                        connection.as_ref(),
                        None,
                        None,
                        &denial,
                    );
                    return Err(denial);
                }
            }
        } else {
            false
        };
        if request.is_named_plugin_call() && !plugin_grant {
            let denial = Denial::PluginToolUnavailable;
            self.audit_denial(
                &request,
                &hash_args(&request.args)?,
                connection.as_ref(),
                None,
                None,
                &denial,
            );
            return Err(denial);
        }
        let connection = match connection {
            Some(connection) => connection,
            None => {
                let denial = if request.federated_caller.is_none()
                    && request
                        .scope
                        .as_ref()
                        .is_some_and(|scope| scope.flow_id.is_some())
                    && self
                        .store
                        .connection_id_exists(&request.connection_id)
                        .map_err(|_| Denial::StoreFailure)?
                {
                    grant_denial(
                        &request,
                        crate::grant_refusal::Layer::Module,
                        GrantDenial::Missing,
                    )
                } else {
                    Denial::Connection(ConnectionDenial::NotFound)
                };
                self.audit_denial(
                    &request,
                    &hash_args(&request.args)?,
                    None,
                    None,
                    None,
                    &denial,
                );
                return Err(denial);
            }
        };
        let mut refusal = self
            .check_bot_dispatch(&connection.principal, &connection.connection_id, true)
            .err()
            .or_else(|| self.connection_refusal(&connection));
        if refusal.is_none()
            && self
                .store
                .other_transport_owner(&connection.principal, &connection.connection_id)
                .map_err(|_| Denial::StoreFailure)?
                .is_some()
        {
            refusal = Some(Denial::Connection(ConnectionDenial::Unhealthy));
        }
        if let Some(denial) = refusal {
            self.audit_denial(
                &request,
                &hash_args(&request.args)?,
                Some(&connection),
                None,
                None,
                &denial,
            );
            return Err(denial);
        }
        // Bot credentials belong to this computer's local agents. A remote
        // caller cannot use a bot by invoking its backing connection directly.
        if request.federated_caller.is_some()
            && self
                .store
                .is_github_handle_connection(&connection.principal, &connection.connection_id)
                .map_err(|_| Denial::StoreFailure)?
        {
            let denial = Denial::BotActionRequiresFacade;
            self.audit_denial(
                &request,
                &hash_args(&request.args)?,
                Some(&connection),
                None,
                None,
                &denial,
            );
            return Err(denial);
        }
        if request.unlisted_tool {
            let args_hash = hash_args(&request.args)?;
            return self
                .judge_unlisted_tool(&request, &args_hash, &connection)
                .map(|()| None);
        }
        let action = match self.store.catalog_action(
            &connection.principal,
            &request.connection_id,
            &request.action,
        ) {
            Ok(Some(action)) => action,
            Ok(None) => {
                let denial = Denial::Catalog(CatalogDenial::NotFound);
                self.audit_denial(
                    &request,
                    &hash_args(&request.args)?,
                    Some(&connection),
                    None,
                    None,
                    &denial,
                );
                return Err(denial);
            }
            Err(_) => return Err(Denial::StoreFailure),
        };
        if request.authority_kind == AUTHORITY_INVOKE
            && request.origin != RequestOrigin::Facade
            && self
                .seams
                .as_ref()
                .is_some_and(|seams| seams.facade_only(&action))
        {
            let denial = Denial::BotActionRequiresFacade;
            let mut unattributed = request.clone();
            unattributed.attributed_agent_id = None;
            unattributed.bound_agent_handle = None;
            self.audit_denial(
                &unattributed,
                &hash_args(&request.args)?,
                Some(&connection),
                Some(&action),
                None,
                &denial,
            );
            return Err(denial);
        }
        let declaration = self
            .store
            .reviewed_target_declaration(&connection.app_key, &action.name);
        let refusal = declaration
            .as_ref()
            .ok()
            .and_then(|declaration| declaration.prepare_args(&mut request.args).err())
            .or_else(|| {
                catalog_denial(&action, request.expected_schema_hash.as_deref())
                    .map(Denial::Catalog)
            })
            .or_else(|| {
                (declaration
                    .as_ref()
                    .is_ok_and(|declaration| declaration.args_fixed.is_some())
                    && crate::secret_input::contains_secret_input(&request.args))
                .then_some(Denial::CredentialMaterialForbidden)
            });
        let args_hash = hash_args(&request.args)?;
        let args_snapshot_hash = args_hash.clone();
        if let Some(denial) = refusal {
            self.audit_denial(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                None,
                &denial,
            );
            return Err(denial);
        }
        let declaration = declaration.map_err(|_| Denial::StoreFailure)?;
        // An active catalog row can carry a placeholder schema until the
        // vendor's tool list is first read, or a schema pinned before the
        // reviewed manifest declared these targets. Either way the stored
        // schema must resolve every declared target before the call proceeds.
        if declaration.targets.as_ref().is_some_and(|targets| {
            targets
                .iter()
                .any(|target| !crate::targets::target_declaration_valid(&action.schema, target))
        }) {
            let denial = Denial::Catalog(CatalogDenial::Quarantined);
            self.audit_authorization_decision(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                None,
                gate_for_denial(&denial),
                "deny",
                crate::targets::SCHEMA_REVIEW_REASON,
                None,
            );
            return Err(denial);
        }
        // Every argument must be one the reviewed schema declares. The REST
        // transport sends every non-path argument to the vendor, so an argument
        // no reviewer saw would otherwise reach it. Checked for every origin
        // (invoke, poll, facade) before any reservation or approval exists.
        if let Some(field) = undeclared_argument(&action.schema, &request.args) {
            let denial = Denial::ArgumentUndeclared { field };
            self.audit_denial(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                None,
                &denial,
            );
            return Err(denial);
        }
        let now = self.now_ms();
        // Every required target must resolve, even when policy would allow or
        // an approval is presented.
        let targets = match declaration
            .targets
            .as_ref()
            .map(|targets| crate::targets::collect_targets(targets, &request.args))
            .transpose()
        {
            Ok(targets) => targets,
            // The connector's declaration may have changed while the card
            // waited, and can name arguments the original call never had. When
            // a paired caller's card is answered, the answer must still report
            // the stale offer for a grant, or record the decline, without
            // requiring those arguments.
            Err(_)
                if request
                    .federated_answer
                    .as_ref()
                    .is_some_and(|(record, _)| {
                        record.binds_invoke(&connection, &action, &args_hash)
                            && record
                                .rule_offer
                                .as_ref()
                                .is_some_and(|offer| offer.declaration_hash != declaration.hash())
                    }) =>
            {
                None
            }
            Err(pointer) => {
                let denial = Denial::RecipientArgumentInvalid { pointer };
                self.audit_denial(
                    &request,
                    &args_hash,
                    Some(&connection),
                    Some(&action),
                    None,
                    &denial,
                );
                return Err(denial);
            }
        };
        let holder = request.local_rule_holder();
        let collected = DecisionRuleAudit {
            agent_id: holder.agent_id(),
            targets: targets.as_deref().unwrap_or_default(),
            winners: None,
            rule_id: None,
            held_request_id: None,
        };
        let audit_before_matching = |denial: &Denial, grant| {
            self.audit_decision_with_rules(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                grant,
                gate_for_denial(denial),
                "deny",
                denial.reason_code(),
                None,
                Some(collected),
            );
        };
        let AuthorityEvaluation {
            grant,
            agent_grant_pin,
            policy,
            policy_inputs: _,
            policy_effect,
        } = match self.evaluate_authority(&request, &connection, &action, now) {
            Ok(value) => value,
            Err(denial) => {
                audit_before_matching(&denial, None);
                return Err(denial);
            }
        };
        // A block is a current narrowing, including approved-but-unsent calls.
        // Refuse before claiming the reservation that consumes an approval.
        if policy_effect == "block" {
            let denial = Denial::Policy(PolicyDenial::Blocked);
            audit_before_matching(&denial, grant.as_ref());
            return Err(denial);
        }
        if request.no_permission {
            self.audit_authorization_decision(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                grant.as_ref(),
                "catalog",
                "deny",
                "needs_more_access",
                None,
            );
            return Ok(None);
        }
        // The service asked for a confirmation, so a call the policy lets run
        // by itself needs a card after all. Only `allow` changes, and only to
        // the stricter `ask_first`.
        let policy_effect = if request.service_asked && policy_effect == "allow" {
            "ask_first"
        } else {
            policy_effect
        };
        let mut email_targets = None;
        let email = if declaration.is_email_send() {
            let prepared = self.verified_email_sender(&connection).and_then(|sender| {
                let (preview, recipients) =
                    crate::consent_card::email::build(&request.args, &sender, &action.name)?;
                Ok((sender, preview, recipients))
            });
            match prepared {
                Ok((sender, preview, recipients)) => {
                    email_targets = Some(recipients);
                    Some((sender, preview))
                }
                Err(denial) => {
                    audit_before_matching(&denial, grant.as_ref());
                    return Err(denial);
                }
            }
        } else {
            None
        };
        let targets = email_targets.as_ref().or(targets.as_ref());
        let severity = effective_severity(&action, &connection.app_key, &self.store)
            .map_err(|_| Denial::StoreFailure)?;
        if request.federated_caller.is_some() {
            let denial = if matches!(severity, Severity::S3 | Severity::S4)
                || !matches!(action.risk.as_str(), "read" | "write")
            {
                Some(Denial::NeedsDecisionPlane(Box::new(
                    DecisionPlaneEnvelope {
                        request_id: request.request_id.clone(),
                        connection_id: request.connection_id.clone(),
                        action: request.action.clone(),
                        args_hash: args_snapshot_hash.clone(),
                        schema_hash: action.schema_hash.clone(),
                        severity,
                        expires_at_ms: now.saturating_add(APPROVAL_TTL_MS),
                    },
                )))
            } else if let Some(reason) = resource_denial_with_repositories(
                &connection,
                &action,
                &request.args,
                request.resolved_github_search_repositories(),
            ) {
                Some(Denial::ResourceFilter(reason))
            } else {
                match self
                    .store
                    .connection_ceiling(&connection.principal, &request.connection_id)
                    .map_err(|_| Denial::StoreFailure)?
                {
                    Ok(ceiling)
                        if !Risk::parse(&action.risk).is_some_and(|risk| risk <= ceiling.risk) =>
                    {
                        Some(Denial::Grant(GrantDenial::RiskCeiling))
                    }
                    Ok(ceiling) if !ceiling.action_selectors.contains(&action.name) => {
                        Some(Denial::Grant(GrantDenial::ActionSelector))
                    }
                    Err(_) => Some(Denial::Grant(GrantDenial::RiskCeiling)),
                    Ok(_) => None,
                }
            };
            if let Some(denial) = denial {
                audit_before_matching(&denial, None);
                return Err(denial);
            }
            if request.federated_search.is_some() && (policy_effect != "allow" || targets.is_some())
            {
                return Err(Denial::Policy(PolicyDenial::AskFirst));
            }
            if preflight {
                return Ok(None);
            }
            return self
                .authorize_federated_invoke(
                    request,
                    connection,
                    action,
                    policy,
                    policy_effect,
                    severity,
                    args_hash,
                    &declaration,
                    targets.map(Vec::as_slice).unwrap_or_default(),
                    email.as_ref(),
                )
                .map(Some);
        }
        // Federated calls have their own consent and reservation path and never
        // read local approvals. Local authorization always supplies a grant.
        let grant = grant.ok_or(Denial::StoreFailure)?;
        if matches!(severity, Severity::S3 | Severity::S4) && self.decision_plane.is_none() {
            let denial = self
                .evaluate_decision_plane(
                    &request,
                    &connection,
                    &action,
                    severity,
                    &args_snapshot_hash,
                    now,
                )
                .err()
                .unwrap_or(Denial::StoreFailure);
            audit_before_matching(&denial, Some(&grant));
            return Err(denial);
        }
        let approval_id = request
            .receipt_approval
            .as_ref()
            .map(|value| value.action_request_id.as_str())
            .or(request.approved_request_id.as_deref());
        let facade_approval = if request.origin == RequestOrigin::Facade {
            match approval_id {
                Some(id) => self
                    .seams
                    .as_ref()
                    .ok_or(Denial::StoreFailure)?
                    .receipt_approval(&connection, id)?,
                None => None,
            }
        } else {
            None
        };
        let ordinary_approval = match approval_id {
            Some(id) if request.origin == RequestOrigin::Ordinary => self
                .store
                .action_request(&connection.principal, id)
                .map_err(|error| {
                    // A failed read is not a missing approval: reporting it as
                    // `approval_missing` would tell the caller its approval is
                    // gone when the store merely could not be read.
                    tracing::error!(
                        target: "governance",
                        approval_id = %id,
                        %error,
                        "approval unreadable"
                    );
                    Denial::StoreFailure
                })?,
            _ => None,
        };
        let routing_matches = if let Some(row) = ordinary_approval.as_ref() {
            self.store
                .action_request_routing(&connection.principal, &row.request_id)
                .map_err(|_| Denial::StoreFailure)?
                .is_none_or(|routing| routing == request.routing_context())
        } else {
            true
        };
        // True when an ordinary approval was already consumed by an earlier
        // dispatch of this very call (same schema, same arguments). That retry
        // is refused by name so the caller does not mistake it for a lapsed
        // window. A consumed approval presented for a different call is still a
        // shape mismatch, since it never authorized that call at all.
        let mut ordinary_approval_consumed = false;
        // True when the ordinary approval presented was withdrawn: it can
        // never authorize a call, and the refusal says so by name.
        let mut ordinary_approval_withdrawn = false;
        let holder = request.local_rule_holder();
        let declaration_hash = ordinary_approval.as_ref().map(|_| declaration.hash());
        let approved = if request.origin == RequestOrigin::Facade {
            facade_approval.as_ref().is_some_and(|approved| {
                request.receipt_approval.as_ref().is_some_and(|receipt| {
                    approved.action_request_id == receipt.action_request_id
                        && approved.agent_id == receipt.agent_id
                        && request.attributed_agent_id.as_deref() == Some(receipt.agent_id.as_str())
                        && RequestStatus::of(&approved.status) == RequestStatus::Approved
                        && !open_questions::is_over(approved.expires_at_ms, APPROVAL_TTL_MS, now)
                })
            })
        } else {
            // An approval authorizes exactly the call it was raised for: the
            // same requester, connection and action, as well as the same schema
            // and arguments. The schema hash covers only the input schema, so
            // without the action check an approval for one action would cover
            // a different action with an identical schema.
            let same_call = |row: &ActionRequestRecord| {
                row.connection_id == request.connection_id
                    && row.action == request.action
                    && row.requester == request.principal
                    && row.schema_hash == action.schema_hash
                    && routing_matches
                    && row.rule_offer.as_ref().is_some_and(|offer| {
                        offer.holder == holder
                            && declaration_hash.as_ref() == Some(&offer.declaration_hash)
                            && offer.email_sender.as_ref()
                                == email.as_ref().map(|(sender, _)| sender)
                    })
            };
            match ordinary_approval.as_ref() {
                Some(approved)
                    if RequestStatus::of(&approved.status) == RequestStatus::Approved
                        && same_call(approved)
                        && (email.is_none()
                            || approved.elicitation_id.as_deref().is_some_and(|id| {
                                approved.decider.as_deref().and_then(|decider| {
                                    decider.strip_prefix(CONSENT_CARD_DECIDER_PREFIX)
                                }) == Some(id)
                            }))
                        && !approved.is_over(now) =>
                {
                    approved.args_snapshot == request.args
                }
                Some(consumed)
                    if RequestStatus::of(&consumed.status) == RequestStatus::Consumed
                        && same_call(consumed) =>
                {
                    ordinary_approval_consumed = consumed.holds_args(&request.args);
                    false
                }
                Some(withdrawn)
                    if RequestStatus::of(&withdrawn.status) == RequestStatus::Cancelled =>
                {
                    ordinary_approval_withdrawn = true;
                    false
                }
                _ => false,
            }
        };
        let targets = targets.cloned().unwrap_or_default();
        let approved_id = ordinary_approval
            .as_ref()
            .filter(|_| approved)
            .map(|row| row.request_id.as_str());
        let evaluate_rules = |include_card_allows| {
            if let Some((sender, _)) = &email {
                self.store.match_email_rules(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    holder.agent_id(),
                    sender,
                    &targets,
                    approved_id,
                )
            } else {
                self.store.evaluate_local_rules(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    &holder,
                    request.authority_kind == AUTHORITY_POLL,
                    &targets,
                    approved_id,
                    include_card_allows,
                )
            }
        };
        let mut include_card_allows = self.standing_allows_ready();
        let mut winners = evaluate_rules(include_card_allows)?;
        if !approved
            && !include_card_allows
            && !winners.covers_call()
            && winners.first_deny().is_none()
            && (!targets.is_empty() || policy_effect == "ask_first")
            && evaluate_rules(true)?.covers_call()
        {
            let ready = self.wait_for_standing_allows();
            // The drain could have revoked the very rule we waited for.
            include_card_allows = ready;
            winners = evaluate_rules(ready)?;
        }
        let covered = winners.covers_call();
        let uncovered_target = !targets.is_empty() && !covered;
        let rule_audit = DecisionRuleAudit {
            agent_id: holder.agent_id(),
            targets: &targets,
            winners: Some(&winners),
            rule_id: None,
            held_request_id: None,
        };
        let audit_refusal = |denial: &Denial, rules| {
            self.audit_decision_with_rules(
                &request,
                &args_hash,
                Some(&connection),
                Some(&action),
                Some(&grant),
                gate_for_denial(denial),
                "deny",
                denial.reason_code(),
                None,
                Some(rules),
            );
        };
        if let Some(deny) = winners.first_deny() {
            let denial = Denial::Policy(PolicyDenial::TargetDenied);
            audit_refusal(
                &denial,
                DecisionRuleAudit {
                    rule_id: Some(&deny.rule_id),
                    ..rule_audit
                },
            );
            return Err(denial);
        }
        let relies_on_gated_grant = self.grant_revoke_gate().is_some()
            && (plugin_grant
                || (!approved
                    && covered
                    && (!targets.is_empty() || policy_effect == "ask_first")
                    && !evaluate_rules(false)?.covers_call()));
        if approval_id.is_some() && !approved {
            let is_over = facade_approval
                .as_ref()
                .map(|row| open_questions::is_over(row.expires_at_ms, APPROVAL_TTL_MS, now))
                .or_else(|| ordinary_approval.as_ref().map(|row| row.is_over(now)));
            let reason = match is_over {
                None => PolicyDenial::ApprovalMissing,
                Some(_) if ordinary_approval_withdrawn => PolicyDenial::ApprovalWithdrawn,
                Some(_) if ordinary_approval_consumed => PolicyDenial::ApprovalConsumed,
                Some(true) => PolicyDenial::ApprovalExpired,
                Some(false) => PolicyDenial::ApprovalShapeMismatch,
            };
            let denial = Denial::Policy(reason);
            audit_refusal(&denial, rule_audit);
            return Err(denial);
        }
        // A skipped card gives no consent to answer the service with, so the
        // setting that skips cards does not apply once the service has asked.
        let mut ask_skipped = policy_effect == "ask_first"
            && !request.service_asked
            && !approved
            && !covered
            && !uncovered_target
            && action.risk == "write"
            && !matches!(severity, Severity::S3 | Severity::S4)
            && request.origin == RequestOrigin::Ordinary
            && request.authority_kind == AUTHORITY_INVOKE
            && self.safety_settings.choices().allow_ask_first_writes;
        if ask_skipped && action.tool_label.is_some() {
            // The list is a server's own, so the setting covers only what surely deletes
            // nothing, and never a tool for which the person has chosen the question.
            ask_skipped = !policy.as_ref().is_some_and(|row| row.effect == "ask_first")
                && self
                    .store
                    .tools_that_may_skip_asking(&connection.principal, &request.connection_id)
                    .map_err(|_| Denial::StoreFailure)?
                    .contains(&action.name);
        }
        if !approved
            && !ask_skipped
            && (uncovered_target || (policy_effect == "ask_first" && !covered))
        {
            // Flows have no interactive consent surface; refuse before holding
            // an approval or reserving a dispatch, while retaining the decision audit.
            if request
                .scope
                .as_ref()
                .is_some_and(|scope| scope.flow_id.is_some())
            {
                let denial = Denial::ConsentUnavailable {
                    action: request.action.clone(),
                };
                audit_refusal(&denial, rule_audit);
                return Err(denial);
            }
            if per_call_approval_unsupported(
                "ask_first",
                request.supports_per_call_approval && request.authority_kind == AUTHORITY_INVOKE,
            ) {
                let denial = Denial::Policy(PolicyDenial::AskFirst);
                audit_refusal(&denial, rule_audit);
                return Err(denial);
            }
            // Flow calls never get a card: they were refused
            // `consent_unavailable` above. For interactive calls, the
            // route must identify the session or run that owns the card.
            if request.origin != RequestOrigin::Facade
                && !request
                    .scope
                    .as_ref()
                    .is_some_and(|scope| scope.flow_id.is_some())
                && (request.requires_session_consent
                    || request.attributed_agent_id.is_some()
                    || self.consent_cards.is_some())
                && !request.has_consent_scope()
            {
                let denial = Denial::ConsentUnavailable {
                    action: request.action.clone(),
                };
                audit_refusal(&denial, rule_audit);
                return Err(denial);
            }
            if request.origin == RequestOrigin::Facade {
                let denial = Denial::Policy(PolicyDenial::ApprovalMissing);
                audit_refusal(&denial, rule_audit);
                return Err(denial);
            }
            let approvals = self
                .consent_cards
                .as_ref()
                .map(|cards| cards.approvals_now());
            let expires_at = now.saturating_add(self.question_ms(approvals.as_ref(), &request));
            let mut offer = RuleOffer::once(holder.clone(), &declaration);
            offer.service_asked = request.service_asked;
            let mut offer = if let Some((sender, _)) = &email {
                offer.email_sender = Some(sender.clone());
                if let Some(address) = self.offered_email_rule(
                    approvals.as_ref(),
                    &connection,
                    &request.args,
                    &holder,
                    sender,
                ) {
                    offer.offer_email_rule(
                        &connection.principal,
                        &request.connection_id,
                        &request.action,
                        address,
                    );
                }
                offer
            } else if action.tool_label.as_deref() == Some("destructive") {
                offer
            } else {
                offer.local_card(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    winners.uncovered(&targets),
                )
            };
            if email.is_none() {
                offer.preview_label = Some(self.local_preview_label(&connection.app_key, &action)?);
            }
            self.reach_other_computers(approvals.as_ref(), &connection, &mut offer);
            // A call that names destinations is refused when its whole text
            // wouldn't fit a request, instead of being shown in part.
            if offer.declares_targets || email.is_some() {
                let service_label = self.service_label(&connection.app_key);
                let action_label = action_label(&action, &request.action);
                let preview_id = crate::storage::new_id("req");
                let dedup_key = open_questions::card_key(
                    &request.principal,
                    holder.agent_id(),
                    (request.connection_id.as_str(), request.action.as_str()),
                    &args_hash,
                    request.call_key.as_deref(),
                    &preview_id,
                );
                let shown = match &email {
                    Some((_, preview)) => preview.clone(),
                    None => CardPreview::uncut(
                        offer.filed_label(),
                        &request.args,
                        declaration.targets.as_deref().unwrap_or_default(),
                    )
                    .map_err(|_| Denial::StoreFailure)?,
                };
                let preview = ParkedApproval {
                    request_id: &preview_id,
                    dedup_key: &dedup_key,
                    action_label: action_label.as_ref(),
                    service_label: &service_label,
                    risk: action.risk_shown(),
                    args: &request.args,
                    preview: &shown,
                    reads_complete: true,
                    args_digest: &args_hash,
                    expires_in_ms: open_questions::QUESTION_MS,
                    email: email.is_some(),
                    email_scope: email
                        .as_ref()
                        .and_then(|_| self.local_email_scope(&request.connection_id)),
                };
                let length = crate::consent_card::local_request_wire_bound(&preview, &offer);
                let limit = subc_protocol::MAX_FRAME_BODY_LEN as usize;
                if length > limit {
                    let denial = Denial::ApprovalPreviewTooLong {
                        action: request.action.clone(),
                        length,
                        limit,
                    };
                    audit_refusal(&denial, rule_audit);
                    return Err(denial);
                }
            }
            // The approval request stores the call's daemon scope, with its
            // `delegates` flag cleared when the call does not use ordinary
            // delegation. Searches and GitHub reads use the agent only for
            // attribution. Named plugin calls record their separate run
            // authority in the routing context. The audit rows still record
            // the scope exactly as the call carried it.
            let held_scope = request.scope.as_ref().map(|scope| {
                let mut held = scope.clone();
                held.delegates = held.delegates && request.scope_grants_agent;
                held
            });
            let routing = request.routing_context();
            let ensured = match request.call_key.as_deref() {
                // A call that arrived with a key is stored under the pair
                // (carrier, call_key), where the carrier is the module that
                // sent the call. Either that module or the owner of the call's
                // daemon scope can then withdraw it by that key.
                Some(call_key) => self.store.ensure_keyed_action_request(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    &request.args,
                    &action.schema_hash,
                    &request.principal,
                    call_key,
                    expires_at,
                    held_scope.as_ref(),
                    request.relay_origin.as_ref(),
                    &offer,
                    self.connector_usage_owner.as_ref(),
                    &routing,
                    // The card shows the arguments, and nobody keeps them once
                    // it's settled: neither Approvals nor Plexus.
                    true,
                ),
                None => self.store.ensure_action_request(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    &request.args,
                    &action.schema_hash,
                    &request.principal,
                    expires_at,
                    held_scope.as_ref(),
                    request.relay_origin.as_ref(),
                    &offer,
                    self.connector_usage_owner.as_ref(),
                    &routing,
                    true,
                ),
            };
            let request_id = match ensured {
                Ok(EnsuredRequest::Held(request_id)) => request_id,
                Ok(EnsuredRequest::MailRefused(refusal)) => {
                    return Err(self.audited_refusal(&request, refusal.denial()));
                }
                Ok(EnsuredRequest::KeyTaken(held)) => {
                    let denial = Denial::Policy(if held.status == REQUEST_CANCELLED {
                        PolicyDenial::ApprovalWithdrawn
                    } else {
                        PolicyDenial::CallKeyReused
                    });
                    audit_refusal(&denial, rule_audit);
                    return Err(denial);
                }
                Ok(EnsuredRequest::OtherRouting) => {
                    return Err(self.audited_refusal(
                        &request,
                        Denial::Policy(PolicyDenial::ApprovalShapeMismatch),
                    ));
                }
                Err(_) => return Err(Denial::StoreFailure),
            };
            let filing =
                self.file_consent_card(&connection, &action, request.scope.as_ref(), &request_id);
            let denial = Denial::ActionRequestCreated {
                request_id: request_id.clone(),
            };
            audit_refusal(
                &denial,
                DecisionRuleAudit {
                    held_request_id: Some(&request_id),
                    ..rule_audit
                },
            );
            filing?;
            return Err(denial);
        }
        if let Some(reason) = resource_denial_with_repositories(
            &connection,
            &action,
            &request.args,
            request.resolved_github_search_repositories(),
        ) {
            let denial = Denial::ResourceFilter(reason);
            audit_refusal(&denial, rule_audit);
            return Err(denial);
        }
        let (credential_fingerprint, credential) =
            match self.resolve_credential(&request, &connection) {
                Ok(value) => value,
                Err(denial) => {
                    audit_refusal(&denial, rule_audit);
                    return Err(denial);
                }
            };
        drop(credential);

        let authority_baseline = if request.origin == RequestOrigin::Facade {
            match self.capture_authority_baseline(&connection, &request, &action) {
                Ok(baseline) => Some(baseline),
                Err(denial) => {
                    audit_refusal(&denial, rule_audit);
                    return Err(denial);
                }
            }
        } else {
            None
        };
        let policy_generation = policy.as_ref().map_or(0, |value| value.generation);
        let snapshot = SnapshotGenerations {
            connection: connection.generation,
            catalog_action: action.generation,
            grant: grant.generation,
            policy: policy_generation,
            policy_id: policy.as_ref().map(|value| value.policy_id.clone()),
        };
        if request.origin == RequestOrigin::Facade
            && is_write(&action.risk)
            && !self
                .seams
                .as_ref()
                .is_some_and(|seams| seams.ownership_reads_complete(&request))
        {
            let denial = Denial::OwnershipProofMissing;
            audit_refusal(&denial, rule_audit);
            return Err(denial);
        }
        let mut decision_id = None;
        let mut grant_hash = None;
        let mut intent_id = None;
        if matches!(severity, Severity::S3 | Severity::S4) {
            match self.evaluate_decision_plane(
                &request,
                &connection,
                &action,
                severity,
                &args_snapshot_hash,
                now,
            ) {
                Ok(authorization) => {
                    decision_id = Some(authorization.decision_id);
                    grant_hash = Some(authorization.grant_hash);
                    intent_id = Some(authorization.intent_id);
                }
                Err(denial) => {
                    audit_refusal(
                        &denial,
                        DecisionRuleAudit {
                            held_request_id: match &denial {
                                Denial::ActionRequestCreated { request_id } => Some(request_id),
                                _ => None,
                            },
                            ..rule_audit
                        },
                    );
                    return Err(denial);
                }
            }
        }
        let stored = match self.store.create_reservation(
            &connection.principal,
            &request.connection_id,
            &request.action,
            &grant.grant_id,
            &snapshot,
            &args_hash,
            &action.schema_hash,
            now.saturating_add(RESERVATION_TTL_MS),
            // Only an ordinary approval is consumed by the reservation claim.
            // The GitHub facade consumes its approval together with the bot
            // receipt's terminal outcome, in its own store.
            if request.origin == RequestOrigin::Ordinary {
                intent_id
                    .as_deref()
                    .or(if approved { approval_id } else { None })
            } else {
                None
            },
            agent_grant_pin.as_ref(),
        ) {
            Ok(stored) => stored,
            Err(_) => {
                if let Some(id) = decision_id.as_deref() {
                    self.report_unsent_plane_allow(
                        &request,
                        &connection,
                        &action,
                        &args_hash,
                        id,
                        &Denial::StoreFailure,
                    );
                }
                audit_refusal(&Denial::StoreFailure, rule_audit);
                return Err(Denial::StoreFailure);
            }
        };
        self.audit_decision_with_rules(
            &request,
            &args_hash,
            Some(&connection),
            Some(&action),
            Some(&grant),
            "credential",
            "allow",
            if ask_skipped {
                "credential_resolved_ask_skipped_by_approvals.ask_first_writes"
            } else {
                "credential_resolved"
            },
            Some(credential_fingerprint.clone()),
            Some(DecisionRuleAudit {
                rule_id: if !approved && covered {
                    winners.first_allow().map(|winner| winner.rule_id.as_str())
                } else {
                    None
                },
                ..rule_audit
            }),
        );
        // A stored approval raised under a scope runs only after that scope is
        // re-checked with the daemon, just before the claim that consumes it.
        let approval_scope = if request.origin == RequestOrigin::Ordinary && approved {
            ordinary_approval
                .as_ref()
                .and_then(approval_scope_of)
                .map(|mut bound| {
                    bound.plugin_run_id.clone_from(&request.plugin_run_id);
                    bound
                })
        } else {
            None
        };
        Ok(Some(Reservation {
            reservation_id: stored.reservation_id,
            principal: connection.principal,
            acting_principal: request.principal,
            actor: request.actor,
            attributed_agent_id: holder.agent_id().map(str::to_string),
            bound_agent_handle: request.bound_agent_handle,
            connection_id: request.connection_id,
            app_key: connection.app_key,
            action: request.action,
            approved_args: request.args.clone(),
            args: request.args,
            grant_id: grant.grant_id.clone(),
            approved_args_hash: args_hash,
            args_snapshot_hash,
            schema_hash: action.schema_hash,
            risk: parse_risk(&action.risk),
            severity,
            snapshot,
            expires_at_ms: stored.expires_at,
            request_id: request.request_id,
            credential_fingerprint,
            decision_id,
            grant_hash,
            intent_id,
            authority_baseline,
            receipt: request.receipt,
            origin: request.origin,
            scope: request.scope,
            relay_origin: request.relay_origin,
            on_behalf_of_agent: request.on_behalf_of_agent,
            agent_grant: agent_grant_pin,
            approval_scope,
            target_rule_check: Some(TargetRuleCheck {
                fonso: holder.agent_id().map(str::to_owned),
                watch: request.authority_kind == AUTHORITY_POLL,
                holder: holder.as_rule_holder(),
                targets,
                email_sender: email.map(|(sender, _)| sender),
                requires_rule_allow: !approved && covered,
                include_card_allows,
            }),
            relies_on_gated_grant,
            federated_caller: None,
            federated_row_id: None,
            federated_card_ref: None,
            federated_search_use: false,
            federated_read_setting: None,
            // `approved` means an Approved ask-first card matched these exact
            // arguments; otherwise only a covering allow rule, which the claim
            // re-checks is still live (`requires_rule_allow`), is consent. A
            // call allowed by policy alone, with no card and no rule, is not.
            consent: if approved {
                crate::transport::DispatchConsent::ApprovedCard
            } else if covered {
                crate::transport::DispatchConsent::AllowRule
            } else {
                crate::transport::DispatchConsent::None
            },
            vendor_approval: Default::default(),
        }))
    }

    fn evaluate_decision_plane(
        &self,
        request: &AuthorizationRequest,
        connection: &ConnectionRecord,
        action: &CatalogAction,
        severity: Severity,
        args_snapshot_hash: &str,
        now: i64,
    ) -> Result<DecisionAuthorization, Denial> {
        let Some(plane) = self.decision_plane.as_ref() else {
            let envelope = DecisionPlaneEnvelope {
                request_id: request.request_id.clone(),
                connection_id: request.connection_id.clone(),
                action: request.action.clone(),
                args_hash: args_snapshot_hash.to_string(),
                schema_hash: action.schema_hash.clone(),
                severity,
                expires_at_ms: now.saturating_add(APPROVAL_TTL_MS),
            };
            return Err(Denial::NeedsDecisionPlane(Box::new(envelope)));
        };

        let routing = request.routing_context();
        // intent_id = action_request row: create-or-reuse BEFORE the verdict call.
        let intent_id = if let Some(approved_id) = request
            .receipt_approval
            .as_ref()
            .map(|value| &value.action_request_id)
            .or(request.approved_request_id.as_ref())
        {
            if request.origin != RequestOrigin::Facade
                && !self
                    .store
                    .bind_action_request_routing(&connection.principal, approved_id, &routing)
                    .map_err(|_| Denial::StoreFailure)?
            {
                return Err(Denial::Policy(PolicyDenial::ApprovalShapeMismatch));
            }
            approved_id.clone()
        } else {
            if request.origin == RequestOrigin::Facade {
                return Err(Denial::Policy(PolicyDenial::ApprovalMissing));
            }
            let held_scope = request.scope.as_ref().map(|scope| {
                let mut held = scope.clone();
                held.delegates = held.delegates && request.scope_grants_agent;
                held
            });
            let declaration = self
                .store
                .reviewed_target_declaration(&connection.app_key, &action.name)
                .map_err(|_| Denial::StoreFailure)?;
            let offer = RuleOffer::once(request.local_rule_holder(), &declaration);
            let ensured = if let Some(key) = request.call_key.as_deref() {
                self.store.ensure_keyed_action_request(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    &request.args,
                    &action.schema_hash,
                    &request.principal,
                    key,
                    now.saturating_add(APPROVAL_TTL_MS),
                    held_scope.as_ref(),
                    request.relay_origin.as_ref(),
                    &offer,
                    self.connector_usage_owner.as_ref(),
                    &routing,
                    false,
                )
            } else {
                self.store.ensure_action_request(
                    &connection.principal,
                    &request.connection_id,
                    &request.action,
                    &request.args,
                    &action.schema_hash,
                    &request.principal,
                    now.saturating_add(APPROVAL_TTL_MS),
                    held_scope.as_ref(),
                    request.relay_origin.as_ref(),
                    &offer,
                    self.connector_usage_owner.as_ref(),
                    &routing,
                    false,
                )
            };
            match ensured.map_err(|_| Denial::StoreFailure)? {
                EnsuredRequest::Held(id) => id,
                EnsuredRequest::MailRefused(refusal) => {
                    return Err(self.audited_refusal(request, refusal.denial()));
                }
                EnsuredRequest::KeyTaken(held) => {
                    return Err(Denial::Policy(if held.status == REQUEST_CANCELLED {
                        PolicyDenial::ApprovalWithdrawn
                    } else {
                        PolicyDenial::CallKeyReused
                    }))
                }
                EnsuredRequest::OtherRouting => {
                    return Err(Denial::Policy(PolicyDenial::ApprovalShapeMismatch))
                }
            }
        };

        let risk = parse_risk(&action.risk);
        let envelope = DecisionEnvelope {
            acting_principal: request.principal.clone(),
            connection_fingerprint: connection_fingerprint(&connection.connection_id),
            app_key: connection.app_key.clone(),
            action: request.action.clone(),
            risk,
            severity,
            args_snapshot: request.args.clone(),
            args_snapshot_hash: args_snapshot_hash.to_string(),
            schema_hash: action.schema_hash.clone(),
            reversibility_class: reversibility_class_for_risk(risk).to_string(),
            intent_id: intent_id.clone(),
            requested_at_ms: now,
        };

        let verdict = match plane.request_verdict(&envelope) {
            Ok(verdict) => verdict,
            Err(_) => {
                return Err(Denial::Severity(Box::new(
                    SeverityDenial::DecisionPlaneFailure,
                )));
            }
        };

        match verdict {
            Verdict::Allow {
                decision_id,
                grant_hash,
            } => {
                if let Err(error) = verify_grant_hash(
                    GrantHashInput {
                        decision_id: &decision_id,
                        app_key: &connection.app_key,
                        action: &request.action,
                        args_snapshot_hash,
                        schema_hash: &action.schema_hash,
                    },
                    &grant_hash,
                ) {
                    let reason = match error {
                        DecisionPlaneError::GrantHashMismatch { .. } => {
                            SeverityDenial::GrantHashMismatch
                        }
                        _ => SeverityDenial::DecisionPlaneFailure,
                    };
                    let denial = Denial::Severity(Box::new(reason));
                    self.report_unsent_plane_allow(
                        request,
                        connection,
                        action,
                        args_snapshot_hash,
                        &decision_id,
                        &denial,
                    );
                    return Err(denial);
                }
                let recorded = self
                    .store
                    .record_decision_plane_verdict(
                        &connection.principal,
                        &intent_id,
                        crate::storage::PlaneVerdict::Approved,
                        "decision-plane",
                        Some(&decision_id),
                    )
                    .map_err(|error| {
                        tracing::error!(
                            target: "governance",
                            %decision_id,
                            request_id = %intent_id,
                            %error,
                            "could not record an approving decision on a request"
                        );
                        self.report_unsent_plane_allow(
                            request,
                            connection,
                            action,
                            args_snapshot_hash,
                            &decision_id,
                            &Denial::StoreFailure,
                        );
                        Denial::StoreFailure
                    })?;
                if !recorded {
                    let denial = Denial::Policy(PolicyDenial::ApprovalAlreadyDecided);
                    self.report_unsent_plane_allow(
                        request,
                        connection,
                        action,
                        args_snapshot_hash,
                        &decision_id,
                        &denial,
                    );
                    return Err(denial);
                }
                Ok(DecisionAuthorization {
                    decision_id,
                    grant_hash,
                    intent_id,
                })
            }
            Verdict::Deny { reason } => {
                self.store
                    .record_decision_plane_verdict(
                        &connection.principal,
                        &intent_id,
                        crate::storage::PlaneVerdict::Denied,
                        "decision-plane",
                        None,
                    )
                    .map_err(|_| Denial::StoreFailure)?;
                Err(Denial::Severity(Box::new(SeverityDenial::DecisionDenied {
                    reason,
                })))
            }
            Verdict::NeedsQuorum { decision_id } => {
                let recorded = self
                    .store
                    .record_decision_plane_verdict(
                        &connection.principal,
                        &intent_id,
                        crate::storage::PlaneVerdict::Pending,
                        "decision-plane",
                        Some(&decision_id),
                    )
                    .map_err(|error| {
                        tracing::error!(
                            target: "governance",
                            %decision_id,
                            request_id = %intent_id,
                            %error,
                            "could not record a pending decision on a request"
                        );
                        Denial::StoreFailure
                    })?;
                if !recorded {
                    return Err(Denial::Policy(PolicyDenial::ApprovalAlreadyDecided));
                }
                // Decision plane deferred the action; return ActionRequestCreated so
                // clients see a pending request the same way as ask-first approvals.
                Err(Denial::ActionRequestCreated {
                    request_id: intent_id,
                })
            }
        }
    }
}
