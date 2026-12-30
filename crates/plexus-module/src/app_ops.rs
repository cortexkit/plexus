//! Owner-bound rule, policy and audit operations for the operator apps.

use super::*;
use crate::app_causes::{RefusalCause, StorePhase};
use plexus_core::card_words::{
    questions::{Phrase as QuestionPhrase, Question},
    Thing,
};
use plexus_core::causes::Why;
use plexus_core::governance::{catalog_policy_effect, PolicySetting};
use plexus_core::invoke_audit::{InvokeAuditFilter, InvokeAuditNames};
use plexus_core::manifest::{ActionWords, AppManifest, TargetKind};
use plexus_core::permissions::{
    self as core_permissions, action_short_title, action_verb_phrase, rule_short_title,
    rule_verb_phrase, RuleRow, SharedDenyRow,
};
use plexus_core::storage::history_reports::{PressBy, RuleNames};
use plexus_core::storage::target_rules::{
    AddRuleOutcome, CoveringDeny, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{
    AuditActor, AuditRecord, CatalogAction, ConnectionRecord, LiftedRestriction, LooseningWrite,
    OwnedPolicyOutcome, PolicySummary,
};
use plexus_core::targets::{RuleValueError, TargetScope};
use plexus_core::text::bounded_label;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// Paired apps act for the same operator as the local app. Their transport
// principal identifies the actor, not a second owner of the operator's data.
const OPERATOR_OWNER: &str = "direct";
const POLICY_LIST_BYTES: usize = 64 * 1024;
pub(super) const ADD_MCP: &str = "connections.add_mcp";
pub(super) const REMOVE_MCP: &str = "connections.remove_mcp";
pub(super) const ACCEPT_MCP_CHANGE: &str = "connections.accept_mcp_change";

#[path = "connections_app/added_mcp.rs"]
mod added_mcp;
#[path = "app_ops/all_computers.rs"]
mod all_computers;
#[path = "connections_app/tools.rs"]
mod tools;

#[derive(Clone, Copy)]
pub(super) enum Method {
    AddRule,
    PrepareRule,
    ListPolicies,
    SetPolicy,
    ListAudit,
    ListTools,
    ApproveTools,
    SetTool,
    AddMcp,
    RemoveMcp,
    AcceptMcpChange,
    SetAskForAccess,
}

impl Method {
    fn changes_something(self) -> bool {
        !matches!(
            self,
            Self::ListPolicies | Self::ListAudit | Self::ListTools | Self::PrepareRule
        )
    }

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::AddRule => "rules.add",
            Self::PrepareRule => "rules.prepare",
            Self::ListPolicies => "policies.list",
            Self::SetPolicy => "policies.set",
            Self::ListAudit => "audit.list",
            Self::ListTools => "connections.tools",
            Self::ApproveTools => "connections.tools.approve",
            Self::SetTool => "connections.tools.set",
            Self::AddMcp => ADD_MCP,
            Self::RemoveMcp => REMOVE_MCP,
            Self::AcceptMcpChange => ACCEPT_MCP_CHANGE,
            Self::SetAskForAccess => "connections.ask_for_access.set",
        }
    }

    pub(super) fn parse(name: &str) -> Option<Self> {
        [
            Self::AddRule,
            Self::PrepareRule,
            Self::ListPolicies,
            Self::SetPolicy,
            Self::ListAudit,
            Self::ListTools,
            Self::ApproveTools,
            Self::SetTool,
            Self::AddMcp,
            Self::RemoveMcp,
            Self::AcceptMcpChange,
            Self::SetAskForAccess,
        ]
        .into_iter()
        .find(|method| method.name() == name)
    }

    pub(super) fn admitted(self, binding: &RouteBinding) -> bool {
        // A person can review held revisions from their phone too. Keep server
        // management itself on desktop and require the phone's production proof.
        binding.connections_app
            || match self {
                Self::ListPolicies | Self::ListAudit => binding.phone_route,
                Self::AddRule
                | Self::PrepareRule
                | Self::SetPolicy
                | Self::ListTools
                | Self::ApproveTools
                | Self::SetTool
                | Self::SetAskForAccess => plugin_access::phone_has_production_proof(binding),
                Self::AddMcp | Self::RemoveMcp | Self::AcceptMcpChange => false,
            }
    }
}

pub(super) fn unadmitted(method: Method) -> ErrorBody {
    // Every caller but the app on the server's own computer gets the same
    // answer about a changed program, whether its route has other operations
    // or not.
    if matches!(method, Method::AcceptMcpChange) {
        return tools::local_change_elsewhere();
    }
    ErrorBody::new(
        "caller_not_allowed",
        "this operation requires an admitted operator app route",
    )
}

fn invalid(message: &str) -> ErrorBody {
    ErrorBody::new("invalid_request", message)
}

fn unknown_connection(before_change: bool) -> ErrorBody {
    RefusalCause::new(Why::ConnectionGone)
        .not_started(before_change)
        .error(ErrorBody::new(
            "unknown_connection",
            "there is no connection with that id on this route",
        ))
}

fn unknown_action(action: &str, before_change: bool) -> ErrorBody {
    RefusalCause::new(Why::ToolGone {
        tool: action.into(),
    })
    .not_started(before_change)
    .error(ErrorBody::new(
        "unknown_action",
        "the connection does not have that action",
    ))
}

fn action_unavailable(action: &CatalogAction, before_change: bool) -> ErrorBody {
    let body = ErrorBody::new(
        "action_unavailable",
        "This action is switched off in Service Connections, so it can't run; there is nothing to allow.",
    );
    let tool = action.name.clone();
    let why = match (action.switched_off, action.quarantine_reason.as_deref()) {
        (true, _) => Why::ToolOff { tool: Some(tool) },
        (
            false,
            Some(
                "tool_changed_requires_approval"
                | "schema_changed_requires_review"
                | "recipient_schema_requires_review",
            ),
        ) => Why::ToolChanged { tool },
        (false, Some("credential_returning_tool")) => Why::ToolReturnsSecrets { tool },
        (false, Some("app_retired")) => Why::PluginGone { plugin: None },
        (false, None) if action.status == "disabled" && action.tool_label.is_some() => {
            Why::ToolGone { tool }
        }
        _ => return body,
    };
    RefusalCause::new(why)
        .not_started(before_change)
        .error(body)
}

fn action_available(action: &CatalogAction) -> bool {
    // The catalog projects switched-off server tools as disabled and tools
    // held for review as quarantined. Only active actions can run.
    action.status == "active"
}

fn operation_failure(error: &impl std::fmt::Display) -> ErrorBody {
    tracing::warn!(target: "storage", %error, "operator app store operation failed");
    ErrorBody::new(
        "store_failure",
        "the operator app operation could not access the store",
    )
    .with_detail(json!({"retryable":true}))
}

fn store_failure(error: &cortexkit_store::StoreError) -> ErrorBody {
    store_failure_at(error, StorePhase::Unproven)
}

fn store_failure_at(error: &cortexkit_store::StoreError, phase: StorePhase) -> ErrorBody {
    crate::app_causes::store_error(operation_failure(error), error, phase)
}

fn store_read_failure(error: &cortexkit_store::StoreError, changes: bool) -> ErrorBody {
    store_failure_at(
        error,
        if changes {
            StorePhase::BeforeChange
        } else {
            StorePhase::Unproven
        },
    )
}

fn check_unavailable(
    reason: &str,
    why: Why,
    upstream: Option<&cortexkit_causes::Causes>,
) -> ErrorBody {
    RefusalCause::before_change(why).error_from(
        ErrorBody::new(
            "operator_confirmation_unavailable",
            "Nothing changed. Verifying it's you didn't complete.",
        )
        .with_detail(json!({"reason":reason})),
        upstream.map(|causes| (causes, "subc")),
    )
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ErrorBody> {
    serde_json::from_value(value).map_err(|_| invalid("invalid operator app parameters"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    #[serde(default = "empty_params")]
    params: Value,
}

fn empty_params() -> Value {
    json!({})
}

pub(super) struct Request {
    method: Method,
    route: RouteFrameContext,
    principal: Principal,
    route_kind: &'static str,
    writer: mpsc::Sender<Frame>,
    bindings: Arc<RouteBindings>,
}

impl Request {
    pub(super) fn new(
        frame: &Frame,
        method: Method,
        principal: Principal,
        phone_route: bool,
        writer: mpsc::Sender<Frame>,
        bindings: Arc<RouteBindings>,
    ) -> Self {
        Self {
            method,
            route: RouteFrameContext {
                version: frame.header.ver,
                channel: frame.header.channel,
                epoch: frame.header.epoch,
                correlation: frame.header.corr,
            },
            route_kind: route_kind(&principal, phone_route),
            principal,
            writer,
            bindings,
        }
    }

    /// `None` also when the route is gone, and then nothing gets written.
    pub(super) fn press_by(&self, verified: bool) -> Option<PressBy> {
        let binding = self
            .bindings
            .binding(self.route.channel, self.route.epoch)
            .ok()??;
        binding
            .press_place()
            .map(|place| PressBy::new(place, verified))
    }

    pub(super) async fn reply(
        &self,
        frame: &Frame,
        state: &Arc<ModuleState>,
        result: Result<Value, ErrorBody>,
    ) -> Result<(), ModuleError> {
        let added = match (self.method, &result) {
            (Method::AddMcp, Ok(reply)) => reply["connection_id"]
                .as_str()
                .map(|id| (id.to_owned(), reply["state"] == "auth_required")),
            _ => None,
        };
        let sent = connections_app::reply(&self.writer, frame, result).await;
        // Discovery is follow-up to a committed add, not part of its request.
        if let Some((id, waiting_for_auth)) = added {
            added_mcp::after_add(state, id, waiting_for_auth);
        }
        sent
    }

    pub(super) async fn run(
        &self,
        state: &Arc<ModuleState>,
        body: Value,
    ) -> Result<Value, ErrorBody> {
        let method = self.method;
        if matches!(method, Method::AddMcp) {
            added_mcp::refuse_local_commands(&body)?;
        }
        let envelope: Envelope = if matches!(
            method,
            Method::ListTools | Method::ApproveTools | Method::SetTool
        ) {
            tools::decode_named(body)?
        } else {
            decode(body)?
        };
        debug_assert_eq!(envelope.method, method.name());
        match method {
            Method::AddRule => {
                let mut params = envelope.params;
                let signed = all_computers::take_container(&mut params)?;
                self.add_rule(state, decode(params)?, signed).await
            }
            Method::PrepareRule => self.prepare_rule(state, envelope.params).await,
            Method::ListPolicies => self.list_policies(state, decode(envelope.params)?).await,
            Method::SetPolicy => self.set_policy(state, decode(envelope.params)?).await,
            Method::ListAudit => self.list_audit(state, decode(envelope.params)?).await,
            Method::ListTools => {
                self.list_tools(state, tools::decode_named(envelope.params)?)
                    .await
            }
            Method::ApproveTools => {
                self.approve_tools(state, tools::decode_named(envelope.params)?)
                    .await
            }
            Method::SetTool => {
                self.set_tool(state, tools::decode_named(envelope.params)?)
                    .await
            }
            Method::AddMcp => self.add_mcp_form(state, decode(envelope.params)?).await,
            Method::RemoveMcp => self.remove_mcp(state, decode(envelope.params)?).await,
            Method::AcceptMcpChange => {
                self.accept_mcp_change(state, decode(envelope.params)?)
                    .await
            }
            Method::SetAskForAccess => {
                self.set_ask_for_access(state, decode(envelope.params)?)
                    .await
            }
        }
    }

    async fn store_work<T: Send + 'static>(
        &self,
        store: &Arc<PlexusStore>,
        work: impl FnOnce(&PlexusStore) -> Result<T, ErrorBody> + Send + 'static,
    ) -> Result<T, ErrorBody> {
        // A person can take time to answer. Only the short store phases occupy
        // the blocking queue, never the wait for operator.confirm.
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.bindings.blocking.clone().acquire_owned(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| {
            RefusalCause::new(Why::Busy)
                .not_started(self.method.changes_something())
                .error(
                    ErrorBody::new(
                        "resource_exhausted",
                        "the operation expired waiting for work capacity",
                    )
                    .with_detail(json!({"retryable":true})),
                )
        })?;
        let store = Arc::clone(store);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(&store)
        })
        .await
        .map_err(|error| operation_failure(&error))?
    }

    async fn write<T: Send + 'static>(
        &self,
        store: &Arc<PlexusStore>,
        method: Method,
        work: impl FnOnce(&PlexusStore, AuditActor<'_>) -> Result<T, ErrorBody> + Send + 'static,
    ) -> Result<T, ErrorBody> {
        let (bindings, route, principal, kind) = (
            Arc::clone(&self.bindings),
            self.route,
            self.principal.clone(),
            self.route_kind,
        );
        self.store_work(store, move |store| {
            // Keep the original route live through the write. A queued Goodbye
            // or rebind must not authorize work on a replacement route.
            let routes = bindings
                .inner
                .read()
                .map_err(|error| operation_failure(&error))?;
            if !routes
                .get(&(route.channel, route.epoch))
                .is_some_and(|binding| {
                    binding.principal == principal
                        && method.admitted(binding)
                        && route_kind(&binding.principal, binding.phone_route) == kind
                })
            {
                return Err(check_unavailable(
                    "the caller route closed before the change was written",
                    Why::CheckNotCompleted,
                    None,
                ));
            }
            work(
                store,
                AuditActor {
                    kind,
                    principal: &principal::principal_key(&principal),
                },
            )
        })
        .await
    }

    async fn confirm(
        &self,
        method: Method,
        connection_id: &str,
        actions: &[&str],
        question: &Question,
    ) -> Result<bool, ErrorBody> {
        let len = question.summary.chars().count();
        let max = operator_confirmation::MAX_SUMMARY_CHARS;
        let (outcome, result) = if len > max {
            let error = check_unavailable(
                &format!("the Verify it's you summary is {len} characters; the computer accepts at most {max}"),
                Why::CheckNotCompleted,
                None,
            );
            ("operator_confirmation_unavailable", Err(error))
        } else {
            match operator_confirmation::confirm(
                method.name(),
                question,
                self.route,
                &self.writer,
                &self.bindings.control_replies,
            )
            .await
            {
                Ok(()) => ("approved", Ok(true)),
                Err(refusal) if refusal.code == "operator_confirmation_declined" => {
                    ("declined", Ok(false))
                }
                Err(refusal) => (
                    refusal.code,
                    Err(check_unavailable(
                        &refusal.reason,
                        Why::CheckNotCompleted,
                        refusal.causes.as_ref(),
                    )),
                ),
            }
        };
        let action = match actions {
            [] => "-".into(),
            [name] => (*name).to_owned(),
            names if names.len() <= 10 => format!("{names:?}"),
            names => format!("{:?} +{} more", &names[..10], names.len() - 10),
        };
        // Log selectors only. Summaries and refusal details can include private
        // holder or target information. The log writer escapes vendor names.
        tracing::info!(
            target: "wire",
            method = method.name(),
            %connection_id,
            %action,
            outcome,
            "app confirmation"
        );
        result
    }

    /// Everything that is looked at before the person verifies that it's them, or signs.
    async fn check_rule(
        &self,
        state: &ModuleState,
        params: AddRule,
    ) -> Result<CheckedRule, ErrorBody> {
        let before_change = self.method.changes_something();
        self.store_work(state.store(), move |store| {
            let connection = operator_connection(store, &params.connection_id, before_change)?;
            let manifest = reviewed_manifest_for(store, &connection, before_change)?;
            if manifest
                .actions_baseline
                .iter()
                .any(|action| action.name == params.action && action.email_send == Some(true))
            {
                return Err(no_rule_for_email(&params.action, before_change));
            }
            let allow = matches!(params.effect, Effect::Allow);
            let catalog = if params.action != "*" && (allow || manifest.tools.is_some()) {
                store
                    .catalog_action(
                        &connection.principal,
                        &connection.connection_id,
                        &params.action,
                    )
                    .map_err(|error| store_read_failure(&error, before_change))?
            } else {
                None
            };
            if let Some(action) = catalog
                .as_ref()
                .filter(|action| allow && !action_available(action))
            {
                return Err(action_unavailable(action, before_change));
            }
            if allow
                && store
                    .destructive_tool_allow_forbidden(
                        &connection.principal,
                        &connection.connection_id,
                        &params.action,
                    )
                    .map_err(|error| store_read_failure(&error, before_change))?
            {
                return Err(destructive_tool_allow_forbidden(
                    Some(&params.action),
                    before_change,
                ));
            }
            let discovered = manifest.tools.is_some()
                && catalog
                    .as_ref()
                    .is_some_and(|action| action.tool_label.is_some());
            let rule = params.rule(&manifest, discovered, before_change)?;
            let phrase = if allow {
                if rule.action != "*" && catalog.is_none() {
                    return Err(unknown_action(&rule.action, before_change));
                }
                if let Some(deny) = store
                    .covering_target_deny(&connection.principal, &connection.connection_id, &rule)
                    .map_err(|error| store_read_failure(&error, before_change))?
                {
                    return Err(stopped_by_deny(&deny, before_change));
                }
                let display_name = store
                    .connection_name_with_account(&connection, Some(&manifest.name))
                    .map_err(|error| store_read_failure(&error, before_change))?;
                let title = if rule.target == RuleTarget::Action {
                    catalog.as_ref().map_or(rule.action.as_str(), action_title)
                } else {
                    &rule.action
                };
                Some(RuleQuestion {
                    tool: action_short_title(
                        &rule.action,
                        title,
                        action_words_to(&manifest, &rule.action),
                    ),
                    plugin: confirmation_plugin(store, &connection, display_name),
                    sends_email: reviewed_send_email(&manifest, &rule.action),
                })
            } else {
                None
            };
            Ok(CheckedRule {
                connection: params.connection_id,
                rule,
                phrase,
                manifest,
            })
        })
        .await
    }

    async fn add_rule(
        &self,
        state: &Arc<ModuleState>,
        params: AddRule,
        signed: Option<Vec<u8>>,
    ) -> Result<Value, ErrorBody> {
        let checked = self.check_rule(state, params).await?;
        if let Some(container) = signed {
            let allow = all_computers::tool_allow(&checked);
            let (row_id, is_new) = self.take_signed(state, container, allow).await?;
            let outcome = if is_new { "added" } else { "unchanged" };
            return Ok(json!({"outcome":outcome,"rule_id":row_id,"shared":true}));
        }
        let CheckedRule {
            connection,
            rule,
            phrase,
            manifest,
        } = checked;
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        // Both the question and the history name the Fonso.
        let names = holder_names(&rule.holder, &fleet).await;
        let verified = if let Some(phrase) = phrase {
            let question = phrase.question(&manifest, &rule, &names);
            if !self
                .confirm(Method::AddRule, &connection, &[&rule.action], &question)
                .await?
            {
                return Ok(json!({"outcome":"declined"}));
            }
            operator_confirmation::verified_after_confirmation(Method::AddRule.name())
        } else {
            false
        };
        let place = match rule.effect {
            RuleEffect::Deny => crate::fleet_guard::writing::place_for_denies(state),
            RuleEffect::Allow => None,
        };
        let names = RuleNames {
            agents: names,
            ..RuleNames::default()
        };
        let from = self.press_by(verified);
        self.write(state.store(), Method::AddRule, move |store, actor| {
            let connection = operator_connection(store, &connection, true)?;
            if reviewed_manifest_for(store, &connection, true)? != manifest {
                return Err(check_unavailable(
                    "the connection's reviewed actions changed before the rule could be saved",
                    Why::ChangedMeanwhile,
                    None,
                ));
            }
            let (outcome, id) = match store
                .add_target_rule_with_history(
                    &connection.principal,
                    &connection.connection_id,
                    &rule,
                    actor,
                    place,
                    from.map(|from| (from, &names)),
                )
                .map_err(|error| {
                    store_failure_at(
                        &error,
                        if rule.effect == RuleEffect::Allow {
                            StorePhase::SingleTransaction
                        } else {
                            StorePhase::Unproven
                        },
                    )
                })? {
                AddRuleOutcome::Applied(id) => ("added", id),
                AddRuleOutcome::Unchanged(id) => ("unchanged", id),
                AddRuleOutcome::Shared { row_id, added } => {
                    let outcome = if added { "added" } else { "unchanged" };
                    return Ok(json!({"outcome":outcome,"rule_id":row_id,"shared":true}));
                }
                AddRuleOutcome::ConnectionNotFound => return Err(unknown_connection(false)),
                AddRuleOutcome::InvalidRule => return Err(invalid("the rule is not valid")),
                AddRuleOutcome::DestructiveToolAllowForbidden => {
                    return Err(destructive_tool_allow_forbidden(Some(&rule.action), true))
                }
                AddRuleOutcome::StoppedByDeny(deny) => return Err(stopped_by_deny(&deny, false)),
            };
            Ok(json!({"outcome":outcome,"rule_id":id}))
        })
        .await
    }

    async fn list_policies(
        &self,
        state: &ModuleState,
        params: ListPolicies,
    ) -> Result<Value, ErrorBody> {
        crate::fleet_guard::first_book::page(state, None, Some(&params.connection_id)).await;
        let now = state.runtime.web_search.now_ms();
        let asks_no_more = state
            .runtime
            .engine
            .safety_settings()
            .choices()
            .allow_ask_first_writes;
        let (manifest, actions, stored, mut rules, shared, unasked) = self
            .store_work(state.store(), move |store| {
                let connection = operator_connection(store, &params.connection_id, false)?;
                let manifest = reviewed_manifest(store, &connection)?;
                let owner = &connection.principal;
                let connection = &connection.connection_id;
                let actions = store
                    .list_catalog_actions_all(owner, connection)
                    .map_err(|error| store_failure(&error))?;
                let stored: BTreeMap<_, _> = store
                    .list_policies(owner, Some(connection))
                    .map_err(|error| store_failure(&error))?
                    .into_iter()
                    .map(|row| (row.action_selector.clone(), row))
                    .collect();
                let rules = core_permissions::list_connection_rules(store, connection, now)
                    .map_err(|error| store_failure(&error))?;
                let shared =
                    core_permissions::list_shared_denies(store, None, Some(connection), now)
                        .map_err(|error| store_failure(&error))?;
                let unasked = asks_no_more
                    .then(|| store.tools_that_may_skip_asking(owner, connection))
                    .transpose()
                    .map_err(|error| store_failure(&error))?;
                Ok((manifest, actions, stored, rules, shared, unasked))
            })
            .await?;
        let any = stored.get("*");
        let allowed_by_rule: BTreeSet<_> = rules
            .iter()
            .map(|row| &row.rule().rule)
            .filter(|rule| rule.effect == RuleEffect::Allow)
            .map(|rule| rule.action.as_str())
            .collect();
        let mut policies: Vec<_> = actions
            .iter()
            .filter_map(|action| {
                let exact = stored.get(&action.name);
                let available = action_available(action);
                // Only an exact allow needs cleanup. Inherited settings and
                // narrowing rules don't keep a switched-off action on the list.
                (available
                    || exact.is_some_and(|row| row.effect == "allow")
                    || allowed_by_rule.contains(action.name.as_str()))
                .then(|| policy_row(&manifest, action, exact, any, available, unasked.as_ref()))
            })
            .collect();
        if let Some(any) = any {
            policies.push(PolicyRow {
                action: "*",
                action_label: "*",
                title: action_short_title("*", "*", None),
                words: None,
                targets: BTreeSet::new(),
                setting: Some(&any.effect),
                default: None,
                in_force: None,
                label: "the setting for actions without their own".into(),
                available: None,
                email_send: None,
            });
        }
        rules.sort_unstable_by(|a, b| rule_sort_key(a).cmp(&rule_sort_key(b)));
        let agents: Vec<_> = rules
            .iter()
            .filter_map(RuleRow::agent_id)
            .chain(shared.iter().filter_map(SharedDenyRow::agent_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let pairings: BTreeSet<_> = rules
            .iter()
            .filter_map(RuleRow::pairing_key)
            .map(|(fingerprint, pairing)| (fingerprint.to_owned(), pairing.to_owned()))
            .collect();
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let (agents, pairings) = tokio::join!(
            catalog_consumer::card_fleet_labels(&fleet, &agents),
            self.pairing_names(pairings.into_iter()),
        );
        let shared_rows = shared.iter().map(|row| {
            let agent = row.agent_id().and_then(|id| agents.get(id));
            shared_deny_row(row, &manifest, &actions, agent.map(String::as_str))
        });
        let rule_rows = rules.iter().map(|row| {
            let agent = row.agent_id().and_then(|id| agents.get(id));
            let peer = row.pairing_key().and_then(|(fingerprint, pairing)| {
                pairings.get(&(fingerprint.into(), pairing.into()))
            });
            policy_rule_row(
                row,
                &manifest,
                &actions,
                agent.map(String::as_str),
                peer.map(String::as_str),
            )
        });
        // The shared ones come first, because no other rule wins against them and a long list
        // is cut at the end.
        let rows: Vec<_> = shared_rows.chain(rule_rows).collect();
        bounded_policy_list(&policies, rows.into_iter())
    }

    async fn set_policy(&self, state: &ModuleState, params: SetPolicy) -> Result<Value, ErrorBody> {
        let effect = params.effect.name();
        let (params, expected_manifest) = if effect == "allow" {
            let (params, check) = self
                .store_work(state.store(), move |store| {
                    let connection = operator_connection(store, &params.connection_id, true)?;
                    let manifest = reviewed_manifest_for(store, &connection, true)?;
                    if params.action != "*"
                        && manifest.actions_baseline.iter().any(|action| {
                            action.name == params.action && action.email_send == Some(true)
                        })
                    {
                        return Err(no_rule_for_email(&params.action, true));
                    }
                    let owner = &connection.principal;
                    let label = if params.action == "*" {
                        "*".to_string()
                    } else {
                        let action = store
                            .catalog_action(owner, &params.connection_id, &params.action)
                            .map_err(|error| store_read_failure(&error, true))?
                            .ok_or_else(|| unknown_action(&params.action, true))?;
                        if !action_available(&action) {
                            return Err(action_unavailable(&action, true));
                        }
                        // Such a tool asks each time whatever is set, so the
                        // person must not verify a setting that does nothing.
                        if store
                            .destructive_tool_allow_forbidden(
                                owner,
                                &params.connection_id,
                                &params.action,
                            )
                            .map_err(|error| store_read_failure(&error, true))?
                        {
                            return Err(destructive_tool_allow_forbidden(
                                Some(&params.action),
                                true,
                            ));
                        }
                        action_short_title(
                            &params.action,
                            action_title(&action),
                            action_words_to(&manifest, &params.action),
                        )
                    };
                    let unchanged = store
                        .list_policies(owner, Some(&params.connection_id))
                        .map_err(|error| store_read_failure(&error, true))?
                        .iter()
                        .any(|row| {
                            row.action_selector == params.action
                                && row.effect == effect
                                && row.expires_at.is_none()
                        });
                    Ok(if unchanged {
                        (params, None)
                    } else {
                        let display_name = store
                            .connection_name_with_account(&connection, Some(&manifest.name))
                            .map_err(|error| store_read_failure(&error, true))?;
                        let plugin = confirmation_plugin(store, &connection, display_name.clone());
                        let question = if params.action != "*" {
                            QuestionPhrase::LetAllUseTool {
                                plugin,
                                tool: label,
                            }
                            .into()
                        } else if manifest.tools.is_some() {
                            QuestionPhrase::LetAllRead { plugin }.into()
                        } else {
                            let words = action_words_to(&manifest, &params.action);
                            let phrase =
                                action_phrase(&display_name, &params.action, &label, words);
                            Question::plain(loosening::fit(
                                "Let Fonsos ",
                                &phrase,
                                " without asking",
                            ))
                        };
                        (params, Some((manifest, question)))
                    })
                })
                .await?;
            let Some((manifest, summary)) = check else {
                return Ok(json!({"outcome":"unchanged"}));
            };
            if !self
                .confirm(
                    Method::SetPolicy,
                    &params.connection_id,
                    &[&params.action],
                    &summary,
                )
                .await?
            {
                return Ok(json!({"outcome":"declined"}));
            }
            (params, manifest)
        } else {
            return self.set_restriction(state, params).await;
        };
        let written = self
            .write_policy(state, &params, Some(expected_manifest), None)
            .await?;
        policy_reply(written, &params.action)
    }

    /// Save an `ask_first` or `block`. The person verifies it first when it holds
    /// back less than what is set now, for example "ask first" where calls are
    /// blocked.
    async fn set_restriction(
        &self,
        state: &ModuleState,
        params: SetPolicy,
    ) -> Result<Value, ErrorBody> {
        let lifted = match self.write_policy(state, &params, None, None).await? {
            LooseningWrite::NeedsCheck(lifted) => lifted,
            written => return policy_reply(written, &params.action),
        };
        let (action, effect) = (params.action.clone(), params.effect.name());
        let stored = lifted.clone();
        let summary = self
            .store_work(state.store(), move |store| {
                if effect == "ask_first" && action != "*" {
                    if let Some(row) = stored.first() {
                        let connection = &row.stored.connection_id;
                        if let Some(info) = confirmation_tool(store, connection, &action)
                            .filter(|info| info.available)
                        {
                            return Ok(QuestionPhrase::UnblockTool {
                                tool: info.title,
                                plugin: info.plugin,
                            }
                            .into());
                        }
                    }
                }
                Ok(Question::plain(loosening::weaker_restriction_summary(
                    store, &action, effect, None, &stored,
                )))
            })
            .await?;
        if !self
            .confirm(
                Method::SetPolicy,
                &params.connection_id,
                &[&params.action],
                &summary,
            )
            .await?
        {
            return Ok(json!({"outcome":"declined"}));
        }
        let written = self
            .write_policy(state, &params, None, Some(lifted))
            .await?;
        policy_reply(written, &params.action)
    }

    /// Save a setting. `expected_manifest` is the one that an `allow` was
    /// verified with, and `confirmed` holds the restrictions that the person
    /// agreed to weaken.
    async fn write_policy(
        &self,
        state: &ModuleState,
        params: &SetPolicy,
        expected_manifest: Option<Arc<AppManifest>>,
        confirmed: Option<Vec<LiftedRestriction>>,
    ) -> Result<PolicyWrite, ErrorBody> {
        let effect = params.effect.name();
        let (connection_id, action) = (params.connection_id.clone(), params.action.clone());
        self.write(state.store(), Method::SetPolicy, move |store, actor| {
            let connection = operator_connection(store, &connection_id, true)?;
            let owner = &connection.principal;
            // The service can call the tool destructive while the person
            // verifies.
            if effect == "allow"
                && action != "*"
                && store
                    .destructive_tool_allow_forbidden(owner, &connection_id, &action)
                    .map_err(|error| store_read_failure(&error, true))?
            {
                return Err(destructive_tool_allow_forbidden(Some(&action), true));
            }
            if let Some(expected) = expected_manifest {
                if reviewed_manifest_for(store, &connection, true)? != expected {
                    return Err(check_unavailable(
                        "the connection's reviewed actions changed while waiting for you to verify it's you",
                        Why::ChangedMeanwhile,
                        None,
                    ));
                }
            }
            store
                .set_owned_policy_audited(
                    owner,
                    &connection_id,
                    &action,
                    effect,
                    confirmed.as_ref(),
                    &|_| {
                        let mut audit = AuditRecord::ceremony(
                            owner,
                            None,
                            Some(&connection_id),
                            "set_policy",
                            "write",
                            None,
                        );
                        audit.actor = actor.kind.into();
                        audit.acting_principal = actor.principal.into();
                        audit.risk = None;
                        audit.args_redaction_summary = Some(format!("policy effect={effect}"));
                        audit
                    },
                )
                .map_err(|error| store_failure_at(&error, if effect == "allow" { StorePhase::SingleTransaction } else { StorePhase::Unproven }))
        })
        .await
    }

    /// Whether Fonsos may ask the person for more access at this service. It
    /// gives nobody a right, so nobody has to verify that it's them.
    async fn set_ask_for_access(
        &self,
        state: &ModuleState,
        params: SetAskForAccess,
    ) -> Result<Value, ErrorBody> {
        self.write(state.store(), Method::SetAskForAccess, move |store, _| {
            let SetAskForAccess { connection_id, on } = params;
            let set = store
                .set_ask_for_access(&connection_id, on, plexus_core::storage::now_ms())
                .map_err(|error| store_failure_at(&error, StorePhase::SingleTransaction))?;
            if set {
                return Ok(json!({"connection_id": connection_id, "ask_for_access": on}));
            }
            operator_connection(store, &connection_id, true)?;
            Err(invalid(
                "this connection's sign-in can't get more access through a card",
            ))
        })
        .await
    }

    async fn list_audit(&self, state: &ModuleState, params: ListAudit) -> Result<Value, ErrorBody> {
        let rows = self
            .store_work(state.store(), move |store| {
                store
                    .invoke_audit_rows(
                        OPERATOR_OWNER,
                        InvokeAuditFilter {
                            connection_id: params.connection_id.as_deref(),
                            agent_id: params.agent_id.as_deref(),
                            cursor: params.cursor,
                            limit: params.limit,
                        },
                    )
                    .map_err(|error| store_failure(&error))
            })
            .await?;
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let agents: Vec<_> = rows.agent_ids().into_iter().collect();
        let pairings = rows.pairing_keys().into_iter().cloned();
        let (agents, pairings) = tokio::join!(
            catalog_consumer::card_fleet_labels(&fleet, &agents),
            self.pairing_names(pairings)
        );
        serde_json::to_value(rows.render(&InvokeAuditNames { agents, pairings }))
            .map_err(|error| operation_failure(&error))
    }

    async fn pairing_names(
        &self,
        keys: impl Iterator<Item = (String, String)>,
    ) -> BTreeMap<(String, String), String> {
        DaemonScopeReader::new(
            self.writer.clone(),
            self.route.version,
            Arc::clone(&self.bindings.control_replies),
        )
        .pairing_names(keys)
        .await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddRule {
    connection_id: String,
    action: String,
    holder: Holder,
    target: Option<Target>,
    effect: Effect,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Holder {
    Agent { agent_id: String },
    AnyLocal {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    kind: TargetKind,
    scope: TargetScope,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Allow,
    Deny,
}

/// A rule that could be saved now.
struct CheckedRule {
    connection: String,
    rule: NewTargetRule,
    /// What the person verifies that it's them for. A "Don't allow" has none.
    phrase: Option<RuleQuestion>,
    manifest: Arc<AppManifest>,
}

struct RuleQuestion {
    tool: String,
    plugin: Thing,
    sends_email: bool,
}

impl RuleQuestion {
    fn question(
        self,
        manifest: &AppManifest,
        rule: &NewTargetRule,
        names: &BTreeMap<String, String>,
    ) -> Question {
        let holder = rule_check_holder(&rule.holder, names);
        let fonso = |id: &String| {
            // A name isn't translated, so a Fonso without one is named by its id alone.
            let name = names.get(id).filter(|name| !name.trim().is_empty());
            Thing::new(id, name.unwrap_or(id))
        };
        let Self {
            tool,
            plugin,
            sends_email,
        } = self;
        match (&rule.holder, &rule.target) {
            (RuleHolder::Agent(id), RuleTarget::Action) if rule.action != "*" => {
                QuestionPhrase::LetUseTool {
                    fonso: fonso(id),
                    tool,
                    plugin,
                }
                .into()
            }
            (RuleHolder::AnyLocal, RuleTarget::Action) if rule.action != "*" => {
                QuestionPhrase::LetAllUseTool { plugin, tool }.into()
            }
            (
                RuleHolder::Agent(id),
                RuleTarget::Target {
                    kind: TargetKind::Email,
                    scope: TargetScope::Exact,
                    value,
                },
            ) if sends_email => QuestionPhrase::LetEmail {
                fonso: fonso(id),
                address: value.clone(),
                plugin,
            }
            .into(),
            _ => Question::plain(plain_rule_summary(
                manifest,
                &plugin.name,
                rule,
                &tool,
                &holder,
            )),
        }
    }
}

fn confirmation_plugin(
    store: &PlexusStore,
    connection: &ConnectionRecord,
    display: String,
) -> Thing {
    let id = store
        .catalog_package_of(&connection.connection_id)
        .unwrap_or_else(|| connection.app_key.clone());
    Thing::new(id, display)
}

pub(super) struct ConfirmationTool {
    pub plugin: Thing,
    pub title: String,
    pub sends_email: bool,
    pub available: bool,
}

pub(super) fn confirmation_tool(
    store: &PlexusStore,
    id: &str,
    action: &str,
) -> Option<ConfirmationTool> {
    let connection = store.connection(OPERATOR_OWNER, id).ok()??;
    let manifest = store.cached_manifest(&connection.app_key).ok()?;
    let display = store
        .connection_name_with_account(&connection, Some(&manifest.name))
        .ok()?;
    let row = store.catalog_action(OPERATOR_OWNER, id, action).ok()??;
    Some(ConfirmationTool {
        plugin: confirmation_plugin(store, &connection, display),
        title: action_short_title(
            action,
            action_title(&row),
            action_words_to(&manifest, action),
        ),
        sends_email: reviewed_send_email(&manifest, action),
        available: action_available(&row),
    })
}

impl AddRule {
    fn rule(
        &self,
        manifest: &AppManifest,
        discovered: bool,
        before_change: bool,
    ) -> Result<NewTargetRule, ErrorBody> {
        if !discovered || self.target.is_some() {
            validate_rule_action(
                manifest,
                &self.action,
                self.target.as_ref().map(|target| target.kind),
                before_change,
            )?;
        }
        let target = match &self.target {
            None => RuleTarget::Action,
            Some(Target { kind, scope, value }) => RuleTarget::Target {
                kind: *kind,
                scope: *scope,
                value: kind.validate_rule_value(*scope, value).map_err(|error| {
                    let (body, why) = match error {
                        RuleValueError::InvalidValue => (
                            ErrorBody::new(
                                "invalid_target_value",
                                "that target value cannot be used with this scope",
                            ),
                            Why::DestinationUnusable { kind: *kind },
                        ),
                        RuleValueError::PublicMailDomain => (
                            ErrorBody::new(
                                "public_mail_domain",
                                "a domain rule cannot cover a public mail domain",
                            ),
                            Why::PublicMailDomain {
                                domain: value.clone(),
                            },
                        ),
                    };
                    RefusalCause::new(why)
                        .not_started(before_change)
                        .error(body.with_detail(json!({"field":"target.value"})))
                })?,
            },
        };
        let holder = match &self.holder {
            Holder::Agent { agent_id }
                if !agent_id.trim().is_empty()
                    && operator_confirmation::valid_summary(agent_id) =>
            {
                RuleHolder::Agent(agent_id.clone())
            }
            Holder::Agent { .. } => {
                return Err(invalid("a Fonso holder requires a valid Fonso id"))
            }
            Holder::AnyLocal {} => RuleHolder::AnyLocal,
        };
        Ok(NewTargetRule {
            holder,
            action: self.action.clone(),
            target,
            effect: match self.effect {
                Effect::Allow => RuleEffect::Allow,
                Effect::Deny => RuleEffect::Deny,
            },
            made_by: RuleOrigin::App,
        })
    }
}

pub(super) const DESTRUCTIVE_ASKS_EACH_TIME: &str = "Destructive tools must be approved each time";

/// What an `allow` for every tool of a server's own list does: such a tool that
/// asks first still does, unless a setting names it.
pub(super) fn allow_all_listed_tools_summary(service: &str) -> String {
    let service = bounded_label(service, 90).unwrap_or_else(|| "the service".into());
    format!("Let Fonsos read with {service} without asking. Changes still ask you first")
}

fn destructive_tool_allow_forbidden(tool: Option<&str>, before_change: bool) -> ErrorBody {
    RefusalCause::new(Why::AsksEachTime {
        tool: tool.filter(|name| *name != "*").map(str::to_owned),
    })
    .not_started(before_change)
    .error(ErrorBody::new(
        "destructive_tool_allow_forbidden",
        DESTRUCTIVE_ASKS_EACH_TIME,
    ))
}

/// Neither a rule nor a policy lets a tool send email without asking.
fn no_rule_for_email(action: &str, before_change: bool) -> ErrorBody {
    RefusalCause::new(Why::EmailAllowedOnCard { tool: Some(action.into()) }).not_started(before_change).error(ErrorBody::new(
        "email_rule_required",
        "This tool sends email. You can allow that on the card of an email, or block the tool here.",
    )
    .with_detail(json!({"field":"action", "action":plexus_core::text::refusal_echo(action)})))
}

fn validate_rule_action(
    manifest: &AppManifest,
    action: &str,
    kind: Option<TargetKind>,
    before_change: bool,
) -> Result<(), ErrorBody> {
    let actions = manifest
        .actions_baseline
        .iter()
        .filter(|baseline| action == "*" || baseline.name == action);
    if action != "*" && actions.clone().next().is_none() {
        return Err(unknown_action(action, before_change));
    }
    if let Some(kind) = kind {
        if !actions
            .flat_map(|baseline| baseline.targets.iter().flatten())
            .any(|target| target.kind == kind)
        {
            return Err(ErrorBody::new(
                "target_kind_not_declared",
                "the action does not declare this target kind",
            )
            .with_detail(json!({"field":"target.kind"})));
        }
    }
    Ok(())
}

pub(super) async fn holder_names(
    holder: &RuleHolder,
    fleet: &impl catalog_consumer::Fleet,
) -> BTreeMap<String, String> {
    match holder {
        RuleHolder::Agent(id) => catalog_consumer::card_fleet_labels(fleet, &[id]).await,
        _ => BTreeMap::new(),
    }
}

fn reviewed_send_email(manifest: &AppManifest, action: &str) -> bool {
    action_words_to(manifest, action).is_some_and(|words| {
        matches!(
            words,
            "send email" | "send email to" | "send mail" | "send mail to"
        )
    })
}

pub(super) fn rule_check_holder(holder: &RuleHolder, names: &BTreeMap<String, String>) -> String {
    match holder {
        RuleHolder::Agent(id) => names
            .get(id)
            .filter(|label| !label.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| format!("the Fonso {id}")),
        _ => "any Fonso".to_owned(),
    }
}

fn plain_rule_summary(
    manifest: &AppManifest,
    connection: &str,
    rule: &NewTargetRule,
    title: &str,
    holder: &str,
) -> String {
    let render = |limit| {
        let label = |value, cap, fallback| {
            operator_confirmation::label(value, if limit { cap } else { usize::MAX }, fallback)
        };
        let holder = label(holder, 48, "this Fonso");
        let connection = label(connection, 55, "the service");
        let end = " without asking";
        let (head, value, tail) = match &rule.target {
            RuleTarget::Action => (
                format!("Let {holder} "),
                rule_verb_phrase(&connection, &rule.action, title, None),
                end.to_owned(),
            ),
            RuleTarget::Target { kind, scope, value } => {
                let destination = kind.format_rule_value(*scope, value);
                if let Some(words) = action_words_to(manifest, &rule.action) {
                    let to = if (*kind, *scope) == (TargetKind::Email, TargetScope::Domain)
                        && !words.ends_with(" to")
                    {
                        " to"
                    } else {
                        ""
                    };
                    let words = operator_confirmation::label(
                        words,
                        if limit { 55 } else { usize::MAX },
                        "use the tool with",
                    );
                    (
                        format!("Let {holder} {words}{to} "),
                        destination,
                        format!(" with {connection}{end}"),
                    )
                } else {
                    (
                        format!("Let {holder} use {connection} with "),
                        destination,
                        end.to_owned(),
                    )
                }
            }
        };
        if limit {
            loosening::fit(&head, &value, &tail)
        } else {
            format!("{head}{value}{tail}")
        }
    };
    let summary = render(false);
    if operator_confirmation::valid_summary(&summary) {
        summary
    } else {
        render(true)
    }
}

fn route_kind(principal: &Principal, phone: bool) -> &'static str {
    if phone {
        "fed-phone"
    } else if *principal == Principal::Direct {
        "operator_app"
    } else {
        "fed-app"
    }
}

fn operator_connection(
    store: &PlexusStore,
    connection: &str,
    before_change: bool,
) -> Result<ConnectionRecord, ErrorBody> {
    store
        .connection(OPERATOR_OWNER, connection)
        .map_err(|error| store_read_failure(&error, before_change))?
        .ok_or_else(|| unknown_connection(before_change))
}

fn reviewed_manifest(
    store: &PlexusStore,
    record: &ConnectionRecord,
) -> Result<Arc<AppManifest>, ErrorBody> {
    reviewed_manifest_for(store, record, false)
}

fn reviewed_manifest_for(
    store: &PlexusStore,
    record: &ConnectionRecord,
    before_change: bool,
) -> Result<Arc<AppManifest>, ErrorBody> {
    store
        .cached_manifest(&record.app_key)
        .map_err(|error| store_read_failure(&error, before_change))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListPolicies {
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAskForAccess {
    connection_id: String,
    on: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicy {
    connection_id: String,
    action: String,
    effect: PolicyEffect,
}

type PolicyWrite = LooseningWrite<OwnedPolicyOutcome, Vec<LiftedRestriction>>;

fn policy_reply(written: PolicyWrite, action: &str) -> Result<Value, ErrorBody> {
    match written {
        LooseningWrite::Written(OwnedPolicyOutcome::Set) => Ok(json!({"outcome":"set"})),
        LooseningWrite::Written(OwnedPolicyOutcome::Unchanged) => {
            Ok(json!({"outcome":"unchanged"}))
        }
        LooseningWrite::Written(OwnedPolicyOutcome::ConnectionNotFound) => {
            Err(unknown_connection(false))
        }
        LooseningWrite::Written(OwnedPolicyOutcome::ActionNotFound) => {
            Err(unknown_action(action, false))
        }
        LooseningWrite::NeedsCheck(_) | LooseningWrite::Changed => Err(check_unavailable(
            "the connection's settings changed while waiting for you to verify it's you",
            Why::ChangedMeanwhile,
            None,
        )),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PolicyEffect {
    Allow,
    AskFirst,
    Block,
}

impl PolicyEffect {
    fn name(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AskFirst => "ask_first",
            Self::Block => "block",
        }
    }
}

#[derive(Serialize)]
struct PolicyRow<'a> {
    action: &'a str,
    action_label: &'a str,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    words: Option<&'a ActionWords>,
    targets: BTreeSet<TargetKind>,
    /// The stored setting for this selector, or none if it has no setting.
    setting: Option<&'a str>,
    /// The catalog default based on the action's risk; absent for the `*` selector.
    default: Option<&'static str>,
    /// The effect that applies now: active action setting, active `*` setting, then catalog default.
    /// The `*` selector itself has no effective action policy.
    in_force: Option<&'static str>,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_send: Option<bool>,
}

fn policy_row<'a>(
    manifest: &'a AppManifest,
    action: &'a CatalogAction,
    exact: Option<&'a PolicySummary>,
    wildcard: Option<&PolicySummary>,
    available: bool,
    // With the setting that lets changes run without a question: a server's tools it covers.
    unasked: Option<&BTreeSet<String>>,
) -> PolicyRow<'a> {
    let effective = exact
        .filter(|row| row.state != "expired")
        .or_else(|| wildcard.filter(|row| row.state != "expired"));
    let action_label = action_title(action);
    let baseline = manifest
        .actions_baseline
        .iter()
        .find(|row| row.name == action.name);
    let email_send = baseline.is_some_and(|row| row.email_send == Some(true));
    let setting = effective.map(|row| PolicySetting::new(&row.action_selector, &row.effect));
    let effect = catalog_policy_effect(action, setting, None);
    let ask_skipped = effect == "ask_first"
        && action.risk == "write"
        && baseline.is_none_or(|row| row.targets.is_none())
        && unasked.is_some_and(|tools| {
            action.tool_label.is_none()
                || (tools.contains(&action.name)
                    && effective.is_none_or(|row| row.effect != "ask_first"))
        });
    let in_force = if email_send && effect != "block" {
        "ask_first"
    } else if ask_skipped {
        "allow"
    } else {
        effect
    };
    let words = baseline.and_then(|row| row.words.as_ref());
    let vendor = &manifest.name;
    let phrase = if action.name == "*" {
        format!("use “{vendor}” for actions without their own setting")
    } else if let Some(words) = words {
        let verb = action_verb_phrase(vendor, &action.name, action_label, Some(&words.to));
        format!("{verb} with “{vendor}”")
    } else {
        format!("use “{vendor}” for {action_label}")
    };
    let label = match in_force {
        "ask_first" if email_send => {
            "Sends email only with Send once or a matching email rule".to_owned()
        }
        "ask_first" => format!("Ask first before letting a Fonso {phrase}"),
        "block" => format!("The connection setting blocks calls to {phrase}"),
        _ if ask_skipped => format!("Your settings let a Fonso {phrase} without asking"),
        _ => format!("The connection setting allows calls to {phrase}"),
    };
    let title = action_short_title(
        &action.name,
        action_label,
        words.map(|words| words.to.as_str()),
    );
    PolicyRow {
        action: &action.name,
        action_label,
        title,
        words,
        targets: baseline
            .into_iter()
            .flat_map(|row| row.targets.iter().flatten())
            .map(|target| target.kind)
            .collect(),
        setting: exact.map(|row| row.effect.as_str()),
        default: Some(catalog_policy_effect(action, None, None)),
        in_force: Some(in_force),
        label: bounded_label(&label, 200).unwrap_or(label),
        available: (!available).then_some(false),
        email_send: email_send.then_some(true),
    }
}

pub(super) fn action_title(action: &CatalogAction) -> &str {
    plexus_core::text::short_title(action.title.as_deref()).unwrap_or(&action.name)
}

fn rule_sort_key(row: &RuleRow) -> (&str, Option<(TargetKind, u8, &str)>, &str) {
    let rule = row.rule();
    let target = match &rule.rule.target {
        RuleTarget::Action => None,
        RuleTarget::Target { kind, scope, value } => {
            let scope_order = match scope {
                TargetScope::Domain => 0,
                TargetScope::Exact => 1,
            };
            Some((*kind, scope_order, value.as_str()))
        }
    };
    (&rule.rule.action, target, &rule.rule_id)
}

fn policy_rule_row(
    row: &RuleRow,
    manifest: &AppManifest,
    actions: &[CatalogAction],
    fleet_label: Option<&str>,
    peer_name: Option<&str>,
) -> Value {
    let label = row.holder_label(fleet_label, peer_name);
    let scope_label = row.scope_label(fleet_label, peer_name);
    let rule = row.rule();
    let detail = &rule.rule;
    let holder = match &detail.holder {
        RuleHolder::Agent(agent_id) => json!({"kind":"agent","agent_id":agent_id}),
        RuleHolder::AnyLocal => json!({"kind":"any_local"}),
        RuleHolder::Module => json!({"kind":"module"}),
        RuleHolder::Paired { .. } => json!({"kind":"paired","label":label}),
    };
    let action = actions.iter().find(|action| action.name == detail.action);
    let action_label = action.map_or(detail.action.as_str(), action_title);
    let words = manifest
        .actions_baseline
        .iter()
        .find(|row| row.name == detail.action)
        .and_then(|row| row.words.as_ref());
    let title = rule_short_title(
        &detail.action,
        action_label,
        words.map(|words| words.to.as_str()),
    );
    let mut value = json!({
        "id":rule.rule_id, "holder":holder, "action":detail.action, "action_label":action_label,
        "title":title,
        "effect":if detail.effect == RuleEffect::Allow { "allow" } else { "deny" },
        "scope_label":scope_label,
    });
    if detail.action != "*" && action.is_some_and(|action| !action_available(action)) {
        value["available"] = json!(false);
    }
    if let Some(words) = words {
        value["words"] = json!(words);
    }
    if let RuleTarget::Target {
        kind,
        scope,
        value: target,
    } = &detail.target
    {
        value["target"] = json!({"kind":kind,"scope":scope,"value":target});
    }
    if let RuleOrigin::Card(card_ref) = &detail.made_by {
        value["card_ref"] = json!(card_ref);
    }
    if let Some(id) = row.stopped_by() {
        value["stopped_by"] = json!(id);
    }
    if row.is_shared() {
        value["shared"] = json!(true);
    }
    value
}

/// A shared "Don't allow" as a rule of the plugin's page.
fn shared_deny_row(
    row: &SharedDenyRow,
    manifest: &AppManifest,
    actions: &[CatalogAction],
    fleet_label: Option<&str>,
) -> Value {
    let holder = match row.agent_id() {
        Some(agent_id) => json!({"kind":"agent","agent_id":agent_id}),
        // One for a project's Fonsos stops every Fonso here, too.
        None => json!({"kind":"any_local"}),
    };
    let name = row.action();
    let action = actions.iter().find(|action| action.name == name);
    let words = manifest
        .actions_baseline
        .iter()
        .find(|row| row.name == name)
        .and_then(|row| row.words.as_ref());
    let signed_label = row.action_label();
    let action_label = action.map_or(signed_label.as_str(), action_title);
    let title = match action {
        Some(_) => rule_short_title(name, action_label, words.map(|words| words.to.as_str())),
        None => signed_label.clone(),
    };
    let mut value = json!({
        "id":row.id(), "holder":holder, "action":name, "action_label":action_label,
        "title":title, "effect":"deny", "scope_label":row.sentence(fleet_label), "shared":true,
    });
    if action.is_some_and(|action| !action_available(action)) {
        value["available"] = json!(false);
    }
    if let Some(words) = words {
        value["words"] = json!(words);
    }
    if let Some((kind, scope, target)) = row.target() {
        value["target"] = json!({"kind":kind,"scope":scope,"value":target});
    }
    value
}

fn stopped_by_deny(deny: &CoveringDeny, before_change: bool) -> ErrorBody {
    let scope = plexus_core::text::refusal_echo(&deny.scope);
    let message = if deny.shared {
        format!(
            "A \"Don't allow\" for {scope} also counts on your other computers. Take it back on \
             the Permissions page first."
        )
    } else {
        format!("A \"Don't allow\" for {scope} is in force. Remove it first.")
    };
    let target = deny.target.clone();
    let why = if deny.shared {
        Why::ForbiddenEverywhere { target }
    } else {
        Why::ForbiddenHere { target }
    };
    RefusalCause::new(why).not_started(before_change).error(
        ErrorBody::new("stopped_by_deny", message).with_detail(json!({"rule_id":deny.rule_id})),
    )
}

fn bounded_policy_list(
    policies: &[PolicyRow<'_>],
    rules: impl ExactSizeIterator<Item = Value>,
) -> Result<Value, ErrorBody> {
    let mut remaining = rules.len();
    let mut body = json!({"policies":policies,"rules":[]});
    // Reserve room for the omission count before filling the rules array. The
    // count can only shrink, and policy rows aren't silently dropped.
    if remaining != 0 {
        body["rules_omitted"] = json!(remaining);
    }
    let mut bytes = serde_json::to_vec(&body)
        .map_err(|error| operation_failure(&error))?
        .len();
    if bytes >= POLICY_LIST_BYTES {
        return Err(RefusalCause::new(Why::TooManyRules).error(ErrorBody::new(
            "resource_exhausted",
            "the connection's policies exceed the reply size limit",
        )));
    }
    let included = body["rules"].as_array_mut().expect("rules array");
    for row in rules {
        let size = serde_json::to_vec(&row)
            .map_err(|error| operation_failure(&error))?
            .len()
            + usize::from(!included.is_empty());
        if bytes + size >= POLICY_LIST_BYTES {
            break;
        }
        bytes += size;
        included.push(row);
        remaining -= 1;
    }
    crate::permissions::name_only_listed_denies(included);
    if remaining == 0 {
        body.as_object_mut()
            .expect("policies reply")
            .remove("rules_omitted");
    } else {
        body["rules_omitted"] = json!(remaining);
    }
    Ok(body)
}

/// What a call to `action` does on the connection shown as `connection`. The
/// manifest's own wording doesn't name the connection, so it is added.
pub(super) fn action_phrase(
    connection: &str,
    action: &str,
    title: &str,
    words: Option<&str>,
) -> String {
    let phrase = action_verb_phrase(connection, action, title, words);
    if words.is_some() {
        format!("{phrase} with {connection}")
    } else {
        phrase
    }
}

pub(super) fn action_words_to<'a>(manifest: &'a AppManifest, action: &str) -> Option<&'a str> {
    if action == "*" {
        return None;
    }
    manifest
        .actions_baseline
        .iter()
        .find(|baseline| baseline.name == action)?
        .words
        .as_ref()
        .map(|words| words.to.trim())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListAudit {
    connection_id: Option<String>,
    agent_id: Option<String>,
    cursor: Option<i64>,
    limit: Option<usize>,
}
