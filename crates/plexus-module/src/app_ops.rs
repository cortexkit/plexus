//! Owner-bound rule, policy and audit operations for the operator apps.

use super::*;
use futures_util::{stream, StreamExt};
use plexus_core::governance::catalog_policy_effect;
use plexus_core::invoke_audit::{InvokeAuditFilter, InvokeAuditNames};
use plexus_core::manifest::{AppManifest, TargetKind};
use plexus_core::storage::target_rules::{
    AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
};
use plexus_core::storage::{
    AuditActor, AuditRecord, CatalogAction, ConnectionRecord, PolicySummary,
};
use plexus_core::targets::TargetScope;
use plexus_core::text::bounded_label;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// Paired apps act for the same operator as the local app. Their transport
// principal identifies the actor, not a second owner of the operator's data.
const OPERATOR_OWNER: &str = "direct";

#[derive(Clone, Copy)]
pub(super) enum Method {
    AddRule,
    ListPolicies,
    SetPolicy,
    ListAudit,
}

impl Method {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::AddRule => "rules.add",
            Self::ListPolicies => "policies.list",
            Self::SetPolicy => "policies.set",
            Self::ListAudit => "audit.list",
        }
    }

    pub(super) fn parse(name: &str) -> Option<Self> {
        [
            Self::AddRule,
            Self::ListPolicies,
            Self::SetPolicy,
            Self::ListAudit,
        ]
        .into_iter()
        .find(|method| method.name() == name)
    }

    pub(super) fn admitted(self, binding: &RouteBinding) -> bool {
        binding.connections_app
            || match self {
                Self::ListPolicies | Self::ListAudit => binding.phone_route,
                Self::AddRule | Self::SetPolicy => {
                    plugin_access::phone_has_production_proof(binding)
                }
            }
    }
}

pub(super) fn unadmitted() -> ErrorBody {
    ErrorBody::new(
        "caller_not_allowed",
        "this operation requires an admitted operator app route",
    )
}

fn invalid(message: &str) -> ErrorBody {
    ErrorBody::new("invalid_request", message)
}

fn unknown_connection() -> ErrorBody {
    ErrorBody::new(
        "unknown_connection",
        "there is no connection with that id on this route",
    )
}

fn unknown_action() -> ErrorBody {
    ErrorBody::new("unknown_action", "the connection does not have that action")
}

fn store_failure(error: &impl std::fmt::Display) -> ErrorBody {
    plexus_core::diag!(warn storage: "operator app store operation failed: {error}");
    ErrorBody::new(
        "store_failure",
        "the operator app operation could not access the store",
    )
    .with_detail(json!({"retryable":true}))
}

fn check_unavailable(reason: &str) -> ErrorBody {
    ErrorBody::new(
        "operator_confirmation_unavailable",
        "the computer could not check this change",
    )
    .with_detail(json!({"reason":reason}))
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
    route: RouteFrameContext,
    principal: Principal,
    route_kind: &'static str,
    writer: mpsc::Sender<Frame>,
    bindings: Arc<RouteBindings>,
}

impl Request {
    pub(super) fn new(
        frame: &Frame,
        principal: Principal,
        phone_route: bool,
        writer: mpsc::Sender<Frame>,
        bindings: Arc<RouteBindings>,
    ) -> Self {
        Self {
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

    pub(super) async fn reply(
        &self,
        frame: &Frame,
        result: Result<Value, ErrorBody>,
    ) -> Result<(), ModuleError> {
        connections_app::reply(&self.writer, frame, result).await
    }

    pub(super) async fn run(
        &self,
        state: &Arc<ModuleState>,
        method: Method,
        body: Value,
    ) -> Result<Value, ErrorBody> {
        let envelope: Envelope = decode(body)?;
        debug_assert_eq!(envelope.method, method.name());
        match method {
            Method::AddRule => self.add_rule(state, decode(envelope.params)?).await,
            Method::ListPolicies => self.list_policies(state, decode(envelope.params)?).await,
            Method::SetPolicy => self.set_policy(state, decode(envelope.params)?).await,
            Method::ListAudit => self.list_audit(state, decode(envelope.params)?).await,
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
            ErrorBody::new(
                "resource_exhausted",
                "the operation expired waiting for work capacity",
            )
            .with_detail(json!({"retryable":true}))
        })?;
        let store = Arc::clone(store);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(&store)
        })
        .await
        .map_err(|error| store_failure(&error))?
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
                .map_err(|error| store_failure(&error))?;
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

    async fn confirm(&self, method: Method, summary: &str) -> Result<bool, ErrorBody> {
        let len = summary.chars().count();
        if len > 200 {
            return Err(check_unavailable(&format!(
                "the confirmation summary is {len} characters; the computer accepts at most 200"
            )));
        }
        match operator_confirmation::confirm(
            method.name(),
            summary,
            self.route,
            &self.writer,
            &self.bindings.control_replies,
        )
        .await
        {
            Ok(()) => Ok(true),
            Err(refusal) if refusal.code == "operator_confirmation_declined" => Ok(false),
            Err(refusal) => Err(check_unavailable(&refusal.reason)),
        }
    }

    async fn add_rule(&self, state: &ModuleState, params: AddRule) -> Result<Value, ErrorBody> {
        let (connection, rule, summary, manifest) = self
            .store_work(state.store(), move |store| {
                let connection = operator_connection(store, &params.connection_id)?;
                let manifest = reviewed_manifest(store, &connection)?;
                let rule = params.rule(&manifest)?;
                let phrase = action_phrase(&manifest, &rule.action, &rule.action);
                let holder = match &rule.holder {
                    RuleHolder::Agent(id) => format!("Alfonso {id}"),
                    _ => "any Alfonso".to_owned(),
                };
                let effect = match rule.effect {
                    RuleEffect::Allow => "Allow",
                    RuleEffect::Deny => "Deny",
                };
                let destination = match &rule.target {
                    RuleTarget::Action => String::new(),
                    RuleTarget::Target { kind, scope, value } => {
                        format!(" — {}", kind.format_rule_value(*scope, value))
                    }
                };
                let summary = format!(
                    "{effect} {holder}: {phrase} ({}) on connection “{}”{destination}",
                    rule.action, params.connection_id
                );
                Ok((params.connection_id, rule, summary, manifest))
            })
            .await?;
        if !self.confirm(Method::AddRule, &summary).await? {
            return Ok(json!({"outcome":"declined"}));
        }
        self.write(state.store(), Method::AddRule, move |store, actor| {
            let connection = operator_connection(store, &connection)?;
            if reviewed_manifest(store, &connection)? != manifest {
                return Err(check_unavailable(
                    "the connection's reviewed actions changed while awaiting confirmation",
                ));
            }
            let (outcome, id) = match store
                .add_target_rule_audited(
                    &connection.principal,
                    &connection.connection_id,
                    &rule,
                    actor,
                )
                .map_err(|error| store_failure(&error))?
            {
                AddRuleOutcome::Applied(id) => ("added", id),
                AddRuleOutcome::Unchanged(id) => ("unchanged", id),
                AddRuleOutcome::ConnectionNotFound => return Err(unknown_connection()),
                AddRuleOutcome::InvalidRule => return Err(invalid("the rule is not valid")),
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
        self.store_work(state.store(), move |store| {
            let connection = operator_connection(store, &params.connection_id)?;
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
            let any = stored.get("*");
            let mut rows: Vec<_> = actions
                .iter()
                .map(|action| policy_row(&manifest, action, stored.get(&action.name), any))
                .collect();
            if let Some(any) = any {
                rows.push(PolicyRow {
                    action: "*",
                    effect: Some(&any.effect),
                    default: None,
                    baseline: None,
                    label: "the setting for actions without their own".into(),
                });
            }
            serde_json::to_value(PolicyList { policies: rows })
                .map_err(|error| store_failure(&error))
        })
        .await
    }

    async fn set_policy(&self, state: &ModuleState, params: SetPolicy) -> Result<Value, ErrorBody> {
        use plexus_core::storage::OwnedPolicyOutcome;
        let effect = params.effect.name();
        let (params, expected_manifest) = if effect == "allow" {
            let (params, check) = self
                .store_work(state.store(), move |store| {
                    let connection = operator_connection(store, &params.connection_id)?;
                    let manifest = reviewed_manifest(store, &connection)?;
                    let owner = &connection.principal;
                    let label = if params.action == "*" {
                        "*".to_string()
                    } else {
                        let action = store
                            .catalog_action(owner, &params.connection_id, &params.action)
                            .map_err(|error| store_failure(&error))?
                            .ok_or_else(unknown_action)?;
                        action.title.unwrap_or(action.name)
                    };
                    let unchanged = store
                        .list_policies(owner, Some(&params.connection_id))
                        .map_err(|error| store_failure(&error))?
                        .iter()
                        .any(|row| {
                            row.action_selector == params.action
                                && row.effect == effect
                                && row.expires_at.is_none()
                        });
                    Ok(if unchanged {
                        (params, None)
                    } else {
                        let phrase = action_phrase(&manifest, &params.action, &label);
                        let summary = format!(
                            "Allow {phrase} ({}) on connection “{}”",
                            params.action, params.connection_id
                        );
                        (params, Some((manifest, summary)))
                    })
                })
                .await?;
            let Some((manifest, summary)) = check else {
                return Ok(json!({"outcome":"unchanged"}));
            };
            if !self.confirm(Method::SetPolicy, &summary).await? {
                return Ok(json!({"outcome":"declined"}));
            }
            (params, Some(manifest))
        } else {
            (params, None)
        };
        self.write(state.store(), Method::SetPolicy, move |store, actor| {
            let connection = operator_connection(store, &params.connection_id)?;
            let owner = &connection.principal;
            if let Some(expected) = expected_manifest {
                if reviewed_manifest(store, &connection)? != expected {
                    return Err(check_unavailable(
                        "the connection's reviewed actions changed while awaiting confirmation",
                    ));
                }
            }
            let outcome = store
                .set_owned_policy_audited(
                    owner,
                    &params.connection_id,
                    &params.action,
                    effect,
                    &|_| {
                        let mut audit = AuditRecord::ceremony(
                            owner,
                            None,
                            Some(&params.connection_id),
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
                .map_err(|error| store_failure(&error))?;
            Ok(json!({"outcome": match outcome {
                OwnedPolicyOutcome::Set => "set",
                OwnedPolicyOutcome::Unchanged => "unchanged",
                OwnedPolicyOutcome::ConnectionNotFound => return Err(unknown_connection()),
                OwnedPolicyOutcome::ActionNotFound => return Err(unknown_action()),
            }}))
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
            .map_err(|error| store_failure(&error))
    }

    async fn pairing_names(
        &self,
        keys: impl Iterator<Item = (String, String)>,
    ) -> BTreeMap<(String, String), String> {
        let reader = Arc::new(DaemonScopeReader::new(
            self.writer.clone(),
            self.route.version,
            Arc::clone(&self.bindings.control_replies),
        ));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut pending = stream::iter(keys)
            .map(|key| {
                let reader = Arc::clone(&reader);
                tokio::task::spawn_blocking(move || {
                    let name = reader.audit_pairing_name(&key.0, &key.1, deadline.into_std());
                    name.map(|name| (key, name))
                })
            })
            .buffer_unordered(8);
        let mut names = BTreeMap::new();
        while let Ok(Some(outcome)) = tokio::time::timeout_at(deadline, pending.next()).await {
            if let Ok(Some((key, name))) = outcome {
                names.insert(key, name);
            }
        }
        names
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

impl AddRule {
    fn rule(&self, manifest: &AppManifest) -> Result<NewTargetRule, ErrorBody> {
        validate_rule_action(
            manifest,
            &self.action,
            self.target.as_ref().map(|target| target.kind),
        )?;
        let target = match &self.target {
            None => RuleTarget::Action,
            Some(Target { kind, scope, value }) => RuleTarget::Target {
                kind: *kind,
                scope: *scope,
                value: kind
                    .normalize_rule_value(*scope, value)
                    .ok_or_else(|| invalid("that target value cannot be used with this scope"))?,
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
                return Err(invalid("an agent holder requires a valid agent id"))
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

fn validate_rule_action(
    manifest: &AppManifest,
    action: &str,
    kind: Option<TargetKind>,
) -> Result<(), ErrorBody> {
    let actions = manifest
        .actions_baseline
        .iter()
        .filter(|baseline| action == "*" || baseline.name == action);
    if action != "*" && actions.clone().next().is_none() {
        return Err(unknown_action());
    }
    if let Some(kind) = kind {
        if !actions
            .flat_map(|baseline| baseline.targets.iter().flatten())
            .any(|target| target.kind == kind)
        {
            return Err(invalid("the action does not declare this target kind"));
        }
    }
    Ok(())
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
) -> Result<ConnectionRecord, ErrorBody> {
    store
        .connection(OPERATOR_OWNER, connection)
        .map_err(|error| store_failure(&error))?
        .ok_or_else(unknown_connection)
}

fn reviewed_manifest(
    store: &PlexusStore,
    record: &ConnectionRecord,
) -> Result<Arc<AppManifest>, ErrorBody> {
    store
        .cached_manifest(&record.app_key)
        .map_err(|error| store_failure(&error))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListPolicies {
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicy {
    connection_id: String,
    action: String,
    effect: PolicyEffect,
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
struct PolicyList<'a> {
    policies: Vec<PolicyRow<'a>>,
}

#[derive(Serialize)]
struct PolicyRow<'a> {
    action: &'a str,
    effect: Option<&'a str>,
    default: Option<&'static str>,
    baseline: Option<&'static str>,
    label: String,
}

fn policy_row<'a>(
    manifest: &AppManifest,
    action: &'a CatalogAction,
    exact: Option<&'a PolicySummary>,
    wildcard: Option<&PolicySummary>,
) -> PolicyRow<'a> {
    let effective = exact
        .filter(|row| row.state != "expired")
        .or_else(|| wildcard.filter(|row| row.state != "expired"));
    let baseline = catalog_policy_effect(action, effective.map(|row| row.effect.as_str()), None);
    let action_label = action.title.as_deref().unwrap_or(&action.name);
    let phrase = action_phrase(manifest, &action.name, action_label);
    let label = match baseline {
        "ask_first" => format!("Ask first before letting an Alfonso {phrase}"),
        "block" => format!("The connection setting blocks calls to {phrase}"),
        _ => format!("The connection setting allows calls to {phrase}"),
    };
    PolicyRow {
        action: &action.name,
        effect: exact.map(|row| row.effect.as_str()),
        default: Some(catalog_policy_effect(action, None, None)),
        baseline: Some(baseline),
        label: bounded_label(&label, 200).unwrap_or(label),
    }
}

fn action_phrase(manifest: &AppManifest, action: &str, label: &str) -> String {
    let vendor = &manifest.name;
    if action == "*" {
        return format!("use “{vendor}” for actions without their own setting");
    }
    match manifest
        .actions_baseline
        .iter()
        .find(|baseline| baseline.name == action)
        .and_then(|baseline| baseline.words.as_ref())
    {
        Some(words) => format!("{} with “{vendor}”", words.to),
        None => format!("use “{vendor}” for {label}"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListAudit {
    connection_id: Option<String>,
    agent_id: Option<String>,
    cursor: Option<i64>,
    limit: Option<usize>,
}
