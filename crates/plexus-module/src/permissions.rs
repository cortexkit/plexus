//! `permissions.list`, `permissions.revoke` and `permissions.record`, the
//! `permissions/v1` provider operations cingulate calls to show and revoke
//! standing permissions and to read the signed record behind a shared one.
//!
//! They arrive as `{method, params}` route requests, like `grants.would_ask`,
//! and are never facade tools. The rows and the revoke are in
//! `plexus_core::permissions`; this file admits the caller and checks the
//! request.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use plexus_core::card_words::{
    questions::{Phrase as QuestionPhrase, Question},
    Thing,
};
use plexus_core::permissions::{
    self as core_permissions, LocalRule, NeedsCheck, RevokeOutcome, RowKind,
};
use plexus_core::storage::target_rules::{RuleEffect, RuleHolder, RuleTarget};
use std::collections::BTreeSet;

pub(super) const OPERATOR_REQUIRED: &str = "permissions_operator_required";
/// The message of the refusal in the permissions/v1 contract's test vector
/// `provider-revoke-refused-agent.json`, so a caller logging it sees the same
/// sentence from every provider.
const OPERATOR_REQUIRED_MESSAGE: &str =
    "permissions operations need reserved:cingulate or the local operator's direct route";

pub(super) fn is_method(method: &str) -> bool {
    matches!(
        method,
        core_permissions::LIST_METHOD
            | core_permissions::REVOKE_METHOD
            | core_permissions::RECORD_METHOD
    )
}

/// Listing and revoking standing permissions is operator authority. Only cingulate, which
/// serves the operator's permissions page, and the local operator's `direct`
/// route are admitted. A flow or a codemode run carries an agent's work, not
/// the operator's, so a route bound for either is refused even when its
/// principal would otherwise be admitted.
fn admitted(caller: &str, mode: Option<&CallMode>, scope: Option<&CallScope>) -> bool {
    matches!(caller, "direct" | "reserved:cingulate")
        && mode == Some(&CallMode::Classic)
        && !scope.is_some_and(|scope| scope.flow_id.is_some())
}

fn invalid(field: &str, reason: &str) -> Value {
    let field = plexus_core::text::refusal_echo(field);
    json!({"error":{"code":"invalid_request", "field":field, "reason":reason, "message":format!("{reason}: {field}")}})
}

/// The one string field `name` of `params`: `Ok(None)` when absent, a refusal
/// when present but not a non-empty string.
fn string_param<'a>(
    params: &'a serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, Value> {
    match params.get(name) {
        None => Ok(None),
        Some(Value::String(value)) if !value.is_empty() => Ok(Some(value)),
        Some(_) => Err(invalid(name, "string_required")),
    }
}

pub(super) async fn run(
    state: &ModuleState,
    binding: &routes::RouteBinding,
    method: &str,
    request: &serde_json::Map<String, Value>,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let caller = principal::principal_key(&binding.principal);
    let mode = Some(&binding.mode);
    let scope = binding.scope.as_ref();
    if !admitted(&caller, mode, scope) {
        tracing::info!(
            target: "wire",
            %method,
            %caller,
            ?mode,
            flow = %scope.and_then(|scope| scope.flow_id.as_deref()).unwrap_or("none"),
            "operator method refused: the caller is not the operator"
        );
        return Ok(tool_error(OPERATOR_REQUIRED, OPERATOR_REQUIRED_MESSAGE));
    }
    if method == core_permissions::RECORD_METHOD && caller != "reserved:cingulate" {
        return Ok(tool_error(
            OPERATOR_REQUIRED,
            "permissions.record needs reserved:cingulate",
        ));
    }
    if let Some(field) = request
        .keys()
        .find(|field| !matches!(field.as_str(), "method" | "params"))
    {
        return Ok(invalid(field, "unknown_field"));
    }
    let empty = serde_json::Map::new();
    let params = match request.get("params") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(params)) => params,
        Some(_) => return Ok(invalid("params", "object_required")),
    };
    let known: &[&str] = if method == core_permissions::LIST_METHOD {
        &["agent_id"]
    } else {
        &["id"]
    };
    if let Some(field) = params.keys().find(|field| !known.contains(&field.as_str())) {
        return Ok(invalid(field, "unknown_field"));
    }
    let now = plexus_core::storage::now_ms();
    if method == core_permissions::LIST_METHOD {
        let agent_id = match string_param(params, "agent_id") {
            Ok(agent_id) => agent_id,
            Err(refusal) => return Ok(refusal),
        };
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let reader = DaemonScopeReader::new(
            route.writer.clone(),
            route.route.version,
            Arc::clone(&route.bindings.control_replies),
        );
        return Ok(list_reply(state, agent_id, now, &fleet, reader).await);
    }
    let id = match string_param(params, "id") {
        Ok(Some(id)) => id,
        Ok(None) => return Ok(invalid("id", "string_required")),
        Err(refusal) => return Ok(refusal),
    };
    if method == core_permissions::RECORD_METHOD {
        return Ok(blocking_section(|| record(state, id, now)));
    }
    match blocking_section(|| state.store().needs_lift(id)) {
        Ok(false) => {}
        // Nobody is asked first: a yes couldn't change anything here.
        Ok(true) => return Ok(lift_required()),
        Err(error) => {
            return Ok(revoke_failure(
                error,
                crate::app_causes::StorePhase::BeforeChange,
            ))
        }
    }
    if let Err(error) = check_computer(state, RowKind::of(id)) {
        return Ok(json!({"error": error}));
    }
    if matches!(binding.principal, Principal::Direct) {
        // Cingulate's own route is not asked again: Approvals already asked
        // the person, with the device check for a denial, before calling.
        let refusal = match revoke_check(state, id, now).await {
            Ok(RevokeCheck::Revoke(question)) => {
                route.check_question(state, method, &question).await?
            }
            Ok(RevokeCheck::Device(summary)) => {
                route
                    .check_device_question(state, UNBLOCK_OPERATION, &summary)
                    .await?
            }
            Err(reply) => return Ok(reply),
        };
        if let Some(refusal) = refusal {
            return Ok(refusal);
        }
    }
    Ok(blocking_section(|| {
        revoke(state, &caller, id, plexus_core::storage::now_ms())
    }))
}

pub(super) fn lift_required() -> Value {
    tool_error(
        core_permissions::LIFT_REQUIRED,
        core_permissions::LIFT_REQUIRED_MESSAGE,
    )
}

/// The signed record behind a shared row, for the app that signs it again or lifts it.
fn record(state: &ModuleState, id: &str, now: i64) -> Value {
    match core_permissions::signed_row(state.store(), id, now) {
        Ok(Some(row)) => {
            let mut result = json!({"container_b64url": URL_SAFE_NO_PAD.encode(&row.container)});
            if !row.subject_names.is_empty() {
                result["subject_names"] = json!(row.subject_names);
            }
            json!({"result": result})
        }
        Ok(None) => json!({"result": {"outcome": "not_found"}}),
        Err(error) => crate::app_causes::store_reply(
            "permissions record read",
            "the signed record could not be read",
            &error,
            crate::app_causes::StorePhase::Unproven,
        ),
    }
}

/// The operation the device check names. It is deliberately absent from the
/// manifest's `confirm_operations`, so the daemon never confirms it silently
/// for a trusted app and always asks the person.
pub(super) const UNBLOCK_OPERATION: &str = "permissions.unblock";

/// The confirmation a direct `permissions.revoke` needs before it changes
/// anything.
enum RevokeCheck {
    /// An allow: the declared `permissions.revoke` confirmation, which the
    /// daemon may answer silently for the trusted Desktop app.
    Revoke(Question),
    /// A standing denial, or a row whose effect could not be read. Removing a
    /// denial can widen access, so the person must pass the device check.
    Device(Question),
}

/// The device check's summary for removing a denial: it names the rule, its
/// holder and this module, so the check covers that one removal.
fn denial_summary(scope_label: &str, holder: Option<&str>) -> String {
    const HEAD: &str = "Remove the \"Don't allow\" rule \"";
    let holder = holder
        .and_then(|holder| summary_part(holder, 60))
        .map(|holder| format!(" for {holder}"))
        .unwrap_or_default();
    let tail = format!("\"{holder} in {}", manifest::DISPLAY_NAME);
    // The daemon refuses summaries over 200 characters, so the rule's label
    // gets whatever room the fixed words and the holder leave.
    let room = 200 - HEAD.chars().count() - tail.chars().count();
    let scope = summary_part(scope_label, room).unwrap_or_else(|| "unnamed".into());
    format!("{HEAD}{scope}{tail}")
}

fn stays_blocked(store: &PlexusStore, connection: &str, agent: &str, actions: &[String]) -> bool {
    // Unknown state, or an independent block, cannot justify saying the Fonso
    // may use the tool again. Ask first and Always allow both permit use.
    actions.is_empty()
        || ["direct", agent].into_iter().any(|owner| {
            store
                .list_policies(owner, Some(connection))
                .map_or(true, |policies| {
                    policies.iter().any(|policy| {
                        policy.effect == "block"
                            && policy.state != "expired"
                            && (policy.action_selector == "*"
                                || actions.contains(&policy.action_selector))
                    })
                })
        })
}

fn target_rule_question(
    store: &PlexusStore,
    visible: &core_permissions::RuleRow,
    name: &str,
) -> Option<Question> {
    let row = visible.rule();
    let agent = visible.agent_id()?;
    let id = &row.connection_id;
    let action = &row.rule.action;
    if action == "*" {
        return None;
    }
    blocking_section(|| {
        let deny = row.rule.effect == RuleEffect::Deny;
        if deny
            && (stays_blocked(store, id, agent, std::slice::from_ref(action))
                || !matches!(store.target_deny_remains("direct", row), Ok(false)))
        {
            return None;
        }
        let info = app_ops::confirmation_tool(store, id, action)?;
        if deny && !info.available {
            return None;
        }
        let app_ops::ConfirmationTool {
            plugin,
            title: tool,
            sends_email,
            ..
        } = info;
        let fonso = Thing::new(agent, name);
        let phrase = match &row.rule.target {
            RuleTarget::Action => {
                if deny {
                    QuestionPhrase::LiftDeny {
                        fonso,
                        tool,
                        plugin,
                    }
                } else {
                    QuestionPhrase::TakeBackTool {
                        fonso,
                        tool,
                        plugin,
                    }
                }
            }
            RuleTarget::Target {
                kind: plexus_core::manifest::TargetKind::Email,
                scope: plexus_core::targets::TargetScope::Exact,
                value,
            } if sends_email => {
                if deny {
                    QuestionPhrase::LiftDenyEmail {
                        fonso,
                        address: value.clone(),
                    }
                } else {
                    QuestionPhrase::TakeBackEmail {
                        fonso,
                        address: value.clone(),
                    }
                }
            }
            _ => return None,
        };
        Some(phrase.into())
    })
}

/// Row text for a summary: control, format and separator characters become
/// spaces, and text longer than `max_chars` is shortened with `…`.
fn summary_part(text: &str, max_chars: usize) -> Option<String> {
    let clean: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    Some(operator_confirmation::label(&clean, max_chars, "")).filter(|part| !part.is_empty())
}

async fn revoke_check(state: &ModuleState, id: &str, now: i64) -> Result<RevokeCheck, Value> {
    use operator_confirmation::{agent_name, label};

    let store = state.store();
    let missing = || json!({"result":{"outcome":"not_found"}});
    let unreadable = |error: &dyn std::fmt::Debug| {
        tracing::warn!(
            target: "governance",
            row_id = %id,
            ?error,
            "permissions.revoke could not read the row before confirming"
        );
        RevokeCheck::Device(QuestionPhrase::RemoveUnreadable.into())
    };
    match RowKind::of(id) {
        RowKind::Rule(LocalRule::Email) => {
            let rule = blocking_section(|| -> Result<_, cortexkit_store::StoreError> {
                let revoked = store.email_rule_revoked("direct", id)?;
                if revoked != Some(false) {
                    return Ok((revoked, None));
                }
                let rule = store
                    .list_email_rules("direct", None)?
                    .into_iter()
                    .find(|row| row.rule_id == id);
                Ok((revoked, rule))
            });
            let rule = match rule {
                Ok(rule) => rule,
                Err(error) => return Ok(unreadable(&error)),
            };
            return match rule {
                (Some(true), _) => Err(json!({"result":{"outcome":"revoked"}})),
                (Some(false), Some(rule)) if rule.effect == RuleEffect::Deny => {
                    if let plexus_core::email::Recipients::Exact(address) = &rule.recipients {
                        if blocking_section(|| {
                            !stays_blocked(
                                store,
                                &rule.connection_id,
                                &rule.agent_id,
                                &rule.actions,
                            ) && matches!(store.email_deny_remains("direct", &rule), Ok(false))
                        }) {
                            let agent = agent_name(state, &rule.agent_id).await;
                            return Ok(RevokeCheck::Device(
                                QuestionPhrase::LiftDenyEmail {
                                    fonso: Thing::new(&rule.agent_id, agent),
                                    address: address.clone(),
                                }
                                .into(),
                            ));
                        }
                    }
                    // Name the holder and rule exactly as `permissions.list` does.
                    let fleet = operator_confirmation::fleet_label(state, &rule.agent_id).await;
                    let holder = RuleHolder::Agent(rule.agent_id.clone())
                        .local_label(fleet.as_deref())
                        .expect("an email rule holder is local");
                    let scope = core_permissions::email_rule_scope_label(&rule, fleet.as_deref());
                    Ok(RevokeCheck::Device(Question::plain(denial_summary(
                        &scope,
                        Some(&holder),
                    ))))
                }
                (Some(false), Some(rule)) => {
                    let agent = agent_name(state, &rule.agent_id).await;
                    if let plexus_core::email::Recipients::Exact(address) = &rule.recipients {
                        return Ok(RevokeCheck::Revoke(
                            QuestionPhrase::TakeBackEmail {
                                fonso: Thing::new(&rule.agent_id, &agent),
                                address: address.clone(),
                            }
                            .into(),
                        ));
                    }
                    let scope = core_permissions::email_rule_scope_label(&rule, Some(&agent));
                    Ok(RevokeCheck::Revoke(Question::plain(format!(
                        "Remove: {}",
                        label(&scope, 192, "this standing email rule")
                    ))))
                }
                (Some(false), None) => Ok(unreadable(&"the live rule is not listed")),
                (None, _) => Err(missing()),
            };
        }
        RowKind::Rule(LocalRule::Target) => {
            let read = blocking_section(|| {
                let revoked = store.target_rule_revoked("direct", id)?;
                let rule = if revoked == Some(false) {
                    core_permissions::list_rules(store, None, NeedsCheck::LeftOut, now)?
                        .into_iter()
                        .find(|row| row.rule().rule_id == id)
                } else {
                    None
                };
                Ok::<_, cortexkit_store::StoreError>((revoked, rule))
            });
            let (revoked, rule) = match read {
                Ok(read) => read,
                Err(error) => return Ok(unreadable(&error)),
            };
            return match (revoked, rule) {
                (Some(true), _) => Err(json!({"result":{"outcome":"revoked"}})),
                (Some(false), Some(rule)) if rule.rule().rule.effect == RuleEffect::Deny => {
                    // Name the holder and rule exactly as `permissions.list` does.
                    let fleet = match rule.agent_id() {
                        Some(id) => operator_confirmation::fleet_label(state, id).await,
                        None => None,
                    };
                    let name = fleet.as_deref().or(rule.agent_id()).unwrap_or_default();
                    if let Some(question) = target_rule_question(store, &rule, name) {
                        return Ok(RevokeCheck::Device(question));
                    }
                    let holder = rule.holder_label(fleet.as_deref(), None);
                    let scope = rule.scope_label(fleet.as_deref(), None);
                    Ok(RevokeCheck::Device(Question::plain(denial_summary(
                        &scope,
                        Some(&holder),
                    ))))
                }
                (Some(false), Some(rule)) => {
                    let agent = match rule.agent_id() {
                        Some(id) => Some(agent_name(state, id).await),
                        None => None,
                    };
                    if let Some(question) = agent
                        .as_deref()
                        .and_then(|name| target_rule_question(store, &rule, name))
                    {
                        return Ok(RevokeCheck::Revoke(question));
                    }
                    Ok(RevokeCheck::Revoke(Question::plain(format!(
                        "Remove: {}",
                        label(
                            &rule.scope_label(agent.as_deref(), None),
                            192,
                            "this standing rule"
                        )
                    ))))
                }
                (Some(false), None) => Ok(unreadable(&"the live rule is not listed")),
                (None, _) => Err(missing()),
            };
        }
        RowKind::Paired => {
            use plexus_core::storage::FederatedRevokeRow;
            match blocking_section(|| store.federated_revoke_row(id)) {
                Ok(None) => return Err(missing()),
                Ok(Some(FederatedRevokeRow::Deny(row))) => {
                    let scope = row["scope_label"]
                        .as_str()
                        .or_else(|| row["subject_label"].as_str())
                        .unwrap_or_default();
                    return Ok(RevokeCheck::Device(Question::plain(denial_summary(
                        scope,
                        row["holder"]["label"].as_str(),
                    ))));
                }
                Ok(Some(FederatedRevokeRow::Allow)) => {}
                Err(error) => return Ok(unreadable(&error)),
            }
            let (peer, scope, subject) = blocking_section(|| store.federated_revoke_labels(id))
                .map_err(revoke_read_failure)?
                .ok_or_else(missing)?;
            return Ok(RevokeCheck::Revoke(Question::plain(format!(
                "Remove {} access to {} for {}",
                label(&scope, 40, "standing"),
                label(&subject, 65, "this service"),
                label(&peer, 60, "a paired computer")
            ))));
        }
        RowKind::SharedAllow => {
            let read = blocking_section(|| {
                let rules = core_permissions::list_rules(store, None, NeedsCheck::Listed, now)?;
                let email = core_permissions::list_shared_email(store, None, now)?;
                Ok::<_, cortexkit_store::StoreError>((rules, email))
            });
            let (rules, email) = read.map_err(revoke_read_failure)?;
            let rule = rules.iter().find(|row| row.rule().rule_id == id);
            let email = email.iter().find(|row| row.id() == id);
            let holder = match (rule, email) {
                (Some(rule), _) => rule.agent_id().map(str::to_owned),
                (None, Some(email)) => Some(email.agent_id().to_owned()),
                (None, None) => None,
            };
            let holder = agent_name(state, &holder.ok_or_else(missing)?).await;
            let scope = match (rule, email) {
                (Some(rule), _) => rule.scope_label(Some(&holder), None),
                (None, Some(email)) => email.scope_label(Some(&holder)),
                (None, None) => return Err(missing()),
            };
            // This removes it here only, and the person must not think that it's gone everywhere.
            return Ok(RevokeCheck::Revoke(Question::plain(format!(
                "Remove on this computer: {}",
                label(&scope, 175, "this standing permission")
            ))));
        }
        // Nobody is asked about a shared "Don't allow": the request is refused before.
        RowKind::SharedDeny | RowKind::Unknown => return Err(missing()),
        // These rows are always allows.
        RowKind::Grants => {}
    }
    let row =
        blocking_section(|| core_permissions::list_with(store, None, NeedsCheck::Listed, now))
            .map_err(revoke_read_failure)?
            .into_iter()
            .find(|row| row.id() == id)
            .ok_or_else(missing)?
            .to_wire();
    let holder = match row["agent_id"].as_str() {
        Some(id) => agent_name(state, id).await,
        None => row["holder"]["label"]
            .as_str()
            .or_else(|| row["holder"]["module_id"].as_str())
            .unwrap_or("this caller")
            .to_owned(),
    };
    let subject = row["subject_label"].as_str().unwrap_or("this service");
    if row["scope"] == "plugin_access" {
        let question = match (row["agent_id"].as_str(), row["plugin"]["id"].as_str()) {
            (Some(agent), Some(package)) => {
                plugin_access::plugin_question(agent, &holder, package, subject, false)
            }
            _ => Question::plain(operator_confirmation::plugin_revoke_summary(
                &holder, subject,
            )),
        };
        return Ok(RevokeCheck::Revoke(question));
    }
    let scope = label(
        row["scope_label"].as_str().unwrap_or(""),
        74,
        "standing permission",
    );
    let scope = scope.trim_end_matches('.');
    Ok(RevokeCheck::Revoke(Question::plain(format!(
        "Remove permission for {} on {}: {scope}",
        label(&holder, 42, "this caller"),
        label(subject, 55, "this service")
    ))))
}

pub(super) async fn list_reply(
    state: &ModuleState,
    agent_id: Option<&str>,
    now: i64,
    fleet: &impl catalog_consumer::Fleet,
    reader: DaemonScopeReader,
) -> Value {
    crate::fleet_guard::first_book::page(state, agent_id, None).await;
    let rows = blocking_section(|| {
        // An older Approvals would show such a row as a permission in force.
        let needs_check = if state.runtime.fleet_guard.needs_check() && approvals_can_sign(state) {
            NeedsCheck::Listed
        } else {
            NeedsCheck::LeftOut
        };
        let engine = &state.runtime.engine;
        let grants = engine.list_permissions(agent_id, needs_check, now)?;
        let rules = core_permissions::list_rules(state.store(), agent_id, needs_check, now)?;
        let store = state.store();
        let email = store.list_email_rules("direct", agent_id)?;
        let shared_email = core_permissions::list_shared_email(store, agent_id, now)?;
        let stopped_email = store.stopped_email_rules("direct")?;
        let plugins = core_permissions::ConnectionPlugins::read(store)?;
        let mut denies = core_permissions::list_shared_denies(store, agent_id, None, now)?;
        // An older Approvals would offer to remove such a row, and nothing here can.
        if !denies.is_empty() && !approvals_can_sign(state) {
            denies.clear();
        }
        Ok((
            grants,
            rules,
            email,
            shared_email,
            stopped_email,
            denies,
            plugins,
        ))
    });
    let (mut grants, rules, email, shared_email, stopped_email, denies, plugins) = match rows {
        Ok(rows) => rows,
        Err(core_permissions::ListError::LivenessUnavailable) => {
            return json!({"error": {
                "code": "federated_liveness_unavailable",
                "message": "federated pairing liveness could not be confirmed",
                "retryable": true,
            }})
        }
        Err(core_permissions::ListError::Store(error)) => {
            return crate::app_causes::store_reply(
                "permissions listed",
                "grants could not be read",
                &error,
                crate::app_causes::StorePhase::Unproven,
            );
        }
    };
    let agents: Vec<_> = rules
        .iter()
        .filter_map(core_permissions::RuleRow::agent_id)
        .chain(email.iter().map(|row| row.agent_id.as_str()))
        .chain(shared_email.iter().map(|row| row.agent_id()))
        .chain(denies.iter().filter_map(|row| row.agent_id()))
        .collect();
    let computer = if email.is_empty() {
        ""
    } else {
        match email_computer(state) {
            Ok(computer) => computer,
            Err(error) => return json!({"error": error}),
        }
    };
    let pairings: BTreeSet<_> = rules
        .iter()
        .filter_map(core_permissions::RuleRow::pairing_key)
        .map(|(fingerprint, pairing)| (fingerprint.to_owned(), pairing.to_owned()))
        .collect();
    let (agents, pairings) = tokio::join!(
        catalog_consumer::card_fleet_labels(fleet, &agents),
        reader.pairing_names(pairings.into_iter()),
    );
    grants.extend(rules.iter().map(|row| {
        let agent = row.agent_id().and_then(|id| agents.get(id));
        let peer = row
            .pairing_key()
            .and_then(|(fingerprint, pairing)| pairings.get(&(fingerprint.into(), pairing.into())));
        let mut wire = row.to_wire(agent.map(String::as_str), peer.map(String::as_str));
        plugins.name_on(&mut wire, &row.rule().connection_id);
        wire
    }));
    grants.extend(email.iter().map(|row| {
        let label = agents.get(&row.agent_id).map(String::as_str);
        let mut wire = core_permissions::email_rule_row(row, computer, label);
        if let Some(id) = stopped_email.get(&row.rule_id) {
            wire["stopped_by"] = json!(id);
        }
        plugins.name_on(&mut wire, &row.connection_id);
        wire
    }));
    grants.extend(shared_email.iter().map(|row| {
        let label = agents.get(row.agent_id()).map(String::as_str);
        row.to_wire(label)
    }));
    grants.extend(denies.iter().map(|row| {
        let agent = row.agent_id().and_then(|id| agents.get(id));
        row.to_wire(agent.map(String::as_str))
    }));
    name_only_listed_denies(&mut grants);
    core_permissions::limit_list_words(&mut grants);
    json!({"result": {"grants": grants}})
}

/// Leave `stopped_by` out where the row it names isn't in the same list.
pub(super) fn name_only_listed_denies(rows: &mut [Value]) {
    let ids: BTreeSet<String> = rows
        .iter()
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect();
    for row in rows {
        let unlisted = row["stopped_by"]
            .as_str()
            .is_some_and(|id| !ids.contains(id));
        if let Some(row) = row.as_object_mut().filter(|_| unlisted) {
            row.remove("stopped_by");
        }
    }
}

fn approvals_can_sign(state: &ModuleState) -> bool {
    state
        .runtime
        .engine
        .consent_card_client()
        .is_some_and(|approvals| approvals.can_sign_on_the_page())
}

/// The row of an email rule names this computer, so none is removed while its
/// id isn't known.
pub(super) fn check_computer(state: &ModuleState, kind: RowKind) -> Result<(), ErrorBody> {
    match kind {
        RowKind::Rule(LocalRule::Email) => email_computer(state).map(|_| ()),
        RowKind::Rule(LocalRule::Target)
        | RowKind::Grants
        | RowKind::Paired
        | RowKind::SharedAllow
        | RowKind::SharedDeny
        | RowKind::Unknown => Ok(()),
    }
}

fn email_computer(state: &ModuleState) -> Result<&str, ErrorBody> {
    state
        .runtime
        .machine_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            ErrorBody::new(
                "store_failure",
                "The daemon did not provide a computer identifier for email rules",
            )
        })
}

fn revoke(state: &ModuleState, caller: &str, id: &str, now: i64) -> Value {
    match core_permissions::revoke_with_plugin_changes(
        state.store(),
        caller,
        id,
        now,
        |changes, recovery| publish_changes(state, changes, recovery),
    ) {
        Ok(RevokeOutcome::Revoked(grants)) => {
            tracing::info!(
                target: "governance",
                %caller,
                row_id = %id,
                grants_revoked_count = grants.len(),
                "permissions.revoke revoked grants"
            );
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::FederatedRevoked) => {
            tracing::info!(
                target: "governance",
                %caller,
                row_id = %id,
                "permissions.revoke revoked a federated row"
            );
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::LabelRevoked) => {
            tracing::info!(
                target: "governance",
                %caller,
                row_id = %id,
                "permissions.revoke revoked a label grant row"
            );
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::RuleRevoked) => {
            tracing::info!(
                target: "governance",
                %caller,
                row_id = %id,
                "permissions.revoke revoked a standing rule"
            );
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::LiftRequired) => lift_required(),
        Ok(RevokeOutcome::NotFound) => json!({"result": {"outcome": "not_found"}}),
        Err(error) => revoke_failure(error, crate::app_causes::StorePhase::Unproven),
    }
}

fn revoke_read_failure(error: cortexkit_store::StoreError) -> Value {
    revoke_failure(error, crate::app_causes::StorePhase::BeforeChange)
}

fn revoke_failure(
    error: cortexkit_store::StoreError,
    phase: crate::app_causes::StorePhase,
) -> Value {
    crate::app_causes::store_reply(
        "permissions revoked",
        "the grants could not be revoked; already revoked grants stay revoked, and a retry revokes the rest",
        &error,
        phase,
    )
}

pub(super) fn publish_changes(
    state: &ModuleState,
    changes: Vec<plexus_core::storage::catalog_plugins::PluginPairChange>,
    recovery: bool,
) {
    if recovery {
        plugin_access::publish_recovery(state, &changes);
    } else {
        plugin_access::publish_changes(state, &changes);
    }
}
