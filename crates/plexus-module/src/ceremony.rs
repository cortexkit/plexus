//! The privileged operator ceremony: the only path that can create authority.
//!
//! Everything an agent can do with a connection through the module's tools
//! needs authority that has to come from somewhere: `connections op=connect`
//! redeems a binding ticket (a one-time token that activates a connection with
//! its enrolled credential or reviewed anonymous mode), `configure`/`revoke`
//! need a connection-admin grant, and every
//! `invoke` needs a grant covering that action. None of these can be created
//! through the tools, by design: the enrollment secret must never be a tool
//! argument. So the operations that create and manage authority are served
//! only on the module's management interface (its `ManagementSurface` role),
//! which the operator's admin CLI uses and the agent-facing MCP gateway
//! cannot reach.
//!
//! Authority passes through four links, and each can only narrow what the
//! next one may do, so a reviewer can check the model by reading it rather
//! than by simulating it:
//!
//! 1. the vendor's reviewed manifest limits the maximum risk and the actions
//!    a ticket may authorize;
//! 2. the ticket carries its authority limits and either a credential reference,
//!    whose vault read is proven before issuance, or a reviewed anonymous mode;
//!    redeeming it sets the connection's initial ceiling; only an explicit
//!    operator widening ceremony may later add reviewed actions;
//! 3. the connection's ceiling limits every grant minted against it;
//! 4. the grant limits every invoke, which the governance engine's grant
//!    check enforces.

use std::sync::Arc;

use plexus_core::storage::web_search_store::{WebSearchLimits, MAX_WEB_SEARCH_ALLOWANCE};
use plexus_core::storage::{LiftedRestriction, LooseningWrite, UnknownPolicyTarget};
use plexus_core::web_search::providers::{provider_named, PROVIDER_NAMES};
use plexus_core::{
    AuditRecord, Ceiling, CeremonyRefusal, DeleteConnectionOutcome, GrantMintRequest, PolicyRecord,
    RepinActionRefusal,
};
use serde_json::{json, Value};

use crate::{blocking_section, manifest, operator_confirmation, ModuleError};
use plexus_core::storage::history_reports::PressBy;

fn invalid_optional_strings(params: &Value, fields: &[&str]) -> Option<Value> {
    fields
        .iter()
        .find(|field| params.get(**field).is_some_and(|v| !v.is_string()))
        .map(|field| {
            json!({"error":{"code":"invalid_request", "field":field,
            "message":format!("{field} must be a string")}})
        })
}

use crate::ModuleState;

fn prove_credential_read(state: &Arc<ModuleState>, credential_id: &str) -> Result<(), Value> {
    state.runtime.credential_source().get_by_id(credential_id).map(|_| ()).map_err(|error| {
        json!({"error": {
            "code": "credential_read_refused",
            "class": error.class(),
            "message": format!("vault read refused for {credential_id}; verify the exact {credential_id} read grant to reserved:plexus")
        }})
    })
}

pub(crate) fn rebind_credential(
    state: &Arc<ModuleState>,
    principal: &str,
    params: &Value,
) -> Value {
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "connection_id is required"}});
    };
    let Some(id) = params
        .get("credential_id")
        .and_then(Value::as_str)
        .filter(|id| plexus_core::credentials::valid_credential_id(id))
    else {
        return json!({"error": {"code": "invalid_request", "message": "a well-formed credential_id is required"}});
    };
    let apply = match params.get("apply") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => {
            return json!({"error": {"code": "invalid_request", "message": "apply must be a boolean"}})
        }
    };
    let connection = match state.store().connection(principal, connection_id) {
        Ok(Some(connection)) if connection.status == "active" => connection,
        Ok(_) => {
            return json!({"error": {"code": "connection_not_active", "message": "rebind requires an active connection"}})
        }
        Err(error) => {
            return crate::wire::store_failure(
                "rebind read",
                "connection could not be read",
                &error,
            )
        }
    };
    if connection.app_key == "searxng_rest" && id != "apikey:searxng" {
        return json!({"error": {"code": "invalid_request", "message": "SearXNG requires apikey:searxng"}});
    }
    // App handles have their own reference and generation. Changing the ordinary
    // binding would have no effect on their dispatch authority, so refuse it.
    match state
        .store()
        .connection_has_app_handle(principal, connection_id)
    {
        Ok(true) => {
            return json!({"error": {"code": "invalid_request", "message": "GitHub App handles use the handle management ceremony"}})
        }
        Ok(false) => {}
        Err(error) => {
            return crate::wire::store_failure(
                "handle read",
                "connection authority could not be read",
                &error,
            )
        }
    }
    match state
        .store()
        .manifest_requires_no_credential(&connection.app_key)
    {
        Ok(true) => {
            return json!({"error": {"code": "invalid_request", "message": "this vendor requires no credential"}})
        }
        Ok(false) => {}
        Err(error) => {
            return crate::wire::store_failure(
                "manifest read",
                "manifest could not be read",
                &error,
            )
        }
    }
    let kind = match state
        .store()
        .connection_credential_binding_kind(principal, connection_id)
    {
        Ok(Some(kind)) => kind,
        Ok(None) => "none",
        Err(error) => {
            return crate::wire::store_failure(
                "binding read",
                "binding could not be decoded",
                &error,
            )
        }
    };
    if apply {
        if let Err(error) = prove_credential_read(state, id) {
            return error;
        }
        match state.store().rebind_credential_reference(
            principal,
            connection_id,
            connection.generation,
            id,
        ) {
            Ok(true) => {}
            Ok(false) => {
                return json!({"error": {"code": "connection_changed", "message": "connection changed during the vault read; retry"}})
            }
            Err(error) => {
                return crate::wire::store_failure(
                    "rebind",
                    "credential binding could not be replaced",
                    &error,
                )
            }
        }
    }
    json!({"result": {"connection_id": connection_id, "current_binding_kind": kind,
        "credential_id": id, "applied": apply}})
}

/// Map a refusal onto a typed error body.
///
/// Overreach is always refused, never clamped down to the ceiling: a silent
/// narrowing would leave the operator believing they authorized something they
/// did not, which is worse than a visible failure.
pub(crate) fn refusal_response(refusal: &CeremonyRefusal) -> Value {
    let code = match refusal {
        CeremonyRefusal::UnknownApp(_) => "unknown_app",
        // Distinct from unknown_app on purpose: the operator needs to learn that
        // a decision was taken to withdraw this vendor, not go looking for a
        // spelling mistake.
        CeremonyRefusal::RetiredApp(_) => "app_retired",
        CeremonyRefusal::ConnectionNotFound => "connection_not_found",
        CeremonyRefusal::CeilingAbsent => "ceiling_absent",
        CeremonyRefusal::UndeclaredAction(_) => "action_outside_ceiling",
        CeremonyRefusal::UnreviewedAction(_) => "action_not_reviewed",
        CeremonyRefusal::ExplicitActionsRequired => "explicit_actions_required",
        CeremonyRefusal::HandleCeilingRequiresHandleGrant => "handle_grant_required",
        // An undeclared action needs manifest review; an action outside the
        // connection ceiling needs explicit operator widening before a grant.
        // Separate codes keep those remedies distinguishable.
        CeremonyRefusal::OutsideConnectionCeiling { .. } => "outside_connection_ceiling",
        CeremonyRefusal::RiskAboveCeiling { .. } => "risk_above_ceiling",
        CeremonyRefusal::InvalidRisk(_) => "invalid_risk",
        CeremonyRefusal::EmptyActionSelectors => "empty_action_selectors",
        CeremonyRefusal::ConnectionAppMismatch { .. } => "connection_app_mismatch",
        CeremonyRefusal::ConnectionRevoked => "connection_revoked",
        CeremonyRefusal::ConnectionExists => "connection_exists",
        CeremonyRefusal::BindingLabelsChanged => "stale_plan",
        CeremonyRefusal::WildcardGrantee => "wildcard_grantee",
    };
    json!({"error": {"code": code, "message": refusal.to_string()}})
}

/// Absent selectors mean "everything this bound allows", which the store expands
/// to a concrete list before storing. A wildcard is never persisted.
fn requested_selectors(params: &Value) -> Result<Vec<String>, Value> {
    let Some(value) = params.get("action_selectors") else {
        return Ok(vec!["*".to_string()]);
    };
    let values = value.as_array().ok_or_else(|| {
        json!({"error": {"code": "invalid_request", "message": "action_selectors must be an array of strings"}})
    })?;
    values.iter().enumerate().map(|(index, value)| {
        value.as_str().map(str::to_owned).ok_or_else(|| {
            json!({"error": {"code": "invalid_request", "message": format!("action_selectors[{index}] must be a string")}})
        })
    }).collect()
}

fn parse_optional_expiry(params: &Value) -> Result<Option<i64>, Value> {
    match params.get("expires_at") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let expiry = value.as_i64().ok_or_else(|| {
                json!({"error": {
                    "code": "invalid_request",
                    "message": "expires_at must be an epoch milliseconds integer"
                }})
            })?;
            if expiry <= plexus_core::storage::now_ms() {
                return Err(
                    json!({"error":{"code":"invalid_request", "message":"expires_at must be a future epoch timestamp in milliseconds"}}),
                );
            }
            Ok(Some(expiry))
        }
    }
}

fn boolean_flag(params: &Value, name: &str, default: bool) -> Result<bool, Value> {
    match params.get(name) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(
            json!({"error":{"code":"invalid_request", "message":format!("{name} must be a boolean")}}),
        ),
    }
}

/// Prove a vault reference, store it, and issue the ticket that activates it.
/// Credential-free vendors require no vault read and persist no binding.
pub(crate) fn issue_ticket(state: &Arc<ModuleState>, principal_key: &str, params: &Value) -> Value {
    issue_ticket_with_labels(state, principal_key, params, None)
}

pub(crate) fn issue_ticket_with_labels(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    labels: Option<&plexus_core::storage::labels::BindingLabels>,
) -> Value {
    if let Some(error) = invalid_optional_strings(params, &["risk_ceiling", "connection_id"]) {
        return error;
    }
    if params.get("handle").is_some() {
        return json!({"error": {"code": "handle_bindings_removed", "message": "use credential_id instead of handle"}});
    }
    let Some(app_key) = params.get("app_key").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "issue_ticket requires app_key"}});
    };
    let takes_instance_url = match state.store().manifest_takes_instance_url(app_key) {
        Ok(value) => value,
        Err(error) => {
            return crate::wire::store_failure(
                "manifest read",
                "manifest could not be read",
                &error,
            )
        }
    };
    let instance = match (takes_instance_url, params.get("instance_url")) {
        (true, Some(Value::String(value))) => {
            match plexus_core::instance_url::InstanceUrl::parse(value) {
                Ok(url) => Some(url),
                Err(message) => {
                    return json!({"error":{"code":"invalid_request","message":message}})
                }
            }
        }
        (true, _) => {
            return json!({"error":{"code":"invalid_request","message":"this provider requires instance_url"}})
        }
        (false, None) => None,
        (false, Some(_)) => {
            return json!({"error":{"code":"invalid_request","message":"this provider takes no instance_url"}})
        }
    };
    // Only the reviewed manifest may waive a credential, never operator input.
    // Direct-principal admission is the enrollment authority for anonymous vendors.
    let credential_free = match state.store().manifest_requires_no_credential(app_key) {
        Ok(value) => value,
        Err(error) => {
            return crate::wire::store_failure(
                "manifest read",
                "manifest could not be read",
                &error,
            );
        }
    };
    let optional_credential = match state.store().manifest_has_optional_credential(app_key) {
        Ok(value) => value,
        Err(error) => {
            return crate::wire::store_failure(
                "manifest read",
                "manifest could not be read",
                &error,
            )
        }
    };
    let credential_id = params.get("credential_id").and_then(Value::as_str);
    if params.get("credential_id").is_some() && credential_id.is_none() {
        return json!({"error": {"code": "invalid_request", "message": "credential_id must be a string"}});
    }
    if let Some(id) = credential_id {
        if app_key == "searxng_rest" && id != "apikey:searxng" {
            return json!({"error": {"code": "invalid_request", "message": "SearXNG requires apikey:searxng or no credential"}});
        }
        if credential_free || !plexus_core::credentials::valid_credential_id(id) {
            return json!({"error": {"code": "invalid_request", "message": "supply a well-formed credential_id only for a credentialed vendor"}});
        }
        if let Err(error) = prove_credential_read(state, id) {
            return error;
        }
    }
    let reference_bytes = match credential_id {
        Some(id) => id.as_bytes().to_vec(),
        None if credential_free || optional_credential => Vec::new(),
        None => {
            return json!({"error": {"code": "invalid_request", "message": "issue_ticket requires credential_id"}});
        }
    };
    let risk = params
        .get("risk_ceiling")
        .and_then(Value::as_str)
        .unwrap_or("read");
    let selectors = match requested_selectors(params) {
        Ok(selectors) => selectors,
        Err(response) => return response,
    };

    // Link 1: the vendor's reviewed manifest bounds the ticket.
    let ceiling: Ceiling = match state
        .store()
        .ceiling_within_manifest(app_key, risk, &selectors)
    {
        Ok(Ok(ceiling)) => ceiling,
        Ok(Err(refusal)) => return refusal_response(&refusal),
        Err(error) => {
            return crate::wire::store_failure(
                "ceiling resolution",
                "ceiling could not be resolved",
                &error,
            );
        }
    };

    let connection_id = params
        .get("connection_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("conn-{app_key}"));
    // The store creates the connection when the principal has none with this
    // id, and refuses one that is revoked or belongs to a different app.
    // Re-enrolling an existing connection of the same app keeps its ceiling:
    // a wider request is refused by name.

    // The ticket carries the maximum risk and allowed actions. Redeeming it
    // copies those limits to a connection that has none yet. Preserve an
    // existing connection's limits permanently.
    let anonymous = credential_free || (optional_credential && credential_id.is_none());
    let ref_role = if anonymous {
        plexus_core::NO_CREDENTIAL_REF_ROLE
    } else {
        "credential_reference"
    };
    // The audit row is written in the issue's own transaction, so a ticket
    // never exists without its record.
    let fingerprint = if anonymous {
        None
    } else {
        Some(plexus_core::fingerprint(&reference_bytes))
    };
    let audit = |_: &plexus_core::BindingTicket| {
        AuditRecord::ceremony(
            principal_key,
            Some(app_key),
            Some(&connection_id),
            "issue_ticket",
            &ceiling.risk.to_string(),
            fingerprint.as_deref(),
        )
    };
    let issued = state.store().issue_binding_ticket_with_labels(
        principal_key,
        &connection_id,
        app_key,
        ref_role,
        &reference_bytes,
        &ceiling,
        &audit,
        instance.as_ref(),
        labels,
    );
    match issued {
        Ok(Err(refusal)) => refusal_response(&refusal),
        Ok(Ok(ticket)) => {
            json!({"result": {
                "ticket_id": ticket.ticket_id,
                "connection_id": connection_id,
                "expires_at": ticket.expires_at,
                "ceiling": {
                    "risk": ceiling.risk.to_string(),
                    "action_selectors": ceiling.action_selectors
                }
            }})
        }
        Err(error) => crate::wire::store_failure(
            "binding ticket issued",
            "binding ticket could not be issued",
            &error,
        ),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WidenCeilingRequest {
    connection_id: String,
    actions: Vec<String>,
    #[serde(default = "preview_by_default")]
    dry_run: bool,
}

fn preview_by_default() -> bool {
    true
}

pub(crate) fn widen_ceiling(state: &Arc<ModuleState>, principal: &str, params: &Value) -> Value {
    let request = match serde_json::from_value::<WidenCeilingRequest>(params.clone()) {
        Ok(request) if !request.connection_id.trim().is_empty() => request,
        _ => {
            return json!({"error":{"code":"invalid_request","message":"widen-ceiling requires connection_id, an actions array and an optional boolean dry_run"}})
        }
    };
    match state.store().widen_connection_ceiling(
        principal,
        &request.connection_id,
        &request.actions,
        request.dry_run,
    ) {
        Ok(Ok(plan)) => json!({"result":plan}),
        Ok(Err(refusal)) => refusal_response(&refusal),
        Err(error) => {
            crate::wire::store_failure("ceiling widened", "ceiling could not be widened", &error)
        }
    }
}

/// Mint a grant, bounded by the connection's ceiling (link 3).
pub(crate) fn grant(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    verified: bool,
) -> Value {
    if let Some(error) = invalid_optional_strings(
        params,
        &["grantee_principal", "authority_kind", "risk_ceiling"],
    ) {
        return error;
    }
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "grant requires connection_id"}});
    };
    let grantee = params
        .get("grantee_principal")
        .and_then(Value::as_str)
        .unwrap_or(principal_key);
    let authority_kind = params
        .get("authority_kind")
        .and_then(Value::as_str)
        .unwrap_or("invoke");
    // `poll` belongs here even though no agent may ask for it: a subscription
    // cannot be authorized without a poll grant, and minting one is an operator
    // act by construction because this surface is unreachable from the MCP
    // gateway. Omitting it made the entire trigger plane unreachable in
    // production -- the store accepts poll grants and the poller claims poll
    // authority, so every layer worked except the one an operator has to type
    // through.
    //
    // Expiry is optional for every authority kind, including poll. An operator
    // who wants a bounded grant passes an expiry; omitted or null means the
    // grant lasts until revoked. Forgotten grants remain recoverable through
    // the listing surface plus explicit revocation.
    if !matches!(
        authority_kind,
        "invoke"
            | "connection_admin"
            | plexus_core::AUTHORITY_POLL
            | plexus_core::AUTHORITY_EVENTS_CONSUME
    ) {
        return json!({"error": {"code": "invalid_request", "message": "authority_kind must be invoke, connection_admin, poll, or events_consume"}});
    }
    let risk = params
        .get("risk_ceiling")
        .and_then(Value::as_str)
        .unwrap_or("read");
    let selectors = match requested_selectors(params) {
        Ok(selectors) => selectors,
        Err(response) => return response,
    };
    let expires_at = match parse_optional_expiry(params) {
        Ok(expires_at) => expires_at,
        Err(response) => return response,
    };
    // The audit row is written in the mint's own transaction.
    match state.store().mint_grant_bounded_audited(
        &GrantMintRequest {
            principal: principal_key,
            connection_id,
            grantee_principal: grantee,
            authority_kind,
            requested_risk: risk,
            requested_selectors: &selectors,
            expires_at,
        },
        &|minted| {
            AuditRecord::ceremony(
                principal_key,
                None,
                Some(connection_id),
                "grant",
                &minted.risk_ceiling,
                None,
            )
        },
        PressBy::command(verified),
    ) {
        Ok(Ok(minted)) => {
            json!({"result": {"grant": {
                "grant_id": minted.grant_id,
                "connection_id": minted.connection_id,
                "grantee_principal": minted.grantee_principal,
                "authority_kind": minted.authority_kind,
                "risk_ceiling": minted.risk_ceiling,
                "action_selectors": minted.action_selectors,
                "state": minted.state,
                "expires_at": minted.expires_at
            }}})
        }
        Ok(Err(refusal)) => refusal_response(&refusal),
        Err(error) => {
            crate::wire::store_failure("grant minted", "grant could not be minted", &error)
        }
    }
}

/// Every grant this operator holds, across all connections, or on the one
/// connection named by `connection_id`.
///
/// The counterpart to revocation: an operator cannot revoke what they cannot
/// see, and the grant most needing revocation is by definition the one they
/// forgot. This is the surface an app renders that list from.
///
/// Read-only. It reports the caller's own grants, so there is no way to ask
/// about someone else's. A `connection_id` that is present but not a string is
/// refused rather than ignored: ignoring it would answer with every grant.
///
/// A grant that a module holds for one Fonso names it: `agent_id`, and
/// `agent_name` when Agents and Projects answers.
pub(crate) async fn list_grants(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
) -> Value {
    let mut reply = blocking_section(|| read_grants(state, principal_key, params));
    let agents: std::collections::BTreeSet<String> = reply["result"]["grants"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|grant| grant["agent_id"].as_str().map(str::to_owned))
        .collect();
    let agents: Vec<&str> = agents.iter().map(String::as_str).collect();
    let names = operator_confirmation::fleet_labels(state, &agents).await;
    let grants = reply
        .pointer_mut("/result/grants")
        .and_then(Value::as_array_mut);
    if let Some(grants) = grants {
        for grant in grants {
            if let Some(name) = grant["agent_id"].as_str().and_then(|id| names.get(id)) {
                grant["agent_name"] = json!(name);
            }
        }
    }
    reply
}

fn read_grants(state: &Arc<ModuleState>, principal_key: &str, params: &Value) -> Value {
    let connection_id = match params.get("connection_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(connection_id)) => Some(connection_id.as_str()),
        Some(_) => {
            return json!({"error": {"code": "invalid_request", "message": "connection_id must be a string"}})
        }
    };
    match state.store().list_all_grants(principal_key) {
        Ok(mut grants) => {
            if let Some(connection_id) = connection_id {
                grants.retain(|grant| grant.connection_id == connection_id);
            }
            let label_grants = match connection_id {
                Some(id) => state
                    .store()
                    .list_label_grants_for_connection(principal_key, id),
                None => state.store().list_label_grants(Some(principal_key), None),
            };
            let label_grants = match label_grants {
                Ok(grants) => grants,
                Err(error) => {
                    return crate::wire::store_failure(
                        "grants listed",
                        "label grants could not be read",
                        &error,
                    )
                }
            };
            let mut rows = serde_json::to_value(grants).expect("connection grants serialize");
            let rows = rows.as_array_mut().expect("grants are an array");
            let now = plexus_core::storage::now_ms();
            rows.extend(label_grants.into_iter().map(|grant| {
                let mut row = json!(grant);
                row["state"] = json!(match grant.expires_at {
                    Some(at) if at <= now => "expired",
                    Some(_) => "live",
                    None => "until_revoked",
                });
                row
            }));
            json!({"result": {"grants": rows}})
        }
        Err(error) => {
            crate::wire::store_failure("grants listed", "grants could not be read", &error)
        }
    }
}

pub(crate) async fn confirm_revoke_grant(
    state: &Arc<ModuleState>,
    owner: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    use operator_confirmation::{agent_name, label};

    let Some(id) = params.get("grant_id").and_then(Value::as_str) else {
        return Ok(invalid_revoke_grant());
    };
    let store = state.store();
    let absent = || json!({"result":{"revoked":false}});
    let summary = if id.starts_with("lg_") {
        let grants = match blocking_section(|| store.list_label_grants(Some(owner), None)) {
            Ok(grants) => grants,
            Err(error) => {
                return Ok(crate::wire::store_failure(
                    "label grant revoked",
                    "label grant could not be revoked",
                    &error,
                ))
            }
        };
        let Some(grant) = grants.into_iter().find(|grant| grant.grant_id == id) else {
            return Ok(absent());
        };
        format!(
            "Remove {}'s grant on connections labeled {}",
            label(grant.module_id(), 55, "this module"),
            label(&grant.label, 85, "with this label")
        )
    } else {
        let target = blocking_section(|| {
            let Some(grant) = store.grant_by_id(owner, id)? else {
                return Ok(None);
            };
            let agent = store.grant_agent(owner, id)?;
            let plugin = store
                .catalog_plugin_installs()?
                .into_iter()
                .find(|install| install.connection_id == grant.connection_id);
            let subject = if let Some(plugin) = &plugin {
                plugin
                    .capability_title
                    .clone()
                    .unwrap_or_else(|| plugin.package.clone())
            } else if let Some(connection) = store.connection(owner, &grant.connection_id)? {
                store.connection_name_with_account(&connection, None)?
            } else {
                grant.connection_id.clone()
            };
            Ok::<_, cortexkit_store::StoreError>(Some((grant, agent, plugin.is_some(), subject)))
        });
        let (grant, agent, plugin, subject) = match target {
            Ok(Some(target)) => target,
            Ok(None) => return Ok(absent()),
            Err(error) => {
                return Ok(crate::wire::store_failure(
                    "grant revoked",
                    "grant could not be revoked",
                    &error,
                ))
            }
        };
        let name = match &agent {
            Some(id) => agent_name(state, id).await,
            None => grant
                .grantee_principal
                .trim_start_matches("reserved:")
                .to_owned(),
        };
        if plugin && agent.is_some() && grant.authority_kind == "invoke" {
            operator_confirmation::plugin_revoke_summary(&name, &subject)
        } else {
            let kind = match grant.authority_kind.as_str() {
                "connection_admin" => "administration",
                "poll" => "polling",
                "events_consume" => "event reading",
                _ => "action",
            };
            format!(
                "Remove {}'s {kind} grant on {}",
                label(&name, 55, "this caller"),
                label(&subject, 90, "this connection")
            )
        }
    };
    if let Some(refusal) = route
        .check(state, manifest::ADMIN_REVOKE_GRANT_OP, &summary)
        .await?
    {
        return Ok(refusal);
    }
    let verified =
        operator_confirmation::verified_after_confirmation(manifest::ADMIN_REVOKE_GRANT_OP);
    Ok(blocking_section(|| {
        revoke_grant(state, owner, params, PressBy::command(verified))
    }))
}

fn invalid_revoke_grant() -> Value {
    json!({"error": {"code": "invalid_request", "message": "revoke_grant requires grant_id"}})
}

fn revoke_grant(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    by: PressBy,
) -> Value {
    let Some(grant_id) = params.get("grant_id").and_then(Value::as_str) else {
        return invalid_revoke_grant();
    };
    if grant_id.starts_with("lg_") {
        let mut audit =
            AuditRecord::ceremony(principal_key, None, None, "revoke_label_grant", "", None);
        audit.risk = None;
        audit.args_redaction_summary = Some(format!("label grant {grant_id} revoked"));
        return match state.store().revoke_label_grant_for_command(
            principal_key,
            grant_id,
            &audit,
            by,
        ) {
            Ok(removed) => json!({"result":{"revoked":removed}}),
            Err(error) => crate::wire::store_failure(
                "label grant revoked",
                "label grant could not be revoked",
                &error,
            ),
        };
    }
    // The store reads the grant and writes the audit row naming it inside the
    // revoke's own transaction, so the record always names what was removed
    // and a revoke never commits without it.
    let audit = |revoked: &plexus_core::storage::GrantSummary| {
        let mut audit = AuditRecord::ceremony(
            principal_key,
            revoked.app_key.as_deref(),
            Some(revoked.connection_id.as_str()),
            "revoke_grant",
            revoked.risk_ceiling.as_str(),
            None,
        );
        // The audit row has no grant column, so the grant id goes in
        // the summary, the same way `AuditRecord::agent_retired_revocation`
        // records it.
        audit.args_redaction_summary = Some(format!("grant {grant_id} revoked"));
        audit
    };
    let result = crate::plugin_access::run_write(state, |store| {
        if let Some(changes) = store.revoke_catalog_plugin_grant_audited(
            principal_key,
            grant_id,
            principal_key,
            by,
            &audit,
        )? {
            crate::plugin_access::publish_changes(state, &changes);
            return Ok(true);
        }
        store.revoke_grant_audited(principal_key, grant_id, principal_key, &audit, by)
    });
    match result {
        Ok(removed) => json!({"result": {"revoked": removed}}),
        Err(error) => {
            crate::wire::store_failure("grant revoked", "grant could not be revoked", &error)
        }
    }
}

/// Return the preserved and observed schemas for an operator's explicit review.
pub(crate) fn review_action(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
) -> Value {
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "review_action requires connection_id"}});
    };
    let Some(action) = params.get("action").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "review_action requires action"}});
    };
    match state
        .store()
        .catalog_action_review(principal_key, connection_id, action)
    {
        Ok(Some(review)) => action_review_response(connection_id, review, plexus_core::jcs_sha256),
        Ok(None) => {
            json!({"error": {"code": "action_not_found", "message": "action was not found in the catalog"}})
        }
        Err(error) => crate::wire::store_failure(
            "action review read",
            "action review could not be read",
            &error,
        ),
    }
}

fn action_review_response(
    connection_id: &str,
    review: plexus_core::CatalogActionReview,
    hash: impl FnOnce(&Value) -> Result<String, plexus_core::JcsError>,
) -> Value {
    let pinned_schema_hash = match review.reviewed_schema.as_ref().map(hash).transpose() {
        Ok(hash) => hash,
        Err(error) => {
            return crate::wire::store_failure(
                "action review schema hash",
                "action review could not be read",
                &error,
            )
        }
    };
    json!({"result": {
        "connection_id": connection_id,
        "action": review.action.name,
        "status": review.action.status,
        "pinned_schema_hash": pinned_schema_hash,
        "current_schema_hash": review.action.schema_hash,
        "reviewed_schema_json": review.reviewed_schema,
        "current_schema_json": review.action.schema,
    }})
}

/// Activate exactly the current read schema after the operator has reviewed it.
pub(crate) fn repin_action(state: &Arc<ModuleState>, principal_key: &str, params: &Value) -> Value {
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "repin_action requires connection_id"}});
    };
    let Some(action) = params.get("action").and_then(Value::as_str) else {
        return json!({"error": {"code": "invalid_request", "message": "repin_action requires action"}});
    };
    let Some(expected_schema_hash) = params.get("expected_schema_hash").and_then(Value::as_str)
    else {
        return json!({"error": {"code": "invalid_request", "message": "repin_action requires expected_schema_hash"}});
    };
    // The audit row is written in the re-pin's own transaction.
    match state.store().repin_reviewed_action_audited(
        principal_key,
        connection_id,
        action,
        expected_schema_hash,
        &|_| {
            AuditRecord::ceremony(
                principal_key,
                None,
                Some(connection_id),
                "repin_action",
                "read",
                None,
            )
        },
    ) {
        Ok(Ok(reactivated)) => {
            json!({"result": {
                "action": reactivated.name,
                "status": reactivated.status,
                "schema_hash": reactivated.schema_hash,
            }})
        }
        Ok(Err(refusal)) => repin_refusal_response(&refusal),
        Err(error) => {
            crate::wire::store_failure("action re-pinned", "action could not be re-pinned", &error)
        }
    }
}

fn repin_refusal_response(refusal: &RepinActionRefusal) -> Value {
    json!({"error": {"code": refusal.code(), "message": refusal.to_string()}})
}

/// The refusal of a policy for a connection or an action that doesn't exist,
/// with the codes that the app's own setting has. In a code program a plugin's
/// tool has the plugin's name in front, so a name taken from there is answered
/// with the one that counts here.
fn unknown_policy_target(
    state: &Arc<ModuleState>,
    principal_key: &str,
    connection_id: &str,
    selector: &str,
    unknown: UnknownPolicyTarget,
) -> Value {
    if unknown == UnknownPolicyTarget::Connection {
        return crate::tool_error(
            "unknown_connection",
            "there is no connection with that id; list-connections shows the ids",
        );
    }
    let store = state.store();
    let without_plugin = || -> Result<Option<String>, cortexkit_store::StoreError> {
        let named = store
            .catalog_plugin_installs()?
            .into_iter()
            .find(|install| install.connection_id == connection_id)
            .and_then(|install| crate::tool_provider::tool_prefix(&install.package))
            .and_then(|prefix| {
                Some(
                    selector
                        .strip_prefix(&prefix)?
                        .strip_prefix('_')?
                        .to_owned(),
                )
            });
        match named {
            Some(name) => Ok(store
                .catalog_action(principal_key, connection_id, &name)?
                .map(|action| action.name)),
            None => Ok(None),
        }
    };
    // The refusal stands without the better name, too.
    let message = match without_plugin().ok().flatten() {
        Some(name) => format!(
            "the connection does not have that action; {selector} is its name in code programs, here it is {name}"
        ),
        None => "the connection does not have that action".to_owned(),
    };
    crate::tool_error("unknown_action", &message)
}

/// Why an `allow` can't be set: nothing has that name, or the action is a tool
/// that its service, or the person, calls destructive, which asks each time
/// whatever is set. Checked before the person is asked to verify it's them.
pub(crate) fn allow_refusal(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
) -> Option<Value> {
    let connection_id = params["connection_id"].as_str()?;
    let action = params["action_selector"]
        .as_str()
        .filter(|action| !action.is_empty())?;
    match state
        .store()
        .unknown_policy_target(principal_key, connection_id, action)
    {
        Ok(None) if action == "*" => return None,
        Ok(None) => {}
        Ok(Some(unknown)) => {
            return Some(unknown_policy_target(
                state,
                principal_key,
                connection_id,
                action,
                unknown,
            ))
        }
        Err(error) => {
            return Some(crate::wire::store_failure(
                "policy set",
                "policy could not be set",
                &error,
            ))
        }
    }
    match state
        .store()
        .destructive_tool_allow_forbidden(principal_key, connection_id, action)
    {
        Ok(false) => None,
        Ok(true) => Some(crate::tool_error(
            "destructive_tool_allow_forbidden",
            crate::app_ops::DESTRUCTIVE_ASKS_EACH_TIME,
        )),
        Err(error) => Some(crate::wire::store_failure(
            "policy set",
            "policy could not be set",
            &error,
        )),
    }
}

/// Create or update the policy scope an operator names, for a change that
/// needs no further confirmation: an `allow` the caller already confirmed, or
/// a restriction. A restriction that turns out to loosen the stored one is
/// refused; [`set_restriction`] asks the person about those.
pub(crate) fn set_policy(state: &Arc<ModuleState>, principal_key: &str, params: &Value) -> Value {
    write_policy(state, principal_key, params, None)
        .unwrap_or_else(|_| crate::loosening::changed_while_asking())
}

/// Set an `ask_first` or `block` policy. One that holds back less than the
/// stored settings do needs the person: it ends sooner, or only asks first
/// where they block, and then a standing allow lets calls run unasked.
pub(crate) async fn set_restriction(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    crate::loosening::ask_if_loosening(
        state,
        route,
        manifest::ADMIN_SET_POLICY_OP,
        |lifted: &LiftedRestrictions| {
            crate::loosening::weaker_restriction_summary(
                state.store(),
                params["action_selector"].as_str().unwrap_or_default(),
                params["effect"].as_str().unwrap_or_default(),
                params["expires_at"].as_i64(),
                lifted,
            )
        },
        |confirmed| write_policy(state, principal_key, params, confirmed),
    )
    .await
}

/// The stored restrictions that a new setting for the same calls would weaken.
type LiftedRestrictions = Vec<LiftedRestriction>;

/// Write the policy, or answer with the restrictions the person must confirm
/// lifting first.
fn write_policy(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    confirmed: Option<&LiftedRestrictions>,
) -> Result<Value, Box<LiftedRestrictions>> {
    let invalid =
        |message: &str| Ok(json!({"error": {"code": "invalid_request", "message": message}}));
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return invalid("set_policy requires connection_id");
    };
    let Some(action_selector) = params.get("action_selector").and_then(Value::as_str) else {
        return invalid("set_policy requires action_selector");
    };
    if action_selector.is_empty() {
        return invalid("action_selector must not be empty");
    }
    let Some(effect) = params.get("effect").and_then(Value::as_str) else {
        return invalid("set_policy requires effect");
    };
    if !matches!(effect, "allow" | "ask_first" | "block") {
        return invalid("effect must be allow, ask_first, or block");
    }
    let expires_at = match parse_optional_expiry(params) {
        Ok(expires_at) => expires_at,
        Err(response) => return Ok(response),
    };
    // The audit row is written in the policy write's own transaction.
    let audit = |_: &PolicyRecord| {
        let mut audit = AuditRecord::ceremony(
            principal_key,
            None,
            Some(connection_id),
            "set_policy",
            "write",
            None,
        );
        audit.risk = None;
        audit.args_redaction_summary = Some(format!("policy effect={effect}"));
        audit
    };
    if effect == "allow" {
        // The service can call the tool destructive while the person verifies.
        if let Some(refusal) = allow_refusal(state, principal_key, params) {
            return Ok(refusal);
        }
    }
    let store = state.store();
    let result = if effect == "allow" {
        store
            .set_policy_audited(
                principal_key,
                connection_id,
                action_selector,
                effect,
                expires_at,
                &audit,
            )
            .map(|written| written.map(LooseningWrite::Written))
    } else {
        store.set_restriction_audited(
            principal_key,
            connection_id,
            action_selector,
            effect,
            expires_at,
            confirmed,
            &audit,
        )
    };
    let result = match result {
        Ok(Ok(write)) => Ok(write),
        Ok(Err(unknown)) => {
            return Ok(unknown_policy_target(
                state,
                principal_key,
                connection_id,
                action_selector,
                unknown,
            ))
        }
        Err(error) => Err(error),
    };
    crate::loosening::answer(
        result,
        |policy| json!({"result": {"policy": policy_json(&policy)}}),
        |error| crate::wire::store_failure("policy set", "policy could not be set", error),
    )
}

/// List policy rows an operator owns, optionally narrowed to one connection.
pub(crate) fn list_policies(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
) -> Value {
    let connection_id = match params.get("connection_id") {
        None => None,
        Some(Value::String(id)) => Some(id.as_str()),
        Some(_) => {
            return json!({"error":{"code":"invalid_request","field":"connection_id", "message":"connection_id must be a string"}})
        }
    };
    match state.store().list_policies(principal_key, connection_id) {
        Ok(policies) => json!({"result": {"policies": policies}}),
        Err(error) => {
            crate::wire::store_failure("policies listed", "policies could not be read", &error)
        }
    }
}

/// Remove a policy. Retrying an already-completed removal is safe. Removing
/// an `ask_first` or `block` lifts a restriction, and removing an `allow` takes
/// a permission away, so the person confirms each of them.
pub(crate) async fn remove_policy(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    crate::loosening::ask_if_loosening(
        state,
        route,
        manifest::ADMIN_REMOVE_POLICY_OP,
        |stored| crate::loosening::remove_policy_summary(state.store(), stored),
        |confirmed| delete_policy(state, principal_key, params, confirmed),
    )
    .await
}

/// Delete the policy, or answer with the stored one, which the person must
/// confirm losing first.
fn delete_policy(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    confirmed: Option<&PolicyRecord>,
) -> Result<Value, Box<PolicyRecord>> {
    let Some(policy_id) = params.get("policy_id").and_then(Value::as_str) else {
        return Ok(
            json!({"error": {"code": "invalid_request", "message": "remove_policy requires policy_id"}}),
        );
    };
    // The store reads the policy and writes the audit row naming it inside
    // the delete's own transaction, as set_policy's row is written.
    let result =
        state
            .store()
            .remove_policy_audited(principal_key, policy_id, confirmed, &|removed| {
                let mut audit = AuditRecord::ceremony(
                    principal_key,
                    removed.app_key.as_deref(),
                    Some(removed.connection_id.as_str()),
                    "remove_policy",
                    "write",
                    None,
                );
                audit.risk = None;
                audit.args_redaction_summary = Some(format!(
                    "policy {policy_id} removed; effect={}",
                    removed.effect
                ));
                audit
            });
    crate::loosening::answer(
        result,
        |removed| json!({"result": {"removed": removed}}),
        |error| crate::wire::store_failure("policy removed", "policy could not be removed", error),
    )
}

/// Delete a connection, with every row keyed by it except its audit rows and
/// grant revocation snapshots, which age out through audit retention.
///
/// It refuses while a grant made for this connection is live: revoking those
/// grants is the explicit act that cuts a consumer off. Permissions that modules
/// hold through a label, such as the built-in search users' on a search
/// provider, don't stop it and end with the connection, like its "allow"
/// policies and rules. So the person confirms the deletion, unless the
/// connection is revoked already and nothing can use it.
///
/// It also refuses a connection that backs a GitHub App handle, whose lifecycle
/// belongs to the handle. Dry run unless `dry_run` is exactly `false`, matching
/// the handle ops. The store writes the audit row in the delete's own
/// transaction. Deleting a connection that is already gone reports
/// `connection_not_found` and writes nothing, so a retry is safe.
pub(crate) async fn delete_connection(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let Some(connection_id) = params.get("connection_id").and_then(Value::as_str) else {
        return Ok(
            json!({"error": {"code": "invalid_request", "message": "delete_connection requires connection_id"}}),
        );
    };
    let dry_run = match boolean_flag(params, "dry_run", true) {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let store = state.store();
    let failed = |error: &cortexkit_store::StoreError| {
        crate::wire::store_failure(
            "connection deleted",
            "connection could not be deleted",
            error,
        )
    };
    if dry_run {
        return Ok(blocking_section(|| {
            match store.delete_connection(principal_key, connection_id, false) {
                Ok(outcome) => delete_outcome_response(state, connection_id, outcome),
                Err(error) => failed(&error),
            }
        }));
    }
    use plexus_core::storage::LooseningWrite;
    let confirmed = match blocking_section(|| {
        store.plan_delete_connection_confirmation(principal_key, connection_id)
    }) {
        Ok(LooseningWrite::NeedsCheck(ending)) => Some(ending),
        Ok(LooseningWrite::Written(DeleteConnectionOutcome::WouldDelete { .. })) => None,
        Ok(LooseningWrite::Written(outcome)) => {
            return Ok(delete_outcome_response(state, connection_id, outcome))
        }
        Ok(LooseningWrite::Changed) => return Ok(crate::loosening::changed_while_asking()),
        Err(error) => return Ok(failed(&error)),
    };
    let names = crate::history_reports::RuleNameLookup::start(
        state,
        connection_id,
        crate::DaemonScopeReader::new(
            route.writer.clone(),
            route.route.version,
            Arc::clone(&route.bindings.control_replies),
        ),
        Default::default(),
    );
    if let Some(ending) = confirmed.as_ref() {
        let summary = blocking_section(|| {
            crate::loosening::connection_ending_summary(store, "Delete", connection_id, ending)
        });
        if let Some(refusal) = route
            .check(state, manifest::ADMIN_DELETE_CONNECTION_OP, &summary)
            .await?
        {
            return Ok(refusal);
        }
    }
    let names = names.after_confirmation().await;
    Ok(blocking_section(|| {
        crate::loosening::answer(
            store.delete_connection_checked(
                principal_key,
                connection_id,
                confirmed.as_ref(),
                &names,
                PressBy::command(
                    confirmed.is_some()
                        && operator_confirmation::verified_after_confirmation(
                            manifest::ADMIN_DELETE_CONNECTION_OP,
                        ),
                ),
            ),
            |outcome| delete_outcome_response(state, connection_id, outcome),
            failed,
        )
        .unwrap_or_else(|_| crate::loosening::changed_while_asking())
    }))
}

fn delete_outcome_response(
    state: &ModuleState,
    connection_id: &str,
    outcome: DeleteConnectionOutcome,
) -> Value {
    let rows_json = |rows: &[(&str, i64)]| -> Value {
        rows.iter()
            .map(|(table, count)| ((*table).to_string(), Value::from(*count)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    match outcome {
        DeleteConnectionOutcome::NotFound => json!({"error": {
            "code": "connection_not_found",
            "message": format!("no connection {connection_id} is owned by this principal"),
        }}),
        DeleteConnectionOutcome::HandleConnection => json!({"error": {
            "code": "connection_is_github_handle",
            "message": format!(
                "{connection_id} backs a GitHub App handle; it is created and ended with the handle"
            ),
        }}),
        // A fixed code with the count beside it, so a script can match the
        // code exactly however many grants remain.
        DeleteConnectionOutcome::HasLiveGrants { count } => json!({"error": {
            "code": "connection_has_live_grants",
            "count": count,
            "message": format!(
                "{connection_id} still has {count} live grant(s); list them with list-grants \
                 --connection {connection_id} and revoke them first"
            ),
        }}),
        DeleteConnectionOutcome::WouldDelete {
            app_key,
            status,
            rows,
        } => json!({"result": {
            "connection_id": connection_id,
            "app_key": app_key,
            "outcome": "would_delete",
            "status": status,
            "rows": rows_json(&rows),
            "dry_run": true,
        }}),
        DeleteConnectionOutcome::Deleted {
            app_key,
            status,
            rows,
        } => {
            state.runtime.routes.remove(connection_id);
            json!({"result": {
            "connection_id": connection_id,
            "app_key": app_key,
            "outcome": "deleted",
            "status": status,
            "rows": rows_json(&rows),
                "dry_run": false,
            }})
        }
    }
}

/// Largest per-minute limit the operator may set. Far above any real search
/// budget; it exists so a typo cannot store a number that disables limiting.
const MAX_WEB_SEARCH_LIMIT: u64 = 100_000;

/// Set one search backend's per-caller and per-backend calls per minute: a
/// web search provider, or `grep_app`, the backend `github_code_search` charges.
///
/// Dry run unless `dry_run` is exactly `false`, matching the other operator
/// ops: the dry run reports the current and proposed limits and writes
/// nothing. An applied change writes the limits row and one audit row, and
/// takes effect on the next search without a restart.
///
/// Raising one asks the person while the provider has no monthly limit. Then it
/// is all that holds back what a program can spend with the stored key.
pub(crate) async fn set_web_search_limit(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    let count = |field: &str| params[field].as_u64().unwrap_or_default();
    crate::loosening::ask_if_loosening(
        state,
        route,
        manifest::ADMIN_SET_WEB_SEARCH_LIMIT_OP,
        |stored: &WebSearchLimits| {
            crate::loosening::search_limit_summary(
                state.store(),
                params["backend"].as_str().unwrap_or_default(),
                stored,
                (
                    count("per_backend_per_minute"),
                    count("per_caller_per_minute"),
                ),
            )
        },
        |confirmed| write_web_search_limit(state, principal_key, params, confirmed),
    )
    .await
}

/// Write the limits, or answer with the ones in force that the person must
/// confirm raising first.
pub(crate) fn write_web_search_limit(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    confirmed: Option<&WebSearchLimits>,
) -> Result<Value, Box<WebSearchLimits>> {
    let Some(backend) = params.get("backend").and_then(Value::as_str) else {
        return Ok(
            json!({"error": {"code": "invalid_request", "message": "set_web_search_limit requires backend"}}),
        );
    };
    if let Err(error) = known_search_limit_backend(backend) {
        return Ok(error);
    }
    let limit = |field: &str| {
        params
            .get(field)
            .and_then(Value::as_u64)
            .filter(|value| (1..=MAX_WEB_SEARCH_LIMIT).contains(value))
            .map(|value| value as u32)
    };
    let (Some(per_caller), Some(per_backend)) = (
        limit("per_caller_per_minute"),
        limit("per_backend_per_minute"),
    ) else {
        return Ok(json!({"error": {
            "code": "invalid_request",
            "message": format!(
                "set_web_search_limit requires per_caller_per_minute and per_backend_per_minute, each 1..={MAX_WEB_SEARCH_LIMIT}"
            ),
        }}));
    };
    let proposed = WebSearchLimits {
        per_caller_per_minute: per_caller,
        per_backend_per_minute: per_backend,
    };
    let dry_run = match boolean_flag(params, "dry_run", true) {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let limits_json = |limits: WebSearchLimits| {
        json!({
            "per_caller_per_minute": limits.per_caller_per_minute,
            "per_backend_per_minute": limits.per_backend_per_minute,
        })
    };
    let with_source = |limits: Option<WebSearchLimits>| match limits {
        Some(limits) => (limits, "set"),
        None => (plexus_core::web_search::default_limits(), "default"),
    };
    if dry_run {
        let current = match state.store().web_search_limits(backend) {
            Ok(current) => current,
            Err(error) => {
                return Ok(crate::wire::store_failure(
                    "web search limits read",
                    "web search limits could not be read",
                    &error,
                ))
            }
        };
        let (current, current_source) = with_source(current);
        return Ok(json!({"result": {
            "backend": backend,
            "outcome": "would_set",
            "current": limits_json(current),
            "current_source": current_source,
            "proposed": limits_json(proposed),
            "dry_run": true,
        }}));
    }
    // The store returns the row this write replaced, read in the same
    // transaction. A separate earlier read could report a value that a
    // concurrent change had already replaced.
    let written = state
        .store()
        .change_web_search_limits(backend, proposed, confirmed);
    let previous = match written {
        Ok(LooseningWrite::Written(previous)) => previous,
        Ok(LooseningWrite::NeedsCheck(stored)) => return Err(Box::new(stored)),
        Ok(LooseningWrite::Changed) => return Ok(crate::loosening::changed_while_asking()),
        Err(error) => {
            return Ok(crate::wire::store_failure(
                "web search limits set",
                "web search limits could not be set",
                &error,
            ));
        }
    };
    let (previous, previous_source) = with_source(previous);
    let mut record = AuditRecord::ceremony(
        principal_key,
        None,
        None,
        "set_web_search_limit",
        "write",
        None,
    );
    record.args_redaction_summary = Some(format!(
        "backend={backend} per_caller_per_minute {} -> {per_caller}, per_backend_per_minute {} -> {per_backend} (previous values were {previous_source})",
        previous.per_caller_per_minute, previous.per_backend_per_minute
    ));
    if let Err(error) = state.store().append_audit(&record) {
        tracing::error!(
            target: "governance",
            principal = %principal_key,
            %backend,
            %error,
            "audit append failed: ceremony set_web_search_limit"
        );
    }
    Ok(json!({"result": {
        "backend": backend,
        "outcome": "set",
        "previous": limits_json(previous),
        "previous_source": previous_source,
        "current": limits_json(proposed),
        "dry_run": false,
    }}))
}

/// A backend whose rate limits an operator may set: a web search provider, or
/// grep.app, which `github_code_search` charges against the same limits table.
fn known_search_limit_backend(name: &str) -> Result<(), Value> {
    if name == plexus_core::code_search::BACKEND {
        return Ok(());
    }
    known_web_search_provider(name).map_err(|_| {
        json!({"error": {
            "code": "unknown_backend",
            "message": format!("'{name}' is not a search backend; known: {}, {} ({})",
                PROVIDER_NAMES.iter().map(|provider| provider.name).collect::<Vec<_>>().join(", "),
                plexus_core::code_search::BACKEND, manifest::CODE_SEARCH_TOOL),
        }})
    })
}

fn known_web_search_provider(name: &str) -> Result<(), Value> {
    if provider_named(name).is_none() {
        return Err(json!({"error": {
            "code": "unknown_backend",
            "message": format!("'{name}' is not a web search backend; known: {}",
                PROVIDER_NAMES.iter().map(|provider| provider.name).collect::<Vec<_>>().join(", ")),
        }}));
    }
    Ok(())
}

fn web_search_clear(params: &Value) -> Result<bool, Value> {
    match params.get("clear") {
        None | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        _ => {
            Err(json!({"error": {"code": "invalid_request", "message": "clear must be a boolean"}}))
        }
    }
}

/// The store returns the value replaced by the write, so the ceremony records
/// the actual predecessor even when two operator changes race.
fn web_search_change_result(
    state: &Arc<ModuleState>,
    principal_key: &str,
    action: &str,
    dry_run: bool,
    mut change: Value,
) -> Value {
    if !dry_run {
        let mut record = AuditRecord::ceremony(principal_key, None, None, action, "write", None);
        record.args_redaction_summary = Some(change.to_string());
        if let Err(error) = state.store().append_audit(&record) {
            tracing::error!(
                target: "governance",
                %action,
                principal = %principal_key,
                %error,
                "audit append failed: ceremony"
            );
        }
    }
    change["dry_run"] = json!(dry_run);
    change["outcome"] = json!(match (dry_run, change["new"].is_null()) {
        (true, true) => "would_clear",
        (true, false) => "would_set",
        (false, true) => "cleared",
        (false, false) => "set",
    });
    json!({"result": change})
}

/// Set or clear a provider's monthly search count. Raising or clearing it
/// lifts the person's own limit on what a paid key may spend, so they confirm
/// it. While one is set, the per-minute limits of [`set_web_search_limit`] need
/// no confirmation: they only protect the provider from bursts.
pub(crate) async fn set_web_search_allowance(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    route: &operator_confirmation::ConfirmRoute<'_>,
) -> Result<Value, ModuleError> {
    crate::loosening::ask_if_loosening(
        state,
        route,
        manifest::ADMIN_SET_WEB_SEARCH_ALLOWANCE_OP,
        |stored: &u32| {
            crate::loosening::allowance_summary(
                state.store(),
                params["provider"].as_str().unwrap_or_default(),
                *stored,
                params["count"]
                    .as_u64()
                    .and_then(|count| count.try_into().ok()),
            )
        },
        |confirmed| write_web_search_allowance(state, principal_key, params, confirmed.copied()),
    )
    .await
}

/// Write the monthly count, or answer with the stored one the person must
/// confirm lifting first.
fn write_web_search_allowance(
    state: &Arc<ModuleState>,
    principal_key: &str,
    params: &Value,
    confirmed: Option<u32>,
) -> Result<Value, Box<u32>> {
    let Some(provider) = params.get("provider").and_then(Value::as_str) else {
        return Ok(
            json!({"error": {"code": "invalid_request", "message": "web search allowance requires provider"}}),
        );
    };
    if let Err(error) = known_web_search_provider(provider) {
        return Ok(error);
    }
    let clear = match web_search_clear(params) {
        Ok(clear) => clear,
        Err(error) => return Ok(error),
    };
    if clear && params.get("count").is_some() {
        return Ok(
            json!({"error": {"code": "invalid_request", "message": "clear takes no count"}}),
        );
    }
    let proposed = if clear {
        None
    } else {
        let Some(count) = params
            .get("count")
            .and_then(Value::as_u64)
            .filter(|count| (1..=u64::from(MAX_WEB_SEARCH_ALLOWANCE)).contains(count))
        else {
            return Ok(
                json!({"error": {"code": "invalid_request", "message": format!("count must be an integer in 1..={MAX_WEB_SEARCH_ALLOWANCE}")}}),
            );
        };
        Some(count as u32)
    };
    let dry_run = match boolean_flag(params, "dry_run", true) {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let store = state.store();
    let result = if dry_run {
        store
            .web_search_allowance(provider)
            .map(LooseningWrite::Written)
    } else {
        store.change_web_search_allowance(provider, proposed, confirmed)
    };
    crate::loosening::answer(
        result,
        |previous| {
            web_search_change_result(
                state,
                principal_key,
                "set_web_search_allowance",
                dry_run,
                json!({"provider": provider, "previous": previous, "new": proposed}),
            )
        },
        |error| {
            crate::wire::store_failure(
                "web search allowance change",
                "web search allowance could not be read or changed",
                error,
            )
        },
    )
}

fn policy_json(policy: &PolicyRecord) -> Value {
    json!({
        "policy_id": policy.policy_id,
        "connection_id": policy.connection_id,
        "action_selector": policy.action_selector,
        "effect": policy.effect,
        "expires_at": policy.expires_at,
    })
}

#[cfg(test)]
#[path = "ceremony_tests.rs"]
mod tests;
