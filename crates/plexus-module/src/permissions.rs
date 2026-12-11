//! `permissions.list` and `permissions.revoke`, the `permissions/v1` provider
//! operations cingulate calls to show and revoke standing permissions.
//!
//! They arrive as `{method, params}` route requests, like `grants.would_ask`,
//! and are never facade tools. The rows and the revoke are in
//! `plexus_core::permissions`; this file admits the caller and checks the
//! request.
use super::*;
use plexus_core::permissions::{self as core_permissions, RevokeOutcome, RuleDateZone};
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
        core_permissions::LIST_METHOD | core_permissions::REVOKE_METHOD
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
    caller: &str,
    mode: Option<&CallMode>,
    scope: Option<&CallScope>,
    method: &str,
    request: &serde_json::Map<String, Value>,
    reader: DaemonScopeReader,
) -> Value {
    if !admitted(caller, mode, scope) {
        eprintln!(info wire: "{method} refused: caller {caller} is not the operator (mode {mode:?}, flow {})",
            scope.and_then(|scope| scope.flow_id.as_deref()).unwrap_or("none"));
        return tool_error(OPERATOR_REQUIRED, OPERATOR_REQUIRED_MESSAGE);
    }
    if let Some(field) = request
        .keys()
        .find(|field| !matches!(field.as_str(), "method" | "params"))
    {
        return invalid(field, "unknown_field");
    }
    let empty = serde_json::Map::new();
    let params = match request.get("params") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(params)) => params,
        Some(_) => return invalid("params", "object_required"),
    };
    let known: &[&str] = if method == core_permissions::LIST_METHOD {
        &["agent_id"]
    } else {
        &["id"]
    };
    if let Some(field) = params.keys().find(|field| !known.contains(&field.as_str())) {
        return invalid(field, "unknown_field");
    }
    let now = plexus_core::storage::now_ms();
    if method == core_permissions::LIST_METHOD {
        let agent_id = match string_param(params, "agent_id") {
            Ok(agent_id) => agent_id,
            Err(refusal) => return refusal,
        };
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        return list_reply(state, agent_id, now, RuleDateZone::Local, &fleet, reader).await;
    }
    let id = match string_param(params, "id") {
        Ok(Some(id)) => id,
        Ok(None) => return invalid("id", "string_required"),
        Err(refusal) => return refusal,
    };
    blocking_section(|| revoke(state, caller, id, now))
}

pub(super) async fn list_reply(
    state: &ModuleState,
    agent_id: Option<&str>,
    now: i64,
    zone: RuleDateZone,
    fleet: &impl catalog_consumer::Fleet,
    reader: DaemonScopeReader,
) -> Value {
    let rows = blocking_section(|| {
        let grants = state.runtime.engine.list_permissions(agent_id, now)?;
        let rules = core_permissions::list_rules(state.store(), agent_id, now, zone)?;
        Ok((grants, rules))
    });
    let (mut grants, rules) = match rows {
        Ok(rows) => rows,
        Err(core_permissions::ListError::LivenessUnavailable) => {
            return json!({"error": {
                "code": "federated_liveness_unavailable",
                "message": "federated pairing liveness could not be confirmed",
                "retryable": true,
            }})
        }
        Err(core_permissions::ListError::Store(error)) => {
            return crate::wire::store_failure(
                "permissions listed",
                "grants could not be read",
                &error,
            );
        }
    };
    let agents: Vec<_> = rules
        .iter()
        .filter_map(core_permissions::RuleRow::agent_id)
        .collect();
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
        row.to_wire(agent.map(String::as_str), peer.map(String::as_str))
    }));
    json!({"result": {"grants": grants}})
}

fn revoke(state: &ModuleState, caller: &str, id: &str, now: i64) -> Value {
    match core_permissions::revoke_with_plugin_changes(state.store(), caller, id, now, |changes, recovery| publish_changes(state, changes, recovery)) {
        Ok(RevokeOutcome::Revoked(grants)) => {
            eprintln!(info governance: "permissions.revoke by {caller}: row {id} revoked {} grant(s)", grants.len());
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::FederatedRevoked) => {
            plexus_core::diag!(info governance: "permissions.revoke by {caller}: federated row {id} revoked");
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::LabelRevoked) => {
            plexus_core::diag!(info governance: "permissions.revoke by {caller}: label grant row {id} revoked");
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::RuleRevoked) => {
            plexus_core::diag!(info governance: "permissions.revoke by {caller}: standing rule {id} revoked");
            json!({"result": {"outcome": "revoked"}})
        }
        Ok(RevokeOutcome::NotFound) => json!({"result": {"outcome": "not_found"}}),
        Err(error) => crate::wire::store_failure(
            "permissions revoked",
            "the grants could not be revoked; already revoked grants stay revoked, and a retry revokes the rest",
            &error,
        ),
    }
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
