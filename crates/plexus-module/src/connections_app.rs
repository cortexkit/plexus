//! Operator-app routes for connection facts, watch delivery and spending limits.

use super::*;
use plexus_core::{
    jcs::jcs_sha256,
    storage::github_bot_state::{BotStage, BotState},
    web_search::providers::provider_named,
};
use serde::Deserialize;
use std::collections::BTreeSet;

pub(super) const OVERVIEW: &str = "connections.overview";
pub(super) const EMAIL_SENDERS: &str = "connections.email_senders";
pub(super) const SIGN_IN_SCOPES: &str = "connections.sign_in_scopes";
pub(super) const WATCH: &str = "connections.watch";
pub(super) const LIMIT: &str = "search.set_monthly_limit";
pub(super) const GITHUB_COVERAGE: &str = "github.coverage";
pub(super) const GITHUB_BOT: &str = "github.bot";

mod watches;
pub(super) use watches::Watches;

pub(super) fn is_method(method: &str) -> bool {
    matches!(
        method,
        OVERVIEW | EMAIL_SENDERS | SIGN_IN_SCOPES | WATCH | LIMIT | GITHUB_COVERAGE | GITHUB_BOT
    )
}

pub(super) fn admitted(method: &str, binding: &RouteBinding) -> bool {
    binding.connections_app
        || (matches!(method, OVERVIEW | EMAIL_SENDERS | SIGN_IN_SCOPES | WATCH)
            && binding.phone_route)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    params: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OverviewParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailSendersParams {
    connection_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInScopesParams {
    provider: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchParams {
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitParams {
    provider: String,
    limit: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubCoverageParams {
    repositories: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubBotParams {
    agent_id: String,
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ErrorBody> {
    serde_json::from_value(value).map_err(|_| invalid_request())
}

fn invalid_request() -> ErrorBody {
    ErrorBody::new("invalid_request", "invalid connections app request")
}

pub(super) fn unadmitted() -> ErrorBody {
    ErrorBody::new(
        "caller_not_allowed",
        "this operation requires an Alfonso desktop app route",
    )
}

fn store_failure(error: &impl std::fmt::Display) -> ErrorBody {
    tracing::warn!(target: "storage", %error, "connections app store operation failed");
    ErrorBody::new(
        "store_failure",
        "connections app data could not be read or changed",
    )
    .with_detail(json!({"retryable":true}))
}

pub(super) fn execute(
    state: &ModuleState,
    principal: &Principal,
    value: Value,
) -> Result<Value, ErrorBody> {
    let envelope: Envelope = decode(value)?;
    match envelope.method.as_str() {
        OVERVIEW => {
            let _: OverviewParams = decode(envelope.params)?;
            let facts = state
                .store()
                .connections_overview(state.runtime.web_search.now_ms(), true)
                .map_err(|error| store_failure(&error))?;
            let mut reply = serde_json::to_value(&facts).map_err(|error| store_failure(&error))?;
            add_adapter_rows(state, &facts.added_local_servers, &mut reply, false);
            let left_out = subtract_left_out_tools(state, &mut reply);
            reply["digest"] = json!(digest(
                &reply,
                facts.server_tools_fingerprint.as_deref(),
                facts.stopped_rules_fingerprint.as_deref(),
                facts.shared_access_fingerprint.as_deref(),
                left_out
            )?);
            Ok(reply)
        }
        EMAIL_SENDERS => {
            let params: EmailSendersParams = decode(envelope.params)?;
            let connections = state
                .store()
                .email_connections("direct", params.connection_id.as_deref())
                .map_err(|error| store_failure(&error))?;
            if connections.is_empty() {
                return Ok(json!({"senders": []}));
            }
            let sign_ins = state
                .runtime
                .credential_source()
                .email_sign_ins()
                .map_err(|error| store_failure(&format_args!("{error:?}")))?;
            let senders: Vec<_> = connections.into_iter().map(|connection| {
                let sign_in = connection.sign_in(&sign_ins);
                let reason = sign_in.reason();
                let credential_id = sign_in.credential_id.as_deref().or(connection.credential_id.as_deref());
                let mut row = json!({"connection_id":connection.id,"service":connection.service,"available":reason.is_none()});
                for (field, entry) in [("credential_id", credential_id),
                    ("account_id", sign_in.account_id.as_deref()), ("address", sign_in.address.as_deref()), ("reason", reason)] {
                    if let Some(value) = entry { row[field] = json!(value); }
                }
                row
            }).collect();
            Ok(json!({"senders": senders}))
        }
        SIGN_IN_SCOPES => {
            if envelope
                .params
                .get("provider")
                .and_then(Value::as_str)
                .is_none()
            {
                return Err(
                    ErrorBody::new("invalid_request", "provider must be a string")
                        .with_detail(json!({"field":"provider"})),
                );
            }
            let SignInScopesParams { provider } = decode(envelope.params)?;
            let by_package = state
                .store()
                .catalog_plugin_sign_in_scopes(&provider)
                .map_err(|error| store_failure(&error))?;
            let scopes = by_package.values().flatten().collect::<BTreeSet<_>>();
            let packages = by_package
                .iter()
                .map(|(package, scopes)| json!({"package":package,"scopes":scopes}))
                .collect::<Vec<_>>();
            Ok(json!({"provider":provider,"scopes":scopes,"packages":packages}))
        }
        LIMIT => {
            let LimitParams { provider, limit } = decode(envelope.params)?;
            let limit = if limit.is_null() {
                None
            } else {
                Some(
                    limit
                        .as_u64()
                        .and_then(|limit| u32::try_from(limit).ok())
                        .filter(|limit| {
                            (1..=plexus_core::storage::web_search_store::MAX_WEB_SEARCH_ALLOWANCE)
                                .contains(limit)
                        })
                        .ok_or_else(invalid_request)?,
                )
            };
            if provider_named(&provider).is_none() {
                return Err(ErrorBody::new(
                    "unknown_provider",
                    "unknown web search provider",
                ));
            }
            let previous = state
                .store()
                .set_web_search_allowance_audited(
                    &provider,
                    limit,
                    &principal::principal_key(principal),
                )
                .map_err(|error| store_failure(&error))?;
            Ok(json!({"provider":provider,"previous":previous,"limit":limit}))
        }
        GITHUB_COVERAGE => {
            let GithubCoverageParams { repositories } = decode(envelope.params)?;
            if !(1..=github_repository_coverage::MAX_REPOSITORIES).contains(&repositories.len()) {
                return Err(invalid_request());
            }
            github_repository_coverage::for_app(&state.runtime, &repositories)
                .map_err(|error| store_failure(&error))
        }
        GITHUB_BOT => {
            let GithubBotParams { agent_id } = decode(envelope.params)?;
            let bot = state
                .store()
                .github_bot_state(&agent_id)
                .map_err(|error| store_failure(&error))?;
            Ok(github_bot(bot))
        }
        _ => Err(invalid_request()),
    }
}

/// The reply of `github.bot`. A member that doesn't apply is left out.
fn github_bot(bot: BotState) -> Value {
    let mut reply = json!({"state": bot.stage});
    if let Some(slug) = bot.slug {
        reply["slug"] = json!(slug);
    }
    match (bot.stage, bot.waiting) {
        // The list stands beside the state it explains.
        (BotStage::WaitingForApproval, Some(waiting)) => {
            reply["card_id"] = json!(waiting.card_id);
            reply["repositories"] = json!(waiting.repositories);
        }
        (BotStage::Ready, waiting) => {
            reply["repositories"] = json!(bot.usable);
            if let Some(waiting) = waiting {
                reply["waiting"] = json!(waiting);
            }
        }
        _ => {}
    }
    if !bot.refused.is_empty() {
        reply["refused"] = json!(bot.refused);
    }
    reply
}

/// Append a row for each server in the local MCP adapter's settings that no
/// connection uses yet, so the person can add it with one Add. The row shows
/// the program as the added local rows do, never its environment. With
/// `fresh`, the adapter's list is read again rather than reused. Blocks on
/// the adapter's route; any failure there only leaves rows out.
fn add_adapter_rows(state: &ModuleState, added: &BTreeSet<String>, reply: &mut Value, fresh: bool) {
    let servers = state
        .runtime
        .adapter_servers
        .not_added(&state.runtime.local_mcp, added, fresh);
    let Some(rows) = reply["connections"].as_array_mut() else {
        return;
    };
    rows.extend(servers.into_iter().map(|entry| {
        json!({
            "origin": "adapter", "state": "not_added", "kind": "local",
            "server": entry.server, "command": entry.command, "args": entry.args,
            "server_digest": entry.server_digest,
        })
    }));
}

/// The store counts every active tool as usable. Take off those that no Fonso
/// gets, for example because of their names. Returns why each is left out, by
/// connection and tool: the app reads the tool list again when the digest
/// moves, and that list says the reason.
fn subtract_left_out_tools(state: &ModuleState, reply: &mut Value) -> Option<Value> {
    let plugins = state.runtime.plugin_tools.current_for_apps(state.store());
    let left_out = plugins.left_out();
    let rows = reply["connections"].as_array_mut().into_iter().flatten();
    for row in rows {
        let tools = row["connection_id"]
            .as_str()
            .and_then(|id| left_out.get(id));
        let Some((tools, usable)) = tools.zip(row["tools"]["usable"].as_u64()) else {
            continue;
        };
        let counted = tools.values().filter(|tool| tool.active).count();
        row["tools"]["usable"] = json!(usable.saturating_sub(counted as u64));
    }
    let reasons = left_out.iter().map(|(connection, tools)| {
        let tools = tools
            .iter()
            .map(|(name, tool)| (name.clone(), json!(tool.reason.code())));
        (connection.clone(), Value::Object(tools.collect()))
    });
    (!left_out.is_empty()).then(|| Value::Object(reasons.collect()))
}

fn digest(
    reply: &Value,
    tools_fingerprint: Option<&str>,
    stopped_rules_fingerprint: Option<&str>,
    shared_access_fingerprint: Option<&str>,
    left_out: Option<Value>,
) -> Result<String, ErrorBody> {
    let mut structure = reply.clone();
    if let Some(fields) = structure.as_object_mut() {
        fields.remove("digest");
    }
    if let Some(rows) = structure["search"].as_array_mut() {
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            row.remove("used_this_month");
        }
    }
    if let Some(fingerprint) = tools_fingerprint {
        structure["server_tools_fingerprint"] = json!(fingerprint);
    }
    if let Some(fingerprint) = stopped_rules_fingerprint {
        structure["stopped_rules_fingerprint"] = json!(fingerprint);
    }
    if let Some(fingerprint) = shared_access_fingerprint {
        structure["shared_access_fingerprint"] = json!(fingerprint);
    }
    if let Some(left_out) = left_out {
        structure["server_tools_left_out"] = left_out;
    }
    jcs_sha256(&structure).map_err(|error| store_failure(&error))
}

pub(super) async fn reply(
    writer: &mpsc::Sender<Frame>,
    request: &Frame,
    result: Result<Value, ErrorBody>,
) -> Result<(), ModuleError> {
    match result {
        Ok(body) => write_frame_body(writer, request, FrameType::Response, &body).await,
        Err(error) => write_frame_body(writer, request, FrameType::Error, &error).await,
    }
}

async fn write_frame_body(
    writer: &mpsc::Sender<Frame>,
    request: &Frame,
    kind: FrameType,
    body: &impl serde::Serialize,
) -> Result<(), ModuleError> {
    write_frame_bytes(
        writer,
        request,
        kind,
        serde_json::to_vec(body).map_err(ModuleError::Json)?,
    )
    .await
}

async fn write_frame_bytes(
    writer: &mpsc::Sender<Frame>,
    request: &Frame,
    kind: FrameType,
    body: Vec<u8>,
) -> Result<(), ModuleError> {
    let frame = Frame::build_with_version(
        request.header.ver,
        kind,
        Flags::new(false, Priority::Interactive, false),
        request.header.channel,
        request.header.epoch,
        request.header.corr,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))?;
    send(writer, frame).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_ignores_search_counts_but_not_limits() {
        let structure = json!({"connections":[],"bots":[],"search":[{"monthly_limit":5}]});
        let mut reply = structure.clone();
        let expected = jcs_sha256(&structure).unwrap();
        reply["digest"] = json!(expected);
        reply["search"][0]["used_this_month"] = json!(2);
        assert_eq!(digest(&reply, None, None, None, None).unwrap(), expected);
        reply["search"][0]["used_this_month"] = json!(3);
        assert_eq!(digest(&reply, None, None, None, None).unwrap(), expected);
        reply["search"][0]["monthly_limit"] = json!(6);
        assert_ne!(digest(&reply, None, None, None, None).unwrap(), expected);
    }
}
