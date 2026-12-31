//! Facade tool admission, invoke dispatch and shared facade call context.

use super::*;

// Only Basal may carry flows so relaying cannot replace its module grants with
// a broader module's grants and widen the flow's authority.
// Basal must also be on the first-party list that route.bind admits
// (principal.rs) to reach Plexus at all.
//
// The rule also runs the other way: a flow carrier's call must carry a flow
// stamp. Basal holds broad module grants on behalf of flows. A call without the
// stamp would use them with no flow attached, outside the flow rules
// (`consent_unavailable` would not apply, so an ask_first action could file a
// consent card), and with no owning flow on the audit row.
pub(super) const ADMITTED_FLOW_CARRIERS: &[&str] = &[principal::BASAL_PRINCIPAL];

pub(super) struct FacadeReply {
    pub(super) body: Value,
    // The size guard can suggest the version 2 event envelope without adding
    // metadata to a success reply.
    pub(super) event_v1_has_v2: bool,
    pub(super) resumed_query: Option<String>,
    // Set when the person has to confirm the call first. The dispatcher then
    // runs it, and its reply replaces `body`.
    pub(super) loosening: Option<LooseningCall>,
}

/// Serve one facade tool call (a `{name, arguments}` request naming one of
/// the tools in `manifest`, as opposed to a `{method, params}` management
/// request) and return its reply body,
/// `{"result": ...}` or `{"error": ...}`, with any internal reply metadata.
/// The caller adds the MCP `CallToolResult` fields and sends the body, so every
/// early refusal below returns its body rather than sending its own frame.
pub(super) fn facade_tool_reply_with_budget(
    frame: &Frame,
    object: &serde_json::Map<String, Value>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
) -> Result<FacadeReply, ModuleError> {
    let mut event_v1_has_v2 = false;
    let mut resumed_query = None;
    let mut loosening = None;
    let reply = facade_tool_reply_inner(
        frame,
        object,
        state,
        route_bindings,
        budget,
        &mut event_v1_has_v2,
        &mut resumed_query,
        &mut loosening,
    )?;
    if federated::is_admission_refusal(&reply) {
        return Ok(FacadeReply {
            body: reply,
            event_v1_has_v2,
            resumed_query,
            loosening,
        });
    }
    let reply = if is_event_get_call(object) {
        with_event_get_retryable(reply)
    } else {
        reply
    };
    // Every module-level `bot_request` refusal runs before the facade claims a
    // receipt, so the same nonce stays safe to retry. The flag lives beside
    // the code, in the top-level `error` object.
    let reply = if is_bot_request_call(object) && reply.get("error").is_some() {
        with_bot_retry_flag(reply)
    } else {
        reply
    };
    let name = object.get("name").and_then(Value::as_str).unwrap_or("");
    let mut reply = reply;
    if reply
        .get("error")
        .is_some_and(|error| error.get("transmission").is_none())
        && is_bot_read_call(frame, object, route_bindings)?
    {
        // Bot-read dispatch failures carry their own transmission. A refusal
        // from shared facade admission happens before any GitHub request.
        reply["error"]["transmission"] = json!("not_sent");
    }
    if name == manifest::INVOKE_TOOL
        && route_bindings
            .binding(frame.header.channel, frame.header.epoch)?
            .is_some_and(|binding| binding.federated_caller.is_some())
    {
        reply = federated_invoke_reply(reply);
    }
    if let Some(error) = reply.get("error") {
        if tool_provider::is_metadata_op(name)
            || (object.contains_key("preset") && error["field"] == "preset")
        {
            log_tool_provider_refusal(frame, object, route_bindings, name, error)?;
        }
    }
    Ok(FacadeReply {
        body: reply,
        event_v1_has_v2,
        resumed_query,
        loosening,
    })
}

pub(super) fn federated_invoke_reply(mut reply: Value) -> Value {
    if let Some(error) = reply.get_mut("error").and_then(Value::as_object_mut) {
        // Invoke's top-level errors refuse the call before contacting the vendor;
        // dispatched outcomes use result.transmission. Preserve any transmission
        // an error producer already supplied rather than asserting a safe retry.
        error
            .entry("transmission")
            .or_insert_with(|| json!("not_sent"));
        if error.get("code").and_then(Value::as_str) == Some("access_pending") {
            error.insert("message".into(), json!("Waiting for the user to answer this request. Send the same call again to collect the answer."));
        }
    }
    reply
}

fn log_tool_provider_refusal(
    frame: &Frame,
    object: &serde_json::Map<String, Value>,
    route_bindings: &Arc<RouteBindings>,
    name: &str,
    error: &Value,
) -> Result<(), ModuleError> {
    fn keys(value: Option<&Value>) -> Vec<String> {
        value
            .and_then(Value::as_object)
            .map(|object| object.keys().map(|key| diagnostic_label(key)).collect())
            .unwrap_or_default()
    }
    let caller = route_bindings
        .binding(frame.header.channel, frame.header.epoch)?
        .map(|binding| principal::principal_key(&binding.principal))
        .unwrap_or_else(|| "unbound".to_owned());
    let arguments = object.get("arguments");
    let argument_keys = keys(arguments);
    let params_keys = keys(arguments.and_then(|arguments| arguments.get("params")));
    let preset = object
        .get("preset")
        .and_then(Value::as_str)
        .filter(|preset| subc_protocol::tool_call::validate_preset(preset).is_ok());
    // Catalog decoding errors may include malformed JSON values. Keep those
    // values out of the logs.
    let message = if error["detail"]["field"] == "arguments" {
        "malformed catalog arguments (values redacted)"
    } else {
        error["message"].as_str().unwrap_or("request refused")
    };
    let op = diagnostic_label(name);
    let caller = diagnostic_label(&caller);
    let code = error["code"].as_str().unwrap_or("unknown");
    let message = diagnostic_label(message);
    tracing::warn!(
        target: "wire",
        %op,
        %caller,
        code,
        error = %message,
        ?argument_keys,
        ?params_keys,
        preset,
        "tool call refused"
    );
    Ok(())
}

fn plugin_mode_refusal() -> Value {
    tool_error(
        "plugin_call_mode_unsupported",
        "use the plugin's tools in a local code program run by a Fonso",
    )
}

fn revoked_plugin_reply() -> Value {
    let mut reply = denial_response(&plexus_core::Denial::PluginToolUnavailable);
    reply["error"]["message"] =
        json!("the installed plugin version was revoked or is awaiting revocation status");
    reply
}

/// Name the service and the day in a refusal of a tool that the service itself
/// removed. Other reasons for the same refusal, and removals the store no
/// longer remembers, keep their message; no other member changes.
pub(crate) fn explain_removed_tool(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    mut refusal: Value,
) -> Value {
    use plexus_core::storage::catalog_plugins::OWNER;

    let store = state.store();
    let removal = store.tool_removal(
        OWNER,
        &tool.connection,
        &tool.action,
        plexus_core::storage::now_ms(),
        "localtime",
    );
    let Ok(Some(removal)) = removal else {
        return refusal;
    };
    let title = store.catalog_plugin_installs().ok().and_then(|installs| {
        let install = installs
            .into_iter()
            .find(|install| install.connection_id == tool.connection)?;
        install.capability_title
    });
    if let Some(message) = title
        .as_deref()
        .and_then(|title| tool_provider::removed_tool_message(title, &removal.day))
    {
        refusal["error"]["message"] = json!(message);
    }
    refusal
}

#[allow(clippy::too_many_arguments)]
fn facade_tool_reply_inner(
    frame: &Frame,
    object: &serde_json::Map<String, Value>,
    state: &Arc<ModuleState>,
    route_bindings: &Arc<RouteBindings>,
    budget: Arc<request_execution::RequestBudget>,
    event_v1_has_v2: &mut bool,
    resumed_query: &mut Option<String>,
    loosening: &mut Option<LooseningCall>,
) -> Result<Value, ModuleError> {
    let held_deadline = budget.deadline;
    let channel = frame.header.channel;
    let epoch = frame.header.epoch;
    let route = route_bindings.binding(channel, epoch)?;
    let federated_held_reply = route.as_ref().is_some_and(|binding| binding.held_reply_v1);
    let moved = if let Some(route) = route.as_ref().filter(|binding| {
        federated::is_callosum(Some(&binding.principal)) && federated::is_github_frame(object)
    }) {
        let Some(claim) = federated::github_claim(object, route.federated_caller.as_ref()) else {
            return Ok(federated::caller_not_allowed());
        };
        let Some(moved) = claim.admit(state.runtime.agent_registry.as_ref()) else {
            return Ok(federated::caller_not_allowed());
        };
        Some(moved)
    } else {
        None
    };
    let bulk_read = object.get("method").and_then(Value::as_str)
        == Some(plexus_core::github::reads::bot::BULK_METHOD);
    if bulk_read {
        if let Some(field) = object
            .keys()
            .find(|key| !matches!(key.as_str(), "method" | "params"))
        {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "field": plexus_core::text::refusal_echo(field),
                "message": "github.read.bulk requires only method and params",
            }}));
        }
    }
    let name = match object.get("name").and_then(Value::as_str) {
        _ if bulk_read => manifest::GITHUB_READ_TOOL,
        Some(name) => name,
        None => {
            return Ok(tool_error(
                "invalid_request",
                "tool request requires a string name",
            ));
        }
    };
    let log_name = diagnostic_label(name);
    let arguments = match object
        .get(if bulk_read { "params" } else { "arguments" })
        .and_then(Value::as_object)
    {
        Some(arguments) => arguments,
        None => {
            return Ok(tool_error(
                "invalid_request",
                "tool request requires an arguments object",
            ));
        }
    };
    // Retired identity tokens are undeclared on every tool, even if their
    // value is null or contains secrets. Refuse the field before any handler
    // can read credentials, send a request or silently discard it.
    if let Some(field) = retired_identity_field(arguments) {
        return Ok(retired_identity_refusal(field));
    }
    // Broca, the model runner, copies the preset name from the session's plan
    // onto the catalog fetch and each later tool call. Accept the presets Plexus
    // lists for discovery. The preset can select catalog definitions, but each
    // call is still authorized on its own, so the preset grants nothing.
    if let Some(preset) = object.get("preset") {
        if !preset.as_str().is_some_and(tool_provider::serves_preset) {
            return Ok(json!({"error":{"code":"invalid_request", "field":"preset",
                "preset":preset, "message":"unknown or malformed plexus preset"}}));
        }
        if name == cortexkit_role_tool_provider::ops::TOOL_CATALOG
            && arguments
                .get("preset")
                .is_some_and(|argument| argument != preset)
        {
            return Ok(json!({"error":{"code":"invalid_request", "field":"preset",
                "message":"top-level preset must equal arguments.preset"}}));
        }
    }
    // `call_key` is the consumer's name for this call, a sibling of `name` and
    // `arguments`. Its shape is checked here, before any handler runs, so a
    // malformed key is refused rather than silently dropped the way unknown
    // top-level members are. Absent and `null` both mean no key, as they do
    // when the protocol's `ToolCallRequest` decodes the same body.
    //
    // A valid key is stored on the approval request if the call is held for
    // approval, so its carrier or its scope's owner can withdraw it with
    // `tool.withdraw`. A call that runs in its own request keeps nothing.
    if let Some(refusal) = call_key_refusal(object.get(CALL_KEY_FIELD)) {
        tracing::info!(
            target: "wire",
            channel,
            tool = %log_name,
            error = %refusal,
            "tool call refused: malformed call_key"
        );
        return Ok(json!({"error": {
            "code": "invalid_request",
            "message": refusal,
            "field": CALL_KEY_FIELD,
        }}));
    }
    // `origin` names the call from which a relayed call came. It is checked
    // here, beside `call_key`, so a malformed one is refused before any
    // handler runs. A valid one is recorded for attribution on the call's
    // audit rows and on any approval request it raises; nothing keys,
    // authorizes or withdraws on it. Its value is never logged or echoed: the
    // log line and the refusal name only the faulty field.
    let relay_origin = match relay_origin_of(object) {
        Ok(relay_origin) => relay_origin,
        Err(refusal) => {
            tracing::info!(
                target: "wire",
                field = %refusal.field,
                channel,
                tool = %log_name,
                "tool call refused: malformed relay origin field"
            );
            return Ok(json!({"error": {
                "code": "invalid_request",
                "message": refusal.message,
                "field": refusal.field,
            }}));
        }
    };
    let search_pin = tool_provider::search_pin(
        name,
        object
            .get(subc_protocol::tool_call::SCHEMA_PIN_FIELD)
            .and_then(Value::as_str),
    );
    if let tool_provider::SearchPin::OtherMajor { held, current } = &search_pin {
        return Ok(json!({"error":
            cortexkit_role_tool_provider::errors::tool_major_changed(name, held, current)}));
    }
    let plugins = state.runtime.plugin_tools.current_for_store(state.store());
    if plugins.revoked_tool(name) {
        return Ok(revoked_plugin_reply());
    }
    // A call can wait minutes for a person's answer or the service. It keeps
    // its own tool until the end, and not everything that was installed then.
    let plugin_tool = plugins.tool(name).cloned();
    let plugin_tool = plugin_tool.as_deref();
    if plugin_tool.is_none()
        && !matches!(
            name,
            manifest::CONNECTIONS_TOOL
                | manifest::CATALOG_TOOL
                | manifest::INVOKE_TOOL
                | manifest::GITHUB_TOOL
                | manifest::GITHUB_READ_TOOL
                | manifest::GITHUB_WATCH_TOOL
                | manifest::GITHUB_REACT_TOOL
                | manifest::EVENTS_GET_TOOL
                | manifest::REQUESTS_TOOL
                | manifest::EVENTS_TOOL
                | manifest::WEB_SEARCH_TOOL
                | manifest::CODE_SEARCH_TOOL
                | manifest::WITHDRAW_TOOL
                | cortexkit_role_tool_provider::ops::TOOL_CATALOG
                | cortexkit_role_tool_provider::ops::ROLE_DESCRIBE
                | cortexkit_role_tool_provider::ops::TOOL_VIEWS
        )
        && !(late_calls::is_op(name) && state.runtime.late_calls.holds())
    {
        if plugins.retired(name) {
            return Ok(denial_response(&plexus_core::Denial::PluginToolUnavailable));
        }
        // Logged for the same reason as the bind gates: a tool call refused
        // before any handler runs leaves no trace otherwise, so an operator
        // cannot tell a REFUSED call from one that never arrived -- and those
        // have different owners.
        tracing::info!(
            target: "wire",
            tool = %log_name,
            channel,
            "tool call refused: unknown facade tool"
        );
        return Ok(tool_error("unknown_method", "unknown plexus facade tool"));
    }

    let binding = if moved.is_some() {
        // Use the same bind stamp that supplied the claim, not another
        // lookup that may see the route close while Entorhinal is answering.
        route.clone()
    } else {
        route_bindings.binding(channel, epoch)?
    };
    let Some(RouteBinding {
        principal,
        scope: route_scope,
        mode,
        run_id,
        on_behalf_of_agent,
        budget_attribution,
        federated_caller,
        ..
    }) = binding
    else {
        // THE CHANNEL AND EPOCH ARE PRINTED because this refusal can follow a
        // SUCCESSFUL bind: the binding is keyed on (channel, epoch), so a tool
        // frame carrying a different pair finds nothing even though the consumer
        // bound correctly moments earlier. Without both numbers the log cannot
        // distinguish that from a client that never bound at all, and the two
        // have different fixes.
        tracing::info!(
            target: "wire",
            channel,
            epoch,
            tool = %log_name,
            "tool call refused: no binding for its channel and epoch; a bind on a DIFFERENT channel/epoch does not cover this call"
        );
        return Ok(tool_error(
            "route_not_bound",
            "plexus tools require an accepted route.bind",
        ));
    };
    let principal_key = moved.as_ref().map_or_else(
        || principal::principal_key(&principal),
        |moved| moved.principal(),
    );
    if bulk_read && principal_key != plexus_core::github::AFT_PRINCIPAL {
        return Ok(json!({"error": {
            "code": "caller_not_allowed",
            "message": "github.read.bulk is reserved for AFT",
            "transmission": "not_sent",
        }}));
    }
    if name == manifest::GITHUB_WATCH_TOOL {
        return Ok(github_watch_reply(
            state,
            arguments,
            &principal_key,
            route_scope.as_ref(),
            &mode,
        ));
    }
    let op = arguments.get("op").and_then(Value::as_str);
    if let (manifest::INVOKE_TOOL, Some("call"), Some(connection)) = (
        name,
        op,
        arguments.get("connection").and_then(Value::as_str),
    ) {
        let is_plugin = if plugins.has_connection(connection)
            || plugins.revoked_connection(connection)
            || state.store().catalog_plugin_awaiting_recovery(connection)
        {
            true
        } else {
            // An install can commit before the refresh callback publishes its
            // snapshot. Generic invoke must not bypass named plugin tools.
            match state.store().catalog_plugin_installs() {
                Ok(installs) => installs
                    .iter()
                    .any(|install| install.connection_id == connection),
                Err(_) => return Ok(denial_response(&plexus_core::Denial::StoreFailure)),
            }
        };
        if is_plugin {
            return Ok(plugin_mode_refusal());
        }
    }
    let federated_route = federated::is_callosum(Some(&principal));
    // Run claims carry attribution only. Reuse the local codemode refusal
    // for bot writes even if the remote carrier requested another mode.
    let admission_mode = if moved.as_ref().is_some_and(|moved| moved.is_run())
        && matches!(name, manifest::GITHUB_TOOL | manifest::GITHUB_REACT_TOOL)
    {
        &CallMode::Codemode
    } else {
        &mode
    };
    let mode_refusal = tool_provider::mode_refusal(name, admission_mode, plugin_tool);
    let local_code_program = mode == CallMode::Codemode
        && !federated_route
        && federated_caller.is_none()
        && run_id.as_deref().is_some_and(|id| !id.is_empty())
        && route_scope
            .as_ref()
            .and_then(CallScope::plugin_run_agent)
            .is_some();
    // A flow carried by Automations may call a plugin's read tools as the
    // Fonso stamped on it. The checks particular to that call run below, once
    // the flow carrier is admitted.
    let flow_plugin_call = plugin_tool.is_some()
        && mode == CallMode::Flow
        && !federated_route
        && federated_caller.is_none()
        && moved.is_none()
        && principal_key == principal::BASAL_PRINCIPAL
        && route_scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some());
    if plugin_tool.is_some() && !flow_plugin_call && (mode_refusal.is_some() || !local_code_program)
    {
        return Ok(plugin_mode_refusal());
    }
    if let Some(refusal) = mode_refusal.filter(|_| !flow_plugin_call) {
        return Ok(json!({"error": refusal}));
    }
    if name == manifest::GITHUB_TOOL {
        let operation = arguments.get("op").and_then(Value::as_str);
        if !matches!(
            operation,
            Some("bot_request" | "bindings.read" | "bindings.read_for_agent")
        ) {
            return Ok(json!({"error": {
                "code": "invalid_operation",
                "op": operation,
                "message": "unsupported github operation"
            }}));
        }
    }
    if !federated_route
        && (mode == CallMode::Flow
            || route_scope
                .as_ref()
                .is_some_and(|scope| scope.flow_id.is_some()))
        && !ADMITTED_FLOW_CARRIERS.contains(&principal_key.as_str())
    {
        tracing::info!(
            target: "wire",
            carrier = %principal_key,
            tool = %log_name,
            "tool call refused: flow carrier is not admitted"
        );
        return Ok(json!({"error": {
            "code": "flow_carrier_not_admitted",
            "message": format!("flow carrier {principal_key} is not admitted"),
            "carrier": principal_key,
            "transmission": "not_sent",
        }}));
    }
    // role.describe and tool.catalog only describe plexus's tools and carry no
    // authority. Basal reads them on an unscoped route when it installs a flow.
    // Its stamped code-program calls can also use named plugin tools and the
    // two search tools without a flow scope. A search with a flow scope keeps
    // its existing flow behavior, regardless of the advertised call mode.
    let code_program_call = local_code_program
        && (plugin_tool.is_some()
            || (principal_key == principal::BASAL_PRINCIPAL
                && matches!(name, manifest::WEB_SEARCH_TOOL | manifest::CODE_SEARCH_TOOL)));
    // What the carrier of a held call asks about it belongs to no flow.
    let custody_call = state.runtime.late_calls.holds()
        && (late_calls::is_op(name) || (name == manifest::WITHDRAW_TOOL && local_code_program));
    if !federated_route
        && !tool_provider::is_metadata_op(name)
        && !code_program_call
        && !custody_call
        && (mode == CallMode::Flow || ADMITTED_FLOW_CARRIERS.contains(&principal_key.as_str()))
        && !route_scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some())
    {
        tracing::info!(
            target: "wire",
            carrier = %principal_key,
            tool = %log_name,
            "tool call refused: flow carrier sent no flow scope"
        );
        return Ok(json!({"error": {
            "code": "flow_scope_required",
            "message": format!("{principal_key} carries only flow calls; this route carries no flow scope"),
            "carrier": principal_key,
            "transmission": "not_sent",
        }}));
    }
    if let (true, Some(tool), Some(scope)) = (flow_plugin_call, plugin_tool, route_scope.as_ref()) {
        if let Err(refusal) = flow_plugin::admit(state, tool, scope) {
            return Ok(refusal);
        }
    }
    if tool_provider::is_metadata_op(name) {
        // Metadata needs only the existing route admission, not connector
        // authority. Composition is opaque, so secret-shaped keys inside it
        // must not pass through the connector-argument filter.
        // Automations reads the catalog on its program's own route and admits
        // only the plugin tools listed there, so that read lists the plugins
        // the run's Fonso may use now. Listing grants nothing: each call
        // still passes both grant checks at dispatch.
        let code_program_agent = route_scope
            .as_ref()
            .and_then(CallScope::plugin_run_agent)
            .filter(|_| local_code_program && principal_key == principal::BASAL_PRINCIPAL);
        // Automations' flows read the `flow` preset: a flow that names its
        // Fonso on that Fonso's route, and Automations itself on its unscoped
        // route when it checks a flow version's ops at install.
        let automations = principal_key == principal::BASAL_PRINCIPAL
            && !federated_route
            && federated_caller.is_none();
        let flow_agent = route_scope
            .as_ref()
            .and_then(CallScope::plugin_flow_agent)
            .filter(|_| automations);
        let flow_install = automations && route_scope.is_none();
        let binding = route_bindings.binding(frame.header.channel, frame.header.epoch)?;
        let mail_offer = name == cortexkit_role_tool_provider::ops::TOOL_CATALOG
            && crate::mail::offer(state.runtime.mail.as_deref(), binding.as_ref());
        let answer = if mail_offer {
            let agent = route_scope
                .as_ref()
                .and_then(|scope| scope.agent_id.as_deref());
            let granted = |connection: &str| {
                agent.is_some_and(|id| state.runtime.engine.plugin_granted_now(connection, id))
            };
            tool_provider::assigned_mail_catalog_reply(
                arguments,
                &plugins,
                state.store(),
                agent,
                local_code_program.then_some(&granted as &dyn Fn(&str) -> bool),
            )
        } else if name == cortexkit_role_tool_provider::ops::TOOL_CATALOG
            && principal::is_tool_display_reader(&principal)
        {
            tool_provider::display_catalog_reply(arguments, &plugins)
        } else if let (cortexkit_role_tool_provider::ops::TOOL_CATALOG, Some(agent)) =
            (name, code_program_agent)
        {
            let engine = &state.runtime.engine;
            tool_provider::code_program_catalog_reply(
                arguments,
                &plugins,
                state.store(),
                agent,
                &|connection| engine.plugin_granted_now(connection, agent),
            )
        } else if let (cortexkit_role_tool_provider::ops::TOOL_CATALOG, Some(agent)) =
            (name, flow_agent)
        {
            let engine = &state.runtime.engine;
            tool_provider::flow_catalog_reply(
                arguments,
                &plugins,
                state.store(),
                Some((agent, &|connection| {
                    engine.plugin_granted_now(connection, agent)
                })),
            )
        } else if name == cortexkit_role_tool_provider::ops::TOOL_CATALOG && flow_install {
            tool_provider::flow_catalog_reply(arguments, &plugins, state.store(), None)
        } else {
            let fonso = on_behalf_of_agent.as_deref().or_else(|| {
                route_scope
                    .as_ref()
                    .filter(|scope| scope.owner_authorized)
                    .and_then(|scope| scope.agent_id.as_deref())
            });
            tool_provider::reply_for_snapshot(name, arguments, &plugins, fonso, Some(state.store()))
        };
        return Ok(answer.unwrap_or_else(|error| json!({"error": error})));
    }
    drop(plugins);
    if name == manifest::GITHUB_READ_TOOL
        && !bulk_read
        && arguments.get("action").and_then(Value::as_str)
            == Some(github_repository_coverage::ACTION)
    {
        return Ok(github_repository_coverage::reply(
            state,
            &principal_key,
            arguments,
            route_scope.as_ref(),
        ));
    }
    let audience = if federated_route {
        None
    } else {
        match state
            .runtime
            .flow_audiences
            .for_route(&principal_key, route_scope.as_ref())
        {
            Ok(audience) => audience,
            Err(refusal) => return Ok(refusal),
        }
    };
    if let Some(audience) = &audience {
        if let Err(refusal) = flow_audience::check_call(state, audience, name, arguments) {
            return Ok(refusal);
        }
    }
    use plexus_core::github::vocabulary;
    let read_digest = if name == manifest::GITHUB_READ_TOOL {
        let digest = match vocabulary::parse(arguments.get("action_digest")) {
            Ok(digest) => digest,
            Err(_) => return Ok(vocabulary::invalid_request()),
        };
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !bulk_read && action == "github.bindings.list" {
            if digest.is_some() {
                return Ok(vocabulary::refusal());
            }
            if let Some(moved) = &moved {
                return Ok(github_bindings_list::reply_for_moved(
                    state, moved, arguments,
                ));
            }
            return Ok(github_bindings_list::reply(
                state,
                &principal_key,
                arguments,
                route_scope.as_ref(),
                audience.as_ref(),
            ));
        }
        // Refuse by action name before inspecting repository/args, secrets, or
        // connection authority. The read-only surface cannot carry a bot write.
        let actions = if bulk_read {
            plexus_core::github::reads::bot::BULK_ACTIONS
        } else {
            plexus_core::github::reads::ACTIONS
        };
        if !actions.contains(&action) {
            if digest.is_some() {
                return Ok(vocabulary::refusal());
            }
            return Ok(json!({"error": {
                "code": "read_action_unsupported",
                "action": plexus_core::text::refusal_echo(action),
                "message": format!("GitHub read action {:?} is not supported", plexus_core::text::refusal_echo(action)),
            }}));
        }
        if arguments.keys().any(|key| {
            !matches!(
                key.as_str(),
                "action" | "action_digest" | "repository" | "args"
            )
        }) || !arguments.get("args").is_some_and(Value::is_object)
            || !arguments.get("repository").is_some_and(|repository| {
                repository.is_string()
                    || repository
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
            })
        {
            if action == "github.actions.run.superseded" {
                return Ok(tool_error(
                    "run_arguments_invalid",
                    "run.superseded requires repository and args containing only a positive run_id",
                ));
            }
            return Ok(tool_error("invalid_request", "github_read requires only action, repository (string or string array), and args (object)"));
        }
        digest
    } else {
        None
    };
    // github_react's arguments are checked here, after the same mode, flow
    // and audience checks as every tool. They are turned into the same
    // `request` object a `github` tool `bot_request` reaction would carry
    // (action, repository, target number and reaction), and dispatch below
    // sends it through the bot_request path, so both tools share one
    // implementation.
    let reaction_request = if name == manifest::GITHUB_REACT_TOOL {
        match github_react::reaction_request(arguments) {
            Ok(built) => Some(built),
            Err(refusal) => return Ok(refusal),
        }
    } else {
        None
    };
    if name == manifest::EVENTS_GET_TOOL
        || (name == manifest::EVENTS_TOOL
            && arguments.get("op").and_then(Value::as_str) == Some("get"))
    {
        let invalid_key = arguments.keys().any(|key| {
            !matches!(key.as_str(), "event_key" | "event_name" | "version")
                && !(name == manifest::EVENTS_TOOL && key == "op")
        });
        if invalid_key {
            return Ok(tool_error(
                "invalid_request",
                "event reads accept only event_key, event_name and version",
            ));
        }
    }
    if name == manifest::EVENTS_TOOL
        && route_scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some())
        && op != Some("get")
    {
        return Ok(tool_error(
            "events_op_not_for_flows",
            "events operations other than get are not admitted on flow routes",
        ));
    }
    if name == manifest::REQUESTS_TOOL
        && matches!(
            arguments.get("op").and_then(Value::as_str),
            Some("approve" | "deny")
        )
        && route_scope
            .as_ref()
            .is_some_and(|scope| scope.flow_id.is_some())
    {
        return Ok(tool_error(
            "flow_cannot_decide_approvals",
            "flows cannot approve or deny held calls",
        ));
    }
    if name == manifest::CONNECTIONS_TOOL
        && arguments.get("op").and_then(Value::as_str) == Some("connect")
        && arguments.contains_key("handle")
    {
        return Ok(tool_error(
            "handle_bindings_removed",
            "use credential_id during issue_ticket enrollment, then connect with ticket_id",
        ));
    }
    // The agent binding read has a closed field list checked below. Name any
    // unexpected field as invalid_request before screening its value for secrets.
    let bot_digest = name == manifest::GITHUB_TOOL && op == Some("bot_request");
    // `bot_request` accepts exactly its six top-level members. Refuse any other
    // member by name before secret screening, claim, receipt, binding
    // resolution or GitHub contact, so a misspelled safety check cannot be
    // silently dropped.
    if bot_digest {
        if let Some(field) = arguments.keys().find(|key| {
            !matches!(
                key.as_str(),
                "op" | "request" | "request_nonce" | "expect" | "run_scope" | "action_digest"
            )
        }) {
            return Ok(json!({"error": {
                "code": "invalid_request",
                "field": plexus_core::text::refusal_echo(field),
                "reason": "unknown_field",
                "transmission": "not_sent",
            }}));
        }
    }
    if !(name == manifest::GITHUB_TOOL && op == Some("bindings.read_for_agent"))
        && if bot_digest && arguments.contains_key("action_digest") {
            // The digest field is validated independently and never echoed or
            // sent as a vendor argument, including when its value is malformed.
            arguments.iter().any(|(key, value)| {
                key != "action_digest"
                    && plexus_core::secret_input::contains_secret_entry(key, value)
            })
        } else {
            map_contains_secret_input(arguments)
        }
    {
        return Ok(tool_error(
            "secret_input_rejected",
            "credential material may only enter through the binding-ticket ceremony",
        ));
    }
    let effect_op = if name == manifest::GITHUB_READ_TOOL {
        arguments.get("action").and_then(Value::as_str)
    } else {
        op
    };
    let bot_read_effect = name == manifest::GITHUB_READ_TOOL
        && (bulk_read
            || (moved.is_some() && effect_op != Some("github.bindings.list"))
            || effect_op.is_some_and(|action| {
                BotReadForm::of(
                    action,
                    &principal_key,
                    arguments.get("args").unwrap_or(&Value::Null),
                )
                .is_some()
            }));
    let bot_write = bot_digest || reaction_request.is_some();
    if bot_write || bot_read_effect {
        let refusal = blocking_section(|| {
            if let Some(claim) = &moved {
                // The caller already proved that this Fonso lives on a paired
                // computer. Only the bot's own frozen or released state here
                // can still refuse.
                return bot_cut_refusal(state, claim.agent_id());
            }
            if bot_read_effect {
                plexus_core::scope::bot_read_identity(
                    route_scope.as_ref(),
                    on_behalf_of_agent.as_deref(),
                )
                .and_then(|identity| bot_residence_refusal(state, identity.agent()))
            } else {
                route_scope
                    .as_ref()
                    .and_then(CallScope::acting_agent)
                    .and_then(|agent| bot_residence_refusal(state, agent))
            }
        });
        if let Some(mut refusal) = refusal {
            if bot_write {
                refusal["error"]["retry_same_nonce"] = json!(true);
            }
            return Ok(refusal);
        }
    }
    let call = FacadeArguments {
        state,
        arguments,
        principal_key: &principal_key,
        op,
    };
    let mut search_start = if crate::tool_display::has_search_view(name)
        && !(name == manifest::WEB_SEARCH_TOOL && arguments.contains_key("resume_id"))
    {
        crate::tool_display::spawn_start(object, &principal, state)
    } else {
        None
    };
    let response = match (name, op) {
        (manifest::GITHUB_TOOL, Some("bindings.read_for_agent")) => {
            let agent_id = arguments.get("agent_id").and_then(Value::as_str);
            let invalid_field = arguments
                .keys()
                .find(|key| !matches!(key.as_str(), "op" | "agent_id"))
                .map(String::as_str)
                .or_else(|| agent_id.is_none().then_some("agent_id"));
            let mut response = if let Some(field) = invalid_field {
                json!({"error":{"code":"invalid_request","field":plexus_core::text::refusal_echo(field)}})
            } else {
                match plexus_core::github::control::bindings_read_for_agent(
                    state.store(),
                    &principal_key,
                    agent_id.expect("agent_id validated"),
                ) {
                    Ok(result) => json!({"result":result}),
                    Err(denial) => denial_response(&denial),
                }
            };
            if let Err(error) = state.store().audit_github_control(
                &principal_key,
                agent_id,
                None,
                "github.bindings.read_for_agent",
                &fresh_request_id(),
                response.pointer("/error/code").and_then(Value::as_str),
            ) {
                warn_audit_failed(&mut response, "github.bindings.read_for_agent", &error);
            }
            response
        }
        (manifest::GITHUB_TOOL, Some("bindings.read")) => {
            let mut response = match arguments.get("connection_id").and_then(Value::as_str) {
                Some(id) => match plexus_core::github::control::bindings_read(
                    state.store(),
                    &principal_key,
                    id,
                ) {
                    Ok(result) => json!({"result":result}),
                    Err(denial) => denial_response(&denial),
                },
                None => json!({"error":{"code":"invalid_request"}}),
            };
            if let Err(error) = state.store().audit_github_control(
                &principal_key,
                None,
                None,
                "github.bindings.read",
                &fresh_request_id(),
                response.pointer("/error/code").and_then(Value::as_str),
            ) {
                warn_audit_failed(&mut response, "github.bindings.read", &error);
            }
            response
        }
        (manifest::GITHUB_READ_TOOL, _) => {
            let action = arguments
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let repository = arguments.get("repository").cloned().unwrap_or(Value::Null);
            let args = arguments.get("args").cloned().unwrap_or_else(|| json!({}));
            if let Some(moved) = &moved {
                let args = if bulk_read {
                    args
                } else {
                    let range = BotReadForm::of(action, &principal_key, &args)
                        == Some(BotReadForm::JobLogRange);
                    github_read_tool::bounded_args(action, args, range).0
                };
                return Ok(blocking_section(|| {
                    moved.with_legacy_dispatch(
                        || match plexus_core::github::reads::bot::read_moved(
                            &state.runtime.engine,
                            moved,
                            action,
                            &repository,
                            &args,
                            route_scope.as_ref(),
                            bulk_read,
                            read_digest,
                        ) {
                            Err(
                                plexus_core::github::reads::bot::BotReadError::RepositoryNotVisible,
                            ) => federated::caller_not_allowed(),
                            result => bot_read_reply(result),
                        },
                    )
                }));
            }
            if bulk_read {
                return Ok(blocking_section(|| {
                    bot_read_reply(plexus_core::github::reads::bot::read_bulk(
                        &state.runtime.engine,
                        &principal_key,
                        action,
                        &repository,
                        &args,
                        route_scope.as_ref(),
                        on_behalf_of_agent.as_deref(),
                        read_digest,
                    ))
                }));
            }
            let bot_read = BotReadForm::of(action, &principal_key, &args);
            let (args, applied_max_bytes) = github_read_tool::bounded_args(
                action,
                args,
                bot_read == Some(BotReadForm::JobLogRange),
            );
            if let Some(bot_read) = bot_read {
                return Ok(blocking_section(|| {
                    let engine = &state.runtime.engine;
                    let scope = route_scope.as_ref();
                    let on_behalf_of = on_behalf_of_agent.as_deref();
                    bot_read_reply(match bot_read {
                        BotReadForm::Repository => plexus_core::github::reads::bot::read(
                            engine,
                            &principal_key,
                            action,
                            &repository,
                            &args,
                            scope,
                            on_behalf_of,
                            read_digest,
                        ),
                        BotReadForm::JobLogRange => plexus_core::github::reads::bot::job_log(
                            engine,
                            &principal_key,
                            &repository,
                            &args,
                            scope,
                            on_behalf_of,
                            read_digest,
                        ),
                    })
                }));
            }
            if read_digest.is_some() && vocabulary::check(action, read_digest, []).is_err() {
                return Ok(vocabulary::refusal());
            }
            blocking_section(|| {
                let mut list_size = github_read_tool::ListReplySize::new();
                let result = plexus_core::github::reads::read_with_bot_residence(
                    &state.runtime.engine,
                    &principal_key,
                    action,
                    &repository,
                    &args,
                    route_scope.as_ref(),
                    mode == CallMode::Codemode,
                    &|agent| bot_residence_refusal(state, agent),
                    &mut |page| list_size.add(page),
                );
                match result {
                    Ok(mut result) => {
                        if let Some(max_bytes) = applied_max_bytes {
                            result["max_bytes"] = json!(max_bytes);
                        }
                        json!({"result": result})
                    }
                    Err(plexus_core::github::reads::ReadError::UnsupportedAction) => {
                        json!({"error":{"code":"read_action_unsupported"}})
                    }
                    Err(plexus_core::github::reads::ReadError::Denied(denial)) => {
                        denial_response(&denial)
                    }
                    Err(plexus_core::github::reads::ReadError::Residence(refusal)) => refusal,
                    Err(plexus_core::github::reads::ReadError::Dispatch(outcome)) => {
                        github_read_failure(outcome)
                    }
                    Err(plexus_core::github::reads::ReadError::InvalidResponse) => {
                        json!({"error":{"code":"read_response_invalid"}})
                    }
                    Err(plexus_core::github::reads::ReadError::PageBound) => {
                        json!({"error":{"code":"pre_dispatch_read_incomplete","reason":"page_bound"}})
                    }
                    Err(plexus_core::github::reads::ReadError::ListTooLarge) => {
                        github_read_tool::refuse_too_large(action, list_size.bytes(), "sent")
                    }
                    Err(plexus_core::github::reads::ReadError::LeaseExpired) => {
                        json!({"error":{"code":"pre_dispatch_read_incomplete","reason":"lease_expired"}})
                    }
                    Err(plexus_core::github::reads::ReadError::Refused(
                        "repository_not_visible",
                    )) => {
                        json!({"error":{"code":"repository_not_visible","message":"repository_not_visible","transmission":"not_sent"}})
                    }
                    Err(plexus_core::github::reads::ReadError::Refused(code)) => {
                        tool_error(code, code)
                    }
                    Err(plexus_core::github::reads::ReadError::QuotaExhausted {
                        retry_after_ms,
                    }) => {
                        json!({"error":{"code":"github_actions_quota_exhausted","message":"CI read interrupted before the next GitHub request; earlier requests may already have been sent","transmission":"not_sent","detail":{"retry_after_ms":retry_after_ms}}})
                    }
                    Err(plexus_core::github::reads::ReadError::BudgetExhausted {
                        retry_after_ms,
                    }) => bot_read_reply(Err(
                        plexus_core::github::reads::bot::BotReadError::BudgetExhausted {
                            retry_after_ms,
                        },
                    )),
                }
            })
        }
        (manifest::GITHUB_TOOL, Some("bot_request")) | (manifest::GITHUB_REACT_TOOL, _) => {
            let (request, nonce) = match &reaction_request {
                Some(built) => (built.request.clone(), built.request_nonce.as_str()),
                None => (
                    arguments.get("request").cloned().unwrap_or(Value::Null),
                    arguments
                        .get("request_nonce")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                ),
            };
            let request_id = fresh_request_id();
            let owner = request_id.clone();
            let now = plexus_core::now_ms();
            let expect = arguments
                .get("expect")
                .filter(|_| reaction_request.is_none());
            let run_scope = arguments
                .get("run_scope")
                .filter(|_| reaction_request.is_none());
            let action_digest = arguments.get("action_digest").filter(|_| bot_digest);
            blocking_section(|| {
                if let Some(moved) = &moved {
                    let Some(scope) = route_scope.as_ref() else {
                        return federated::caller_not_allowed();
                    };
                    return moved.with_legacy_dispatch(|| {
                        plexus_core::github::facade::bot_request_moved(
                            state.store(),
                            &state.runtime.engine,
                            moved,
                            scope,
                            &request,
                            nonce,
                            expect,
                            run_scope,
                            action_digest,
                            &request_id,
                            &owner,
                            now,
                        )
                        .unwrap_or_else(federated::caller_not_allowed)
                    });
                }
                plexus_core::github::facade::bot_request_scoped_with_preconditions(
                    state.store(),
                    &state.runtime.engine,
                    &principal_key,
                    route_scope.as_ref(),
                    &request,
                    nonce,
                    expect,
                    run_scope,
                    action_digest,
                    &request_id,
                    &owner,
                    now,
                )
            })
        }
        (manifest::CONNECTIONS_TOOL, Some("list")) => return facade_connections_list(&call),
        (manifest::CONNECTIONS_TOOL, Some("connect")) => return facade_connections_connect(&call),
        // Without configure, a connection's filters stay at their empty
        // default and every write action is denied as write_filters_absent
        // with no way to narrow scope through the tool surface. The store
        // bounds the request against the vendor's reviewed manifest.
        //
        // Any program of this user is `direct`, so filters that it widens
        // wait for the person.
        (manifest::CONNECTIONS_TOOL, Some("configure")) if principal == Principal::Direct => {
            *loosening = Some(LooseningCall::Configure(arguments.clone()));
            return Ok(LooseningCall::unasked());
        }
        (manifest::CONNECTIONS_TOOL, Some("configure")) => {
            return facade_connections_configure(&call)
        }
        (manifest::CONNECTIONS_TOOL, Some("revoke")) if principal == Principal::Direct => {
            *loosening = Some(LooseningCall::Revoke(arguments.clone()));
            return Ok(LooseningCall::unasked());
        }
        (manifest::CONNECTIONS_TOOL, Some("revoke")) => return facade_connections_revoke(&call),
        (manifest::CONNECTIONS_TOOL, Some("check" | "inspect")) => {
            return facade_connections_check(&call)
        }
        (manifest::CONNECTIONS_TOOL, _) => {
            json!({"error": {"code": "invalid_operation", "message": "unsupported connection operation"}})
        }
        // Pre-connection discovery: which vendors can be connected at all.
        // Every other catalog projection is connection-scoped, so on a fresh
        // install this is the only way to see what the module carries.
        (manifest::CATALOG_TOOL, Some("apps")) => return facade_catalog_apps(&call),
        (manifest::CATALOG_TOOL, Some("list" | "inspect")) => return facade_catalog_list(&call),
        (manifest::CATALOG_TOOL, _) => {
            json!({"error": {"code": "invalid_operation", "message": "catalog requires apps, list, or inspect"}})
        }
        _ if plugin_tool.is_some() || (name == manifest::INVOKE_TOOL && op == Some("call")) => {
            let (connection_id, action, args, schema_hash) = if let Some(tool) = plugin_tool {
                (
                    tool.connection.as_str(),
                    tool.action.as_str(),
                    Value::Object(arguments.clone()),
                    None,
                )
            } else {
                if let Some(missing) = missing_string_fields(arguments, &["connection", "action"]) {
                    return Ok(json!({"error": {
                        "code": "invalid_request",
                        "message": format!("invoke requires {}", missing.join(" and ")),
                        "missing": missing,
                        "example": {"op": "call", "connection": "conn-exa", "action": "web_search_exa", "args": {}}
                    }}));
                }
                (
                    arguments["connection"].as_str().unwrap_or_default(),
                    arguments["action"].as_str().unwrap_or_default(),
                    arguments.get("args").cloned().unwrap_or_else(|| json!({})),
                    arguments.get("schema_hash").and_then(Value::as_str),
                )
            };
            let call_agent = resolve_call_agent(route_scope.as_ref());
            // This read must select the stamped agent's bot and reserve its read
            // budget; raw invoke cannot supply those guarantees.
            if action == "github.pulls.open" {
                return Ok(json!({"error":{"code":"github_read_required",
                    "message":"use github_read for github.pulls.open","transmission":"not_sent"}}));
            }
            let mut request =
                AuthorizationRequest::new(&principal_key, connection_id, action, args);
            if plugin_tool.is_none() {
                request = request.without_plugin_connections();
            }
            if let Some(agent_id) = call_agent.attributed {
                request = request.with_attributed_agent(agent_id);
            }
            if let Some(scope) = route_scope.clone() {
                request = if flow_plugin_call {
                    request.with_plugin_flow_scope(scope)
                } else if let (Some(_), Some(run_id)) = (plugin_tool, run_id) {
                    request.with_plugin_run_scope(scope, run_id)
                } else {
                    request.with_scope(scope)
                };
            }
            if let Some(agent) = on_behalf_of_agent.as_deref() {
                request = request.with_on_behalf_of_agent(agent);
            }
            if let Some(caller) = federated_caller.clone() {
                request = request
                    .with_federated_caller(caller)
                    .with_federated_held_reply(
                        route_bindings
                            .binding(channel, epoch)?
                            .is_some_and(|binding| binding.held_reply_v1),
                    );
            }
            if let Some(schema_hash) = schema_hash {
                request = request.with_schema_hash(schema_hash);
            }
            if let Some(call_key) = object.get(CALL_KEY_FIELD).and_then(Value::as_str) {
                request = request.with_call_key(call_key);
            }
            if let Some(relay_origin) = relay_origin.clone() {
                request = request.with_relay_origin(relay_origin);
            }
            let holds = plugin_tool.is_some()
                && !flow_plugin_call
                && state.runtime.late_calls.holds()
                && route_bindings
                    .binding(channel, epoch)?
                    .is_some_and(|binding| binding.reads_tool_result_v1 && binding.held_reply_v1);
            let keeps = holds && object.get(CALL_KEY_FIELD).is_some_and(Value::is_string);
            if keeps {
                request = request.held_for_program(name);
            }
            // Authorization first: the freshness check `dispatch_checked`
            // runs before sending may contact the vendor, so it never runs for
            // a caller the engine refused.
            let guard_budget = budget.clone();
            let waits_budget = budget.clone();
            let waits_routes = Arc::clone(route_bindings);
            let engine = state
                .runtime
                .engine
                .clone()
                .with_dispatch_guard(Arc::new(move |_| {
                    guard_budget
                        .expired()
                        .then_some(plexus_core::Denial::RequestDeadlineExceeded)
                }))
                .with_caller_waits(Arc::new(move || {
                    waits_budget.caller_waits(&waits_routes, (channel, epoch))
                }));
            blocking_section(|| {
                match state
                    .runtime
                    .plugin_tools
                    .connection_is_revoked(state.store(), connection_id)
                {
                    Ok(true) if plugin_tool.is_some() => return revoked_plugin_reply(),
                    Ok(true) => return plugin_mode_refusal(),
                    Ok(false) => {}
                    Err(_) => return denial_response(&plexus_core::Denial::StoreFailure),
                }
                if let (true, Some(tool)) = (flow_plugin_call, plugin_tool) {
                    return flow_plugin::dispatch(state, tool, engine, request, &budget);
                }
                if plugin_tool.is_some()
                    && !fleet_guard::first_book::call(
                        state,
                        request.acting_agent(),
                        connection_id,
                        &budget,
                        held_deadline,
                    )
                {
                    return denial_response(&plexus_core::Denial::RequestDeadlineExceeded);
                }
                if let Some((tool, lacking)) = plugin_tool
                    .and_then(|tool| Some((tool, more_access::no_permission(state, tool)?)))
                {
                    let agent = route_scope.as_ref().and_then(CallScope::plugin_run_agent);
                    return match engine.check_tool_without_permission(request) {
                        Ok(()) => lacking.refuse(state, tool, agent),
                        Err(denial) => plugin_denial(state, tool, &denial),
                    };
                }
                if let Some((tool, unlisted)) =
                    plugin_tool.and_then(|tool| Some((tool, tool.hidden()?)))
                {
                    if let Err(denial) = engine.check_unlisted_tool(request.clone()) {
                        return denial_response(&denial);
                    }
                    let agent = route_scope.as_ref().and_then(CallScope::plugin_run_agent);
                    // Without an answer the service lists the tool by now, and
                    // the call goes on like any other.
                    if let Some(reply) = more_access::not_listed(state, tool, unlisted, agent) {
                        return reply;
                    }
                }
                let result = if name == manifest::INVOKE_TOOL {
                    engine.invoke_held_with_usage(
                        request,
                        held_deadline,
                        budget_attribution.clone(),
                    )
                } else {
                    engine.invoke_held(request, held_deadline)
                };
                // An "always" answers other open questions with it, and their
                // calls may be waiting.
                state.runtime.late_calls.wake();
                if let (
                    true,
                    Err(plexus_core::Denial::AccessPending {
                        elicitation_id,
                        service,
                        action,
                    }),
                ) = (keeps, &result)
                {
                    // The answer can have come while the call was being stored.
                    state.runtime.late_calls.card_may_be_settled(elicitation_id);
                    return late_calls::held_reply(service, action, elicitation_id);
                }
                let agent = route_scope.as_ref().and_then(CallScope::plugin_run_agent);
                plugin_call_reply(state, plugin_tool, agent, result)
            })
        }
        (manifest::INVOKE_TOOL, _) => {
            // Name the whole shape rather than only the missing op. A caller who
            // reaches here guessed the envelope, and telling them "requires
            // call" sends them round again to guess the parameter names — which
            // are `connection` and `args`, not the `connection_id`/`arguments`
            // an operator naturally reaches for.
            json!({"error": {
                "code": "invalid_operation",
                "message": "invoke requires op=call with connection, action, and optional args",
                "example": {"op": "call", "connection": "conn-exa", "action": "web_search_exa", "args": {}}
            }})
        }
        (manifest::WEB_SEARCH_TOOL, _) => {
            // A missing or malformed pin does not invalidate a search. It
            // only means we cannot assume the runner's deadline covers a card
            // wait. A code program that Automations runs needs no pin: it uses
            // the tool list Plexus served when it started, and its calls may
            // take as long as the program has left.
            let current_pin = search_pin == tool_provider::SearchPin::Current;
            // Automations cancels flow calls after 30 s even with the current
            // pin. Cancelling a waiting call would withdraw the person's card.
            let flow = route_scope
                .as_ref()
                .is_some_and(|scope| scope.flow_id.is_some());
            let wait_for_spending_card = !flow && (current_pin || code_program_call);
            // Pass every web-search argument to core's closed-schema validator;
            // undeclared identity-token fields were already refused at ingress.
            blocking_section(|| {
                let guard_budget = budget.clone();
                let engine =
                    state
                        .runtime
                        .engine
                        .clone()
                        .with_dispatch_guard(Arc::new(move |_| {
                            guard_budget
                                .expired()
                                .then_some(plexus_core::Denial::RequestDeadlineExceeded)
                        }));
                let outcome = state.runtime.web_search.search_call(
                    &engine,
                    arguments,
                    plexus_core::web_search::SearchCall {
                        principal: &principal_key,
                        scope: route_scope.as_ref(),
                        relay_origin: relay_origin.as_ref(),
                        federated: federated_caller.as_ref(),
                        federated_wait: Some((federated_held_reply, held_deadline)),
                        budget_attribution: budget_attribution.as_ref(),
                        started_at: Some(budget.started),
                        deadline: held_deadline,
                        wait_for_spending_card,
                        cancellation: budget.cancel.clone(),
                        defer_handoff: true,
                    },
                    |query| {
                        *resumed_query = Some(query.query.clone());
                        let display =
                            crate::tool_display::with_reviewed_query(object, &query.query);
                        search_start =
                            crate::tool_display::spawn_start(&display, &principal, state);
                    },
                );
                match outcome {
                    Ok(response) => json!({"result": response}),
                    Err(refusal) => refusal.to_wire(),
                }
            })
        }
        (manifest::CODE_SEARCH_TOOL, _) => blocking_section(|| {
            let outcome = state.runtime.code_search.search_call(
                &state.runtime.engine,
                arguments,
                plexus_core::code_search::CodeSearchCall {
                    principal: &principal_key,
                    scope: route_scope.as_ref(),
                    relay_origin: relay_origin.as_ref(),
                    federated: federated_caller.as_ref(),
                    federated_wait: Some((federated_held_reply, held_deadline)),
                    throttle_wait: Some(plexus_core::code_search::ThrottleWait {
                        deadline: held_deadline,
                        cancellation: budget.cancel.clone(),
                    }),
                },
            );
            match outcome {
                Ok(response) => json!({"result": response}),
                Err(refusal) => refusal.to_wire(),
            }
        }),
        (manifest::WITHDRAW_TOOL, _) => blocking_section(|| {
            let answer = withdraw_response(
                &state.runtime.engine,
                &principal_key,
                route_scope.as_ref(),
                object.get(CALL_KEY_FIELD),
                arguments,
            );
            // Approvals has to hear that the answer now goes to the Fonso, or that
            // the person stopped the program and the card can be closed.
            state.runtime.late_calls.wake();
            answer
        }),
        _ if late_calls::is_op(name) => {
            if federated_route {
                return Ok(federated::caller_not_allowed());
            }
            blocking_section(|| {
                late_calls::serve(state, &principal_key, name, arguments)
                    .unwrap_or_else(|error| json!({"error": error}))
            })
        }
        (manifest::REQUESTS_TOOL, Some("inspect")) => return facade_requests_inspect(&call),
        (manifest::REQUESTS_TOOL, Some("list")) => return facade_requests_list(&call),
        // A held call waits for the person's own answer. No administration
        // grant stands in for it, so a module or a scoped route is refused.
        (manifest::REQUESTS_TOOL, Some("approve")) => {
            let operator = principal == Principal::Direct
                && mode == CallMode::Classic
                && route_scope.is_none()
                && federated_caller.is_none();
            if !operator {
                return Ok(approval_needs_person());
            }
            *loosening = Some(LooseningCall::Approve(arguments.clone()));
            return Ok(LooseningCall::unasked());
        }
        (manifest::REQUESTS_TOOL, Some("deny")) => return facade_requests_deny(&call),
        (manifest::REQUESTS_TOOL, _) => {
            json!({"error": {"code": "invalid_operation", "message": "unsupported request operation"}})
        }
        (manifest::EVENTS_TOOL, Some("subscribe")) => return facade_events_subscribe(&call),
        (manifest::EVENTS_TOOL, Some("get")) | (manifest::EVENTS_GET_TOOL, _) => event_get_reply(
            &state.runtime,
            arguments,
            &principal_key,
            route_scope.as_ref(),
            audience.as_ref(),
            name == manifest::EVENTS_GET_TOOL,
            event_v1_has_v2,
        ),
        (manifest::EVENTS_TOOL, Some("resume")) => return facade_events_resume(&call),
        (manifest::EVENTS_TOOL, Some("list")) => return facade_events_list(&call),
        (manifest::EVENTS_TOOL, Some("unsubscribe")) => return facade_events_unsubscribe(&call),
        (manifest::EVENTS_TOOL, Some("set_project")) if principal == Principal::Direct => {
            *loosening = Some(LooseningCall::SetProject(arguments.clone()));
            return Ok(LooseningCall::unasked());
        }
        (manifest::EVENTS_TOOL, Some("set_project")) => return facade_events_set_project(&call),
        (manifest::EVENTS_TOOL, Some("set_deliver_to")) => {
            return facade_events_set_deliver_to(&call)
        }
        (manifest::EVENTS_TOOL, Some("set_actor_source")) => {
            return facade_events_set_actor_source(&call)
        }
        (manifest::EVENTS_TOOL, _) => {
            json!({"error": {"code": "invalid_operation", "message": "unsupported events operation"}})
        }
        _ => json!({"error": {"code": "unknown_method", "message": "unknown plexus facade tool"}}),
    };
    drop(search_start);
    Ok(response)
}

/// The reply for one call through governance, for a plugin's tool also when
/// the call was held and is answered later.
pub(super) fn plugin_call_reply(
    state: &ModuleState,
    plugin_tool: Option<&tool_provider::PluginTool>,
    agent: Option<&str>,
    result: Result<plexus_core::governance::DispatchOutcome, plexus_core::Denial>,
) -> Value {
    let (result, saved_email_rule) = match result {
        Err(plexus_core::Denial::AfterSavedEmailRule { address, denial }) => {
            (Err(*denial), Some(address))
        }
        result => (result, None),
    };
    let reply = match result {
        Ok(outcome) => plugin_outcome(state, plugin_tool, agent, outcome),
        Err(plexus_core::Denial::PluginToolUnavailable) if plugin_tool.is_none() => {
            plugin_mode_refusal()
        }
        Err(denial) => match plugin_tool {
            // Only code programs get here with a plugin's tool. They can't end
            // a turn, so the words for a chat would mislead them.
            Some(tool) if matches!(denial, plexus_core::Denial::AccessPending { .. }) => {
                late_calls::program_pending(plugin_denial(state, tool, &denial))
            }
            Some(tool) => plugin_denial(state, tool, &denial),
            None => denial_response(&denial),
        },
    };
    match saved_email_rule {
        Some(address) => with_saved_email_rule(reply, &address),
        None => reply,
    }
}

/// The reply for a call to a plugin's tool that governance refused.
pub(super) fn plugin_denial(
    state: &ModuleState,
    tool: &tool_provider::PluginTool,
    denial: &plexus_core::Denial,
) -> Value {
    let reply = denial_response(denial);
    if matches!(
        denial,
        plexus_core::Denial::Catalog(plexus_core::CatalogDenial::Disabled)
    ) {
        return explain_removed_tool(state, tool, reply);
    }
    reply
}

/// The reply for a dispatched call. A plugin's service can refuse because the
/// sign-in lacks a permission; that refusal says what is missing.
pub(super) fn plugin_outcome(
    state: &ModuleState,
    plugin_tool: Option<&tool_provider::PluginTool>,
    agent: Option<&str>,
    mut outcome: plexus_core::governance::DispatchOutcome,
) -> Value {
    let challenge = outcome.scope_challenge.take();
    if let (Some(tool), TransportOutcome::Completed { .. }) = (plugin_tool, &outcome.outcome) {
        more_access::worked(state, tool);
    }
    let reply = dispatch_response(outcome);
    match (plugin_tool, challenge) {
        (Some(tool), Some(challenge)) => {
            more_access::refused(state, tool, agent, &challenge, reply)
        }
        _ => reply,
    }
}

pub(super) struct FacadeArguments<'a> {
    pub(super) state: &'a Arc<ModuleState>,
    pub(super) arguments: &'a serde_json::Map<String, Value>,
    pub(super) principal_key: &'a str,
    pub(super) op: Option<&'a str>,
}

impl FacadeArguments<'_> {
    pub(super) fn federated_metadata(&self) -> bool {
        // route.bind rejects this principal unless the daemon stamp identifies
        // a paired computer. Request arguments cannot select this namespace.
        self.principal_key == "reserved:callosum"
    }

    pub(super) fn metadata_owner(&self) -> &str {
        if self.federated_metadata() {
            "direct"
        } else {
            self.principal_key
        }
    }
}

#[cfg(test)]
pub(crate) mod plugin_tests {
    use super::*;
    use cortexkit_role_tool_provider::{
        catalog::{check_capability_guides, CatalogAnswer},
        ops::TOOL_CATALOG,
    };
    use plexus_core::storage::catalog_plugins::{
        InstallPicks, PluginCapability, PluginPackageAccess, ReviewedPlugin,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::Path,
    };
    use subc_protocol::scope::{FederatedAttributes, FederatedPeerClass};

    mod codemode;
    mod flow_reads;

    const REST_TOOL: &str = "alpha_docs_find_page";
    const MCP_TOOL: &str = "zeta_search";
    const REST_CONNECTION: &str = "plugin-ck__alpha_docs";
    const AGENT: &str = "agent-a";

    fn plugin(
        rest_url: Option<&str>,
        revision: &str,
        guide: &str,
    ) -> (ReviewedPlugin, PluginPackageAccess) {
        let (package, key, display, tag, tool, action, transport) = match rest_url {
            Some(url) => (
                "alpha-docs",
                "ck__alpha_docs",
                "Alpha Docs",
                "plugin:alpha/v1",
                REST_TOOL,
                json!({"name":"find_page", "risk":"read", "http":{"method":"GET", "path":"/find", "args_schema":{"type":"object", "additionalProperties":false}}}),
                json!({"kind":"rest_api", "url":url}),
            ),
            None => (
                "zeta",
                "ck__zeta",
                "Zeta",
                "plugin:zeta/v1",
                MCP_TOOL,
                json!({"name":"search", "risk":"read", "input_schema":{"type":"object", "properties":{"query":{"type":"string"}}}}),
                json!({"kind":"mcp_remote", "url":"https://example.test/mcp"}),
            ),
        };
        cortexkit_role_tool_provider::check_capability_tag(tag).unwrap();
        let manifest = plexus_core::ingest_value(json!({
            "schema_version":1, "key":key, "name":display, "description":"Plugin fixture", "tier":"S2",
            "reuse_path":if rest_url.is_some() { "openapi_shim" } else { "mcp_direct" }, "reuse_rationale":"Local fixture",
            "transport":transport, "auth":{"mode":"none"}, "credential_bindings":[],
            "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
            "actions_baseline":[action], "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
        })).unwrap();
        (
            ReviewedPlugin {
                package: format!("@cortexkit/plugin-{package}"),
                version: revision.into(),
                manifest_sha256: format!("{package}:{revision}"),
                archive_sha256: "archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            },
            PluginPackageAccess {
                capability: PluginCapability {
                    tag: tag.into(),
                    title: if rest_url.is_some() {
                        "Alpha Documentation"
                    } else {
                        "Zeta Workspace Search"
                    }
                    .into(),
                    summary: if rest_url.is_some() {
                        "Finds reference pages in the Alpha documentation."
                    } else {
                        "Searches documents in a Zeta workspace."
                    }
                    .into(),
                    guide: guide.into(),
                },
                tool_names: BTreeSet::from([tool.into()]),
                picks: Some(InstallPicks {
                    review_id: format!("review-{package}-{revision}"),
                    agent_ids: BTreeSet::from([AGENT.into()]),
                }),
            },
        )
    }

    fn commit(
        store: &PlexusStore,
        generation: &str,
        plugins: Vec<(ReviewedPlugin, PluginPackageAccess)>,
        unchanged: &[&str],
    ) -> Vec<String> {
        let mut reviews = Vec::new();
        let mut access = BTreeMap::new();
        for (review, tools) in plugins {
            access.insert(review.package.clone(), tools);
            reviews.push(review);
        }
        store
            .apply_catalog_plugins_with_access(
                generation,
                &reviews,
                &unchanged.iter().copied().collect(),
                &access,
            )
            .unwrap()
            .changed_connections
    }

    fn refresh(state: &ModuleState, ids: Vec<String>) {
        catalog_consumer::activation::refresh_tools(state, ids, true);
    }

    fn module(runtime: ModuleRuntime) -> Arc<ModuleState> {
        Arc::new(ModuleState {
            health: Arc::new(health::HealthState::new()),
            runtime,
        })
    }

    pub(crate) fn mock_module() -> (Arc<ModuleState>, Arc<MockTransport>) {
        let store = Arc::new(test_support::open_memory_store("plugin-tools"));
        let transport = Arc::new(MockTransport::default());
        let runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::clone(&transport),
        );
        (module(runtime), transport)
    }

    pub(crate) fn routes(
        mode: CallMode,
        kind: &str,
        agent: Option<&str>,
        flow: bool,
        federated: bool,
    ) -> Arc<RouteBindings> {
        let routes = Arc::new(RouteBindings::new());
        let principal = if federated {
            "callosum"
        } else if mode == CallMode::Codemode || mode == CallMode::Flow {
            plexus_core::storage::catalog_plugins::PLUGIN_CARRIER
                .strip_prefix("reserved:")
                .unwrap()
        } else {
            "prefrontal"
        };
        let scope = CallScope {
            owner: if federated {
                "reserved:callosum"
            } else {
                "reserved:prefrontal"
            }
            .into(),
            scope_ref: "session".into(),
            scope_epoch: 1,
            kind: Some(kind.into()),
            parent: None,
            parent_state: None,
            agent_id: agent.map(str::to_owned),
            flow_id: flow.then(|| "flow-1".into()),
            delegates: mode != CallMode::Codemode,
            owner_authorized: true,
        };
        let caller = federated.then(|| {
            plexus_core::federated::FederatedCaller::from_attributes(FederatedAttributes::new(
                FederatedPeerClass::Computer,
                "a".repeat(32),
                "pairing".into(),
                "Peer".into(),
            ))
            .unwrap()
        });
        let run_id = (mode == CallMode::Codemode).then(|| "fixture-run".into());
        routes
            .insert_bound(
                (17, 3),
                Principal::Reserved {
                    module_id: principal.into(),
                },
                Some(scope),
                mode,
                run_id,
                None,
                None,
                false,
                false,
                caller,
                false,
                None,
                false,
            )
            .unwrap();
        routes
    }

    pub(crate) fn call(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        name: &str,
        args: Value,
    ) -> Value {
        let request = json!({"name":name, "arguments":args});
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            17,
            3,
            5,
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        test_support::facade_tool_reply(&frame, request.as_object().unwrap(), state, routes)
            .unwrap()
    }

    fn raw_read() -> Value {
        json!({"op":"call", "connection":REST_CONNECTION, "action":"find_page", "args":{}})
    }

    fn pinned(name: &str, reply: &Value) {
        pinned_in("plugin-access-v1", name, reply);
    }

    pub(crate) fn pinned_in(version: &str, name: &str, reply: &Value) {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(version);
        let path = directory.join(name);
        let bytes = format!("{}\n", serde_json::to_string_pretty(reply).unwrap());
        if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
            if std::fs::read_to_string(&path).as_ref().ok() != Some(&bytes) {
                std::fs::write(path, bytes).unwrap();
            }
        } else {
            let expected = std::fs::read_to_string(path).unwrap();
            assert_eq!(bytes, expected, "plugin access fixture {name}");
        }
    }

    #[test]
    fn server_tools_off_hides_an_installed_tool_without_allowing_cached_calls() {
        use plexus_core::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
        use plexus_core::storage::ToolChoice;
        let (state, transport) = mock_module();
        let store = state.store();
        let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
        let (mut review, access) = plugin(None, "1.0.0", "Search the workspace.");
        let mut file = serde_json::to_value(review.manifest.manifest).unwrap();
        file["tools"] = json!("from_server");
        file["actions_baseline"] = json!([{"name":"search","risk":"read"}]);
        review.manifest = plexus_core::ingest_value(file).unwrap();
        let manifest = review.manifest.manifest.clone();
        let ids = commit(store, "install", vec![(review, access)], &[]);
        let connection = &ids[0];
        let discovered = DiscoveredAction {
            name: "search".into(),
            title: None,
            description: None,
            annotations: None,
            output_schema: None,
            input_schema: json!({"type":"object","properties":{"query":{"type":"string"}}}),
        };
        let reconciler = plexus_core::CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        );
        let mcp = McpConnection::new(connection, "https://example.test/mcp");
        reconciler
            .reconcile("direct", &mcp, &manifest, &[discovered])
            .unwrap();
        state.runtime.plugin_tools.replace(store);
        let list = || {
            call(
                &state,
                &routes,
                TOOL_CATALOG,
                json!({"preset":"head","params":{"tools":["plugin:zeta/v1"]}}),
            )
        };
        assert_eq!(list()["tools"][0]["name"], MCP_TOOL);
        store
            .set_server_tool(
                "direct",
                connection,
                ToolChoice {
                    name: "search",
                    off: Some(true),
                    label: None,
                    revision: None,
                },
                "desktop",
            )
            .unwrap()
            .unwrap();
        assert_eq!(list()["tools"], json!([]));
        let refused = call(&state, &routes, MCP_TOOL, json!({"query":"hello"}));
        assert_eq!(
            refused["error"]["code"], "catalog_action_disabled",
            "{refused}"
        );
        assert!(transport.requests().is_empty());
    }

    #[test]
    fn catalog_keeps_legacy_plugin_tools_without_invalid_guides() {
        let scratch = Scratch::database("plugin-tools-legacy-guides");
        let store = Arc::new(
            plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
                scratch.path().to_str().unwrap(),
            ))
            .unwrap(),
        );
        commit(
            &store,
            "install",
            vec![plugin(Some("https://example.test"), "1.0.0", "Guide")],
            &[],
        );
        let conn = rusqlite::Connection::open(scratch.path()).unwrap();
        let routes = routes(CallMode::Classic, "head", Some(AGENT), false, false);
        let invalid_title = "ä".repeat(41);
        let invalid_summary = "ä".repeat(121);
        for (title, summary) in [
            (Some("Alpha Documentation"), None),
            (None, Some("Finds reference pages.")),
            (Some("Alpha Documentation"), Some(invalid_summary.as_str())),
            (Some(invalid_title.as_str()), Some("Finds reference pages.")),
        ] {
            conn.execute(
                "UPDATE catalog_plugin_installs SET capability_title=?1, capability_summary=?2",
                (title, summary),
            )
            .unwrap();
            let state = module(runtime_for_test(Arc::clone(&store)));
            let wire = call(
                &state,
                &routes,
                TOOL_CATALOG,
                json!({"preset":"head","params":{"tools":["plugin:alpha/v1"]}}),
            );
            let answer: CatalogAnswer = serde_json::from_value(wire).unwrap();
            check_capability_guides(&answer).unwrap();
            assert!(answer.capability_guides.is_empty());
            assert_eq!(answer.tools.len(), 1);
            assert_eq!(answer.tools[0].name, REST_TOOL);
            assert_eq!(answer.tools[0].capabilities, ["plugin:alpha/v1"]);
        }
    }

    #[test]
    fn catalog_tracks_installs_guides_and_retired_names_without_restart() {
        const REST: &str = "https://example.test";
        const ZETA: &str = "@cortexkit/plugin-zeta";
        let (state, transport) = mock_module();
        let routes = routes(CallMode::Classic, "head", Some(AGENT), false, false);
        let selected = json!({"preset":"head","params":{"tools":["plugin:zeta/v1", "plugin:alpha/v1", "web_search"]}});
        let catalog = |args| call(&state, &routes, TOOL_CATALOG, args);
        let ordinary_requests = [
            json!({}),
            json!({"preset":"head"}),
            json!({"preset":"worker"}),
            json!({"preset":"worker", "params":{"tools":["plugin:alpha/v1","web_search"]}}),
            json!({"preset":"head", "params":{"tools":["plugin:missing/v1","web_search"]}}),
        ];
        let ordinary_baseline = ordinary_requests.clone().map(catalog);
        let name_only = json!({"preset":"head", "params":{"tools":[REST_TOOL]}});
        let without_tag = catalog(name_only.clone());
        let unknown = call(&state, &routes, "never_a_tool", json!({}));
        assert_eq!(unknown["error"]["code"], "unknown_method");
        pinned("tools-unknown.json", &unknown);

        let ids = commit(
            state.store(),
            "install",
            vec![
                plugin(None, "1.0.0", "Search the workspace."),
                plugin(Some(REST), "1.0.0", "Find a page by name."),
            ],
            &[],
        );
        assert_eq!(
            catalog(json!({})),
            ordinary_baseline[0],
            "a commit does not mutate a published snapshot"
        );
        refresh(&state, ids);
        let answer = catalog(selected.clone());
        assert_eq!(
            answer["tools"]
                .as_array()
                .unwrap_or_else(|| panic!("expected a plugin catalog, got {answer}"))
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["web_search", REST_TOOL, MCP_TOOL]
        );
        let decoded: CatalogAnswer = serde_json::from_value(answer.clone()).unwrap();
        check_capability_guides(&decoded).unwrap();
        assert_eq!(
            answer["capability_guides"]["plugin:alpha/v1"],
            json!({
                "title": "Alpha Documentation",
                "summary": "Finds reference pages in the Alpha documentation.",
                "guide": "Find a page by name.",
            })
        );
        assert_eq!(
            answer["capability_guides"]["plugin:zeta/v1"],
            json!({
                "title": "Zeta Workspace Search",
                "summary": "Searches documents in a Zeta workspace.",
                "guide": "Search the workspace.",
            })
        );
        assert_eq!(
            catalog(name_only),
            without_tag,
            "selecting by name must not make a plugin tool a candidate"
        );
        let malformed = catalog(
            json!({"preset":"head", "params":{"tools":["plugin:zeta/v1", "plugin:alpha-docs"]}}),
        );
        assert_eq!(malformed["error"]["detail"]["field"], "params.tools[1]");
        for (request, baseline) in ordinary_requests.into_iter().zip(&ordinary_baseline) {
            let mut answer = catalog(request);
            let mut expected = baseline.clone();
            if expected.get("generation").is_some() {
                assert_ne!(answer["generation"], expected["generation"]);
                assert_ne!(answer["catalog_digest"], expected["catalog_digest"]);
                for field in ["generation", "catalog_digest"] {
                    answer.as_object_mut().unwrap().remove(field);
                    expected.as_object_mut().unwrap().remove(field);
                }
            }
            assert_eq!(answer, expected);
        }

        let from_startup = module(runtime_for_test(Arc::clone(state.store())));
        assert_eq!(
            call(&from_startup, &routes, TOOL_CATALOG, selected.clone()),
            answer
        );
        let ids = commit(
            state.store(),
            "guide-change",
            vec![plugin(
                Some(REST),
                "1.1.0",
                "Find a page without opening it.",
            )],
            &[ZETA],
        );
        refresh(&state, ids);
        let upgraded = catalog(selected);
        assert_eq!(upgraded["tools"], answer["tools"]);
        assert_ne!(upgraded["capability_guides"], answer["capability_guides"]);
        assert_ne!(upgraded["generation"], answer["generation"]);
        let run = self::routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
        let reply = call(&state, &run, REST_TOOL, json!({}));
        assert_eq!(reply["result"]["transmission"], "completed", "{reply}");

        refresh(&state, commit(state.store(), "remove", Vec::new(), &[ZETA]));
        let unavailable = call(&state, &routes, REST_TOOL, json!({}));
        assert_eq!(unavailable["error"]["code"], "plugin_tool_unavailable");
        pinned("tools-retired.json", &unavailable);
        let retired_tag =
            catalog(json!({"preset":"head", "params":{"tools":["plugin:alpha/v1","web_search"]}}));
        let search_only = catalog(json!({"preset":"head", "params":{"tools":["web_search"]}}));
        assert_eq!(retired_tag, search_only);
        assert_eq!(transport.requests().len(), 1);
        assert_eq!(call(&state, &routes, "never_a_tool", json!({})), unknown);
        refresh(
            &state,
            commit(state.store(), "remove-zeta", Vec::new(), &[]),
        );
        assert_eq!(catalog(json!({})), ordinary_baseline[0]);
        assert_eq!(call(&state, &routes, REST_TOOL, json!({})), unavailable);
    }

    #[test]
    fn plugin_facade_refuses_unsupported_routes_and_missing_agents_without_sending() {
        let (state, transport) = mock_module();
        let ids = commit(
            state.store(),
            "install",
            vec![plugin(Some("https://example.test"), "1.0.0", "Guide")],
            &[],
        );
        refresh(&state, ids);
        for (label, mode, kind, flow, federated) in [
            ("classic", CallMode::Classic, "head", false, false),
            ("flow", CallMode::Flow, "head", true, false),
            (
                "codemode_with_flow_stamp",
                CallMode::Codemode,
                "ephemeral",
                true,
                false,
            ),
            ("worker", CallMode::Classic, "worker", false, false),
            ("federated", CallMode::Codemode, "ephemeral", false, true),
        ] {
            let routes = routes(mode, kind, Some(AGENT), flow, federated);
            let raw = call(&state, &routes, "invoke", raw_read());
            // A Fonso-stamped flow may call the named read tool (see
            // `flow_reads`), but generic invoke stays closed to it.
            let named = (label != "flow").then(|| call(&state, &routes, REST_TOOL, json!({})));
            for refusal in named.iter().chain([&raw]) {
                assert_eq!(
                    refusal["error"]["code"], "plugin_call_mode_unsupported",
                    "{label}: {refusal}"
                );
            }
        }
        let no_agent = routes(CallMode::Codemode, "ephemeral", None, false, false);
        let refusal = call(&state, &no_agent, REST_TOOL, json!({}));
        assert_eq!(
            refusal["error"]["code"], "plugin_call_mode_unsupported",
            "{refusal}"
        );
        assert!(transport.requests().is_empty());
    }

    #[test]
    fn raw_invoke_refuses_plugin_connections_before_the_snapshot_refresh() {
        let (state, transport) = mock_module();
        commit(
            state.store(),
            "install",
            vec![plugin(Some("https://example.test"), "1.0.0", "Guide")],
            &[],
        );
        assert!(!state
            .runtime
            .plugin_tools
            .current()
            .has_connection(REST_CONNECTION));
        for mode in [CallMode::Classic, CallMode::Codemode] {
            let routes = routes(mode, "ephemeral", Some(AGENT), false, false);
            let refusal = call(&state, &routes, "invoke", raw_read());
            assert_eq!(
                refusal["error"]["code"], "plugin_call_mode_unsupported",
                "{refusal}"
            );
        }
        assert!(transport.requests().is_empty());
    }

    /// A plugin acts with this computer's own sign-in, so a named plugin call
    /// is sent on a computer that holds no role.
    #[test]
    fn named_plugin_calls_run_without_a_role() {
        let store = Arc::new(test_support::open_memory_store("plugin-tools-no-home"));
        let transport = Arc::new(MockTransport::default());
        let mut runtime = ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::clone(&transport),
        );
        runtime.without_a_role();
        let state = module(runtime);
        let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
        refresh(
            &state,
            commit(
                state.store(),
                "install",
                vec![plugin(Some("https://example.test"), "1.0.0", "Guide")],
                &[],
            ),
        );
        assert!(!state.runtime.watch_github.held());
        let named = call(&state, &routes, REST_TOOL, json!({}));
        assert_eq!(named["result"]["transmission"], "completed", "{named}");
        assert_eq!(transport.requests().len(), 1);
        // Its discovery runs too: the health probe reaches the plugin's
        // connection.
        test_support::run_health_probes(&state);
        let subc_protocol::session::ModuleControlResponse::HealthCheck { metrics, .. } =
            state.health.report()
        else {
            panic!("expected a health check response");
        };
        assert_eq!(metrics.unwrap()["connections"], 1);
    }

    #[test]
    fn raw_invoke_does_not_send_while_the_plugin_is_awaiting_recovery() {
        let scratch = Scratch::database("plugin-tools-recovery");
        let store = Arc::new(
            plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
                scratch.path().to_str().unwrap(),
            ))
            .unwrap(),
        );
        let transport = Arc::new(MockTransport::default());
        let state = module(ModuleRuntime::with_stub_credentials_and_mock_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::clone(&transport),
        ));
        let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
        refresh(
            &state,
            commit(
                state.store(),
                "install",
                vec![plugin(Some("https://example.test"), "1.0.0", "Guide")],
                &[],
            ),
        );
        let conn = rusqlite::Connection::open(scratch.path()).unwrap();
        conn.execute_batch("CREATE TABLE fixture_parent (id INTEGER PRIMARY KEY);
            CREATE TABLE fixture_child (id INTEGER REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fail_removal_commit AFTER DELETE ON catalog_plugin_installs
                BEGIN INSERT INTO fixture_child VALUES (7); END;").unwrap();
        let error = state
            .store()
            .apply_catalog_plugins_with_access("remove", &[], &BTreeSet::new(), &BTreeMap::new())
            .unwrap_err();
        assert!(error.to_string().contains("FOREIGN KEY"), "{error}");
        assert!(state
            .store()
            .catalog_plugin_awaiting_recovery(REST_CONNECTION));
        let raw = call(&state, &routes, "invoke", raw_read());
        assert_eq!(
            raw["error"]["code"], "plugin_call_mode_unsupported",
            "{raw}"
        );
        assert!(transport.requests().is_empty());
    }

    #[test]
    fn first_governed_read_uses_the_transport_registered_at_activation() {
        test_support::assert_loopback_is_not_proxied();
        let store = Arc::new(test_support::open_memory_store("runtime-plugin-transport"));
        let runtime = ModuleRuntime::with_stub_credentials_and_mcp_transport(
            store,
            Arc::new(StubCredentialSource::default()),
            Arc::new(plexus_core::McpRemoteTransport::default()),
            None,
        );
        let state = module(runtime);
        let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
        let (url, vendor) = test_http::FixedRequestServer::start(
            1,
            "runtime plugin",
            |_, request| {
                assert!(request.starts_with("GET /find HTTP/1.1"), "{request}");
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()
            },
        );
        let ids = commit(
            state.store(),
            "install",
            vec![plugin(Some(&url), "1.0.0", "Guide")],
            &[],
        );
        assert!(!state.runtime.rest_transport.has_connection(REST_CONNECTION));
        refresh(&state, ids);
        let reply = call(&state, &routes, REST_TOOL, json!({}));
        assert_eq!(reply["result"]["transmission"], "completed", "{reply}");
        assert_eq!(reply["result"]["response"], json!({}), "{reply}");
        vendor.join().unwrap();
    }
}

pub(super) fn fresh_request_id() -> String {
    static NONCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = NONCE.get_or_init(|| {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("request identity requires operating-system randomness");
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    });
    format!(
        "gh-{nonce}-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Which `github_read` calls are agent bot reads, served with the stamped
/// agent's own bot rather than the calling module's connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BotReadForm {
    /// `github.repo.get`, `github.search.code` and `github.search.issues`,
    /// whichever module carries the call.
    Repository,
    /// `github.actions.job_log` carried by AFT (principal `reserved:aft`, the
    /// module whose `gh` shim routes agents' GitHub reads) without `max_bytes`:
    /// a byte range of the log, read with the agent's bot. All other
    /// `github.actions.job_log` calls, from AFT with `max_bytes` or from any
    /// other module, are not bot reads: they keep the older bounded tail read
    /// through the operator's Actions connection.
    JobLogRange,
}

fn is_bot_read_call(
    frame: &Frame,
    object: &serde_json::Map<String, Value>,
    route_bindings: &RouteBindings,
) -> Result<bool, ModuleError> {
    if object.get("method").and_then(Value::as_str)
        == Some(plexus_core::github::reads::bot::BULK_METHOD)
    {
        return Ok(true);
    }
    if object.get("name").and_then(Value::as_str) != Some(manifest::GITHUB_READ_TOOL) {
        return Ok(false);
    }
    let arguments = object.get("arguments").unwrap_or(&Value::Null);
    let action = arguments["action"].as_str().unwrap_or("");
    let principal_key = if action == "github.actions.job_log" {
        route_bindings
            .binding(frame.header.channel, frame.header.epoch)?
            .map(|binding| principal::principal_key(&binding.principal))
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok(BotReadForm::of(action, &principal_key, &arguments["args"]).is_some())
}

impl BotReadForm {
    pub(super) fn of(action: &str, principal_key: &str, args: &Value) -> Option<Self> {
        if plexus_core::github::reads::bot::ACTIONS.contains(&action) {
            return Some(Self::Repository);
        }
        (action == "github.actions.job_log"
            && principal_key == plexus_core::github::AFT_PRINCIPAL
            && args.get("max_bytes").is_none())
        .then_some(Self::JobLogRange)
    }
}

/// The reply body for a bot read: `{"result": ...}`, or an error whose
/// `transmission` says whether GitHub was asked. These codes and fields are a
/// contract AFT's `gh` shim reads (see tests/fixtures/github-read-bot).
pub(crate) fn bot_read_reply(
    result: Result<Value, plexus_core::github::reads::bot::BotReadError>,
) -> Value {
    use plexus_core::github::reads::bot::BotReadError;
    let refusal = |code: &str, message: &str, transmission: &str| json!({"error": {"code": code, "message": message, "transmission": transmission}});
    match result {
        Ok(result) => json!({"result": result}),
        Err(BotReadError::MoveBlocked(gate)) => bot_move_refusal(&gate),
        Err(BotReadError::ActionDigestUnsupported) => plexus_core::github::vocabulary::refusal(),
        Err(BotReadError::AgentIdentityRequired) => refusal(
            "agent_identity_required",
            "GitHub bot reads need a head scope's agent or a worker scope working on behalf of one",
            "not_sent",
        ),
        Err(BotReadError::RepositoryNotVisible) => refusal(
            "repository_not_visible",
            "repository_not_visible",
            "not_sent",
        ),
        Err(BotReadError::EndpointNotAllowed { field }) => {
            let mut reply = refusal(
                "endpoint_not_allowed",
                "this argument is not one GitHub bot reads serve",
                "not_sent",
            );
            reply["error"]["field"] = json!(field);
            reply
        }
        Err(BotReadError::BudgetExhausted { retry_after_ms }) => {
            let mut reply = refusal(
                "read_budget_exhausted",
                "this bot's GitHub read budget is spent; retry later",
                "not_sent",
            );
            reply["error"]["retry_after_ms"] = json!(retry_after_ms);
            reply
        }
        Err(BotReadError::ResponseTooLarge) => refusal(
            "response_too_large",
            "GitHub's reply is too large to pass on (more than about 3 MiB) and was not returned. If it's a list, ask for fewer with --limit (or per_page).",
            "sent",
        ),
        Err(BotReadError::Vendor { status }) => {
            let mut reply = refusal("vendor_error", "GitHub refused the read", "sent");
            reply["error"]["status"] = json!(status);
            reply
        }
        Err(BotReadError::JobNotFinished) => {
            refusal("job_not_finished", "the job has not completed", "sent")
        }
        Err(BotReadError::JobLog(code)) => refusal(
            code,
            match code {
                "job_log_unavailable" => "GitHub has no available log for this job",
                "job_log_redirect_refused" => {
                    "The job log download did not provide an allowed storage redirect"
                }
                "job_log_read_limit" => "The job log download exceeded its time or byte limit",
                _ => "The job log download failed or returned an invalid response",
            },
            "sent",
        ),
        Err(BotReadError::Denied(denial)) => {
            let mut reply = denial_response(&denial);
            reply["error"]["transmission"] = json!("not_sent");
            reply
        }
        Err(BotReadError::Dispatch(outcome)) => github_read_failure(outcome),
        Err(BotReadError::InvalidResponse) => refusal(
            "read_response_invalid",
            "GitHub returned an unusable read response",
            "sent",
        ),
    }
}

pub(super) fn bot_move_refusal(
    gate: &plexus_core::storage::github_store::agent_move::BotMoveGate,
) -> Value {
    use plexus_core::storage::github_store::agent_move::BotMoveGate;
    let message = match gate {
        BotMoveGate::Moving => "The Fonso's GitHub bot is moving; retry after the move finishes",
        BotMoveGate::Moved {
            archive: Some(_), ..
        } => "The Fonso's GitHub bot was archived",
        BotMoveGate::Moved { .. } => "The Fonso's GitHub bot moved to another computer",
    };
    let mut reply = json!({"error":{"code":gate.code(),"message":message,"transmission":"not_sent",
        "retryable":matches!(gate, BotMoveGate::Moving)}});
    if let Some(detail) = gate.detail() {
        reply["error"]["detail"] = detail;
    }
    reply
}

fn bot_cut_refusal(state: &ModuleState, agent: &str) -> Option<Value> {
    // The local checkpoint fences prepares without depending on Entorhinal's
    // availability, and retains the destination even after its grants are gone.
    match state.store().github_bot_move_gate(agent) {
        Ok(gate) => gate.as_ref().map(bot_move_refusal),
        Err(_) => Some(denial_response(&plexus_core::Denial::StoreFailure)),
    }
}

pub(super) fn bot_residence_refusal(state: &ModuleState, agent: &str) -> Option<Value> {
    bot_cut_refusal(state, agent).or_else(|| {
        let residence = state.runtime.agent_registry.bot_residence(agent);
        if residence == plexus_core::agent_registry::BotResidence::Unavailable {
            crate::bot_permissions::residence_missing(state, agent);
        }
        residence_refusal(residence)
    })
}

pub(super) fn residence_refusal(
    residence: plexus_core::agent_registry::BotResidence,
) -> Option<Value> {
    use plexus_core::{
        agent_registry::BotResidence, storage::github_store::agent_move::BotMoveGate,
    };
    match residence {
        BotResidence::Local => None,
        BotResidence::Remote(remote) => Some(bot_move_refusal(&BotMoveGate::Moved {
            holder_box: remote.map(|remote| remote.holder_box),
            archive: None,
        })),
        BotResidence::Archived(archive) => Some(bot_move_refusal(&BotMoveGate::Moved {
            holder_box: None,
            archive,
        })),
        BotResidence::Moving => Some(bot_move_refusal(&BotMoveGate::Moving)),
        BotResidence::NotHere | BotResidence::Unavailable => Some(
            json!({"error":{"code":"stale_authority","dimension":"residence",
            "message":"Agents and Projects can't say right now on which computer this Fonso lives, so nothing was sent. Try again in a few minutes.","transmission":"not_sent","retryable":true}}),
        ),
    }
}

fn github_watch_reply(
    state: &ModuleState,
    args: &serde_json::Map<String, Value>,
    principal: &str,
    scope: Option<&CallScope>,
    mode: &CallMode,
) -> Value {
    use plexus_core::github_watch::{self, WatchError};

    let refusal = |error: WatchError| {
        let mut reply = json!({"error":{"code":error.code(),
        "message":error.message(),"transmission":"not_sent","retryable":error.retryable()}});
        if let WatchError::RepositoryRenamed {
            current_name: Some(name),
        } = &error
        {
            reply["error"]["current_name"] = json!(name);
        }
        reply
    };
    let agent = plexus_core::scope::basal_flow_read_agent(principal, scope)
        .filter(|_| *mode == CallMode::Flow);
    let Some(agent) = agent else {
        let error = WatchError::AgentIdentityRequired;
        return github_watch::audit_refusal(state.store(), args, principal, scope, error.code())
            .map_or_else(refusal, |()| refusal(error));
    };
    let hears = |repository: &str, kind| {
        github_repository_coverage::hears(&state.runtime, agent, repository, kind)
    };
    match github_watch::call(&state.runtime.engine, args, principal, scope, hears) {
        Ok(result) => json!({"result":result}),
        Err(error) => refusal(error),
    }
}

pub(super) fn github_read_failure(
    failure: plexus_core::github::reads::ReadDispatchFailure,
) -> Value {
    let mut said = "GitHub read dispatch did not complete".to_owned();
    let (transmission, code, retryable) = match failure.outcome {
        TransportOutcome::Completed { .. } => ("completed", None, false),
        TransportOutcome::VendorFailed { code, .. } => ("failed", Some(code), true),
        TransportOutcome::OutcomeUnknown => ("unknown", None, true),
        TransportOutcome::NotSent { code, message } => {
            if code == plexus_core::github::vocabulary::UNSUPPORTED {
                return plexus_core::github::vocabulary::refusal();
            }
            if code == plexus_core::github::credential::PERMISSION_NOT_GIVEN {
                said = message;
            } else if let Some(problem) =
                plexus_core::connect_problem::ConnectProblem::from_text(&message)
            {
                said = format!("{said}: {}", problem.cause());
            }
            ("not_sent", Some(code), failure.not_sent_retryable)
        }
    };
    json!({"error":{"code":"read_dispatch_failed", "transmission":transmission, "retryable":retryable,
        "outcome":{"transmission":transmission,"code":code,"retryable":retryable,
            "message":said}}})
}

/// Serve a `tool.withdraw` request: withdraw the held call named by
/// `arguments.call_key`, on behalf of `caller`, the principal of the route the
/// request arrived on.
///
/// The reply is `{"result": {"answer": ...}}` with the answer read from the
/// stored request, and for a call that was answered with `held` the bare
/// `{"answer": ...}` of the tool-provider contract. Or it is the route error `withdraw_not_permitted` when the caller
/// may not withdraw that call. A malformed request is `invalid_request`
/// naming the field. When the call is withdrawn, its consent card, if it has
/// one, is withdrawn from Prefrontal core too.
fn withdraw_response(
    engine: &crate::composition::FacadeEngine,
    caller: &str,
    route_scope: Option<&CallScope>,
    own_call_key: Option<&Value>,
    arguments: &serde_json::Map<String, Value>,
) -> Value {
    let invalid = |field: &str, message: String| json!({"error": {"code": "invalid_request", "field": field, "message": message}});
    let not_permitted = |why: &str| {
        tracing::info!(target: "wire", %caller, detail = %why, "tool.withdraw refused");
        json!({"error": {"code": WITHDRAW_NOT_PERMITTED, "message": why}})
    };
    // The call being withdrawn is named inside `arguments`. A top-level key
    // would give the withdrawal a key of its own, as though it were a call
    // that could itself be held and withdrawn, which it is not.
    if !matches!(own_call_key, None | Some(Value::Null)) {
        return invalid(
            CALL_KEY_FIELD,
            format!(
                "{} names the call in arguments.{CALL_KEY_FIELD}; \
                 its own {CALL_KEY_FIELD} must be absent",
                manifest::WITHDRAW_TOOL
            ),
        );
    }
    let call_key = match arguments.get(CALL_KEY_FIELD) {
        Some(Value::String(key)) => match validate_call_key(key) {
            Ok(()) => key.as_str(),
            Err(error) => return invalid("arguments.call_key", error.to_string()),
        },
        Some(_) => {
            return invalid(
                "arguments.call_key",
                "arguments.call_key must be a string".to_string(),
            )
        }
        None => {
            return invalid(
                "arguments.call_key",
                format!("{} requires arguments.call_key", manifest::WITHDRAW_TOOL),
            )
        }
    };
    let carrier = match arguments.get("carrier") {
        None | Some(Value::Null) => None,
        Some(Value::String(carrier)) => Some(carrier.as_str()),
        Some(_) => {
            return invalid(
                "arguments.carrier",
                "arguments.carrier must be a principal string".to_string(),
            )
        }
    };
    // The scope always comes from the route's stamp. A caller that also
    // states one is only accepted when it states that same scope: a
    // different one is refused, never used in place of the stamp's.
    match arguments.get("scope") {
        None | Some(Value::Null) => {}
        Some(claimed) => {
            let matches_stamp = route_scope.is_some_and(|scope| {
                claimed.get("owner").and_then(Value::as_str) == Some(scope.owner.as_str())
                    && claimed.get("ref").and_then(Value::as_str) == Some(scope.scope_ref.as_str())
                    && claimed.get("scope_epoch").and_then(Value::as_u64) == Some(scope.scope_epoch)
            });
            if !matches_stamp {
                return not_permitted("arguments.scope is not the scope stamped on this route");
            }
        }
    }
    match engine.withdraw_call(&WithdrawCall {
        caller,
        call_key,
        carrier,
        scope: route_scope,
        // Only a hint, so a word that this version doesn't know changes nothing.
        person_stopped: arguments.get("reason").and_then(Value::as_str)
            == Some(plexus_core::withdraw::PERSON_STOPPED),
    }) {
        Ok(answer) if engine.was_held(carrier.unwrap_or(caller), call_key) => answer.to_wire(),
        Ok(answer) => json!({"result": answer.to_wire()}),
        Err(WithdrawRefusal::NotPermitted(why)) => not_permitted(why),
        Err(WithdrawRefusal::Store(error)) => crate::wire::store_failure(
            "withdrawal completed",
            "the withdrawal could not be completed",
            &error,
        ),
    }
}

#[cfg(test)]
mod bot_read_reply_tests {
    use super::*;
    use plexus_core::github::reads::bot::BotReadError;
    use plexus_core::github::reads::ReadDispatchFailure;

    #[test]
    fn every_bot_read_refusal_has_top_level_transmission() {
        let mut errors = vec![
            BotReadError::ActionDigestUnsupported,
            BotReadError::AgentIdentityRequired,
            BotReadError::RepositoryNotVisible,
            BotReadError::EndpointNotAllowed {
                field: "repository".into(),
            },
            BotReadError::BudgetExhausted {
                retry_after_ms: 123,
            },
            BotReadError::ResponseTooLarge,
            BotReadError::Vendor { status: 503 },
            BotReadError::JobNotFinished,
            BotReadError::InvalidResponse,
            BotReadError::Denied(plexus_core::Denial::StoreFailure),
        ];
        errors.extend(
            [
                "job_log_unavailable",
                "job_log_redirect_refused",
                "job_log_read_limit",
                "job_log_download_failed",
            ]
            .map(BotReadError::JobLog),
        );
        errors.extend(
            [
                TransportOutcome::Completed { response: None },
                TransportOutcome::VendorFailed {
                    code: "vendor_failure".into(),
                    message: "private vendor message".into(),
                },
                TransportOutcome::OutcomeUnknown,
                TransportOutcome::NotSent {
                    code: "not_connected".into(),
                    message: "private transport message".into(),
                },
            ]
            .map(|outcome| {
                BotReadError::Dispatch(ReadDispatchFailure {
                    outcome,
                    not_sent_retryable: false,
                })
            }),
        );
        for error in errors {
            // Keep this match exhaustive so adding a refusal variant also
            // requires choosing its transmission semantics in the shape test.
            let expected = match &error {
                BotReadError::ActionDigestUnsupported
                | BotReadError::AgentIdentityRequired
                | BotReadError::RepositoryNotVisible
                | BotReadError::EndpointNotAllowed { .. }
                | BotReadError::BudgetExhausted { .. }
                | BotReadError::Denied(_)
                | BotReadError::MoveBlocked(_) => "not_sent",
                BotReadError::ResponseTooLarge
                | BotReadError::Vendor { .. }
                | BotReadError::JobNotFinished
                | BotReadError::JobLog(_)
                | BotReadError::InvalidResponse => "sent",
                BotReadError::Dispatch(failure) => match failure.outcome {
                    TransportOutcome::Completed { .. } => "completed",
                    TransportOutcome::VendorFailed { .. } => "failed",
                    TransportOutcome::OutcomeUnknown => "unknown",
                    TransportOutcome::NotSent { .. } => "not_sent",
                },
            };
            let reply = bot_read_reply(Err(error.clone()));
            assert_eq!(
                reply.pointer("/error/transmission").and_then(Value::as_str),
                Some(expected),
                "missing or incorrect top-level transmission for {error:?}: {reply}"
            );
            if matches!(error, BotReadError::Dispatch(_)) {
                assert_eq!(reply["error"]["outcome"]["transmission"], expected);
            }
        }
    }
}
