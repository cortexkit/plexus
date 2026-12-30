//! Shared reply shaping, refusals, content rendering and wire-send helpers.

use super::*;

/// Mark a reply whose effect already happened but whose audit row could not be
/// written. The effect stands, so the caller still gets the real reply rather
/// than an error that would read as "nothing happened"; the warning and the
/// log line say the journal is missing this row.
pub(super) fn warn_audit_failed(response: &mut Value, what: &str, error: &dyn std::fmt::Display) {
    tracing::error!(
        target: "governance",
        operation = %what,
        %error,
        "audit append failed after an operation took effect"
    );
    if let Some(object) = response.as_object_mut() {
        object.insert(
            "warning".into(),
            json!({
                "code": "audit_append_failed",
                "message": format!("{what} took effect, but its audit row could not be written; the module log names the cause"),
            }),
        );
    }
}

/// Run synchronous connector work that may touch the vendor transport.
///
/// The MCP transport is built on a blocking HTTP client, which owns an internal
/// runtime. Executing that on an async worker is illegal: tokio panics with
/// "cannot drop a runtime in a context where blocking is not allowed" when the
/// client's runtime is released, which kills the module mid-request and closes
/// the route under the caller. `block_in_place` moves the current task off the
/// async worker for the duration, making the blocking work — and the drops it
/// performs — legal.
///
/// `block_in_place` exists only on the multi-threaded runtime and panics on a
/// current-thread one, so there (and outside any runtime) the work runs
/// directly: a current-thread runtime has no other worker to hand the async
/// tasks to, so running inline is the only option it offers.
pub(super) fn blocking_section<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// Do blocking `work` that can take long, such as opening a watch at a module
/// that is away, unless the task is stopped first. `None` means stopped; the
/// work then goes on in its thread and nobody hears of it.
pub(super) async fn unless_stopped<T: Send + 'static>(
    stop: &mut tokio::sync::mpsc::Receiver<()>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = stop.recv() => None,
        done = tokio::task::spawn_blocking(work) => {
            Some(done.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic())))
        }
    }
}

pub(super) fn retired_identity_field(
    arguments: &serde_json::Map<String, Value>,
) -> Option<&'static str> {
    ["assertion", "agent_assertion"]
        .into_iter()
        .find(|field| arguments.contains_key(*field))
}

pub(super) fn retired_identity_refusal(field: &str) -> Value {
    json!({"error":{"code":"argument_undeclared", "field":field,
        "message":format!("argument_undeclared{{field: {field}}}"), "transmission":"not_sent"}})
}

/// The arguments map checked exactly as `secret_input::contains_secret_input`
/// checks a JSON object, without first cloning the map into a `Value`.
pub(super) fn map_contains_secret_input(value: &serde_json::Map<String, Value>) -> bool {
    value
        .iter()
        .any(|(key, child)| plexus_core::secret_input::contains_secret_entry(key, child))
}

pub(super) const CONSENT_PENDING_TEXT: &str = "Waiting for the user to approve <service> <action>. The request has gone to them. End your turn now; you will be resumed with the answer, and then you should run this same call again.";

/// Say in a refusal that the person's answer saved a lasting email rule before
/// the send was refused. The code and every other member stay as they are.
pub(super) fn with_saved_email_rule(mut reply: Value, address: &str) -> Value {
    let note = plexus_core::governance::saved_email_rule_note(address, false);
    let reason = reply["error"]["message"].as_str().unwrap_or_default();
    reply["error"]["message"] = json!(format!("{note}: {reason}"));
    reply
}

/// The person hasn't decided. Their card was closed because its "Always allow" was out of date.
const CONSENT_OUTDATED_TEXT: &str = "The approval card was closed before the person answered, because a permission that it offered had been removed. Nothing was sent. Make the same call again to ask with a new card.";

pub(super) fn denial_response(denial: &plexus_core::Denial) -> Value {
    if let plexus_core::Denial::AfterSavedEmailRule { address, denial } = denial {
        return with_saved_email_rule(denial_response(denial), address);
    }
    if let Some((message, retryable, why)) =
        plexus_core::mail_limit::refusal_details(denial.reason_code())
    {
        return crate::app_causes::RefusalCause::before_change(why).reply(
            json!({"error": {
                "code": denial.reason_code(), "message": message, "retryable": retryable,
                "transmission": "not_sent"
            }}),
            None,
        );
    }
    if let plexus_core::Denial::AgentMove(gate) = denial {
        return crate::facade::bot_move_refusal(gate);
    }
    if matches!(denial, plexus_core::Denial::EmailSendCardRequired) {
        return json!({"error":{"code":"consent_unavailable","message":"Review and approve this email on its Send card.","transmission":"not_sent"}});
    }
    if matches!(
        denial,
        plexus_core::Denial::Policy(plexus_core::PolicyDenial::TargetDeclarationChanged)
    ) {
        return json!({"error": {"code": denial.reason_code(),
            "message": "The card's choices changed. Retry with a new call key to ask again.",
            "retryable": true, "transmission": "not_sent"}});
    }
    if matches!(
        denial,
        plexus_core::Denial::FederatedPairingEnded
            | plexus_core::Denial::FederatedLivenessUnavailable
    ) {
        return json!({"error": {"code": denial.reason_code(), "message": denial.reason_code(),
            "retryable": matches!(denial, plexus_core::Denial::FederatedLivenessUnavailable),
            "transmission": "not_sent"}});
    }
    if let plexus_core::Denial::AccessPending {
        elicitation_id,
        service,
        action,
    } = denial
    {
        let text = CONSENT_PENDING_TEXT
            .replace("<service>", &plexus_core::text::refusal_echo(service))
            .replace("<action>", &plexus_core::text::refusal_echo(action));
        return json!({"error": {"code": "access_pending", "message": text, "elicitation_id": elicitation_id}});
    }
    if let plexus_core::Denial::ConsentRefused {
        code,
        elicitation_id,
    } = denial
    {
        let message = if *code == plexus_core::governance::CONSENT_OUTDATED {
            CONSENT_OUTDATED_TEXT
        } else {
            plexus_core::governance::stopped_by_the_person(code).unwrap_or(*code)
        };
        return json!({"error": {"code": code, "message": message, "elicitation_id": elicitation_id}});
    }
    if *denial == plexus_core::Denial::RequestDeadlineExceeded {
        return plexus_core::governance::request_deadline_refusal();
    }
    let mut response = json!({
        "error": {
            "code": denial.reason_code(),
            "terminal": denial.terminal(),
            "message": plexus_core::governance::stopped_by_the_person(denial.reason_code())
                .unwrap_or("governance denied the connector operation")
        }
    });
    if matches!(
        denial,
        plexus_core::Denial::Policy(plexus_core::PolicyDenial::TargetDenied)
    ) {
        response["error"]["message"] = json!(plexus_core::governance::TARGET_DENIED_MESSAGE);
    }
    if let plexus_core::Denial::Connection(plexus_core::ConnectionDenial::SignInNeeded { text }) =
        denial
    {
        response["error"]["message"] = json!(text);
        response["error"]["retryable"] = json!(false);
        response["error"]["transmission"] = json!("not_sent");
    }
    if let Some(text) = denial.sign_in_out_of_reach() {
        response["error"]["message"] = json!(text);
        response["error"]["retryable"] = json!(true);
        response["error"]["transmission"] = json!("not_sent");
    }
    if let plexus_core::Denial::PluginAccessNotCheckedYet { plugin } = denial {
        let plugin = plexus_core::text::refusal_echo(plugin);
        response["error"]["message"] = json!(format!(
            "Your access to {plugin} can't be checked at the moment, because Connected Devices \
             hasn't answered since Service Connections started. Try again in a minute."
        ));
        response["error"]["retryable"] = json!(true);
        response["error"]["transmission"] = json!("not_sent");
    }
    if matches!(denial, plexus_core::Denial::NeedsDecisionPlane(_)) {
        response["error"]["message"] =
            json!("S3/S4 execution is not active: no production decision plane is configured.");
    }
    if let plexus_core::Denial::GrantRefusal(refusal) = denial {
        response["error"]["detail"] = json!(refusal.detail());
    } else if let plexus_core::Denial::PluginAgentGrantAbsent(refusal) = denial {
        response["error"]["detail"] = json!(refusal.detail());
        if refusal.waiting_for_drain() {
            response["error"]["retryable"] = json!(true);
            response["error"]["transmission"] = json!("not_sent");
        }
        response["error"]["message"] = json!(
            "governance denied the connector operation. Ask for access on this Fonso's page."
        );
    }
    // Include the ID of the request waiting for approval in the error response
    // so the caller can identify it without searching a list of requests.
    if let plexus_core::Denial::ActionRequestCreated { request_id } = denial {
        response["error"]["request_id"] = json!(request_id);
    }
    // Name the refused argument so the caller can drop it. Only the name is
    // echoed, never the argument's value.
    if let plexus_core::Denial::ArgumentUndeclared { field }
    | plexus_core::Denial::EmailArgumentUnsupported { field } = denial
    {
        response["error"]["field"] = json!(plexus_core::text::refusal_echo(field));
    }
    if let plexus_core::Denial::EmailArgumentMisleading { field, problem } = denial {
        response["error"]["field"] = json!(field);
        response["error"]["message"] = json!(problem.advice(field));
    }
    if matches!(
        denial,
        plexus_core::Denial::EmailArgumentUnsupported { .. }
            | plexus_core::Denial::EmailArgumentMisleading { .. }
            | plexus_core::Denial::ActionUnavailable { .. }
            | plexus_core::Denial::EmailSenderUnverified
    ) {
        response["error"]["transmission"] = json!("not_sent");
    }
    if let plexus_core::Denial::ConsentUnavailable { action } = denial {
        let action = plexus_core::text::refusal_echo(action);
        response["error"]["action"] = json!(action);
        response["error"]["message"] = json!(format!(
            "consent_unavailable for action '{action}': no admissible session or consent route is available"
        ));
        response["error"]["transmission"] = json!("not_sent");
    }
    if let plexus_core::Denial::RecipientArgumentInvalid { pointer } = denial {
        response["error"]["pointer"] = json!(pointer);
    }
    if let plexus_core::Denial::ApprovalPreviewTooLong {
        action,
        length,
        limit,
    } = denial
    {
        let action = plexus_core::text::refusal_echo(action);
        response["error"]["action"] = json!(action);
        response["error"]["message"] = json!(format!("approval_preview_too_long for action '{action}': {length} bytes exceeds {limit} byte frame-body limit"));
        response["error"]["length"] = json!(length);
        response["error"]["limit"] = json!(limit);
    }
    response
}

pub(super) fn dispatch_response(outcome: DispatchOutcome) -> Value {
    #[cfg(test)]
    let outcome = remaining_tool_guard_tests::stable_dispatch_identity(outcome);
    let saved_email_rule = outcome.saved_email_rule_note();
    let service_message = outcome.service_message;
    let (transmission, result, message) = match outcome.outcome {
        TransportOutcome::Completed { response } => ("completed", response, None),
        TransportOutcome::VendorFailed { code, message } => (
            "failed",
            Some(json!({"code": code})),
            Some(
                service_message
                    .as_ref()
                    .map_or(message, |words| words.sentence()),
            ),
        ),
        TransportOutcome::OutcomeUnknown => (
            "outcome_unknown",
            None,
            Some(
                outcome
                    .unknown_cause
                    .unwrap_or("vendor outcome is unresolved")
                    .to_string(),
            ),
        ),
        TransportOutcome::NotSent { code, message } => {
            ("not_sent", Some(json!({"code": code})), Some(message))
        }
    };
    let mut body = json!({
        "result": {
            "reservation_id": outcome.reservation_id,
            "transmission": transmission,
            "retryability": match outcome.retryability {
                plexus_core::Retryability::Terminal => "terminal",
                plexus_core::Retryability::AutoRetryable => "autoretryable",
                plexus_core::Retryability::Throttle => "throttle",
            },
            "response": result
        }
    });
    if transmission == "not_sent" {
        if let Some((_, _, why)) = body["result"]["response"]["code"]
            .as_str()
            .and_then(plexus_core::mail_limit::refusal_details)
        {
            if let Some(causes) = crate::app_causes::RefusalCause::before_change(why).causes(None) {
                body["result"]["response"]["detail"] = causes.add_to_detail(None);
            }
        }
    }
    if let Some(reconciliation) = outcome.reconciliation {
        body["result"]["reconciliation"] = json!(reconciliation);
    }
    if let Some(message) = message {
        body["result"]["message"] = Value::String(match saved_email_rule {
            Some(note) => format!("{note}: {message}"),
            None => message,
        });
    }
    if let Some(words) = service_message {
        body["result"]["service_message"] = json!(words.text());
        if words.is_cut() {
            body["result"]["service_message_cut"] = json!(true);
        }
    }
    body
}

/// Report EVERY missing required field, not the first one found.
///
/// A validator holds all of its failed conditions at the moment it refuses, so
/// disclosing one throws away information it already computed. The cost lands
/// on the caller: an error that reveals one problem at a time costs a round
/// trip per discovery, and the second failure is indistinguishable from the
/// first, so the caller cannot tell whether their correction made progress.
/// That matters most for callers with no access to this source, which is every
/// agent reaching the module through the facade.
///
/// Returns `None` when nothing is missing.
pub(super) fn missing_string_fields(
    arguments: &serde_json::Map<String, Value>,
    required: &[&str],
) -> Option<Vec<String>> {
    let missing: Vec<String> = required
        .iter()
        .filter(|field| {
            arguments
                .get(**field)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
        .map(|field| (*field).to_string())
        .collect();
    (!missing.is_empty()).then_some(missing)
}

pub(super) async fn send_tool_response(
    writer: &mpsc::Sender<Frame>,
    version: u8,
    channel: u16,
    epoch: u32,
    correlation: u64,
    body: Value,
) -> Result<(), ModuleError> {
    send(
        writer,
        tool_response_frame(version, channel, epoch, correlation, &body)?,
    )
    .await
}

pub(super) fn tool_response_frame(
    version: u8,
    channel: u16,
    epoch: u32,
    correlation: u64,
    body: &Value,
) -> Result<Frame, ModuleError> {
    let body = serde_json::to_vec(body).map_err(ModuleError::Json)?;
    Frame::build_with_version(
        version,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        correlation,
        body,
    )
    .map_err(|error| ModuleError::Message(error.to_string()))
}

pub(super) async fn send_tool_error(
    writer: &mpsc::Sender<Frame>,
    version: u8,
    channel: u16,
    epoch: u32,
    correlation: u64,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    // These are fixed ingress/worker refusals, not rendered tool or program
    // results. Keep their old bytes while measuring their final legacy body.
    let reply = with_event_get_retryable(tool_error(code, message));
    let reply = if remaining_tool_guard::ENABLED {
        remaining_tool_guard::guard(None, reply.clone(), reply, false)
    } else {
        reply
    };
    send_tool_response(writer, version, channel, epoch, correlation, reply).await
}

/// The route error body `{"error": {"code", "message"}}`.
pub(super) fn tool_error(code: &str, message: &str) -> Value {
    json!({"error": {"code": code, "message": message}})
}

pub(super) fn is_event_get_call(object: &serde_json::Map<String, Value>) -> bool {
    object.get("name").and_then(Value::as_str) == Some(manifest::EVENTS_GET_TOOL)
        || (object.get("name").and_then(Value::as_str) == Some(manifest::EVENTS_TOOL)
            && object
                .get("arguments")
                .and_then(|arguments| arguments.get("op"))
                .and_then(Value::as_str)
                == Some("get"))
}

/// Event consumers retain events on transient failures, but drop terminal refusals.
/// Decorate the complete reply, rather than individual gates, so new refusals
/// always carry a boolean. Ingress errors share this helper because they can
/// precede decoding the tool name; their retry policy is the same for every tool.
pub(super) fn with_event_get_retryable(mut reply: Value) -> Value {
    if let Some(error) = reply.get_mut("error").and_then(Value::as_object_mut) {
        let retryable = matches!(
            error.get("code").and_then(Value::as_str),
            Some(
                "flow_audience_unavailable"
                    | "agent_projects_unavailable"
                    | "event_not_yet_available"
                    | "public_check_pending"
                    | "store_failure"
                    | "resource_exhausted"
                    | "route_not_bound"
                    | "request_deadline_exceeded"
                    | "internal_error"
            )
        );
        error.entry("retryable").or_insert(json!(retryable));
    }
    reply
}

/// Whether this tool call is a GitHub bot write: the `github` tool's
/// `bot_request` op, or `github_react`, which runs through the same receipt
/// path. Only those refusals carry `retry_same_nonce`; other tools never
/// claim a nonce receipt, so the field would be meaningless on them.
pub(super) fn is_bot_request_call(object: &serde_json::Map<String, Value>) -> bool {
    let name = object.get("name").and_then(Value::as_str).unwrap_or("");
    if name == manifest::GITHUB_REACT_TOOL {
        return true;
    }
    if name != manifest::GITHUB_TOOL {
        return false;
    }
    object
        .get("arguments")
        .and_then(Value::as_object)
        .and_then(|arguments| arguments.get("op"))
        .and_then(Value::as_str)
        .is_some_and(|op| op == "bot_request")
}

/// Mark a top-level `{"error": ...}` refusal of a bot write as safe to
/// retry with the same nonce. Module gates run before the facade claims any
/// receipt, so no receipt is held and resending the identical request is safe.
pub(super) fn with_bot_retry_flag(mut reply: Value) -> Value {
    if let Some(error) = reply.get_mut("error") {
        if error.is_object() && error.get("retry_same_nonce").is_none() {
            error["retry_same_nonce"] = json!(true);
        }
    }
    reply
}

pub(super) fn diagnostic_label(value: &str) -> String {
    let (kept, cut) = plexus_core::text::prefix_within_chars(value, 128);
    let mut label: String = kept.chars().flat_map(char::escape_default).collect();
    if cut {
        label.push_str("...");
    }
    label
}

// On routes that negotiated tool-result/v1, web search replies drop the legacy
// result/error members. Enabled once core's web search readers read
// structuredContent/isError/errorCode (core 0493ea5e25); set it back to false
// if a negotiated consumer turns out to read only the legacy members.
pub(super) const CORE_WEB_SEARCH_TOOL_RESULT_V1_READER_READY: bool = true;

pub(super) fn with_call_tool_result_with_repo(
    tool: Option<&str>,
    reply: Value,
    code_search_repo: Option<&str>,
    reads_tool_result_v1: bool,
) -> Value {
    with_call_tool_result_for_route(
        tool,
        reply,
        code_search_repo,
        reads_tool_result_v1,
        CORE_WEB_SEARCH_TOOL_RESULT_V1_READER_READY,
    )
}

/// Full envelopes remain JSON text for relays. Large catalog listings, lists of
/// watches and `events_get` replies keep their full legacy result but summarize
/// text and omit `structuredContent`.
///
/// Model-facing callers, such as Broca routing a model's tool call here, read
/// only `content[].text`, `structuredContent` and `isError`; relays that
/// decode the reply themselves, such as prefrontal's web search relay and
/// AFT's gh-shim relay, read `result`/`error`. Web search keeps these members
/// for Prefrontal's relay until Core's reader is ready, then omits them only on
/// negotiated routes; code search has no legacy-envelope consumer.
/// A success normally adds `content`, `isError: false` and `structuredContent`
/// (a copy of `result`, when it is a JSON object, as MCP requires). For web search the
/// text is a readable listing, and code search renders its parsed matches.
/// For other tools the text is the WHOLE facade
/// reply as JSON, not just `result`, because relays that predate these fields
/// (AFT's gh-shim `facade_reply`) unwrap a JSON text block as the complete
/// reply and then read `result.status` and `repo_binding_generation` from it.
/// A refusal adds `content` and `isError: true`. Web search retains Prefrontal's
/// web search relay wording so moving providers does not change model text.
/// For other tools, typed grant refusals carry
/// the full envelope as JSON text, so a relay that rebuilds the reply from
/// that text (as the gh-shim does above) still reads the refusal's detail;
/// other refusals retain the code, message, retry delay and field in one line.
///
/// What may be disclosed does not change: the text is rendered only from the
/// `result` or `error` value already in this reply, never from anything wider
/// such as a vendor error body the handler kept out of it.
///
/// Management-surface replies (`{method, params}`) do not pass through here;
/// the operator's admin client reads them as they are.
pub(super) fn with_call_tool_result_for_route(
    tool: Option<&str>,
    mut reply: Value,
    code_search_repo: Option<&str>,
    reads_tool_result_v1: bool,
    core_web_search_reader_ready: bool,
) -> Value {
    let pure_web_search = tool == Some(manifest::WEB_SEARCH_TOOL)
        && core_web_search_reader_ready
        && reads_tool_result_v1;
    if reply["error"]["code"] == "access_pending" && !pure_web_search {
        let text = reply["error"]["message"].as_str().unwrap_or_default();
        let body = json!({
            "content": text_content(text.to_string()),
            "isError": true,
            "structuredContent": {"success": false, "code": "access_pending", "message": text, "text": text, "elicitation_id": reply["error"]["elicitation_id"]}
        });
        if matches!(
            tool,
            Some(manifest::WEB_SEARCH_TOOL | manifest::CODE_SEARCH_TOOL)
        ) {
            use cortexkit_role_tool_provider::result::{
                model_visible_bytes, model_visible_lines, ToolResult,
            };
            let typed = serde_json::from_value::<ToolResult>(body.clone()).ok();
            if reply_guard::legacy_body_bytes(&body) > 48 * 1024
                || reply_guard::legacy_body_lines(&body) > 1900
                || typed.as_ref().is_none_or(|value| {
                    model_visible_bytes(value) > 48 * 1024 || model_visible_lines(value) > 1900
                })
            {
                let message = "plexus could not produce a valid tool-result/v1 result";
                return search_content_result(
                    tool.unwrap(),
                    tool_error("invalid_answer", message),
                    code_search_repo,
                    reply_guard::EffectiveFormat::Legacy,
                );
            }
        }
        return body;
    }
    if let Some(tool @ (manifest::WEB_SEARCH_TOOL | manifest::CODE_SEARCH_TOOL)) = tool {
        let format = if pure_web_search {
            reply_guard::EffectiveFormat::ToolResultV1
        } else {
            reply_guard::EffectiveFormat::Legacy
        };
        return search_content_result(tool, reply, code_search_repo, format);
    }
    if let Some(error) = reply.get("error") {
        let text = if error.get("detail").is_some() {
            pretty_json(&reply)
        } else {
            refusal_text(error)
        };
        reply["content"] = text_content(text);
        reply["isError"] = Value::Bool(true);
        return reply;
    }
    let Some(result) = reply.get("result") else {
        return reply;
    };
    let listing = tool == Some(manifest::CATALOG_TOOL)
        && ["actions", "apps"]
            .into_iter()
            .any(|key| result[key].is_array());
    let bounded_listing = listing && !json_fits(&reply, reply_guard::DATA_REPLY_LIMIT_BYTES);
    if !bounded_listing {
        let structured = result.is_object().then(|| result.clone());
        reply["content"] = text_content(pretty_json(&reply));
        if let Some(structured) = structured {
            reply["structuredContent"] = structured;
        }
    }
    reply["isError"] = Value::Bool(false);

    // Measure the rendered event or list of watches, including the escaped JSON in
    // the text block. Keep the legacy result intact; the guard still checks the final size.
    let event_get = tool == Some(manifest::EVENTS_GET_TOOL);
    let watches = (tool == Some(manifest::EVENTS_TOOL))
        .then(|| reply["result"]["subscriptions"].as_array().map(Vec::len))
        .flatten();
    let bounded = bounded_listing
        || ((event_get || watches.is_some()) && !reply_guard::EffectiveFormat::Legacy.fits(&reply));
    if bounded {
        let result = &reply["result"];
        let summary = if event_get {
            format!(
                "Large event: event_key={}, event_name={}, body size={} bytes. The full body is in result.",
                result["event_key"].as_str().unwrap_or_default(),
                result["event_name"].as_str().unwrap_or_default(),
                result["body"].as_str().map_or(0, str::len),
            )
        } else if let Some(watches) = watches {
            format!(
                "{watches} watches. The full list is in result; name a connection or a subscription_id for a shorter one."
            )
        } else {
            json!({"result":{"summary":"Listing is large; read result for full data."}}).to_string()
        };
        if let Some(fields) = reply.as_object_mut() {
            fields.insert("content".to_string(), text_content(summary));
            fields.remove("structuredContent");
        }
    }
    reply
}

/// The whole reply of `github.read.bulk`. It goes to a program, AFT's GitHub command relay (its
/// `gh` shim), which reads `result` or `error`. So a success has GitHub's body only once: the
/// daemon delivers 4 MiB at most, and the copies that MCP clients need would take it three times.
pub(super) fn bulk_read_reply(reply: Value) -> Value {
    const LIMIT: usize = subc_protocol::MAX_DELIVERED_FRAME_LEN - subc_protocol::HEADER_LEN - 1024;
    // GitHub's body is already limited, but quotes and line breaks grow when they are escaped.
    let mut reply = if json_fits(&reply, LIMIT) {
        reply
    } else {
        crate::facade::bot_read_reply(Err(
            plexus_core::github::reads::bot::BotReadError::ResponseTooLarge,
        ))
    };
    if crate::federated::is_admission_refusal(&reply) {
        return reply;
    }
    if reply.get("error").is_some() {
        return with_call_tool_result_with_repo(
            Some(manifest::GITHUB_READ_TOOL),
            reply,
            None,
            false,
        );
    }
    reply["isError"] = Value::Bool(false);
    reply
}

pub(super) fn json_fits(value: &impl serde::Serialize, limit: usize) -> bool {
    struct BoundedSize(usize);
    impl std::io::Write for BoundedSize {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.0 {
                return Err(std::io::Error::other("JSON size limit"));
            }
            self.0 -= bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(BoundedSize(limit), value).is_ok()
}

pub(super) fn search_content_result(
    tool: &str,
    mut legacy: Value,
    code_search_repo: Option<&str>,
    format: reply_guard::EffectiveFormat,
) -> Value {
    let found = legacy
        .pointer("/result/results")
        .and_then(Value::as_array)
        .map(Vec::len);
    loop {
        if let Some(body) = fitting_search_content(tool, &legacy, code_search_repo, format, found) {
            return body;
        }
        if tool == manifest::WEB_SEARCH_TOOL {
            if let Some(results) = legacy
                .pointer_mut("/result/results")
                .and_then(Value::as_array_mut)
            {
                if results.pop().is_some() {
                    let shown = results.len();
                    let found = found.unwrap_or(shown);
                    legacy["result"]["results_shown"] = json!(shown);
                    legacy["result"]["results_found"] = json!(found);
                    legacy["result"]["results_omitted"] = json!(found - shown);
                    continue;
                }
            }
        } else if let Some(body) = longest_fitting_code_search(&legacy, |shorter| {
            fitting_search_content(tool, shorter, code_search_repo, format, found)
        }) {
            return body;
        }
        let message = "plexus could not produce a valid tool-result/v1 result";
        use cortexkit_role_tool_provider::result::{ContentPart, ToolResult};
        let error = tool_error("invalid_answer", message);
        let mut result =
            ToolResult::new(vec![ContentPart::text(message)]).with_error("invalid_answer");
        let pure_web_search = tool == manifest::WEB_SEARCH_TOOL
            && matches!(format, reply_guard::EffectiveFormat::ToolResultV1);
        if pure_web_search {
            result = result.with_structured_content(error["error"].as_object().unwrap().clone());
        }
        let mut body = serde_json::to_value(result).expect("bounded search refusal serializes");
        if tool == manifest::WEB_SEARCH_TOOL && !pure_web_search {
            body["error"] = error["error"].clone();
        }
        return body;
    }
}

/// Who refused a call on purpose, so that nobody takes the tool for a broken one. A missing
/// permission or sign-in is no such decision, and neither is a card that nobody could be shown.
pub(super) fn refused_by(code: &str) -> Option<cortexkit_role_tool_provider::result::RefusedBy> {
    use cortexkit_role_tool_provider::result::RefusedBy;
    match code {
        "consent_denied" => Some(RefusedBy::Person),
        "consent_expired" | "approval_expired" => Some(RefusedBy::NoAnswer),
        "policy_blocked"
        | "target_denied"
        | "resource_filter_value_denied"
        | "spend_limit_reached" => Some(RefusedBy::Policy),
        _ => None,
    }
}

/// The finished search reply, if it is valid and within the limits.
pub(super) fn fitting_search_content(
    tool: &str,
    legacy: &Value,
    code_search_repo: Option<&str>,
    format: reply_guard::EffectiveFormat,
    found: Option<usize>,
) -> Option<Value> {
    use cortexkit_role_tool_provider::result::{
        model_visible_bytes, model_visible_lines, validate, ToolResult,
    };
    const BYTE_BUDGET: usize = 48 * 1024;
    const LINE_BUDGET: usize = 1900;
    let body =
        search_content_result_unbounded(tool, legacy.clone(), code_search_repo, format, found);
    let typed = serde_json::from_value::<ToolResult>(body.clone()).ok();
    let fits = reply_guard::legacy_body_bytes(&body) <= BYTE_BUDGET
        && reply_guard::legacy_body_lines(&body) <= LINE_BUDGET
        && typed.as_ref().is_some_and(|result| {
            validate(result).is_ok()
                && model_visible_bytes(result) <= BYTE_BUDGET
                && model_visible_lines(result) <= LINE_BUDGET
        });
    fits.then_some(body)
}

/// Shorten a code search that doesn't fit to as many of its first lines as
/// `fitting` takes. A further line only makes the reply larger, so the place
/// to cut is found by halving instead of building the reply once for each line.
fn longest_fitting_code_search(
    legacy: &Value,
    fitting: impl Fn(&Value) -> Option<Value>,
) -> Option<Value> {
    let total: usize = legacy
        .pointer("/result/matches")?
        .as_array()?
        .iter()
        .filter_map(|hit| hit.get("lines")?.as_array())
        .map(Vec::len)
        .sum();
    let mut longest = None;
    // Every count below `untried` fits; `too_long` and every count above don't.
    let (mut untried, mut too_long) = (0, total);
    while untried < too_long {
        let kept = untried + (too_long - untried) / 2;
        match fitting(&first_code_lines(legacy, kept)) {
            Some(body) => {
                longest = Some(body);
                untried = kept + 1;
            }
            None => too_long = kept,
        }
    }
    longest
}

/// A code search with only its first `kept` lines, marked as truncated. A
/// match without a line left says nothing, so it goes.
fn first_code_lines(legacy: &Value, mut kept: usize) -> Value {
    let mut shorter = legacy.clone();
    shorter["result"]["truncated"] = json!(true);
    if let Some(matches) = shorter
        .pointer_mut("/result/matches")
        .and_then(Value::as_array_mut)
    {
        matches.retain_mut(|hit| {
            let Some(lines) = hit.get_mut("lines").and_then(Value::as_array_mut) else {
                return false;
            };
            lines.truncate(kept);
            kept -= lines.len();
            !lines.is_empty()
        });
    }
    shorter
}

fn search_content_result_unbounded(
    tool: &str,
    mut legacy: Value,
    code_search_repo: Option<&str>,
    format: reply_guard::EffectiveFormat,
    found: Option<usize>,
) -> Value {
    use cortexkit_role_tool_provider::result::{ContentPart, RefusedReply, ToolResult};
    let pure_web_search = tool == manifest::WEB_SEARCH_TOOL
        && matches!(format, reply_guard::EffectiveFormat::ToolResultV1);
    let result = if let Some(error) = legacy.get("error") {
        let text = if tool == manifest::WEB_SEARCH_TOOL {
            web_search_refusal_text(error)
        } else if error.get("detail").is_some() {
            pretty_json(&legacy)
        } else {
            refusal_text(error)
        };
        let code = if tool == manifest::WEB_SEARCH_TOOL {
            web_search_text_field(error, "code").unwrap_or("unknown")
        } else {
            error.get("code").and_then(Value::as_str).unwrap_or("error")
        };
        let mut result = ToolResult::new(vec![ContentPart::text(text)]).with_error(code);
        if let Some(by) = refused_by(code) {
            result = result.with_refused(RefusedReply::new(by));
        }
        if pure_web_search {
            if let Some(error) = error.as_object() {
                result = result.with_structured_content(error.clone());
            }
        }
        result
    } else {
        let mut parsed = legacy.get("result").cloned().unwrap_or(Value::Null);
        let text = if tool == manifest::WEB_SEARCH_TOOL {
            let (text, shown) = web_search_text(&parsed, found);
            if let Some(results) = parsed.get_mut("results").and_then(Value::as_array_mut) {
                let found = results.len();
                if shown < found {
                    results.truncate(shown);
                    parsed["results_shown"] = json!(shown);
                    parsed["results_found"] = json!(found);
                    parsed["results_omitted"] = json!(found - shown);
                    // Core's web_search relay renders the appended legacy
                    // `result`, not this text, so it must carry the same
                    // shown subset or the head still gets every result.
                    legacy["result"] = parsed.clone();
                }
            }
            text
        } else {
            serde_json::from_value::<plexus_core::code_search::CodeSearchResponse>(parsed.clone())
                .ok()
                .map(|response| {
                    plexus_core::code_search::reply::render_with_repo_filter(
                        &response,
                        code_search_repo,
                    )
                })
                .unwrap_or_else(|| pretty_json(&legacy))
        };
        let mut result = ToolResult::new(vec![ContentPart::text(text)]);
        result.is_error = Some(false);
        if let Some(parsed) = parsed.as_object() {
            result = result.with_structured_content(parsed.clone());
        }
        result
    };
    let mut body = serde_json::to_value(&result).expect("search ToolResult serializes");
    if tool == manifest::WEB_SEARCH_TOOL && !pure_web_search {
        for key in ["result", "error"] {
            if let Some(value) = legacy.get(key) {
                body.as_object_mut()
                    .unwrap()
                    .insert(key.into(), value.clone());
            }
        }
    }
    body
}

/// A `CallToolResult` content list holding one text block.
fn text_content(text: String) -> Value {
    json!([{"type": "text", "text": text}])
}

pub(super) fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

/// One line naming a refusal: `code: message`, then the retry delay in whole
/// seconds (rounded up) when the error states one that its message doesn't
/// already say, then the refused field when it names one. A model reading only this text can still tell that the
/// call failed, why, and when it may try again.
pub(super) fn refusal_text(error: &Value) -> String {
    let code = error.get("code").and_then(Value::as_str).unwrap_or("error");
    let mut text = match error.get("message").and_then(Value::as_str) {
        Some(message) => format!("{code}: {message}"),
        None => code.to_string(),
    };
    let message_names_the_delay = text.contains("; try again in ");
    if let Some(retry_after_ms) = error
        .get("retry_after_ms")
        .and_then(Value::as_u64)
        .filter(|_| !message_names_the_delay)
    {
        text.push_str(&format!(
            " (retry after {} s)",
            retry_after_ms.div_ceil(1_000)
        ));
    }
    if let Some(field) = error.get("field").and_then(Value::as_str) {
        text.push_str(&format!(" field: {field}"));
    }
    text
}

/// The text a model reads for a web search: a count line, then each result
/// numbered with title, url, publication day and excerpt. Until this moved
/// here, Prefrontal (the agent runtime) authored the web_search tool and
/// rendered this same text from plexus's reply. Ordinary replies stay identical;
/// larger replies stop at a whole result and disclose how many were omitted.
fn web_search_text(result: &Value, found: Option<usize>) -> (String, usize) {
    let cached = result.get("cached").and_then(Value::as_bool) == Some(true);
    let cached_note = if cached { " (cached)" } else { "" };
    let results = result
        .get("results")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let found = found.unwrap_or(results.len());
    if found == 0 {
        return (format!("No web results{cached_note}."), 0);
    }
    let noun = if found == 1 { "result" } else { "results" };
    let mut text = format!("{found} web {noun}{cached_note}:");
    for (index, item) in results.iter().enumerate() {
        let mut entry = format!(
            "\n\n{}. {}",
            index + 1,
            web_search_text_field(item, "title")
                .map(web_search_collapse_whitespace)
                .unwrap_or_else(|| "(untitled)".to_string())
        );
        if let Some(url) = web_search_text_field(item, "url") {
            entry.push_str(&format!("\n   {url}"));
        }
        if let Some(published) = web_search_text_field(item, "published_at") {
            // RFC 3339 timestamps carry precision the model does not need;
            // show only the publication day.
            let day = published.split('T').next().unwrap_or(published);
            entry.push_str(&format!("\n   Published {day}"));
        }
        if let Some(excerpt) = web_search_text_field(item, "excerpt") {
            entry.push_str(&format!("\n   {}", web_search_collapse_whitespace(excerpt)));
        }
        text.push_str(&entry);
    }
    if results.len() < found {
        text.push_str(&format!("\n\nShown {} of {found} results found; the rest were left out to keep the reply under the size limit.", results.len()));
    }
    (text, results.len())
}

fn web_search_text_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn web_search_collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn web_search_wait_words(retry_after_ms: u64) -> String {
    let seconds = retry_after_ms.div_ceil(1_000).max(1);
    let (minutes, rest) = (seconds / 60, seconds % 60);
    let unit = |count: u64, one: &str| {
        if count == 1 {
            format!("1 {one}")
        } else {
            format!("{count} {one}s")
        }
    };
    match (minutes, rest) {
        (0, _) => unit(rest, "second"),
        (_, 0) => unit(minutes, "minute"),
        _ => format!("{} {}", unit(minutes, "minute"), unit(rest, "second")),
    }
}

fn web_search_refusal_text(error: &Value) -> String {
    let code = web_search_text_field(error, "code").unwrap_or("unknown");
    let message = web_search_text_field(error, "message").unwrap_or("no detail given");
    let backend = web_search_text_field(error, "backend").unwrap_or("the search backend");
    let head = format!("web_search was refused ({code}):");
    // The message of a search whose approval is kept names the exact next call.
    if web_search_text_field(error, "resume_id").is_some() {
        return format!("{head} {message}");
    }
    match code {
        "rate_limited" => match error.get("retry_after_ms").and_then(Value::as_u64) {
            Some(retry_after_ms) => format!(
                "{head} the web search rate limit is reached. Retry in {} (retry_after_ms {retry_after_ms}).",
                web_search_wait_words(retry_after_ms)
            ),
            None => format!("{head} the web search rate limit is reached. Retry in a minute."),
        },
        "invalid_query" => {
            let field = web_search_text_field(error, "field").unwrap_or("an argument");
            format!("{head} the `{field}` argument is not valid. Correct it and search again.")
        }
        "web_search_code_lookup" | "spend_approval_pending" | "spending_unsettled" => {
            format!("{head} {message}")
        }
        // Whole sentences already say what happened and when to try again.
        "spend_check_unavailable" if message.ends_with('.') => format!("{head} {message}"),
        "invalid_request" if message.ends_with('.') => format!("{head} {message}"),
        // A sentence of its own says that no provider is connected, which no
        // grant repairs.
        "web_search_not_granted" if message.ends_with('.') => format!("{head} {message}"),
        "web_search_not_granted" => format!(
            "{head} plexus grants no web search backend to the calling module. An operator must grant it; retrying fails the same way until then."
        ),
        "agent_not_granted" => format!(
            "{head} plexus holds no web search grant for this Fonso. An operator must grant it; retrying fails the same way until then."
        ),
        "backend_unavailable" => {
            format!("{head} {backend} is unavailable right now. Retry in a little while.")
        }
        "backend_quarantined" => format!(
            "{head} {backend} is quarantined pending operator review; retrying fails the same way until an operator clears it."
        ),
        "backend_ambiguous" => format!(
            "{head} more than one plexus connection could serve this search, and plexus will not pick whose account pays. An operator must leave one; retrying fails the same way until then."
        ),
        _ => {
            let retry = if error.get("retryable").and_then(Value::as_bool) == Some(true) {
                " Retry shortly."
            } else {
                ""
            };
            let stop = if message.ends_with('.') { "" } else { "." };
            format!("{head} {message}{stop}{retry}")
        }
    }
}

pub(super) async fn send(writer: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), ModuleError> {
    writer
        .send(frame)
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".to_string()))
}

#[cfg(test)]
mod local_card_reply_tests {
    use super::*;

    #[test]
    fn a_missing_sign_in_is_told_in_its_own_sentence() {
        use plexus_core::{ConnectionDenial, Denial};
        let reply = denial_response(&Denial::Connection(ConnectionDenial::SignInNeeded {
            text: "Notion needs a sign-in.".into(),
        }));
        assert_eq!(
            reply,
            json!({"error": {"code": "sign_in_needed", "message": "Notion needs a sign-in.",
                "terminal": true, "retryable": false, "transmission": "not_sent"}})
        );
        assert_eq!(
            refusal_text(&reply["error"]),
            "sign_in_needed: Notion needs a sign-in."
        );
    }

    #[test]
    fn stale_offer_is_retryable_without_transmission() {
        use plexus_core::{Denial, PolicyDenial};
        let reply = denial_response(&Denial::Policy(PolicyDenial::TargetDeclarationChanged));
        assert_eq!(reply["error"]["code"], "target_declaration_changed");
        assert_eq!(reply["error"]["retryable"], true);
        assert_eq!(reply["error"]["transmission"], "not_sent");
    }
}
