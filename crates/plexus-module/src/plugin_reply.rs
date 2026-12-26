//! Plugin tool replies always use `tool-result/v1`.
//!
//! Every plugin tool's catalog entry declares `result_format:
//! "tool-result/v1"`. Route capabilities are not required for this format.
//! A plugin call's reply is built here from the facade reply. A success carries only
//! the vendor's answer, without Plexus's dispatch record. A failure is
//! `isError` with Plexus's refusal code, and its `structuredContent` keeps the
//! refusal's members, including the retry facts. A call that a person or a rule
//! stopped also has `refused`. Non-plugin tools use their own reply formats.
//!
//! The MCP transport has already decoded the vendor's CallToolResult: it
//! keeps the vendor's `structuredContent`, else the JSON held in a single text
//! block, else the whole result. So a structured answer's `content` is one
//! text block with its compact JSON, rebuilt here, and only a prose answer
//! keeps the vendor's own content. A vendor's own tool error is the refusal
//! `mcp_tool_error`. Its message quotes the vendor where the vendor's text may
//! be passed on (`plexus_core::service_message`), and `service_message` holds
//! that text alone. Everywhere else the message is a fixed one.

use super::*;
use crate::answer_shape::Shape;
use crate::tool_provider::{AnswerLearning, PluginTool};
use cortexkit_role_tool_provider::result::{validate, ToolResult, MAX_RESULT_BYTES};

/// The vendor answer of a call that completed, or `None` for a refusal or
/// a dispatch that did not complete.
fn completed(facade: &Value) -> Option<&Value> {
    let result = facade.get("result")?;
    (result.get("transmission").and_then(Value::as_str) == Some("completed"))
        .then(|| result.get("response").unwrap_or(&Value::Null))
}

/// The `content` of the vendor's own CallToolResult, when the transport kept
/// the whole result because it found no structured answer in it.
fn vendor_content(answer: &Value) -> Option<&Value> {
    let fields = answer.as_object()?;
    let content = fields.get("content")?;
    let parts = content.as_array()?;
    (fields
        .keys()
        .all(|key| matches!(key.as_str(), "content" | "isError" | "_meta"))
        && parts
            .iter()
            .all(|part| part.get("type").is_some_and(Value::is_string)))
    .then_some(content)
}

/// The structured answer a program reads from a completed call: a JSON object
/// the transport decoded from the vendor's reply. A prose answer, or one that
/// is not an object, has none.
pub(super) fn structured_answer(facade: &Value) -> Option<&Value> {
    completed(facade).filter(|answer| answer.is_object() && vendor_content(answer).is_none())
}

fn valid(body: &Value) -> bool {
    serde_json::from_value::<ToolResult>(body.clone())
        .ok()
        .is_some_and(|result| validate(&result).is_ok())
}

/// The `tool-result/v1` body for one plugin call's facade reply.
pub(super) fn tool_result(facade: &Value) -> Value {
    // A held call has no outcome yet, only the words for the time until then.
    if facade.get("held").is_some() {
        return facade.clone();
    }
    let (body, transmission) = match completed(facade) {
        Some(answer) => (success(answer), "completed".to_owned()),
        None => {
            let body = failure(facade);
            let transmission = body
                .pointer("/structuredContent/transmission")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_owned();
            (body, transmission)
        }
    };
    // The contract bounds a whole tool-result/v1 reply, structured content
    // included. Refuse by name rather than cut the answer.
    if serde_json::to_vec(&body).map_or(true, |bytes| bytes.len() >= MAX_RESULT_BYTES) {
        let message = if transmission == "completed" {
            "The operation completed, but its output was too large to return and was discarded."
        } else {
            "The refusal was too large to return; the operation remains refused."
        };
        return reply_guard::fallback(
            reply_guard::EffectiveFormat::ToolResultV1,
            message,
            reply_guard::ExecutionState {
                transmission: &transmission,
            },
        )
        .expect("the fixed too-large reply fits");
    }
    body
}

fn success(answer: &Value) -> Value {
    if let Some(content) = vendor_content(answer) {
        let body = json!({"content": content, "isError": false});
        if valid(&body) {
            return body;
        }
    }
    let mut body = json!({
        "content": [{"type": "text", "text": answer.to_string()}],
        "isError": false,
    });
    if vendor_content(answer).is_none() && answer.is_object() {
        body["structuredContent"] = answer.clone();
    }
    body
}

fn failure(facade: &Value) -> Value {
    let (error, text) = if let Some(error) = facade.get("error") {
        let text = if error["code"] == "access_pending" {
            // The legacy body shows only the waiting text; keep it.
            error["message"].as_str().unwrap_or_default().to_owned()
        } else if error.get("detail").is_some() {
            pretty_json(facade)
        } else {
            refusal_text(error)
        };
        (error.clone(), text)
    } else if let Some(result) = facade.get("result") {
        // A dispatch that did not complete. Its record moves into the
        // error, so the caller still sees whether anything was sent.
        let transmission = result["transmission"].as_str().unwrap_or("outcome_unknown");
        let code = result
            .pointer("/response/code")
            .and_then(Value::as_str)
            .unwrap_or(transmission);
        let mut error = json!({"code": code});
        for member in [
            "message",
            "service_message",
            "service_message_cut",
            "transmission",
            "retryability",
            "reservation_id",
            "reconciliation",
        ] {
            if let Some(value) = result.get(member) {
                error[member] = value.clone();
            }
        }
        let text = refusal_text(&error);
        (error, text)
    } else {
        let message = "plexus could not produce a valid tool-result/v1 result";
        (
            json!({"code": "invalid_answer", "message": message}),
            message.to_owned(),
        )
    };
    let code = error
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("invalid_answer");
    let mut body = json!({
        "content": [{"type": "text", "text": text}],
        "isError": true,
        "errorCode": code,
    });
    if let Some(by) = refused_by(code) {
        body["refused"] = json!({"by": by});
    }
    if error.is_object() {
        body["structuredContent"] = error;
    }
    if !valid(&body) {
        // Only a refusal code outside the contract's snake_case grammar gets
        // here. The refusal's own members stay in structuredContent.
        body["errorCode"] = json!("invalid_answer");
    }
    body
}

/// Learn a server-listed plugin tool's answer outline from one facade reply.
/// Only a completed call with a structured answer teaches anything, and the
/// store is written only when the outline the tool's description shows would
/// change.
pub(super) fn learn(state: &ModuleState, tool: &PluginTool, facade: &Value) {
    let AnswerLearning::Learning(known) = &tool.learning else {
        return;
    };
    let Some(answer) = structured_answer(facade) else {
        return;
    };
    let seen = Shape::of(answer);
    if let Some(known) = known {
        if known.outline() == known.clone().merge(seen.clone()).outline() {
            return;
        }
    }
    let learned = state.store().learn_server_tool_answer_shape(
        plexus_core::storage::catalog_plugins::OWNER,
        &tool.connection,
        &tool.action,
        |stored| {
            let stored = stored.and_then(|text| serde_json::from_str::<Shape>(text).ok());
            let merged = match &stored {
                Some(stored) => stored.clone().merge(seen),
                None => seen,
            };
            if stored.is_some_and(|stored| stored.outline() == merged.outline()) {
                return None;
            }
            serde_json::to_string(&merged).ok()
        },
    );
    match learned {
        // Publish the new description now rather than on the next refresh.
        Ok(true) => {
            state.runtime.plugin_tools.refresh(state.store());
        }
        Ok(false) => {}
        Err(error) => tracing::warn!(
            target: "catalog",
            action = %tool.action,
            %error,
            "could not record the answer outline of a plugin action"
        ),
    }
}

#[cfg(test)]
#[path = "plugin_reply_tests.rs"]
mod tests;
