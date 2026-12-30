//! Stateless Streamable HTTP (MCP 2026-07-28) and era selection.

use base64::{engine::general_purpose::STANDARD, Engine as _};

use super::{
    approval::{self, CallApproval, Unanswerable},
    attempt_error, client_info, finish_rpc_reply, json_rpc_request, param_headers,
    poisoned_lock_error, reset_session, AttemptError, BeforeSend, ConnectionEntry, HttpReply,
    McpCallError, McpRemoteConfig, McpRemoteError, McpRemoteTransport, ResolvedCredential,
    RpcResponse, MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_JUNE,
};
use crate::transport::VendorApprovalEvent;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

const VERSION: &str = "2026-07-28";
/// How long a server counts as speaking no protocol we know. It may have
/// answered so only while it was being updated, and nothing else asks again.
const INCOMPATIBLE_FOR: Duration = Duration::from_secs(5 * 60);
const HEADER_MISMATCH: i64 = -32020;
const MISSING_CLIENT_CAPABILITY: i64 = -32021;
const UNSUPPORTED_VERSION: i64 = -32022;
const METHOD_NOT_FOUND: i64 = -32601;

pub(super) enum WireMode<'a> {
    Legacy,
    Modern(&'a HeaderMap),
    Probe,
}

#[derive(Clone, Copy)]
enum Era {
    Legacy(&'static str),
    Modern,
    Incompatible,
}

#[derive(Clone, Copy)]
struct Learned {
    era: Era,
    at: Instant,
}

/// Keep the era separate from the idle-swept client and session. The connection
/// ID matches the pool key, and the endpoint prevents a replaced config from
/// reusing an era learned at a different server.
#[derive(Default)]
pub(super) struct EraCache {
    entries: Mutex<HashMap<String, HashMap<String, Learned>>>,
    next_probe_id: AtomicU64,
}

impl EraCache {
    /// Ask this server again before the next request.
    pub(super) fn forget(&self, connection: &str, endpoint: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            if let Some(endpoints) = entries.get_mut(connection) {
                endpoints.remove(endpoint);
            }
        }
    }

    pub(super) fn forget_connection(&self, connection: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(connection);
        }
    }
}

impl McpRemoteTransport {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rpc(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        body: Value,
        credential: &ResolvedCredential,
        input_schema: Option<&Value>,
        approval: Option<&CallApproval<'_>>,
        mail_check: Option<&mut BeforeSend<'_>>,
    ) -> Result<RpcResponse, McpCallError> {
        let cached = self
            .eras
            .entries
            .lock()
            .map_err(|_| before_call(poisoned_lock_error()))?
            .get(connection)
            .and_then(|endpoints| endpoints.get(&config.endpoint))
            .filter(|known| {
                !matches!(known.era, Era::Incompatible)
                    || state.clock.now().saturating_duration_since(known.at) < INCOMPATIBLE_FOR
            })
            .map(|known| known.era);
        let era = match cached {
            Some(era) => era,
            None => self.probe_era(connection, state, config, credential)?,
        };
        match era {
            Era::Legacy(version) => {
                self.rpc_with_reconnect(state, config, body, credential, version, mail_check)
            }
            Era::Modern => {
                let original = approval.map(|_| body.clone());
                let reply = self.modern_rpc(
                    connection,
                    state,
                    config,
                    body,
                    credential,
                    input_schema,
                    mail_check,
                );
                match (reply, approval, original) {
                    (
                        Err(McpCallError::ServerInputRequired(result)),
                        Some(approval),
                        Some(body),
                    ) => self.answer_approval(
                        connection,
                        state,
                        config,
                        &body,
                        credential,
                        input_schema,
                        &result,
                        approval,
                    ),
                    (reply, _, _) => reply,
                }
            }
            Era::Incompatible => Err(before_call(McpRemoteError::UnsupportedProtocol)),
        }
    }

    /// Answer a vendor's approval request once with "allow once", or end the
    /// call. See [`approval`] for when an answer is allowed.
    #[allow(clippy::too_many_arguments)]
    fn answer_approval(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        body: &Value,
        credential: &ResolvedCredential,
        input_schema: Option<&Value>,
        result: &Value,
        approval: &CallApproval<'_>,
    ) -> Result<RpcResponse, McpCallError> {
        let action = body["params"]["name"].as_str().unwrap_or_default();
        let refuse =
            |reason: Unanswerable, key: Option<&str>| -> Result<RpcResponse, McpCallError> {
                tracing::warn!(
                    target: "transport",
                    %action,
                    reason = reason.code(),
                    input_request = %key.map_or_else(|| "-".to_string(), approval::key_for_log),
                    "vendor approval request refused"
                );
                // Every other reason means the vendor asked something no card
                // could show honestly, so only this one is reported apart.
                approval.record.record(match reason {
                    Unanswerable::NoConsent => VendorApprovalEvent::NeedsConsent,
                    _ => VendorApprovalEvent::Refused,
                });
                Err(McpCallError::ServerInputRequired(Box::new(Value::Null)))
            };
        let Some(challenge) = config.approval_challenge() else {
            return refuse(Unanswerable::Undeclared, None);
        };
        let key = match approval::answerable_key(result, &challenge) {
            Ok(key) => key,
            Err(reason) => return refuse(reason, None),
        };
        if !approval.consent.is_given() {
            return refuse(Unanswerable::NoConsent, Some(key));
        }
        let answer = approval::answer_body(
            body,
            self.next_request_id.fetch_add(1, Ordering::Relaxed),
            key,
            &challenge,
            result,
        );
        tracing::info!(
            target: "transport",
            %action,
            consent = approval.consent.as_str(),
            input_request = %approval::key_for_log(key),
            "vendor approval request answered allow-once"
        );
        approval.record.record(VendorApprovalEvent::Answered);
        // The answer is a new outgoing leg: `modern_rpc` sends it through the
        // same role gate and lease deadline as the first. Its own
        // `input_required` is never answered, so a vendor cannot make this loop.
        match self.modern_rpc(
            connection,
            state,
            config,
            answer,
            credential,
            input_schema,
            None,
        ) {
            Err(McpCallError::ServerInputRequired(_)) => {
                refuse(Unanswerable::SecondChallenge, Some(key))
            }
            reply => reply,
        }
    }

    fn probe_era(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        credential: &ResolvedCredential,
    ) -> Result<Era, McpCallError> {
        // Streamable HTTP / Backward Compatibility: inspect modern errors
        // before falling back. The probe must be safe even if a legacy server
        // would process other methods without requiring initialize.
        let mut retry = true;
        loop {
            let mut probe = json_rpc_request(0, "server/discover", json!({}));
            // Separate IDs keep the legacy sequence (including its IDs)
            // unchanged after the probe.
            let id = self.eras.next_probe_id.fetch_add(1, Ordering::Relaxed);
            probe["id"] = json!(format!("discover-{id}"));
            add_metadata(&mut probe);
            let reply = self
                .post_json(state, config, &probe, credential, WireMode::Probe, None)
                .map_err(|error| McpCallError::BeforeCall(Box::new(attempt_error(error))))?;
            let code = error_code(&reply, &probe["id"]);
            let (era, error) = match code {
                Some(UNSUPPORTED_VERSION) => {
                    match select_era(&reply.body["error"]["data"]["supported"]) {
                        // Versioning / Protocol Version Negotiation: retry
                        // with an advertised version. Bound the retry even
                        // if a refusal advertises the version we just sent.
                        Era::Modern if retry => {
                            retry = false;
                            continue;
                        }
                        Era::Modern => (Era::Modern, Some(McpRemoteError::UnsupportedProtocol)),
                        era => (era, None),
                    }
                }
                Some(HEADER_MISMATCH | MISSING_CLIENT_CAPABILITY) => {
                    (Era::Modern, Some(McpRemoteError::Protocol))
                }
                _ if discover_result(&reply) => {
                    (select_era(&reply.body["result"]["supportedVersions"]), None)
                }
                _ if looks_legacy(&reply) => {
                    if retry {
                        (Era::Legacy(MCP_PROTOCOL_VERSION), None)
                    } else {
                        (Era::Modern, Some(McpRemoteError::UnsupportedProtocol))
                    }
                }
                // Auth, throttles, redirects and vendor outages do not
                // establish the era. Use the same refusal handling as initialize.
                _ => {
                    return finish_rpc_reply(reply, state, true)
                        .and(Err(before_call(McpRemoteError::Protocol)));
                }
            };
            self.eras
                .entries
                .lock()
                .map_err(|_| before_call(poisoned_lock_error()))?
                .entry(connection.to_string())
                .or_default()
                .insert(
                    config.endpoint.clone(),
                    Learned {
                        era,
                        at: state.clock.now(),
                    },
                );
            return error.map_or(Ok(era), |error| Err(before_call(error)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn modern_rpc(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        mut body: Value,
        credential: &ResolvedCredential,
        input_schema: Option<&Value>,
        mail_check: Option<&mut BeforeSend<'_>>,
    ) -> Result<RpcResponse, McpCallError> {
        add_metadata(&mut body);
        // Only a connector whose approval question Plexus knows tells the
        // server it can take one. Servers must not ask clients that didn't say so.
        if !config.assigned_mail
            && body["method"] == "tools/call"
            && config.approval_challenge().is_some()
        {
            body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] =
                json!({"elicitation": {"form": {}}});
        }
        let headers = if let Some(schema) = input_schema.filter(|_| body["method"] == "tools/call")
        {
            param_headers::mirror(schema, &body["params"]["arguments"])
                .map_err(|()| before_call(McpRemoteError::HeaderMirroring))?
        } else {
            HeaderMap::new()
        };
        let reply = self
            .post_json(
                state,
                config,
                &body,
                credential,
                WireMode::Modern(&headers),
                mail_check,
            )
            .map_err(attempt_error)?;
        #[cfg(test)]
        if std::mem::take(&mut state.panic_after_send) {
            panic!("injected panic after the request was sent");
        }

        let code = error_code(&reply, &body["id"]);
        if code == Some(HEADER_MISMATCH) {
            // HeaderMismatch is a server response, not a local refusal. Do
            // not re-list and replay a call under a different schema pin.
            return Err(McpCallError::Remote(McpRemoteError::HeaderMismatch));
        }
        let success = (200..300).contains(&reply.status);
        let result_type = reply.body.pointer("/result/resultType");
        let legacy_looking = match code {
            Some(MISSING_CLIENT_CAPABILITY) => false,
            // A modern server returns HTTP 404 for an unknown method.
            Some(METHOD_NOT_FOUND) => success,
            _ => {
                legacy_http_status(&reply)
                    || (success && reply.body["result"].is_object() && result_type.is_none())
            }
        };
        if legacy_looking || code == Some(UNSUPPORTED_VERSION) {
            // Versioning / Backward Compatibility: recheck a stale era with
            // only a discovery probe. The previous tool call may have acted;
            // never send it again based on the probe outcome.
            self.eras.forget(connection, &config.endpoint);
            reset_session(state);
            let _ = self.probe_era(connection, state, config, credential);
        }
        if code == Some(UNSUPPORTED_VERSION) {
            return Err(McpCallError::Remote(McpRemoteError::UnsupportedProtocol));
        }
        if success && reply.body.get("error").is_none() {
            match result_type {
                Some(kind) if kind == "input_required" && body["method"] == "tools/call" => {
                    // Multi Round-Trip Requests: nothing has run yet. The
                    // caller decides whether the request may be answered;
                    // otherwise no continuation is sent.
                    let result = reply.body.get("result").cloned().unwrap_or_default();
                    return Err(McpCallError::ServerInputRequired(Box::new(result)));
                }
                Some(kind) if kind != "complete" => {
                    return Err(McpCallError::Remote(McpRemoteError::Protocol));
                }
                _ => {}
            }
        }
        finish_rpc_reply(reply, state, false).map(|mut reply| {
            reply.modern = true;
            reply.mirrored = !headers.is_empty();
            reply
        })
    }
}

fn before_call(error: McpRemoteError) -> McpCallError {
    McpCallError::BeforeCall(Box::new(McpCallError::Remote(error)))
}

fn add_metadata(body: &mut Value) {
    body["params"]["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": client_info(),
        "io.modelcontextprotocol/clientCapabilities": {},
    });
}

pub(super) fn apply_headers(headers: &mut HeaderMap, body: &Value) -> Result<(), AttemptError> {
    headers.remove("mcp-session-id");
    headers.remove("mcp-name");
    headers.insert("mcp-protocol-version", HeaderValue::from_static(VERSION));
    let invalid = |_| AttemptError::Local(McpRemoteError::Configuration);
    let method = body["method"]
        .as_str()
        .ok_or(AttemptError::Local(McpRemoteError::Configuration))?;
    headers.insert(
        "mcp-method",
        HeaderValue::from_str(method).map_err(invalid)?,
    );
    if method == "tools/call" {
        let name = body["params"]["name"]
            .as_str()
            .ok_or(AttemptError::Local(McpRemoteError::Configuration))?;
        let encoded = encode_header_value(name);
        headers.insert(
            "mcp-name",
            HeaderValue::from_str(&encoded).map_err(invalid)?,
        );
    }
    Ok(())
}

pub(super) fn encode_header_value(name: &str) -> std::borrow::Cow<'_, str> {
    // Streamable HTTP / Value Encoding: also encode literal strings that a
    // recipient would otherwise mistake for a Base64 sentinel.
    if name.trim_matches([' ', '\t']) == name
        && name.bytes().all(|byte| matches!(byte, b'\t' | b' '..=b'~'))
        && !(name.starts_with("=?base64?") && name.ends_with("?="))
    {
        name.into()
    } else {
        format!("=?base64?{}?=", STANDARD.encode(name)).into()
    }
}

fn error_code(reply: &HttpReply, id: &Value) -> Option<i64> {
    let body = &reply.body;
    if !(legacy_http_status(reply) || (200..300).contains(&reply.status))
        || body["jsonrpc"] != "2.0"
        || body.get("result").is_some()
        || body
            .get("id")
            .is_some_and(|got| !got.is_null() && got != id)
    {
        return None;
    }
    body["error"]["message"].as_str()?;
    body["error"]["code"].as_i64()
}

pub(super) fn reports_header_mismatch(body: &Value) -> bool {
    body.pointer("/error/code").and_then(Value::as_i64) == Some(HEADER_MISMATCH)
}

/// Whether a server that knows only the old protocol may answer a request of
/// the new one like this. A server that is being restarted, or a proxy in
/// front of it, may as well, so a refused `initialize` puts it in doubt again.
pub(super) fn looks_legacy(reply: &HttpReply) -> bool {
    legacy_http_status(reply) || (200..300).contains(&reply.status)
}

fn legacy_http_status(reply: &HttpReply) -> bool {
    (400..500).contains(&reply.status)
        && !matches!(reply.status, 401 | 403 | 429)
        && reply.retry_after.is_none()
}

fn discover_result(reply: &HttpReply) -> bool {
    let result = &reply.body["result"];
    // Discovery and schema pinning keep their existing refresh schedule. The
    // `ttlMs` and `cacheScope` fields describe caching the result, not the era.
    (200..300).contains(&reply.status)
        && reply.body["jsonrpc"] == "2.0"
        && reply.body.get("error").is_none()
        && result["resultType"] == "complete"
        && result["capabilities"].is_object()
        && result["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.iter().all(Value::is_string))
}

fn select_era(supported: &Value) -> Era {
    let Some(supported) = supported.as_array() else {
        return Era::Incompatible;
    };
    if supported.iter().any(|version| version == VERSION) {
        Era::Modern
    } else if supported
        .iter()
        .any(|version| version == MCP_PROTOCOL_VERSION_JUNE)
    {
        Era::Legacy(MCP_PROTOCOL_VERSION_JUNE)
    } else if supported
        .iter()
        .any(|version| version == MCP_PROTOCOL_VERSION)
    {
        Era::Legacy(MCP_PROTOCOL_VERSION)
    } else {
        Era::Incompatible
    }
}
