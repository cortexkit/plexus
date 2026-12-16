//! Stateless Streamable HTTP (MCP 2026-07-28) and era selection.

use base64::{engine::general_purpose::STANDARD, Engine as _};

use super::{
    attempt_error, client_info, finish_rpc_reply, json_rpc_request, param_headers,
    poisoned_lock_error, reset_session, AttemptError, ConnectionEntry, HttpReply, McpCallError,
    McpRemoteConfig, McpRemoteError, McpRemoteTransport, ResolvedCredential, RpcResponse,
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_JUNE,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

const VERSION: &str = "2026-07-28";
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

/// Keep the era separate from the idle-swept client and session. The connection
/// ID matches the pool key, and the endpoint prevents a replaced config from
/// reusing an era learned at a different server.
#[derive(Default)]
pub(super) struct EraCache {
    entries: Mutex<HashMap<String, HashMap<String, Era>>>,
    next_probe_id: AtomicU64,
}

impl McpRemoteTransport {
    pub(super) fn rpc(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        body: Value,
        credential: &ResolvedCredential,
        input_schema: Option<&Value>,
    ) -> Result<RpcResponse, McpCallError> {
        let cached = self
            .eras
            .entries
            .lock()
            .map_err(|_| before_call(poisoned_lock_error()))?
            .get(connection)
            .and_then(|endpoints| endpoints.get(&config.endpoint))
            .copied();
        let era = match cached {
            Some(era) => era,
            None => self.probe_era(connection, state, config, credential)?,
        };
        match era {
            Era::Legacy(version) => self
                .rpc_with_reconnect(state, config, body, credential, version)
                .map(|(body, signal)| RpcResponse {
                    body,
                    signal,
                    modern: false,
                    mirrored: false,
                }),
            Era::Modern => {
                self.modern_rpc(connection, state, config, body, credential, input_schema)
            }
            Era::Incompatible => Err(before_call(McpRemoteError::UnsupportedProtocol)),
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
                .post_json(state, config, &probe, credential, WireMode::Probe)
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
                _ if legacy_http_status(&reply) || (200..300).contains(&reply.status) => {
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
                .insert(config.endpoint.clone(), era);
            return error.map_or(Ok(era), |error| Err(before_call(error)));
        }
    }

    fn modern_rpc(
        &self,
        connection: &str,
        state: &mut ConnectionEntry,
        config: &McpRemoteConfig,
        mut body: Value,
        credential: &ResolvedCredential,
        input_schema: Option<&Value>,
    ) -> Result<RpcResponse, McpCallError> {
        add_metadata(&mut body);
        let headers = if let Some(schema) = input_schema.filter(|_| body["method"] == "tools/call")
        {
            param_headers::mirror(schema, &body["params"]["arguments"])
                .map_err(|()| before_call(McpRemoteError::HeaderMirroring))?
        } else {
            HeaderMap::new()
        };
        let reply = self
            .post_json(state, config, &body, credential, WireMode::Modern(&headers))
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
            if let Ok(mut entries) = self.eras.entries.lock() {
                if let Some(endpoints) = entries.get_mut(connection) {
                    endpoints.remove(&config.endpoint);
                }
            }
            reset_session(state);
            let _ = self.probe_era(connection, state, config, credential);
        }
        if code == Some(UNSUPPORTED_VERSION) {
            return Err(McpCallError::Remote(McpRemoteError::UnsupportedProtocol));
        }
        if success && reply.body.get("error").is_none() {
            match result_type {
                Some(kind) if kind == "input_required" && body["method"] == "tools/call" => {
                    // Multi Round-Trip Requests: no continuation is sent when
                    // we cannot fulfill the server's input request.
                    return Err(McpCallError::ServerInputRequired);
                }
                Some(kind) if kind != "complete" => {
                    return Err(McpCallError::Remote(McpRemoteError::Protocol));
                }
                _ => {}
            }
        }
        finish_rpc_reply(reply, state, false).map(|(body, signal)| RpcResponse {
            body,
            signal,
            modern: true,
            mirrored: !headers.is_empty(),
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
