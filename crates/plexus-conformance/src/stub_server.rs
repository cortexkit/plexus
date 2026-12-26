//! In-process MCP streamable-HTTP stub server for conformance fixtures.
//!
//! Promoted from the slice-3 test pattern into a reusable, long-lived fixture
//! that does not depend on test-only cfg. The server presents a configured
//! action set and answers tools/call with deterministic JSON.

use crate::rest_stub_server::{credential_header, ExpectedCredential};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::http_wire::{http_empty, http_json};

/// One tool the stub MCP server advertises via `tools/list`.
#[derive(Debug, Clone)]
pub struct StubTool {
    pub name: String,
    pub input_schema: Value,
    pub(crate) inferred_schema: bool,
    reply: Option<String>,
}

impl StubTool {
    pub fn new(name: impl Into<String>, input_schema: Value) -> Self {
        Self {
            name: name.into(),
            input_schema,
            inferred_schema: false,
            reply: None,
        }
    }

    /// Answer calls with this text instead of the stub's own.
    pub fn replying(mut self, text: impl Into<String>) -> Self {
        self.reply = Some(text.into());
        self
    }

    pub fn simple(name: impl Into<String>) -> Self {
        let mut tool = Self::new(
            name,
            json!({
                "type": "object",
                "properties": {
                    "q": {"type": "string"},
                    "team": {"type": "string"},
                    "title": {"type": "string"},
                    "workspace": {"type": "string"}
                }
            }),
        );
        tool.inferred_schema = true;
        tool
    }
}

/// What the stub was asked.
#[derive(Default)]
struct Asked {
    calls: Mutex<Vec<(String, Value)>>,
    list_reads: AtomicUsize,
}

/// Long-lived local MCP stub with a fixed HTTP worker pool.
pub struct StubMcpServer {
    server: crate::http_wire::StubHttpServer,
    asked: Arc<Asked>,
}

impl StubMcpServer {
    pub fn start(tools: Vec<StubTool>) -> Result<Self, String> {
        Self::start_checked(tools, None)
    }

    pub fn start_checked(
        tools: Vec<StubTool>,
        credential: Option<ExpectedCredential>,
    ) -> Result<Self, String> {
        let asked = Arc::new(Asked::default());
        let noted = Arc::clone(&asked);
        let server = crate::http_wire::StubHttpServer::start("/mcp", move |request| {
            if let Some(expected) = &credential {
                if credential_header(request, &expected.header).as_deref()
                    != Some(expected.value.as_str())
                {
                    return http_json(401, r#"{"error":"unauthorized"}"#);
                }
            }
            answer(request, &tools, &noted)
        })?;
        Ok(Self { server, asked })
    }

    /// How often the tool list was asked for.
    pub fn list_reads(&self) -> usize {
        self.asked.list_reads.load(Ordering::Relaxed)
    }

    pub fn verify_last_call(&self, name: &str, arguments: &Value) -> Result<(), String> {
        let calls = self
            .asked
            .calls
            .lock()
            .map_err(|_| "stub call recording poisoned".to_string())?;
        if calls.last() != Some(&(name.to_string(), arguments.clone())) {
            return Err("MCP wire call differs from authorized name or arguments".into());
        }
        Ok(())
    }

    pub fn endpoint(&self) -> &str {
        self.server.endpoint()
    }
}

/// Read one HTTP request, note the tool call it makes and answer it. A call is
/// noted before the tool is looked up, so a call to a tool that the stub doesn't
/// have is noted, too.
fn answer(request: &str, tools: &[StubTool], asked: &Asked) -> String {
    let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    let Ok(message) = serde_json::from_str::<Value>(body) else {
        return http_json(
            400,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"#,
        );
    };
    if message["method"] == "tools/call" {
        asked.calls.lock().unwrap().push((
            message["params"]["name"].as_str().unwrap_or("").into(),
            message["params"]["arguments"].clone(),
        ));
    } else if message["method"] == "tools/list" {
        asked.list_reads.fetch_add(1, Ordering::Relaxed);
    }
    response_to(&message, tools)
}

/// Answer one JSON-RPC message. The method and id are read from the parsed
/// message, never by searching the raw request text: a `tools/call` whose
/// arguments carry their own `"method":"initialize"` field is still a
/// `tools/call`, and a client that formats `"method": "initialize"` with a
/// space is still initializing. Each response carries the id of the request
/// it answers, so a client that checks the pairing sees a correct one.
fn response_to(message: &Value, tools: &[StubTool]) -> String {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    match message.get("method").and_then(Value::as_str) {
        Some("initialize") => rpc_result(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "serverInfo": {"name": "plexus-stub", "version": "0.1.0"}
            }),
        ),
        Some("notifications/initialized") => http_empty(202),
        Some("tools/list") => {
            let listed = tools
                .iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": format!("stub tool {}", tool.name),
                        "inputSchema": tool.input_schema,
                    })
                })
                .collect::<Vec<_>>();
            rpc_result(id, json!({ "tools": listed }))
        }
        Some("tools/call") => {
            let action = message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let Some(tool) = tools.iter().find(|tool| tool.name == action) else {
                return http_json(200, &json!({"jsonrpc":"2.0", "id":id,"error":{"code":-32602,"message":"unknown tool"}}).to_string());
            };
            let text = tool
                .reply
                .clone()
                .unwrap_or_else(|| format!("stub-ok:{action}"));
            rpc_result(
                id,
                json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false
                }),
            )
        }
        _ => http_json(
            400,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": "method not found"}
            })
            .to_string(),
        ),
    }
}

fn rpc_result(id: Value, result: Value) -> String {
    http_json(
        200,
        &json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(body: &str) -> String {
        format!(
            "POST /mcp HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn response_body(response: &str) -> Value {
        let body = &response[response.find("\r\n\r\n").expect("terminator") + 4..];
        serde_json::from_str(body).expect("JSON response")
    }

    fn respond(request: &str, tools: &[StubTool]) -> String {
        answer(request, tools, &Asked::default())
    }

    #[test]
    fn every_tool_call_is_noted_and_nothing_else_is() {
        let asked = Asked::default();
        let tools = [StubTool::simple("search")];
        let broken = answer(&post(r#"{"method":"tools/call""#), &tools, &asked);
        assert!(broken.starts_with("HTTP/1.1 400"), "{broken}");
        assert_eq!(response_body(&broken)["error"]["code"], -32700);
        for body in [
            r#"{"id":1,"method":"initialize"}"#,
            r#"{"id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"a"}}}"#,
            r#"{"id":3,"method":"tools/call","params":{"name":"wrong-tool","arguments":{}}}"#,
        ] {
            answer(&post(body), &tools, &asked);
        }
        assert_eq!(
            *asked.calls.lock().unwrap(),
            [
                ("search".to_string(), json!({"q":"a"})),
                ("wrong-tool".to_string(), json!({})),
            ]
        );
    }

    #[test]
    fn an_unknown_tool_is_not_a_successful_call() {
        let request =
            post(r#"{"id":7,"method":"tools/call","params":{"name":"wrong-tool","arguments":{}}}"#);
        let reply = response_body(&respond(&request, &[StubTool::simple("search")]));
        assert!(
            reply.get("error").is_some(),
            "unknown tools must be refused: {reply}"
        );
    }

    #[test]
    fn the_method_is_read_from_the_body_not_searched_for_in_its_text() {
        let tools = vec![StubTool::simple("search")];
        let call = post(
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"search","arguments":{"method":"initialize"}}}"#,
        );
        let reply = response_body(&respond(&call, &tools));
        assert_eq!(
            reply["result"]["content"][0]["text"], "stub-ok:search",
            "{reply}"
        );
        assert_eq!(reply["id"], 41, "the reply must carry the request's id");

        let spaced = post(r#"{"jsonrpc": "2.0", "id": "a", "method": "initialize"}"#);
        let reply = response_body(&respond(&spaced, &tools));
        assert_eq!(
            reply["result"]["serverInfo"]["name"], "plexus-stub",
            "{reply}"
        );
        assert_eq!(reply["id"], "a");

        let notification = post(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(respond(&notification, &tools).starts_with("HTTP/1.1 202"));
    }
}
