use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plexus_core::manifest::CredentialBinding;
use plexus_core::mcp_remote::{McpConnection, McpRemoteTransport};
use plexus_core::transport::{
    Retryability, TransmissionState, Transport, TransportRequest, TransportResponse,
};
use plexus_core::ResolvedCredential;
use serde_json::{json, Value};

use crate::http_wire::{http_empty, http_json, StubHttpServer};

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-03-26";

fn register_fixture(transport: &McpRemoteTransport, connection: McpConnection) {
    transport.register_config(connection.connection_id, connection.config);
}

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    raw_body: String,
    body: Value,
}

impl Request {
    fn parse(wire: &str) -> Self {
        let (head, body) = wire.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        Self {
            line: lines.next().unwrap().into(),
            headers: lines
                .map(|line| {
                    let (name, value) = line.split_once(':').unwrap();
                    (name.to_ascii_lowercase(), value.trim().into())
                })
                .collect(),
            raw_body: body.into(),
            body: serde_json::from_str(body).unwrap(),
        }
    }

    fn method(&self) -> &str {
        self.body["method"].as_str().unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn result(&self, result: Value) -> String {
        http_json(
            200,
            &json!({"jsonrpc":"2.0","id":self.body["id"],"result":result}).to_string(),
        )
    }

    fn error(&self, status: u16, code: i64, data: Value) -> String {
        http_json(
            status,
            &json!({"jsonrpc":"2.0","id":self.body["id"],"error":{
                "code":code,"message":"server text PRIVATE_CANARY","data":data
            }})
            .to_string(),
        )
    }
}

struct Vendor {
    server: StubHttpServer,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Vendor {
    fn start(reply: impl Fn(usize, &Request) -> String + Send + Sync + 'static) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let server = StubHttpServer::start("/mcp", move |wire| {
            let request = Request::parse(wire);
            let mut requests = recorded.lock().unwrap();
            let index = requests.len();
            requests.push(request);
            reply(index, &requests[index])
        })
        .unwrap();
        Self { server, requests }
    }

    fn connection(&self) -> McpConnection {
        let mut connection = McpConnection::new("connection", self.server.endpoint());
        connection.config = connection.config.with_bindings(vec![CredentialBinding {
            ref_role: "credential".into(),
            placement: "header".into(),
            key: "authorization".into(),
            prefix: "Bearer ".into(),
            required: true,
        }]);
        connection.config.request_timeout = Duration::from_secs(2);
        connection
    }

    fn assert_methods(&self, expected: &[&str]) {
        let requests = self.requests.lock().unwrap();
        assert_eq!(
            requests.iter().map(Request::method).collect::<Vec<_>>(),
            expected
        );
    }
}

fn credential() -> ResolvedCredential {
    ResolvedCredential::new(b"fixture-token".to_vec(), None, 1)
}

fn call(transport: &McpRemoteTransport, name: &str) -> TransportResponse {
    call_with_schema(transport, name, json!({"value":"ordinary"}), None)
}

fn call_with_schema(
    transport: &McpRemoteTransport,
    name: &str,
    args: Value,
    schema: Option<Value>,
) -> TransportResponse {
    transport.dispatch(
        TransportRequest {
            request_id: "case".into(),
            connection_id: "connection".into(),
            action: name.into(),
            args,
            input_schema: schema.map(Arc::new),
            credential_fingerprint: "test".into(),
            consent: plexus_core::transport::DispatchConsent::None,
            vendor_approval: Default::default(),
        },
        &credential(),
    )
}

fn discovery(request: &Request, versions: &[&str]) -> String {
    request.result(json!({
        "resultType":"complete", "supportedVersions":versions, "capabilities":{"tools":{}},
        "_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":"1"}},
        "ttlMs":0, "cacheScope":"private"
    }))
}

fn modern_reply(request: &Request) -> String {
    let tool = |name| {
        json!({"name":name, "inputSchema":{"type":"object"},
                            "annotations":{"readOnlyHint":true}})
    };
    match (request.method(), request.header("mcp-protocol-version")) {
        ("server/discover", Some(MODERN)) => discovery(request, &[MODERN]),
        ("tools/list", Some(MODERN)) if request.body["params"]["cursor"] == "page-2" => request
            .result(json!({"resultType":"complete", "tools":[tool("second")],
                                  "ttlMs":60_000, "cacheScope":"public"})),
        ("tools/list", Some(MODERN)) => request.result(json!({
            "resultType":"complete", "tools":[tool("search")], "nextCursor":"page-2",
            "ttlMs":0, "cacheScope":"private"
        })),
        ("tools/call", Some(MODERN)) => request.result(json!({
            "resultType":"complete", "content":[], "structuredContent":{"ok":true}
        })),
        _ => request.error(400, -32020, Value::Null),
    }
}

fn legacy_reply(request: &Request, sessions: bool) -> String {
    match request.method() {
        "server/discover" if sessions => http_empty(400),
        "server/discover" => request.error(200, -32601, Value::Null),
        "initialize" if sessions => request.result(json!({"protocolVersion":LEGACY})).replacen(
            "\r\n\r\n",
            "\r\nMcp-Session-Id: issued-session\r\n\r\n",
            1,
        ),
        "initialize" => {
            request.result(json!({"protocolVersion":request.body["params"]["protocolVersion"]}))
        }
        _ if sessions && request.header("mcp-session-id") != Some("issued-session") => {
            http_empty(400)
        }
        "notifications/initialized" => http_empty(202),
        "tools/list" => request.result(json!({"tools":[{"name":"search","inputSchema":{}}]})),
        "tools/call" => request.result(json!({"ok":true})),
        _ => request.error(200, -32601, Value::Null),
    }
}

#[test]
fn modern_only_paginates_and_calls_with_exact_stateless_metadata() {
    let vendor = Vendor::start(|_, request| modern_reply(request));
    let connection = vendor.connection();
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, connection.clone());
    let tools = transport.discover(&connection, &credential()).unwrap();
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["search", "second"]
    );
    assert!(tools[0]
        .annotations
        .as_ref()
        .is_some_and(|annotations| annotations["readOnlyHint"] == true));
    assert_eq!(
        call(&transport, "search").response,
        Some(json!({"ok":true}))
    );
    vendor.assert_methods(&["server/discover", "tools/list", "tools/list", "tools/call"]);
    let requests = vendor.requests.lock().unwrap();
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientInfo":{"name":"ck-plexus","version":"0.1.0"},
        "io.modelcontextprotocol/clientCapabilities":{}
    });
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.line, "POST /mcp HTTP/1.1");
        assert_eq!(
            request.header("authorization"),
            Some("Bearer fixture-token")
        );
        assert_eq!(
            request.header("accept"),
            Some("application/json, text/event-stream")
        );
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.header("mcp-protocol-version"), Some(MODERN));
        assert_eq!(request.header("mcp-method"), Some(request.method()));
        assert_eq!(request.header("mcp-session-id"), None);
        assert_eq!(request.header("mcp-name"), (index == 3).then_some("search"));
        let expected = match index {
            2 => json!({"_meta":meta, "cursor":"page-2"}),
            3 => json!({"_meta":meta, "name":"search", "arguments":{"value":"ordinary"}}),
            _ => json!({"_meta":meta}),
        };
        assert_eq!(request.body["params"], expected);
    }
}

#[test]
fn modern_mirrors_a_string_from_the_listed_schema_without_changing_arguments() {
    let vendor = Vendor::start(|_, request| match request.method() {
        "tools/list" => request.result(json!({"resultType":"complete", "tools":[{
            "name":"search", "inputSchema":{"type":"object", "properties":{
                "value":{"type":"string","x-mcp-header":"Region"}
            }}
        }]})),
        _ => modern_reply(request),
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    let tools = transport
        .discover(&vendor.connection(), &credential())
        .unwrap();
    let args = json!({"value":"us-west1"});
    let reply = call_with_schema(
        &transport,
        "search",
        args.clone(),
        Some(tools[0].input_schema.clone()),
    );
    assert_eq!(reply.response, Some(json!({"ok":true})));
    vendor.assert_methods(&["server/discover", "tools/list", "tools/call"]);
    let requests = vendor.requests.lock().unwrap();
    assert_eq!(requests[0].header("mcp-param-region"), None);
    assert_eq!(requests[1].header("mcp-param-region"), None);
    assert_eq!(requests[2].header("mcp-param-region"), Some("us-west1"));
    assert_eq!(requests[2].body["params"]["arguments"], args);
}

#[test]
fn modern_mirrors_nested_and_encoded_arguments_at_the_exact_path() {
    let vendor = Vendor::start(|_, request| modern_reply(request));
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    let schema = json!({"type":"object","properties":{
        "scope/region":{"type":"object","properties":{
            "~region":{"type":"string","x-mcp-header":"Region"},
            "count":{"type":"integer","x-mcp-header":"Count"},
            "enabled":{"type":"boolean","x-mcp-header":"Enabled"}
        }},
        "absent":{"type":"string","x-mcp-header":"Absent"},
        "empty":{"type":"boolean","x-mcp-header":"Null"}
    }});
    let args = json!({"~region":"wrong path", "scope/region":{
        "~region":"Hello, 世界", "count":-7, "enabled":false
    }, "empty":null});
    let reply = call_with_schema(&transport, "search", args, Some(schema));
    assert_eq!(reply.response, Some(json!({"ok":true})));
    vendor.assert_methods(&["server/discover", "tools/call"]);
    let requests = vendor.requests.lock().unwrap();
    assert_eq!(
        requests[1].header("mcp-param-region"),
        Some("=?base64?SGVsbG8sIOS4lueVjA==?=")
    );
    assert_eq!(requests[1].header("mcp-param-count"), Some("-7"));
    assert_eq!(requests[1].header("mcp-param-enabled"), Some("false"));
    assert_eq!(requests[1].header("mcp-param-absent"), None);
    assert_eq!(requests[1].header("mcp-param-null"), None);
}

#[test]
fn modern_refuses_unmirrorable_arguments_without_sending_the_call() {
    let vendor = Vendor::start(|_, request| modern_reply(request));
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    transport
        .discover(&vendor.connection(), &credential())
        .unwrap();
    let schema = json!({"type":"object","properties":{
        "region":{"type":"string","x-mcp-header":"Region"},
        "value":{"type":"integer","x-mcp-header":"Value"}
    }});
    for bad in [json!(9007199254740992i64), json!("PRIVATE_CANARY")] {
        let reply = call_with_schema(
            &transport,
            "search",
            json!({"region":"west","value":bad}),
            Some(schema.clone()),
        );
        assert_eq!(reply.transmission, TransmissionState::NotSent);
        assert_eq!(
            reply.error_code.as_deref(),
            Some("mcp_header_mirroring_failed")
        );
        assert_eq!(reply.retryability, Retryability::Terminal);
        assert!(!format!("{reply:?}").contains("PRIVATE_CANARY"));
    }
    vendor.assert_methods(&["server/discover", "tools/list", "tools/list"]);
}

#[test]
fn modern_discovery_excludes_only_tools_with_invalid_header_declarations() {
    let vendor = Vendor::start(|_, request| match request.method() {
        "tools/list" => request.result(json!({"resultType":"complete", "tools":[
            {"name":"broken", "inputSchema":{"type":"object", "properties":{
                "count":{"type":"number","x-mcp-header":"Count"}
            }}},
            {"name":"search", "inputSchema":{"type":"object", "properties":{
                "count":{"type":"integer","x-mcp-header":"Count"}
            }}}
        ]})),
        _ => modern_reply(request),
    });
    let transport = McpRemoteTransport::default();
    let tools = transport
        .discover(&vendor.connection(), &credential())
        .unwrap();
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["search"]
    );
}

#[test]
fn modern_header_mismatch_is_sanitized_without_refresh_or_replay() {
    let vendor = Vendor::start(|_, request| match request.method() {
        "tools/call" => request.error(400, -32020, Value::Null),
        _ => modern_reply(request),
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    let reply = call_with_schema(
        &transport,
        "search",
        json!({"value":"PRIVATE_CANARY"}),
        Some(json!({
            "type":"object","properties":{"value":{"type":"string","x-mcp-header":"Value"}}
        })),
    );
    assert_eq!(reply.transmission, TransmissionState::Sent);
    assert_eq!(reply.error_code.as_deref(), Some("mcp_header_mismatch"));
    assert_eq!(reply.retryability, Retryability::Terminal);
    assert!(!format!("{reply:?}").contains("PRIVATE_CANARY"));
    vendor.assert_methods(&["server/discover", "tools/call"]);
}

#[test]
fn session_legacy_wire_is_unchanged_after_the_probe() {
    let vendor = Vendor::start(|_, request| match request.method() {
        "tools/list" => request.result(json!({"tools":[{"name":"search", "inputSchema": {
            "type":"object", "properties": {"value":{"type":"string","x-mcp-header":"Value"},
                                                 "broken":{"type":"number","x-mcp-header":"Broken"}}
        }}]})),
        _ => legacy_reply(request, true),
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    let tools = transport
        .discover(&vendor.connection(), &credential())
        .unwrap();
    assert_eq!(tools[0].name, "search");
    assert_eq!(
        call_with_schema(
            &transport,
            "search",
            json!({"value":"ordinary"}),
            Some(tools[0].input_schema.clone())
        )
        .response,
        Some(json!({"ok":true}))
    );
    vendor.assert_methods(&[
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
    ]);
    let requests = vendor.requests.lock().unwrap();
    let legacy_bodies = [
        json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{
            "protocolVersion":"2025-03-26","capabilities":{},
            "clientInfo":{"name":"ck-plexus","version":"0.1.0"}
        }}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"search","arguments":{"value":"ordinary"}
        }}),
    ];
    for (index, (request, expected)) in requests[1..].iter().zip(legacy_bodies).enumerate() {
        assert_eq!(request.raw_body, expected.to_string());
        assert_eq!(request.line, "POST /mcp HTTP/1.1");
        assert_eq!(request.header("mcp-protocol-version"), Some(LEGACY));
        assert_eq!(
            request.header("mcp-session-id"),
            (index != 0).then_some("issued-session")
        );
        assert_eq!(
            request.header("authorization"),
            Some("Bearer fixture-token")
        );
        assert_eq!(
            request.header("accept"),
            Some("application/json, text/event-stream")
        );
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.header("mcp-method"), None);
        assert_eq!(request.header("mcp-name"), None);
        assert!(request
            .headers
            .keys()
            .all(|name| !name.starts_with("mcp-param-")));
    }
}

#[test]
fn stateless_legacy_method_not_found_never_probes_with_a_tool_call() {
    let vendor = Vendor::start(|_, request| legacy_reply(request, false));
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    assert_eq!(
        call(&transport, "search").response,
        Some(json!({"ok":true}))
    );
    vendor.assert_methods(&[
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/call",
    ]);
}

#[test]
fn dual_era_stays_modern_and_encodes_names_that_cannot_round_trip_in_headers() {
    let vendor = Vendor::start(|_, request| match request.header("mcp-protocol-version") {
        Some(MODERN) if request.method() == "server/discover" => {
            discovery(request, &[LEGACY, MODERN])
        }
        Some(MODERN) => modern_reply(request),
        _ => legacy_reply(request, true),
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    for name in [
        "Hello, 世界",
        "=?base64?literal?=",
        " padded\t",
        "line1\nline2",
    ] {
        assert!(call(&transport, name).response.is_some());
    }
    vendor.assert_methods(&[
        "server/discover",
        "tools/call",
        "tools/call",
        "tools/call",
        "tools/call",
    ]);
    let requests = vendor.requests.lock().unwrap();
    for (request, (name, header)) in requests[1..].iter().zip([
        ("Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="),
        ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="),
        (" padded\t", "=?base64?IHBhZGRlZAk=?="),
        ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
    ]) {
        assert_eq!(request.header("mcp-name"), Some(header));
        assert_eq!(request.body["params"]["name"], name);
    }
}

#[test]
fn version_error_without_overlap_is_sanitized_and_sends_no_tool_request() {
    let vendor = Vendor::start(|_, request| {
        request.error(
            400,
            -32022,
            json!({"supported":["2025-11-25","PRIVATE_CANARY"],"requested":MODERN}),
        )
    });
    let connection = vendor.connection();
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, connection.clone());
    let error = transport.discover(&connection, &credential()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "MCP negotiated an unsupported protocol version"
    );
    let outcome = call(&transport, "search");
    assert_eq!(
        outcome.error_code.as_deref(),
        Some("mcp_unsupported_protocol_version")
    );
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert!(!format!("{outcome:?}").contains("PRIVATE_CANARY"));
    vendor.assert_methods(&["server/discover"]);
}

#[test]
fn version_error_can_retry_discovery_once_with_the_listed_modern_version() {
    let vendor = Vendor::start(|index, request| {
        if index == 0 {
            request.error(
                400,
                -32022,
                json!({"supported":[MODERN],"requested":MODERN}),
            )
        } else {
            modern_reply(request)
        }
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    assert_eq!(
        call(&transport, "search").response,
        Some(json!({"ok":true}))
    );
    vendor.assert_methods(&["server/discover", "server/discover", "tools/call"]);
    let requests = vendor.requests.lock().unwrap();
    assert_ne!(requests[0].body["id"], requests[1].body["id"]);
    assert_eq!(requests[1].header("mcp-protocol-version"), Some(MODERN));
}

#[test]
fn version_error_can_select_an_advertised_initialization_based_version() {
    let vendor = Vendor::start(|_, request| {
        if request.method() == "server/discover" {
            request.error(
                400,
                -32022,
                json!({"supported":["2025-06-18"],"requested":MODERN}),
            )
        } else {
            legacy_reply(request, false)
        }
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    assert_eq!(
        call(&transport, "search").response,
        Some(json!({"ok":true}))
    );
    vendor.assert_methods(&[
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/call",
    ]);
    let requests = vendor.requests.lock().unwrap();
    assert_eq!(requests[1].body["params"]["protocolVersion"], "2025-06-18");
    assert!(requests[1..]
        .iter()
        .all(|request| request.header("mcp-protocol-version") == Some("2025-06-18")));
}

#[test]
fn input_required_is_terminal_not_sent_and_never_resubmitted() {
    let vendor = Vendor::start(|_, request| {
        match request.method() {
        "tools/call" => request.result(json!({"resultType":"input_required",
            "inputRequests":{"form":{"method":"elicitation/create","params":{"message":"PRIVATE_CANARY"}}},
            "requestState":"PRIVATE_CANARY"
        })),
        _ => modern_reply(request),
    }
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    let outcome = call(&transport, "search");
    assert_eq!(
        outcome.error_code.as_deref(),
        Some("server_input_required_unsupported")
    );
    assert_eq!(outcome.transmission, TransmissionState::NotSent);
    assert_eq!(outcome.retryability, Retryability::Terminal);
    assert!(outcome.response.is_none());
    assert!(!format!("{outcome:?}").contains("PRIVATE_CANARY"));
    vendor.assert_methods(&["server/discover", "tools/call"]);
}

#[test]
fn era_cache_outlives_the_http_pool_but_not_an_endpoint_change() {
    let first = Vendor::start(|_, request| modern_reply(request));
    let second = Vendor::start(|_, request| legacy_reply(request, false));
    let mut connection = first.connection();
    connection.config.idle_timeout = Duration::ZERO;
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, connection);
    assert!(call(&transport, "search").response.is_some());
    assert_eq!(transport.sweep_idle(), 1);
    assert!(call(&transport.clone(), "search").response.is_some());
    first.assert_methods(&["server/discover", "tools/call", "tools/call"]);

    register_fixture(&transport, second.connection());
    assert!(call(&transport, "search").response.is_some());
    second.assert_methods(&[
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/call",
    ]);
}

#[test]
fn legacy_refusal_reprobes_without_replaying_the_original_tool_call() {
    let vendor = Vendor::start(|index, request| match index {
        0 | 1 => modern_reply(request),
        // The server was replaced by a legacy implementation at the same endpoint.
        2 => http_empty(400),
        _ => legacy_reply(request, true),
    });
    let transport = McpRemoteTransport::default();
    register_fixture(&transport, vendor.connection());
    assert!(call(&transport, "search").response.is_some());
    let failed = call(&transport, "ambiguous-write");
    assert_eq!(failed.error_code.as_deref(), Some("http_400"));
    assert_eq!(failed.retryability, Retryability::Terminal);
    vendor.assert_methods(&[
        "server/discover",
        "tools/call",
        "tools/call",
        "server/discover",
    ]);
    assert!(call(&transport, "fresh-call").response.is_some());
    vendor.assert_methods(&[
        "server/discover",
        "tools/call",
        "tools/call",
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/call",
    ]);
}

#[test]
fn modern_discovery_errors_do_not_start_a_legacy_session() {
    for code in [-32020, -32021] {
        let vendor = Vendor::start(move |_, request| request.error(400, code, Value::Null));
        let transport = McpRemoteTransport::default();
        register_fixture(&transport, vendor.connection());
        let failed = call(&transport, "search");
        assert_eq!(failed.error_code.as_deref(), Some("mcp_protocol_error"));
        assert_eq!(failed.transmission, TransmissionState::NotSent);
        vendor.assert_methods(&["server/discover"]);
    }
}

#[test]
fn authentication_and_forbidden_statuses_do_not_trigger_fallback() {
    for status in [401, 403] {
        let vendor = Vendor::start(move |_, request| match request.method() {
            "server/discover" => modern_reply(request),
            _ => http_empty(status),
        });
        let transport = McpRemoteTransport::default();
        register_fixture(&transport, vendor.connection());
        let failed = call(&transport, "search");
        assert_eq!(failed.error_code, Some(format!("http_{status}")));
        assert_eq!(failed.provider_auth_status().is_some(), status == 401);
        vendor.assert_methods(&["server/discover", "tools/call"]);
    }
}
