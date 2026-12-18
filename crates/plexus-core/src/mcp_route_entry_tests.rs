//! Reading the adapter's settings entry, keeping start refusals, and the
//! one-shot re-read after a tool call starts the server's program.

use std::collections::VecDeque;

use super::*;
use crate::transport::DispatchConsent;

const SAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-module/tests/fixtures/mcp-server-entry-v1"
);

fn sample(name: &str) -> Value {
    let bytes = std::fs::read(format!("{SAMPLES}/{name}")).expect("vendored sample");
    serde_json::from_slice(&bytes).expect("sample JSON")
}

#[derive(Default)]
struct EntryPeer {
    management: Mutex<VecDeque<Result<McpManagementReply, McpRouteError>>>,
    calls: Mutex<VecDeque<Result<McpRouteFrame, McpRouteError>>>,
    sent: Mutex<Vec<Value>>,
}

impl McpRoutePeer for EntryPeer {
    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
        self.sent.lock().unwrap().push(request);
        self.calls
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(McpRouteError::Transport))
    }

    fn management(&self, request: Value) -> Result<McpManagementReply, McpRouteError> {
        self.sent.lock().unwrap().push(request);
        self.management
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(McpRouteError::NotSent))
    }
}

fn reply(body: Value) -> Result<McpManagementReply, McpRouteError> {
    Ok(McpManagementReply::Response(body))
}

fn refusal(body: &Value) -> Result<McpManagementReply, McpRouteError> {
    Ok(McpManagementReply::Error {
        code: body["code"].as_str().unwrap().to_string(),
        message: body["message"].as_str().unwrap().to_string(),
        detail: body.get("detail").cloned(),
    })
}

fn transport(peer: &Arc<EntryPeer>) -> McpRouteTransport<dyn McpRoutePeer> {
    let peer: Arc<dyn McpRoutePeer> = Arc::clone(peer) as Arc<dyn McpRoutePeer>;
    let transport = McpRouteTransport::new(peer);
    transport.register_connection(McpRouteConnection::new("local", "credential-ref"));
    transport
}

#[test]
fn server_entry_reads_the_vendored_replies_and_checks_each_digest() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    for (file, server, command, args) in [
        (
            "credential-ref.json",
            "credential-ref",
            "mcp-example",
            vec!["--stdio"],
        ),
        ("no-cwd.json", "no-cwd", "mcp-example", vec![]),
        ("plain-value.json", "plain-value", "mcp-example", vec![]),
    ] {
        let body = sample(file);
        peer.management
            .lock()
            .unwrap()
            .push_back(reply(body.clone()));
        let entry = transport.server_entry(server).expect(file);
        assert_eq!(entry.server, server, "{file}");
        assert_eq!(entry.command, command, "{file}");
        assert_eq!(entry.args, args, "{file}");
        assert_eq!(entry.server_digest, body["server_digest"], "{file}");
        let sent = peer.sent.lock().unwrap().pop().unwrap();
        assert_eq!(sent, json!({"op":"mcp.server_entry","server":server}));
    }
}

#[test]
fn server_entry_maps_the_adapter_refusals() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    peer.management
        .lock()
        .unwrap()
        .push_back(refusal(&sample("server-not-configured.json")));
    assert_eq!(
        transport.server_entry("missing"),
        Err(ServerEntryError::NotConfigured)
    );
    peer.management
        .lock()
        .unwrap()
        .push_back(refusal(&sample("caller-refused.json")));
    assert_eq!(
        transport.server_entry("credential-ref"),
        Err(ServerEntryError::Unavailable)
    );
    // Nothing queued: the route did not carry the request.
    assert_eq!(
        transport.server_entry("credential-ref"),
        Err(ServerEntryError::Unavailable)
    );
}

#[test]
fn server_entry_refuses_a_digest_that_does_not_describe_its_entry() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let mut changed = sample("credential-ref.json");
    changed["entry"]["args"] = json!(["--stdio", "--extra"]);
    let mut upper = sample("credential-ref.json");
    upper["server_digest"] = json!(upper["server_digest"]
        .as_str()
        .unwrap()
        .to_ascii_uppercase());
    let mut other_server = sample("credential-ref.json");
    other_server["server"] = json!("no-cwd");
    for body in [changed, upper, other_server] {
        peer.management
            .lock()
            .unwrap()
            .push_back(reply(body.clone()));
        assert!(
            matches!(
                transport.server_entry("credential-ref"),
                Err(ServerEntryError::Protocol(_))
            ),
            "{body}"
        );
    }
}

#[test]
fn discovery_keeps_the_adapter_refusal_code_and_detail() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let detail =
        json!({"cause":"credential_resolution","server":"credential-ref","env_var":"TOKEN"});
    peer.calls
        .lock()
        .unwrap()
        .push_back(Ok(McpRouteFrame::Error {
            code: "spawn_failed".into(),
            message: "could not start".into(),
            detail: Some(detail.clone()),
        }));
    assert_eq!(
        transport.discover_with_refusal("local").err(),
        Some(RouteDiscoveryError::Refused {
            code: "spawn_failed".into(),
            detail: Some(detail)
        })
    );
    peer.calls
        .lock()
        .unwrap()
        .push_back(Err(McpRouteError::NotSent));
    assert_eq!(
        transport.discover_with_refusal("local").err(),
        Some(RouteDiscoveryError::Route(McpRouteError::NotSent))
    );
}

fn success(spawn_elapsed_ms: Option<u64>) -> Result<McpRouteFrame, McpRouteError> {
    Ok(McpRouteFrame::Success {
        served_from: McpRouteServedFrom::Live,
        observed_at_ms: 1,
        spawn_elapsed_ms,
        payload: json!({"result":{"content":[],"tools":[]}}),
    })
}

fn call() -> TransportRequest {
    TransportRequest {
        request_id: "request".to_string(),
        connection_id: "local".to_string(),
        action: "read".to_string(),
        args: json!({}),
        input_schema: None,
        credential_fingerprint: "unused".to_string(),
        consent: DispatchConsent::None,
        vendor_approval: Default::default(),
    }
}

#[test]
fn a_tool_call_that_starts_the_program_runs_the_spawn_hook_once() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let output = Arc::clone(&seen);
    transport.set_child_spawn_hook(Arc::new(move |id: &str| {
        output.lock().unwrap().push(id.to_string());
    }));
    peer.calls.lock().unwrap().push_back(success(None));
    transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert!(
        seen.lock().unwrap().is_empty(),
        "a warm child is not a start"
    );
    peer.calls.lock().unwrap().push_back(success(Some(1_200)));
    transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(*seen.lock().unwrap(), ["local"]);
    // Discovery that pays a start does not run the hook: discovery reads the
    // entry itself before listing.
    peer.calls.lock().unwrap().push_back(success(Some(900)));
    transport.discover("local").unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn decode_keeps_a_numeric_spawn_time_only() {
    for (metadata, expected) in [
        (None, None),
        (Some(json!(4_000)), Some(4_000)),
        (Some(json!("4000")), None),
    ] {
        let mut response = json!({
            "served_from": "live", "observed_at_ms": 1u64, "payload": {"result": {}}
        });
        if let Some(metadata) = metadata {
            response["spawn_elapsed_ms"] = metadata;
        }
        let Ok(McpRouteFrame::Success {
            spawn_elapsed_ms, ..
        }) = decode_success_frame(&serde_json::to_vec(&response).unwrap())
        else {
            panic!("success frame");
        };
        assert_eq!(spawn_elapsed_ms, expected);
    }
}
