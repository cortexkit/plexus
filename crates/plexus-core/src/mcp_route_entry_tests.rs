//! Reading the adapter's settings and tool replies, keeping start refusals,
//! and the one-shot re-read after a tool call starts the server's program.

use std::collections::VecDeque;

use super::*;
use crate::transport::{DispatchConsent, TransmissionState, OPERATOR_DIAGNOSTIC_MESSAGE};

const SAMPLES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../plexus-module/tests/fixtures/mcp-server-entry-v1"
);

fn sample_bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!("{SAMPLES}/{name}")).expect("vendored sample")
}

fn sample(name: &str) -> Value {
    let bytes = std::fs::read(format!("{SAMPLES}/{name}")).expect("vendored sample");
    serde_json::from_slice(&bytes).expect("sample JSON")
}

#[derive(Default)]
struct EntryPeer {
    management: Mutex<VecDeque<Result<McpManagementReply, McpRouteError>>>,
    calls: Mutex<VecDeque<Result<McpRouteFrame, McpRouteError>>>,
    sent: Mutex<Vec<Value>>,
    expect_digest: bool,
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

    fn expect_digest_support(&self) -> ExpectDigestSupport {
        if self.expect_digest {
            ExpectDigestSupport::Supported
        } else {
            ExpectDigestSupport::Unsupported
        }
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
fn server_list_reads_the_vendored_replies() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    peer.management
        .lock()
        .unwrap()
        .push_back(reply(sample("server-list.json")));
    let listed = transport.server_list().expect("server-list.json");
    // The list carries the same digests as the entry replies.
    let digest_of = |file: &str| sample(file)["server_digest"].as_str().unwrap().to_owned();
    assert_eq!(
        listed,
        [
            LocalServerListing {
                server: "credential-ref".into(),
                server_digest: digest_of("credential-ref.json"),
                disabled: true,
            },
            LocalServerListing {
                server: "plain-value".into(),
                server_digest: digest_of("plain-value.json"),
                disabled: false,
            },
        ]
    );
    // The request Plexus sends is the vendored request, byte for byte.
    let sent = peer.sent.lock().unwrap().pop().unwrap();
    assert_eq!(
        serde_json::to_vec(&sent).unwrap(),
        sample_bytes("server-list-request.json")
    );
    peer.management
        .lock()
        .unwrap()
        .push_back(reply(sample("server-list-empty.json")));
    assert_eq!(transport.server_list(), Ok(vec![]));
}

#[test]
fn server_list_maps_the_adapter_refusals() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    // The extra-field request is the adapter's own vector; Plexus never sends
    // one, but its refusal decodes like any other.
    let extra: Value = sample("server-list-extra-field-request.json");
    assert_eq!(extra["op"], "mcp.server_list");
    assert!(extra.get("server").is_some());
    let refused = sample("server-list-extra-field.json");
    assert_eq!(refused["detail"]["field"], "params");
    for (file, code) in [
        ("server-list-extra-field.json", "invalid_params"),
        ("server-list-caller-refused.json", "not admitted"),
    ] {
        peer.management
            .lock()
            .unwrap()
            .push_back(refusal(&sample(file)));
        assert_eq!(
            transport.server_list(),
            Err(ServerListError::Refused(code.into())),
            "{file}"
        );
    }
    // Nothing queued: the route did not carry the request.
    assert_eq!(transport.server_list(), Err(ServerListError::Unavailable));
}

#[test]
fn server_list_refuses_a_reply_that_breaks_its_shape() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let digest = sample("plain-value.json")["server_digest"].clone();
    let item = |server: Value, digest: Value, disabled: Value| json!({"server": server, "server_digest": digest, "disabled": disabled});
    let upper = json!(digest.as_str().unwrap().to_ascii_uppercase());
    for body in [
        json!({}),
        json!({"servers": {}}),
        json!({"servers": [item(json!(""), digest.clone(), json!(false))]}),
        json!({"servers": [item(json!("a"), upper, json!(false))]}),
        json!({"servers": [item(json!("a"), digest.clone(), json!("false"))]}),
        json!({"servers": [
            item(json!("a"), digest.clone(), json!(false)),
            item(json!("a"), digest.clone(), json!(true))
        ]}),
    ] {
        peer.management
            .lock()
            .unwrap()
            .push_back(reply(body.clone()));
        assert!(
            matches!(transport.server_list(), Err(ServerListError::Protocol(_))),
            "{body}"
        );
    }
    // Listed out of order: kept, and sorted by name.
    peer.management
        .lock()
        .unwrap()
        .push_back(reply(json!({"servers": [
            item(json!("b"), digest.clone(), json!(false)),
            item(json!("a"), digest.clone(), json!(false))
        ]})));
    let names: Vec<_> = transport
        .server_list()
        .unwrap()
        .into_iter()
        .map(|listing| listing.server)
        .collect();
    assert_eq!(names, ["a", "b"]);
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
        payload: json!({"content":[],"tools":[]}),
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

/// Records what the transport reports and answers with a fixed digest.
#[derive(Default)]
struct Observer {
    digest: Option<String>,
    started: Mutex<Vec<String>>,
    changed: Mutex<Vec<String>>,
}

impl LocalRouteObserver for Observer {
    fn expected_digest(&self, _connection_id: &str) -> Option<String> {
        self.digest.clone()
    }

    fn program_started(&self, connection_id: &str) {
        self.started.lock().unwrap().push(connection_id.into());
    }

    fn server_changed(&self, connection_id: &str) {
        self.changed.lock().unwrap().push(connection_id.into());
    }
}

const REVIEWED: &str = "fedc7cce0c7c90186f07c3815cfe39ded0a23907eb51a15deeffbec1bce31b44";

fn observed(
    peer: &Arc<EntryPeer>,
    digest: Option<&str>,
) -> (McpRouteTransport<dyn McpRoutePeer>, Arc<Observer>) {
    let transport = transport(peer);
    let observer = Arc::new(Observer {
        digest: digest.map(str::to_owned),
        ..Default::default()
    });
    transport.set_observer(Arc::clone(&observer) as Arc<dyn LocalRouteObserver>);
    (transport, observer)
}

#[test]
fn a_tool_call_that_starts_the_program_reports_it_once() {
    let peer = Arc::new(EntryPeer::default());
    let (transport, observer) = observed(&peer, Some(REVIEWED));
    peer.calls.lock().unwrap().push_back(success(None));
    transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert!(
        observer.started.lock().unwrap().is_empty(),
        "a warm child is not a start"
    );
    peer.calls.lock().unwrap().push_back(success(Some(1_200)));
    transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(*observer.started.lock().unwrap(), ["local"]);
    // Discovery that pays a start is not reported: discovery reads the entry
    // itself before listing.
    peer.calls.lock().unwrap().push_back(success(Some(900)));
    transport.discover("local").unwrap();
    assert_eq!(observer.started.lock().unwrap().len(), 1);
}

#[test]
fn expect_digest_is_sent_only_when_the_adapter_advertises_it() {
    for supported in [false, true] {
        let peer = Arc::new(EntryPeer {
            expect_digest: supported,
            ..Default::default()
        });
        let (transport, _) = observed(&peer, Some(REVIEWED));
        peer.calls.lock().unwrap().push_back(success(None));
        transport.discover("local").unwrap();
        peer.calls.lock().unwrap().push_back(success(None));
        transport.dispatch(call(), &ResolvedCredential::anonymous());
        let sent = peer.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        for request in sent.iter() {
            assert_eq!(
                request.get("expect_digest").cloned(),
                supported.then(|| json!(REVIEWED)),
                "{request}"
            );
        }
    }
}

#[test]
fn a_server_changed_refusal_is_not_sent_and_reported() {
    let peer = Arc::new(EntryPeer {
        expect_digest: true,
        ..Default::default()
    });
    let (transport, observer) = observed(&peer, Some(REVIEWED));
    peer.calls
        .lock()
        .unwrap()
        .push_back(Ok(McpRouteFrame::Error {
            code: "server_changed".into(),
            message: "the entry changed".into(),
            detail: None,
        }));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("server_changed"));
    assert_eq!(response.transmission, TransmissionState::NotSent);
    assert_eq!(*observer.changed.lock().unwrap(), ["local"]);
}

#[test]
fn a_connection_without_a_readable_reviewed_digest_is_not_sent() {
    let peer = Arc::new(EntryPeer::default());
    let (transport, _) = observed(&peer, None);
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.transmission, TransmissionState::NotSent);
    assert!(transport.discover("local").is_err());
    assert!(peer.sent.lock().unwrap().is_empty());
}

#[test]
fn the_catalog_says_whether_the_adapter_takes_expect_digest() {
    let catalog = |entries: Value| serde_json::from_value::<Vec<CatalogEntry>>(entries).unwrap();
    let modules = catalog(json!([
        {"module_id": "mcp-stdio-adapter", "roles": [], "control_ops": [], "state": "running",
         "capabilities": {"provides": [EXPECT_DIGEST_CAPABILITY]}},
        {"module_id": "other", "roles": [], "control_ops": [], "state": "running",
         "capabilities": {"provides": [EXPECT_DIGEST_CAPABILITY]}}
    ]));
    let answer = |modules: &[CatalogEntry]| {
        catalog_answer(modules, "mcp-stdio-adapter", EXPECT_DIGEST_CAPABILITY)
    };
    assert_eq!(answer(&modules), CapabilityAnswer::Advertised);
    let without = |state: &str| {
        catalog(
            json!([{"module_id": "mcp-stdio-adapter", "roles": [], "control_ops": [],
            "state": state, "capabilities": {"provides": []}}]),
        )
    };
    assert_eq!(answer(&without("running")), CapabilityAnswer::NotAdvertised);
    // One that is only starting can be a newer one than the catalog knows yet.
    for state in ["starting", "restarting"] {
        assert_eq!(
            answer(&without(state)),
            CapabilityAnswer::NotThere,
            "{state}"
        );
    }
    let stopped = catalog(
        json!([{"module_id": "mcp-stdio-adapter", "roles": [], "control_ops": [], "state": "stopped",
        "capabilities": {"provides": [EXPECT_DIGEST_CAPABILITY]}}]),
    );
    assert_eq!(answer(&stopped), CapabilityAnswer::NotThere);
    assert_eq!(answer(&modules[1..]), CapabilityAnswer::NotThere);
}

#[test]
fn decode_keeps_a_numeric_spawn_time_only() {
    for (metadata, expected) in [
        (None, None),
        (Some(json!(4_000)), Some(4_000)),
        (Some(json!("4000")), None),
    ] {
        let mut response = json!({
            "served_from": "live", "observed_at_ms": 1u64, "payload": {}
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

#[test]
fn the_capability_cache_fails_closed_and_keeps_an_advertised_check() {
    let start = std::time::Instant::now();
    let later = |secs: u64| start + std::time::Duration::from_secs(secs);
    let reads = std::cell::Cell::new(0);
    use CapabilityAnswer::{Advertised, NotAdvertised, NotThere};
    let read = |answer: Option<CapabilityAnswer>| {
        let reads = &reads;
        move || {
            reads.set(reads.get() + 1);
            answer
        }
    };
    let cache = CapabilityCache::default();
    // No catalog read has succeeded: unknown, and not asked again in the window.
    assert_eq!(
        cache.support(start, read(None)),
        ExpectDigestSupport::Unknown
    );
    assert_eq!(
        cache.support(later(30), read(Some(Advertised))),
        ExpectDigestSupport::Unknown
    );
    assert_eq!(reads.get(), 1);
    // Advertised once: kept through failed and older answers.
    assert_eq!(
        cache.support(later(61), read(Some(Advertised))),
        ExpectDigestSupport::Supported
    );
    assert_eq!(
        cache.support(later(122), read(None)),
        ExpectDigestSupport::Supported
    );
    assert_eq!(
        cache.support(later(183), read(Some(NotAdvertised))),
        ExpectDigestSupport::Supported
    );
    assert_eq!(reads.get(), 4);
    // An adapter that never advertised it stays without it after a failed read.
    let older = CapabilityCache::default();
    assert_eq!(
        older.support(start, read(Some(NotAdvertised))),
        ExpectDigestSupport::Unsupported
    );
    assert_eq!(
        older.support(later(61), read(None)),
        ExpectDigestSupport::Unsupported
    );
    // Not there is not an older one, and is asked again with the next call.
    let starting = CapabilityCache::default();
    for _ in 0..2 {
        assert_eq!(
            starting.support(start, read(Some(NotThere))),
            ExpectDigestSupport::Unknown
        );
    }
    assert_eq!(
        starting.support(later(1), read(Some(Advertised))),
        ExpectDigestSupport::Supported
    );
    // While the adapter restarts, the check that it had is still asked for.
    assert_eq!(
        starting.support(later(62), read(Some(NotThere))),
        ExpectDigestSupport::Supported
    );
    // An older one that is gone may come back as a newer one.
    assert_eq!(
        older.support(later(122), read(Some(NotThere))),
        ExpectDigestSupport::Unknown
    );
}

/// A peer whose catalog has never answered.
#[derive(Default)]
struct UnknownPeer {
    sent: Mutex<Vec<Value>>,
}

impl McpRoutePeer for UnknownPeer {
    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
        self.sent.lock().unwrap().push(request);
        success(None)
    }

    fn expect_digest_support(&self) -> ExpectDigestSupport {
        ExpectDigestSupport::Unknown
    }
}

#[test]
fn a_local_call_is_not_sent_while_the_capability_is_unknown() {
    let peer = Arc::new(UnknownPeer::default());
    let transport: McpRouteTransport<dyn McpRoutePeer> =
        McpRouteTransport::new(Arc::clone(&peer) as Arc<dyn McpRoutePeer>);
    transport.register_connection(McpRouteConnection::new("local", "credential-ref"));
    transport.set_observer(Arc::new(Observer {
        digest: Some(REVIEWED.into()),
        ..Default::default()
    }));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("adapter_unavailable"));
    assert_eq!(response.transmission, TransmissionState::NotSent);
    assert_eq!(
        response.retryability,
        crate::transport::Retryability::AutoRetryable
    );
    assert!(transport.discover("local").is_err());
    assert!(peer.sent.lock().unwrap().is_empty());
}

#[test]
fn a_call_refused_after_a_start_reports_the_start() {
    for (code, started) in [
        ("call_outcome_unknown", true),
        ("child_unresponsive", true),
        ("spawn_failed", true),
        ("server_unknown", false),
        ("child_capacity", false),
    ] {
        let peer = Arc::new(EntryPeer::default());
        let (transport, observer) = observed(&peer, Some(REVIEWED));
        peer.calls
            .lock()
            .unwrap()
            .push_back(Ok(McpRouteFrame::Error {
                code: code.into(),
                message: "refused".into(),
                detail: None,
            }));
        let _ = transport.dispatch(call(), &ResolvedCredential::anonymous());
        assert_eq!(
            observer.started.lock().unwrap().len(),
            usize::from(started),
            "{code}"
        );
    }
}

/// An adapter refusal sample decoded the way the route peer receives one: a
/// subc `ErrorBody` from the adapter's ERROR frame, carried over unchanged.
fn refusal_frame(name: &str) -> McpRouteFrame {
    let body: subc_protocol::ErrorBody =
        serde_json::from_slice(&sample_bytes(name)).expect("adapter error body");
    McpRouteFrame::Error {
        code: body.code,
        message: body.message,
        detail: body.detail,
    }
}

/// A transport for `plain-value`, the server the `expect_digest` samples
/// name, whose reviewed digest is the one `plain-value.json` reports.
fn plain_value(peer: &Arc<EntryPeer>) -> (McpRouteTransport<dyn McpRoutePeer>, Arc<Observer>) {
    let transport = McpRouteTransport::new(Arc::clone(peer) as Arc<dyn McpRoutePeer>);
    transport.register_connection(McpRouteConnection::new("local", "plain-value"));
    let observer = Arc::new(Observer {
        digest: sample("plain-value.json")["server_digest"]
            .as_str()
            .map(str::to_owned),
        ..Default::default()
    });
    transport.set_observer(Arc::clone(&observer) as Arc<dyn LocalRouteObserver>);
    (transport, observer)
}

fn checking_peer() -> Arc<EntryPeer> {
    Arc::new(EntryPeer {
        expect_digest: true,
        ..Default::default()
    })
}

#[test]
fn expect_digest_requests_match_the_vendored_request() {
    let vendored = sample("expect-digest-request.json");
    assert_eq!(
        vendored["expect_digest"],
        sample("plain-value.json")["server_digest"]
    );
    let peer = checking_peer();
    let (transport, _) = plain_value(&peer);
    peer.calls.lock().unwrap().push_back(success(None));
    transport.discover("local").unwrap();
    peer.calls.lock().unwrap().push_back(success(None));
    transport.dispatch(call(), &ResolvedCredential::anonymous());
    let sent = std::mem::take(&mut *peer.sent.lock().unwrap());
    let [mut list, call] = <[Value; 2]>::try_from(sent).expect("one list and one call");
    // Plexus always sends `params`, `{}` for a first page; the sample leaves
    // it out. MCP accepts either, and everything else matches byte for byte.
    assert_eq!(
        list["payload"].as_object_mut().unwrap().remove("params"),
        Some(json!({}))
    );
    assert_eq!(
        String::from_utf8(serde_json::to_vec(&list).unwrap()).unwrap(),
        String::from_utf8(sample_bytes("expect-digest-request.json")).unwrap()
    );
    // A call carries the same member in the same place, beside its own op and
    // payload.
    let mut expected = vendored;
    expected["op"] = json!("tools/call");
    expected["payload"] = json!({"method":"tools/call","params":{"name":"read","arguments":{}}});
    assert_eq!(
        serde_json::to_vec(&call).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}

/// The adapter serves the request whose digest matches, here from its
/// `tools/list` cache. Its `payload` is the server's bare MCP `result`.
#[test]
fn the_vendored_accepted_reply_decodes_as_a_served_frame() {
    assert_eq!(
        decode_success_frame(&sample_bytes("expect-digest-accepted.json")),
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Cache,
            observed_at_ms: 1_700_000_000_000,
            spawn_elapsed_ms: None,
            payload: json!({"tools":[{"name":"example"}]}),
        })
    );
}

#[test]
fn the_vendored_stale_refusal_is_reported_and_never_retried() {
    let stale = refusal_frame("expect-digest-stale.json");
    let peer = checking_peer();
    let (transport, observer) = plain_value(&peer);
    peer.calls.lock().unwrap().push_back(Ok(stale.clone()));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("server_changed"));
    assert_eq!(response.transmission, TransmissionState::NotSent);
    assert_eq!(
        response.retryability,
        crate::transport::Retryability::Terminal
    );
    // The caller gets the fixed phrase, not the adapter's text.
    assert_ne!(
        response.error_message.as_deref(),
        Some("MCP server entry changed since it was reviewed")
    );
    assert_eq!(*observer.changed.lock().unwrap(), ["local"]);
    assert_eq!(
        peer.sent.lock().unwrap().len(),
        1,
        "the call is not retried"
    );
    // Discovery keeps the code and detail for the catalog, which holds the
    // server's tools, and stops at the refused page.
    peer.calls.lock().unwrap().push_back(Ok(stale));
    assert_eq!(
        transport.discover_with_refusal("local").err(),
        Some(RouteDiscoveryError::Refused {
            code: "server_changed".into(),
            detail: Some(json!({"server":"plain-value"})),
        })
    );
    assert_eq!(peer.sent.lock().unwrap().len(), 2);
}

/// Plexus cannot send the malformed request: the digest it sends is the one
/// it recorded from `mcp.server_entry`, and an entry reply whose digest is
/// uppercase is refused. Should the adapter refuse `invalid_params` anyway,
/// the call is final, was not sent, and does not mark the server changed.
#[test]
fn the_vendored_malformed_digest_is_never_recorded_and_its_refusal_is_final() {
    let upper = sample("expect-digest-malformed-request.json")["expect_digest"].clone();
    let mut entry = sample("plain-value.json");
    assert_eq!(
        upper,
        json!(entry["server_digest"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase())
    );
    let peer = checking_peer();
    let (transport, observer) = plain_value(&peer);
    entry["server_digest"] = upper;
    peer.management.lock().unwrap().push_back(reply(entry));
    assert!(matches!(
        transport.server_entry("plain-value"),
        Err(ServerEntryError::Protocol(_))
    ));
    peer.calls
        .lock()
        .unwrap()
        .push_back(Ok(refusal_frame("expect-digest-malformed.json")));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("invalid_params"));
    assert_eq!(response.transmission, TransmissionState::NotSent);
    assert_eq!(
        response.retryability,
        crate::transport::Retryability::Terminal
    );
    assert!(observer.changed.lock().unwrap().is_empty());
}

/// The adapter's success payload is the server's bare MCP `result`. Served
/// for a tool call, the accepted sample's result is the call's answer, with
/// the sample's provenance; read as a `tools/list` page, its tools are found.
#[test]
fn the_vendored_accepted_payload_is_read_as_the_bare_result() {
    let frame = decode_success_frame(&sample_bytes("expect-digest-accepted.json")).unwrap();
    let McpRouteFrame::Success { payload, .. } = frame.clone() else {
        panic!("success frame");
    };
    let page = ToolPage::from_result(payload);
    assert_eq!(
        crate::mcp_payload::tools_from_response(&page.response).unwrap(),
        [json!({"name":"example"})]
    );
    let peer = checking_peer();
    let (transport, _) = plain_value(&peer);
    peer.calls.lock().unwrap().push_back(Ok(frame));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code, None);
    assert_eq!(
        response.response,
        Some(json!({"tools":[{"name":"example"}]}))
    );
    assert_eq!(response.served_from.as_deref(), Some("cache"));
    assert_eq!(response.observed_at_ms, Some(1_700_000_000_000));
}

#[test]
fn the_vendored_live_and_cached_pages_are_read_as_results() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    transport.register_connection(McpRouteConnection::new("local", "weather"));
    for next in [
        "tools-list-next-page-live.json",
        "tools-list-next-page-cache.json",
    ] {
        peer.calls.lock().unwrap().extend(
            ["tools-list-live.json", next].map(|file| decode_success_frame(&sample_bytes(file))),
        );
        let actions = transport.discover("local").expect(next);
        let [forecast, alerts] = actions.as_slice() else {
            panic!("expected one tool per page, got {actions:?}");
        };
        assert_eq!(forecast.name, "get_forecast");
        assert_eq!(forecast.title.as_deref(), Some("Weather forecast"));
        assert_eq!(forecast.input_schema["properties"]["days"]["maximum"], 7);
        assert_eq!(alerts.name, "list_alerts");
        assert_eq!(alerts.input_schema["required"], json!(["region"]));

        let mut first_request = sample("tools-list-request.json");
        first_request["payload"]["params"] = json!({});
        assert_eq!(
            std::mem::take(&mut *peer.sent.lock().unwrap()),
            [first_request, sample("tools-list-next-page-request.json")],
            "{next}"
        );
    }
}

/// The adapter starts the program anew for a fresh list, so only the first page
/// of one listing asks for it, and the next listing asks as always.
#[test]
fn a_list_from_the_program_itself_is_asked_for_once() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    transport.register_connection(McpRouteConnection::new("local", "weather"));
    let pages = [
        "tools-list-fresh-live.json",
        "tools-list-next-page-live.json",
        "tools-list-live.json",
        "tools-list-next-page-cache.json",
    ];
    peer.calls
        .lock()
        .unwrap()
        .extend(pages.map(|file| decode_success_frame(&sample_bytes(file))));
    transport.ask_program_next("local");
    for _ in 0..2 {
        assert_eq!(transport.discover("local").unwrap().len(), 2);
    }
    let first = |file| {
        let mut request = sample(file);
        request["payload"]["params"] = json!({});
        request
    };
    assert_eq!(
        *peer.sent.lock().unwrap(),
        [
            first("tools-list-fresh-request.json"),
            sample("tools-list-next-page-request.json"),
            first("tools-list-request.json"),
            sample("tools-list-next-page-request.json"),
        ]
    );
}

#[test]
fn the_vendored_call_result_keeps_its_content_and_provenance() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    transport.register_connection(McpRouteConnection::new("local", "weather"));
    peer.calls
        .lock()
        .unwrap()
        .push_back(decode_success_frame(&sample_bytes(
            "tools-call-result.json",
        )));
    let request = TransportRequest {
        action: "get_forecast".into(),
        args: json!({"city": "Lisbon"}),
        ..call()
    };
    let response = transport.dispatch(request, &ResolvedCredential::anonymous());
    assert_eq!(response.error_code, None);
    assert_eq!(
        response.response,
        Some(json!({
            "content": [{"text": "Lisbon: sunny, high 24 C", "type": "text"}],
            "isError": false
        }))
    );
    assert_eq!(response.served_from.as_deref(), Some("live"));
    assert_eq!(response.observed_at_ms, Some(1_700_000_003_000));
    assert_eq!(
        *peer.sent.lock().unwrap(),
        [sample("tools-call-request.json")]
    );
}

#[test]
fn the_vendored_rpc_error_is_a_sanitized_tool_failure() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let bytes = sample_bytes("tools-list-error.json");
    // Both routes use the same reply envelope. Dispatch must not return the
    // error object as a successful tool result.
    peer.calls
        .lock()
        .unwrap()
        .push_back(decode_success_frame(&bytes));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("mcp_request_failed"));
    assert_eq!(
        response.error_message.as_deref(),
        Some(OPERATOR_DIAGNOSTIC_MESSAGE)
    );
    assert_eq!(response.response, None);
    assert_eq!(response.transmission, TransmissionState::Sent);
    assert_eq!(response.retryability, Retryability::Terminal);
    assert_eq!(response.served_from.as_deref(), Some("live"));
    assert_eq!(response.observed_at_ms, Some(1_700_000_002_000));
    assert_eq!(peer.sent.lock().unwrap().len(), 1);

    peer.calls
        .lock()
        .unwrap()
        .push_back(decode_success_frame(&bytes));
    assert_eq!(
        transport.discover_with_refusal("local").unwrap_err(),
        RouteDiscoveryError::Route(McpRouteError::Transport)
    );
    assert_eq!(peer.sent.lock().unwrap().len(), 2);
}

#[test]
fn an_rpc_timeout_after_start_preserves_the_unknown_outcome_and_recheck() {
    let peer = checking_peer();
    let (transport, observer) = plain_value(&peer);
    let frame = decode_success_frame(
        br#"{
        "served_from":"live", "observed_at_ms":1, "spawn_elapsed_ms":12,
        "payload_kind":"error", "payload":{"code":-32001,"message":"vendor text"}
    }"#,
    );
    peer.calls.lock().unwrap().push_back(frame);
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code.as_deref(), Some("timeout"));
    assert_eq!(response.transmission, TransmissionState::OutcomeUnknown);
    assert_eq!(response.retryability, Retryability::Terminal);
    assert_eq!(*observer.started.lock().unwrap(), ["local"]);
}

#[test]
fn an_unrecognized_payload_kind_is_a_protocol_error() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    for kind in [json!("future"), Value::Null] {
        let mut body = sample("tools-call-result.json");
        body["payload_kind"] = kind;
        let frame = decode_success_frame(&serde_json::to_vec(&body).unwrap());
        peer.calls.lock().unwrap().push_back(frame);
        let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
        assert_eq!(response.error_code.as_deref(), Some("mcp_protocol_error"));
        assert_eq!(response.response, None);
        assert_eq!(response.transmission, TransmissionState::OutcomeUnknown);
    }
}

#[test]
fn a_reply_without_payload_kind_is_still_a_bare_result() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let frame = decode_success_frame(
        br#"{
        "served_from":"live", "observed_at_ms":1,
        "payload":{"code":-32602,"message":"unmarked result"}
    }"#,
    );
    peer.calls.lock().unwrap().push_back(frame);
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code, None);
    assert_eq!(
        response.response,
        Some(json!({"code":-32602,"message":"unmarked result"}))
    );
}

/// A server's tools over two `tools/list` pages, each served as a bare
/// result: the first page's `nextCursor` asks for the second, and every tool
/// is discovered with its schema. A `tools/call` result is decoded the same
/// way a remote server's is.
#[test]
fn tool_pages_and_call_results_are_read_from_bare_results() {
    let peer = Arc::new(EntryPeer::default());
    let transport = transport(&peer);
    let read_schema = json!({
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"]
    });
    let served = |payload: Value| {
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Live,
            observed_at_ms: 1,
            spawn_elapsed_ms: None,
            payload,
        })
    };
    peer.calls.lock().unwrap().extend([
        served(json!({
            "tools": [{
                "name": "read_note",
                "title": "Read note",
                "description": "Read one note.",
                "inputSchema": read_schema,
                "annotations": {"readOnlyHint": true}
            }],
            "nextCursor": "page-2"
        })),
        served(json!({
            "tools": [{"name": "write_note", "inputSchema": {"type": "object"}}]
        })),
    ]);
    let actions = transport.discover("local").expect("two pages of tools");
    let names: Vec<_> = actions.iter().map(|action| action.name.as_str()).collect();
    assert_eq!(names, ["read_note", "write_note"]);
    assert_eq!(actions[0].title.as_deref(), Some("Read note"));
    assert_eq!(actions[0].input_schema, read_schema);
    let sent = std::mem::take(&mut *peer.sent.lock().unwrap());
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["payload"]["params"], json!({}));
    assert_eq!(sent[1]["payload"]["params"], json!({"cursor": "page-2"}));

    peer.calls.lock().unwrap().push_back(served(json!({
        "content": [{"type": "text", "text": "{\"text\":\"hello\"}"}],
        "structuredContent": {"text": "hello"},
        "isError": false
    })));
    let response = transport.dispatch(call(), &ResolvedCredential::anonymous());
    assert_eq!(response.error_code, None);
    assert_eq!(response.response, Some(json!({"text": "hello"})));
}
