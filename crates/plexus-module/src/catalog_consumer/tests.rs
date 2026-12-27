use super::*;
use crate::{handle_frame, health::HealthState, routes::RouteBindings, runtime_for_test};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use plexus_core::jcs::sha256_hex;
use std::sync::Arc;
use subc_protocol::{
    call_mode::CallMode,
    scope::{ScopeKind, ScopeStamp},
    session::ModuleControlRequest,
    BindIdentity, Flags, FrameType, Priority, RouteTarget,
};

const LINEAR: &str = include_str!("../../../../catalog/linear.jsonc");
const CHECK_SAMPLE: &str = include_str!("../../tests/fixtures/catalog-consumer-v1/check.json");
const PREFETCH_SAMPLE: &str =
    include_str!("../../tests/fixtures/catalog-consumer-v1/prefetch.json");
const BLOB_RECORDS: &str = include_str!("../../tests/fixtures/catalog-generation-v1/records.json");

pub(crate) async fn causes_samples() -> Vec<(&'static str, Value)> {
    let store = crate::test_support::open_memory_store("catalog-causes");
    let fleet = EntorhinalFleet(None);
    let package = "@example/plugin-demo";
    let pin = json!({
        "name": package, "kind": "plugin", "version": "1.0.0",
        "manifest_sha256": sha256_hex(b"signed"), "archive_sha256": sha256_hex(b"archive")
    });
    let peer =
        |_, _: Value| Ok(json!({"offset": 0, "total": 8, "bytes": STANDARD.encode("not-mine")}));
    let legacy = json!({"result":{"ok":false,"refusals":[{"package":package,
        "reason":"sha_mismatch: catalog file does not match its signed SHA-256 digest"}]}});
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    let mut samples = Vec::new();
    for compact in [false, true] {
        let mut params = json!({"plan_id":"example-plan","packages":[pin]});
        if compact {
            params["review"] = json!("compact/v2");
        }
        let reply = dispatch(CHECK, &params, &peer, &store, &fleet).await;
        assert_eq!(serde_json::to_vec(&reply).unwrap(), legacy_bytes);
        if !compact {
            samples.push((
                "install-refusal-legacy.json",
                json!({"request":{"method":CHECK,"params":params},"reply":reply}),
            ));
        }
        params["accepts"] = json!(["refusals.causes"]);
        let reply = dispatch(CHECK, &params, &peer, &store, &fleet).await;
        let mut projected = reply.clone();
        assert_eq!(
            projected["result"]["refusals"][0]
                .as_object_mut()
                .unwrap()
                .remove("causes"),
            Some(json!([{"code":"plugin_damaged","group":"other"}])),
        );
        assert_eq!(serde_json::to_vec(&projected).unwrap(), legacy_bytes);
        if !compact {
            samples.push((
                "install-refusal-with-causes.json",
                json!({"request":{"method":CHECK,"params":params},"reply":reply}),
            ));
        }
        params["packages"][0]["manifest_sha256"] = json!("not-a-digest");
        let malformed = dispatch(CHECK, &params, &peer, &store, &fleet).await;
        assert!(malformed["result"]["refusals"][0].get("causes").is_none());
    }
    samples
}
mod agent_plugins;
mod google_plugins;
mod google_slack_recordings;
mod reach;
mod replaces_v1;
mod review_v2;
mod review_v3_2;
pub(crate) mod signed_folder;
use crate::catalog_loader::parse_catalog_manifest;

fn json_text(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The reply for a package from `plugins/`, with the version its sample was
/// recorded at. Such a package can get a new version, for example for a logo,
/// without any other change to its review.
fn at_recorded_version(mut reply: Value) -> Value {
    reply["result"]["facts"][0]["version"] = json!("1.0.0");
    reply
}

fn review_json(mut reply: Value) -> String {
    // Agents and Projects removes `asks` from each fact before review and hashing.
    if let Some(facts) = reply
        .get_mut("result")
        .and_then(|result| result.get_mut("facts"))
        .and_then(Value::as_array_mut)
    {
        for fact in facts {
            fact.as_object_mut().unwrap().remove("asks");
        }
    }
    serde_json::to_string(&reply).unwrap()
}

fn plan_params(manifest: &[u8]) -> Value {
    let mut params = json_text(CHECK_SAMPLE)[0]["requests"][1]["params"].clone();
    let package = &mut params["packages"][0];
    package["name"] = json!("@cortexkit/plugin-linear");
    package["kind"] = json!("plugin");
    package["manifest_sha256"] = json!(sha256_hex(manifest));
    params
}

fn assert_check_refusal(reply: &Value, code: &str, detail_prefix: &str) {
    assert_eq!(reply["result"]["ok"], false, "{reply}");
    let refusals = reply["result"]["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 1, "{reply}");
    let (actual_code, detail) = refusals[0]["reason"]
        .as_str()
        .unwrap()
        .split_once(": ")
        .unwrap();
    assert_eq!(actual_code, code, "{reply}");
    assert!(detail.starts_with(detail_prefix), "{reply}");
}

#[tokio::test]
async fn catalog_check_refuses_local_scope_without_reading_blobs() {
    let mut params = plan_params(b"unused manifest");
    for kind in ["plugin", "skill"] {
        params["packages"][0]["name"] = json!("@local/plugin-team-docs");
        params["packages"][0]["kind"] = json!(kind);
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("a reserved package must not trigger {method}")
        })
        .await;
        assert_check_refusal(&reply, "reserved_scope", "@local is reserved");
    }
}

#[tokio::test]
async fn catalog_check_rejects_invalid_package_status() {
    let mut params = plan_params(b"unused manifest");
    params["packages"][0]["kind"] = json!("persona");
    for bad_status in [json!("added"), Value::Null, json!(true), json!({})] {
        params["packages"][0]["status"] = bad_status;
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("invalid status must not trigger {method}")
        })
        .await;
        assert_eq!(reply["error"]["code"], "invalid_params", "{reply}");
        assert!(reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("status"));
    }
}

#[tokio::test]
async fn entorhinal_persona_present_dependency_has_an_empty_review() {
    let exchanges = json_text(include_str!(
        "../../tests/fixtures/catalog-present-deps-v1/persona-present-base.json"
    ));
    let check = exchanges
        .as_array()
        .unwrap()
        .iter()
        .find(|exchange| exchange["case"] == "check-child")
        .unwrap();
    let request = json_text(check["request"].as_str().unwrap());
    assert_eq!(request["method"], CHECK);
    let reply = check_without_fleet(
        CHECK,
        &request["params"],
        &|method: &'static str, _: Value| panic!("a persona must not trigger {method}"),
    )
    .await;
    assert_eq!(
        reply,
        json!({"result":{"card_section":"","facts":[],"ok":true}})
    );
}

pub(super) fn linear(key: &str) -> String {
    with_plugin_fields(&LINEAR.replace("\"key\": \"linear\"", &format!("\"key\": \"{key}\"")))
        .to_string()
}

pub(super) fn mcp_connector(key: &str, url: &str) -> Value {
    let mut connector = json_text(&linear(key));
    connector["transport"]["url"] = json!(url);
    connector["auth"]["oauth"]["profile_id"] = json!("mcp");
    connector["actions_baseline"] = json!([]);
    connector["resource_filters"]["write_enabling"] = json!([]);
    connector["tools"] = json!("from_server");
    connector
}

fn with_plugin_fields(source: &str) -> Value {
    let mut manifest = parse_catalog_manifest(source).unwrap().json;
    // The built-in connector manifests do not scope writes, but plugin reviews require it.
    manifest["resource_filters"]["write_enabling"] = json!(["issue_id"]);
    for action in manifest["actions_baseline"].as_array_mut().unwrap() {
        action["input_schema"] = if action["risk"] == "read" {
            json!({"type":"object"})
        } else {
            json!({"type":"object", "properties":{"issue_id":{"type":"string"}}})
        };
    }
    manifest
}

pub(super) fn chunk(bytes: &[u8], offset: usize, length: usize) -> Value {
    let end = bytes.len().min(offset + length);
    json!({"bytes": STANDARD.encode(&bytes[offset..end]), "offset": offset, "total": bytes.len()})
}

struct EmptyFleet;

impl picks::Fleet for EmptyFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents":[]}))
    }
}

async fn check_without_fleet(
    method: &str,
    params: &Value,
    peer: &impl blobs::CatalogPeer,
) -> Value {
    let store = crate::test_support::open_memory_store("catalog-consumer-check");
    dispatch(method, params, peer, &store, &EmptyFleet).await
}

#[test]
fn connector_key_derivation_keeps_hyphens_distinct_from_the_joiner() {
    assert_eq!(
        connector_key("@cortexkit/plugin-notion").as_deref(),
        Some("cortexkit__notion")
    );
    assert_eq!(
        connector_key("@my-org/plugin-linear-issues").as_deref(),
        Some("my_org__linear_issues")
    );
    for name in [
        "@my_org/plugin-notion",
        "@my--org/plugin-notion",
        "@my-org/skill-notion",
    ] {
        assert_eq!(connector_key(name), None);
    }
}

#[tokio::test]
async fn published_blob_bytes_fit_the_request_and_reply_contract() {
    let records = json_text(BLOB_RECORDS);
    let records = records.as_array().unwrap();
    let first = json_text(records[0]["request_bytes"].as_str().unwrap());
    let mut bytes = Vec::new();
    for sample in &records[..4] {
        let request = json_text(sample["request_bytes"].as_str().unwrap());
        let result =
            crate::role_lease::role_reply(json_text(sample["reply_bytes"].as_str().unwrap()))
                .unwrap();
        assert_eq!(request["method"], "catalog.read_blob");
        assert_eq!(request["params"]["sha256"], first["params"]["sha256"]);
        assert_eq!(result["offset"], request["params"]["offset"]);
        assert_eq!(result["offset"], bytes.len());
        bytes.extend(STANDARD.decode(result["bytes"].as_str().unwrap()).unwrap());
    }
    let params = plan_params(&bytes);
    assert_eq!(
        params["packages"][0]["manifest_sha256"],
        first["params"]["sha256"]
    );
    let package: Package = serde_json::from_value(params["packages"][0].clone()).unwrap();
    let read = blobs::manifest(&package, &|method: &'static str, params: Value| {
        assert_eq!(method, first["method"]);
        assert_eq!(params["sha256"], first["params"]["sha256"]);
        let offset = params["offset"].as_u64().unwrap() as usize;
        let length = params["length"].as_u64().unwrap() as usize;
        Ok(chunk(&bytes, offset, length))
    })
    .await
    .unwrap();
    assert_eq!(read, b"catalog package bytes");
}

fn reserved(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}

fn service() -> RouteTarget {
    RouteTarget::InternalService {
        module_id: "plexus".into(),
        service_id: "catalog-consumer".into(),
    }
}

struct Wire {
    state: Arc<ModuleState>,
    bindings: Arc<RouteBindings>,
}

impl Wire {
    fn new() -> Self {
        Self {
            state: Arc::new(ModuleState {
                health: Arc::new(HealthState::new()),
                runtime: runtime_for_test(Arc::new(crate::test_support::open_memory_store(
                    "plugin-wire",
                ))),
            }),
            bindings: Arc::new(RouteBindings::new()),
        }
    }

    async fn bind(
        &self,
        principal: Principal,
        target: RouteTarget,
        scope: Option<ScopeStamp>,
    ) -> (FrameType, Value) {
        let body = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 42,
            epoch: 5,
            target,
            identity: BindIdentity::new("catalog-test", "module"),
            principal: Some(principal),
            scope,
            call_mode: Some(CallMode::Classic),
            role_versions: None,
            consumer_capabilities: None,
            admission_facts: None,
        })
        .unwrap();
        self.request(0, 0, body).await
    }

    async fn request(&self, channel: u16, epoch: u32, body: Value) -> (FrameType, Value) {
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (writer, mut reader) = mpsc::channel(2);
        assert!(handle_frame(frame, &writer, &self.state, &self.bindings)
            .await
            .unwrap());
        let frame = crate::bounded::recv_within(
            reader.recv(),
            crate::bounded::HANG_GUARD,
            "plugin wire response",
        )
        .await;
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }
}

#[tokio::test]
async fn only_exact_unscoped_entorhinal_can_bind_the_catalog_service() {
    let caller = reserved("entorhinal");
    let scoped = ScopeStamp::new(caller.clone(), "agent:example", 1, ScopeKind::Head);
    let tool = RouteTarget::ToolProvider {
        module_id: "plexus".into(),
    };
    let management = RouteTarget::ManagementSurface {
        module_id: "plexus".into(),
    };
    for (principal, target, scope) in [
        (reserved("entorhinal-x"), service(), None),
        (reserved("entorhinalx"), service(), None),
        (reserved("prefrontal"), service(), None),
        (Principal::Direct, service(), None),
        (caller.clone(), service(), Some(scoped)),
        (caller.clone(), tool, None),
        (caller, management, None),
    ] {
        let wire = Wire::new();
        let (kind, body) = wire.bind(principal, target, scope).await;
        assert_eq!(kind, FrameType::Error, "{body}");
        assert_eq!(body["code"], "principal_denied");
        assert!(wire.bindings.binding(42, 5).unwrap().is_none());
    }
}

#[tokio::test]
async fn catalog_service_never_dispatches_tool_or_admin_operations() {
    let wire = Wire::new();
    let (kind, reply) = wire.bind(reserved("entorhinal"), service(), None).await;
    assert_eq!(kind, FrameType::Response, "{reply}");
    for request in [
        json!({"name":"catalog","arguments":{"op":"apps"}}),
        json!({"method":"grants.would_ask","params":{}}),
        json!({"method":crate::manifest::ADMIN_GRANT_OP,"params":{}}),
        json!({"method":"catalog_consumer.check_elsewhere","params":{}}),
    ] {
        let (_, reply) = wire.request(42, 5, request).await;
        assert_eq!(reply["error"]["code"], "unknown_method", "{reply}");
    }
    let prefetch = json_text(PREFETCH_SAMPLE);
    let request = &prefetch[0]["requests"][0];
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":request["method"],"params":request["params"]}),
        )
        .await;
    assert_eq!(reply["result"], prefetch[0]["accepted_reply"]);
    let check = json_text(CHECK_SAMPLE);
    let request = &check[0]["requests"][0];
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":request["method"],"params":request["params"]}),
        )
        .await;
    assert_eq!(
        reply["result"],
        json!({"ok":true,"card_section":""}),
        "ignore other package kinds"
    );
    let (_, reply) = wire
        .request(
            42,
            5,
            json!({"method":"catalog_consumer.check","params":plan_params(b"test input")}),
        )
        .await;
    assert_eq!(
        reply,
        json!({"result":{"ok":false,"refusals":[{
            "package":"@cortexkit/plugin-linear",
            "reason":"catalog_read_failed: Entorhinal route unavailable"
        }]}})
    );
}

#[tokio::test]
async fn bound_non_entorhinal_caller_cannot_call_catalog_methods() {
    let wire = Wire::new();
    let (kind, body) = wire
        .bind(
            Principal::Direct,
            RouteTarget::ManagementSurface {
                module_id: "plexus".into(),
            },
            None,
        )
        .await;
    assert_eq!(kind, FrameType::Response, "{body}");
    for method in ["catalog_consumer.check", "catalog_consumer.prefetch"] {
        let (_, reply) = wire
            .request(42, 5, json!({"method":method,"params":{}}))
            .await;
        assert_eq!(reply["error"]["code"], "unknown_method", "{reply}");
    }
}
