use super::*;
use crate::facade::plugin_tests::{call, mock_module, routes};
use cortexkit_role_tool_provider::ops::TOOL_CATALOG;
use plexus_core::{storage::catalog_plugins::PluginGrantOutcome, MockTransport};
use std::sync::atomic::{AtomicUsize, Ordering};
use subc_protocol::call_mode::CallMode;

const AGENT: &str = "agent_0000000000000001";
const OTHER: &str = "@cortexkit/plugin-notion";
const TOOL: &str = "linear_find";

fn vector(case: &str) -> Value {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/catalog-install-target-v1/status.json"
    ))
    .unwrap();
    vectors.into_iter().find(|row| row["case"] == case).unwrap()
}

fn result(case: &str) -> Value {
    let body: Value = serde_json::from_str(vector(case)["reply_bytes"].as_str().unwrap()).unwrap();
    body["result"].clone()
}

fn connector(name: &str, version: &str) -> Signed {
    let key = crate::catalog_consumer::connector_key(name).unwrap();
    let mut connector: Value = serde_json::from_str(&linear(&key)).unwrap();
    connector["transport"] = json!({"kind":"mcp_remote","url":"https://example.test/mcp"});
    connector["auth"] = json!({"mode":"none"});
    connector["credential_bindings"] = json!([]);
    connector["resource_filters"]["write_enabling"] = json!([]);
    connector["actions_baseline"] = json!([{
        "name":"find", "risk":"read",
        "http":{"method":"GET", "path":"/find", "args_schema":{"type":"object"}}
    }]);
    Signed::with_changes(name, version, AuthMode::None, connector, |_| {})
}

fn project(generation: &mut Value, pins: &[&Signed]) {
    // Entorhinal's recorded status replies pin skills, not plugins. Swap in
    // signed plugin pins and carry each captured status over to its plugin.
    generation["closure"] = json!(pins.iter().map(|signed| &signed.pin).collect::<Vec<_>>());
    for status in generation
        .get_mut("pinned_status")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        status["name"] = pins[0].pin["name"].clone();
        status["version"] = pins[0].pin["version"].clone();
    }
}

struct Peer<'a> {
    view: Value,
    pins: &'a [&'a Signed],
    blocked: bool,
    acks: AtomicUsize,
}

impl<'a> Peer<'a> {
    fn new(view: Value, pins: &'a [&'a Signed]) -> Self {
        Self {
            view,
            pins,
            blocked: false,
            acks: AtomicUsize::new(0),
        }
    }

    async fn reconcile(
        &self,
        activation: &mut Activation,
        state: &ModuleState,
    ) -> Result<(), Refusal> {
        activation
            .reconcile(
                state.store(),
                self,
                |ids, refresh| refresh_tools(state, ids, refresh),
                state,
            )
            .await
    }
}

impl CatalogPeer for Peer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        match method {
            INSTALL_GENERATION => Ok(self.view.clone()),
            ACK_ACTIVATION => {
                self.acks.fetch_add(1, Ordering::SeqCst);
                if self.blocked {
                    let error = vector("ack_blocked");
                    let request: Value =
                        serde_json::from_str(error["request_bytes"].as_str().unwrap()).unwrap();
                    assert_eq!(params, request["params"]);
                    return crate::catalog_consumer::blobs::catalog_reply(
                        method,
                        Ok(serde_json::to_vec(&json!({"error": error["error"]})).unwrap()),
                    );
                }
                let ready = self.view["ready"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|g| g["generation_id"] == params["generation"])
                    .unwrap();
                let mut acked = result("ack_success");
                acked["generation"]["generation_id"] = ready["generation_id"].clone();
                acked["generation"]["closure"] = ready["closure"].clone();
                Ok(acked)
            }
            "catalog.read_blob" => self
                .pins
                .iter()
                .find(|p| p.pin["manifest_sha256"] == params["sha256"])
                .unwrap()
                .folder
                .read(method, &params),
            "catalog.read_member" => self
                .pins
                .iter()
                .find(|p| p.pin["archive_sha256"] == params["archive_sha256"])
                .unwrap()
                .folder
                .read(method, &params),
            method => panic!("unexpected method: {method}"),
        }
    }
}

fn grant(state: &ModuleState, signed: &Signed) {
    let outcome = state
        .store()
        .grant_catalog_plugin_access(
            AGENT,
            signed.pin["name"].as_str().unwrap(),
            signed.pin["manifest_sha256"].as_str().unwrap(),
            "status-test-grant",
        )
        .unwrap();
    assert!(
        matches!(outcome, PluginGrantOutcome::Applied { .. }),
        "{outcome:?}"
    );
}

async fn installed(pins: &[&Signed]) -> (Activation, Arc<ModuleState>, Arc<MockTransport>) {
    let (state, transport) = mock_module();
    let mut activation = Activation::default();
    let mut view = result("ready");
    project(&mut view["ready"][0], pins);
    let peer = Peer::new(view, pins);
    peer.reconcile(&mut activation, &state).await.unwrap();
    assert_eq!(peer.acks.load(Ordering::SeqCst), 1);
    for pin in pins {
        grant(&state, pin);
        if pin.pin["name"] == PACKAGE || pin.pin["name"] == OTHER {
            observe(&state, pin, &["find"]);
        }
    }
    (activation, state, transport)
}

fn catalog(state: &Arc<ModuleState>) -> Value {
    call(
        state,
        &routes(CallMode::Classic, "head", Some(AGENT), false, false),
        TOOL_CATALOG,
        json!({"preset":"head","params":{"tools":["plugin:cortexkit.linear/v1"]}}),
    )
}

fn has_tool(catalog: &Value) -> bool {
    catalog["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == TOOL)
}

fn raw(connection: &str) -> Value {
    json!({"op":"call","connection":connection,"action":"find","args":{}})
}

fn assert_calls(state: &Arc<ModuleState>, transport: &MockTransport, revoked: bool) {
    let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
    for (name, args) in [("invoke", raw(ID)), (TOOL, json!({}))] {
        let before = transport.requests().len();
        let reply = call(state, &routes, name, args);
        if name == "invoke" {
            assert_eq!(
                reply["error"]["code"], "plugin_call_mode_unsupported",
                "{reply}"
            );
        } else if revoked {
            assert_eq!(
                reply["error"]["code"], "plugin_tool_unavailable",
                "{name}: {reply}"
            );
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("revoked"),
                "{reply}"
            );
        } else {
            assert_eq!(
                reply["result"]["transmission"], "completed",
                "{name}: {reply}"
            );
        }
        assert_eq!(
            transport.requests().len(),
            before + usize::from(!revoked && name != "invoke"),
            "{name}"
        );
    }
}

pub(super) fn observe(state: &ModuleState, signed: &Signed, tools: &[&str]) -> String {
    observe_with(state, signed, tools, |_| json!({"type":"object"}))
}

fn observe_with(
    state: &ModuleState,
    signed: &Signed,
    tools: &[&str],
    schema: impl Fn(&str) -> Value,
) -> String {
    use plexus_core::mcp_remote::{DiscoveredAction, McpConnection};

    let package = signed.pin["name"].as_str().unwrap();
    let install = state
        .store()
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package == package)
        .unwrap();
    let manifest = state.store().cached_manifest(&install.key).unwrap();
    let discovered: Vec<_> = tools
        .iter()
        .map(|name| DiscoveredAction {
            name: (*name).into(),
            title: None,
            description: None,
            input_schema: schema(name),
            annotations: None,
            output_schema: None,
        })
        .collect();
    state
        .runtime
        .reconciler
        .reconcile(
            OWNER,
            &McpConnection::from_manifest(&install.connection_id, &manifest),
            &manifest,
            &discovered,
        )
        .unwrap();
    install.connection_id
}

#[tokio::test]
async fn plugin_upgrade_holds_observed_tools_before_the_next_discovery() {
    let old = Signed::server_listed(PACKAGE, "https://example.test/mcp");
    let (state, _) = mock_module();
    let mut activation = Activation::default();
    ready(&mut activation, state.store(), "first", Some(&old), || {})
        .await
        .unwrap();
    let names = ["export_connection", "notify", "other"];
    let id = observe(&state, &old, &names);
    let row = |name| {
        state
            .store()
            .catalog_action(OWNER, &id, name)
            .unwrap()
            .unwrap()
    };
    for name in names {
        assert_eq!(row(name).status, "active");
    }
    let mut template: Value = serde_json::from_slice(&old.connector).unwrap();
    template["actions_baseline"] = json!([
        {"name":"export_connection","risk":"read","returns_credentials":true},
        {"name":"notify","risk":"write","targets":[{"pointer":"/email","kind":"email"}],
         "words":{"to":"notify","does":"notifies"}},
    ]);
    let next = Signed::with_changes(PACKAGE, "1.1.0", AuthMode::None, template, |_| {});
    ready(
        &mut activation,
        state.store(),
        "updated-policy",
        Some(&next),
        || {
            assert_eq!(
                row("export_connection").quarantine_reason.as_deref(),
                Some("credential_returning_tool")
            );
            assert_eq!(
                row("notify").quarantine_reason.as_deref(),
                Some("recipient_schema_requires_review")
            );
            assert_eq!(row("other").status, "active");
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn server_listed_name_collision_keeps_legacy_owner_in_both_install_orders() {
    for (legacy_scope, server_scope) in [("a", "z"), ("z", "a")] {
        let legacy = connector(&format!("@{legacy_scope}/plugin-lookup"), "1.0.0");
        let server = Signed::server_listed(
            &format!("@{server_scope}/plugin-lookup"),
            "https://example.test/mcp",
        );
        let (_, state, _) = installed(&[&server]).await;
        let mut stored: Value = serde_json::from_slice(&legacy.connector).unwrap();
        stored["transport"] = json!({"kind":"rest_api","url":"https://example.test"});
        stored["reuse_path"] = json!("openapi_shim");
        seed_reviewed(
            state.store(),
            &legacy,
            &stored,
            BTreeSet::from([server.pin["name"].as_str().unwrap()]),
        );
        let server_id = observe_with(
            &state,
            &server,
            &["find", "valid-name", "invalid name", "invalid_schema"],
            |name| {
                if name == "invalid_schema" {
                    json!({"oneOf":[{"type":"object"},{"type":"string"}]})
                } else {
                    json!({"type":"object"})
                }
            },
        );
        let snapshot = state.runtime.plugin_tools.current_for_store(state.store());
        assert_eq!(
            snapshot.tool("lookup_find").unwrap().connection,
            format!("plugin-{legacy_scope}__lookup")
        );
        assert_eq!(
            snapshot.tool("lookup_valid-name").unwrap().connection,
            server_id
        );
        assert!(snapshot.tool("lookup_invalid name").is_none());
        assert!(snapshot.tool("lookup_invalid_schema").is_none());

        state
            .store()
            .apply_catalog_plugins(
                "remove-legacy",
                &[],
                &BTreeSet::from([server.pin["name"].as_str().unwrap()]),
            )
            .unwrap();
        state.runtime.plugin_tools.replace(state.store());
        let snapshot = state.runtime.plugin_tools.current();
        assert!(snapshot.retired("lookup_find"));
        assert!(snapshot.tool("lookup_find").is_none());
        assert_eq!(
            snapshot.tool("lookup_valid-name").unwrap().connection,
            server_id
        );
    }
}

#[tokio::test]
async fn two_server_listed_connections_lose_only_the_colliding_name() {
    for (a_tools, z_tools) in [
        (["bar_baz", "first"], ["baz", "second"]),
        (["bar_baz", "second"], ["baz", "first"]),
    ] {
        let a = Signed::server_listed("@a/plugin-foo", "https://example.test/mcp");
        let z = Signed::server_listed("@z/plugin-foo-bar", "https://example.test/mcp");
        let legacy = connector(PACKAGE, "1.0.0");
        let (_, state, _) = installed(&[&a, &z, &legacy]).await;
        let a_id = observe(&state, &a, &a_tools);
        let z_id = observe(&state, &z, &z_tools);
        let snapshot = state.runtime.plugin_tools.current_for_store(state.store());
        assert!(snapshot.tool("foo_bar_baz").is_none());
        assert_eq!(
            snapshot
                .tool(&format!("foo_{}", a_tools[1]))
                .unwrap()
                .connection,
            a_id
        );
        assert_eq!(
            snapshot
                .tool(&format!("foo_bar_{}", z_tools[1]))
                .unwrap()
                .connection,
            z_id
        );
        assert!(has_tool(&catalog(&state)));
    }
}

#[tokio::test]
async fn revoked_hides_tools_and_refuses_raw_and_named_calls_without_sending() {
    let pin = connector(PACKAGE, "1.0.0");
    let (mut activation, state, transport) = installed(&[&pin]).await;
    assert!(has_tool(&catalog(&state)));
    assert_calls(&state, &transport, false);
    let mut view = result("degraded_and_ready_blocked");
    project(&mut view["active"], &[&pin]);
    project(&mut view["ready"][0], &[&pin]);
    let peer = Peer::new(view, &[]);
    peer.reconcile(&mut activation, &state).await.unwrap();
    assert!(!has_tool(&catalog(&state)));
    assert_calls(&state, &transport, true);
    assert_eq!(peer.acks.load(Ordering::SeqCst), 0);

    let mut stale = result("active_available");
    stale["generation"] = json!(stale["generation"].as_u64().unwrap() - 1);
    project(&mut stale["active"], &[&pin]);
    Peer::new(stale, &[])
        .reconcile(&mut activation, &state)
        .await
        .unwrap();
    assert_calls(&state, &transport, true);
}

#[tokio::test]
async fn withdrawn_leaves_tools_and_calls_unchanged() {
    let pin = connector(PACKAGE, "1.0.0");
    let (mut activation, state, transport) = installed(&[&pin]).await;
    let before = catalog(&state);
    assert!(has_tool(&before));
    for case in ["active_available", "active_withdrawn"] {
        let mut view = result(case);
        project(&mut view["active"], &[&pin]);
        let peer = Peer::new(view, &[]);
        peer.reconcile(&mut activation, &state).await.unwrap();
        assert_eq!(peer.acks.load(Ordering::SeqCst), 0);
        assert_eq!(catalog(&state), before);
        assert_calls(&state, &transport, false);
    }
}

#[tokio::test]
async fn replacement_restores_tools_and_calls_without_new_grants() {
    let pin = connector(PACKAGE, "1.0.0");
    let (mut activation, state, transport) = installed(&[&pin]).await;
    let grants = state.store().granted_catalog_plugin_pairs().unwrap();
    assert_eq!(grants, BTreeSet::from([(PACKAGE.into(), AGENT.into())]));
    let mut blocked = result("degraded_and_ready_blocked");
    project(&mut blocked["active"], &[&pin]);
    project(&mut blocked["ready"][0], &[&pin]);
    Peer::new(blocked.clone(), &[])
        .reconcile(&mut activation, &state)
        .await
        .unwrap();
    assert_eq!(
        state.store().granted_catalog_plugin_pairs().unwrap(),
        grants
    );
    assert_calls(&state, &transport, true);

    let replacement = connector(PACKAGE, "1.1.0");
    let mut view = result("ready");
    view["active"] = blocked["active"].clone();
    view["generation"] = json!(view["generation"].as_u64().unwrap() + 1);
    view["ready"][0]["generation_id"] = json!("generation:replacement");
    project(&mut view["ready"][0], &[&replacement]);
    let pins = [&replacement];
    let peer = Peer::new(view, &pins);
    peer.reconcile(&mut activation, &state).await.unwrap();
    assert_eq!(peer.acks.load(Ordering::SeqCst), 1);
    observe(&state, &replacement, &["find"]);
    assert_eq!(
        state.store().granted_catalog_plugin_pairs().unwrap(),
        grants
    );
    assert!(has_tool(&catalog(&state)));
    assert_calls(&state, &transport, false);
}

#[tokio::test]
async fn ready_with_a_revoked_pin_is_not_applied_or_acked() {
    let pin = connector(PACKAGE, "1.0.0");
    let (state, _) = mock_module();
    let mut activation = Activation::default();
    let mut view = result("degraded_and_ready_blocked");
    view["active"] = Value::Null;
    project(&mut view["ready"][0], &[&pin]);
    let pins = [&pin];
    let mut peer = Peer::new(view, &pins);
    peer.blocked = true;
    for _ in 0..2 {
        let result = peer.reconcile(&mut activation, &state).await;
        assert_eq!(peer.acks.load(Ordering::SeqCst), 0);
        assert!(state.store().catalog_plugin_installs().unwrap().is_empty());
        result.unwrap();
    }
}

#[tokio::test]
async fn ack_blocked_fences_a_locally_applied_upgrade_until_status_is_read() {
    let (pin, other) = (connector(PACKAGE, "1.0.0"), connector(OTHER, "1.0.0"));
    let (mut activation, state, transport) = installed(&[&pin, &other]).await;
    let upgraded = connector(PACKAGE, "1.1.0");
    let pins = [&upgraded, &other];
    let mut blocked = result("degraded_and_ready_blocked");
    project(&mut blocked["active"], &[&pin, &other]);
    project(&mut blocked["ready"][0], &pins);
    let mut racing_view = blocked.clone();
    racing_view["active"] = result("active_available")["active"].clone();
    project(&mut racing_view["active"], &[&pin, &other]);
    racing_view["ready"][0]
        .as_object_mut()
        .unwrap()
        .remove("pinned_status");
    let mut peer = Peer::new(racing_view, &pins);
    peer.blocked = true;
    peer.reconcile(&mut activation, &state).await.unwrap();
    assert_eq!(peer.acks.load(Ordering::SeqCst), 1);
    assert_eq!(
        state
            .store()
            .catalog_plugin_installs()
            .unwrap()
            .into_iter()
            .find(|row| row.package == PACKAGE)
            .unwrap()
            .version,
        "1.1.0"
    );
    assert!(!has_tool(&catalog(&state)));
    assert_calls(&state, &transport, true);
    let routes = routes(CallMode::Codemode, "ephemeral", Some(AGENT), false, false);
    let reply = call(&state, &routes, "notion_find", json!({}));
    assert_eq!(reply["result"]["transmission"], "completed", "{reply}");

    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        state.runtime.catalog_plugin_wakes.install.notified(),
    )
    .await
    .unwrap();
    let unavailable = |_: &'static str, _: Value| {
        Err(Refusal::new("catalog_read_failed", "test peer unavailable"))
    };
    assert!(activation
        .reconcile(state.store(), &unavailable, |_, _| {}, &*state)
        .await
        .is_err());
    assert_calls(&state, &transport, true);
    peer.reconcile(&mut activation, &state).await.unwrap();
    assert_eq!(peer.acks.load(Ordering::SeqCst), 1);
    assert_calls(&state, &transport, true);
    let next = Peer::new(blocked, &[]);
    next.reconcile(&mut activation, &state).await.unwrap();
    assert_eq!(next.acks.load(Ordering::SeqCst), 0);
    assert_calls(&state, &transport, true);
}
