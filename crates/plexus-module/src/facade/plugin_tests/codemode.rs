use super::*;
use crate::call_mode_tests::{bind_route, call_request};
use plexus_core::consent_card::{
    ConsentCards, ElicitationCallError, ElicitationRoute, CONSENT_AWAIT, CONSENT_DETACH,
    CONSENT_GET, CONSENT_REPORT_EXECUTION, CONSENT_REQUEST,
};
use plexus_core::credentials::{CredentialSource, ResolvedCredential};
use plexus_core::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
use plexus_core::scope::{ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use plexus_core::storage::catalog_plugins::{OWNER, PLUGIN_CARRIER};
use plexus_core::transport::{Transport, TransportRequest, TransportResponse};
use plexus_core::GovernanceEngine;
use std::{sync::Mutex, time::Duration};
use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

#[path = "catalog_removed.rs"]
mod catalog_removed;

const RUN: &str = "fixture-run";
const SERVER_PACKAGE: &str = "@cortexkit/plugin-zeta";

fn principal(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

fn stamp(agent: &str, run: Option<&str>) -> ScopeStamp {
    ScopeStamp::new(
        principal("prefrontal"),
        "fixture-scope",
        1,
        if run.is_some() {
            ScopeKind::Ephemeral
        } else {
            ScopeKind::Head
        },
    )
    .with_owner_authorized(true)
    .with_attributes(
        ScopeAttributes::new()
            .with_agent_id(Some(agent.into()))
            .with_delegates(run.is_none())
            .with_run_id(run.map(str::to_owned)),
    )
}

async fn bound(
    state: &Arc<ModuleState>,
    carrier: &str,
    stamp: ScopeStamp,
    mode: CallMode,
) -> Arc<RouteBindings> {
    bound_declaring(state, carrier, stamp, mode, None).await
}

async fn bound_declaring(
    state: &Arc<ModuleState>,
    carrier: &str,
    stamp: ScopeStamp,
    mode: CallMode,
    consumer_capabilities: Option<Vec<String>>,
) -> Arc<RouteBindings> {
    let routes = Arc::new(RouteBindings::new());
    let bind = crate::call_mode_tests::bind_route_declaring(
        state,
        &routes,
        principal(carrier),
        Some(stamp),
        Some(mode),
        consumer_capabilities,
    )
    .await;
    assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
    routes
}

fn install_read(state: &ModuleState) {
    refresh(
        state,
        commit(
            state.store(),
            "install",
            vec![plugin(
                Some("https://example.test"),
                "1.0.0",
                "Find a page by name.",
            )],
            &[],
        ),
    );
}

/// What `install_server_tools` installed, so a test can list the server's
/// tools again.
struct ServerInstall {
    connection: String,
    manifest: plexus_core::manifest::AppManifest,
    discovered: Vec<DiscoveredAction>,
}

impl ServerInstall {
    /// Reconcile the server's tool list again, as a later discovery would.
    fn rediscover(&self, state: &ModuleState) {
        let mcp = McpConnection::new(&self.connection, "https://example.test/mcp");
        plexus_core::CatalogReconciler::new(
            state.store().clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        )
        .reconcile(OWNER, &mcp, &self.manifest, &self.discovered)
        .unwrap();
        state.runtime.plugin_tools.replace(state.store());
    }
}

fn install_server_tools(state: &ModuleState) -> ServerInstall {
    let (mut review, mut access) = plugin(None, "1.0.0", "Work with documents.");
    let mut file = serde_json::to_value(review.manifest.manifest).unwrap();
    file["tools"] = json!("from_server");
    file["actions_baseline"] = json!([{"name":"search","risk":"read"}]);
    review.manifest = plexus_core::ingest_value(file).unwrap();
    let manifest = review.manifest.manifest.clone();
    let tools = [
        (
            "search",
            Some(" Search\tworkspaces\u{2028}by\u{0007}  title. ".into()),
            Some(json!({"readOnlyHint":true})),
        ),
        (
            "edit",
            Some("é".repeat(1_025)),
            Some(json!({"readOnlyHint":false})),
        ),
        (
            "remove",
            Some("Remove a workspace document.".into()),
            Some(json!({"destructiveHint":true})),
        ),
        ("export", Some("Export a document.".into()), None),
        ("missing", None, Some(json!({"readOnlyHint":true}))),
        (
            "blank",
            Some("\n\u{2029}\t".into()),
            Some(json!({"readOnlyHint":true})),
        ),
    ];
    access.tool_names = tools
        .iter()
        .map(|(name, _, _)| format!("zeta_{name}"))
        .collect();
    let ids = commit(
        state.store(),
        "server-install",
        vec![(review, access)],
        &["@cortexkit/plugin-alpha-docs"],
    );
    let install = ServerInstall {
        connection: ids[0].clone(),
        manifest,
        discovered: tools
            .into_iter()
            .map(|(name, description, annotations)| DiscoveredAction {
                name: name.into(),
                title: None,
                description,
                annotations: annotations.and_then(|value| value.as_object().cloned()),
                output_schema: None,
                input_schema: json!({"type":"object"}),
            })
            .collect(),
    };
    install.rediscover(state);
    install
}

async fn recorded_call(
    state: &Arc<ModuleState>,
    carrier: &str,
    stamp: ScopeStamp,
    mode: CallMode,
    request: Value,
) -> Value {
    let routes = bound(state, carrier, stamp.clone(), mode.clone()).await;
    let reply = call_request(state, &routes, &request).await;
    json!({"route": {"principal": principal(carrier), "scope": stamp, "call_mode": mode},
        "request": request, "reply": reply})
}

#[tokio::test]
async fn recorded_plugin_read_uses_the_stamped_fonso() {
    let _stable = crate::remaining_tool_guard_tests::StableDispatch::enable();
    let (state, transport) = mock_module();
    install_read(&state);
    let request =
        json!({"name":REST_TOOL,"arguments":{},"preset":"head","call_key":"fixture/read"});
    let run = stamp(AGENT, Some(RUN));
    let read = recorded_call(
        &state,
        "basal",
        run.clone(),
        CallMode::Codemode,
        request.clone(),
    )
    .await;
    assert_eq!(read["reply"]["isError"], false, "{read}");
    assert_eq!(
        read["reply"]["structuredContent"],
        json!({"ok": true}),
        "{read}"
    );
    assert_eq!(transport.requests().len(), 1);
    let audit = state.store().list_audit(OWNER).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.agent_id.as_deref() == Some(AGENT)
                && row.acting_principal == PLUGIN_CARRIER
                && row.action.as_deref() == Some("find_page")),
        "{audit:?}"
    );

    let prefrontal = recorded_call(
        &state,
        "prefrontal",
        run.clone(),
        CallMode::Codemode,
        request.clone(),
    )
    .await;
    // Shared connections are not visible to modules without a grant.
    assert_eq!(
        prefrontal["reply"]["errorCode"], "connection_not_found",
        "{prefrontal}"
    );

    let unpicked = recorded_call(
        &state,
        "basal",
        stamp("agent-not-picked", Some(RUN)),
        CallMode::Codemode,
        request.clone(),
    )
    .await;
    assert_eq!(
        unpicked["reply"]["errorCode"], "agent_grant_absent",
        "{unpicked}"
    );
    let classic = recorded_call(
        &state,
        "prefrontal",
        stamp(AGENT, None),
        CallMode::Classic,
        request,
    )
    .await;
    assert_eq!(
        classic["reply"]["errorCode"], "plugin_call_mode_unsupported",
        "{classic}"
    );

    install_server_tools(&state);
    let catalog = recorded_call(
        &state,
        "prefrontal",
        run,
        CallMode::Codemode,
        json!({"name":TOOL_CATALOG,
        "arguments":{"preset":"head","params":{"tools":["plugin:alpha/v1","plugin:zeta/v1"]}}}),
    )
    .await;
    let tools = catalog["reply"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7, "{catalog}");
    for (name, description) in [
        (REST_TOOL, "Alpha Docs: find page. Reads data.".into()),
        (
            "zeta_search",
            "Search workspaces by title. Reads data.".into(),
        ),
        (
            "zeta_edit",
            format!("{}… Changes data; asks first.", "é".repeat(1_023)),
        ),
        (
            "zeta_remove",
            "Remove a workspace document. Changes data; asks every time.".into(),
        ),
        (
            "zeta_export",
            "Export a document. Changes data; asks first.".into(),
        ),
        ("zeta_missing", "Zeta: missing. Reads data.".into()),
        ("zeta_blank", "Zeta: blank. Reads data.".into()),
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        assert_eq!(tool["modes"], json!(["codemode"]), "{tool}");
        assert_eq!(tool["description"], description, "{name}");
    }
    assert_eq!(transport.requests().len(), 1);

    // Plugin rows now declare `result_format`, so the catalog sample moved to
    // plugin-codemode-v2; the v1 file keeps the catalog as it was before.
    for (name, sample) in [
        ("read.json", read),
        ("unpicked.json", unpicked),
        ("classic.json", classic),
    ] {
        pinned_in("plugin-codemode-v1", name, &sample);
    }
    for tool in catalog["reply"]["tools"].as_array().unwrap() {
        assert_eq!(tool["result_format"], "tool-result/v1", "{tool}");
    }
}

#[tokio::test]
async fn a_retired_plugin_tool_keeps_its_reply_format() {
    let (state, transport) = mock_module();
    install_read(&state);
    let route = bound(&state, "basal", stamp(AGENT, Some(RUN)), CallMode::Codemode).await;
    refresh(&state, commit(state.store(), "remove", Vec::new(), &[]));

    let request = json!({"name": REST_TOOL, "arguments": {}});
    let reply = call_request(&state, &route, &request).await;
    assert_eq!(reply["isError"], true, "{reply}");
    assert_eq!(reply["errorCode"], "plugin_tool_unavailable", "{reply}");
    assert!(reply.get("error").is_none(), "{reply}");
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_tool_the_service_removed_is_refused_with_its_name_and_the_day() {
    use plexus_core::storage::ToolChoice;

    let (state, transport) = mock_module();
    let mut install = install_server_tools(&state);
    let route = bound(&state, "basal", stamp(AGENT, Some(RUN)), CallMode::Codemode).await;
    let search = json!({"name": "zeta_search", "arguments": {}});

    // Switched off by the person.
    let switch = |off, revision: Option<&str>| {
        state
            .store()
            .set_server_tool(
                OWNER,
                &install.connection,
                ToolChoice {
                    name: "search",
                    off: Some(off),
                    label: None,
                    revision,
                },
                "desktop",
            )
            .unwrap()
            .unwrap();
    };
    switch(true, None);
    let switched_off = call_request(&state, &route, &search).await;
    assert_eq!(switched_off["isError"], true, "{switched_off}");
    const SWITCHED_OFF: &str = "This action is switched off. Nothing was done.";
    assert!(
        switched_off.to_string().contains(SWITCHED_OFF),
        "{switched_off}"
    );
    let revision = state
        .store()
        .server_tools(OWNER, &install.connection)
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|row| row.name == "search")
        .unwrap()
        .revision;
    switch(false, Some(&revision));

    install.discovered.retain(|tool| tool.name != "search");
    install.rediscover(&state);
    let removed = call_request(&state, &route, &search).await;
    let day = state
        .store()
        .tool_removal(
            OWNER,
            &install.connection,
            "search",
            plexus_core::storage::now_ms(),
            "localtime",
        )
        .unwrap()
        .unwrap()
        .day;
    let message = format!(
        "Zeta Workspace Search removed this tool on {day}. Read the plugin's current tool list."
    );
    let expected: Value =
        serde_json::from_str(&switched_off.to_string().replace(SWITCHED_OFF, &message)).unwrap();
    assert_eq!(removed, expected, "only the message differs");
    assert!(transport.requests().is_empty());
}

/// tool-catalog-dynamic/v1: a code program's head-preset `tool.catalog`
/// lists server-listed plugin tools, which the static tool list never names,
/// with `codemode` in `modes` and their `plugin:` tag, and the static tools'
/// entries stay as they were before any plugin was installed.
#[tokio::test]
async fn dynamic_catalog_lists_server_tools_for_code_programs() {
    use sha2::{Digest, Sha256};

    let (state, _) = mock_module();
    let run = stamp(AGENT, Some(RUN));
    let catalog = |tools: Value| json!({"name":TOOL_CATALOG, "arguments":{"preset":"head","params":{"tools":tools}}});
    let entry = |sample: &Value, name: &str| {
        sample["reply"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} is not listed: {sample}"))
    };
    let before = recorded_call(
        &state,
        "prefrontal",
        run.clone(),
        CallMode::Codemode,
        catalog(json!(["web_search"])),
    )
    .await;
    install_server_tools(&state);
    let sample = recorded_call(
        &state,
        "prefrontal",
        run,
        CallMode::Codemode,
        catalog(json!(["web_search", "plugin:zeta/v1"])),
    )
    .await;

    let server = entry(&sample, "zeta_search");
    assert!(
        server["modes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mode| mode == "codemode"),
        "{server}"
    );
    assert_eq!(server["capabilities"], json!(["plugin:zeta/v1"]));
    let manifest = crate::manifest::build(crate::DEFAULT_MODULE_ID);
    assert!(
        !serde_json::to_string(&manifest).unwrap().contains("zeta_"),
        "the static tool list never names a server-listed tool"
    );
    assert!(manifest
        .capabilities
        .unwrap()
        .provides
        .iter()
        .any(|token| token == crate::manifest::TOOL_CATALOG_DYNAMIC_CAPABILITY));

    let fixed = entry(&sample, "web_search");
    assert_eq!(fixed, entry(&before, "web_search"));
    assert!(!fixed["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tag| tag.as_str().unwrap().starts_with("plugin:")));

    pinned_in("tool-catalog-dynamic-v1", "catalog.json", &sample);
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() != Ok("1") {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tool-catalog-dynamic-v1");
        let sums = std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap();
        let expected: String = [
            "catalog.json",
            "discovery-granted.json",
            "discovery-ungranted.json",
        ]
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(directory.join(name)).unwrap();
            format!("{:x}  {name}\n", Sha256::digest(bytes))
        })
        .collect();
        assert_eq!(sums, expected);
    }
}

/// A preset-less catalog request carrying only empty params, the read
/// Automations makes on a program's route before admitting plugin tools.
fn discovery_request() -> Value {
    json!({"name":TOOL_CATALOG,"arguments":{"params":{}}})
}

fn tool_names(sample: &Value) -> Vec<String> {
    sample["reply"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools: {sample}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

/// tool-catalog-dynamic/v1: on a code program's own route, a preset-less
/// `tool.catalog` lists the two search tools and the plugin tools the run's
/// Fonso may use now, exactly as the `head` preset defines them. A Fonso
/// without the plugin grant, or whose grant was revoked, sees only the
/// search tools.
#[tokio::test]
async fn code_program_discovery_lists_the_fonsos_granted_plugin_tools() {
    let (state, transport) = mock_module();
    install_server_tools(&state);
    let head = |tools: Value| json!({"name":TOOL_CATALOG,"arguments":{"preset":"head","params":{"tools":tools}}});
    let read = |agent: &'static str, request: Value| {
        let state = state.clone();
        async move {
            recorded_call(
                &state,
                "basal",
                stamp(agent, Some(RUN)),
                CallMode::Codemode,
                request,
            )
            .await
        }
    };

    let granted = read(AGENT, discovery_request()).await;
    let reply = &granted["reply"];
    let selected = read(
        AGENT,
        head(json!([
            "web_search",
            "github_code_search",
            "plugin:zeta/v1"
        ])),
    )
    .await;
    assert_eq!(reply["tools"], selected["reply"]["tools"], "{granted}");
    let names = tool_names(&granted);
    assert_eq!(
        names[..2],
        ["web_search", "github_code_search"],
        "{names:?}"
    );
    assert!(names[2..].iter().all(|name| name.starts_with("zeta_")));
    assert_eq!(names.len(), 8, "{names:?}");
    assert_eq!(
        reply["capabilities"],
        json!({"call_key": true, "late_results": true})
    );
    assert_eq!(
        reply["presets"],
        json!(["head", "worker", "reader", "flow"])
    );
    assert!(reply.get("capability_guides").is_none(), "{reply}");

    let searches_only = read(AGENT, head(json!(["web_search", "github_code_search"]))).await;
    let ungranted = read("agent-not-picked", discovery_request()).await;
    assert_eq!(
        ungranted["reply"]["tools"], searches_only["reply"]["tools"],
        "{ungranted}"
    );
    assert_eq!(tool_names(&ungranted), ["web_search", "github_code_search"]);

    state
        .store()
        .revoke_catalog_plugin_access(AGENT, SERVER_PACKAGE, "reserved:prefrontal")
        .unwrap();
    let revoked = read(AGENT, discovery_request()).await;
    assert_eq!(tool_names(&revoked), ["web_search", "github_code_search"]);
    assert!(transport.requests().is_empty());

    pinned_in(
        "tool-catalog-dynamic-v1",
        "discovery-granted.json",
        &granted,
    );
    pinned_in(
        "tool-catalog-dynamic-v1",
        "discovery-ungranted.json",
        &ungranted,
    );
}

/// The same preset-less read on any route other than a Basal code program's
/// keeps the discovery answer: presets and no tools, byte for byte.
#[tokio::test]
async fn discovery_on_other_routes_lists_no_tools() {
    let (state, _) = mock_module();
    install_server_tools(&state);
    let unscoped = {
        let routes = Arc::new(RouteBindings::new());
        let bind = bind_route(&state, &routes, principal("basal"), None, None).await;
        assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
        routes
    };
    let flow_stamp = {
        let stamp = stamp(AGENT, None);
        let attributes = stamp.attributes.clone().with_flow_id(Some("flow-1".into()));
        stamp.with_attributes(attributes)
    };
    let routes = [
        ("unscoped", unscoped),
        (
            "flow",
            bound(&state, "basal", flow_stamp, CallMode::Flow).await,
        ),
        (
            "prefrontal",
            bound(
                &state,
                "prefrontal",
                stamp(AGENT, Some(RUN)),
                CallMode::Codemode,
            )
            .await,
        ),
    ];
    for (route, bindings) in routes {
        let reply = call_request(&state, &bindings, &discovery_request()).await;
        assert_eq!(
            plexus_core::jcs_sha256(&reply).unwrap(),
            DISCOVERY_DIGEST,
            "{route}: {reply}"
        );
    }
}

/// SHA-256 of the JCS (RFC 8785 canonical JSON) form of the discovery reply above. It was recorded
/// before code-program routes listed tools for a preset-less read. The reply
/// carries the generation of all tool definitions, so record it again when a
/// definition changes, such as a tool's description.
const DISCOVERY_DIGEST: &str =
    "sha256:385c625571fff504914a0ca70cedd300b79895f51c6852a55513062bb5b07a83";
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_authority_is_limited_to_named_plugin_tools() {
    let (state, transport) = mock_module();
    install_read(&state);
    let run = bound(&state, "basal", stamp(AGENT, Some(RUN)), CallMode::Codemode).await;

    for request in [
        json!({"name":"github","arguments":{"op":"bot_request","request":{"kind":"issue_comment"},"request_nonce":"fixture-bot-write"}}),
        json!({"name":"github_react","arguments":{"repository":"example/work","kind":"issue","target":{"number":1},"reaction":"eyes","request_nonce":"fixture-react"}}),
        json!({"name":"invoke","arguments":{"op":"call","connection":"conn-exa","action":"web_search_exa","args":{}}}),
    ] {
        let reply = call_request(&state, &run, &request).await;
        assert_eq!(
            reply["error"]["code"], "call_mode_unsupported",
            "{request}: {reply}"
        );
    }
    for route in [
        run,
        bound(&state, "prefrontal", stamp(AGENT, None), CallMode::Classic).await,
    ] {
        let reply = call_request(
            &state,
            &route,
            &json!({"name":"invoke","arguments":raw_read()}),
        )
        .await;
        assert_eq!(
            reply["error"]["code"], "plugin_call_mode_unsupported",
            "{reply}"
        );
    }

    let unpicked = bound(
        &state,
        "basal",
        stamp("agent-not-picked", Some(RUN)),
        CallMode::Codemode,
    )
    .await;
    let spoof = call_request(
        &state,
        &unpicked,
        &json!({"name":REST_TOOL,"arguments":{"agent_id":AGENT}}),
    )
    .await;
    assert_eq!(spoof["isError"], true, "{spoof}");

    let other_carrier = Arc::new(RouteBindings::new());
    assert_eq!(
        bind_route(
            &state,
            &other_carrier,
            principal("broca"),
            Some(stamp(AGENT, Some(RUN))),
            Some(CallMode::Codemode)
        )
        .await
        .header
        .ty,
        FrameType::Response
    );
    let refused = call_request(
        &state,
        &other_carrier,
        &json!({"name":REST_TOOL,"arguments":{}}),
    )
    .await;
    assert_eq!(refused["isError"], true, "{refused}");
    assert!(transport.requests().is_empty());
}

/// Basal's plugin grants admit only code programs with a run stamp and
/// flows in flow mode, which have their own checks (see `flow_reads`). A flow
/// stamp on a route in another call mode, or a code program without a run,
/// gets nothing.
#[tokio::test]
async fn basal_plugin_grants_do_not_admit_routes_without_a_run_or_flow_mode() {
    let (state, transport) = mock_module();
    install_read(&state);
    let flow = |run| {
        let stamp = stamp(AGENT, run);
        let attributes = stamp.attributes.clone().with_flow_id(Some("flow-1".into()));
        stamp.with_attributes(attributes)
    };
    let request = json!({"name":REST_TOOL,"arguments":{}});
    for (mode, stamp) in [
        (CallMode::Classic, flow(None)),
        (CallMode::Codemode, flow(Some(RUN))),
        (CallMode::Codemode, stamp(AGENT, None)),
    ] {
        let route = bound(&state, "basal", stamp, mode).await;
        let reply = call_request(&state, &route, &request).await;
        assert_eq!(
            reply["errorCode"], "plugin_call_mode_unsupported",
            "{reply}"
        );
    }

    let run = bound(&state, "basal", stamp(AGENT, Some(RUN)), CallMode::Codemode).await;
    let reply = call_request(
        &state,
        &run,
        &json!({"name":manifest::GITHUB_READ_TOOL,"arguments":{}}),
    )
    .await;
    assert_eq!(reply["error"]["code"], "flow_scope_required", "{reply}");
    assert!(transport.requests().is_empty());
}

struct Cards {
    filed: Mutex<Option<Value>>,
    waiting: Mutex<Option<tokio::sync::oneshot::Sender<Value>>>,
    answer: Mutex<std::sync::mpsc::Receiver<&'static str>>,
}

impl ElicitationRoute for Cards {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn call_scoped(
        &self,
        scope: &CallScope,
        operation: &str,
        params: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        assert_eq!(scope.owner, "reserved:prefrontal");
        assert_eq!(scope.scope_ref, "fixture-scope");
        const ID: &str = "fixture-card";
        match operation {
            CONSENT_REQUEST => {
                assert!(self.filed.lock().unwrap().replace(params).is_none());
                Ok(json!({"elicitation_id":ID}))
            }
            CONSENT_AWAIT | CONSENT_DETACH | CONSENT_GET => {
                assert_eq!(params["elicitation_id"], ID);
                let filed = self.filed.lock().unwrap().clone().unwrap();
                let preview = plexus_core::jcs::canonicalize(&filed["transient_preview"]).unwrap();
                let mut record = json!({"elicitation_id":ID,"kind":"consent",
                    "args_digest":filed["args_digest"],"preview_digest":plexus_core::jcs::sha256_hex(&preview)});
                let answer = if operation == CONSENT_AWAIT {
                    self.waiting
                        .lock()
                        .unwrap()
                        .take()
                        .unwrap()
                        .send(filed)
                        .unwrap();
                    self.answer
                        .lock()
                        .unwrap()
                        .recv_timeout(crate::bounded::HANG_GUARD)
                        .map_err(|_| ElicitationCallError::NotSent)?
                } else if operation == CONSENT_DETACH {
                    record["state"] = json!("pending");
                    return Ok(record);
                } else {
                    "approve"
                };
                if answer == "detach" {
                    return Err(ElicitationCallError::NotSent);
                }
                if answer == "expired" {
                    record["state"] = json!("expired");
                } else {
                    record["state"] = json!("answered");
                    record["answered_choice_id"] = json!(answer);
                }
                Ok(record)
            }
            CONSENT_REPORT_EXECUTION => Ok(Value::Null),
            _ => Err(ElicitationCallError::NotSent),
        }
    }
}

struct RunReader(Mutex<(ScopeDescription, Option<String>)>);

impl ScopeReader for RunReader {
    fn describe(&self, owner: &str, scope_ref: &str) -> Result<ScopeDescription, ScopeReadError> {
        self.describe_plugin_run(owner, scope_ref)
            .map(|(scope, _)| scope)
    }

    fn describe_plugin_run(
        &self,
        owner: &str,
        scope_ref: &str,
    ) -> Result<(ScopeDescription, Option<String>), ScopeReadError> {
        assert_eq!(owner, "reserved:prefrontal");
        assert_eq!(scope_ref, "fixture-scope");
        Ok(self.0.lock().unwrap().clone())
    }
}

/// A service that asks the person for a confirmation whenever a call comes
/// without consent, as Google's mail server does for some reads. Only answered
/// calls reach the mock behind it.
struct AsksWithoutConsent(Arc<MockTransport>);

impl Transport for AsksWithoutConsent {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        if request.consent.is_given() {
            self.0.dispatch(request, credential)
        } else {
            MockTransport::needs_consent(&request)
        }
    }
}

#[derive(Clone, Copy)]
enum ChangeWhileHeld {
    None,
    RevokeGrant,
    EndRun,
    ExpireRun,
    ReplaceRun,
}

async fn answer_held_plugin_call(
    tool: &str,
    choice: &'static str,
    change: ChangeWhileHeld,
) -> (Value, usize) {
    answer_held_plugin_call_on(tool, choice, change, None).await
}

/// `answer_held_plugin_call` on a route whose bind declares
/// `consumer_capabilities`.
async fn answer_held_plugin_call_on(
    tool: &str,
    choice: &'static str,
    change: ChangeWhileHeld,
    consumer_capabilities: Option<Vec<String>>,
) -> (Value, usize) {
    let (mut state, transport) = mock_module();
    let stamp = stamp(AGENT, Some(RUN));
    let reader = Arc::new(RunReader(Mutex::new((
        ScopeDescription {
            status: ScopeStatus::Live,
            owner_configured: true,
            owner_synced: true,
            live: Some(CallScope::from_stamp(&stamp)),
            parent: None,
            expires_at_ms: None,
        },
        Some(RUN.into()),
    ))));
    let (waiting, mut waiting_rx) = tokio::sync::oneshot::channel();
    let (answer, answer_rx) = std::sync::mpsc::channel();
    let cards = Arc::new(Cards {
        filed: Mutex::default(),
        waiting: Mutex::new(Some(waiting)),
        answer: Mutex::new(answer_rx),
    });
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.engine = GovernanceEngine::new(
        runtime.store.clone(),
        Arc::new(StubCredentialSource::default()) as Arc<dyn CredentialSource>,
        Arc::new(AsksWithoutConsent(transport.clone())) as Arc<dyn Transport>,
    )
    .with_scope_reader(reader.clone())
    .with_consent_cards(Arc::new(ConsentCards::new(cards)));
    install_server_tools(&state);
    let routes = bound_declaring(
        &state,
        PLUGIN_CARRIER.strip_prefix("reserved:").unwrap(),
        stamp,
        CallMode::Codemode,
        consumer_capabilities,
    )
    .await;
    let request = json!({"name":tool,"arguments":{},"call_key":"fixture/held"});
    let all_tools = Arc::downgrade(&state.runtime.plugin_tools.current_for_store(state.store()));
    let mut held = tokio::spawn({
        let (state, routes, request) = (state.clone(), routes.clone(), request.clone());
        async move { call_request(&state, &routes, &request).await }
    });
    let card = tokio::select! {
        card = &mut waiting_rx => card.unwrap(),
        reply = &mut held => panic!("the call replied before waiting on a card: {reply:?}"),
        _ = tokio::time::sleep(crate::bounded::HANG_GUARD) => panic!("no card filed for {tool}"),
    };
    assert!(card["dedup_key"].as_str().unwrap().starts_with("call:"));
    assert!(card["options"]
        .as_array()
        .unwrap()
        .iter()
        .any(|option| option["id"] == "approve"));
    let id = card["requester_ref"].as_str().unwrap();
    let stored = state.store().action_request_by_id(id).unwrap().unwrap();
    assert_eq!(stored.call_key.as_deref(), Some("fixture/held"));
    assert!(!stored.scope.unwrap().delegates);
    assert!(transport.requests().is_empty());
    // The answer can take minutes. Until then the call keeps its own tool, not
    // the definitions of every plugin that was installed when it began.
    state.runtime.plugin_tools.replace(state.store());
    assert!(all_tools.upgrade().is_none());
    match change {
        ChangeWhileHeld::None => {}
        ChangeWhileHeld::RevokeGrant => {
            state
                .store()
                .revoke_catalog_plugin_access(AGENT, SERVER_PACKAGE, "reserved:prefrontal")
                .unwrap();
        }
        ChangeWhileHeld::EndRun => reader.0.lock().unwrap().0.status = ScopeStatus::Ended,
        ChangeWhileHeld::ExpireRun => reader.0.lock().unwrap().0.expires_at_ms = Some(1),
        ChangeWhileHeld::ReplaceRun => reader.0.lock().unwrap().1 = Some("replacement".into()),
    }
    answer.send(choice).unwrap();
    let mut reply = held.await.unwrap();
    if choice == "detach" {
        // The pending reply names the card in structuredContent.
        assert_eq!(
            reply["structuredContent"]["code"], "access_pending",
            "{reply}"
        );
        assert!(transport.requests().is_empty());
        reply = call_request(&state, &routes, &request).await;
    }
    if reply["isError"] == false {
        let retry = call_request(&state, &routes, &request).await;
        assert_eq!(retry["isError"], true, "{retry}");
    }
    (reply, transport.requests().len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_first_plugin_write_dispatches_once_after_allow() {
    let (reply, sends) =
        answer_held_plugin_call("zeta_edit", "approve", ChangeWhileHeld::None).await;
    assert_eq!(reply["isError"], false, "{reply}");
    assert_eq!(sends, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_plugin_card_resumes_by_call_key() {
    let (reply, sends) =
        answer_held_plugin_call("zeta_edit", "detach", ChangeWhileHeld::None).await;
    assert_eq!(reply["isError"], false, "{reply}");
    assert_eq!(sends, 1);
}

/// `zeta_search` is labelled as a read and has no card of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_read_the_service_questions_waits_for_one_card() {
    for (choice, change, sent) in [
        ("approve", ChangeWhileHeld::None, 1),
        ("detach", ChangeWhileHeld::None, 1),
        ("deny", ChangeWhileHeld::None, 0),
        ("approve", ChangeWhileHeld::RevokeGrant, 0),
        ("approve", ChangeWhileHeld::EndRun, 0),
    ] {
        let (reply, sends) = answer_held_plugin_call("zeta_search", choice, change).await;
        assert_eq!(reply["isError"], sent == 0, "{choice}: {reply}");
        assert_eq!(sends, sent, "{choice}: {reply}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_plugin_write_rechecks_the_grant_and_run_before_dispatch() {
    let (reply, sends) =
        answer_held_plugin_call("zeta_edit", "approve", ChangeWhileHeld::RevokeGrant).await;
    // Turning the plugin off for the Fonso has ended the question itself.
    assert_eq!(reply["errorCode"], "approval_withdrawn", "{reply}");
    assert_eq!(sends, 0);
    for (change, reason) in [
        (ChangeWhileHeld::EndRun, "scope_ended"),
        (ChangeWhileHeld::ExpireRun, "scope_ended"),
        (ChangeWhileHeld::ReplaceRun, "delegation_withdrawn"),
    ] {
        let (reply, sends) = answer_held_plugin_call("zeta_edit", "approve", change).await;
        assert_eq!(
            reply["structuredContent"]["transmission"], "not_sent",
            "{reply}"
        );
        assert_eq!(reply["errorCode"], reason, "{reply}");
        assert_eq!(sends, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destructive_plugin_card_decline_and_expiry_send_nothing() {
    for (choice, code) in [("deny", "consent_denied"), ("expired", "consent_expired")] {
        let (reply, sends) =
            answer_held_plugin_call("zeta_remove", choice, ChangeWhileHeld::None).await;
        assert_eq!(reply["errorCode"], code, "{reply}");
        assert_eq!(sends, 0);
    }
}

#[path = "held_calls.rs"]
mod held_calls;
#[path = "codemode_v2.rs"]
mod v2;
