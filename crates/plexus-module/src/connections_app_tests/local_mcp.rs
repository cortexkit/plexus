//! Local MCP servers: the adopt form of `connections.add_mcp`, the settings
//! digest that ties each connection to the program the person reviewed, the
//! overview row, removal, and how the adapter's start failures show. Accepting
//! a changed program is in `accept_change.rs`.

use super::{
    added_mcp::{connection_row, fleet_with},
    app_ops::{answer_check, begin_check},
    *,
};
use plexus_core::catalog::LocalMcpTransport;
use plexus_core::storage::history_reports::ReportKind;
use plexus_core::transport::DispatchConsent;
use plexus_core::{
    McpManagementReply, McpRouteError, McpRouteFrame, McpRoutePeer, McpRouteServedFrom,
    ResolvedCredential, Transport, TransportRequest,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

#[path = "local_mcp/accept_change.rs"]
mod accept_change;

const ADD: &str = "connections.add_mcp";
const REMOVE: &str = "connections.remove_mcp";
const TOOLS: &str = "connections.tools";
const APPROVE: &str = "connections.tools.approve";
const SERVER: &str = "acme-files";
const PACKAGE: &str = "@local/plugin-acme-files";
const CONNECTION: &str = "plugin-added__acme_files";
const TOKEN_REF: &str = "apikey:mcp-env-acme-files:FILES_TOKEN";
const PLAIN_VALUE: &str = "read-write-fixture";
const ADA: &str = "local-picks-ada";
const BO: &str = "local-picks-bo";
/// A second server in the adapter's settings, which no connection uses.
const NOTES: &str = "acme-notes";

/// The store's file in a rig's scratch directory.
const STORE: &str = "store.db";

/// The adapter's settings entry for the fixture server. `FILES_MODE` is a
/// plain value and `FILES_TOKEN` a vault reference; neither may reach an
/// overview row.
fn entry(args: &[&str]) -> Value {
    json!({
        "command": "npx",
        "args": args,
        "env": {
            "FILES_TOKEN": {"credential_ref": {"vault_ref": TOKEN_REF}},
            "FILES_MODE": {"value": PLAIN_VALUE}
        }
    })
}

fn first_entry() -> Value {
    entry(&["-y", "@acme/mcp-files", "/home/example/notes"])
}

/// The entry for [`NOTES`]. Its environment is the fixture's, so a leak of
/// it into a `not_added` row shows the same way.
fn notes_entry() -> Value {
    entry(&["-y", "@acme/mcp-notes"])
}

fn changed_entry() -> Value {
    entry(&[
        "-y",
        "@acme/mcp-files",
        "/home/example/notes",
        "--allow-delete",
    ])
}

/// The digest the adapter reports: SHA-256 of the RFC 8785 bytes of `entry`.
fn digest(entry: &Value) -> String {
    plexus_core::jcs::sha256_hex(&plexus_core::jcs::canonicalize(entry).unwrap())
}

/// A stand-in for the stdio adapter's management route. It answers
/// `mcp.server_entry` from its settings, lists two tools, and serves calls.
#[derive(Default)]
struct FakeAdapter {
    entries: Mutex<BTreeMap<String, Value>>,
    next_entry_reply: Mutex<Option<Result<McpManagementReply, McpRouteError>>>,
    list_refusal: Mutex<Option<(String, Value)>>,
    start_on_next_call: AtomicBool,
    /// Whether this adapter advertises `mcp-expect-digest/v1`. When it does,
    /// it refuses `server_changed` for a request whose `expect_digest` is not
    /// its entry's digest, as the adapter does before touching a child.
    expect_digest: AtomicBool,
    /// The text of the next list refusals, when set.
    list_message: Mutex<Option<String>>,
    /// The `tools/call` result to serve instead of a plain success.
    call_result: Mutex<Option<Value>>,
    /// A refusal code to answer the next `tools/call` with.
    call_refusal: Mutex<Option<String>>,
    /// An entry that replaces the server's entry right after the next
    /// `mcp.server_entry` answer: the settings change between the read and
    /// the list that follows it.
    change_after_read: Mutex<Option<Value>>,
    /// Servers the adapter's settings turn off; they are listed as disabled.
    disabled: Mutex<BTreeSet<String>>,
    /// Listed digests that differ from the server's entry.
    listed_digest: Mutex<BTreeMap<String, String>>,
    /// The answer to every `mcp.server_list` instead of the list, when set.
    list_reply: Mutex<Option<Result<McpManagementReply, McpRouteError>>>,
    requests: Mutex<Vec<Value>>,
}

impl FakeAdapter {
    fn with_entry(server: &str, entry: Value) -> Arc<Self> {
        let adapter = Arc::new(Self::default());
        adapter.set_entry(server, entry);
        adapter
    }

    fn set_entry(&self, server: &str, entry: Value) {
        self.entries.lock().unwrap().insert(server.into(), entry);
    }

    fn remove_entry(&self, server: &str) {
        self.entries.lock().unwrap().remove(server);
    }

    fn refuse_list(&self, refusal: Option<(&str, Value)>) {
        *self.list_refusal.lock().unwrap() =
            refusal.map(|(code, detail)| (code.to_owned(), detail));
    }

    fn ops(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request["op"].as_str().unwrap_or_default().to_owned())
            .collect()
    }
}

impl McpRoutePeer for FakeAdapter {
    fn expect_digest_support(&self) -> plexus_core::ExpectDigestSupport {
        if self.expect_digest.load(Ordering::SeqCst) {
            plexus_core::ExpectDigestSupport::Supported
        } else {
            plexus_core::ExpectDigestSupport::Unsupported
        }
    }

    fn call(&self, request: Value) -> Result<McpRouteFrame, McpRouteError> {
        self.requests.lock().unwrap().push(request.clone());
        assert_eq!(request["server"], SERVER, "{request}");
        if let Some(expected) = request.get("expect_digest") {
            let current = self.entries.lock().unwrap().get(SERVER).map(digest);
            if current.as_deref() != expected.as_str() {
                return Ok(stale_refusal());
            }
        }
        if request["op"] == "tools/list" {
            if let Some((code, detail)) = self.list_refusal.lock().unwrap().clone() {
                return Ok(McpRouteFrame::Error {
                    code,
                    message: self
                        .list_message
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| "fixture refusal".into()),
                    detail: Some(detail),
                });
            }
            return Ok(McpRouteFrame::Success {
                served_from: McpRouteServedFrom::Live,
                observed_at_ms: 1,
                spawn_elapsed_ms: None,
                payload: json!({"tools":[
                    {"name":"read_note","title":"Read note","inputSchema":{"type":"object"},
                        "annotations":{"readOnlyHint":true}},
                    {"name":"write_note","title":"Write note","inputSchema":{"type":"object"}}
                ]}),
            });
        }
        if let Some(code) = self.call_refusal.lock().unwrap().take() {
            return Ok(McpRouteFrame::Error {
                code,
                message: "fixture refusal".into(),
                detail: None,
            });
        }
        Ok(McpRouteFrame::Success {
            served_from: McpRouteServedFrom::Live,
            observed_at_ms: 2,
            spawn_elapsed_ms: self
                .start_on_next_call
                .swap(false, Ordering::SeqCst)
                .then_some(800),
            payload: self
                .call_result
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| json!({"content":[{"type":"text","text":"{\"ok\":true}"}]})),
        })
    }

    fn management(&self, request: Value) -> Result<McpManagementReply, McpRouteError> {
        self.requests.lock().unwrap().push(request.clone());
        if request["op"] == "mcp.server_list" {
            assert_eq!(request, json!({"op":"mcp.server_list"}));
            if let Some(reply) = self.list_reply.lock().unwrap().clone() {
                return reply;
            }
            let disabled = self.disabled.lock().unwrap();
            let listed_digest = self.listed_digest.lock().unwrap();
            let servers: Vec<Value> = self
                .entries
                .lock()
                .unwrap()
                .iter()
                .map(|(server, entry)| {
                    json!({
                        "server": server,
                        "server_digest": listed_digest.get(server).cloned().unwrap_or_else(|| digest(entry)),
                        "disabled": disabled.contains(server),
                    })
                })
                .collect();
            return Ok(McpManagementReply::Response(json!({"servers": servers})));
        }
        if let Some(reply) = self.next_entry_reply.lock().unwrap().take() {
            return reply;
        }
        assert_eq!(request["op"], "mcp.server_entry", "{request}");
        let server = request["server"].as_str().unwrap();
        let reply = match self.entries.lock().unwrap().get(server) {
            Some(entry) => McpManagementReply::Response(
                json!({"server":server,"entry":entry,"server_digest":digest(entry)}),
            ),
            None => McpManagementReply::Error {
                code: "server_not_configured".into(),
                message: "MCP server is not configured".into(),
                detail: None,
            },
        };
        if let Some(next) = self.change_after_read.lock().unwrap().take() {
            self.set_entry(server, next);
        }
        Ok(reply)
    }
}

/// The adapter's `server_changed` refusal, decoded from SubC's vendored
/// sample as the route peer decodes an adapter ERROR frame. Its detail names
/// the sample's server, not this rig's; Plexus does not read it.
fn stale_refusal() -> McpRouteFrame {
    let body: subc_protocol::ErrorBody = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mcp-server-entry-v1/expect-digest-stale.json"
    )))
    .expect("vendored refusal");
    McpRouteFrame::Error {
        code: body.code,
        message: body.message,
        detail: body.detail,
    }
}

/// A rig whose adapter route is `adapter`. With `discover` false, adding a
/// server starts no discovery, so the test runs discovery itself.
fn local_rig(adapter: &Arc<FakeAdapter>, discover: bool) -> (Scratch, Rig) {
    let scratch = Scratch::directory("local-mcp-app");
    let path = scratch.join(STORE).to_string_lossy().into_owned();
    let descriptor = plexus_core::storage::plexus_store_descriptor(path);
    let mut rig = Rig::with_store(plexus_core::test_scratch::open_store(&descriptor).unwrap());
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    equip(runtime, adapter, discover);
    (scratch, rig)
}

fn equip(runtime: &mut ModuleRuntime, adapter: &Arc<FakeAdapter>, discover: bool) {
    if !discover {
        runtime.offline_added_discovery = true;
        runtime.without_a_role();
    }
    runtime.plugin_access_fleet = Some(crate::plugin_access::tests::FixtureFleet::listing(
        json!({"agents":[{"agentId":ADA,"displayName":"Ada"},{"agentId":BO,"displayName":"Bo"}]}),
    ));
    runtime
        .local_adapter
        .set(Arc::clone(adapter) as Arc<dyn McpRoutePeer>);
}

fn adopt(server: &str, server_digest: &str, picks: &[&str]) -> Value {
    json!({"name":"Files","server":server,"server_digest":server_digest,"picks":picks})
}

fn sample(method: &str, params: Value, frame: &Frame) -> Value {
    json!({"request":{"method":method,"params":params},"reply":sample_frame(frame)})
}

/// Run discovery for the connection, as the health probe does.
fn probe(rig: &Rig) -> Result<(), String> {
    rig.state
        .runtime
        .reconciler
        .health_probe_connection(
            "direct",
            CONNECTION,
            rig.state.runtime.credential_source().as_ref(),
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
}

async fn overview(rig: &mut Rig) -> Value {
    body(&rig.call(OVERVIEW, json!({})).await)
}

async fn local_row(rig: &mut Rig) -> Value {
    connection_row(&overview(rig).await, &json!(CONNECTION))
}

async fn tools(rig: &mut Rig) -> Value {
    body(&rig.call(TOOLS, json!({"connection_id":CONNECTION})).await)
}

fn tool<'a>(tools: &'a Value, name: &str) -> &'a Value {
    tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {tools}"))
}

/// Add the fixture server with no picks and list its tools.
async fn added_and_listed(adapter: &Arc<FakeAdapter>) -> (Scratch, Rig, Frame) {
    let (scratch, mut rig) = local_rig(adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    probe(&rig).unwrap();
    (scratch, rig, reply)
}

pub(crate) async fn report_for_changed_program_sample(
    agent: &str,
    names: &plexus_core::storage::history_reports::RuleNames,
) -> String {
    use plexus_core::storage::catalog_plugins::AcceptLocalChange;
    use plexus_core::storage::history_reports::PressBy;
    use plexus_core::storage::target_rules::{
        AddRuleOutcome, NewTargetRule, RuleEffect, RuleHolder, RuleOrigin, RuleTarget,
    };
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, rig, _) = added_and_listed(&adapter).await;
    let store = rig.state.store();
    let added = store
        .add_target_rule(
            "direct",
            CONNECTION,
            &NewTargetRule {
                holder: RuleHolder::Agent(agent.into()),
                action: "write_note".into(),
                target: RuleTarget::Action,
                effect: RuleEffect::Allow,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
    assert!(matches!(added, AddRuleOutcome::Applied(_)), "{added:?}");
    let changed = changed_entry();
    adapter.set_entry(SERVER, changed.clone());
    assert!(
        probe(&rig).is_err(),
        "the changed program should still be held"
    );
    assert_eq!(
        store
            .accept_local_server_change_with_history(
                "direct",
                CONNECTION,
                &digest(&changed),
                plexus_core::storage::AuditActor {
                    kind: "operator_app",
                    principal: "direct"
                },
                Some((PressBy::command(false), names)),
            )
            .unwrap(),
        AcceptLocalChange::Accepted
    );
    store
        .first_history_report(ReportKind::Removed, plexus_core::storage::now_ms())
        .unwrap()
        .unwrap()
        .body
}

/// Remove every `env_names`: a row's `change` lists the variables' names.
fn without_env_names(mut value: Value) -> Value {
    match &mut value {
        Value::Object(members) => {
            members.remove("env_names");
            for member in members.values_mut() {
                *member = without_env_names(member.take());
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = without_env_names(item.take());
            }
        }
        _ => {}
    }
    value
}

/// No plain value or vault reference from the entry's environment, and no
/// variable name except the one a credential failure names and those in
/// `env_names`.
fn assert_no_env(value: &Value) {
    let text = without_env_names(value.clone()).to_string();
    for secret in [PLAIN_VALUE, TOKEN_REF, "FILES_MODE", "credential_ref"] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
}

#[tokio::test]
async fn adopting_without_picks_asks_nothing_and_discovers_under_the_lease() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig) = local_rig(&adapter, true);
    rig.bind(Some("alfonso-desktop")).await;
    // `call` reads the next frame on the route: a presence check would arrive
    // there instead of the reply.
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    assert_eq!(
        body(&reply),
        json!({"connection_id":CONNECTION,"state":"pending"})
    );
    assert!(
        crate::history_reports::take_test_report(rig.state.store(), ReportKind::Given).is_none()
    );
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        loop {
            if tools(&mut rig).await["tools"]
                .as_array()
                .is_some_and(|tools| tools.len() == 2)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("discovery ran after the add");
    let listed = tools(&mut rig).await;
    assert_eq!(tool(&listed, "read_note")["status"], "active");
    assert_eq!(tool(&listed, "read_note")["label"], "read");
    // Service Connections only reads the adapter's settings and lists tools.
    assert!(adapter
        .ops()
        .iter()
        .all(|op| op == "mcp.server_entry" || op == "tools/list"));
    let store = rig.state.store();
    let install = store
        .catalog_plugin_installs()
        .unwrap()
        .into_iter()
        .find(|install| install.package == PACKAGE)
        .expect("local install");
    assert_eq!(install.connection_id, CONNECTION);
    assert_eq!(
        store
            .connection("direct", CONNECTION)
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
}

/// Each refusal is recorded with the request that caused it; nothing is
/// written for any of them.
/// The whole way of a Fonso's call, in the runtime that the module really runs
/// with: a gate that only that runtime has can refuse what every test of a
/// single part lets through.
#[tokio::test]
async fn a_fonsos_program_calls_a_tool_of_an_added_local_server() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    let runtime = &mut Arc::get_mut(&mut rig.state).unwrap().runtime;
    *runtime = ModuleRuntime::production_without_daemon(runtime.store.clone());
    equip(runtime, &adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    probe(&rig).unwrap();
    let ada = json!({"agent_id":ADA,"package":PACKAGE,"server_digest":digest(&first_entry())});
    let (id, check, _) = begin_check(&mut rig, crate::plugin_access::GRANT, ada).await;
    let reply = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(
        body(&reply)["result"]["state"],
        "granted",
        "{}",
        body(&reply)
    );
    rig.state.runtime.plugin_tools.replace(rig.state.store());
    // Permissions count once every removal that waited on the bus is applied.
    let removals = rig
        .state
        .runtime
        .engine
        .grant_revoke_gate()
        .unwrap()
        .begin();
    removals.completion()();

    let reserved = |id: &str| Principal::Reserved {
        module_id: id.into(),
    };
    let program = ScopeStamp::new(reserved("prefrontal"), "program-1", 1, ScopeKind::Ephemeral)
        .with_owner_authorized(true)
        .with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some(ADA.into()))
                .with_run_id(Some("run-1".into())),
        );
    let routes = Arc::new(RouteBindings::new());
    let bind = crate::call_mode_tests::bind_route_declaring(
        &rig.state,
        &routes,
        reserved("basal"),
        Some(program),
        Some(CallMode::Codemode),
        None,
    )
    .await;
    assert_eq!(bind.header.ty, FrameType::Response, "{:?}", bind.body);
    let call = |tool: &str| json!({"name":format!("local_acme_files_{tool}"),"arguments":{}});
    let read = crate::call_mode_tests::call_request(&rig.state, &routes, &call("read_note")).await;
    assert_eq!(read["isError"], false, "{read}");
    assert_eq!(read["structuredContent"], json!({"ok":true}), "{read}");
    // This one asks first, and no Approvals is there to ask.
    let write =
        crate::call_mode_tests::call_request(&rig.state, &routes, &call("write_note")).await;
    assert_eq!(write["errorCode"], "consent_unavailable", "{write}");
    let sent: Vec<_> = adapter
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request["op"] == "tools/call")
        .map(|request| request["payload"]["params"]["name"].clone())
        .collect();
    assert_eq!(sent, ["read_note"]);
}

async fn adopt_refusals(rig: &mut Rig, adapter: &FakeAdapter) -> Value {
    let good = digest(&first_entry());
    let mut refusals = serde_json::Map::new();
    let mut refuse = |name: &str, params: Value, frame: Frame, code: &str| {
        refused(&frame, code);
        refusals.insert(name.into(), sample(ADD, params, &frame));
    };
    let request = adopt("missing-server", &good, &[]);
    refuse(
        "server_not_configured",
        request.clone(),
        rig.call(ADD, request).await,
        "server_not_configured",
    );
    let request = adopt(SERVER, &digest(&changed_entry()), &[]);
    refuse(
        "server_changed",
        request.clone(),
        rig.call(ADD, request).await,
        "server_changed",
    );
    *adapter.next_entry_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
    let request = adopt(SERVER, &good, &[]);
    let frame = rig.call(ADD, request.clone()).await;
    assert_eq!(body(&frame)["detail"]["retryable"], true);
    refuse("adapter_unavailable", request, frame, "adapter_unavailable");
    let mut forged = json!({"server":SERVER,"entry":first_entry(),"server_digest":good});
    forged["entry"]["args"] = json!(["-y", "@acme/other-package"]);
    *adapter.next_entry_reply.lock().unwrap() = Some(Ok(McpManagementReply::Response(forged)));
    let request = adopt(SERVER, &good, &[]);
    let frame = rig.call(ADD, request.clone()).await;
    assert_eq!(body(&frame)["detail"]["retryable"], false);
    refuse(
        "adapter_protocol_error",
        request,
        frame,
        "adapter_protocol_error",
    );
    let request = adopt(SERVER, &good.to_ascii_uppercase(), &[]);
    refuse(
        "invalid_digest",
        request.clone(),
        rig.call(ADD, request).await,
        "invalid_request",
    );
    let request = adopt("Acme_Files", &good, &[]);
    refuse(
        "invalid_server",
        request.clone(),
        rig.call(ADD, request).await,
        "invalid_request",
    );
    let mut request = adopt(SERVER, &good, &[]);
    request["url"] = json!("https://example.test/mcp");
    refuse(
        "mixed_forms",
        request.clone(),
        rig.call(ADD, request).await,
        "invalid_request",
    );
    Value::Object(refusals)
}

#[tokio::test]
async fn adopt_refuses_a_missing_changed_or_unreadable_entry_without_writing() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let before = overview(&mut rig).await;
    adopt_refusals(&mut rig, &adapter).await;
    assert_eq!(overview(&mut rig).await, before);
    assert!(rig
        .state
        .store()
        .catalog_plugin_installs()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn adopt_refuses_a_second_add_and_a_name_a_remote_server_holds() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    adapter.set_entry("teamdocs", first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let again = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    refused(&again, "server_already_added");
    assert_eq!(body(&again)["detail"]["connection_id"], CONNECTION);
    // A remote server named "Team docs" holds @local/plugin-teamdocs.
    let (id, check, _) = begin_check(
        &mut rig,
        ADD,
        json!({"name":"Team docs","url":"https://docs.example.test/mcp","auth":"none","picks":[]}),
    )
    .await;
    let remote = answer_check(&mut rig, id, &check, None).await;
    let remote_id = body(&remote)["connection_id"].clone();
    let taken = rig
        .call(ADD, adopt("teamdocs", &digest(&first_entry()), &[]))
        .await;
    refused(&taken, "server_name_in_use");
    assert_eq!(body(&taken)["detail"]["connection_id"], remote_id);
}

#[tokio::test]
async fn adopting_with_picks_takes_one_presence_check_naming_the_program() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (scratch, mut rig) = local_rig(&adapter, false);
    crate::operator_question_tests::enable(&rig.routes);
    rig.bind(Some("alfonso-desktop")).await;
    let fleet = fleet_with(&mut rig, &scratch, vec![(ADA.to_owned(), "Ada".to_owned())]).await;
    let request = adopt(SERVER, &digest(&first_entry()), &[ADA]);
    let (id, check, wire) = begin_check(&mut rig, ADD, request).await;
    crate::operator_question_tests::record(&wire, "ask_let_use_program");
    assert_eq!(
        wire["summary"],
        "let Ada use the local program \u{201c}Files\u{201d} (npx -y @acme/mcp-files /home/example/notes)"
    );
    let reply = answer_check(&mut rig, id, &check, None).await;
    fleet.await.unwrap();
    assert_eq!(
        body(&reply),
        json!({"connection_id":CONNECTION,"state":"pending"})
    );
    let report = crate::history_reports::take_test_report(rig.state.store(), ReportKind::Given)
        .expect("the local server picks were reported");
    assert_eq!(report["pressed"], "server_added");
    assert_eq!(report["by"]["verified"], true);
    let listed = body(
        &rig.call(crate::plugin_access::LIST, json!({"agent_id":ADA}))
            .await,
    );
    assert_eq!(listed["result"]["plugins"][0]["package"], PACKAGE);
    assert_eq!(listed["result"]["plugins"][0]["state"], "granted");
}

/// Change the adapter's entry, list again, and show what the person sees.
async fn rehold(rig: &mut Rig, adapter: &FakeAdapter) -> Value {
    let before = tools(rig).await;
    let old_revision = tool(&before, "write_note")["revision"].clone();
    assert_eq!(tool(&before, "write_note")["status"], "active");
    adapter.set_entry(SERVER, changed_entry());
    assert_eq!(
        probe(rig).unwrap_err(),
        "local MCP server refresh failed: server_changed"
    );
    let after = tools(rig).await;
    for name in ["read_note", "write_note"] {
        assert_eq!(tool(&after, name)["status"], "held", "{after}");
        assert_eq!(
            tool(&after, name)["held_reason"],
            "tool_changed_requires_approval"
        );
    }
    assert_ne!(tool(&after, "write_note")["revision"], old_revision);
    let row = local_row(rig).await;
    assert_eq!(row["server_digest"], digest(&changed_entry()));
    assert_eq!(row["args"][3], "--allow-delete");
    assert_eq!(row["state"], "degraded");
    assert_eq!(row["start_error"], "server_changed");
    // An approval for the revision the person saw before the change is stale.
    // It is refused before the person is asked to confirm anything.
    let params =
        json!({"connection_id":CONNECTION,"tools":[{"name":"write_note","revision":old_revision}]});
    let stale = rig.call(APPROVE, params.clone()).await;
    refused(&stale, "tool_revision_changed");
    // Approving a tool at its current revision is the person's review of the
    // changed program: the next list clears `server_changed`, and the tool
    // left unapproved stays held.
    let current = json!({"connection_id":CONNECTION,"tools":[{"name":"write_note","revision":tool(&after, "write_note")["revision"]}]});
    let (id, check, _) = begin_check(rig, APPROVE, current.clone()).await;
    let approved = answer_check(rig, id, &check, None).await;
    assert_eq!(
        approved.header.ty,
        FrameType::Response,
        "{}",
        body(&approved)
    );
    probe(rig).unwrap();
    let reviewed = tools(rig).await;
    assert_eq!(tool(&reviewed, "write_note")["status"], "active");
    assert_eq!(tool(&reviewed, "read_note")["status"], "held");
    let row_reviewed = local_row(rig).await;
    assert_eq!(row_reviewed["state"], "active");
    assert!(row_reviewed.get("start_error").is_none());
    json!({
        "tools_before": before,
        "entry_after": {"server": SERVER, "server_digest": digest(&changed_entry())},
        "tools_after": after,
        "row_after": row,
        "stale_approval": sample(APPROVE, params, &stale),
        "approval": sample(APPROVE, current, &approved),
        "tools_after_approval": reviewed,
        "row_after_approval": row_reviewed,
    })
}

#[tokio::test]
async fn a_changed_settings_entry_holds_every_tool_and_refuses_stale_approvals() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    rehold(&mut rig, &adapter).await;
    // Listing again keeps the unapproved tool held.
    probe(&rig).unwrap();
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
}

fn call_request() -> TransportRequest {
    TransportRequest {
        request_id: "local-call".into(),
        connection_id: CONNECTION.into(),
        action: "read_note".into(),
        args: json!({}),
        input_schema: None,
        credential_fingerprint: "unused".into(),
        consent: DispatchConsent::None,
        vendor_approval: Default::default(),
    }
}

fn dispatch(transport: &LocalMcpTransport) -> plexus_core::TransportResponse {
    transport.dispatch(call_request(), &ResolvedCredential::anonymous())
}

#[tokio::test]
async fn a_program_start_reads_the_settings_entry_once_more() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let transport = Arc::clone(&rig.state.runtime.local_mcp);
    assert!(transport.has_connection(CONNECTION));
    adapter.set_entry(SERVER, changed_entry());
    let reads = |adapter: &FakeAdapter| {
        adapter
            .ops()
            .iter()
            .filter(|op| *op == "mcp.server_entry")
            .count()
    };
    let before = reads(&adapter);
    // A warm child: no start, so the entry is not read.
    assert_eq!(dispatch(&transport).response, Some(json!({"ok":true})));
    assert_eq!(reads(&adapter), before);
    assert_eq!(
        tool(&tools(&mut rig).await, "read_note")["status"],
        "active"
    );
    // This call started the program: the entry is read once and the change
    // holds every tool.
    adapter.start_on_next_call.store(true, Ordering::SeqCst);
    // This call already reached the changed program; only what follows it
    // is checked here.
    let _ = dispatch(&transport);
    assert_eq!(reads(&adapter), before + 1);
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
    assert_eq!(
        local_row(&mut rig).await["server_digest"],
        digest(&changed_entry())
    );
}

/// Each start failure the adapter reports, and the row it leaves.
async fn start_failures(rig: &mut Rig, adapter: &FakeAdapter) -> Value {
    let mut rows = serde_json::Map::new();
    for (name, code, detail) in [
        (
            "credential_unavailable",
            "spawn_failed",
            json!({"cause":"credential_resolution","server":SERVER,"env_var":"FILES_TOKEN"}),
        ),
        (
            "start_failed",
            "spawn_failed",
            json!({"cause":"exec","retry_after_ms":60000}),
        ),
        ("initialize_failed", "initialize_failed", json!({})),
        ("server_disabled", "server_disabled", json!({})),
        ("server_unknown", "server_unknown", json!({})),
    ] {
        adapter.refuse_list(Some((code, detail)));
        assert!(probe(rig).is_err(), "{name}");
        let row = local_row(rig).await;
        assert_eq!(row["state"], "degraded", "{name}: {row}");
        let expected = match name {
            "initialize_failed" => "start_failed",
            "server_unknown" => "server_not_configured",
            other => other,
        };
        assert_eq!(row["start_error"], expected, "{name}: {row}");
        assert_eq!(
            row.get("env_var").cloned(),
            (name == "credential_unavailable").then(|| json!("FILES_TOKEN")),
            "{name}: {row}"
        );
        rows.insert(name.into(), row);
    }
    // A refusal that says nothing about starting leaves a plain degraded row.
    adapter.refuse_list(Some(("child_capacity", json!({}))));
    assert!(probe(rig).is_err());
    let row = local_row(rig).await;
    assert_eq!(row["state"], "degraded");
    assert!(row.get("start_error").is_none(), "{row}");
    // The entry is gone from the adapter's settings.
    adapter.refuse_list(None);
    adapter.remove_entry(SERVER);
    assert!(probe(rig).is_err());
    let row = local_row(rig).await;
    assert_eq!(row["start_error"], "server_not_configured", "{row}");
    rows.insert("entry_removed".into(), row);
    // The next successful list clears the start failure.
    adapter.set_entry(SERVER, first_entry());
    probe(rig).unwrap();
    let row = local_row(rig).await;
    assert_eq!(row["state"], "active", "{row}");
    assert!(row.get("start_error").is_none(), "{row}");
    rows.insert("recovered".into(), row);
    Value::Object(rows)
}

#[tokio::test]
async fn start_failures_show_on_the_row_and_clear_on_the_next_list() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let rows = start_failures(&mut rig, &adapter).await;
    assert_no_env(&rows);
}

#[tokio::test]
async fn the_overview_row_names_the_program_and_never_its_environment() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let overview = overview(&mut rig).await;
    assert_no_env(&overview);
    assert!(!overview.to_string().contains("FILES_TOKEN"), "{overview}");
    let row = connection_row(&overview, &json!(CONNECTION));
    assert_eq!(
        row,
        json!({
            "connection_id": CONNECTION, "app_key": "added__acme_files", "name": "Files",
            "owner": "direct", "plugin": PACKAGE, "origin": "added", "credential": null,
            "state": "active", "enabled_for": 0, "kind": "local", "server": SERVER, "command": "npx",
            "args": ["-y", "@acme/mcp-files", "/home/example/notes"],
            "server_digest": digest(&first_entry()),
            "tools": {"usable":2,"held":0},
        })
    );
}

#[tokio::test]
async fn removing_a_local_server_drops_its_connection_and_grants_only() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let fleet = fleet_with(&mut rig, &scratch, vec![(ADA.to_owned(), "Ada".to_owned())]).await;
    let (id, check, _) = begin_check(
        &mut rig,
        ADD,
        adopt(SERVER, &digest(&first_entry()), &[ADA]),
    )
    .await;
    answer_check(&mut rig, id, &check, None).await;
    fleet.await.unwrap();
    let store = rig.state.store().clone();
    assert!(store
        .list_all_grants("direct")
        .unwrap()
        .iter()
        .any(|grant| grant.state != "revoked"));
    let (id, check, wire) =
        begin_check(&mut rig, REMOVE, json!({"connection_id":CONNECTION})).await;
    assert!(wire["summary"].as_str().unwrap().contains("Files"));
    let removed = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(body(&removed), json!({"outcome":"removed"}));
    assert!(store.connection("direct", CONNECTION).unwrap().is_none());
    assert!(store
        .list_all_grants("direct")
        .unwrap()
        .iter()
        .all(|grant| grant.state == "revoked"));
    assert!(!rig.state.runtime.local_mcp.has_connection(CONNECTION));
    // The adapter's settings are untouched: only reads ever reached it.
    assert!(adapter.ops().iter().all(|op| op == "mcp.server_entry"));
    assert!(adapter.entries.lock().unwrap().contains_key(SERVER));
    // The person can add it again from the same settings.
    let again = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(again.header.ty, FrameType::Response, "{}", body(&again));
}

/// Giving a Fonso (agent) use of the server later carries the digest the
/// person saw.
async fn grants(rig: &mut Rig, adapter: &FakeAdapter) -> Value {
    let grant = crate::plugin_access::GRANT;
    let mut samples = serde_json::Map::new();
    let missing = json!({"agent_id":ADA,"package":PACKAGE});
    let frame = rig.call(grant, missing.clone()).await;
    assert_eq!(
        body(&frame)["error"]["field"],
        "server_digest",
        "{}",
        body(&frame)
    );
    samples.insert("missing_digest".into(), sample(grant, missing, &frame));
    let stale = json!({"agent_id":ADA,"package":PACKAGE,"server_digest":digest(&changed_entry())});
    let frame = rig.call(grant, stale.clone()).await;
    assert_eq!(
        body(&frame)["error"]["code"],
        "server_changed",
        "{}",
        body(&frame)
    );
    samples.insert("server_changed".into(), sample(grant, stale, &frame));
    let seen = json!({"agent_id":ADA,"package":PACKAGE,"server_digest":digest(&first_entry())});
    let (id, check, wire) = begin_check(rig, grant, seen.clone()).await;
    let frame = answer_check(rig, id, &check, None).await;
    assert_eq!(
        body(&frame)["result"]["state"],
        "granted",
        "{}",
        body(&frame)
    );
    samples.insert(
        "accepted".into(),
        json!({"request":{"method":grant,"params":seen},"check":wire,"reply":sample_frame(&frame)}),
    );
    // The settings changed after the person looked: the digest they carry no
    // longer matches the adapter's, and reading the change holds the tools.
    adapter.set_entry(SERVER, changed_entry());
    let seen = json!({"agent_id":BO,"package":PACKAGE,"server_digest":digest(&first_entry())});
    let frame = rig.call(grant, seen.clone()).await;
    assert_eq!(
        body(&frame)["error"]["code"],
        "server_changed",
        "{}",
        body(&frame)
    );
    assert_eq!(tool(&tools(rig).await, "read_note")["status"], "held");
    samples.insert("entry_changed".into(), sample(grant, seen, &frame));
    Value::Object(samples)
}

#[tokio::test]
async fn turning_an_alfonso_on_later_carries_the_digest_the_person_saw() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    grants(&mut rig, &adapter).await;
    // A package that is not a local server, such as a remote added server,
    // takes no digest.
    let (id, check, _) = begin_check(
        &mut rig,
        ADD,
        json!({"name":"Team docs","url":"https://docs.example.test/mcp","auth":"none","picks":[]}),
    )
    .await;
    answer_check(&mut rig, id, &check, None).await;
    let frame = rig
        .call(
            crate::plugin_access::GRANT,
            json!({"agent_id":ADA,"package":"@local/plugin-teamdocs","server_digest":digest(&first_entry())}),
        )
        .await;
    assert_eq!(body(&frame)["error"]["code"], "invalid_request");
    assert_eq!(body(&frame)["error"]["field"], "server_digest");
}

#[tokio::test]
async fn local_mcp_samples() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    // A second server in the adapter's settings that no connection uses: the
    // overview offers it as `not_added`.
    adapter.set_entry(NOTES, notes_entry());
    let (scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let refusals = adopt_refusals(&mut rig, &adapter).await;

    let request = adopt(SERVER, &digest(&first_entry()), &[]);
    let added = rig.call(ADD, request.clone()).await;
    assert_eq!(added.header.ty, FrameType::Response, "{}", body(&added));
    let no_picks = sample(ADD, request.clone(), &added);
    let duplicate = rig.call(ADD, request.clone()).await;
    refused(&duplicate, "server_already_added");
    let mut refusals = refusals;
    refusals["server_already_added"] = sample(ADD, request, &duplicate);
    probe(&rig).unwrap();
    let listed_overview = overview(&mut rig).await;
    assert_no_env(&listed_overview);
    let failures = start_failures(&mut rig, &adapter).await;
    let grant_samples = grants(&mut rig, &adapter).await;
    // A remote server named "Team docs" holds @local/plugin-teamdocs.
    let (id, check, _) = begin_check(
        &mut rig,
        ADD,
        json!({"name":"Team docs","url":"https://docs.example.test/mcp","auth":"none","picks":[]}),
    )
    .await;
    let remote = answer_check(&mut rig, id, &check, None).await;
    let request = adopt("teamdocs", &digest(&first_entry()), &[]);
    let taken = rig.call(ADD, request.clone()).await;
    refused(&taken, "server_name_in_use");
    assert_eq!(
        body(&taken)["detail"]["connection_id"],
        body(&remote)["connection_id"]
    );
    refusals["server_name_in_use"] = sample(ADD, request, &taken);
    // A paired desktop is refused before the adapter is asked anything.
    let paired = paired_bind("fed-app", "app");
    assert_eq!(
        rig.bind_wire(paired.clone()).await.header.ty,
        FrameType::Response
    );
    let request = adopt(SERVER, &digest(&first_entry()), &[]);
    let elsewhere = rig.call(ADD, request.clone()).await;
    refused(&elsewhere, "local_server_needs_this_computer");
    refusals["local_server_needs_this_computer"] = json!({
        "bind": paired, "request": {"method": ADD, "params": request},
        "reply": sample_frame(&elsewhere)
    });
    rig.bind(Some("alfonso-desktop")).await;

    // A second rig records the picks form, the re-hold and removal.
    let adapter_two = FakeAdapter::with_entry(SERVER, first_entry());
    let (scratch_two, mut two) = local_rig(&adapter_two, false);
    two.bind(Some("alfonso-desktop")).await;
    let fleet = fleet_with(
        &mut two,
        &scratch_two,
        vec![(ADA.to_owned(), "Ada".to_owned())],
    )
    .await;
    let request = adopt(SERVER, &digest(&first_entry()), &[ADA]);
    let (id, check, wire) = begin_check(&mut two, ADD, request.clone()).await;
    let reply = answer_check(&mut two, id, &check, None).await;
    fleet.await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    let with_picks = json!({"request":{"method":ADD,"params":request},"check":wire,"reply":sample_frame(&reply)});
    probe(&two).unwrap();
    let rehold = rehold(&mut two, &adapter_two).await;
    let remove = json!({"connection_id":CONNECTION});
    let (id, check, wire) = begin_check(&mut two, REMOVE, remove.clone()).await;
    let removed = answer_check(&mut two, id, &check, None).await;
    assert_eq!(body(&removed), json!({"outcome":"removed"}));
    let accept_change = accept_change::samples().await;
    let after_remove = overview(&mut two).await;
    assert!(connection_row(&after_remove, &json!(CONNECTION)).is_null());
    drop(scratch);
    let samples = vec![
        (
            "adopt.json",
            json!({"no_picks":no_picks,"with_picks":with_picks}),
        ),
        ("adopt-refusals.json", refusals),
        ("overview.json", listed_overview),
        ("start-errors.json", failures),
        ("rehold.json", rehold),
        (
            "remove.json",
            json!({"request":{"method":REMOVE,"params":remove},"check":wire,"reply":sample_frame(&removed)}),
        ),
        ("grant.json", grant_samples),
        ("accept-change.json", accept_change),
    ];
    for (_, sample) in &samples {
        assert_no_env(sample);
    }
    crate::test_fixtures::check_captured_samples(
        "connections-local-mcp-v1",
        "PLEXUS_REGENERATE_LOCAL_MCP_FIXTURES",
        samples,
    );
}

/// The adapter's entry changed after the add and before the first list: no
/// tool may start active, because none was listed from the reviewed program.
#[tokio::test]
async fn a_change_before_the_first_list_holds_every_first_seen_tool() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    assert_eq!(
        tools(&mut rig).await,
        json!({"listing":"pending","tools":[]})
    );
    adapter.set_entry(SERVER, changed_entry());
    assert!(probe(&rig).is_err());
    let listed = tools(&mut rig).await;
    assert_eq!(listed["listing"], "listed");
    for name in ["read_note", "write_note"] {
        assert_eq!(tool(&listed, name)["status"], "held", "{listed}");
        assert_eq!(
            tool(&listed, name)["held_reason"],
            "tool_changed_requires_approval"
        );
    }
    let row = local_row(&mut rig).await;
    assert_eq!(row["state"], "degraded");
    assert_eq!(row["start_error"], "server_changed");
    // Listing again does not release anything.
    assert!(probe(&rig).is_err());
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
}

/// A local server is a program on this computer: only this computer's own
/// desktop app route may add one. The remote form stays open to paired apps.
#[tokio::test]
async fn only_this_computers_desktop_app_may_adopt_a_local_server() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    let codemode = {
        let mut bind = local_bind(Some("alfonso-desktop"));
        bind["call_mode"] =
            serde_json::to_value(subc_protocol::call_mode::CallMode::Codemode).unwrap();
        bind
    };
    let scoped_direct = {
        use subc_protocol::scope::{ScopeKind, ScopeStamp};
        let mut bind = local_bind(Some("alfonso-desktop"));
        bind["scope"] = serde_json::to_value(ScopeStamp::new(
            Principal::Direct,
            "fixture",
            1,
            ScopeKind::Head,
        ))
        .unwrap();
        bind
    };
    let mut checked = Vec::new();
    for (route, bind, code) in [
        (
            "paired desktop",
            paired_bind("fed-app", "app"),
            "local_server_needs_this_computer",
        ),
        (
            "phone",
            phone_bind(Some("production")),
            "caller_not_allowed",
        ),
        ("scoped direct", scoped_direct, "caller_not_allowed"),
        ("agent scope", scoped_bind(false), "caller_not_allowed"),
        ("codemode", codemode, "local_server_needs_this_computer"),
        (
            "federated computer",
            paired_bind("fed-computer", "computer"),
            "caller_not_allowed",
        ),
    ] {
        let bound = rig.bind_wire(bind).await;
        if bound.header.ty != FrameType::Response {
            // A route the daemon stamp refuses at bind never reaches the add.
            continue;
        }
        let frame = rig
            .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
            .await;
        assert_eq!(
            frame.header.ty,
            FrameType::Error,
            "{route}: {}",
            body(&frame)
        );
        assert_eq!(body(&frame)["code"], code, "{route}: {}", body(&frame));
        checked.push(route);
    }
    assert!(checked.contains(&"paired desktop"), "{checked:?}");
    assert!(checked.contains(&"phone"), "{checked:?}");
    assert!(rig
        .state
        .store()
        .catalog_plugin_installs()
        .unwrap()
        .is_empty());
    assert!(adapter.ops().is_empty(), "no route reached the adapter");
    // This computer's desktop app adds it.
    rig.bind(Some("alfonso-desktop")).await;
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
}

/// When the entry cannot be read after a call starts the program, the
/// connection leaves the route, so later calls are not sent, until a list
/// reads a matching entry again.
#[tokio::test]
async fn an_unreadable_entry_after_a_start_holds_calls_until_a_read_matches() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let transport = Arc::clone(&rig.state.runtime.local_mcp);
    *adapter.next_entry_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
    adapter.start_on_next_call.store(true, Ordering::SeqCst);
    let _ = dispatch(&transport);
    assert!(!transport.has_connection(CONNECTION));
    assert_eq!(local_row(&mut rig).await["state"], "degraded");
    let calls = |adapter: &FakeAdapter| {
        adapter
            .ops()
            .iter()
            .filter(|op| *op == "tools/call")
            .count()
    };
    let before = calls(&adapter);
    let held = dispatch(&transport);
    assert_eq!(
        held.transmission,
        plexus_core::transport::TransmissionState::NotSent
    );
    assert_eq!(
        calls(&adapter),
        before,
        "a held call never reaches the adapter"
    );
    probe(&rig).unwrap();
    assert!(transport.has_connection(CONNECTION));
    assert_eq!(local_row(&mut rig).await["state"], "active");
    assert_eq!(dispatch(&transport).response, Some(json!({"ok":true})));
}

/// Somebody changed their program without changing its settings. Its page asks
/// the program itself for its tools. A page that is read anew within the same
/// minute leaves that to the next regular look, which otherwise takes the list
/// that the adapter has.
#[tokio::test]
async fn opening_the_page_asks_the_program_itself_for_its_tools() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let lists = || -> Vec<bool> {
        std::mem::take(&mut *adapter.requests.lock().unwrap())
            .iter()
            .filter(|request| request["op"] == "tools/list")
            .map(|request| request["fresh"] == true)
            .collect()
    };
    assert_eq!(lists(), [false], "nobody opened the page yet");
    let owners = ["direct".to_owned()];
    let asked = |rig: &Rig| {
        crate::health_probes::run_health_probes_for(&rig.state, &owners, true, || false)
    };
    let regular = |rig: &Rig| {
        crate::health_probes::run_health_probes_for(&rig.state, &owners, false, || false)
    };
    tools(&mut rig).await;
    asked(&rig);
    assert_eq!(lists(), [true]);
    regular(&rig);
    assert_eq!(lists(), [false]);

    tools(&mut rig).await;
    asked(&rig);
    assert!(lists().is_empty(), "it was asked a moment ago");
    regular(&rig);
    regular(&rig);
    assert_eq!(lists(), [true, false]);
}

/// With an adapter that advertises `mcp-expect-digest/v1`, every list and
/// call names the reviewed digest, and a refusal holds the server.
#[tokio::test]
async fn the_reviewed_digest_rides_every_request_when_the_adapter_checks_it() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    adapter.expect_digest.store(true, Ordering::SeqCst);
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let transport = Arc::clone(&rig.state.runtime.local_mcp);
    assert_eq!(dispatch(&transport).response, Some(json!({"ok":true})));
    let reviewed = digest(&first_entry());
    for request in adapter.requests.lock().unwrap().iter() {
        if matches!(request["op"].as_str(), Some("tools/list" | "tools/call")) {
            assert_eq!(request["expect_digest"], reviewed, "{request}");
        }
    }
    // The program changes and the adapter refuses before touching it.
    adapter.set_entry(SERVER, changed_entry());
    let refused_call = dispatch(&transport);
    assert_eq!(refused_call.error_code.as_deref(), Some("server_changed"));
    assert_eq!(
        refused_call.transmission,
        plexus_core::transport::TransmissionState::NotSent
    );
    assert!(!transport.has_connection(CONNECTION));
    let row = local_row(&mut rig).await;
    assert_eq!(row["state"], "degraded");
    assert_eq!(row["start_error"], "server_changed");
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
    // Listing is refused too, so nothing is listed from the changed program.
    assert!(probe(&rig).is_err());
    assert_eq!(tool(&tools(&mut rig).await, "write_note")["status"], "held");
}

/// The adapter answers a call with its vendored `server_changed` refusal.
/// The caller gets `server_changed` for a call that was never sent, and the
/// call is not retried. The server is held: later calls stay in Plexus, every
/// tool reads held, and the person's overview row says `server_changed`.
/// The next discovery is refused the same way, so no tool goes active.
#[tokio::test]
async fn the_vendored_stale_refusal_holds_the_server_and_sends_no_more_calls() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    adapter.expect_digest.store(true, Ordering::SeqCst);
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let transport = Arc::clone(&rig.state.runtime.local_mcp);
    adapter.set_entry(SERVER, changed_entry());
    let calls = || {
        adapter
            .ops()
            .iter()
            .filter(|op| *op == "tools/call")
            .count()
    };
    let refused = dispatch(&transport);
    assert_eq!(refused.error_code.as_deref(), Some("server_changed"));
    assert_eq!(
        refused.transmission,
        plexus_core::transport::TransmissionState::NotSent
    );
    assert_eq!(
        refused.retryability,
        plexus_core::transport::Retryability::Terminal
    );
    assert_eq!(calls(), 1, "the refused call is not retried");
    let held = dispatch(&transport);
    assert_eq!(
        held.transmission,
        plexus_core::transport::TransmissionState::NotSent
    );
    assert_eq!(calls(), 1, "a held server's calls never reach the adapter");
    let row = local_row(&mut rig).await;
    assert_eq!(row["state"], "degraded");
    assert_eq!(row["start_error"], "server_changed");
    let listed = tools(&mut rig).await;
    for name in ["read_note", "write_note"] {
        assert_eq!(tool(&listed, name)["status"], "held", "{name}");
    }
    assert_eq!(
        probe(&rig).unwrap_err(),
        "local MCP server refresh failed: server_changed"
    );
    let listed = tools(&mut rig).await;
    for name in ["read_note", "write_note"] {
        assert_eq!(tool(&listed, name)["status"], "held", "{name}");
    }
    assert_eq!(calls(), 1);
}

#[tokio::test]
async fn without_the_capability_requests_carry_no_expected_digest() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, rig, _) = added_and_listed(&adapter).await;
    assert_eq!(
        dispatch(&rig.state.runtime.local_mcp).response,
        Some(json!({"ok":true}))
    );
    assert!(adapter
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.get("expect_digest").is_none()));
}

/// Adapter refusal text and a tool's error content can repeat a program's
/// environment. The operator log gets codes and sizes, never the text.
#[tokio::test]
async fn adapter_text_and_tool_errors_never_reach_the_log() {
    const TEST: &str =
        "connections_app_tests::local_mcp::adapter_text_and_tool_errors_never_reach_the_log";
    if std::env::var_os("PLEXUS_LOG_STDERR_CHILD").is_none() {
        let output = tokio::task::spawn_blocking(|| {
            crate::bounded::child_output(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env("PLEXUS_LOG_STDERR_CHILD", "1"),
                "local MCP log child",
            )
            .unwrap()
        })
        .await
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("spawn_failed"), "{stderr}");
        assert!(stderr.contains("unlogged_result_bytes="), "{stderr}");
        assert!(stderr.contains("connections.accept_mcp_change"), "{stderr}");
        let later = format!("{PLAIN_VALUE}-later");
        let digests = [PLAIN_VALUE, &later, TOKEN_REF]
            .map(|value| plexus_core::jcs::sha256_hex(value.as_bytes()));
        for secret in [PLAIN_VALUE, TOKEN_REF]
            .into_iter()
            .chain(digests.iter().map(String::as_str))
        {
            assert!(
                !stderr.contains(secret),
                "{secret} reached the log: {stderr}"
            );
        }
        return;
    }
    crate::test_logging::init_child();
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    let leak = format!("FILES_MODE={PLAIN_VALUE} FILES_TOKEN={TOKEN_REF}");
    adapter.refuse_list(Some((
        "spawn_failed",
        json!({"cause":"exec","note":leak.clone()}),
    )));
    *adapter.list_message.lock().unwrap() = Some(leak.clone());
    assert!(probe(&rig).is_err());
    adapter.refuse_list(None);
    *adapter.call_result.lock().unwrap() =
        Some(json!({"isError":true,"content":[{"type":"text","text":leak}]}));
    let _ = dispatch(&rig.state.runtime.local_mcp);
    // The person accepts an entry in which only a variable's value changed.
    let mut entry = first_entry();
    entry["env"]["FILES_MODE"]["value"] = json!(format!("{PLAIN_VALUE}-later"));
    adapter.set_entry(SERVER, entry.clone());
    assert!(probe(&rig).is_err());
    accept_change::accepted(&mut rig, &entry).await;
    probe(&rig).unwrap();
}

/// The settings change after the entry is read and before the tools are
/// listed. With the capability the adapter refuses the list, so nothing from
/// the changed program is activated. Without it the list is served and its
/// tools go active, and the next read of the entry holds them all.
#[tokio::test]
async fn a_change_between_the_entry_read_and_the_list() {
    for capability in [true, false] {
        let adapter = FakeAdapter::with_entry(SERVER, first_entry());
        adapter.expect_digest.store(capability, Ordering::SeqCst);
        let (_scratch, mut rig) = local_rig(&adapter, false);
        rig.bind(Some("alfonso-desktop")).await;
        let reply = rig
            .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
            .await;
        assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
        *adapter.change_after_read.lock().unwrap() = Some(changed_entry());
        let listed = probe(&rig);
        let row = local_row(&mut rig).await;
        if capability {
            assert_eq!(
                listed.unwrap_err(),
                "local MCP server refresh failed: server_changed"
            );
            assert!(tools(&mut rig).await["tools"]
                .as_array()
                .unwrap()
                .is_empty());
            assert_eq!(row["start_error"], "server_changed");
        } else {
            listed.unwrap();
            assert_eq!(
                tool(&tools(&mut rig).await, "read_note")["status"],
                "active"
            );
            assert!(probe(&rig).is_err());
            assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
            assert_eq!(local_row(&mut rig).await["start_error"], "server_changed");
        }
    }
}

/// A call whose reply is a refusal can still follow a start of the program on
/// changed settings, so the entry is read again.
#[tokio::test]
async fn a_refused_call_after_a_start_reads_the_entry_again() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    adapter.set_entry(SERVER, changed_entry());
    *adapter.call_refusal.lock().unwrap() = Some("call_outcome_unknown".into());
    let refused_call = dispatch(&rig.state.runtime.local_mcp);
    assert_eq!(
        refused_call.error_code.as_deref(),
        Some("call_outcome_unknown")
    );
    assert_eq!(tool(&tools(&mut rig).await, "read_note")["status"], "held");
    assert_eq!(
        local_row(&mut rig).await["server_digest"],
        digest(&changed_entry())
    );
}

fn reviewed(rig: &Rig) -> String {
    match rig
        .state
        .store()
        .local_server("direct", CONNECTION)
        .unwrap()
    {
        plexus_core::storage::catalog_plugins::LocalServer::Record(record) => {
            record.reviewed_digest
        }
        other => panic!("{other:?}"),
    }
}

/// Accepting a changed program by approving a held tool: only this
/// computer's desktop app may, its presence check names the program, and a
/// declined check leaves the reviewed digest as it was.
#[tokio::test]
async fn accepting_a_changed_program_needs_this_computer_and_names_it() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, mut rig, _) = added_and_listed(&adapter).await;
    adapter.set_entry(SERVER, changed_entry());
    assert!(probe(&rig).is_err());
    let listed = tools(&mut rig).await;
    let params = json!({"connection_id":CONNECTION,"tools":[{"name":"write_note","revision":tool(&listed, "write_note")["revision"]}]});
    let before = reviewed(&rig);
    assert_eq!(before, digest(&first_entry()));
    // A paired desktop is refused before any presence check.
    assert_eq!(
        rig.bind_wire(paired_bind("fed-app", "app")).await.header.ty,
        FrameType::Response
    );
    let elsewhere = rig.call(APPROVE, params.clone()).await;
    refused(&elsewhere, "local_server_needs_this_computer");
    assert_eq!(reviewed(&rig), before);
    // This computer's app: the check names the program; declining changes nothing.
    rig.bind(Some("alfonso-desktop")).await;
    crate::operator_question_tests::enable(&rig.routes);
    let (id, check, wire) = begin_check(&mut rig, APPROVE, params.clone()).await;
    crate::operator_question_tests::record(&wire, "ask_accept_program_and_tools");
    assert_eq!(
        wire["summary"],
        "accept the changed local program \u{201c}Files\u{201d} (npx -y @acme/mcp-files /home/example/notes --allow-delete) and approve 1 tool"
    );
    let declined = answer_check(
        &mut rig,
        id,
        &check,
        Some(subc_protocol::error_codes::OPERATOR_DECLINED),
    )
    .await;
    assert_eq!(body(&declined), json!({"outcome":"declined"}));
    assert_eq!(reviewed(&rig), before);
    assert_eq!(tool(&tools(&mut rig).await, "write_note")["status"], "held");
    // Confirmed: the changed program is reviewed.
    let (id, check, _) = begin_check(&mut rig, APPROVE, params).await;
    let approved = answer_check(&mut rig, id, &check, None).await;
    assert_eq!(
        approved.header.ty,
        FrameType::Response,
        "{}",
        body(&approved)
    );
    assert_eq!(reviewed(&rig), digest(&changed_entry()));
}

/// A rig whose adapter list is read again after `refresh` instead of a
/// minute, so a test can change the adapter's settings and see it.
fn list_rig(adapter: &Arc<FakeAdapter>, refresh: std::time::Duration) -> (Scratch, Rig) {
    let (scratch, mut rig) = local_rig(adapter, false);
    Arc::get_mut(&mut rig.state)
        .unwrap()
        .runtime
        .adapter_servers = Arc::new(crate::local_mcp::AdapterServers::with_refresh(refresh));
    (scratch, rig)
}

/// The overview's rows for servers in the adapter's settings.
fn adapter_rows(overview: &Value) -> Vec<Value> {
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["origin"] == "adapter")
        .cloned()
        .collect()
}

fn not_added_row(server: &str, entry: &Value) -> Value {
    json!({
        "origin": "adapter", "state": "not_added", "kind": "local", "server": server,
        "command": entry["command"], "args": entry["args"], "server_digest": digest(entry),
    })
}

fn op_count(adapter: &FakeAdapter, op: &str) -> usize {
    adapter.ops().iter().filter(|seen| *seen == op).count()
}

#[tokio::test]
async fn listed_servers_no_connection_uses_show_as_not_added_rows() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    adapter.set_entry(NOTES, notes_entry());
    // Turned off in the adapter's settings: never offered.
    adapter.set_entry("acme-off", entry(&["acme-off"]));
    adapter.disabled.lock().unwrap().insert("acme-off".into());
    // Listed at a digest its entry does not have: left out.
    adapter.set_entry("acme-moved", entry(&["acme-moved"]));
    adapter
        .listed_digest
        .lock()
        .unwrap()
        .insert("acme-moved".into(), digest(&entry(&["elsewhere"])));
    let (_scratch, mut rig) = list_rig(&adapter, std::time::Duration::ZERO);
    rig.bind(Some("alfonso-desktop")).await;
    let before = overview(&mut rig).await;
    assert_eq!(
        adapter_rows(&before),
        [
            not_added_row(SERVER, &first_entry()),
            not_added_row(NOTES, &notes_entry())
        ],
        "{before}"
    );
    assert_no_env(&before);

    // Adding the server replaces its `not_added` row with the added row.
    let reply = rig
        .call(ADD, adopt(SERVER, &digest(&first_entry()), &[]))
        .await;
    assert_eq!(reply.header.ty, FrameType::Response, "{}", body(&reply));
    let after = overview(&mut rig).await;
    assert_eq!(
        adapter_rows(&after),
        [not_added_row(NOTES, &notes_entry())],
        "{after}"
    );
    let added = connection_row(&after, &json!(CONNECTION));
    assert_eq!(added["origin"], "added");
    assert_eq!(added["server"], SERVER);
    assert_no_env(&after);
    assert_ne!(before["digest"], after["digest"]);

    // Entries are read once per listed digest; the mismatched one is tried
    // again after each list read, and the disabled one never.
    let reads = adapter.ops();
    assert!(!reads.iter().any(|op| op == "tools/call"), "{reads:?}");
    let entry_reads: Vec<_> = adapter
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request["op"] == "mcp.server_entry")
        .map(|request| request["server"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        entry_reads.iter().filter(|server| *server == NOTES).count(),
        1,
        "{entry_reads:?}"
    );
    assert!(!entry_reads.iter().any(|server| server == "acme-off"));
    assert!(entry_reads.iter().any(|server| server == "acme-moved"));
}

/// After a restore the program is connected, and its command is missing until the
/// person has added it again.
#[tokio::test]
async fn a_connected_program_is_missed_until_its_settings_have_it() {
    let adapter = FakeAdapter::with_entry(SERVER, first_entry());
    let (_scratch, rig, _reply) = added_and_listed(&adapter).await;
    assert!(crate::restore_todo::programs_in_settings(&rig.state));
    adapter.remove_entry(SERVER);
    assert!(!crate::restore_todo::programs_in_settings(&rig.state));
    *adapter.list_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
    assert!(!crate::restore_todo::programs_in_settings(&rig.state));
}

#[tokio::test]
async fn the_adapter_list_is_reused_for_a_minute() {
    let adapter = FakeAdapter::with_entry(NOTES, notes_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let first = overview(&mut rig).await;
    assert_eq!(adapter_rows(&first), [not_added_row(NOTES, &notes_entry())]);
    adapter.remove_entry(NOTES);
    let second = overview(&mut rig).await;
    assert_eq!(second, first);
    assert_eq!(op_count(&adapter, "mcp.server_list"), 1);
    assert_eq!(op_count(&adapter, "mcp.server_entry"), 1);
}

#[tokio::test]
async fn an_adapter_without_a_usable_list_gives_no_rows_and_a_working_overview() {
    let refusal = |code: &str| -> Result<McpManagementReply, McpRouteError> {
        Ok(McpManagementReply::Error {
            code: code.into(),
            message: "fixture refusal".into(),
            detail: None,
        })
    };
    let adapter = FakeAdapter::with_entry(NOTES, notes_entry());
    let (_scratch, mut rig) = list_rig(&adapter, std::time::Duration::ZERO);
    rig.bind(Some("alfonso-desktop")).await;
    let plain = {
        *adapter.list_reply.lock().unwrap() = Some(Err(McpRouteError::NotSent));
        overview(&mut rig).await
    };
    for reply in [
        // An adapter older than `mcp.server_list` refuses the operation.
        refusal("bad_request"),
        refusal("invalid_params"),
        refusal("not admitted"),
        Err(McpRouteError::NotSent),
        Err(McpRouteError::OutcomeUnknown),
        Ok(McpManagementReply::Response(json!({"servers": "none"}))),
    ] {
        *adapter.list_reply.lock().unwrap() = Some(reply.clone());
        let frame = rig.call(OVERVIEW, json!({})).await;
        assert_eq!(frame.header.ty, FrameType::Response, "{reply:?}");
        let overview = body(&frame);
        assert!(adapter_rows(&overview).is_empty(), "{reply:?}: {overview}");
        assert_eq!(overview, plain, "{reply:?}");
    }
    assert_eq!(op_count(&adapter, "mcp.server_entry"), 0);
}

#[tokio::test]
async fn the_watch_digest_follows_the_adapter_list() {
    let adapter = Arc::new(FakeAdapter::default());
    let (_scratch, mut rig) = list_rig(&adapter, std::time::Duration::from_millis(50));
    rig.bind(Some("alfonso-desktop")).await;
    let watch = rig
        .request(
            17,
            3,
            json!({"method":"connections.watch","params":{"digest":"stale"}}),
        )
        .await;
    let first = body(&rig.frame(watch).await);
    // No store change: only the adapter's settings gain a server.
    adapter.set_entry(NOTES, notes_entry());
    let update = body(&rig.frame(watch).await);
    assert_ne!(update, first);
    let overview = overview(&mut rig).await;
    assert_eq!(
        adapter_rows(&overview),
        [not_added_row(NOTES, &notes_entry())]
    );
    assert_eq!(update, json!({"digest": overview["digest"]}));
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}

/// While nobody looks at the connections page, the adapter isn't asked for its
/// list. The first new watch reads it only when the page hasn't just done so,
/// and it notices what changed in the meantime.
#[tokio::test(start_paused = true)]
async fn the_adapter_list_is_read_only_while_somebody_watches() {
    const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);
    let adapter = FakeAdapter::with_entry(NOTES, notes_entry());
    let (_scratch, mut rig) = local_rig(&adapter, false);
    rig.bind(Some("alfonso-desktop")).await;
    let watch = |digest: &Value| json!({"method":WATCH,"params":{"digest":digest}});
    let shown = overview(&mut rig).await;
    tokio::time::sleep(MINUTE / 2).await;

    // Two viewers share one reading, and the page's own list serves it.
    let first = rig.request(17, 3, watch(&json!("stale"))).await;
    assert_eq!(body(&rig.frame(first).await)["digest"], shown["digest"]);
    let second = rig.request(17, 3, watch(&json!("stale"))).await;
    assert_eq!(body(&rig.frame(second).await)["digest"], shown["digest"]);
    assert_eq!(op_count(&adapter, "mcp.server_list"), 1);
    assert_eq!(rig.cancel(first).await.header.ty, FrameType::StreamEnd);

    // One is left, so the list is read again when it is a minute old, not a
    // minute after the watch began.
    adapter.remove_entry(NOTES);
    tokio::time::sleep(MINUTE / 2 + std::time::Duration::from_secs(1)).await;
    assert_eq!(op_count(&adapter, "mcp.server_list"), 2);
    let empty = body(&rig.frame(second).await)["digest"].clone();
    assert_ne!(empty, shown["digest"]);
    assert_eq!(rig.cancel(second).await.header.ty, FrameType::StreamEnd);

    // Nobody watches.
    tokio::time::sleep(5 * MINUTE).await;
    assert_eq!(op_count(&adapter, "mcp.server_list"), 2);
    adapter.set_entry(NOTES, notes_entry());
    let again = rig.request(17, 3, watch(&empty)).await;
    assert_eq!(body(&rig.frame(again).await)["digest"], shown["digest"]);
    assert_eq!(op_count(&adapter, "mcp.server_list"), 3);
}
