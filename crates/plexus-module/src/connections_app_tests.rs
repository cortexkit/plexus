use super::*;
use crate::catalog_consumer::activation::vault::Reconcile;
use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer};
use plexus_core::storage::{github_store::GithubHandle, AuditRecord};
use plexus_core::web_search::{ExaRestBackend, WebSearchService};
use std::collections::BTreeMap;

mod added_mcp;
mod app_ops;
mod catalog_size;
mod connection_problem;
mod email_send;
mod github_bot;
mod local_mcp;
pub(crate) use local_mcp::report_for_changed_program_sample;
mod plugin_sign_in_watch;
mod sign_in_scopes;
mod tools;

/// Readers pin this folder by its manifest, so a sample missing from
/// `SHA256SUMS` is a sample they can't verify.
#[test]
fn every_connections_app_sample_is_listed_in_sha256sums() {
    fn files(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, root, out);
            } else if path.file_name().is_some_and(|name| name != "SHA256SUMS") {
                let relative = path.strip_prefix(root).unwrap();
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/connections-app-v1");
    let mut present = Vec::new();
    files(&root, &root, &mut present);
    present.sort();
    let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut listed: Vec<String> = sums
        .lines()
        .map(|line| line.split_once("  ").unwrap().1.to_owned())
        .collect();
    listed.sort();
    assert_eq!(listed, present);
}

const OVERVIEW: &str = "connections.overview";
const WATCH: &str = "connections.watch";
const LIMIT: &str = "search.set_monthly_limit";
const NOW_MS: i64 = 1_767_484_800_000;

struct Rig {
    state: Arc<ModuleState>,
    routes: Arc<RouteBindings>,
    writer: mpsc::Sender<Frame>,
    replies: mpsc::Receiver<Frame>,
    correlation: u64,
}

impl Rig {
    fn new() -> Self {
        Self::with_store(test_support::open_memory_store("connections-app"))
    }

    fn with_store(store: PlexusStore) -> Self {
        let (writer, replies) = mpsc::channel(16);
        let mut runtime = runtime_for_test(Arc::new(store));
        runtime.web_search = Arc::new(WebSearchService::with_clock(
            Arc::new(ExaRestBackend),
            Arc::new(|| NOW_MS),
        ));
        Self {
            state: Arc::new(ModuleState {
                health: Arc::new(health::HealthState::new()),
                runtime,
            }),
            routes: Arc::new(RouteBindings::new()),
            writer,
            replies,
            correlation: 0,
        }
    }

    async fn request(&mut self, channel: u16, epoch: u32, body: Value) -> u64 {
        self.correlation += 1;
        let frame = Frame::build(
            FrameType::Request,
            wire::control_flags(),
            channel,
            epoch,
            self.correlation,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert!(handle_frame(frame, &self.writer, &self.state, &self.routes)
            .await
            .unwrap());
        self.correlation
    }

    async fn frame(&mut self, correlation: u64) -> Frame {
        let frame = bounded::recv_within(
            self.replies.recv(),
            crate::bounded::HANG_GUARD,
            "connections app reply",
        )
        .await;
        assert_eq!(frame.header.corr, correlation);
        frame
    }

    async fn bind(&mut self, app: Option<&str>) {
        assert_eq!(
            self.bind_wire(local_bind(app)).await.header.ty,
            FrameType::Response
        );
    }

    async fn bind_wire(&mut self, bind: Value) -> Frame {
        let id = self.request(0, 0, bind).await;
        self.frame(id).await
    }

    async fn call(&mut self, method: &str, params: Value) -> Frame {
        let id = self
            .request(17, 3, json!({"method":method,"params":params}))
            .await;
        self.frame(id).await
    }

    async fn cancel(&mut self, correlation: u64) -> Frame {
        let frame = Frame::build(
            FrameType::Cancel,
            wire::control_flags(),
            17,
            3,
            correlation,
            vec![],
        )
        .unwrap();
        assert!(handle_frame(frame, &self.writer, &self.state, &self.routes)
            .await
            .unwrap());
        self.frame(correlation).await
    }
}

/// One app's route to a module's state, for tests that need the apps' view of
/// something else.
pub(crate) struct AppRoute {
    state: Arc<ModuleState>,
    routes: Arc<RouteBindings>,
}

impl AppRoute {
    pub(crate) async fn desktop(state: &Arc<ModuleState>) -> Self {
        Self::bound(state, local_bind(Some("alfonso-desktop"))).await
    }

    /// A phone, with or without the proof of a production build.
    pub(crate) async fn phone(state: &Arc<ModuleState>, proven: bool) -> Self {
        let proof = proven.then_some(subc_protocol::BUILD_CLASS_PRODUCTION);
        Self::bound(state, phone_bind(proof)).await
    }

    async fn bound(state: &Arc<ModuleState>, bind: Value) -> Self {
        let route = Self {
            state: state.clone(),
            routes: Arc::new(RouteBindings::new()),
        };
        let (kind, reply) = route.send(0, 0, bind).await;
        assert_eq!(kind, FrameType::Response, "{reply}");
        route
    }

    async fn send(&self, channel: u16, epoch: u32, body: Value) -> (FrameType, Value) {
        let bytes = serde_json::to_vec(&body).unwrap();
        let flags = wire::control_flags();
        let frame = Frame::build(FrameType::Request, flags, channel, epoch, 1, bytes).unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        assert!(handle_frame(frame, &writer, &self.state, &self.routes)
            .await
            .unwrap());
        let reply = bounded::recv_within(replies.recv(), bounded::HANG_GUARD, "app reply").await;
        (reply.header.ty, self::body(&reply))
    }

    /// Watch the overview from `digest` on. Dropping the receiver ends it.
    pub(crate) async fn watch(&self, digest: &Value) -> mpsc::Receiver<Frame> {
        let body = json!({"method":WATCH,"params":{"digest":digest}});
        let bytes = serde_json::to_vec(&body).unwrap();
        let flags = wire::control_flags();
        let frame = Frame::build(FrameType::Request, flags, 17, 3, 2, bytes).unwrap();
        let (writer, frames) = mpsc::channel(16);
        assert!(handle_frame(frame, &writer, &self.state, &self.routes)
            .await
            .unwrap());
        frames
    }

    pub(crate) async fn call(&self, method: &str, params: Value) -> (FrameType, Value) {
        self.send(17, 3, json!({"method":method,"params":params}))
            .await
    }
}

fn local_bind(app: Option<&str>) -> Value {
    let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
        route_channel: 17,
        epoch: 3,
        target: subc_protocol::RouteTarget::ManagementSurface {
            module_id: DEFAULT_MODULE_ID.into(),
        },
        identity: subc_protocol::BindIdentity::new("direct", "session"),
        principal: Some(Principal::Direct),
        scope: None,
        call_mode: None,
        role_versions: None,
        consumer_capabilities: None,
        admission_facts: None,
    })
    .unwrap();
    if let Some(app) = app {
        bind["operator_app"] = json!({"app":app,"pid":42});
    }
    bind
}

fn paired_bind(prefix: &str, class: &str) -> Value {
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/provider-route-binds-v1/cases.json"
    ))
    .unwrap();
    let source = if class == "computer" {
        "computer"
    } else if class == "app" {
        "app"
    } else {
        "phone_no_proof"
    };
    let mut bind = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == source)
        .unwrap()["binds"][0]
        .clone();
    if class != "app" {
        // Negative admission cases reuse a recorded bind with a rewritten
        // harness and class to force a mismatch the daemon must refuse.
        let fingerprint = bind["scope"]["attributes"]["federated"]["peer_fingerprint"]
            .as_str()
            .unwrap();
        bind["identity"]["harness"] = json!(format!("{prefix}:{fingerprint}"));
        bind["scope"]["attributes"]["federated"]["peer_class"] = json!(class);
    }
    bind["route_channel"] = json!(17);
    bind["epoch"] = json!(3);
    bind["target"] = json!({"kind":"management_surface","module_id":"plexus"});
    bind
}

fn phone_bind(proof: Option<&str>) -> Value {
    let mut bind = paired_bind("fed-phone", "phone");
    if let Some(proof) = proof {
        bind["peer_build"] = json!(proof);
    } else {
        bind.as_object_mut().unwrap().remove("peer_build");
    }
    bind
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn refused(frame: &Frame, code: &str) {
    assert_eq!(frame.header.ty, FrameType::Error, "{}", body(frame));
    assert_eq!(body(frame)["code"], code);
}

#[tokio::test]
async fn app_stamp_is_required_and_only_the_daemon_bind_counts() {
    let mut rig = Rig::new();
    for app in [None, Some("another-app")] {
        rig.bind(app).await;
        for (method, params) in [
            (OVERVIEW, json!({})),
            (
                connections_app::SIGN_IN_SCOPES,
                json!({"provider":"google-workspace"}),
            ),
            (WATCH, json!({"digest":"stale"})),
            (LIMIT, json!({"provider":"brave","limit":5})),
        ] {
            refused(&rig.call(method, params).await, "caller_not_allowed");
        }
    }
    rig.bind(Some("alfonso-desktop")).await;
    let overview = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(
        overview.header.ty,
        FrameType::Response,
        "{}",
        body(&overview)
    );
    refused(
        &rig.call(OVERVIEW, json!({"operator_app":"alfonso-desktop"}))
            .await,
        "invalid_request",
    );
}

#[tokio::test]
async fn overview_shows_reviewed_names_and_only_the_account_label() {
    let mut rig = Rig::new();
    seed(rig.state.store());
    rig.bind(Some("alfonso-desktop")).await;
    let reply = body(&rig.call(OVERVIEW, json!({})).await);
    let connection = |id: &str| {
        reply["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["connection_id"] == id)
            .unwrap()
    };
    assert_eq!(connection("brave")["account"], "work");
    assert_eq!(connection("brave")["credential"], "apikey:brave:work");
    assert_eq!(connection("plugin-ck__linear")["name"], "Linear");
    assert_eq!(connection("needs-key")["name"], "example");
    assert!(connection("needs-key").get("account").is_none());
}

#[tokio::test]
async fn watch_notices_reviewed_name_changes_but_not_identical_ingest() {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    store
        .insert_connection("direct", "example", "example", "active", &json!({}))
        .unwrap();
    rig.bind(Some("alfonso-desktop")).await;
    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":"stale"}}))
        .await;
    let mut previous = body(&rig.frame(watch).await);
    let mut changes = store.subscribe_connections_overview();
    for name in ["Example Mail", "Renamed Mail"] {
        let manifest = plexus_core::ingest_value(json!({
            "schema_version":1, "key":"example", "name":name, "description":"Test connector",
            "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
            "transport":{"kind":"mcp_remote", "url":"https://example.test/mcp"}, "auth":{"mode":"none"},
            "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
            "actions_baseline":[{"name":"inspect", "risk":"read", "input_schema":{"type":"object"}}],
            "defaults":{"ask_first_risk":["write"]}, "availability":"ga"
        })).unwrap();
        store.upsert_manifest("system", &manifest).unwrap();
        assert!(
            changes.has_changed().unwrap(),
            "changed display name must wake the watch"
        );
        changes.borrow_and_update();
        let update = body(&rig.frame(watch).await);
        let overview = body(&rig.call(OVERVIEW, json!({})).await);
        assert_eq!(overview["connections"][0]["name"], name);
        assert_eq!(update, json!({"digest":overview["digest"]}));
        assert_ne!(update, previous);
        previous = update;

        store.upsert_manifest("system", &manifest).unwrap();
        assert!(
            !changes.has_changed().unwrap(),
            "identical ingest must not wake the watch"
        );
    }
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}

#[tokio::test]
async fn limits_are_set_replaced_cleared_and_validated() {
    let mut rig = Rig::new();
    rig.bind(Some("alfonso-desktop")).await;
    for (limit, previous) in [
        (json!(5), Value::Null),
        (json!(6), json!(5)),
        (Value::Null, json!(6)),
    ] {
        let reply = rig
            .call(LIMIT, json!({"provider":"brave","limit":limit}))
            .await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(
            body(&reply),
            json!({"provider":"brave","previous":previous,"limit":limit})
        );
    }
    for params in [
        json!({"provider":"brave"}),
        json!({"provider":"brave","limit":0}),
        json!({"provider":"brave","limit":1.0}),
        json!({"provider":"brave","limit":5,"unexpected":true}),
    ] {
        refused(&rig.call(LIMIT, params).await, "invalid_request");
    }
    refused(
        &rig.call(LIMIT, json!({"provider":"not-a-provider","limit":5}))
            .await,
        "unknown_provider",
    );
    assert_eq!(
        rig.state.store().web_search_allowance("brave").unwrap(),
        None
    );
    assert_eq!(rig.state.store().list_audit("direct").unwrap().len(), 3);
}

fn seed(store: &PlexusStore) {
    use plexus_core::storage::catalog_plugins::ReviewedPlugin;

    for (owner, id, key, state) in [
        ("direct", "brave", "brave_rest", "active"),
        ("reserved:prefrontal", "exa", "exa_rest", "degraded"),
        ("direct", "needs-key", "example", "auth_required"),
        ("direct", "old-connection", "example", "revoked"),
        ("direct", "disabled-connection", "example", "disabled"),
        ("direct", "pending-connection", "example", "pending"),
    ] {
        store
            .insert_connection(owner, id, key, state, &json!({}))
            .unwrap();
    }
    let brave = store.connection("direct", "brave").unwrap().unwrap();
    assert!(store
        .rebind_credential_reference("direct", "brave", brave.generation, "apikey:brave:work")
        .unwrap());
    store.set_web_search_allowance("brave", 100).unwrap();
    store.set_web_search_allowance("kagi", 10).unwrap();
    store
        .reserve_web_search_allowance("exa", "reserved:prefrontal", NOW_MS)
        .unwrap();
    store
        .reserve_web_search_allowance("brave", "direct", NOW_MS)
        .unwrap();
    store
        .reserve_web_search_allowance("brave", "not-the-owner", NOW_MS)
        .unwrap();
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"ck__linear", "name":"Linear", "description":"Plugin fixture", "tier":"S2",
        "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":"https://example.test/mcp"}, "auth":{"mode":"none"},
        "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "actions_baseline":[{"name":"search", "risk":"read", "input_schema":{"type":"object"}}],
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    })).unwrap();
    store
        .apply_catalog_plugins(
            "v1",
            &[ReviewedPlugin {
                package: "@cortexkit/plugin-linear".into(),
                version: "v1".into(),
                manifest_sha256: "manifest".into(),
                archive_sha256: "archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &Default::default(),
        )
        .unwrap();

    for (app, status, proof) in [
        ("bot-on", "enabled", Some(NOW_MS)),
        ("bot-off", "disabled", None),
    ] {
        let connection_id = format!("github-handle-{app}");
        store
            .insert_connection("direct", &connection_id, "github", "active", &json!({}))
            .unwrap();
        store
            .put_github_handle(&GithubHandle {
                app_handle_id: app.into(),
                agent_id: format!("agent-{app}"),
                app_id: 1,
                installation_id: Some(999),
                credential_reference: format!("github_app:{app}"),
                credential_generation: 1,
                status: status.into(),
                proven_at: proof,
                connection_principal: "direct".into(),
                connection_id,
            })
            .unwrap();
    }
    for repository in ["example/zeta", "example/alpha"] {
        store.bind_github_repo(repository, "bot-on").unwrap();
    }
}

fn sample_frame(frame: &Frame) -> Value {
    let body = if frame.body.is_empty() {
        Value::Null
    } else {
        body(frame)
    };
    json!({"type":format!("{:?}",frame.header.ty),"body":body})
}

const SERVER_URL: &str = "https://Mcp.example.com/team-a/";

fn seed_server_listed(store: &PlexusStore) {
    seed_server_listed_at(store, SERVER_URL);
}

fn seed_server_listed_at(store: &PlexusStore, url: &str) {
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"ck__mcp", "name":"Demo MCP", "description":"Server-listed plugin fixture",
        "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":url}, "auth":{"mode":"none"},
        "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
        "availability":"ga",
    })).unwrap();
    store
        .apply_catalog_plugins(
            "v2",
            &[plexus_core::storage::catalog_plugins::ReviewedPlugin {
                package: "@cortexkit/plugin-mcp".into(),
                version: "v1".into(),
                manifest_sha256: "mcp-manifest".into(),
                archive_sha256: "mcp-archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &["@cortexkit/plugin-linear"].into_iter().collect(),
        )
        .unwrap();
}
/// The two server-listed MCP addresses Agents and Projects' install review
/// records (`needs: [{provider: "mcp", resource}]`, copied byte for byte into
/// `catalog-install-target-v1/connect-ref-resource.json`). The vault match is
/// byte for byte: a trailing slash would be a different address and not bind.
const TEAM_A: &str = "https://Mcp.example.com/team-a";
const TEAM_B: &str = "https://Mcp.example.com/team-b";
/// An address no installed plugin serves; a vault record for it alone must
/// leave both overview rows at `auth_required`.
const TEAM_C: &str = "https://Mcp.example.com/team-c";

/// The vault stand-in answering `credential.list_scoped`, with rows shaped
/// like the `list-scoped-mcp-v1` vault-wire sample
/// (`plexus-core/tests/fixtures/vault-wire/list-scoped-mcp-v1.json`).
struct TwoAddressVault(Value);

impl CkcredRoutePeer for TwoAddressVault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        Ok(self.0.clone())
    }
}

fn mcp_vault_row(id: &str, resource: &str) -> Value {
    json!({
        "account_id": "roster-account",
        "auth_method": "oauth",
        "categories": ["connector", "mcp-native"],
        "email": "roster@example.invalid",
        "hosts": ["Mcp.example.com"],
        "id": id,
        "incarnation": "00000000000000000000000000000001",
        "operations": ["read", "list"],
        "org_name": "Roster Org",
        "plan_tier_observed_at_ms": null,
        "provider": "mcp",
        "provider_ids": [],
        "record_version": 2,
        "refresh_adapter": "mcp",
        "resource": resource,
        "serves": [],
        "state": "active",
        "type": "oauth"
    })
}

fn seed_two_mcp_server_listed(store: &PlexusStore) {
    let manifest = |key: &str, name: &str, url: &str| {
        plexus_core::ingest_value(json!({
            "schema_version":1, "key":key, "name":name, "description":"Two-address overview fixture",
            "tier":"S2", "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
            "transport":{"kind":"mcp_remote", "url":url},
            "auth":{"mode":"oauth","oauth":{"profile_id":"mcp"}},
            "credential_bindings":[{"ref_role":"access_token","placement":"header","key":"Authorization","prefix":"Bearer ","required":true}], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
            "tools":"from_server", "actions_baseline":[], "defaults":{"ask_first_risk":["write"]},
            "availability":"ga",
        }))
        .unwrap()
    };
    store
        .apply_catalog_plugins(
            "v1",
            &[
                plexus_core::storage::catalog_plugins::ReviewedPlugin {
                    package: "@cortexkit/plugin-mcp-team-a".into(),
                    version: "v1".into(),
                    manifest_sha256: "team-a-manifest".into(),
                    archive_sha256: "team-a-archive".into(),
                    key_provider: None,
                    scopes: Default::default(),
                    manifest: manifest("ck__mcp_team_a", "Team A", TEAM_A),
                },
                plexus_core::storage::catalog_plugins::ReviewedPlugin {
                    package: "@cortexkit/plugin-mcp-team-b".into(),
                    version: "v1".into(),
                    manifest_sha256: "team-b-manifest".into(),
                    archive_sha256: "team-b-archive".into(),
                    key_provider: None,
                    scopes: Default::default(),
                    manifest: manifest("ck__mcp_team_b", "Team B", TEAM_B),
                },
            ],
            &Default::default(),
        )
        .unwrap();
}

/// Install the two server-listed plugins, bind through the real vault
/// reconcile path with `rows`, and read back the real `connections.overview`.
async fn overview_with_mcp_rows(rows: Vec<Value>) -> Value {
    rig_with_mcp_rows(rows).await.1
}

async fn rig_with_mcp_rows(rows: Vec<Value>) -> (Rig, Value) {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed_two_mcp_server_listed(&store);
    let vault = TwoAddressVault(json!({"result":{"credentials":rows,"grant_tuples":[
        {"operation":"list","selector_kind":"category","selector":"connector"},
        {"operation":"read","selector_kind":"category","selector":"connector"}
    ]}}));
    Reconcile::default()
        .reconcile(&rig.state, Some(&vault))
        .unwrap();
    rig.bind(Some("alfonso-desktop")).await;
    let frame = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{}", body(&frame));
    (rig, body(&frame))
}

/// The name a permission row and an approval show for the connection.
fn shown_name(rig: &Rig, connection_id: &str) -> String {
    let store = rig.state.store();
    let connection = store.connection("direct", connection_id).unwrap().unwrap();
    store
        .connection_name_with_account(&connection, Some("Team A"))
        .unwrap()
}

#[tokio::test]
async fn a_sign_in_named_after_its_server_shows_no_account() {
    let (rig, overview) =
        rig_with_mcp_rows(vec![mcp_vault_row("oauth:mcp:mcp.example.com", TEAM_A)]).await;
    let row = two_address_row(&overview, "plugin-ck__mcp_team_a");
    assert_eq!(row["credential"], "oauth:mcp:mcp.example.com");
    assert_eq!(row["state"], "active");
    assert!(row.get("account").is_none(), "{row}");
    assert_eq!(shown_name(&rig, "plugin-ck__mcp_team_a"), "Team A");

    let (rig, overview) = rig_with_mcp_rows(vec![mcp_vault_row("oauth:mcp:work", TEAM_A)]).await;
    let row = two_address_row(&overview, "plugin-ck__mcp_team_a");
    assert_eq!(row["account"], "work");
    assert_eq!(shown_name(&rig, "plugin-ck__mcp_team_a"), "Team A (work)");
}

fn two_address_row<'a>(overview: &'a Value, connection_id: &str) -> &'a Value {
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["connection_id"] == connection_id)
        .unwrap_or_else(|| panic!("missing {connection_id} in {overview}"))
}

/// The recorded shape: team-a is connected through its exact-address record,
/// team-b has no record and waits for sign-in.
fn assert_two_addresses(overview: &Value) {
    assert_eq!(
        overview["connections"].as_array().unwrap().len(),
        2,
        "{overview}"
    );
    let team_a = two_address_row(overview, "plugin-ck__mcp_team_a");
    assert_eq!(team_a["plugin"], "@cortexkit/plugin-mcp-team-a");
    assert_eq!(team_a["url"], TEAM_A);
    assert_eq!(team_a["state"], "active");
    assert_eq!(team_a["credential"], "oauth:mcp:team-a");
    assert_eq!(team_a["account"], "team-a");
    let team_b = two_address_row(overview, "plugin-ck__mcp_team_b");
    assert_eq!(team_b["plugin"], "@cortexkit/plugin-mcp-team-b");
    assert_eq!(team_b["url"], TEAM_B);
    assert_eq!(team_b["state"], "auth_required");
    assert!(team_b["credential"].is_null());
    assert!(team_b.get("account").is_none());
}

async fn capture_two_addresses() -> Value {
    let overview = overview_with_mcp_rows(vec![mcp_vault_row("oauth:mcp:team-a", TEAM_A)]).await;
    assert_two_addresses(&overview);
    overview
}

#[tokio::test]
async fn overview_two_addresses_binds_only_the_matching_record() {
    assert_two_addresses(&capture_two_addresses().await);
}

#[tokio::test]
async fn overview_two_addresses_without_match_stays_auth_required() {
    let overview = overview_with_mcp_rows(vec![mcp_vault_row("oauth:mcp:team-c", TEAM_C)]).await;
    assert_eq!(
        overview["connections"].as_array().unwrap().len(),
        2,
        "{overview}"
    );
    for connection_id in ["plugin-ck__mcp_team_a", "plugin-ck__mcp_team_b"] {
        let row = two_address_row(&overview, connection_id);
        assert_eq!(row["state"], "auth_required", "{row}");
        assert!(row["credential"].is_null(), "{row}");
        assert!(row.get("account").is_none(), "{row}");
    }
}

async fn capture_overview_and_watch() -> (Value, Value) {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    rig.bind(Some("alfonso-desktop")).await;
    assert_eq!(
        body(&rig.call(OVERVIEW, json!({})).await)["digest"],
        "sha256:7fd179c208c08a55ba8e2fe66c6f629f54458ec289fae2ccc2167b0d309e0f88",
        "the overview digest is unchanged when no connection lists tools from its server"
    );
    seed_server_listed(&store);
    let frame = rig.call(OVERVIEW, json!({})).await;
    let overview = body(&frame);
    assert_eq!(frame.header.ty, FrameType::Response, "{overview}");
    assert_eq!(overview["search"].as_array().unwrap().len(), 3);
    assert_eq!(overview["search"][0]["provider"], "exa");
    assert!(overview["search"][0]["monthly_limit"].is_null());
    assert_eq!(overview["search"][0]["used_this_month"], 1);
    assert_eq!(overview["search"][1]["used_this_month"], 1); // Brave, after Exa.
    assert_eq!(overview["search"][1]["credential"], "apikey:brave:work");
    assert_eq!(
        overview["search"][1]["month_starts_again_ms"],
        1_769_904_000_000_i64
    );
    assert_eq!(
        overview["bots"][1]["repositories"],
        json!(["example/alpha", "example/zeta"])
    );
    assert!(overview["bots"][1].get("installation_id").is_none());
    let connections = overview["connections"].as_array().unwrap();
    assert!(connections
        .iter()
        .any(|row| row["plugin"] == "@cortexkit/plugin-linear"));
    let with_url: Vec<_> = connections
        .iter()
        .filter_map(|row| row.get("url").map(|url| (&row["plugin"], url)))
        .collect();
    assert_eq!(
        with_url,
        [(&json!("@cortexkit/plugin-mcp"), &json!(SERVER_URL))]
    );
    assert!(connections.iter().all(|row| !row["connection_id"]
        .as_str()
        .unwrap()
        .starts_with("github-handle-")));

    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":"stale"}}))
        .await;
    let first = rig.frame(watch).await;
    assert_eq!(first.header.ty, FrameType::StreamData);
    assert_eq!(body(&first), json!({"digest":overview["digest"]}));

    let mut store_changes = store.subscribe_connections_overview();
    let previous = *store_changes.borrow_and_update();
    store
        .append_audit(&AuditRecord::ceremony(
            "direct", None, None, "test", "read", None,
        ))
        .unwrap();
    assert!(!store_changes.has_changed().unwrap());
    assert!(rig.replies.try_recv().is_err());

    store
        .set_connection_health("direct", "brave", "degraded", &json!({}))
        .unwrap();
    let after_health = *store_changes.borrow_and_update();
    assert_eq!(after_health.structure, previous.structure + 1);
    assert_eq!(after_health.counts, previous.counts);
    let changed = rig.frame(watch).await;
    assert_eq!(changed.header.ty, FrameType::StreamData);
    assert_ne!(body(&changed), body(&first));
    let after_structure = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(body(&changed), json!({"digest":after_structure["digest"]}));

    store
        .reserve_web_search_allowance("exa", "reserved:prefrontal", NOW_MS)
        .unwrap();
    let after_search = *store_changes.borrow_and_update();
    assert_eq!(after_search.structure, after_health.structure);
    assert_eq!(after_search.counts, after_health.counts + 1);
    let count = rig.frame(watch).await;
    assert_eq!(count.header.ty, FrameType::StreamData);
    assert_eq!(body(&count), body(&changed));
    let after_count = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(after_count["search"][0]["used_this_month"], 2);
    assert_eq!(after_count["digest"], after_structure["digest"]);
    let end = rig.cancel(watch).await;
    assert_eq!(end.header.ty, FrameType::StreamEnd);
    assert!(end.body.is_empty());

    (
        overview,
        json!({"request":{"digest":"stale"},"frames":[sample_frame(&first),sample_frame(&changed),sample_frame(&count),sample_frame(&end)]}),
    )
}

const NOTES_PACKAGE: &str = "@cortexkit/plugin-notes";
const NOTES_MANIFEST: &str = "notes-manifest";

/// The plugin installs whose rows carry `enabled_for`, beside [`seed`]'s
/// Linear plugin that no Fonso may use: a catalog plugin enabled for three
/// Fonsos, a program on this computer added with no Fonso picked, and a
/// remote MCP server added for one Fonso.
fn seed_enabled_for(store: &PlexusStore) {
    use plexus_core::storage::catalog_plugins::{
        AddLocalMcpOutcome, AddMcpOutcome, AddedLocalMcpManifest, AddedMcpManifest, InstallPicks,
        McpAuth, PluginCapability, PluginPackageAccess, ReviewedPlugin,
    };
    let tag = |package: &str| cortexkit_role_tool_provider::plugin_capability_tag(package, 1);
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1, "key":"ck__notes", "name":"Notes", "description":"Plugin fixture", "tier":"S2",
        "reuse_path":"mcp_direct", "reuse_rationale":"Local fixture",
        "transport":{"kind":"mcp_remote", "url":"https://notes.example.test/mcp"}, "auth":{"mode":"none"},
        "credential_bindings":[], "resource_filters":{"required":[], "optional":[], "write_enabling":[]},
        "actions_baseline":[{"name":"search", "risk":"read", "input_schema":{"type":"object"}}],
        "defaults":{"ask_first_risk":["write"]}, "availability":"ga",
    })).unwrap();
    let access = PluginPackageAccess {
        capability: PluginCapability {
            tag: tag(NOTES_PACKAGE).unwrap(),
            title: "Notes".into(),
            summary: "Finds notes.".into(),
            guide: "Guide".into(),
        },
        tool_names: ["notes_search".into()].into(),
        picks: Some(InstallPicks {
            review_id: "notes-review".into(),
            agent_ids: ["fonso-ada", "fonso-bo", "fonso-cy"]
                .map(str::to_owned)
                .into(),
        }),
    };
    store
        .apply_catalog_plugins_with_access(
            "v3",
            &[ReviewedPlugin {
                package: NOTES_PACKAGE.into(),
                version: "v1".into(),
                manifest_sha256: NOTES_MANIFEST.into(),
                archive_sha256: "notes-archive".into(),
                key_provider: None,
                scopes: Default::default(),
                manifest,
            }],
            &["@cortexkit/plugin-linear"].into_iter().collect(),
            &[(NOTES_PACKAGE.into(), access)].into(),
        )
        .unwrap();
    let settings =
        plexus_core::LocalServerSettings::with_program_only(plexus_core::LocalServerEntry {
            server: "acme-files".into(),
            command: "acme-files-mcp".into(),
            args: vec!["--read-only".into()],
            server_digest: "0".repeat(64),
        });
    let AddLocalMcpOutcome::Added(_) = store
        .add_local_mcp(
            AddedLocalMcpManifest::new("Acme Files", "acme-files").unwrap(),
            &settings,
            &settings.entry().server_digest,
            InstallPicks {
                review_id: "local-review".into(),
                agent_ids: Default::default(),
            },
            tag,
        )
        .unwrap()
    else {
        panic!("expected a new local server");
    };
    let AddMcpOutcome::Added(_) = store
        .add_mcp(
            AddedMcpManifest::new("Team Docs", "https://docs.example.test/mcp", McpAuth::None)
                .unwrap(),
            None,
            InstallPicks {
                review_id: "remote-review".into(),
                agent_ids: ["fonso-ada".into()].into(),
            },
            tag,
        )
        .unwrap()
    else {
        panic!("expected a new remote server");
    };
}

/// Each row's `enabled_for`, keyed by connection id; `None` when the row has
/// no such member.
fn enabled_for(overview: &Value) -> BTreeMap<String, Option<u64>> {
    overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["connection_id"].as_str().unwrap().to_owned(),
                row.get("enabled_for").map(|count| count.as_u64().unwrap()),
            )
        })
        .collect()
}

/// The connections that watch GitHub, all with one key.
async fn capture_github_purposes() -> Value {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    for source in [
        include_str!("../../../catalog/github.jsonc"),
        include_str!("../../../catalog/github_actions.jsonc"),
    ] {
        let manifest = subc_jsonc::jsonc_to_json(source).unwrap();
        let manifest = serde_json::from_str(&manifest).unwrap();
        store
            .upsert_manifest("system", &plexus_core::ingest_value(manifest).unwrap())
            .unwrap();
    }
    for (id, key) in [
        ("conn-github", "github"),
        ("conn-github-actions", "github_actions"),
        ("conn-github-comments", "github"),
        ("conn-github-pr-comments", "github"),
        ("conn-github-prs", "github"),
        ("conn-github-releases", "github"),
    ] {
        store
            .insert_connection("direct", id, key, "active", &json!({}))
            .unwrap();
        let connection = store.connection("direct", id).unwrap().unwrap();
        assert!(store
            .rebind_credential_reference("direct", id, connection.generation, "apikey:github")
            .unwrap());
    }
    rig.bind(Some("alfonso-desktop")).await;
    let frame = rig.call(OVERVIEW, json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{}", body(&frame));
    body(&frame)
}

#[tokio::test]
async fn connections_that_share_a_name_and_key_say_what_each_is_for() {
    let overview = capture_github_purposes().await;
    let shown: Vec<_> = overview["connections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["credential"], "apikey:github");
            (
                row["name"].as_str().unwrap(),
                row.get("purpose").and_then(Value::as_str),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("GitHub", Some("Issues")),
            ("GitHub Actions", None),
            ("GitHub", Some("Issue comments")),
            ("GitHub", Some("Pull request comments")),
            ("GitHub", Some("Pull requests")),
            ("GitHub", Some("Releases")),
        ]
    );
}

/// CortexKit's GitHub app beside [`seed`]'s services: it may see two
/// repositories, and one of them belongs to a project. Each change of what it
/// says is a new digest.
async fn capture_github_app() -> Value {
    use plexus_core::storage::github_app::{AppRepository, AppSignIn};
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    rig.bind(Some("alfonso-desktop")).await;
    let mut digests = std::collections::BTreeSet::new();
    let mut member = Value::Null;
    let mut overview = Value::Null;
    for step in 0..5 {
        match step {
            0 => {}
            1 => store.set_github_app_sign_in(Some(AppSignIn::Connected)),
            2 => {
                let listed = [
                    (812345678, "example-org/site"),
                    (812345681, "example-org/api"),
                ]
                .map(|(id, name)| AppRepository {
                    id,
                    full_name: name.into(),
                    installation_id: 73150,
                });
                store
                    .replace_github_app_repositories(&listed, &[], 1)
                    .unwrap();
            }
            3 => {
                let registry = crate::github_app::tests::registry(&[("example-org", "site")]);
                let stopped = plexus_core::repository_ownership::run_app_and_report(
                    &store,
                    registry.as_ref(),
                    2,
                    &Default::default(),
                );
                assert_eq!(stopped, None);
                overview = body(&rig.call(OVERVIEW, json!({})).await);
                assert_eq!(
                    overview["github_app"],
                    json!({"status":"connected","repositories":2,"watched":1})
                );
            }
            _ => store.set_github_app_sign_in(Some(AppSignIn::NeedsSignIn)),
        }
        let reply = body(&rig.call(OVERVIEW, json!({})).await);
        assert!(
            digests.insert(reply["digest"].as_str().unwrap().to_owned()),
            "step {step}"
        );
        member = reply["github_app"].clone();
    }
    assert_eq!(member["status"], "needs_sign_in");
    overview
}

async fn capture_held_github_accounts() -> Value {
    use plexus_core::storage::github_app::HeldInstallation;
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    rig.bind(Some("alfonso-desktop")).await;
    let held = HeldInstallation {
        installation_id: 73155,
        account_login: "first-org".into(),
    };
    store
        .replace_github_app_list(&[], &[], &[held], 10)
        .unwrap();
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(
        overview["github_app"],
        json!({"status":"connected","repositories":0,"watched":0,"held":[{"account":"first-org"}]})
    );
    overview
}

async fn capture_ended_github_accounts() -> Value {
    use plexus_core::storage::github_app::{AppDisconnection, EndedInstallation};
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    rig.bind(Some("alfonso-desktop")).await;
    store.replace_github_app_repositories(&[], &[], 10).unwrap();
    let before = body(&rig.call(OVERVIEW, json!({})).await);
    let digest = &before["digest"];
    assert!(before["github_app"].get("ended").is_none());
    let watch = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":digest}}))
        .await;
    store
        .replace_github_app_repositories(
            &[],
            &[
                EndedInstallation {
                    installation_id: 73150,
                    account_login: "sample-team".into(),
                    reason: None,
                    ended_at_ms: 20,
                },
                EndedInstallation {
                    installation_id: 73151,
                    account_login: "example-org".into(),
                    reason: Some(AppDisconnection::AdminLeft),
                    ended_at_ms: 30,
                },
            ],
            31,
        )
        .unwrap();
    let frame = rig.frame(watch).await;
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    assert_eq!(frame.header.ty, FrameType::StreamData);
    assert_ne!(&overview["digest"], digest);
    assert_eq!(body(&frame), json!({"digest":overview["digest"]}));
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
    assert_eq!(
        overview["github_app"],
        json!({
            "status":"connected","repositories":0,"watched":0,
            "ended":[{"account":"example-org","reason":"admin_left","ended_at_ms":30},
                {"account":"sample-team","ended_at_ms":20}],
        })
    );
    overview
}

async fn capture_enabled_for() -> Value {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    seed_enabled_for(&store);
    rig.bind(Some("alfonso-desktop")).await;
    let frame = rig.call(OVERVIEW, json!({})).await;
    let overview = body(&frame);
    assert_eq!(frame.header.ty, FrameType::Response, "{overview}");
    assert_eq!(
        enabled_for(&overview),
        BTreeMap::from([
            ("brave".into(), None),
            ("disabled-connection".into(), None),
            ("needs-key".into(), None),
            ("old-connection".into(), None),
            ("pending-connection".into(), None),
            ("exa".into(), None),
            ("plugin-added__acme_files".into(), Some(0)),
            ("plugin-added__teamdocs".into(), Some(1)),
            ("plugin-ck__linear".into(), Some(0)),
            ("plugin-ck__notes".into(), Some(3)),
        ]),
        "{overview}"
    );
    overview
}

#[tokio::test]
async fn overview_rows_count_the_fonsos_each_plugin_install_is_enabled_for() {
    capture_enabled_for().await;
}

/// A grant or revoke changes no connection row, only how many Fonsos a
/// plugin is enabled for, and the watch still reports the new digest.
#[tokio::test]
async fn the_watch_reports_a_change_in_how_many_fonsos_a_plugin_is_enabled_for() {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    seed_enabled_for(&store);
    rig.bind(Some("alfonso-desktop")).await;
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    let watch = rig
        .request(
            17,
            3,
            json!({"method":WATCH,"params":{"digest":overview["digest"]}}),
        )
        .await;
    let mut previous = overview["digest"].clone();
    for (expected, change) in [(4, "grant"), (3, "revoke")] {
        if change == "grant" {
            store
                .grant_catalog_plugin_access("fonso-dee", NOTES_PACKAGE, NOTES_MANIFEST, "dee")
                .unwrap();
        } else {
            store
                .revoke_catalog_plugin_access("fonso-bo", NOTES_PACKAGE, "operator")
                .unwrap();
        }
        let frame = rig.frame(watch).await;
        assert_eq!(frame.header.ty, FrameType::StreamData, "after {change}");
        let current = body(&rig.call(OVERVIEW, json!({})).await);
        assert_eq!(enabled_for(&current)["plugin-ck__notes"], Some(expected));
        assert_ne!(current["digest"], previous, "after {change}");
        assert_eq!(body(&frame), json!({"digest":current["digest"]}));
        previous = current["digest"].clone();
    }
    assert_eq!(rig.cancel(watch).await.header.ty, FrameType::StreamEnd);
}

/// A changed limit is on the page at once, but nothing that only cares which
/// tools and connections there are has to look again.
#[tokio::test]
async fn the_watch_reports_a_changed_search_limit_without_a_structural_change() {
    let mut rig = Rig::new();
    let store = rig.state.store().clone();
    seed(&store);
    rig.bind(Some("alfonso-desktop")).await;
    let overview = body(&rig.call(OVERVIEW, json!({})).await);
    let first = rig
        .request(
            17,
            3,
            json!({"method":WATCH,"params":{"digest":overview["digest"]}}),
        )
        .await;
    let structure = store.subscribe_connections_overview().borrow().structure;
    let mut previous = overview["digest"].clone();
    let mut digests = Vec::new();
    for limit in [5, 7] {
        store.set_web_search_allowance("brave", limit).unwrap();
        let frame = rig.frame(first).await;
        assert_eq!(frame.header.ty, FrameType::StreamData);
        let current = body(&rig.call(OVERVIEW, json!({})).await);
        assert_ne!(current["digest"], previous, "limit {limit}");
        assert_eq!(body(&frame), json!({"digest":current["digest"]}));
        previous = current["digest"].clone();
        digests.push(previous.clone());
    }
    // A page that opens right after a change must not be told the digest from
    // before it, so only the older watch gets a notice.
    store.set_web_search_allowance("brave", 5).unwrap();
    let previous = digests.swap_remove(0);
    let second = rig
        .request(17, 3, json!({"method":WATCH,"params":{"digest":previous}}))
        .await;
    assert_eq!(body(&rig.frame(first).await), json!({"digest":previous}));
    assert_eq!(rig.cancel(second).await.header.ty, FrameType::StreamEnd);
    // A counted search repeats the digest, which includes the last limit.
    store
        .reserve_web_search_allowance("exa", "reserved:prefrontal", NOW_MS)
        .unwrap();
    assert_eq!(body(&rig.frame(first).await), json!({"digest":previous}));
    assert_eq!(
        store.subscribe_connections_overview().borrow().structure,
        structure
    );
    assert_eq!(rig.cancel(first).await.header.ty, FrameType::StreamEnd);
}

async fn capture_limits() -> Value {
    let scratch = Scratch::database("connections-app-limit-fixture");
    let mut rig = Rig::with_store(crate::test_fixtures::open_file_store(&scratch));
    let mut replies = serde_json::Map::new();
    rig.bind(Some("alfonso-desktop")).await;
    for (name, limit, previous) in [
        ("set", json!(5), Value::Null),
        ("replace", json!(10), json!(5)),
        ("clear", Value::Null, json!(10)),
    ] {
        let frame = rig
            .call(LIMIT, json!({"provider":"brave","limit":limit}))
            .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(
            body(&frame),
            json!({"provider":"brave","previous":previous,"limit":limit})
        );
        replies.insert(name.into(), sample_frame(&frame));
    }
    for (name, code, params) in [
        (
            "invalid_request",
            "invalid_request",
            json!({"provider":"brave","limit":0}),
        ),
        (
            "unknown_provider",
            "unknown_provider",
            json!({"provider":"unknown","limit":5}),
        ),
    ] {
        let frame = rig.call(LIMIT, params).await;
        refused(&frame, code);
        replies.insert(name.into(), sample_frame(&frame));
    }
    rig.bind(None).await;
    let unadmitted = rig.call(LIMIT, json!({"provider":"brave","limit":5})).await;
    refused(&unadmitted, "caller_not_allowed");
    replies.insert("caller_not_allowed".into(), sample_frame(&unadmitted));
    rig.bind(Some("alfonso-desktop")).await;

    let sqlite = rusqlite::Connection::open(&scratch).unwrap();
    sqlite
        .execute_batch(
            "CREATE TRIGGER test_refuse_audit BEFORE INSERT ON audit_journal
        WHEN NEW.action = 'set_web_search_allowance'
        BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
        )
        .unwrap();
    let failure = rig.call(LIMIT, json!({"provider":"brave","limit":5})).await;
    refused(&failure, "store_failure");
    assert_eq!(body(&failure)["detail"]["retryable"], true);
    assert_eq!(
        rig.state.store().web_search_allowance("brave").unwrap(),
        None
    );
    assert_eq!(rig.state.store().list_audit("direct").unwrap().len(), 3);
    replies.insert("store_failure".into(), sample_frame(&failure));
    Value::Object(replies)
}

fn scoped_bind(flow: bool) -> Value {
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
    let mut bind = local_bind(None);
    let owner = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    let stamp = ScopeStamp::new(owner.clone(), "fixture", 1, ScopeKind::Head).with_attributes(
        ScopeAttributes::new()
            .with_agent_id(Some("fixture-agent".into()))
            .with_flow_id(flow.then(|| "fixture-flow".into())),
    );
    bind["principal"] = serde_json::to_value(owner).unwrap();
    bind["scope"] = serde_json::to_value(stamp).unwrap();
    bind
}

async fn capture_admission() -> Value {
    let mut rig = Rig::new();
    let mut samples = serde_json::Map::new();
    for (kind, bind, bind_refused) in [
        ("direct", local_bind(None), false),
        ("other_app", local_bind(Some("another-app")), false),
        ("agent", scoped_bind(false), false),
        ("flow", scoped_bind(true), false),
        ("fed_phone", paired_bind("fed-phone", "phone"), false),
        (
            "fed_computer",
            paired_bind("fed-computer", "computer"),
            false,
        ),
        ("fed_sim", paired_bind("fed-sim", "sim"), true),
        (
            "fed_app_wrong_class",
            paired_bind("fed-app", "computer"),
            true,
        ),
    ] {
        let bind_reply = rig.bind_wire(bind.clone()).await;
        let (stage, refusal) = if bind_refused {
            refused(&bind_reply, "principal_denied");
            ("bind", bind_reply)
        } else {
            assert_eq!(bind_reply.header.ty, FrameType::Response);
            // A phone may read and watch the page, but not change a limit.
            let (stage, method, params) = if kind == "fed_phone" {
                ("limit", LIMIT, json!({"provider":"brave","limit":5}))
            } else {
                ("watch", WATCH, json!({"digest":"stale"}))
            };
            let refusal = rig.call(method, params).await;
            refused(&refusal, "caller_not_allowed");
            (stage, refusal)
        };
        samples.insert(
            kind.into(),
            json!({"stage":stage,"bind":bind,"refusal":sample_frame(&refusal)}),
        );
    }

    let app = paired_bind("fed-app", "app");
    assert!(app.get("peer_build").is_none());
    assert_eq!(
        rig.bind_wire(app.clone()).await.header.ty,
        FrameType::Response
    );
    let binding = rig.routes.binding(17, 3).unwrap().unwrap();
    assert!(binding.federated_caller.is_none());
    assert_eq!(
        rig.call(OVERVIEW, json!({})).await.header.ty,
        FrameType::Response
    );
    let limit = rig.call(LIMIT, json!({"provider":"brave","limit":5})).await;
    assert_eq!(limit.header.ty, FrameType::Response);
    assert_eq!(body(&limit)["limit"], 5);
    let plugin_access = rig.call(crate::plugin_access::GRANT, json!({})).await;
    assert_eq!(body(&plugin_access)["error"]["code"], "invalid_request");
    assert_eq!(body(&plugin_access)["error"]["field"], "agent_id");
    let mut malformed_harness = app.clone();
    malformed_harness["identity"]["harness"] = json!(format!("fed-app:{}", "A".repeat(32)));
    refused(&rig.bind_wire(malformed_harness).await, "principal_denied");
    samples.insert(
        "fed_app".into(),
        json!({"bind":app,"limit":sample_frame(&limit)}),
    );
    Value::Object(samples)
}

/// A phone that has read the page watches it with the digest it got, and then
/// a sign-in runs out. The phone's route must be bound already.
async fn capture_phone_watch(rig: &mut Rig, bind: &Value) -> Value {
    let digest = body(&rig.call(OVERVIEW, json!({})).await)["digest"].clone();
    let request = json!({"method":WATCH,"params":{"digest":digest}});
    let watch = rig.request(17, 3, request.clone()).await;
    rig.state
        .store()
        .set_connection_health("direct", "brave", "auth_required", &json!({}))
        .unwrap();
    let notice = rig.frame(watch).await;
    assert_eq!(notice.header.ty, FrameType::StreamData);
    let now = body(&rig.call(OVERVIEW, json!({})).await)["digest"].clone();
    assert_ne!(now, digest);
    assert_eq!(body(&notice), json!({"digest":now}));
    let end = rig.cancel(watch).await;
    assert_eq!(end.header.ty, FrameType::StreamEnd);
    json!({"bind":bind,"request":request,"frames":[sample_frame(&notice), sample_frame(&end)]})
}

#[tokio::test]
async fn connections_app_samples() {
    let (overview, watch) = capture_overview_and_watch().await;
    let mut rig = Rig::new();
    seed(rig.state.store());
    seed_server_listed(rig.state.store());
    let bind = phone_bind(Some("production"));
    assert_eq!(
        rig.bind_wire(bind.clone()).await.header.ty,
        FrameType::Response
    );
    let params = json!({});
    let reply = rig.call(OVERVIEW, params.clone()).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(body(&reply), overview);
    let phone_watch = capture_phone_watch(&mut rig, &bind).await;
    let mut samples = vec![
        ("overview.json", overview),
        ("phone-watch.json", phone_watch),
        (
            "phone-overview.json",
            json!({"bind":bind,"request":{"method":OVERVIEW,"params":params},"reply":sample_frame(&reply)}),
        ),
        ("overview-two-addresses.json", capture_two_addresses().await),
        ("overview-enabled-for.json", capture_enabled_for().await),
        ("overview-github-app.json", capture_github_app().await),
        (
            "overview-github-app-ended.json",
            capture_ended_github_accounts().await,
        ),
        (
            "overview-github-app-held.json",
            capture_held_github_accounts().await,
        ),
        (
            "overview-github-purposes.json",
            capture_github_purposes().await,
        ),
        (
            "overview-problems.json",
            connection_problem::capture().await,
        ),
        ("watch.json", watch),
        ("monthly-limit.json", capture_limits().await),
        ("admission.json", capture_admission().await),
    ];
    samples.extend(tools::capture().await);
    samples.extend(tools::capture_many_tools().await);
    samples.extend(added_mcp::capture().await);
    samples.extend(sign_in_scopes::capture().await);
    samples.extend(plugin_sign_in_watch::capture().await);
    crate::test_fixtures::check_captured_samples(
        "connections-app-v1",
        "PLEXUS_REGENERATE_CONNECTIONS_APP_FIXTURES",
        samples,
    );
}

#[test]
fn manifest_delivers_the_watch_and_requests_app_stamps() {
    let manifest = manifest::build(DEFAULT_MODULE_ID);
    assert!(manifest.is_watch_operation(WATCH));
    assert!(!manifest.is_watch_operation(OVERVIEW));
    assert!(!manifest.is_watch_operation(LIMIT));
    assert!(manifest
        .capabilities
        .as_ref()
        .unwrap()
        .provides
        .iter()
        .any(|name| name == subc_protocol::peer::OPERATOR_APP_CAPABILITY));
    assert!(!manifest
        .confirm_operations
        .as_ref()
        .unwrap()
        .iter()
        .any(|name| name == LIMIT));
}
