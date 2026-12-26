use super::*;
use crate::{
    catalog_consumer::tests::{
        linear,
        signed_folder::{overrides, SignedFolder},
    },
    catalog_loader::parse_catalog_manifest,
};
use plexus_core::{
    manifest::AuthMode,
    storage::catalog_plugins::{PluginCapability, OWNER},
    test_scratch::Scratch,
    AuditRecord, CATALOG_PRINCIPAL,
};
use serde_json::Value;

mod access;
mod mcp;
mod status;

const PACKAGE: &str = "@cortexkit/plugin-linear";
const KEY: &str = "cortexkit__linear";
const ID: &str = "plugin-cortexkit__linear";

pub(crate) async fn apply_pins_for_test(
    store: &PlexusStore,
    peer: &impl CatalogPeer,
    pins: Vec<Value>,
) {
    let generation = serde_json::from_value(generation("installed", "active", 100, pins)).unwrap();
    let events = |_: &[PluginPairChange]| {};
    apply(store, peer, &generation, None, true, &events)
        .await
        .unwrap();
}

pub(crate) async fn reconcile_skills_for_test(
    state: &ModuleState,
    pins: Vec<Value>,
    read: impl Fn(&'static str, Value) -> Result<Value, Refusal> + Sync,
) {
    let active = generation("updated-skills", "active", 101, pins);
    let peer = |method: &'static str, params: Value| match method {
        INSTALL_GENERATION => Ok(json!({"active":active,"ready":[]})),
        _ => read(method, params),
    };
    Activation::default()
        .reconcile(state.store(), &peer, |_, _| {}, state)
        .await
        .unwrap();
}

fn seed_reviewed(
    store: &PlexusStore,
    signed: &Signed,
    manifest: &Value,
    unchanged: BTreeSet<&str>,
) {
    let package = signed.pin["name"].as_str().unwrap();
    let manifest = parse_catalog_manifest(&manifest.to_string()).unwrap();
    let info = PluginPackageAccess {
        capability: PluginCapability {
            tag: cortexkit_role_tool_provider::plugin_capability_tag(package, 1).unwrap(),
            title: manifest.manifest.name.clone(),
            summary: manifest.manifest.description.clone(),
            guide: "Previously reviewed guide".into(),
        },
        tool_names: crate::catalog_consumer::claims::tool_names(package, &manifest.manifest)
            .unwrap(),
        picks: None,
    };
    store
        .apply_catalog_plugins_with_access(
            "stored",
            &[ReviewedPlugin {
                package: package.into(),
                version: signed.pin["version"].as_str().unwrap().into(),
                manifest_sha256: signed.pin["manifest_sha256"].as_str().unwrap().into(),
                archive_sha256: signed.pin["archive_sha256"].as_str().unwrap().into(),
                key_provider: None,
                scopes: BTreeSet::new(),
                manifest,
            }],
            &unchanged,
            &BTreeMap::from([(package.into(), info)]),
        )
        .unwrap();
}

#[tokio::test]
async fn install_generation_consumers_decode_from_captured_replies() {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/entorhinal-catalog-install-consumers-v1/consumers.json"
    ))
    .unwrap();
    let required = ["prefrontal".to_owned(), "zeta".to_owned()];
    let required = Some(required.as_slice());
    for (case, expected_active, expected_ready) in [
        ("legacy", None, None),
        ("ready", None, required),
        ("active", required, None),
    ] {
        let vector = vectors
            .iter()
            .find(|vector| vector["case"] == case)
            .unwrap();
        let reply: Value = serde_json::from_str(vector["reply_bytes"].as_str().unwrap()).unwrap();
        let view = target_view(&|method, params| {
            assert_eq!(method, INSTALL_GENERATION);
            assert_eq!(params, json!({}));
            Ok(reply["result"].clone())
        })
        .await
        .unwrap();

        let active = view.active.as_ref().unwrap();
        assert_eq!(active.consumers.as_deref(), expected_active, "{case}");
        assert_eq!(view.ready.len(), usize::from(expected_ready.is_some()));
        let selected = view.newest().unwrap().unwrap();
        assert_eq!(
            selected.consumers.as_deref(),
            expected_ready.or(expected_active),
            "{case}"
        );
    }
}

#[tokio::test]
async fn install_generation_rejects_malformed_consumers() {
    for consumers in [
        json!(null),
        json!("plexus"),
        json!({}),
        json!(["plexus", 1]),
    ] {
        let mut active = generation("active", "active", 100, vec![]);
        let mut ready = generation("ready", "ready", 200, vec![]);
        active["consumers"] = consumers.clone();
        ready["consumers"] = consumers.clone();
        for reply in [
            json!({"active": active, "ready": []}),
            json!({"active": null, "ready": [ready]}),
        ] {
            let result = target_view(&|_, _| Ok(reply.clone())).await;
            assert!(
                matches!(result, Err(error) if error.code == "catalog_generation_invalid"),
                "accepted malformed consumers: {consumers}"
            );
        }
    }
}

#[tokio::test]
async fn served_plugin_consumer_vectors_replay_over_the_real_management_client() {
    use crate::test_fixtures::entorhinal_wire::{accept_route, recv, send, EPOCH};
    use subc_protocol::FrameType;
    use subc_transport::{
        connection_file, generate_daemon_id, generate_key, ConnectionInfo, Endpoint, SCHEMA_VERSION,
    };
    use tokio::net::TcpListener;

    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/catalog-install-target-v1/served.json"
    ))
    .unwrap();
    let scratch = Scratch::directory("catalog-install-management-route");
    let path = scratch.join("connection.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connection = ConnectionInfo {
        schema: SCHEMA_VERSION,
        wire_version: None,
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "0.41.0".into(),
    };
    connection_file::write_atomic(&path, &connection).unwrap();
    for (case, expected, empty) in [
        ("plugin-consumer", "generation:install:both", false),
        ("first-ack", "generation:install:both", false),
        ("removal-ready", "generation:install:removed", true),
        ("first-removal-ack", "generation:install:removed", true),
    ] {
        let vector = vectors
            .iter()
            .find(|vector| vector["case"] == case)
            .unwrap();
        let request: Value =
            serde_json::from_str(vector["request_bytes"].as_str().unwrap()).unwrap();
        let client = Entorhinal::new(Some(&path));
        tokio::join!(
            async {
                if request["method"] == INSTALL_GENERATION {
                    let newest = target_view(&client)
                        .await
                        .unwrap()
                        .newest()
                        .unwrap()
                        .unwrap();
                    assert_eq!(newest.generation_id, expected);
                    assert_eq!(newest.closure.is_empty(), empty);
                    if !empty {
                        assert_eq!(newest.closure[0].package.name, "@example/plugin-test");
                        assert_eq!(newest.closure[0].version, "1.0.0");
                    }
                } else {
                    ack(&client, expected).await.unwrap();
                }
            },
            async {
                const CHANNEL: u16 = 33;
                let mut socket = accept_route(&listener, &connection, CHANNEL).await;
                let sent = recv(&mut socket).await;
                assert_eq!(sent.header.ty, FrameType::Request);
                assert_eq!((sent.header.channel, sent.header.epoch), (CHANNEL, EPOCH));
                assert_eq!(
                    serde_json::from_slice::<Value>(&sent.body).unwrap(),
                    request
                );
                send(
                    &mut socket,
                    FrameType::Response,
                    CHANNEL,
                    EPOCH,
                    sent.header.corr,
                    vector["reply_bytes"].as_str().unwrap().as_bytes().to_vec(),
                )
                .await;
                socket
            }
        );
    }
}

struct Signed {
    pin: Value,
    folder: SignedFolder,
    connector: Vec<u8>,
}

impl Signed {
    fn server_listed(name: &str, url: &str) -> Self {
        let key = super::super::connector_key(name).unwrap();
        let mut connector = crate::catalog_consumer::tests::mcp_connector(&key, url);
        connector["auth"] = json!({"mode":"none"});
        Self::with_changes(name, "1.0.0", AuthMode::None, connector, |_| {})
    }

    fn new(name: &str, version: &str, mode: AuthMode) -> Self {
        let key = super::super::connector_key(name).unwrap();
        let mut template = parse_catalog_manifest(&linear(&key)).unwrap().json;
        if version.starts_with("2.") {
            template["transport"]["url"] = json!("https://new.example.test/mcp");
        }
        Self::with_changes(name, version, mode, template, |_| {})
    }

    fn with_changes(
        name: &str,
        version: &str,
        mode: AuthMode,
        connector: Value,
        edit: impl FnOnce(&mut Value),
    ) -> Self {
        let auth = match mode {
            AuthMode::None => json!({"method":"none"}),
            AuthMode::Oauth => {
                json!({"method":"oauth","oauth_profile":connector["auth"]["oauth"]["profile_id"]})
            }
            AuthMode::ApiKey => {
                json!({"method":"api_key","key_provider":"linear","header":"Authorization","prefix":"Bearer "})
            }
            _ => panic!("unsupported provider in fixture"),
        };
        let title = connector["name"].as_str().unwrap_or("Linear");
        let server =
            SignedFolder::server(&connector["transport"]["url"], auth, overrides(&connector));
        let mut folder = SignedFolder::plugin(name, version, title, Some(server), edit);
        let mut ck: Value = serde_json::from_slice(&folder.members["ck.json"]).unwrap();
        if ck["body"].get("capability").is_none() {
            folder.members.remove("ck.json");
            folder.members.remove("mcp.json");
            folder
                .members
                .remove(crate::catalog_consumer::tests::signed_folder::GUIDE_PATH);
            ck.as_object_mut().unwrap().remove("files");
            folder = SignedFolder::assemble(ck, folder.members);
        }
        Self {
            pin: folder.pin.clone(),
            folder,
            connector: serde_json::to_vec(&connector).unwrap(),
        }
    }
}

fn fixture() -> (Scratch, Arc<PlexusStore>) {
    let scratch = Scratch::database("catalog-plugin-activation");
    let descriptor =
        plexus_core::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
    (
        scratch,
        Arc::new(plexus_core::test_scratch::open_store(&descriptor).unwrap()),
    )
}

fn generation(id: &str, state: &str, at: u64, pins: Vec<Value>) -> Value {
    json!({"target":"install","generation_id":id,"created_at_ms":at,"state":state,"closure":pins})
}

#[tokio::test]
async fn lower_install_generation_cannot_undo_activation() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let mut activation = Activation::default();
    ready(&mut activation, &store, "installed", Some(&signed), || {})
        .await
        .unwrap();
    let installed = store.catalog_plugin_installs().unwrap();
    let events = |_: &[PluginPairChange]| {};
    let current = |method, _: Value| {
        assert_eq!(method, INSTALL_GENERATION);
        Ok(json!({"generation":8, "ready":[],
            "active":generation("installed", "active", 100, vec![signed.pin.clone()])}))
    };
    activation
        .reconcile(&store, &current, |_, _| {}, &events)
        .await
        .unwrap();

    let empty = |number| {
        move |method, _: Value| {
            assert_eq!(method, INSTALL_GENERATION);
            Ok(json!({"generation":number, "ready":[],
                "active":generation("empty", "active", 90, vec![])}))
        }
    };
    let mut notified = false;
    activation
        .reconcile(&store, &empty(7), |_, _| notified = true, &events)
        .await
        .unwrap();
    assert_eq!(store.catalog_plugin_installs().unwrap(), installed);
    assert!(!notified);

    activation
        .reconcile(&store, &empty(9), |_, _| {}, &events)
        .await
        .unwrap();
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
}

async fn ready(
    activation: &mut Activation,
    store: &PlexusStore,
    id: &str,
    signed: Option<&Signed>,
    on_ack: impl Fn() + Sync,
) -> Result<(), Refusal> {
    let generation = generation(
        id,
        "ready",
        100,
        signed.iter().map(|signed| signed.pin.clone()).collect(),
    );
    let peer = |method, params: Value| match method {
        INSTALL_GENERATION => {
            assert_eq!(params, json!({}));
            Ok(json!({"active":null,"ready":[generation]}))
        }
        ACK_ACTIVATION => {
            assert_eq!(params, json!({"target":"install","generation":id}));
            on_ack();
            Ok(json!({"generation":generation}))
        }
        "catalog.read_blob" | "catalog.read_member" => signed
            .expect("no reads for an empty generation")
            .folder
            .read(method, &params),
        method => panic!("unexpected method: {method}"),
    };
    activation
        .reconcile(store, &peer, |_, _| {}, &|_: &[PluginPairChange]| {})
        .await
}

async fn active_empty(
    activation: &mut Activation,
    store: &PlexusStore,
    id: &str,
) -> Result<(), Refusal> {
    let peer = |method, _: Value| match method {
        INSTALL_GENERATION => {
            Ok(json!({"active":generation(id, "active", 100, vec![]),"ready":[]}))
        }
        "catalog.read_blob" => Err(Refusal::new(
            "catalog_read_failed",
            "test peer has no matching blob",
        )),
        method => panic!("unexpected method: {method}"),
    };
    activation
        .reconcile(store, &peer, |_, _| {}, &|_: &[PluginPairChange]| {})
        .await
}

#[tokio::test]
async fn ack_observes_committed_install_and_same_ready_generation_is_a_noop() {
    let (scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let mut activation = Activation::default();
    ready(&mut activation, &store, "g1", Some(&signed), || {
        // A separate store connection must see the rows before the ack is sent.
        let reader = rusqlite::Connection::open_with_flags(
            scratch.as_ref(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let status: String = reader
            .query_row(
                "SELECT c.status FROM catalog_plugin_installs i JOIN connections c
               ON c.principal=?1 AND c.connection_id=i.connection_id AND c.app_key=i.key
             WHERE i.package=?2 AND i.generation_id='g1'",
                (OWNER, PACKAGE),
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "auth_required");
        let rows = store.catalog_plugin_installs().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(
            (
                &*row.package,
                &*row.version,
                &*row.key,
                &*row.connection_id,
                &*row.generation_id
            ),
            (PACKAGE, "1.0.0", KEY, ID, "g1")
        );
        assert_eq!(row.manifest_sha256, signed.pin["manifest_sha256"]);
        assert_eq!(row.archive_sha256, signed.pin["archive_sha256"]);
        assert!(store.list_all_grants(OWNER).unwrap().is_empty());
    })
    .await
    .unwrap();
    let installed = store.catalog_plugin_installs().unwrap();
    let connection = store.connection(OWNER, ID).unwrap().unwrap();
    let no_read = |method, _: Value| {
        assert_eq!(
            method, INSTALL_GENERATION,
            "already applied and acknowledged"
        );
        Ok(
            json!({"active":null,"ready":[generation("g1", "ready", 100, vec![signed.pin.clone()])]}),
        )
    };
    activation
        .reconcile(
            &store,
            &no_read,
            |ids, refresh| {
                assert!(ids.is_empty());
                assert!(!refresh);
            },
            &|_: &[PluginPairChange]| {},
        )
        .await
        .unwrap();
    assert_eq!(store.catalog_plugin_installs().unwrap(), installed);
    assert_eq!(
        store.connection(OWNER, ID).unwrap().unwrap().generation,
        connection.generation
    );
}

#[tokio::test]
async fn version_bump_reingests_the_server_at_the_same_connection_id() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let v2 = Signed::new(PACKAGE, "2.0.0", AuthMode::Oauth);
    ready(&mut activation, &store, "g1", Some(&v1), || {})
        .await
        .unwrap();
    assert_eq!(
        store.cached_manifest(KEY).unwrap().transport.url,
        "https://mcp.linear.app/mcp"
    );
    ready(&mut activation, &store, "g2", Some(&v2), || {})
        .await
        .unwrap();
    let row = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(
        (&*row.version, &*row.connection_id, &*row.generation_id),
        ("2.0.0", ID, "g2")
    );
    assert_eq!(
        store.cached_manifest(KEY).unwrap().transport.url,
        "https://new.example.test/mcp"
    );
    // The package does not declare any schemas to seed before discovery.
    assert!(store
        .catalog_action(OWNER, ID, "search_issues")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn empty_active_generation_deletes_connection_and_preserves_audit() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    ready(&mut activation, &store, "install", Some(&signed), || {})
        .await
        .unwrap();
    assert_eq!(
        store.connection(OWNER, ID).unwrap().unwrap().status,
        "active"
    );
    store
        .append_audit(&AuditRecord::ceremony(
            OWNER,
            Some(KEY),
            Some(ID),
            "before_removal",
            "read",
            None,
        ))
        .unwrap();
    active_empty(&mut activation, &store, "remove")
        .await
        .unwrap();
    assert!(store.connection(OWNER, ID).unwrap().is_none());
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    assert!(store.manifest_is_retired(KEY).unwrap());
    let audit = store.list_audit(OWNER).unwrap();
    assert!(audit
        .iter()
        .any(|row| row.action.as_deref() == Some("before_removal")));
    assert!(audit
        .iter()
        .any(|row| row.action.as_deref() == Some("delete_connection")));
}

#[tokio::test]
async fn activation_never_acknowledges_bytes_that_fail_verification() {
    let (_scratch, store) = fixture();
    let mut signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    signed.folder.members.get_mut("mcp.json").unwrap()[0] ^= 1;
    let error = ready(
        &mut Activation::default(),
        &store,
        "bad",
        Some(&signed),
        || panic!("unverified generation acknowledged"),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "sha_mismatch");
    assert!(error.detail.contains(PACKAGE));
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    assert!(store.connection(OWNER, ID).unwrap().is_none());
}

#[tokio::test]
async fn activation_cannot_overwrite_a_boot_manifest() {
    let (_scratch, store) = fixture();
    let boot = parse_catalog_manifest(&linear(KEY)).unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &boot).unwrap();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let error = ready(
        &mut Activation::default(),
        &store,
        "collision",
        Some(&signed),
        || panic!("colliding generation acknowledged"),
    )
    .await
    .unwrap_err();
    assert!(error.detail.contains("already in use"));
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
    assert_eq!(store.cached_manifest(KEY).unwrap().as_ref(), &boot.manifest);
}

#[tokio::test]
async fn boot_neither_overwrites_nor_retires_plugin_owned_manifests() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    ready(
        &mut Activation::default(),
        &store,
        "install",
        Some(&signed),
        || {},
    )
    .await
    .unwrap();
    let boot = parse_catalog_manifest(&linear(KEY)).unwrap();
    assert!(store.upsert_manifest(CATALOG_PRINCIPAL, &boot).is_err());
    assert!(store
        .retire_absent_manifests(CATALOG_PRINCIPAL, &["another-boot-key".into()])
        .unwrap()
        .is_empty());
    assert!(!store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.cached_manifest(KEY).unwrap().auth.mode,
        AuthMode::None
    );
}

#[tokio::test]
async fn only_the_same_package_reclaims_a_retired_plugin_manifest() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let original = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    ready(&mut activation, &store, "install", Some(&original), || {})
        .await
        .unwrap();
    active_empty(&mut activation, &store, "remove")
        .await
        .unwrap();
    assert!(store.manifest_is_retired(KEY).unwrap());
    ready(&mut activation, &store, "reinstall", Some(&original), || {})
        .await
        .unwrap();
    assert!(!store.manifest_is_retired(KEY).unwrap());
    assert_eq!(
        store.catalog_plugin_installs().unwrap()[0].generation_id,
        "reinstall"
    );
    assert!(store.connection(OWNER, ID).unwrap().is_some());
}

#[tokio::test]
async fn activation_cannot_overwrite_another_plugins_live_or_retired_key() {
    let (_scratch, store) = fixture();
    // Plant an occupied key to exercise the store backstop even though the
    // current canonical package-name grammar gives different plugins different keys.
    store
        .apply_catalog_plugins(
            "prior",
            &[ReviewedPlugin {
                package: "@other/plugin-linear".into(),
                version: "1.0.0".into(),
                manifest_sha256: "01".repeat(32),
                archive_sha256: "02".repeat(32),
                key_provider: None,
                scopes: Default::default(),
                manifest: parse_catalog_manifest(&linear(KEY)).unwrap(),
            }],
            &BTreeSet::new(),
        )
        .unwrap();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::None);
    let mut activation = Activation::default();
    let error = ready(
        &mut activation,
        &store,
        "collision-live",
        Some(&signed),
        || panic!("other plugin took a live key"),
    )
    .await
    .unwrap_err();
    assert!(error.detail.contains("already in use"));
    active_empty(&mut activation, &store, "remove")
        .await
        .unwrap();
    assert!(store.manifest_is_retired(KEY).unwrap());
    let error = ready(
        &mut activation,
        &store,
        "collision-retired",
        Some(&signed),
        || panic!("other plugin took a retired key"),
    )
    .await
    .unwrap_err();
    assert!(error.detail.contains("already in use"));
}

struct Vault(Value);

impl plexus_core::credentials::CkcredRoutePeer for Vault {
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        Ok(self.0.clone())
    }
}

fn vault(rows: Vec<Value>) -> Vault {
    Vault(json!({"result":{"credentials":rows,"grant_tuples":[
        {"operation":"list","selector_kind":"category","selector":"connector"},
        {"operation":"read","selector_kind":"category","selector":"connector"}
    ]}}))
}

fn row(kind: &str, id: &str, provider: &str, state: &str) -> Value {
    json!({"id":id,"provider":provider,"type":kind,"state":state,"categories":["connector"],
        "incarnation":"00000000000000000000000000000001","record_version":1})
}

fn oauth(id: &str, state: &str) -> Value {
    row("oauth", id, "linear", state)
}

async fn credential_fixture(mode: AuthMode) -> (Scratch, ModuleState) {
    credential_fixture_for(&Signed::new(PACKAGE, "1.0.0", mode)).await
}

async fn credential_fixture_for(signed: &Signed) -> (Scratch, ModuleState) {
    let (scratch, store) = fixture();
    ready(
        &mut Activation::default(),
        &store,
        "install",
        Some(signed),
        || {},
    )
    .await
    .unwrap();
    let mut runtime = crate::runtime_for_test(store);
    runtime.offline_added_discovery = true;
    runtime.without_a_role();
    assert!(!runtime.watch_github.held());
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    };
    (scratch, state)
}

fn assert_binding(state: &ModuleState, status: &str, live: Option<&str>, recorded: Option<&str>) {
    let store = state.store();
    assert_eq!(store.connection(OWNER, ID).unwrap().unwrap().status, status);
    assert_eq!(
        store
            .connection_credential_reference(OWNER, ID)
            .unwrap()
            .as_deref(),
        live
    );
    assert_eq!(
        store.catalog_plugin_installs().unwrap()[0]
            .credential_id
            .as_deref(),
        recorded
    );
}

#[tokio::test]
async fn catalog_activation_cannot_claim_local_scope() {
    let (_scratch, store) = fixture();
    let signed = Signed::new("@local/plugin-team-docs", "1.0.0", AuthMode::None);
    let refusal = ready(
        &mut Activation::default(),
        &store,
        "local-scope",
        Some(&signed),
        || panic!("a local package must never be acknowledged"),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal.code, "reserved_scope");
    assert!(store.catalog_plugin_installs().unwrap().is_empty());
}

#[tokio::test]
async fn added_oauth_requires_an_exact_resource_and_recovers_only_the_same_account() {
    use plexus_core::storage::catalog_plugins::{
        AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
    };
    const EXACT: &str = "https://Docs.Example.test:443/MCP?team=dev";
    const ID: &str = "oauth:mcp:team-docs";
    let (_scratch, store) = fixture();
    let manifest = AddedMcpManifest::new("Team docs", EXACT, McpAuth::Oauth).unwrap();
    let AddMcpOutcome::Added(applied) = store
        .add_mcp(
            manifest,
            None,
            InstallPicks {
                review_id: "added-test".into(),
                agent_ids: Default::default(),
            },
            |name| cortexkit_role_tool_provider::plugin_capability_tag(name, 1),
        )
        .unwrap()
    else {
        panic!("expected a new server")
    };
    let connection = &applied.changed_connections[0];
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.offline_added_discovery = true;
    runtime.without_a_role();
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    };
    let status = |status, id| {
        assert_eq!(
            store.connection(OWNER, connection).unwrap().unwrap().status,
            status
        );
        assert_eq!(
            store
                .connection_credential_reference(OWNER, connection)
                .unwrap()
                .as_deref(),
            id
        );
    };
    let mcp = |id, resource| {
        let mut row = row("oauth", id, "mcp", "active");
        row["resource"] = json!(resource);
        row
    };
    let mut reconcile = vault::Reconcile::default();
    status("auth_required", None);
    assert!(state.runtime.probe_waits.asked_for_test().is_empty());
    for (record, expected, binding) in [
        (
            mcp(ID, "https://docs.example.test/MCP?team=dev"),
            "auth_required",
            None,
        ),
        (mcp(ID, EXACT), "active", Some(ID)),
        (mcp("oauth:mcp:other-account", EXACT), "auth_required", None),
        (mcp(ID, EXACT), "active", Some(ID)),
    ] {
        reconcile
            .reconcile(&state, Some(&vault(vec![record])))
            .unwrap();
        status(expected, binding);
        // The probe task reads the tools. This loop must not wait for the
        // server, because it also installs and removes plugins.
        assert_eq!(
            state.runtime.probe_waits.asked_for_test().len(),
            usize::from(binding.is_some())
        );
    }
}

#[tokio::test]
async fn oauth_default_binding_survives_reauth_disappearance_and_reconciler_restart() {
    let (_scratch, state) = credential_fixture(AuthMode::Oauth).await;
    let mut reconcile = vault::Reconcile::default();
    let default = "oauth:linear";
    let extra = "oauth:linear:work";
    assert_binding(&state, "auth_required", None, None);
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                oauth(extra, "active"),
                oauth(default, "active"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "active", Some(default), Some(default));
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                oauth(default, "needs_reauth"),
                oauth(extra, "active"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "auth_required", None, Some(default));

    let mut reconcile = vault::Reconcile::default();
    reconcile
        .reconcile(&state, Some(&vault(vec![oauth(extra, "active")])))
        .unwrap();
    assert_binding(&state, "auth_required", None, Some(default));
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                oauth(default, "active"),
                oauth(extra, "active"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "active", Some(default), Some(default));

    reconcile.reconcile(&state, Some(&vault(vec![]))).unwrap();
    assert_binding(&state, "auth_required", None, Some(default));
    let mut activation = Activation::default();
    active_empty(&mut activation, state.store(), "remove")
        .await
        .unwrap();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    ready(
        &mut activation,
        state.store(),
        "reinstall",
        Some(&signed),
        || {},
    )
    .await
    .unwrap();
    reconcile
        .reconcile(&state, Some(&vault(vec![oauth(extra, "active")])))
        .unwrap();
    assert_binding(&state, "active", Some(extra), Some(extra));
}

#[tokio::test]
async fn first_oauth_binding_never_guesses_between_labels_or_switches_to_later_default() {
    let (_scratch, state) = credential_fixture(AuthMode::Oauth).await;
    let mut reconcile = vault::Reconcile::default();
    let work = "oauth:linear:work";
    let home = "oauth:linear:home";
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![oauth(work, "active"), oauth(home, "active")])),
        )
        .unwrap();
    assert_binding(&state, "auth_required", None, None);
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                oauth(work, "active"),
                oauth(home, "needs_reauth"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "active", Some(work), Some(work));
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                oauth("oauth:linear", "active"),
                oauth(work, "active"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "active", Some(work), Some(work));
}

#[tokio::test]
async fn api_key_uses_only_the_signed_provider_and_prefers_its_unlabelled_id() {
    let (_scratch, state) = credential_fixture(AuthMode::ApiKey).await;
    let mut reconcile = vault::Reconcile::default();
    let unrelated = row("apikey", "apikey:other", "other", "active");
    reconcile
        .reconcile(&state, Some(&vault(vec![unrelated.clone()])))
        .unwrap();
    assert_binding(&state, "auth_required", None, None);
    let default = "apikey:linear";
    let extra = "apikey:linear:work";
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![
                unrelated,
                row("apikey", extra, "linear", "active"),
                row("apikey", default, "linear", "active"),
            ])),
        )
        .unwrap();
    assert_binding(&state, "active", Some(default), Some(default));
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![row("apikey", extra, "linear", "active")])),
        )
        .unwrap();
    assert_binding(&state, "auth_required", None, Some(default));
}

#[tokio::test]
async fn api_key_never_binds_personal_server_keys_to_plugins() {
    // Personal server keys live in the connector group Service Connections can
    // read, but each one names a single added server or local environment
    // value. A plugin connection must never bind one, even when it is the
    // only listed row for the signed provider.
    let (_scratch, state) = credential_fixture(AuthMode::ApiKey).await;
    let mut reconcile = vault::Reconcile::default();
    for id in [
        "apikey:mcp-remote:example.com-0123abcd",
        "apikey:mcp-env-foo:API_KEY",
    ] {
        reconcile
            .reconcile(
                &state,
                Some(&vault(vec![row("apikey", id, "linear", "active")])),
            )
            .unwrap();
        assert_binding(&state, "auth_required", None, None);
    }
    // The innocent default still binds, so the test would fail if the rows
    // above had bound anything.
    reconcile
        .reconcile(
            &state,
            Some(&vault(vec![row(
                "apikey",
                "apikey:linear",
                "linear",
                "active",
            )])),
        )
        .unwrap();
    assert_binding(
        &state,
        "active",
        Some("apikey:linear"),
        Some("apikey:linear"),
    );
}

/// The vault marks a record it can't decrypt as damaged, and a later version of
/// the vault may have more states. The plugins can't use such a record now, but
/// it says nothing about the others in the list.
#[tokio::test]
async fn an_unusable_record_doesnt_stop_the_binding_of_the_others() {
    let id = "oauth:linear";
    let others = || {
        vec![
            oauth("oauth:linear:broken", "corrupt"),
            row("apikey", "apikey:other", "other", "paused_by_a_later_vault"),
        ]
    };
    let (_scratch, state) = credential_fixture(AuthMode::Oauth).await;
    let mut reconcile = vault::Reconcile::default();
    let mut rows = others();
    rows.push(oauth(id, "active"));
    reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
    assert_binding(&state, "active", Some(id), Some(id));

    // The bound record itself is damaged: signed out, but remembered.
    let mut rows = others();
    rows.push(oauth(id, "corrupt"));
    rows.push(oauth("oauth:linear:work", "active"));
    reconcile.reconcile(&state, Some(&vault(rows))).unwrap();
    assert_binding(&state, "auth_required", None, Some(id));

    // Without a state the list is incomplete, and nothing changes.
    let complete = vault(vec![oauth(id, "active")]);
    reconcile.reconcile(&state, Some(&complete)).unwrap();
    for missing in [Value::Null, json!(1)] {
        let mut row = oauth(id, "active");
        row["state"] = missing;
        let error = reconcile
            .reconcile(&state, Some(&vault(vec![row])))
            .unwrap_err();
        assert!(error.contains("incomplete"), "{error}");
        assert_binding(&state, "active", Some(id), Some(id));
    }
}

#[tokio::test]
async fn connector_list_without_category_read_authority_never_binds() {
    let (_scratch, state) = credential_fixture(AuthMode::Oauth).await;
    let id = "oauth:linear";
    let complete = vault(vec![oauth(id, "active")]);
    let mut snapshot = Vault(complete.0.clone());
    snapshot.0["result"]["grant_tuples"]
        .as_array_mut()
        .unwrap()
        .pop();
    let mut reconcile = vault::Reconcile::default();
    let error = reconcile.reconcile(&state, Some(&snapshot)).unwrap_err();
    assert!(error.contains("connector category grant"));
    assert_binding(&state, "auth_required", None, None);
    reconcile.reconcile(&state, Some(&complete)).unwrap();
    assert_binding(&state, "active", Some(id), Some(id));
    assert!(reconcile.reconcile(&state, Some(&snapshot)).is_err());
    assert_binding(&state, "auth_required", None, Some(id));
}

/// Answers each list from `answers`, then keeps giving the last one.
struct ChangingVault {
    answers: std::sync::Mutex<Vec<Value>>,
}

impl ChangingVault {
    fn new(answers: Vec<Value>) -> Arc<Self> {
        Arc::new(Self {
            answers: std::sync::Mutex::new(answers),
        })
    }

    fn set(&self, answer: Value) {
        *self.answers.lock().unwrap() = vec![answer];
    }
}

impl plexus_core::credentials::CkcredRoutePeer for ChangingVault {
    fn call(&self, _: &str, _: Value) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        let mut answers = self.answers.lock().unwrap();
        Ok(if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0].clone()
        })
    }
}

fn without_permission() -> Value {
    json!({"result":{"credentials":[],"grants":0,"grant_tuples":[],"view":"view"}})
}

fn refused() -> Value {
    json!({"result":{"error":{"class":"permanent","code":"not_found"}}})
}

#[tokio::test(start_paused = true)]
async fn a_missing_connector_permission_is_believed_only_half_a_minute_after_the_start() {
    let id = "oauth:linear";
    let granted = vault(vec![oauth(id, "active")]).0;
    let (_scratch, mut state) = credential_fixture(AuthMode::Oauth).await;
    let peer = ChangingVault::new(vec![granted.clone()]);
    state.runtime.vault_peer = Some(peer.clone());
    vault::Reconcile::default().apply(&state);
    assert_binding(&state, "active", Some(id), Some(id));

    let start = tokio::time::Instant::now();
    let after = |seconds| start + Duration::from_secs(seconds);
    let mut reconcile = vault::Reconcile::starting_at(start);
    peer.set(without_permission());
    for (now, next) in [(0, 1), (1, 3), (3, 7), (7, 15), (15, 31), (30, 31)] {
        tokio::time::advance(after(now) - tokio::time::Instant::now()).await;
        reconcile.apply(&state);
        assert_eq!(reconcile.next_check(), Some(after(next)), "after {now} s");
        assert_binding(&state, "active", Some(id), Some(id));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    reconcile.apply(&state);
    assert_binding(&state, "auth_required", None, Some(id));
    // Believed, and still asked again. The short waits were those of the start.
    assert_eq!(reconcile.next_check(), Some(after(31 + 60)));

    // The permission shows up at one of the checks.
    peer.set(granted.clone());
    vault::Reconcile::default().apply(&state);
    let start = tokio::time::Instant::now();
    let after = |seconds| start + Duration::from_secs(seconds);
    let mut reconcile = vault::Reconcile::starting_at(start);
    peer.set(refused());
    reconcile.apply(&state);
    assert_eq!(reconcile.next_check(), Some(after(1)));
    peer.set(granted);
    tokio::time::advance(Duration::from_secs(1)).await;
    reconcile.apply(&state);
    assert_eq!(reconcile.next_check(), Some(after(1 + 3_600)));
    assert_binding(&state, "active", Some(id), Some(id));
}

/// No vault notice, no install notice and no reachable Entorhinal: the
/// background task asks again by itself.
#[tokio::test(start_paused = true)]
async fn plugins_find_their_sign_in_after_a_refused_first_list() {
    let id = "oauth:linear";
    let (scratch, mut state) = credential_fixture(AuthMode::Oauth).await;
    state.runtime.vault_peer = Some(ChangingVault::new(vec![
        refused(),
        without_permission(),
        vault(vec![oauth(id, "active")]).0,
    ]));
    state.runtime.catalog_consumer_connection_file = Some(scratch.join("no-connection-file"));
    let state = Arc::new(state);
    let started = tokio::time::Instant::now();
    let (_running, stop) = mpsc::channel(1);
    let task = spawn(Arc::clone(&state), stop);
    while state
        .store()
        .connection_credential_reference(OWNER, ID)
        .unwrap()
        .is_none()
    {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "never asked again"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_binding(&state, "active", Some(id), Some(id));
    task.abort();
}

fn module_without_plugins() -> (Scratch, ModuleState) {
    let (scratch, store) = fixture();
    let mut runtime = crate::runtime_for_test(store);
    runtime.offline_added_discovery = true;
    runtime.without_a_role();
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::default()),
        runtime,
    };
    (scratch, state)
}

/// Nothing tells the module about an install while the bus is away.
#[tokio::test(start_paused = true)]
async fn a_first_plugin_is_set_up_within_a_minute_without_the_bus() {
    let id = "oauth:linear";
    let (_scratch, mut state) = module_without_plugins();
    state.runtime.vault_peer = Some(ChangingVault::new(vec![vault(vec![oauth(id, "active")]).0]));
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let first = generation("first", "ready", 100, vec![signed.pin.clone()]);
    let started = tokio::time::Instant::now();
    let acks = std::sync::atomic::AtomicUsize::new(0);
    let peer = |method: &'static str, params: Value| match method {
        INSTALL_GENERATION if started.elapsed() < Duration::from_secs(1) => {
            Ok(json!({"active":null,"ready":[]}))
        }
        INSTALL_GENERATION => Ok(json!({"active":null,"ready":[first]})),
        ACK_ACTIVATION => {
            acks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({"generation":first}))
        }
        "catalog.read_blob" | "catalog.read_member" => signed.folder.read(method, &params),
        method => panic!("unexpected method: {method}"),
    };
    let (_running, stop) = mpsc::channel(1);
    let minute = Duration::from_secs(61);
    let ended = tokio::time::timeout(minute, run(&state, stop, || &peer)).await;
    assert!(ended.is_err(), "the task goes on");
    assert_eq!(acks.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_binding(&state, "active", Some(id), Some(id));
    assert_eq!(state.runtime.probe_waits.asked_for_test(), [ID]);
}

/// A bus that is there sends a notice for each install, but only one. A step
/// that fails after it has to be repeated without another.
#[tokio::test(start_paused = true)]
async fn a_failed_step_is_repeated_until_it_works_and_then_the_notices_suffice() {
    let (_scratch, state) = module_without_plugins();
    let started = tokio::time::Instant::now();
    let away = std::sync::atomic::AtomicBool::new(true);
    let reads = std::sync::Mutex::new(Vec::new());
    let peer = |method: &'static str, _: Value| {
        assert_eq!(method, INSTALL_GENERATION);
        reads.lock().unwrap().push(started.elapsed().as_secs());
        if away.load(std::sync::atomic::Ordering::SeqCst) {
            Err(Refusal::new("catalog_read_failed", "restarting"))
        } else {
            Ok(json!({"active":null,"ready":[]}))
        }
    };
    let watch = state.runtime.catalog_plugin_wakes.install_watches.open();
    let (_running, stop) = mpsc::channel(1);
    let task = run(&state, stop, || &peer);
    tokio::pin!(task);
    let mut read_until = async |seconds| {
        let end = started + Duration::from_secs(seconds);
        assert!(tokio::time::timeout_at(end, &mut task).await.is_err());
        std::mem::take(&mut *reads.lock().unwrap())
    };
    assert_eq!(read_until(200).await, [0, 5, 20, 50, 110, 170]);
    away.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(read_until(3_800).await, [230]);
    assert_eq!(read_until(3_831).await, [3_830]);

    // Without the bus the same task asks every minute.
    drop(watch);
    assert_eq!(read_until(3_960).await, [3_890, 3_950]);
}

/// Gives the present answer and notes when it was asked.
struct TimedVault {
    started: tokio::time::Instant,
    answer: std::sync::Mutex<Value>,
    reads: std::sync::Mutex<Vec<u64>>,
}

impl plexus_core::credentials::CkcredRoutePeer for TimedVault {
    fn call(&self, _: &str, _: Value) -> Result<Value, plexus_core::credentials::CkcredRouteError> {
        let now = self.started.elapsed().as_secs();
        self.reads.lock().unwrap().push(now);
        Ok(self.answer.lock().unwrap().clone())
    }
}

/// A vault that is locked for a moment sends no notice when it's back, so a
/// plugin whose sign-in couldn't be found then has to be looked at again. That
/// says nothing about what is installed, and the hour until the next look
/// counts from the last one that worked.
#[tokio::test(start_paused = true)]
async fn a_sign_in_that_could_not_be_found_is_looked_for_again_without_a_notice() {
    let id = "oauth:linear";
    let (_scratch, mut state) = credential_fixture(AuthMode::Oauth).await;
    let started = tokio::time::Instant::now();
    let signed_out = vault(vec![]).0;
    let vault_peer = Arc::new(TimedVault {
        started,
        answer: std::sync::Mutex::new(signed_out),
        reads: std::sync::Mutex::default(),
    });
    state.runtime.vault_peer = Some(vault_peer.clone());
    let installs = std::sync::Mutex::new(Vec::new());
    let peer = |method: &'static str, _: Value| {
        assert_eq!(method, INSTALL_GENERATION);
        installs.lock().unwrap().push(started.elapsed().as_secs());
        Ok(json!({"active":null,"ready":[]}))
    };
    let _watch = state.runtime.catalog_plugin_wakes.install_watches.open();
    let (_running, stop) = mpsc::channel(1);
    let task = run(&state, stop, || &peer);
    tokio::pin!(task);
    // The seconds of the looks at the vault and at the installs since then.
    let mut until = async |seconds| {
        let end = started + Duration::from_secs(seconds);
        assert!(tokio::time::timeout_at(end, &mut task).await.is_err());
        (
            std::mem::take(&mut *vault_peer.reads.lock().unwrap()),
            std::mem::take(&mut *installs.lock().unwrap()),
        )
    };
    let none: Vec<u64> = Vec::new();
    assert_eq!(until(100).await, (vec![0], vec![0]));

    *vault_peer.answer.lock().unwrap() = refused();
    state.runtime.catalog_plugin_wakes.vault.notify_one();
    assert_eq!(until(200).await, (vec![100, 105, 120, 150], none.clone()));
    assert_binding(&state, "auth_required", None, None);

    *vault_peer.answer.lock().unwrap() = vault(vec![oauth(id, "active")]).0;
    assert_eq!(until(3_500).await, (vec![210], none.clone()));
    assert_binding(&state, "active", Some(id), Some(id));

    assert_eq!(until(3_700).await, (none.clone(), vec![3_600]));
    assert_eq!(until(3_900).await, (vec![3_810], none));
}

struct AckRefusalPeer<'a> {
    signed: &'a Signed,
    generation: Value,
    ack_code: Option<&'a str>,
    reads: std::sync::atomic::AtomicUsize,
    acks: std::sync::Mutex<Vec<String>>,
}

impl<'a> AckRefusalPeer<'a> {
    fn serving(signed: &'a Signed, id: &str, ack_code: Option<&'a str>) -> Self {
        Self {
            signed,
            generation: generation(id, "ready", 100, vec![signed.pin.clone()]),
            ack_code,
            reads: std::sync::atomic::AtomicUsize::new(0),
            acks: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl CatalogPeer for AckRefusalPeer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        match method {
            INSTALL_GENERATION => {
                self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(json!({"active":null,"ready":[self.generation]}))
            }
            ACK_ACTIVATION => {
                let id = params["generation"].as_str().unwrap().to_owned();
                assert_eq!(params, json!({"target":"install","generation":id.as_str()}));
                self.acks.lock().unwrap().push(id.clone());
                if let Some(code) = self.ack_code {
                    // Exercise the same wire mapping the real Entorhinal peer
                    // applies, so the preserved refusal code reaches reconcile.
                    return crate::catalog_consumer::blobs::catalog_reply(
                        method,
                        Ok(
                            serde_json::to_vec(&json!({"error":{"code":code,"message":"refused"}}))
                                .unwrap(),
                        ),
                    );
                }
                Ok(json!({"generation":self.generation}))
            }
            "catalog.read_blob" | "catalog.read_member" => self.signed.folder.read(method, &params),
            method => panic!("unexpected method: {method}"),
        }
    }
}

#[tokio::test]
async fn ack_caller_forbidden_settles_without_retry() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let mut activation = Activation::default();
    let peer = AckRefusalPeer::serving(&signed, "forbidden", Some("caller_forbidden"));
    let events = |_: &[PluginPairChange]| {};
    // A caller_forbidden ack is final for that id, so reconcile succeeds:
    // the spawn loop only warns on Err, and Ok means no deferral.
    activation
        .reconcile(&store, &peer, |_, _| {}, &events)
        .await
        .unwrap();
    assert_eq!(activation.acked.as_deref(), Some("forbidden"));
    assert_eq!(peer.acks.lock().unwrap().as_slice(), ["forbidden"]);
    // The install itself is still applied locally.
    assert_eq!(
        store.catalog_plugin_installs().unwrap()[0].generation_id,
        "forbidden"
    );
    // Reconciling the same generation never acks it again.
    activation
        .reconcile(&store, &peer, |_, _| {}, &events)
        .await
        .unwrap();
    assert_eq!(peer.acks.lock().unwrap().len(), 1);
    assert_eq!(activation.acked.as_deref(), Some("forbidden"));
}

#[tokio::test]
async fn ack_after_caller_forbidden_processes_later_generation() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let mut activation = Activation::default();
    let events = |_: &[PluginPairChange]| {};
    let first = AckRefusalPeer::serving(&signed, "first", Some("caller_forbidden"));
    activation
        .reconcile(&store, &first, |_, _| {}, &events)
        .await
        .unwrap();
    assert_eq!(activation.acked.as_deref(), Some("first"));
    let second = AckRefusalPeer::serving(&signed, "second", None);
    activation
        .reconcile(&store, &second, |_, _| {}, &events)
        .await
        .unwrap();
    assert_eq!(second.acks.lock().unwrap().as_slice(), ["second"]);
    assert_eq!(activation.acked.as_deref(), Some("second"));
    // Identical pins need no local change, but the later id is still acked.
    assert_eq!(store.catalog_plugin_installs().unwrap().len(), 1);
}

#[tokio::test]
async fn ack_plan_stale_rereads_install_set_in_the_same_pass() {
    let (_scratch, store) = fixture();
    let signed = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let stale = generation("stale", "ready", 100, vec![signed.pin.clone()]);
    let fresh = generation("fresh", "ready", 200, vec![signed.pin.clone()]);
    let views = [stale, fresh];
    let peer = StalePeer {
        signed: &signed,
        views: &views,
        reads: std::sync::atomic::AtomicUsize::new(0),
        acks: std::sync::Mutex::new(Vec::new()),
    };
    let mut activation = Activation::default();
    let events = |_: &[PluginPairChange]| {};
    activation
        .reconcile(&store, &peer, |_, _| {}, &events)
        .await
        .unwrap();
    // One reconcile pass re-read the install set after the stale ack.
    assert_eq!(peer.reads.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(peer.acks.lock().unwrap().as_slice(), ["stale", "fresh"]);
    assert_eq!(activation.acked.as_deref(), Some("fresh"));
    // Identical pins need no local change; the fresh id is still acked.
    assert_eq!(store.catalog_plugin_installs().unwrap().len(), 1);
}

struct StalePeer<'a> {
    signed: &'a Signed,
    views: &'a [Value],
    reads: std::sync::atomic::AtomicUsize,
    acks: std::sync::Mutex<Vec<String>>,
}

impl CatalogPeer for StalePeer<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        match method {
            INSTALL_GENERATION => {
                let index = self
                    .reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .min(self.views.len() - 1);
                Ok(json!({"active":null,"ready":[self.views[index]]}))
            }
            ACK_ACTIVATION => {
                let id = params["generation"].as_str().unwrap().to_owned();
                self.acks.lock().unwrap().push(id.clone());
                if id == "stale" {
                    return crate::catalog_consumer::blobs::catalog_reply(
                        method,
                        Ok(serde_json::to_vec(
                            &json!({"error":{"code":"plan_stale","message":"stale"}}),
                        )
                        .unwrap()),
                    );
                }
                let view = self
                    .views
                    .iter()
                    .find(|view| view["generation_id"] == id)
                    .unwrap();
                Ok(json!({"generation":view}))
            }
            "catalog.read_blob" | "catalog.read_member" => self.signed.folder.read(method, &params),
            method => panic!("unexpected method: {method}"),
        }
    }
}
