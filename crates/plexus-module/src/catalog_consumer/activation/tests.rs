use super::*;
use crate::catalog_consumer::{
    parse_catalog_manifest,
    tests::{chunk, linear, signed_manifest, GUIDE},
};
use plexus_core::{
    jcs::sha256_hex, manifest::AuthMode, storage::catalog_plugins::OWNER, test_scratch::Scratch,
    AuditRecord, CATALOG_PRINCIPAL,
};
use serde_json::Value;

mod access;
mod mcp;
mod status;

const PACKAGE: &str = "@cortexkit/plugin-linear";
const KEY: &str = "cortexkit__linear";
const ID: &str = "plugin-cortexkit__linear";

pub(in crate::catalog_consumer) async fn apply_pins_for_test(
    store: &PlexusStore,
    peer: &impl CatalogPeer,
    pins: Vec<Value>,
) {
    let generation = serde_json::from_value(generation("installed", "active", 100, pins)).unwrap();
    apply(store, peer, &generation, None, true).await.unwrap();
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
    package: Vec<u8>,
    connector: Vec<u8>,
}

impl Signed {
    fn server_listed(name: &str, url: &str) -> Self {
        let key = super::super::connector_key(name).unwrap();
        let mut connector: Value = serde_json::from_str(&linear(&key)).unwrap();
        connector["transport"]["url"] = json!(url);
        connector["auth"] = json!({"mode":"none"});
        connector["credential_bindings"] = json!([]);
        connector["actions_baseline"] = json!([]);
        connector["resource_filters"]["write_enabling"] = json!([]);
        connector["tools"] = json!("from_server");
        Self::with_changes(name, "1.0.0", AuthMode::None, connector, |package| {
            let body = package["body"]["connector"].as_object_mut().unwrap();
            body.remove("actions");
            body.insert("tools".into(), json!("from_server"));
        })
    }

    fn new(name: &str, version: &str, mode: AuthMode) -> Self {
        let key = super::super::connector_key(name).unwrap();
        let mut connector = parse_catalog_manifest(&linear(&key)).unwrap().json;
        if mode != AuthMode::Oauth {
            connector["auth"] = json!({"mode": mode});
        }
        if mode == AuthMode::None {
            connector["credential_bindings"] = json!([]);
        }
        if mode == AuthMode::ApiKey {
            connector["credential_bindings"][0]["ref_role"] = json!("api_key");
        }
        connector["actions_baseline"][0]["input_schema"] = if version.starts_with("1.") {
            json!({"type":"object", "properties":{"query":{"type":"string"}}})
        } else {
            json!({"type":"object", "properties":{"query":{"type":"integer"}}})
        };
        Self::with_changes(name, version, mode, connector, |_| {})
    }

    fn with_changes(
        name: &str,
        version: &str,
        mode: AuthMode,
        connector: Value,
        edit: impl FnOnce(&mut Value),
    ) -> Self {
        let key = connector["key"].as_str().unwrap().to_owned();
        let actions = connector["actions_baseline"].as_array().unwrap();
        let reads = actions
            .iter()
            .filter(|action| action["risk"] == "read")
            .count();
        let counts = json!({"reads":reads,"writes":actions.len()-reads});
        let connector = serde_json::to_vec(&connector).unwrap();
        let mut package = signed_manifest(&connector);
        package["name"] = json!(name);
        package["body"]["connector"]["actions"] = counts;
        package["body"]["capability"]["tag"] =
            json!(format!("plugin:{}/v1", key.replace("__", ".")));
        package["version"] = json!(version);
        match mode {
            AuthMode::None => package["body"]["connector"]["auth"] = json!({"method":"none"}),
            AuthMode::ApiKey => {
                package["body"]["connector"]["auth"] =
                    json!({"method":"api_key", "key_provider":"linear"})
            }
            _ => {}
        }
        edit(&mut package);
        let package = serde_json::to_vec(&package).unwrap();
        let pin = json!({"name":name,"kind":"plugin","version":version,
            "archive_sha256":sha256_hex(&connector),
            "manifest_sha256":sha256_hex(&package)});
        Self {
            pin,
            package,
            connector,
        }
    }
}

fn fixture() -> (Scratch, Arc<PlexusStore>) {
    let scratch = Scratch::database("catalog-plugin-activation");
    let descriptor =
        plexus_core::storage::plexus_store_descriptor(scratch.to_string_lossy().into_owned());
    (scratch, Arc::new(PlexusStore::open(&descriptor).unwrap()))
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
        "catalog.read_blob" => {
            let signed = signed
                .filter(|signed| params["sha256"] == signed.pin["manifest_sha256"])
                .ok_or_else(|| {
                    Refusal::new("catalog_read_failed", "test peer has no matching blob")
                })?;
            Ok(chunk(&signed.package, 0, signed.package.len()))
        }
        "catalog.read_member" => {
            let signed = signed.expect("no member reads for an empty generation");
            assert_eq!(params["archive_sha256"], signed.pin["archive_sha256"]);
            let bytes = match params["path"].as_str().unwrap() {
                "connector.json" => &signed.connector,
                "GUIDE.md" => GUIDE,
                path => panic!("unexpected path: {path}"),
            };
            Ok(chunk(bytes, 0, bytes.len()))
        }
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
async fn version_bump_reingests_and_quarantines_changed_schema_without_reactivating_rows() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let v2 = Signed::new(PACKAGE, "2.0.0", AuthMode::Oauth);
    ready(&mut activation, &store, "g1", Some(&v1), || {})
        .await
        .unwrap();
    store
        .disable_catalog_action(OWNER, ID, "get_issue")
        .unwrap();
    store
        .quarantine_action(OWNER, ID, "create_issue", "catalog test")
        .unwrap();
    let before = store
        .catalog_action(OWNER, ID, "search_issues")
        .unwrap()
        .unwrap();
    ready(&mut activation, &store, "g2", Some(&v2), || {})
        .await
        .unwrap();
    let row = store.catalog_plugin_installs().unwrap().pop().unwrap();
    assert_eq!(
        (&*row.version, &*row.connection_id, &*row.generation_id),
        ("2.0.0", ID, "g2")
    );
    let after = store
        .catalog_action(OWNER, ID, "search_issues")
        .unwrap()
        .unwrap();
    assert_eq!(after.status, "quarantined");
    assert_ne!(before.schema_hash, after.schema_hash);
    assert_eq!(
        store
            .catalog_action(OWNER, ID, "get_issue")
            .unwrap()
            .unwrap()
            .status,
        "disabled"
    );
    assert_eq!(
        store
            .catalog_action(OWNER, ID, "create_issue")
            .unwrap()
            .unwrap()
            .status,
        "quarantined"
    );
}

#[tokio::test]
async fn version_bump_with_same_declared_schema_preserves_a_reviewed_vendor_pin() {
    let (_scratch, store) = fixture();
    let mut activation = Activation::default();
    let v1 = Signed::new(PACKAGE, "1.0.0", AuthMode::Oauth);
    let v2 = Signed::new(PACKAGE, "1.1.0", AuthMode::Oauth);
    ready(&mut activation, &store, "g1", Some(&v1), || {})
        .await
        .unwrap();
    let schema = json!({"type":"object", "properties":{"query":{"type":"boolean"}}});
    let hash = plexus_core::jcs::jcs_sha256(&schema).unwrap();
    store
        .refresh_catalog_action(plexus_core::storage::CatalogActionInput {
            connection_id: ID.into(),
            principal: OWNER.into(),
            name: "search_issues".into(),
            title: None,
            schema,
            schema_hash: hash.clone(),
            risk: "read".into(),
            severity: "S2".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    store
        .repin_reviewed_action(OWNER, ID, "search_issues", &hash)
        .unwrap()
        .unwrap();
    ready(&mut activation, &store, "g2", Some(&v2), || {})
        .await
        .unwrap();
    let action = store
        .catalog_action(OWNER, ID, "search_issues")
        .unwrap()
        .unwrap();
    assert_eq!(action.schema_hash, hash);
    assert_eq!(action.status, "active");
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
    signed.connector[0] ^= 1;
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
    runtime.connector_home = Arc::new(crate::connector_home::ConnectorHome::production(
        &scratch.with_extension("missing-connection.json"),
    ));
    assert!(!runtime.connector_home.held());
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
    let (scratch, store) = fixture();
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
    runtime.connector_home = Arc::new(crate::connector_home::ConnectorHome::production(
        &scratch.with_extension("missing.json"),
    ));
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
            "catalog.read_blob" => {
                assert_eq!(params["sha256"], self.signed.pin["manifest_sha256"]);
                let bytes = &self.signed.package;
                Ok(chunk(bytes, 0, bytes.len()))
            }
            "catalog.read_member" => {
                assert_eq!(params["archive_sha256"], self.signed.pin["archive_sha256"]);
                let bytes = match params["path"].as_str().unwrap() {
                    "connector.json" => &self.signed.connector,
                    "GUIDE.md" => GUIDE,
                    path => panic!("unexpected path: {path}"),
                };
                Ok(chunk(bytes, 0, bytes.len()))
            }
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
            "catalog.read_blob" => {
                assert_eq!(params["sha256"], self.signed.pin["manifest_sha256"]);
                let bytes = &self.signed.package;
                Ok(chunk(bytes, 0, bytes.len()))
            }
            "catalog.read_member" => {
                assert_eq!(params["archive_sha256"], self.signed.pin["archive_sha256"]);
                let bytes = match params["path"].as_str().unwrap() {
                    "connector.json" => &self.signed.connector,
                    "GUIDE.md" => GUIDE,
                    path => panic!("unexpected path: {path}"),
                };
                Ok(chunk(bytes, 0, bytes.len()))
            }
            method => panic!("unexpected method: {method}"),
        }
    }
}
