use super::*;
use cortexkit_bus_trait::Message;
use cortexkit_store_types::StorageDescriptor;
use plexus_core::{
    storage::event_outbox::{EventHeaders, KeyedEventIdentity, KeyedPollEventInput},
    test_scratch::Scratch,
    ActorAttribution, PlexusStore, PollEventInput,
};
use serde_json::{json, Value};
use std::path::Path;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn current_health(state: &ModuleState) -> subc_protocol::session::ModuleControlResponse {
    state.health.stamp_heartbeat();
    crate::health_report(state).report().clone().into()
}

async fn test_connection(url: String) -> (NatsConnection, AccountNames) {
    let connection = NatsConnection::connect(
        url,
        async_nats::ConnectOptions::new(),
        cortexkit_bus_nats::ConnectConfig::new("KEY").unwrap(),
    )
    .await
    .unwrap();
    (connection, AccountNames::derive("box_test").unwrap())
}

// Speaks only the protocol exercised by the real NATS adapter: INFO,
// CONNECT, PING, SUB and HPUB with an explicitly released JetStream ack.
async fn loopback() -> (
    String,
    mpsc::Receiver<String>,
    mpsc::Receiver<()>,
    Arc<tokio::sync::Notify>,
    tokio::task::JoinHandle<()>,
) {
    loopback_with_deadlines(crate::bounded::HANG_GUARD, crate::bounded::HANG_GUARD).await
}

async fn loopback_with_deadlines(
    step_deadline: Duration,
    exchange_deadline: Duration,
) -> (
    String,
    mpsc::Receiver<String>,
    mpsc::Receiver<()>,
    Arc<tokio::sync::Notify>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("nats://{}", listener.local_addr().unwrap());
    let (auth_tx, auth_rx) = mpsc::channel(8);
    let (publish_tx, publish_rx) = mpsc::channel(8);
    let ack = Arc::new(tokio::sync::Notify::new());
    let release = ack.clone();
    let task = tokio::spawn(async move {
        tokio::time::timeout(exchange_deadline, async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (read, mut write) = socket.into_split();
                write.write_all(b"INFO {\"server_id\":\"test\",\"version\":\"2.10.0\",\"proto\":1,\"nonce\":\"nonce\",\"headers\":true,\"max_payload\":1048576}\r\n").await.unwrap();
                let mut read = BufReader::new(read);
                let mut line = String::new();
                let mut sid = String::new();
                // An idle connection is owned by the test: SQLite or credential
                // preparation may precede the next command. Only the whole-exchange
                // watchdog, not a short idle timer, bounds these intervals.
                while { line.clear(); read.read_line(&mut line).await.unwrap_or(0) > 0 } {
                    if let Some(info) = line.strip_prefix("CONNECT ") {
                        let info: Value = serde_json::from_str(info.trim()).unwrap();
                        auth_tx.send(info["jwt"].as_str().unwrap_or_default().into()).await.unwrap();
                    } else if line.starts_with("PING") {
                        if write.write_all(b"PONG\r\n").await.is_err() { break; }
                    } else if line.starts_with("SUB ") {
                        sid = line.split_whitespace().last().unwrap().into();
                    } else if line.starts_with("HPUB ") {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        let reply = fields[2].to_owned();
                        let size: usize = fields.last().unwrap().parse().unwrap();
                        let mut payload = vec![0; size + 2];
                        tokio::time::timeout(step_deadline, read.read_exact(&mut payload)).await.expect("loopback payload deadline").unwrap();
                        publish_tx.send(()).await.unwrap();
                        release.notified().await;
                        let body = r#"{"stream":"events","seq":7}"#;
                        let response = format!("MSG {reply} {sid} {}\r\n{body}\r\n", body.len());
                        if write.write_all(response.as_bytes()).await.is_err() { break; }
                    }
                }
            }
            }).await.expect("loopback server exchange deadline");
    });
    (url, auth_rx, publish_rx, ack, task)
}

/// Dispatches an event from a synthetic dependency callsite. Tracing derives a
/// macro's module path from the crate that contains it, so tests build metadata
/// by hand to represent a dependency's actual module path.
macro_rules! dependency_event {
    ($module_path:literal, $level:expr, $message:expr) => {{
        struct Site;
        static SITE: Site = Site;
        static META: tracing::Metadata<'static> = tracing::Metadata::new(
            "dependency event",
            $module_path,
            $level,
            Some(file!()),
            Some(line!()),
            Some($module_path),
            tracing::field::FieldSet::new(&["message"], tracing::callsite::Identifier(&SITE)),
            tracing::metadata::Kind::EVENT,
        );
        impl tracing::callsite::Callsite for Site {
            fn set_interest(&self, _: tracing::subscriber::Interest) {}
            fn metadata(&self) -> &tracing::Metadata<'_> {
                &META
            }
        }
        tracing::callsite::register(&SITE);
        let field = META.fields().field("message").unwrap();
        let message: &str = $message;
        tracing::dispatcher::get_default(|dispatch| {
            if dispatch.enabled(&META) {
                dispatch.event(&tracing::Event::new(
                    &META,
                    &META
                        .fields()
                        .value_set(&[(&field, Some(&message as &dyn tracing::Value))]),
                ));
            }
        });
    }};
}

/// The module log written through the configured cortexkit-log layer with
/// `spec` as CK_LOG, after dependency TRACE, DEBUG, INFO and WARN events and
/// Plexus's own INFO and DEBUG diagnostics.
fn module_log_under(spec: &str) -> String {
    let scratch = Scratch::database("dependency-cap");
    let logs = scratch.path().with_extension("logs");
    let mut config = cortexkit_log::Config::in_dir("plexus", &logs);
    config.spec = Some(spec.into());
    let (layer, handle) = safe_log_layer(config).unwrap();
    tracing::subscriber::with_default(tracing_subscriber::Registry::default().with(layer), || {
        dependency_event!(
            "hyper_util::client::legacy::pool",
            tracing::Level::TRACE,
            "dependency-trace idle interval checking for expired"
        );
        dependency_event!(
            "hyper_util::client::legacy::pool",
            tracing::Level::DEBUG,
            "dependency-debug pooling idle connection"
        );
        dependency_event!(
            "hyper_util::client::legacy::pool",
            tracing::Level::INFO,
            "dependency-info connection established"
        );
        dependency_event!(
            "hyper_util::client::legacy::pool",
            tracing::Level::WARN,
            "dependency-warn connection error"
        );
        tracing::info!(target: "relay", "plexus-info relay state changed: connected");
        tracing::debug!(target: "scheduler", "plexus-debug scheduling pass selected nothing");
    });
    let text = std::fs::read_to_string(handle.path()).unwrap();
    std::fs::remove_dir_all(logs).unwrap();
    text
}

/// Other tests run in this process, and any of them can be the first to reach
/// an event that this one watches for.
#[test]
fn an_event_first_met_on_another_thread_still_reaches_the_log() {
    fn emit(message: &str) {
        tracing::warn!(target: "relay", "{message}");
    }
    let scratch = Scratch::database("first-met-elsewhere");
    let logs = scratch.path().with_extension("logs");
    let (layer, handle) = safe_log_layer(cortexkit_log::Config::in_dir("plexus", &logs)).unwrap();
    tracing::subscriber::with_default(tracing_subscriber::Registry::default().with(layer), || {
        std::thread::spawn(|| emit("elsewhere")).join().unwrap();
        emit("here");
    });
    let text = std::fs::read_to_string(handle.path()).unwrap();
    std::fs::remove_dir_all(logs).unwrap();
    assert!(text.contains("here"), "{text:?}");
    assert!(!text.contains("elsewhere"), "{text:?}");
}

#[test]
fn own_crate_info_keeps_plexus_component_names() {
    let scratch = Scratch::database("own-crate-labels");
    let logs = scratch.path().with_extension("logs");
    let mut config = cortexkit_log::Config::in_dir("plexus", &logs);
    config.spec = Some("info".into());
    let (layer, handle) = safe_log_layer(config).unwrap();
    tracing::subscriber::with_default(tracing_subscriber::Registry::default().with(layer), || {
        plexus_core::log_ownership_test_info();
        tracing::info!(target: "relay", "plexus-module-ownership-positive-control");
    });
    let text = std::fs::read_to_string(handle.path()).unwrap();
    std::fs::remove_dir_all(logs).unwrap();

    for (marker, expected_logger) in [
        ("plexus-core-ownership-positive-control", "plexus.storage"),
        ("plexus-module-ownership-positive-control", "plexus.relay"),
    ] {
        let line = line_with(&text, marker)
            .unwrap_or_else(|| panic!("{marker} INFO diagnostic was not written: {text}"));
        assert_eq!(line.level, cortexkit_log::ParsedLevel::Info);
        assert!(line.logger.starts_with("plexus."), "{line:?}");
        assert!(!line.logger.starts_with("plexus.dep."), "{line:?}");
        assert_eq!(line.logger, expected_logger);
    }
}

#[test]
fn own_crate_names_match_workspace_cargo_targets() {
    let mut command = std::process::Command::new(env!("CARGO"));
    command
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    let output = crate::bounded::child_output(&mut command, "cargo metadata")
        .expect("run cargo metadata for workspace target names");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value = serde_json::from_slice(&output.stdout).expect("parse cargo metadata");
    let members: std::collections::BTreeSet<_> = metadata["workspace_members"]
        .as_array()
        .expect("workspace member list")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected: std::collections::BTreeSet<String> = metadata["packages"]
        .as_array()
        .expect("workspace packages")
        .iter()
        .filter(|package| {
            package["id"]
                .as_str()
                .is_some_and(|id| members.contains(id))
        })
        .flat_map(|package| {
            package["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|target| {
                    // Test-only targets never ship or configure Plexus logging.
                    if target["required-features"]
                        .as_array()
                        .is_some_and(|features| {
                            features
                                .iter()
                                .any(|feature| feature.as_str() == Some("test-support"))
                        })
                    {
                        return None;
                    }
                    let kinds = target["kind"].as_array()?;
                    let is_crate = kinds
                        .iter()
                        .any(|kind| matches!(kind.as_str(), Some("lib" | "bin")));
                    is_crate
                        .then(|| target["name"].as_str())
                        .flatten()
                        .map(|name| name.replace('-', "_"))
                })
        })
        .collect();
    let actual: std::collections::BTreeSet<String> = OWN_CRATE_NAMES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        OWN_CRATE_NAMES.len(),
        actual.len(),
        "own crate list has duplicates"
    );
    assert_eq!(
        actual, expected,
        "own crate list must match shipped workspace crate targets"
    );
}

fn transport_log_under(spec: &str) -> String {
    let scratch = Scratch::database("transport-ceilings");
    let logs = scratch.path().with_extension("logs");
    let mut config = cortexkit_log::Config::in_dir("plexus", &logs);
    config.spec = Some(spec.into());
    let (layer, handle) = safe_log_layer(config).unwrap();
    tracing::subscriber::with_default(tracing_subscriber::Registry::default().with(layer), || {
        dependency_event!(
            "async_nats::client::connection",
            tracing::Level::TRACE,
            "async-nats-trace-must-stay-out"
        );
        dependency_event!(
            "tungstenite::protocol",
            tracing::Level::TRACE,
            "tungstenite-trace-must-stay-out"
        );
        dependency_event!(
            "tokio_tungstenite::handshake",
            tracing::Level::TRACE,
            "tokio-tungstenite-trace-must-stay-out"
        );
    });
    let text = std::fs::read_to_string(handle.path()).unwrap();
    std::fs::remove_dir_all(logs).unwrap();
    text
}

#[test]
fn ck_log_cannot_raise_transport_crates_past_their_ceilings() {
    for (crate_name, marker) in [
        ("async-nats", "async-nats-trace-must-stay-out"),
        ("tungstenite", "tungstenite-trace-must-stay-out"),
        ("tokio-tungstenite", "tokio-tungstenite-trace-must-stay-out"),
    ] {
        let text = transport_log_under(&format!("plexus.dep.{crate_name}=trace"));
        assert!(
            !text.contains(marker),
            "CK_LOG must not raise {crate_name} above its hard ceiling: {text}"
        );
    }
}

#[test]
fn async_nats_connector_retry_lines_stay_out_while_bus_client_warn_passes() {
    // A routine ck-bus credential rotation redials through async-nats's
    // connector, which logs ERROR- and WARN-level retry lines ("expected
    // INFO, got nothing", "auth callback failed", "max reconnection
    // attempts reached"). The crate policy caps async-nats at WARN and drops the
    // connector module, so those retries stay out even when CK_LOG tries to
    // raise async-nats. The bus client's own one-line WARN still reports
    // each real outage, and plexus's own INFO still passes.
    for spec in ["info", "plexus.dep.async-nats=trace"] {
        let scratch = Scratch::database("nats-connector-ceiling");
        let logs = scratch.path().with_extension("logs");
        let mut config = cortexkit_log::Config::in_dir("plexus", &logs);
        config.spec = Some(spec.into());
        let (layer, handle) = safe_log_layer(config).unwrap();
        tracing::subscriber::with_default(
            tracing_subscriber::Registry::default().with(layer),
            || {
                dependency_event!(
                    "async_nats::connector",
                    tracing::Level::ERROR,
                    "expected INFO, got nothing connector-error-must-stay-out"
                );
                dependency_event!(
                    "async_nats::connector",
                    tracing::Level::ERROR,
                    "auth callback failed connector-auth-must-stay-out"
                );
                dependency_event!(
                    "async_nats::connector",
                    tracing::Level::ERROR,
                    "max reconnection attempts reached connector-max-must-stay-out"
                );
                dependency_event!(
                    "async_nats::connector",
                    tracing::Level::WARN,
                    "connector reconnect retry connector-warn-must-stay-out"
                );
                dependency_event!(
                    "async_nats::client",
                    tracing::Level::WARN,
                    "async-nats-client-warn-kept"
                );
                dependency_event!(
                    "async_nats::client",
                    tracing::Level::INFO,
                    "async-nats-client-info-must-stay-out"
                );
                dependency_event!(
                    "cortexkit_bus_client::outage",
                    tracing::Level::WARN,
                    "bus connection to nats://ck-bus lost; reconnecting bus-client-warn-kept"
                );
                tracing::info!(target: "bus", "plexus-own-info-kept");
            },
        );
        let text = std::fs::read_to_string(handle.path()).unwrap();
        std::fs::remove_dir_all(&logs).unwrap();
        for marker in [
            "connector-error-must-stay-out",
            "connector-auth-must-stay-out",
            "connector-max-must-stay-out",
            "connector-warn-must-stay-out",
            "async-nats-client-info-must-stay-out",
        ] {
            assert!(
                !text.contains(marker),
                "CK_LOG={spec}: {marker} must stay out of the module log: {text}"
            );
        }
        let client_warn = line_with(&text, "async-nats-client-warn-kept").unwrap_or_else(|| {
            panic!("CK_LOG={spec}: async-nats WARN outside the connector must be written: {text}")
        });
        assert_eq!(client_warn.level, cortexkit_log::ParsedLevel::Warn);
        assert_eq!(client_warn.logger, "plexus.dep.async-nats");
        let bus_warn = line_with(&text, "bus-client-warn-kept")
            .unwrap_or_else(|| panic!("CK_LOG={spec}: bus-client WARN must be written: {text}"));
        assert_eq!(bus_warn.level, cortexkit_log::ParsedLevel::Warn);
        assert_eq!(bus_warn.logger, "plexus.dep.cortexkit-bus-client");
        let own = line_with(&text, "plexus-own-info-kept")
            .unwrap_or_else(|| panic!("CK_LOG={spec}: plexus INFO must be written: {text}"));
        assert_eq!(own.level, cortexkit_log::ParsedLevel::Info);
        assert_eq!(own.logger, "plexus.bus");
    }
}

fn line_with<'a>(text: &'a str, marker: &str) -> Option<cortexkit_log::ParsedLine<'a>> {
    text.lines()
        .find(|line| line.contains(marker))
        .map(|line| cortexkit_log::parse_line(line).expect("fleet-formatted line"))
}

#[test]
fn dependency_trace_and_debug_stay_out_of_the_module_log_whatever_ck_log_says() {
    // The dependency policy keeps its WARN ceiling under every root level,
    // while an explicitly named dependency can receive its own CK_LOG level.
    for spec in ["info", "debug", "trace"] {
        let text = module_log_under(spec);
        for marker in ["dependency-trace", "dependency-debug", "dependency-info"] {
            assert!(
                !text.contains(marker),
                "CK_LOG={spec}: a dependency line below WARN reached the module log: {text}"
            );
        }
        let warn = line_with(&text, "dependency-warn")
            .unwrap_or_else(|| panic!("CK_LOG={spec}: a dependency WARN must be written: {text}"));
        assert_eq!(warn.level, cortexkit_log::ParsedLevel::Warn);
        assert_eq!(warn.logger, "plexus.dep.hyper-util");
    }
}

#[test]
fn plexus_info_and_debug_diagnostics_keep_their_ck_log_levels() {
    for (spec, debug_written) in [("info", false), ("debug", true), ("trace", true)] {
        let text = module_log_under(spec);
        let info = line_with(&text, "plexus-info")
            .unwrap_or_else(|| panic!("CK_LOG={spec}: plexus INFO must be written: {text}"));
        assert_eq!(info.level, cortexkit_log::ParsedLevel::Info);
        assert_eq!(info.logger, "plexus.relay");
        let debug = line_with(&text, "plexus-debug");
        assert_eq!(
            debug.is_some(),
            debug_written,
            "CK_LOG={spec}: plexus DEBUG follows CK_LOG: {text}"
        );
        if let Some(debug) = debug {
            assert_eq!(debug.level, cortexkit_log::ParsedLevel::Debug);
            assert_eq!(debug.logger, "plexus.scheduler");
        }
    }
}

#[test]
fn subc_log_tags_bring_back_a_plexus_debug_line_through_ck_log() {
    // The daemon builds a module's CK_LOG from its subc.jsonc `log` block and
    // sets it in the child's environment. Parse real config documents with
    // the daemon's own loader and log under exactly the value it would pass.
    // A module with no `log` block gets no CK_LOG, which the logger reads as
    // its `info` default, as the empty spec does here.
    let scratch = Scratch::database("subc-log-tags");
    let path = scratch.path().with_extension("jsonc");
    for (log_block, debug_written) in [
        (r#", "log": { "tags": { "scheduler": "debug" } }"#, true),
        (r#", "log": { "level": "info" }"#, false),
        ("", false),
    ] {
        std::fs::write(
            &path,
            format!(
                r#"{{ "version": 1, "modules": {{ "plexus": {{ "program": "ck-plexus"{log_block} }} }} }}"#
            ),
        )
        .unwrap();
        let config = subc_daemon::daemon_config::load(&path).unwrap().unwrap();
        let module = config
            .modules
            .iter()
            .find(|module| module.module_id == "plexus")
            .unwrap();
        let ck_log = module
            .module_spec()
            .env
            .into_iter()
            .find(|(key, _)| key == "CK_LOG")
            .map(|(_, value)| value)
            .unwrap_or_default();
        let text = module_log_under(&ck_log);
        assert_eq!(
            line_with(&text, "plexus-debug").is_some(),
            debug_written,
            "log block {log_block:?} gave CK_LOG={ck_log:?}; plexus DEBUG follows CK_LOG: {text}"
        );
        assert!(
            line_with(&text, "plexus-info").is_some(),
            "CK_LOG={ck_log:?}: {text}"
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[derive(Default, Clone)]
pub struct MockPublisher {
    pub published: Arc<Mutex<Vec<Message>>>,
    pub acks: Arc<Mutex<u64>>,
    pub fail_with: Arc<Mutex<Option<String>>>,
}

#[async_trait]
impl EventPublisher for MockPublisher {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        if let Some(err) = self.fail_with.lock().unwrap().clone() {
            return Err(err);
        }
        let mut acks = self.acks.lock().unwrap();
        *acks += 1;
        let seq = *acks;
        self.published.lock().unwrap().push(Message {
            subject: subject.to_string(),
            id: id.to_string(),
            digest,
            headers,
        });
        Ok(PublishReceipt::new(seq, false))
    }
}

pub fn test_store(name: &str) -> (Scratch, Arc<PlexusStore>) {
    let scratch = Scratch::database(name);
    let store = open_test_store(&scratch);
    (scratch, store)
}

pub(crate) fn open_test_store(path: &Path) -> Arc<PlexusStore> {
    let descriptor = StorageDescriptor {
        module_id: "plexus".to_string(),
        storage_namespace: "test".to_string(),
        isolation: cortexkit_store_types::Isolation::Module,
        backend: cortexkit_store_types::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    Arc::new(plexus_core::test_scratch::open_store(&descriptor).expect("open test plexus store"))
}

pub fn seed_connection_and_subscription(store: &PlexusStore, conn_id: &str) -> String {
    let manifest_source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/github.jsonc"),
    )
    .expect("read shipped manifest");
    let normalized = subc_jsonc::jsonc_to_json(&manifest_source).expect("normalize manifest");
    let ingested = plexus_core::ingest_value(
        serde_json::from_str::<Value>(&normalized).expect("parse manifest"),
    )
    .expect("ingest manifest");
    store
        .upsert_manifest("system", &ingested)
        .expect("seed the shipped GitHub manifest");
    store
        .insert_connection(
            "direct",
            conn_id,
            &ingested.manifest.key,
            "active",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .expect("seed the connection");
    store
        .upsert_catalog_action(&plexus_core::CatalogActionInput {
            connection_id: conn_id.to_string(),
            principal: "direct".to_string(),
            name: "list_issues".to_string(),
            title: None,
            schema: json!({"type": "object", "properties": {}}),
            schema_hash: "sha256:list-issues".to_string(),
            risk: "read".to_string(),
            severity: "S1".to_string(),
            status: "active".to_string(),
            quarantine_reason: None,
            reconciliation: None,
            ask_first: false,
        })
        .expect("seed the list_issues catalog action");
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: format!("grant-{conn_id}"),
            principal: "direct".to_string(),
            connection_id: conn_id.to_string(),
            grantee_principal: "direct".to_string(),
            risk_ceiling: "read".to_string(),
            action_selectors: vec!["list_issues".to_string(), "list_pull_requests".to_string()],
            authority_kind: "poll".to_string(),
            expires_at: Some(i64::MAX / 2),
        })
        .expect("seed the poll grant");
    let sub = store
        .subscribe("direct", conn_id, "list_issues", 300)
        .expect("store")
        .expect("sub");
    sub.subscription_id
}

// Existing crash and wire tests pin the v1 path. The v2 tests below exercise
// the combined publisher explicitly through super::drain_pass.
async fn drain_v1_pass(
    store: &Arc<PlexusStore>,
    account: &AccountNames,
    publisher: &(impl EventPublisher + ?Sized),
    batch_size: usize,
) -> Result<usize, String> {
    let mut acknowledged = super::Acknowledged::default();
    let result = super::drain_version_pass(
        store,
        account,
        publisher,
        batch_size,
        1,
        &super::UnpublishableRows::default(),
        &mut acknowledged,
    )
    .await;
    super::stamp_published(store, &mut acknowledged).await?;
    result
}

pub fn insert_test_event(
    store: &PlexusStore,
    sub_id: &str,
    key: &str,
    event_name: &str,
    repo: &str,
    payload: &Value,
) {
    insert_test_event_at(store, sub_id, key, event_name, repo, payload, now_ms());
}

pub(super) fn insert_test_event_at(
    store: &PlexusStore,
    sub_id: &str,
    key: &str,
    event_name: &str,
    repo: &str,
    payload: &Value,
    observed_at: i64,
) {
    insert_poll_event_at(store, sub_id, key, event_name, repo, payload, observed_at);
    // These local notice tests start with a record already delivered by the
    // hub. The hub tests use insert_poll_event_at to exercise the full path.
    if let Some(event) = store
        .pending_hub_events(1024)
        .unwrap()
        .into_iter()
        .find(|event| event.event_key == key)
    {
        store.consume_hub_event(&event).unwrap();
    }
}

pub(crate) fn insert_poll_event_at(
    store: &PlexusStore,
    sub_id: &str,
    key: &str,
    event_name: &str,
    repo: &str,
    payload: &Value,
    observed_at: i64,
) {
    let headers = EventHeaders {
        repo: repo.to_string(),
        project: Some("p1".to_string()),
        pr: Some("42".to_string()),
        branch: Some("main".to_string()),
        conclusion: Some("failure".to_string()),
        ..Default::default()
    };
    let identity = KeyedEventIdentity {
        event_key: key,
        event_name,
        repo_id: 101,
        change: Some("updated"),
        headers: &headers,
    };
    // Commit against the connection the subscription really belongs to,
    // so a test that seeds a different connection id gets a consistent row.
    let connection_id = store
        .subscription("direct", sub_id)
        .expect("read the subscription")
        .expect("insert_test_event needs a seeded subscription")
        .connection_id;
    let actor = ActorAttribution::NotEnriched;
    let input = KeyedPollEventInput {
        event: PollEventInput {
            vendor_event_id: key,
            payload,
            observed_at_ms: observed_at,
            item_kind: Some("issue"),
            activity_at_ms: Some(now_ms()),
            actor: &actor,
        },
        identity: Some(identity),
        delivery_id: None,
        envelope_context: Default::default(),
    };
    store
        .commit_keyed_poll_success(
            "direct",
            &connection_id,
            sub_id,
            &json!({}),
            &[input],
            now_ms(),
            &[],
        )
        .expect("commit keyed poll success");
}

/// A poll success committed under the wrong connection advances nothing
/// and inserts no event, without an error. So the shared helper must
/// commit under the connection the subscription was seeded with.
#[tokio::test]
async fn insert_test_event_commits_under_the_seeded_connection() {
    let (_scratch, store) = test_store("event-own-connection");
    let sub = seed_connection_and_subscription(&store, "conn-2");
    insert_test_event(
        &store,
        &sub,
        &"e".repeat(64),
        "github_issue_changed",
        "owner/repo",
        &json!({"number": 1}),
    );
    assert!(
        super::outbox_has_pending(&store).await.unwrap(),
        "an event seeded for conn-2 must reach the outbox"
    );
}

struct Claim(std::sync::atomic::AtomicBool);
impl crate::role_lease::RolePeer for Claim {
    fn call(&self, _: &str, _: Value) -> Result<Value, subc_protocol::ErrorBody> {
        Ok(
            json!({"role":"watch.github","epoch":1,"known":true,"stale":false,"holder":null,"holder_name":null,"source":"cloud", "held_here":self.0.load(std::sync::atomic::Ordering::SeqCst)}),
        )
    }
}

struct FlipPublisher {
    inner: MockPublisher,
    claim: Arc<Claim>,
    home: Arc<crate::role_lease::RoleLease>,
}
#[async_trait]
impl EventPublisher for FlipPublisher {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        let ack = self.inner.publish(subject, id, digest, headers).await?;
        self.claim
            .0
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.home.refresh().unwrap();
        Ok(ack)
    }
}
struct FixtureSessions {
    publisher: MockPublisher,
    claim: Arc<Claim>,
    home: Arc<crate::role_lease::RoleLease>,
    flip_at_setup: bool,
    opened: Arc<tokio::sync::Notify>,
}
#[async_trait]
impl SessionFactory for FixtureSessions {
    async fn open(&self) -> Result<BusSession, BusConnectError> {
        if self.flip_at_setup {
            self.claim
                .0
                .store(false, std::sync::atomic::Ordering::SeqCst);
            self.home.refresh().unwrap();
        }
        self.opened.notify_one();
        Ok(BusSession {
            wakes: None,
            events: None,
            revokes: None,
            client: None,
            account: AccountNames::derive("box_test").unwrap(),
            publisher: Box::new(FlipPublisher {
                inner: self.publisher.clone(),
                claim: self.claim.clone(),
                home: self.home.clone(),
            }),
            _transport: None,
        })
    }
}

/// The outbox session runs on every computer: GitHub event rows exist only
/// where polls and relays (which need the lease) wrote them, and the rest are
/// this computer's own notices. Losing `watch.github` while the session
/// opens, or after the first publish's ack, therefore publishes every row.
#[tokio::test]
async fn task_publishes_the_whole_outbox_when_the_watch_role_is_lost() {
    for setup in [true, false] {
        let (_scratch, store) = test_store(if setup { "claim_setup" } else { "claim_batch" });
        let sub = seed_connection_and_subscription(&store, "conn-1");
        for i in 1..=3 {
            insert_test_event(
                &store,
                &sub,
                &format!("{i:064x}"),
                "github_issue_changed",
                "owner/repo",
                &json!({"i":i}),
            );
        }
        let claim = Arc::new(Claim(std::sync::atomic::AtomicBool::new(true)));
        let home = Arc::new(crate::role_lease::RoleLease::new(claim.clone()));
        home.refresh().unwrap();
        let mut runtime = crate::runtime_for_test(store.clone());
        runtime.watch_github = home.clone();
        let state = Arc::new(ModuleState {
            runtime,
            health: Arc::new(crate::health::HealthState::new()),
        });
        let publisher = MockPublisher::default();
        let opened = Arc::new(tokio::sync::Notify::new());
        let factory = Arc::new(FixtureSessions {
            publisher: publisher.clone(),
            claim,
            home,
            flip_at_setup: setup,
            opened: opened.clone(),
        });
        let (shutdown, stop) = mpsc::channel(1);
        let task = spawn_outbox_drain(state, stop, factory);
        tokio::time::timeout(crate::bounded::HANG_GUARD, opened.notified())
            .await
            .unwrap();
        tokio::time::timeout(
            crate::bounded::HANG_GUARD,
            wait_for_outbox_empty(&store, 50),
        )
        .await
        .expect("the drain finishes its batch after the claim is lost");
        drop(shutdown);
        tokio::time::timeout(crate::bounded::HANG_GUARD, task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            publisher.published.lock().unwrap().len(),
            3 * plexus_core::event_key::PUBLISHED_EVENT_VERSIONS.len(),
            "losing the role must not fence the outbox"
        );
        assert_eq!(store.drain_event_outbox(50).unwrap().len(), 0);
    }
}

#[tokio::test]
async fn task_stop_cancels_connection_setup() {
    struct Pending(Arc<tokio::sync::Notify>);
    #[async_trait]
    impl SessionFactory for Pending {
        async fn open(&self) -> Result<BusSession, BusConnectError> {
            self.0.notify_one();
            std::future::pending().await
        }
    }
    let (_scratch, store) = test_store("stop_setup");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    insert_test_event(
        &store,
        &sub,
        &format!("{:064x}", 1),
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (shutdown, stop) = mpsc::channel(1);
    let entered = Arc::new(tokio::sync::Notify::new());
    let task = spawn_outbox_drain(state, stop, Arc::new(Pending(entered.clone())));
    tokio::time::timeout(crate::bounded::HANG_GUARD, entered.notified())
        .await
        .unwrap();
    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .unwrap()
        .unwrap();
}

struct CountingSessions {
    publisher: MockPublisher,
    passes: Arc<std::sync::atomic::AtomicUsize>,
    entered: Arc<tokio::sync::Notify>,
}

#[tokio::test(start_paused = true)]
async fn idle_fallback_waits_thirty_seconds_and_wakes_do_not_defeat_backoff() {
    use futures_util::FutureExt;
    let (_scratch, store) = test_store("drain-fallback");
    let wait = wait_for_outbox(&store, OUTBOX_IDLE, 0);
    tokio::pin!(wait);
    assert!(wait.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        wait.as_mut().now_or_never().is_none(),
        "idle fallback must wait thirty seconds"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait.await;
    let sub = seed_connection_and_subscription(&store, "conn-1");
    insert_test_event(
        &store,
        &sub,
        &format!("{:064x}", 1),
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    let wait = wait_for_outbox(&store, Duration::from_millis(200), 1);
    tokio::pin!(wait);
    assert!(
        wait.as_mut().now_or_never().is_none(),
        "insert wakes must not defeat failure backoff"
    );
    tokio::time::advance(Duration::from_millis(199)).await;
    assert!(wait.as_mut().now_or_never().is_none());
    tokio::time::advance(Duration::from_millis(1)).await;
    wait.await;
    assert!(
        wait_for_outbox(&store, OUTBOX_IDLE, 0)
            .now_or_never()
            .is_some(),
        "backoff must leave the insert permit for the recovered drain"
    );
}
#[async_trait]
impl SessionFactory for CountingSessions {
    async fn open(&self) -> Result<BusSession, BusConnectError> {
        Ok(BusSession {
            wakes: None,
            events: None,
            revokes: None,
            client: None,
            account: AccountNames::derive("box_test").unwrap(),
            publisher: Box::new(self.publisher.clone()),
            _transport: None,
        })
    }
    fn observe_pass(&self) {
        self.passes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.entered.notify_one();
    }
}

// Startup and commit wakes must beat the outbox's 30-second fallback pass.
const OUTBOX_WAKE_DEADLINE: Duration = Duration::from_secs(20);
const OUTBOX_DRAIN_DEADLINE: Duration = crate::bounded::HANG_GUARD;
// Paused-time recovery tests observe the next reconnect backoff, not a later retry.
const OUTBOX_RETRY_OBSERVATION_BOUND: Duration = Duration::from_secs(20);

#[tokio::test]
async fn idle_reader_setup_failure_keeps_publisher_healthy() {
    struct MissingReaderSession(std::sync::atomic::AtomicUsize);
    #[async_trait]
    impl SessionFactory for MissingReaderSession {
        fn needs_idle_session(&self) -> bool {
            true
        }
        async fn open(&self) -> Result<BusSession, BusConnectError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("nats_connect_failed".into())
        }
    }
    let (_scratch, store) = test_store("idle-reader-missing");
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let factory = Arc::new(MissingReaderSession(std::sync::atomic::AtomicUsize::new(0)));
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), stop, factory.clone());
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while factory.0.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(state.health.last_publish_error().is_none());
    assert!(!task.is_finished());
    shutdown.send(()).await.unwrap();
    task.await.unwrap();
}

struct OutageSessions {
    reason: HubUnavailableReason,
    ready: std::sync::atomic::AtomicBool,
    attempts: mpsc::UnboundedSender<(tokio::time::Instant, bool)>,
}

impl OutageSessions {
    fn new(
        reason: HubUnavailableReason,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<(tokio::time::Instant, bool)>,
    ) {
        let (attempts, results) = mpsc::unbounded_channel();
        let factory = Arc::new(Self {
            reason,
            ready: std::sync::atomic::AtomicBool::new(false),
            attempts,
        });
        (factory, results)
    }
}

#[async_trait]
impl SessionFactory for OutageSessions {
    fn needs_idle_session(&self) -> bool {
        true
    }
    async fn open(&self) -> Result<BusSession, BusConnectError> {
        let ready = self.ready.load(std::sync::atomic::Ordering::SeqCst);
        self.attempts
            .send((tokio::time::Instant::now(), ready))
            .unwrap();
        if !ready {
            return Err(BusConnectError::Client(BusClientError::HubUnavailable(
                self.reason,
            )));
        }
        Ok(BusSession {
            wakes: None,
            events: None,
            revokes: None,
            client: None,
            account: AccountNames::derive("box_test").unwrap(),
            publisher: Box::new(MockPublisher::default()),
            _transport: None,
        })
    }
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_degrades_at_sixty_seconds_and_clears_on_connect() {
    use std::sync::atomic::Ordering;
    use subc_protocol::session::HealthStatus;

    let (_scratch, store) = test_store("demand-health-boundary");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    insert_test_event(
        &store,
        &sub,
        &format!("{:064x}", 1),
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store.clone()),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (factory, mut results) = OutageSessions::new(HubUnavailableReason::Unreachable);
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), stop, factory.clone());
    let check = || {
        let subc_protocol::session::ModuleControlResponse::HealthCheck { status, detail, .. } =
            current_health(&state)
        else {
            panic!("health")
        };
        (status, detail)
    };

    assert_eq!(
        tokio::time::timeout(OUTBOX_RETRY_OBSERVATION_BOUND, results.recv())
            .await
            .expect("initial connection attempt")
            .map(|(_, ready)| ready),
        Some(false)
    );
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(
        check(),
        (HealthStatus::Ok, None),
        "a short outage is healthy"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let (status, detail) = check();
    assert_eq!(status, HealthStatus::Degraded);
    let detail = detail.unwrap();
    assert!(detail.starts_with("bus_unreachable:"), "{detail}");
    assert!(detail.contains("60 s"), "{detail}");
    assert!(detail.contains("outbox"), "{detail}");
    assert_eq!(store.drain_event_outbox(50).unwrap().len(), 1);

    factory.ready.store(true, Ordering::SeqCst);
    while !tokio::time::timeout(OUTBOX_RETRY_OBSERVATION_BOUND, results.recv())
        .await
        .expect("drain attempted to reconnect")
        .expect("drain task is still running")
        .1
    {}
    assert_eq!(check(), (HealthStatus::Ok, None));
    drop(shutdown);
    tokio::time::timeout(OUTBOX_DRAIN_DEADLINE, task)
        .await
        .expect("drain stopped")
        .unwrap();
}

fn bus_health(
    state: &ModuleState,
) -> (subc_protocol::session::HealthStatus, Option<String>, Value) {
    let subc_protocol::session::ModuleControlResponse::HealthCheck {
        status,
        detail,
        summary,
        metrics,
    } = current_health(state)
    else {
        panic!("expected a health report");
    };
    assert!(summary.is_none());
    (status, detail, metrics.unwrap())
}

async fn next_open_attempt(
    results: &mut mpsc::UnboundedReceiver<(tokio::time::Instant, bool)>,
) -> (tokio::time::Instant, bool) {
    tokio::time::timeout(OUTBOX_RETRY_OBSERVATION_BOUND, results.recv())
        .await
        .expect("drain attempted to connect")
        .expect("drain task is still running")
}

#[tokio::test(start_paused = true)]
async fn bus_not_set_up_stays_healthy_past_sixty_seconds_and_retries() {
    use subc_protocol::session::HealthStatus;

    let (_scratch, store) = test_store("bus-no-hub-health");
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store),
        health: Arc::new(HealthState::new()),
    });
    let (factory, mut results) = OutageSessions::new(HubUnavailableReason::NotSetUp);
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), stop, factory);

    let (first, ready) = next_open_attempt(&mut results).await;
    assert!(!ready);
    let (second, ready) = next_open_attempt(&mut results).await;
    assert!(!ready);
    assert_eq!(
        (second - first).as_secs(),
        2,
        "use the usual first retry delay"
    );
    tokio::time::advance(Duration::from_secs(61)).await;

    let (status, detail, metrics) = bus_health(&state);
    assert_eq!((status, detail), (HealthStatus::Ok, None));
    assert_eq!(metrics["bus"], "not_set_up");
    drop(shutdown);
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn bus_setup_after_start_connects_and_clears_the_metric() {
    use std::sync::atomic::Ordering;
    use subc_protocol::session::HealthStatus;

    let (_scratch, store) = test_store("bus-hub-added");
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store),
        health: Arc::new(HealthState::new()),
    });
    let (factory, mut results) = OutageSessions::new(HubUnavailableReason::NotSetUp);
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), stop, factory.clone());

    assert!(!next_open_attempt(&mut results).await.1);
    assert_eq!(bus_health(&state).2["bus"], "not_set_up");
    factory.ready.store(true, Ordering::SeqCst);
    assert!(next_open_attempt(&mut results).await.1);

    let (status, detail, metrics) = bus_health(&state);
    assert_eq!((status, detail), (HealthStatus::Ok, None));
    assert!(metrics.get("bus").is_none());
    drop(shutdown);
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn bus_state_signals_report_transport_loss_until_recovery_but_ignore_idle_close() {
    use futures_util::FutureExt;
    use subc_protocol::session::{HealthStatus, ModuleControlResponse};

    let health = HealthState::new();
    let (replacements, mut ready) = watch::channel(0);
    let (old, mut transport) = watch::channel(NatsConnectionState::Connected);
    let (new, _) = watch::channel(NatsConnectionState::Connected);
    let status = || {
        let ModuleControlResponse::HealthCheck { status, .. } = health.report() else {
            panic!("health")
        };
        status
    };

    {
        let mut observe = std::pin::pin!(watch_bus_connection(
            &mut ready,
            &mut transport,
            || new.subscribe(),
            &health,
        ));
        old.send_replace(NatsConnectionState::Disconnected);
        assert!(observe.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(status(), HealthStatus::Degraded);

        old.send_replace(NatsConnectionState::Connected);
        assert!(observe.as_mut().now_or_never().is_none());
        assert_eq!(status(), HealthStatus::Ok);

        old.send_replace(NatsConnectionState::Disconnected);
        assert!(observe.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(status(), HealthStatus::Degraded);
        replacements.send_replace(1);
        assert!(observe.as_mut().now_or_never().is_none());
        assert_eq!(status(), HealthStatus::Ok);
    }

    // Plexus stops observing before closing its own session.
    new.send_replace(NatsConnectionState::Closed);
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_eq!(status(), HealthStatus::Ok);
}

/// A computer that does not hold `watch.github` still drains its outbox:
/// an existing backlog is published without waiting for the role.
#[tokio::test]
async fn drain_publishes_an_existing_backlog_without_a_role() {
    let (_scratch, store) = test_store("drain-claim-gain");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    insert_test_event(
        &store,
        &sub,
        &format!("{:064x}", 1),
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    store.outbox_committed().await;
    let claim = Arc::new(Claim(std::sync::atomic::AtomicBool::new(false)));
    let home = Arc::new(crate::role_lease::RoleLease::new(claim.clone()));
    home.refresh().unwrap();
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.watch_github = home.clone();
    let state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    state.health.stamp_outbox_unpublishable(999);
    let entered = Arc::new(tokio::sync::Notify::new());
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(
        state.clone(),
        stop,
        Arc::new(CountingSessions {
            publisher: MockPublisher::default(),
            passes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            entered: entered.clone(),
        }),
    );
    let woke = tokio::time::timeout(OUTBOX_WAKE_DEADLINE, async {
        loop {
            let subc_protocol::session::ModuleControlResponse::HealthCheck { metrics, .. } =
                state.health.report()
            else {
                panic!("health")
            };
            if metrics.unwrap()["outboxUnpublishable"] == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        entered.notified().await;
        wait_for_outbox_empty(&store, 50).await;
    })
    .await;
    assert!(!home.held());
    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .unwrap()
        .unwrap();
    woke.expect("the drain must run at startup without the role");
}

async fn wait_for_outbox_empty(store: &Arc<PlexusStore>, limit: usize) {
    loop {
        let db = store.clone();
        let empty = tokio::task::spawn_blocking(move || {
            db.drain_event_outbox_version(limit, 1).unwrap().is_empty()
                && db.drain_event_outbox_version(limit, 2).unwrap().is_empty()
        })
        .await
        .unwrap();
        if empty {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_waits_idle_then_publishes_committed_event_before_fallback() {
    let (_scratch, store) = test_store("demand-drain");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let publisher = MockPublisher::default();
    let passes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store.clone()),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (shutdown, stop) = mpsc::channel(1);
    state.health.record_publish_error("waiting_for_idle_pass");
    let task = spawn_outbox_drain(
        state.clone(),
        stop,
        Arc::new(CountingSessions {
            publisher: publisher.clone(),
            passes: passes.clone(),
            entered: entered.clone(),
        }),
    );
    tokio::time::timeout(OUTBOX_WAKE_DEADLINE, async {
        while state.health.last_publish_error().is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("an empty drain must finish without opening a bus session");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let idle_passes = passes.load(std::sync::atomic::Ordering::SeqCst);
    let db = store.clone();
    tokio::task::spawn_blocking(move || {
        insert_test_event(
            &db,
            &sub,
            &format!("{:064x}", 1),
            "github_issue_changed",
            "owner/repo",
            &json!({"number": 1}),
        );
    })
    .await
    .unwrap();
    let woke = tokio::time::timeout(OUTBOX_WAKE_DEADLINE, entered.notified()).await;
    let published = if woke.is_ok() {
        Some(tokio::time::timeout(OUTBOX_DRAIN_DEADLINE, wait_for_outbox_empty(&store, 50)).await)
    } else {
        None
    };
    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        idle_passes, 0,
        "idle drain must not open a bus session without pending work"
    );
    woke.expect("a commit must wake the idle drain before its thirty-second fallback");
    published
        .unwrap()
        .expect("the woken drain must publish and stamp both notices");
    assert_eq!(
        passes.load(std::sync::atomic::Ordering::SeqCst),
        idle_passes + 1
    );
    assert_eq!(publisher.published.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_repeats_full_batches_without_waiting_for_another_wake() {
    let (_scratch, store) = test_store("full-batch-drain");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    for i in 1..=51 {
        insert_test_event(
            &store,
            &sub,
            &format!("{i:064x}"),
            "github_issue_changed",
            "owner/repo",
            &json!({"number": i}),
        );
    }
    // Consume the coalesced insert permit so only the initial startup pass
    // and full-batch continuation can publish the fifty-first row.
    tokio::time::timeout(crate::bounded::HANG_GUARD, store.outbox_committed())
        .await
        .unwrap();
    let publisher = MockPublisher::default();
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store.clone()),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(
        state,
        stop,
        Arc::new(CountingSessions {
            publisher: publisher.clone(),
            passes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            entered: Arc::new(tokio::sync::Notify::new()),
        }),
    );
    let drained =
        tokio::time::timeout(OUTBOX_WAKE_DEADLINE, wait_for_outbox_empty(&store, 100)).await;
    drop(shutdown);
    tokio::time::timeout(crate::bounded::HANG_GUARD, task)
        .await
        .unwrap()
        .unwrap();
    drained.expect("full batches must drain without another wake or fallback interval");
    assert_eq!(publisher.published.lock().unwrap().len(), 102);
}

#[tokio::test]
async fn task_stop_cancels_real_ack_wait_and_leaves_marker_pending() {
    struct RealFixture {
        url: String,
    }
    #[async_trait]
    impl SessionFactory for RealFixture {
        async fn open(&self) -> Result<BusSession, BusConnectError> {
            let transport = SessionRuntime(Some(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .unwrap(),
            ));
            let url = self.url.clone();
            let (connection, account) = transport
                .0
                .as_ref()
                .unwrap()
                .spawn(test_connection(url))
                .await
                .unwrap();
            Ok(BusSession {
                client: None,
                account: account.clone(),
                publisher: Box::new(NatsEventPublisher {
                    connection,
                    stream_name: account.streams().event.clone(),
                }),
                _transport: Some(transport),
                wakes: None,
                events: None,
                revokes: None,
            })
        }
    }
    let (_scratch, store) = test_store("stop_real_ack");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let key = format!("{:064x}", 1);
    insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    let (url, _auth, mut received, _ack, server) = loopback().await;
    let state = Arc::new(ModuleState {
        runtime: crate::runtime_for_test(store.clone()),
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (shutdown, stop) = mpsc::channel(1);
    let task = spawn_outbox_drain(state, stop, Arc::new(RealFixture { url }));
    tokio::time::timeout(OUTBOX_DRAIN_DEADLINE, received.recv())
        .await
        .expect("notice before stop deadline")
        .unwrap();
    drop(shutdown);
    // Shutdown must cancel the publish rather than let the publisher's ACK timeout expire.
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("stop must cancel real ack wait")
        .unwrap();
    assert!(store
        .canonical_event_by_key(&key)
        .unwrap()
        .unwrap()
        .published_at_ms
        .is_none());
    server.abort();
}

struct AckObservedPublisher {
    inner: NatsEventPublisher,
    started: Arc<tokio::sync::Notify>,
    acked: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl EventPublisher for AckObservedPublisher {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        self.started.notify_one();
        let receipt = self.inner.publish(subject, id, digest, headers).await?;
        self.acked.notify_one();
        Ok(receipt)
    }
}

async fn published_at(store: &Arc<PlexusStore>, key: &str) -> Option<i64> {
    let db = store.clone();
    let key = key.to_owned();
    tokio::task::spawn_blocking(move || {
        db.canonical_event_by_key(&key)
            .unwrap()
            .unwrap()
            .published_at_ms
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn real_nats_adapter_polls_publish_and_waits_for_ack_before_stamp() {
    assert_real_nats_ack_ordering("real_adapter_ack", Duration::ZERO).await;
}

#[test]
fn real_nats_adapter_tolerates_delayed_outbox_read_before_publish() {
    // A single occupied blocking worker deterministically queues drain_pass's
    // SQLite read. Delay only that scheduling step, not the JetStream ack.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(assert_real_nats_ack_ordering(
        "real_adapter_delayed_read",
        Duration::from_secs(7),
    ));
}

async fn assert_real_nats_ack_ordering(name: &str, outbox_read_delay: Duration) {
    let (_scratch, store) = test_store(name);
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let key = format!("{:064x}", 1);
    insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        let (url, _auth, mut received, ack, server) =
            loopback_with_deadlines(crate::bounded::HANG_GUARD, crate::bounded::HANG_GUARD).await;
        let (connection, account) = test_connection(url).await;
        let acked = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let publisher = AckObservedPublisher {
            inner: NatsEventPublisher {
                connection,
                stream_name: account.streams().event.clone(),
            },
            acked: acked.clone(),
            started: started.clone(),
        };
        let delayed_worker = if outbox_read_delay.is_zero() {
            None
        } else {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                std::thread::sleep(outbox_read_delay);
            });
            tokio::time::timeout(crate::bounded::HANG_GUARD, started_rx)
                .await
                .expect("delayed outbox worker start deadline")
                .unwrap();
            Some(worker)
        };
        let db = store.clone();
        let task = tokio::spawn(async move { drain_v1_pass(&db, &account, &publisher, 1).await });
        tokio::time::timeout(OUTBOX_DRAIN_DEADLINE, started.notified())
            .await
            .expect("outbox preparation must reach the publisher");
        tokio::time::timeout(crate::bounded::HANG_GUARD, received.recv())
            .await
            .expect("real adapter must send notice")
            .expect("server observes HPUB");
        assert!(!task.is_finished(), "adapter must wait for JetStream ack");
        assert!(published_at(&store, &key).await.is_none());
        ack.notify_one();
        // Observe the transport receipt before waiting for SQLite's durable
        // stamp. Disk latency after an ack is not JetStream ack latency.
        tokio::time::timeout(crate::bounded::HANG_GUARD, acked.notified())
            .await
            .expect("ack completion deadline");
        assert_eq!(
            tokio::time::timeout(OUTBOX_DRAIN_DEADLINE, task)
                .await
                .expect("acknowledged notice stamp deadline")
                .unwrap()
                .unwrap(),
            1
        );
        assert!(published_at(&store, &key).await.is_some());
        if let Some(worker) = delayed_worker {
            tokio::time::timeout(crate::bounded::HANG_GUARD, worker)
                .await
                .expect("delayed outbox worker completion deadline")
                .unwrap();
        }
        server.abort();
    })
    .await
    .expect("real NATS adapter exchange deadline");
}

#[tokio::test]
async fn drain_publishes_to_naming_event_subject_with_headers_and_digest() {
    let (_scratch, store) = test_store("bus_drain_1");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let payload = json!({"id": 42, "name": "test"});
    // A CI job event declares every filter label, so this drain checks all five.
    insert_test_event(
        &store,
        &sub_id,
        key,
        "github_ci_job_failed",
        "owner/repo",
        &payload,
    );

    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();

    let count = drain_v1_pass(&store, &account, &publisher, 10)
        .await
        .expect("drain");
    assert_eq!(count, 1);

    let messages = publisher.published.lock().unwrap().clone();
    assert_eq!(messages.len(), 1);
    let msg = &messages[0];
    assert_eq!(
        msg.subject,
        "ck.box_test.event.plexus.github_ci_job_failed.v1"
    );
    assert_eq!(msg.id, key);

    let canonical = store.canonical_event_by_key(key).unwrap().unwrap();
    assert_eq!(msg.digest.to_string(), canonical.digest);
    assert_eq!(msg.headers.get("kind").unwrap(), "github_ci_job_failed");
    assert_eq!(msg.headers.get("repo").unwrap(), "owner/repo");
    assert_eq!(msg.headers.get("project").unwrap(), "p1");
    assert_eq!(msg.headers.get("pr").unwrap(), "42");
    assert_eq!(msg.headers.get("branch").unwrap(), "main");
    assert_eq!(msg.headers.get("conclusion").unwrap(), "failure");

    // Verify published_at_ms was recorded
    assert!(canonical.published_at_ms.is_some());

    // Subsequent drain pass publishes nothing
    let count2 = drain_v1_pass(&store, &account, &publisher, 10)
        .await
        .expect("drain 2");
    assert_eq!(count2, 0);
    assert_eq!(publisher.published.lock().unwrap().len(), 1);
}

#[test]
fn regression_notice_headers_refuse_all_control_characters() {
    let mut headers = EventHeaders {
        repo: "owner/repo".into(),
        project: None,
        pr: None,
        branch: None,
        conclusion: None,
        ..Default::default()
    };
    for control in ['\r', '\n', '\0', '\t', '\u{7f}', '\u{85}'] {
        headers.project = Some(format!("project{control}injected"));
        assert!(
            notice_headers("github_issue_changed", &headers, None).is_err(),
            "{control:?}"
        );
        headers.project = None;
        headers.repo = format!("repo{control}injected");
        assert!(
            notice_headers("github_issue_changed", &headers, None).is_err(),
            "{control:?}"
        );
        headers.repo = "owner/repo".into();
    }
    headers.project = Some("正常-project".into());
    assert!(notice_headers("github_issue_changed", &headers, None).is_ok());
}

#[tokio::test]
async fn regression_invalid_header_does_not_block_later_notices() {
    let (scratch, store) = test_store("bus_invalid_header");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let bad = format!("{:064x}", 1);
    let good = format!("{:064x}", 2);
    for key in [&bad, &good] {
        insert_test_event(
            &store,
            &sub,
            key,
            "github_issue_changed",
            "owner/repo",
            &json!({}),
        );
    }
    rusqlite::Connection::open(scratch.path())
        .unwrap()
        .execute(
            "UPDATE event_outbox SET project = ?1 WHERE event_key = ?2",
            ["bad\nproject", bad.as_str()],
        )
        .unwrap();
    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    drain_pass(&store, &account, &publisher, 10).await.unwrap();
    {
        let messages = publisher.published.lock().unwrap();
        assert!(messages.iter().all(|m| !m.id.starts_with(&bad)));
        assert!(messages.iter().any(|m| m.id == good));
    }
    drop(store);
    let store = Arc::new(
        PlexusStore::open(&StorageDescriptor {
            module_id: "plexus".into(),
            storage_namespace: "test".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: scratch.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    assert_eq!(store.unpublishable_outbox_count().unwrap(), 1);
    let pending = store.drain_event_outbox_version_after(50, 1, None).unwrap();
    assert!(pending.iter().all(|(event, _)| event.event_key != bad));
    let state = ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store),
    };
    refresh_unpublishable_count(&state).await.unwrap();
    let subc_protocol::session::ModuleControlResponse::HealthCheck { status, .. } =
        state.health.report()
    else {
        panic!("health")
    };
    assert_eq!(status, subc_protocol::session::HealthStatus::Degraded);
}

struct SelectiveRefusal {
    all: bool,
    inner: MockPublisher,
}
#[async_trait]
impl EventPublisher for SelectiveRefusal {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        if self.all || id.starts_with(&format!("{:064x}", 1)) {
            return Err("nats_publish_refused".into());
        }
        self.inner.publish(subject, id, digest, headers).await
    }
}

#[tokio::test]
async fn isolated_refusals_need_three_successful_peer_passes_but_systemic_refusals_never_quarantine(
) {
    for all in [false, true] {
        let (_scratch, store) = test_store(if all {
            "bus_systemic_refusal"
        } else {
            "bus_isolated_refusal"
        });
        let sub = seed_connection_and_subscription(&store, "conn-1");
        insert_test_event(
            &store,
            &sub,
            &format!("{:064x}", 1),
            "github_issue_changed",
            "owner/repo",
            &json!({}),
        );
        let publisher = SelectiveRefusal {
            all,
            inner: MockPublisher::default(),
        };
        let skips = UnpublishableRows::default();
        for pass in 1..=3 {
            insert_test_event(
                &store,
                &sub,
                &format!("{:064x}", pass + 1),
                "github_issue_changed",
                "owner/repo",
                &json!({}),
            );
            assert_eq!(
                drain_pass_skipping(
                    &store,
                    &AccountNames::derive("box_test").unwrap(),
                    &publisher,
                    50,
                    &skips
                )
                .await
                .unwrap_err(),
                "nats_publish_refused"
            );
            assert_eq!(
                store.unpublishable_outbox_count().unwrap(),
                u64::from(!all && pass == 3)
            );
        }
        if !all {
            assert_eq!(publisher.inner.published.lock().unwrap().len(), 6);
        }
    }
    assert_eq!(reconnect_backoff(30), Duration::from_secs(300));
}

/// An outbox row that can never become a notice (here its event has no
/// published declaration, as when a declaration is removed while old rows
/// remain) is skipped and remembered, the pass still succeeds, and later
/// passes read past it to the rows behind it. It must not panic the drain
/// or fail the pass, which held back the whole queue.
#[tokio::test]
async fn an_unpublishable_outbox_row_is_skipped_and_does_not_block_the_queue() {
    let (scratch, store) = test_store("bus_drain_unpublishable");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let bad = "1111111111111111111111111111111111111111111111111111111111111111";
    let good = "2222222222222222222222222222222222222222222222222222222222222222";
    insert_test_event(
        &store,
        &sub_id,
        bad,
        "github_issue_changed",
        "owner/repo",
        &json!({"id": 1}),
    );
    insert_test_event(
        &store,
        &sub_id,
        good,
        "github_issue_changed",
        "owner/repo",
        &json!({"id": 2}),
    );
    rusqlite::Connection::open(scratch.path())
        .unwrap()
        .execute(
            "UPDATE event_outbox SET event_name = 'github_retired_event' WHERE event_key = ?1",
            [bad],
        )
        .unwrap();

    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    let skips = super::UnpublishableRows::default();
    // A batch of one holds only the bad row: it is skipped, not an error.
    let first = super::drain_pass_skipping(&store, &account, &publisher, 1, &skips)
        .await
        .expect("an unpublishable row must not fail the pass");
    assert_eq!(first, 0);
    assert!(skips.len() >= 1, "the bad row is remembered");
    // The next pass reads past it to the good row.
    let second = super::drain_pass_skipping(&store, &account, &publisher, 1, &skips)
        .await
        .expect("second pass");
    assert!(second >= 1, "the row behind the bad one must publish");
    let published: Vec<String> = publisher
        .published
        .lock()
        .unwrap()
        .iter()
        .map(|message| message.id.clone())
        .collect();
    assert!(
        published.iter().any(|id| id.starts_with(good)),
        "{published:?}"
    );
    assert!(
        !published.iter().any(|id| id.starts_with(bad)),
        "{published:?}"
    );
}

#[test]
fn issue_notice_carries_only_its_declared_labels() {
    // A flow filtering issue events on `branch` or `conclusion` would never
    // match, so the issue declaration omits them and the notice must too,
    // even when a producer fills them.
    let headers = notice_headers(
        "github_issue_changed",
        &EventHeaders {
            repo: "Owner/Repo".to_string(),
            project: Some("p1".to_string()),
            pr: Some("42".to_string()),
            branch: Some("main".to_string()),
            conclusion: Some("failure".to_string()),
            ..Default::default()
        },
        None,
    )
    .expect("declared event");
    assert_eq!(
        headers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["kind", "project", "repo"]
    );
    assert_eq!(headers["repo"], "owner/repo");
}

#[tokio::test]
async fn github_agent_header_samples_match_outbox_notices() {
    use plexus_core::event_key::{GITHUB_CI_JOB_FAILED, GITHUB_ISSUE_CHANGED, GITHUB_PR_CHANGED};
    use plexus_core::storage::github_store::GithubHandle;

    let (_scratch, store) = test_store("github-agent-header");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let mut handle = GithubHandle {
        app_handle_id: "sample-app".into(),
        agent_id: "sample-agent".into(),
        app_id: 1,
        installation_id: None,
        credential_reference: "github_app:sample-app".into(),
        credential_generation: 1,
        status: "enabled".into(),
        proven_at: Some(1),
        connection_principal: "direct".into(),
        connection_id: "conn-1".into(),
    };
    store.put_github_handle(&handle).unwrap();
    store
        .bind_github_repo("example-fixtures/bound", "sample-app")
        .unwrap();
    let bound = "Example-Fixtures/Bound";
    let cases = [
        (
            'a',
            "bound-issue.json",
            GITHUB_ISSUE_CHANGED,
            bound,
            Some("sample-agent"),
            Some(true),
            "Bot",
        ),
        (
            'b',
            "bound-pr.json",
            GITHUB_PR_CHANGED,
            bound,
            Some("sample-agent"),
            Some(false),
            "User",
        ),
        (
            'c',
            "unbound-issue.json",
            GITHUB_ISSUE_CHANGED,
            "example-fixtures/unbound",
            None,
            None,
            "Bot",
        ),
        ('d', "", GITHUB_CI_JOB_FAILED, bound, None, None, "Bot"),
        ('e', "", GITHUB_PR_CHANGED, bound, None, None, "Bot"),
    ];
    for (number, (key, _, event, repo, _, _, author_type)) in cases.iter().enumerate() {
        if *key == 'e' {
            // Disable after creating the earlier events but before publishing them.
            // Their header and body must both retain the insertion-time binding.
            handle.status = "disabled".into();
            store.put_github_handle(&handle).unwrap();
        }
        insert_test_event_at(
            &store,
            &sub,
            &key.to_string().repeat(64),
            event,
            repo,
            &json!({"id":number + 1, "number":42, "title":"Synthetic change", "state":"open",
                "user":{"login":"Sample-App[bot]", "type":author_type},
                "created_at":"2026-01-02T03:04:05Z", "updated_at":"2026-01-02T03:04:05Z"}),
            1_767_323_046_123,
        );
    }
    let pending = store.drain_event_outbox_version_after(10, 2, None).unwrap();
    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    let published = super::drain_pass(&store, &account, &publisher, 10)
        .await
        .unwrap();
    assert_eq!(published, cases.len() * 2);
    let messages = publisher.published.lock().unwrap();
    let mut samples = Vec::new();
    for (key, file, event_name, repo, agent, own_author, _) in cases {
        let key = key.to_string().repeat(64);
        let event = &pending
            .iter()
            .find(|(row, _)| row.event_key == key)
            .unwrap()
            .0;
        let body = event.envelope_v2.as_deref().unwrap();
        let envelope: Value = serde_json::from_str(body).unwrap();
        if event_name == GITHUB_CI_JOB_FAILED {
            assert!(envelope.get("author_is_agent_bot").is_none());
        } else {
            assert_eq!(
                envelope.get("author_is_agent_bot"),
                Some(&json!(own_author)),
                "{key}"
            );
        }
        for version in [1, 2] {
            let id = if version == 1 {
                key.clone()
            } else {
                format!("{key}.v2")
            };
            let message = messages.iter().find(|message| message.id == id).unwrap();
            let mut headers = BTreeMap::from([
                ("kind".to_owned(), event_name.to_owned()),
                ("project".to_owned(), "p1".to_owned()),
                ("repo".to_owned(), repo.to_ascii_lowercase()),
            ]);
            if event_name != GITHUB_ISSUE_CHANGED {
                headers.insert("pr".into(), "42".into());
            }
            if event_name == GITHUB_CI_JOB_FAILED {
                headers.insert("branch".into(), "main".into());
                headers.insert("conclusion".into(), "failure".into());
            }
            if let Some(agent) = agent {
                headers.insert("agent".into(), agent.into());
            }
            if version == 2 {
                headers.insert("event_key".into(), key.clone());
            }
            assert_eq!(message.headers, headers, "{id}");
            let stored_body = if version == 1 { &event.body } else { body };
            assert_eq!(
                message.digest.to_string(),
                plexus_core::jcs::sha256_hex(stored_body.as_bytes())
            );
            if version == 2 && !file.is_empty() {
                samples.push((file, json!({"subject":message.subject, "id":message.id,
                    "digest":message.digest.to_string(), "headers":message.headers, "body_bytes":body})));
            }
        }
    }
    crate::test_fixtures::check_captured_samples(
        "github-events-agent-header-v1",
        "PLEXUS_REGENERATE_GITHUB_AGENT_HEADER_SAMPLES",
        samples,
    );
}

/// Fails every notice of the second version of one event.
struct SecondVersionFails(String, MockPublisher);

#[async_trait]
impl EventPublisher for SecondVersionFails {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        if id == format!("{}.v2", self.0) {
            return Err("nats_publish_failed".into());
        }
        self.1.publish(subject, id, digest, headers).await
    }
}

/// Most events go out in two versions, and their row is large. It is written
/// once for both, unless only one of them went out.
#[tokio::test]
async fn two_notices_of_an_event_are_stamped_in_one_write() {
    let (scratch, store) = test_store("bus_one_stamp");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let key = |number: usize| format!("{number:064x}");
    let insert = |number: usize| {
        insert_test_event(
            &store,
            &sub,
            &key(number),
            "github_issue_changed",
            "owner/repo",
            &json!({"number": number}),
        );
    };
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    db.execute_batch(
        "CREATE TABLE stamps(event_key TEXT, v1 INTEGER, v2 INTEGER);
         CREATE TRIGGER note_stamp AFTER UPDATE OF published_at_ms,published_v2_at_ms
         ON event_outbox BEGIN INSERT INTO stamps VALUES (NEW.event_key,
             NEW.published_at_ms IS NOT NULL, NEW.published_v2_at_ms IS NOT NULL); END;",
    )
    .unwrap();
    let stamps = || -> Vec<(String, bool, bool)> {
        let mut read = db
            .prepare("DELETE FROM stamps RETURNING event_key,v1,v2")
            .unwrap();
        let mut rows: Vec<(String, bool, bool)> = read
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        rows.sort();
        rows
    };
    let account = AccountNames::derive("box_test").unwrap();

    insert(1);
    insert(2);
    let publisher = MockPublisher::default();
    let published = drain_pass(&store, &account, &publisher, 10).await;
    assert_eq!(published, Ok(4));
    assert_eq!(stamps(), [(key(1), true, true), (key(2), true, true)]);

    // One version failed. The other one went out, and isn't sent again.
    insert(3);
    let failing = SecondVersionFails(key(3), MockPublisher::default());
    let error = drain_pass(&store, &account, &failing, 10).await;
    assert_eq!(error, Err("nats_publish_failed".into()));
    assert_eq!(stamps(), [(key(3), true, false)]);
    let publisher = MockPublisher::default();
    let published = drain_pass(&store, &account, &publisher, 10).await;
    assert_eq!(published, Ok(1));
    assert_eq!(
        publisher.published.lock().unwrap()[0].id,
        format!("{}.v2", key(3))
    );
    assert_eq!(stamps(), [(key(3), true, true)]);
}

#[tokio::test]
async fn deleted_poison_is_forgotten_after_the_next_complete_sweep() {
    let (scratch, store) = test_store("deleted-poison-sweep");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let bad = "1".repeat(64);
    let good = "2".repeat(64);
    for key in [&bad, &good] {
        insert_test_event(
            &store,
            &sub,
            key,
            "github_issue_changed",
            "owner/repo",
            &json!({"id":key}),
        );
    }
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE event_outbox SET event_name='github_retired_event' WHERE event_key=?1",
            [&bad]
        )
        .unwrap(),
        1
    );
    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    let skips = UnpublishableRows::default();
    drain_pass_skipping(&store, &account, &publisher, 1, &skips)
        .await
        .unwrap();
    assert!(skips.len() > 0, "poison must be remembered before deletion");
    assert_eq!(
        db.execute("DELETE FROM event_outbox WHERE event_key=?1", [&bad])
            .unwrap(),
        1
    );
    // Finish the current sweep, then scan from the beginning so a key
    // observed before its deletion is absent from the next sweep's set.
    for _ in 0..4 {
        drain_pass_skipping(&store, &account, &publisher, 1, &skips)
            .await
            .unwrap();
    }
    assert_eq!(
        skips.len(),
        0,
        "deleted poison must disappear after a complete sweep"
    );
    assert!(publisher
        .published
        .lock()
        .unwrap()
        .iter()
        .any(|message| message.id.starts_with(&good)));
}

#[tokio::test]
async fn v2_notice_digest_hashes_stored_envelope_and_matches_v1_labels() {
    use sha2::Digest;
    let (_scratch, store) = test_store("v2-digest");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let key = "a".repeat(64);
    insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "OWNER/Repo",
        &json!({"number":7}),
    );
    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    assert_eq!(
        super::drain_pass(&store, &account, &publisher, 10)
            .await
            .unwrap(),
        2
    );
    let event = store.canonical_event_by_key(&key).unwrap().unwrap();
    let messages = publisher.published.lock().unwrap();
    assert_eq!(messages.len(), 2);
    assert!(messages[0].subject.ends_with(".v1"));
    assert!(messages[1].subject.ends_with(".v2"));
    assert_eq!(messages[0].id, key);
    assert_eq!(messages[1].id, format!("{key}.v2"));
    assert_eq!(messages[1].headers.get("event_key"), Some(&messages[0].id));
    let mut v2_headers = messages[1].headers.clone();
    v2_headers.remove("event_key");
    assert_eq!(messages[0].headers, v2_headers);
    assert_eq!(messages[0].digest.to_string(), event.digest);
    let expected = format!(
        "{:x}",
        sha2::Sha256::digest(event.envelope_v2.as_ref().unwrap().as_bytes())
    );
    assert_ne!(event.digest, expected);
    assert_eq!(
        messages[1].digest.to_string(),
        expected,
        "v2 notice must hash stored envelope bytes"
    );
    assert_eq!(event.digest_v2.as_ref().unwrap(), &expected);
    assert!(event.published_at_ms.is_some() && event.published_v2_at_ms.is_some());
}

#[tokio::test]
async fn real_nats_stream_stores_both_versions_with_distinct_transport_ids() {
    let (_scratch, store) = test_store("real-v2-stream");
    let sub = seed_connection_and_subscription(&store, "conn-1");
    let key = "c".repeat(64);
    insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "owner/repo",
        &json!({"number":7}),
    );
    // Schema migration and fixture writes are not a JetStream exchange.
    // Start the transport watchdog only once the database is ready.
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
            let data = Scratch::directory("real-v2-nats-data");
            struct Server(std::process::Child);
            impl Drop for Server {
                fn drop(&mut self) {
                    if let Err(error) = crate::bounded::kill_and_wait_within(
                        &mut self.0, crate::bounded::HANG_GUARD, "real JetStream server cleanup deadline",
                    ) {
                        if std::thread::panicking() {
                            tracing::warn!(target: "bus", %error, "real JetStream server cleanup failed");
                        } else {
                            panic!("{error}");
                        }
                    }
                }
            }
            // Unlike the protocol loopback above, this is a real JetStream
            // server: it must enforce stream-wide duplicate suppression.
            let _server = Server(
                std::process::Command::new("nats-server")
                    .args([
                        "--jetstream",
                        "--addr",
                        "127.0.0.1",
                        "--port",
                        "-1",
                        "--store_dir",
                    ])
                    .arg(&*data)
                    .arg("--ports_file_dir")
                    .arg(&*data)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("nats-server must be installed for the JetStream regression test"),
            );
            // The server takes a free port itself and names it in this file. A port
            // chosen here could go to another test before the server has it.
            let url = loop {
                let named = std::fs::read_dir(&*data).unwrap().find_map(|entry| {
                    let path = entry.unwrap().path();
                    path.extension().filter(|kind| *kind == "ports")?;
                    let file: Value = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                    file["nats"][0].as_str().map(str::to_owned)
                });
                if let Some(url) = named {
                    break url;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            let client = async_nats::connect(&url).await.unwrap();
            let (connection, account) = test_connection(url).await;
            let context = async_nats::jetstream::new(client);
            let mut stream = context
                .create_stream(async_nats::jetstream::stream::Config {
                    name: account.streams().event.clone(),
                    subjects: vec![account.event_binding()],
                    duplicate_window: Duration::from_secs(120),
                    ..Default::default()
                })
                .await
                .unwrap();
            let publisher = NatsEventPublisher {
                connection,
                stream_name: account.streams().event.clone(),
            };
            assert_eq!(
                super::drain_pass(&store, &account, &publisher, 10)
                    .await
                    .unwrap(),
                2,
                "both versions must be acknowledged"
            );
            assert_eq!(
                stream.info().await.unwrap().state.messages,
                2,
                "JetStream must store both versions, not silently deduplicate v2"
            );
            let v1 = stream.get_raw_message(1).await.unwrap();
            let v2 = stream.get_raw_message(2).await.unwrap();
            assert!(v1.subject.as_str().ends_with(".v1"));
            assert!(v2.subject.as_str().ends_with(".v2"));
            assert_eq!(v1.headers.get("Nats-Msg-Id").unwrap().as_str(), key);
            assert_eq!(
                v2.headers.get("Nats-Msg-Id").unwrap().as_str(),
                format!("{key}.v2")
            );
            assert!(v1.headers.get("event_key").is_none());
            assert_eq!(
                v2.headers.get("event_key").unwrap().as_str(),
                v1.headers.get("Nats-Msg-Id").unwrap().as_str()
            );
            let event = store.canonical_event_by_key(&key).unwrap().unwrap();
            assert!(event.published_at_ms.is_some() && event.published_v2_at_ms.is_some());
            // Retry the notices that the drain actually stored; receipts must retain
            // the original sequences and no extra entries may reach JetStream.
            for (version, digest, id, sequence) in [
                (1, event.digest.as_str(), key.clone(), 1),
                (2, event.digest_v2.as_deref().unwrap(), format!("{key}.v2"), 2),
            ] {
                let subject = account.event_subject("plexus", &event.event_name, version).unwrap();
                 let mut headers = notice_headers(&event.event_name, &event.headers, event.notice_agent.as_deref()).expect("declared event");
                if version == 2 {
                    headers.insert(plexus_core::event_key::V2_EVENT_KEY_HEADER.into(), key.clone());
                }
                let retry = publisher.publish(&subject, &id, digest.parse().unwrap(), headers).await.unwrap();
                assert!(retry.duplicate(), "NATS adapter must preserve the duplicate receipt");
                assert_eq!(retry.stream_sequence(), sequence);
            }
            assert_eq!(super::drain_pass(&store, &account, &publisher, 10).await.unwrap(), 0);
            assert_eq!(stream.info().await.unwrap().state.messages, 2);
        })
        .await
        .expect("real JetStream v2 exchange deadline");
}

struct FailVersion {
    inner: MockPublisher,
    version: u8,
}
#[async_trait]
impl EventPublisher for FailVersion {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        if subject.ends_with(&format!(".v{}", self.version)) {
            return Err("version unavailable".into());
        }
        self.inner.publish(subject, id, digest, headers).await
    }
}

#[tokio::test]
async fn v1_and_v2_publish_independently_and_retry_only_failed_version() {
    for version in [1, 2] {
        let (_scratch, store) = test_store(&format!("independent-{version}"));
        let sub = seed_connection_and_subscription(&store, "conn-1");
        let key = "b".repeat(64);
        insert_test_event(
            &store,
            &sub,
            &key,
            "github_issue_changed",
            "owner/repo",
            &json!({"number":7}),
        );
        let account = AccountNames::derive("box_test").unwrap();
        let publisher = FailVersion {
            inner: MockPublisher::default(),
            version,
        };
        assert!(super::drain_pass(&store, &account, &publisher, 10)
            .await
            .is_err());
        let event = store.canonical_event_by_key(&key).unwrap().unwrap();
        assert_eq!(event.published_at_ms.is_none(), version == 1);
        assert_eq!(event.published_v2_at_ms.is_none(), version == 2);
        assert_eq!(
            publisher.inner.published.lock().unwrap().len(),
            1,
            "healthy version must still publish"
        );
        assert_eq!(
            store.drain_event_outbox_version(10, version).unwrap().len(),
            1
        );
        assert_eq!(
            store
                .drain_event_outbox_version(10, 3 - version)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            super::drain_pass(&store, &account, &publisher.inner, 10)
                .await
                .unwrap(),
            1
        );
        assert_eq!(publisher.inner.published.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn publish_failure_backs_off_and_does_not_stamp_published_at() {
    let (_scratch, store) = test_store("bus_drain_2");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let key = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let payload = json!({"test": true});
    insert_test_event(
        &store,
        &sub_id,
        key,
        "github_issue_changed",
        "owner/repo",
        &payload,
    );

    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();
    *publisher.fail_with.lock().unwrap() = Some("nats publish failed".to_string());

    let res = drain_v1_pass(&store, &account, &publisher, 10).await;
    assert!(res.is_err());

    // published_at_ms must still be None
    let canonical = store.canonical_event_by_key(key).unwrap().unwrap();
    assert!(canonical.published_at_ms.is_none());

    // Clear error and retry: now it publishes and stamps
    *publisher.fail_with.lock().unwrap() = None;
    let count = drain_v1_pass(&store, &account, &publisher, 10)
        .await
        .expect("drain retry");
    assert_eq!(count, 1);
    let canonical_after = store.canonical_event_by_key(key).unwrap().unwrap();
    assert!(canonical_after.published_at_ms.is_some());
}

#[tokio::test]
async fn restart_between_commit_and_publish_publishes_exactly_once() {
    let (_scratch, store) = test_store("bus_drain_3");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let key = "1111111111111111111111111111111111111111111111111111111111111111";
    insert_test_event(
        &store,
        &sub_id,
        key,
        "github_pr_changed",
        "owner/repo",
        &json!({}),
    );

    let account = AccountNames::derive("box_test").unwrap();
    // First drain after restart
    let publisher1 = MockPublisher::default();
    let count1 = drain_v1_pass(&store, &account, &publisher1, 10)
        .await
        .unwrap();
    assert_eq!(count1, 1);
    assert_eq!(publisher1.published.lock().unwrap().len(), 1);

    // Second drain after restart
    let publisher2 = MockPublisher::default();
    let count2 = drain_v1_pass(&store, &account, &publisher2, 10)
        .await
        .unwrap();
    assert_eq!(count2, 0);
    assert_eq!(publisher2.published.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn kill_after_ack_before_published_at_republishes_same_event_key() {
    let (_scratch, store) = test_store("bus_drain_kill_after_ack");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let key = "2222222222222222222222222222222222222222222222222222222222222222";
    let payload = json!({"kill": "simulation"});
    insert_test_event(
        &store,
        &sub_id,
        key,
        "github_issue_changed",
        "owner/repo",
        &payload,
    );

    let account = AccountNames::derive("box_test").unwrap();
    let publisher = MockPublisher::default();

    // 1. Publish through the mock and receive its simulated ack. Skip the store's
    // published_at_ms write to model a process dying after ack but before marking.
    let events = store.drain_event_outbox(10).unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    let subject = account
        .event_subject("plexus", &event.event_name, 1)
        .unwrap();
    let digest = event.digest.parse::<ContentDigest>().unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("kind".to_string(), event.event_name.clone());
    headers.insert("repo".to_string(), event.headers.repo.to_ascii_lowercase());
    let _ack = publisher
        .publish(&subject, &event.event_key, digest, headers)
        .await
        .unwrap();
    // Leave mark_event_published uncalled to keep the event pending.
    let canonical = store.canonical_event_by_key(key).unwrap().unwrap();
    assert!(canonical.published_at_ms.is_none());

    // 2. On restart / next drain pass: re-publishes with the SAME event_key
    let count = drain_v1_pass(&store, &account, &publisher, 10)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // The non-deduplicating mock records publish attempts, not stream entries.
    // Both attempts must carry the same immutable id, digest, and subject.
    let published_msgs = publisher.published.lock().unwrap().clone();
    assert_eq!(published_msgs.len(), 2);
    assert_eq!(published_msgs[0].id, key);
    assert_eq!(published_msgs[1].id, key);
    assert_eq!(published_msgs[0].digest, published_msgs[1].digest);
    assert_eq!(published_msgs[0].subject, published_msgs[1].subject);

    // And now published_at_ms is recorded
    let canonical_after = store.canonical_event_by_key(key).unwrap().unwrap();
    assert!(canonical_after.published_at_ms.is_some());

    // 3. Subsequent pass publishes nothing
    let count3 = drain_v1_pass(&store, &account, &publisher, 10)
        .await
        .unwrap();
    assert_eq!(count3, 0);
}

#[derive(Clone)]
struct MemoryPublisher(cortexkit_bus_inmemory::InMemoryBus);

#[async_trait]
impl EventPublisher for MemoryPublisher {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        Stream::publish(&self.0, subject, id, digest, headers)
            .await
            .map_err(|error| error.to_string())
    }
}

#[tokio::test]
async fn duplicate_retry_after_publish_before_stamp_finishes_both_versions() {
    use cortexkit_bus_inmemory::{InMemoryBus, InMemoryConfig};
    use cortexkit_bus_trait::{DurableOwner, StreamCursor};

    const CHILD: &str = "PLEXUS_DUPLICATE_RETRY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Prepare the durable fixture before timing the diagnostic child.
        // The child reopens it to exercise the real restart/retry path.
        // Its 30-second execution deadline then covers retry and diagnostics,
        // rather than cold schema creation.
        let (scratch, store) = test_store("duplicate-crash-retry");
        let sub = seed_connection_and_subscription(&store, "conn-1");
        insert_test_event(
            &store,
            &sub,
            &"d".repeat(64),
            "github_issue_changed",
            "owner/repo",
            &json!({"number":7}),
        );
        drop(store);
        let output = crate::bounded::child_output(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "bus::tests::duplicate_retry_after_publish_before_stamp_finishes_both_versions",
                    "--nocapture",
                ])
                .env(CHILD, scratch.path()),
            "duplicate retry diagnostic child",
        )
        .unwrap();
        assert!(
            output.status.success(),
            "duplicate retry child failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("outbox notice retry acknowledged"))
            .collect();
        assert_eq!(
            lines.len(),
            2,
            "duplicate retry diagnostic missing: {stderr}"
        );
        let key = "d".repeat(64);
        for (line, version, id, sequence) in [
            (lines[0], 1, key.clone(), 1),
            (lines[1], 2, format!("{key}.v2"), 2),
        ] {
            let parsed = cortexkit_log::parse_line(line)
                .expect("fleet-formatted duplicate retry diagnostic");
            assert_eq!(parsed.level, cortexkit_log::ParsedLevel::Debug);
            assert_eq!(parsed.logger, "plexus.bus");
            assert!(line.ends_with(&format!(
                    "outbox notice retry acknowledged subject=ck.box_test.event.plexus.github_issue_changed.v{version} notice_id={id} event_key={key} stream_sequence={sequence}"
                )), "duplicate retry diagnostic identity: {line}");
        }
        return;
    }
    // The log directory is beneath a regular file, forcing the real fleet
    // renderer's stderr fallback without touching operator log directories.
    let mut config =
        cortexkit_log::Config::in_dir("plexus", std::env::current_exe().unwrap().join("logs"));
    config.spec = Some("debug".into());
    let handle = cortexkit_log::init(config).unwrap();
    assert!(handle.fallback_active());

    let store = open_test_store(Path::new(&std::env::var_os(CHILD).unwrap()));
    let key = "d".repeat(64);
    let account = AccountNames::derive("box_test").unwrap();
    let instant = std::time::Instant::now();
    let publisher = MemoryPublisher(InMemoryBus::new_with_deduplication_clock(
        InMemoryConfig::default().with_durable(DurableOwner::Module("plexus")),
        move || instant,
    ));
    let event = store.canonical_event_by_key(&key).unwrap().unwrap();
    for (version, id, digest, sequence) in [
        (1, key.clone(), event.digest.as_str(), 1),
        (
            2,
            format!("{key}.v2"),
            event.digest_v2.as_deref().unwrap(),
            2,
        ),
    ] {
        let subject = account
            .event_subject("plexus", &event.event_name, version)
            .unwrap();
        let mut headers = notice_headers(
            &event.event_name,
            &event.headers,
            event.notice_agent.as_deref(),
        )
        .expect("declared event");
        if version == 2 {
            headers.insert(
                plexus_core::event_key::V2_EVENT_KEY_HEADER.into(),
                key.clone(),
            );
        }
        let first = publisher
            .publish(&subject, &id, digest.parse().unwrap(), headers)
            .await
            .unwrap();
        assert!(!first.duplicate());
        assert_eq!(first.stream_sequence(), sequence);
    }
    // Keep the stream but not the publication stamps, as a restarted publisher
    // would find them after dying between each publish and its database write.
    assert!(event.published_at_ms.is_none() && event.published_v2_at_ms.is_none());
    let restarted = publisher.clone();
    assert_eq!(
        super::drain_pass(&store, &account, &restarted, 10)
            .await
            .unwrap(),
        2
    );
    let stamped = store.canonical_event_by_key(&key).unwrap().unwrap();
    assert!(stamped.published_at_ms.is_some() && stamped.published_v2_at_ms.is_some());
    assert_eq!(
        super::drain_pass(&store, &account, &restarted, 10)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store.canonical_event_by_key(&key).unwrap().unwrap(),
        stamped
    );

    // Read stored deliveries, not a count of publish calls: duplicates must
    // leave exactly one stream entry per version with the original sequence.
    let mut cursor = publisher
        .0
        .consumer(DurableOwner::Module("plexus"))
        .await
        .unwrap();
    for (version, id, digest, sequence) in [
        (1, key.clone(), event.digest.as_str(), 1),
        (
            2,
            format!("{key}.v2"),
            event.digest_v2.as_deref().unwrap(),
            2,
        ),
    ] {
        let delivery = cursor.next().await.unwrap().unwrap();
        assert_eq!(delivery.stream_seq, sequence);
        assert_eq!(delivery.message.id, id);
        assert_eq!(
            delivery.message.subject,
            account
                .event_subject("plexus", &event.event_name, version)
                .unwrap()
        );
        assert_eq!(delivery.message.digest.to_string(), digest);
        cursor.ack().await.unwrap();
    }
    assert!(
        cursor.next().await.unwrap().is_none(),
        "retry must not add stream entries"
    );
}

#[tokio::test]
async fn health_shows_outbox_depth_last_publish_error_and_effective_ci_cadence() {
    let (scratch, store) = test_store("bus_health_metrics");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let key = "3333333333333333333333333333333333333333333333333333333333333333";
    insert_test_event(
        &store,
        &sub_id,
        key,
        "github_issue_changed",
        "owner/repo",
        &json!({"test": 1}),
    );

    // Seed an active CI watch to verify effective CI cadence
    let conn = rusqlite::Connection::open(scratch.path()).unwrap();
    conn.execute_batch(
            "INSERT INTO connections (connection_id, principal, app_key, status, created_at_ms, updated_at_ms)
             VALUES ('conn-actions', 'direct', 'github_actions', 'active', 1, 1);
             INSERT INTO trigger_subscriptions (subscription_id, principal, connection_id, action, cadence_s, cursor_kind, cursor_state, schema_hash, status, created_at_ms)
             VALUES ('ci-watch-1', 'direct', 'conn-actions', 'list_workflow_runs', 360, 'ci_runs', '{}', 'hash', 'active', 1),
                     ('ci-watch-2', 'direct', 'conn-actions', 'list_workflow_runs', 420, 'ci_runs', '{}', 'hash', 'active', 2);
            ",
        ).unwrap();

    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store.clone()),
    });

    state
        .health
        .record_publish_error("nats broker connection refused");
    crate::refresh_store_health(&state, &["direct".into()]);
    let report = current_health(&state);
    let subc_protocol::session::ModuleControlResponse::HealthCheck { metrics, .. } = report else {
        panic!("expected HealthCheck");
    };
    let metrics = metrics.expect("metrics present");

    // 1. Outbox depth is 1
    assert_eq!(metrics["outboxDepth"], 1);
    assert!(metrics.get("outbox_depth").is_none());

    // 2. Last publish error is shown
    assert_eq!(
        metrics["lastPublishError"],
        "nats broker connection refused"
    );

    // 3. The reported CI polling interval is 360 seconds, from the active
    // CI subscription's stored cadence_s above.
    assert_eq!(metrics["effectiveCiCadenceS"], 360);

    state.health.clear_publish_error();
}

#[tokio::test]
async fn outbox_health_refreshes_depth_and_counters_but_samples_overlap_hourly() {
    assert!(
        crate::health::OUTBOX_OVERLAP_INTERVAL >= std::time::Duration::from_secs(3600),
        "the outbox count-and-join must not run on the minute refresh"
    );
    let (scratch, store) = test_store("bus_outbox_health_cache");
    let sub_id = seed_connection_and_subscription(&store, "conn-1");
    let other_sub = seed_connection_and_subscription(&store, "conn-2");
    let key1 = "4444444444444444444444444444444444444444444444444444444444444444";
    let key2 = "5555555555555555555555555555555555555555555555555555555555555555";
    insert_test_event(
        &store,
        &sub_id,
        key1,
        "github_issue_changed",
        "owner/repo",
        &json!({"test": 1}),
    );
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store.clone()),
    });
    let metrics = || state.health.store_metrics.lock().unwrap().clone();
    assert!(metrics().get("overlappingKeyRows").is_none());
    crate::refresh_store_health(&state, &["direct".into()]);
    assert_eq!(metrics()["outboxDepth"], 1);
    assert_eq!(metrics()["overlappingKeyRows"], 0);
    assert_eq!(metrics()["droppedOnUnsubscribe"], 0);
    // The overlap has an existing marker. A different key adds a new marker.
    insert_test_event(
        &store,
        &other_sub,
        key1,
        "github_issue_changed",
        "owner/repo",
        &json!({"test": "overlap"}),
    );
    insert_test_event(
        &store,
        &sub_id,
        key2,
        "github_issue_changed",
        "owner/repo",
        &json!({"test": 2}),
    );
    rusqlite::Connection::open(scratch.path())
        .unwrap()
        .execute(
            "INSERT INTO event_outbox_counters (name,value) VALUES ('dropped_on_unsubscribe',7)
         ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            [],
        )
        .unwrap();
    crate::refresh_store_health(&state, &["direct".into()]);
    assert_eq!(
        metrics()["overlappingKeyRows"],
        0,
        "minute refresh must not pick up a new overlap"
    );
    assert_eq!(
        metrics()["outboxDepth"],
        2,
        "depth must refresh each minute"
    );
    assert_eq!(
        metrics()["droppedOnUnsubscribe"],
        7,
        "counters must refresh each minute"
    );
    {
        let mut cached = state.health.outbox_health.lock().unwrap();
        let sample = cached.overlap.as_mut().expect("a sample must be cached");
        sample.sampled_at -= crate::health::OUTBOX_OVERLAP_INTERVAL;
    }
    crate::refresh_store_health(&state, &["direct".into()]);
    assert_eq!(
        metrics()["overlappingKeyRows"],
        1,
        "an expired overlap sample must refresh from the store"
    );
}

/// The first ten outbox reconnect delays, as the bus computed them before its
/// doubling moved into `plexus_core::backoff`.
#[test]
fn outbox_reconnect_backoff_is_pinned_for_its_first_ten_steps() {
    let steps: Vec<u64> = (0..10).map(|n| reconnect_backoff(n).as_secs()).collect();
    assert_eq!(
        steps,
        [1, 2, 4, 8, 16, 32, 64, 128, 256, 300],
        "backoff step"
    );
    assert_eq!(reconnect_backoff(u32::MAX), Duration::from_secs(300));
}
