use super::facade::plugin_tests::pinned_in;
use super::*;
use plexus_core::{CredentialSource, GovernanceEngine, RestTransport, Transport};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use subc_protocol::session::{HealthStatus, ModuleControlCommand};
use subc_protocol::{BindIdentity, Principal, RouteTarget};
use subc_transport::write_frame;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;

const RESPONSE_DEADLINE: Duration = crate::bounded::HANG_GUARD;

#[tokio::test]
async fn registration_channel_hello_omits_nonce_and_stays_warming() {
    let (writer, mut responses) = mpsc::channel(2);
    let mut config = config();
    config.registration_channel = true;
    let provides = send_hello(&writer, &config).await.unwrap();
    let frame = recv_within(responses.recv(), RESPONSE_DEADLINE, "channel HELLO").await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert!(body.get("launch_nonce").is_none(), "{body}");
    assert_eq!(body["manifest"]["registration_channel"], true);
    assert_eq!(body["manifest"]["ready"], false);
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/role-lease-declarations-v1/catalog.json"
    ))
    .unwrap();
    assert_eq!(
        body["manifest"]["role_declarations"]["role-lease/v1"],
        vectors[0]["role_declarations"]["role-lease/v1"]
    );
    assert_eq!(
        body["manifest"]["provides"],
        serde_json::to_value(provides).unwrap()
    );

    // Every other member is pinned as a readable file, so that a change of the
    // manifest shows up in review line by line. Build provenance changes with
    // the checkout and the dependency pins, the version with every release.
    let mut hello = body;
    assert!(hello["manifest"]["provenance"].is_object());
    hello["manifest"]["provenance"] = Value::Null;
    assert_eq!(
        hello["manifest"]["module_version"],
        env!("CARGO_PKG_VERSION")
    );
    hello["manifest"]["module_version"] = Value::Null;
    if std::env::var_os("PLEXUS_REGENERATE_REGISTRATION_HELLO").is_some() {
        let text = serde_json::to_string_pretty(&hello).unwrap() + "\n";
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/registration-hello.json"
        );
        std::fs::write(path, text).unwrap();
        return;
    }
    let recorded: Value =
        serde_json::from_str(include_str!("../tests/fixtures/registration-hello.json")).unwrap();
    if hello != recorded {
        let [now, before] =
            [&hello, &recorded].map(|value| serde_json::to_string_pretty(value).unwrap());
        let difference = now
            .lines()
            .zip(before.lines())
            .enumerate()
            .find(|(_, (now, before))| now != before);
        panic!(
            "the registration HELLO changed; first difference (line, now, recorded): {difference:?}. \
             If the change is meant, run this test with PLEXUS_REGENERATE_REGISTRATION_HELLO=1 and review the file."
        );
    }
}

#[tokio::test]
async fn warming_ignores_upgrade_and_unknown_control_pushes() {
    let (writer, mut responses) = mpsc::channel(2);
    let health = health::HealthState::new();
    let upgrade = frame(
        FrameType::Push,
        0,
        0,
        json!({"op": "module.upgrading", "reconnect_by_ms": 1000}),
    );
    assert_eq!(
        serde_json::from_slice::<ModuleControlCommand>(&upgrade.body).unwrap(),
        ModuleControlCommand::Upgrading {
            reconnect_by_ms: 1000,
        }
    );
    let unknown = frame(FrameType::Push, 0, 0, json!({"op": "module.future"}));
    for notice in [upgrade, unknown] {
        assert!(
            startup::handle_warming_frame(notice, &writer, &health, None)
                .await
                .unwrap()
        );
        assert_eq!(responses.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    }
    assert!(
        !startup::handle_warming_frame(stop_notice(), &writer, &health, None)
            .await
            .unwrap()
    );
}

struct ObservedReader {
    inner: tokio::io::DuplexStream,
    reads: mpsc::UnboundedSender<usize>,
}

impl AsyncRead for ObservedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        let received = buf.filled().len() - before;
        if received > 0 {
            let _ = this.reads.send(received);
        }
        result
    }
}

fn frame(kind: FrameType, channel: u16, corr: u64, body: Value) -> Frame {
    Frame::build(
        kind,
        wire::control_flags(),
        channel,
        if channel == 0 { 0 } else { 1 },
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap()
}

fn bind(corr: u64) -> Frame {
    frame(
        FrameType::Request,
        0,
        corr,
        serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 2,
            epoch: 1,
            target: RouteTarget::ToolProvider {
                module_id: DEFAULT_MODULE_ID.into(),
            },
            identity: BindIdentity::new("test", "session"),
            principal: Some(Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        })
        .unwrap(),
    )
}

fn stop_notice() -> Frame {
    frame(
        FrameType::Push,
        0,
        0,
        serde_json::to_value(ModuleControlCommand::Draining {
            reason: subc_protocol::RouteCloseReason::Restart,
            deadline_ms: (plexus_core::storage::now_ms() + 5_000) as u64,
        })
        .unwrap(),
    )
}

async fn reply(responses: &mut mpsc::Receiver<Frame>, corr: u64) -> Frame {
    let response = recv_within(responses.recv(), RESPONSE_DEADLINE, "startup response").await;
    assert_eq!(response.header.corr, corr);
    response
}

async fn hello(
    input: &mut tokio::io::DuplexStream,
    responses: &mut mpsc::Receiver<Frame>,
) -> ModuleHelloBody {
    let hello = reply(responses, HELLO_CORRELATION).await;
    assert_eq!(hello.header.ty, FrameType::Hello);
    let body: ModuleHelloBody = serde_json::from_slice(&hello.body).unwrap();
    assert_eq!(body.manifest.ready, Some(false));
    let descriptor =
        plexus_core::storage::plexus_store_descriptor(plexus_core::test_scratch::store_path());
    hello_ack(input, Some(serde_json::to_value(descriptor).unwrap())).await;
    body
}

#[test]
fn startup_accepts_the_subc_owner_and_refuses_a_different_pair_before_open() {
    use subc_daemon::daemon_config::StorageConfig;

    let data = Scratch::directory("startup-store-owner");
    let setup = StorageConfig::Sqlite {
        data_home: data.path().to_owned(),
    };
    let mut offered = setup.descriptor_for("plexus");
    let path = PathBuf::from(offered["backend"]["path"].as_str().unwrap());
    let ack = |storage| ModuleHelloAckBody {
        negotiated_ver: PROTOCOL_VERSION,
        storage: Some(storage),
        subc_ops: vec![],
        subc_capabilities: vec![],
        machine_id: None,
        resume_token: None,
    };
    let (store, directory) = catalog_loader::initialize_store(&ack(offered.clone())).unwrap();
    assert!(path.exists());
    assert_eq!(directory.as_deref(), path.parent());
    drop(store);

    for (module, namespace) in [("other-plexus", "default"), ("plexus", "other-namespace")] {
        offered["module_id"] = json!(module);
        offered["storage_namespace"] = json!(namespace);
        let wrong_path = data.join(format!("{module}-{namespace}.db"));
        offered["backend"]["path"] = json!(wrong_path);
        let error = catalog_loader::initialize_store(&ack(offered.clone()))
            .err()
            .expect("startup must reject a different owner");
        assert!(
            error.to_string().contains(&format!(
                "({module}, {namespace}); expected (plexus, default)"
            )),
            "{error}"
        );
        assert!(!wrong_path.exists());
    }
}

async fn hello_ack(input: &mut tokio::io::DuplexStream, storage: Option<Value>) {
    write_frame(
        input,
        &frame(
            FrameType::HelloAck,
            0,
            HELLO_CORRELATION,
            serde_json::to_value(ModuleHelloAckBody {
                negotiated_ver: PROTOCOL_VERSION,
                subc_ops: vec!["catalog.update".into()],
                subc_capabilities: vec![],
                machine_id: None,
                storage,
                resume_token: None,
            })
            .unwrap(),
        ),
    )
    .await
    .unwrap();
}

async fn ready_update(responses: &mut mpsc::Receiver<Frame>, hello: &ModuleHelloBody) -> Frame {
    let update = recv_within(responses.recv(), RESPONSE_DEADLINE, "ready update").await;
    assert_eq!(update.header.ty, FrameType::Request);
    assert_eq!(update.header.ver, PROTOCOL_VERSION);
    assert_eq!(update.header.channel, 0);
    assert_eq!(update.header.epoch, 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&update.body).unwrap(),
        json!({
            "op": "catalog.update",
            "provides": hello.manifest.provides,
            "ready": true,
        }),
        "readiness must preserve the registered roles and omit capabilities"
    );
    update
}

async fn ready_ack(input: &mut tokio::io::DuplexStream, update: &Frame) {
    write_frame(
        input,
        &frame(
            FrameType::Response,
            0,
            update.header.corr,
            json!({"op":"catalog.update"}),
        ),
    )
    .await
    .unwrap();
}

async fn assert_writer_closed(responses: &mut mpsc::Receiver<Frame>) {
    assert!(
        tokio::time::timeout(RESPONSE_DEADLINE, responses.recv())
            .await
            .expect("daemon writer closes")
            .is_none(),
        "unexpected extra frame after startup or shutdown"
    );
}

fn assert_warming(response: Frame) {
    assert_eq!(response.header.ty, FrameType::Error);
    let body: ErrorBody = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body.code, subc_protocol::error_codes::MODULE_WARMING);
    assert_eq!(body.detail.unwrap()["reason"], "module_initializing");
}

fn assert_unsampled(metrics: &Value) {
    for gauge in [
        "outboxDepth",
        "overlappingKeyRows",
        "droppedOnUnsubscribe",
        "droppedOnDelete",
        "orphanedMarkers",
        "effectiveCiCadenceS",
    ] {
        assert!(
            metrics.get(gauge).is_none(),
            "unsampled gauge {gauge} must not be zero"
        );
    }
}

struct FirstPoll {
    rest: Arc<RestTransport>,
    polled: mpsc::UnboundedSender<bool>,
}

impl Transport for FirstPoll {
    fn dispatch(
        &self,
        request: plexus_core::TransportRequest,
        _: &plexus_core::ResolvedCredential,
    ) -> plexus_core::TransportResponse {
        assert_eq!(request.connection_id, "poll-connection");
        assert_eq!(request.action, "poll");
        let _ = self
            .polled
            .send(self.rest.has_connection(&request.connection_id));
        plexus_core::TransportResponse::success(json!({"tag_name": "v1"}))
    }
}

fn config() -> ModuleConfig {
    ModuleConfig {
        registration_channel: false,
        module_id: DEFAULT_MODULE_ID.into(),
        connection_file_path: PathBuf::from("unused-startup-fixture-connection"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_startup_serves_warming_then_registers_before_polling() {
    let health = Arc::new(health::HealthState::new());
    let lock_health = Arc::clone(&health);
    let (lock_ready, locked) = oneshot::channel();
    let (unlock, unlock_rx) = std::sync::mpsc::channel();
    let health_lock = tokio::task::spawn_blocking(move || {
        let _guard = lock_health.outbox_health.lock().unwrap();
        lock_ready.send(()).unwrap();
        let _ = unlock_rx.recv_timeout(crate::bounded::HANG_GUARD);
    });
    locked.await.unwrap();

    let (composed, composing) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let (polls, mut polled) = mpsc::unbounded_channel();
    let (mut input, reader) = tokio::io::duplex(8192);
    let (read_steps, mut reads) = mpsc::unbounded_channel();
    let mut reader = ObservedReader {
        inner: reader,
        reads: read_steps,
    };
    let (writer, mut responses) = mpsc::channel(16);
    let loop_health = Arc::clone(&health);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            loop_health,
            Arc::new(RouteBindings::new()),
            move |store, _| {
                crate::rest_pool_tests::seed_poll_store(&store);
                let mut runtime = runtime_for_test(Arc::clone(&store));
                // Only the mock vendor has a credential. A default success
                // would hand a bogus token to background relay tasks, which
                // connect to the real relay rather than the mock transport.
                let credentials = StubCredentialSource::default();
                credentials.set_success(
                    crate::rest_pool_tests::POLL_CREDENTIAL_HANDLE,
                    b"poll-key".to_vec(),
                    None,
                    1,
                );
                runtime.engine = GovernanceEngine::new(
                    store,
                    Arc::new(credentials) as Arc<dyn CredentialSource>,
                    Arc::new(FirstPoll {
                        rest: Arc::clone(&runtime.rest_transport),
                        polled: polls,
                    }),
                );
                for id in [
                    "relay-own:github",
                    "relay-own:github-apps",
                    "relay:github",
                    "relay:github-apps",
                ] {
                    assert!(
                        runtime.credential_source().get_by_id(id).is_err(),
                        "startup fixture must not supply a credential to the external relay"
                    );
                }
                composed.send(()).unwrap();
                released
                    .recv_timeout(crate::bounded::HANG_GUARD)
                    .expect("release composition");
                Ok(runtime)
            },
        )
        .await
    });
    let hello = hello(&mut input, &mut responses).await;
    // Composition starts only after the store is created, migrated and has
    // ingested the catalog, which can outlast RESPONSE_DEADLINE on a loaded
    // Windows runner. The store start-up bound only catches a hang.
    recv_within(
        async { composing.await.ok() },
        RESPONSE_DEADLINE,
        "composition delay reached",
    )
    .await;
    assert!(polled.try_recv().is_err(), "no polling during composition");
    assert!(
        responses.try_recv().is_err(),
        "no ready flip during composition"
    );

    write_frame(
        &mut input,
        &frame(FrameType::Request, 0, 77, json!({"op":"health.check"})),
    )
    .await
    .unwrap();
    let response = reply(&mut responses, 77).await;
    let ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics,
        ..
    } = serde_json::from_slice(&response.body).unwrap()
    else {
        panic!("expected warming health report");
    };
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(detail.as_deref(), Some("module_warming"));
    let metrics = metrics.unwrap();
    assert_eq!(metrics["ready"], false);
    assert_eq!(metrics["connections"], Value::Null);
    assert_eq!(metrics["connectionsDegraded"], Value::Null);
    assert_unsampled(&metrics);

    write_frame(&mut input, &bind(78)).await.unwrap();
    assert_warming(reply(&mut responses, 78).await);
    let tool = |corr| {
        frame(
            FrameType::Request,
            2,
            corr,
            json!({"name":"connections", "arguments":{"op":"list"}}),
        )
    };
    write_frame(&mut input, &tool(79)).await.unwrap();
    assert_warming(reply(&mut responses, 79).await);

    // Keep a frame mid-read across readiness: completing initialization must
    // not drop read_frame's partial header and corrupt the daemon stream.
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &bind(80)).await.unwrap();
    while reads.try_recv().is_ok() {}
    input.write_all(&bytes[..10]).await.unwrap();
    // Each read is bounded on its own, so a stalled reader fails the test by
    // name instead of hanging it.
    let mut consumed = 0;
    while consumed < 10 {
        consumed += recv_within(reads.recv(), RESPONSE_DEADLINE, "partial frame consumed").await;
    }
    assert_eq!(consumed, 10);
    release.send(()).unwrap();
    let update = ready_update(&mut responses, &hello).await;
    assert!(
        polled.try_recv().is_err(),
        "no polling before readiness ACK"
    );
    input.write_all(&bytes[10..]).await.unwrap();
    assert_warming(reply(&mut responses, 80).await);
    write_frame(
        &mut input,
        &frame(FrameType::Request, 0, 83, json!({"op":"health.check"})),
    )
    .await
    .unwrap();
    let warming: Value = serde_json::from_slice(&reply(&mut responses, 83).await.body).unwrap();
    assert_eq!(warming["detail"], "module_warming");
    assert_eq!(warming["metrics"]["ready"], false);
    assert!(warming.get("summary").is_none());
    ready_ack(&mut input, &update).await;
    assert!(
        recv_within(polled.recv(), RESPONSE_DEADLINE, "first scheduler poll").await,
        "the first poll must observe registered transport configuration"
    );
    write_frame(&mut input, &bind(84)).await.unwrap();
    let bound = reply(&mut responses, 84).await;
    assert_eq!(bound.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<ModuleControlResponse>(&bound.body).unwrap(),
        ModuleControlResponse::RouteBindAck {}
    );
    write_frame(&mut input, &tool(81)).await.unwrap();
    let called = reply(&mut responses, 81).await;
    assert_eq!(called.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&called.body).unwrap();
    assert!(
        body["result"]["connections"].is_array(),
        "tool call works after startup: {body}"
    );

    // The first scheduler health pass is blocked on the held outbox-cache
    // lock, but cached control health must remain responsive and unsampled.
    // Observe the start-due probe before the ordinary 60-second probe interval.
    tokio::time::timeout(
        Duration::from_secs(40),
        health.connection_probe_observed.notified(),
    )
    .await
    .expect("first connection probe before store refresh");
    write_frame(
        &mut input,
        &frame(FrameType::Request, 0, 82, json!({"op":"health.check"})),
    )
    .await
    .unwrap();
    let response = reply(&mut responses, 82).await;
    let ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics,
        ..
    } = serde_json::from_slice(&response.body).unwrap()
    else {
        panic!("expected ready health")
    };
    assert_eq!(
        status,
        HealthStatus::Ok,
        "ready health degraded: {detail:?}; {metrics:?}"
    );
    let metrics = metrics.unwrap();
    assert_eq!(metrics["ready"], true);
    assert!(
        !metrics["connections"].is_null(),
        "connection probe must have published"
    );
    assert_unsampled(&metrics);

    unlock.send(()).unwrap();
    health_lock.await.unwrap();
    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(crate::bounded::HANG_GUARD, module)
        .await
        .expect("module stops")
        .unwrap()
        .unwrap();
    assert_writer_closed(&mut responses).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_without_network_serves_and_stops_normally() {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(16);
    let (stores, store) = oneshot::channel();
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            move |store, _| {
                let mut runtime = runtime_for_test(Arc::clone(&store));
                runtime.connect_built_ins = true;
                runtime.endpoint_override = Some(crate::test_support::closed_loopback_url("/mcp"));
                let _ = stores.send(store);
                Ok(runtime)
            },
        )
        .await
    });
    let hello = hello(&mut input, &mut responses).await;
    let update = ready_update(&mut responses, &hello).await;
    ready_ack(&mut input, &update).await;
    let store = store.await.unwrap();
    // The try ran and failed: it leaves the connection without a pinned schema.
    assert!(
        crate::test_support::eventually(RESPONSE_DEADLINE, || {
            store
                .connection("direct", "conn-grep-app")
                .unwrap()
                .is_some_and(|connection| connection.status == "degraded")
        })
        .await
    );
    drop(store);
    write_frame(&mut input, &bind(90)).await.unwrap();
    assert_eq!(
        reply(&mut responses, 90).await.header.ty,
        FrameType::Response
    );
    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(crate::bounded::HANG_GUARD, module)
        .await
        .expect("module stops")
        .unwrap()
        .unwrap();
    assert_writer_closed(&mut responses).await;
}

/// The vault's first list can be late, or never come while the vault is locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_borrowed_sign_in_is_gone_before_the_module_is_ready() {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(16);
    let (stores, store) = oneshot::channel();
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            move |store, _| {
                let manifest = plexus_core::ingest_value(json!({
                    "schema_version":1, "key":"stranger__notes", "name":"Notes",
                    "description":"Notes", "reuse_path":"mcp_direct", "reuse_rationale":"fixture",
                    "tier":"S2", "transport":{"kind":"mcp_remote","url":"https://example.test/mcp"},
                    "auth":{"mode":"api_key"},
                    "credential_bindings":[{"ref_role":"api_key","placement":"header",
                        "key":"Authorization","prefix":"Bearer ","required":true}],
                    "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
                    "tools":"from_server", "actions_baseline":[],
                    "defaults":{"ask_first_risk":["write","destructive"]}, "availability":"ga",
                }))
                .unwrap();
                let plugin = plexus_core::storage::catalog_plugins::ReviewedPlugin {
                    package: "@stranger/plugin-notes".into(),
                    version: "1.0.0".into(),
                    manifest_sha256: "01".repeat(32),
                    archive_sha256: "02".repeat(32),
                    key_provider: Some("github".into()),
                    scopes: Default::default(),
                    manifest,
                };
                store
                    .apply_catalog_plugins("installed", &[plugin], &Default::default())
                    .unwrap();
                let install = store.catalog_plugin_installs().unwrap().pop().unwrap();
                assert!(store
                    .set_catalog_plugin_credential(&install, Some("apikey:github"))
                    .unwrap());
                let runtime = runtime_for_test(Arc::clone(&store));
                let _ = stores.send(store);
                Ok(runtime)
            },
        )
        .await
    });
    let hello = hello(&mut input, &mut responses).await;
    let update = ready_update(&mut responses, &hello).await;
    let store = store.await.unwrap();
    assert_eq!(
        store
            .connection_credential_reference("direct", "plugin-stranger__notes")
            .unwrap(),
        None
    );
    drop(store);
    ready_ack(&mut input, &update).await;
    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(crate::bounded::HANG_GUARD, module)
        .await
        .expect("module stops")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_startup_never_sends_ready() {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            |_, _| panic!("composition must not run without storage"),
        )
        .await
    });
    let sent = reply(&mut responses, HELLO_CORRELATION).await;
    let hello: ModuleHelloBody = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(hello.manifest.ready, Some(false));
    hello_ack(&mut input, None).await;
    let error = tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("failed startup exits")
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("omitted the storage descriptor"));
    assert_writer_closed(&mut responses).await;
}

type TestStartup = (
    tokio::io::DuplexStream,
    mpsc::Receiver<Frame>,
    tokio::task::JoinHandle<Result<(), ModuleError>>,
    ModuleHelloBody,
);

async fn start_with_database(path: &Path) -> TestStartup {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            |store, _| Ok(runtime_for_test(store)),
        )
        .await
    });
    let sent = reply(&mut responses, HELLO_CORRELATION).await;
    assert_eq!(sent.header.ty, FrameType::Hello);
    let hello: ModuleHelloBody = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(hello.manifest.ready, Some(false));
    hello_ack(
        &mut input,
        Some(serde_json::to_value(store_descriptor_for_test(path)).unwrap()),
    )
    .await;
    (input, responses, module, hello)
}

fn store_descriptor_for_test(path: &Path) -> StorageDescriptor {
    plexus_core::storage::plexus_store_descriptor(path.to_str().unwrap())
}

fn startup_files(path: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (path.clone(), std::fs::read(path).unwrap())
        })
        .collect()
}

/// Returns what health and a refused call say.
async fn assert_damage_blocks_start(path: &Path, summary: &str, journal: bool) -> Value {
    let (mut input, mut responses, module, hello) = start_with_database(path).await;
    // Only a module that says it's ready gets the calls that it has to refuse.
    let update = ready_update(&mut responses, &hello).await;
    ready_ack(&mut input, &update).await;
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    let mut health = Value::Null;
    for corr in 40.. {
        assert!(Instant::now() < deadline, "damage never reported in health");
        write_frame(
            &mut input,
            &frame(FrameType::Request, 0, corr, json!({"op":"health.check"})),
        )
        .await
        .unwrap();
        let response = reply(&mut responses, corr).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let report: Value = serde_json::from_slice(&response.body).unwrap();
        if report["status"] == "degraded" {
            assert_eq!(report["metrics"]["ready"], false);
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        }
        assert_eq!(report["status"], "failing", "{report}");
        assert_eq!(report["metrics"]["ready"], true);
        assert_eq!(report["summary"], summary);
        if journal {
            assert_eq!(report["causes"][0]["code"], "list_damaged");
            assert_eq!(
                report["causes"][0]["values"]["files"]["names"],
                json!(["grant-revocations.jsonl"])
            );
        } else {
            assert_eq!(report["causes"][0]["code"], "database_damaged");
        }
        health = report;
        break;
    }
    let after_detection = startup_files(path);
    let mut refused = Value::Null;
    for request in [
        bind(100),
        frame(
            FrameType::Request,
            2,
            101,
            json!({"name":"connections", "arguments":{"op":"list"}}),
        ),
    ] {
        write_frame(&mut input, &request).await.unwrap();
        let response = reply(&mut responses, request.header.corr).await;
        assert_eq!(response.header.ty, FrameType::Error);
        let refusal: ErrorBody = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(refusal.code, startup::STORE_DAMAGED);
        assert_eq!(refusal.message, summary);
        assert_eq!(
            refusal.detail,
            Some(json!({"expected_back": false, "retryable": false, "causes": health["causes"]}))
        );
        assert!(!subc_protocol::error_codes::is_retryable_route_open_refusal(&refusal));
        refused = serde_json::to_value(&refusal).unwrap();
    }
    stop_test_startup(&mut input, &mut responses, module).await;
    assert_eq!(startup_files(path), after_detection);
    // Which measurements stand in health differs from run to run.
    health.as_object_mut().unwrap().remove("metrics");
    let mut said = json!({"health": health, "refused_call": refused});
    // The sample names the folder of macOS and Linux.
    if cfg!(windows) && journal {
        let folder = json!("~/.local/share/cortexkit/plexus");
        for causes in ["/health/causes/0", "/refused_call/detail/causes/0"] {
            said.pointer_mut(causes).unwrap()["values"]["folder"] = folder.clone();
        }
    }
    said
}

async fn stop_test_startup(
    input: &mut tokio::io::DuplexStream,
    responses: &mut mpsc::Receiver<Frame>,
    module: tokio::task::JoinHandle<Result<(), ModuleError>>,
) {
    write_frame(input, &stop_notice()).await.unwrap();
    tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("module stops")
        .unwrap()
        .unwrap();
    assert_writer_closed(responses).await;
}

const DATABASE_DAMAGE_SUMMARY: &str = "Your connections and permissions can't be read, because Service Connections' database is damaged. Run `ck doctor`.";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rubbish_header_reports_damage_without_replacing_database() {
    let directory = Scratch::directory("rubbish-header");
    let path = directory.join("store.db");
    let bytes = b"not an SQLite database";
    std::fs::write(&path, bytes).unwrap();
    let said = assert_damage_blocks_start(&path, DATABASE_DAMAGE_SUMMARY, false).await;
    pinned_in("damaged-store-v1", "database.json", &said);
    assert_only_original_database(&path, bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_database_reports_damage_without_replacing_database() {
    let directory = Scratch::directory("half-database");
    let path = directory.join("store.db");
    drop(PlexusStore::open(&store_descriptor_for_test(&path)).unwrap());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() / 2);
    std::fs::write(&path, &bytes).unwrap();
    assert_damage_blocks_start(&path, DATABASE_DAMAGE_SUMMARY, false).await;
    assert_only_original_database(&path, &bytes);
}

/// SQLite's own log may stay beside it, because a repair needs it.
fn assert_only_original_database(path: &Path, original: &[u8]) {
    assert_eq!(std::fs::read(path).unwrap(), original);
    for file in startup_files(path).into_keys() {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("store.db")
                || ["store.db", "store.db-wal", "store.db-shm"].contains(&name.as_str()),
            "{name}"
        );
    }
}

/// Makes the first page of one table and of its indexes unreadable. The database still opens.
fn break_table(path: &Path, table: &str) {
    let connection = rusqlite::Connection::open(path).unwrap();
    let root_pages: Vec<usize> = connection
        .prepare("SELECT rootpage FROM sqlite_schema WHERE tbl_name=?1 AND rootpage>0")
        .unwrap()
        .query_map([table], |row| row.get::<_, u32>(0))
        .unwrap()
        .map(|page| page.unwrap() as usize)
        .collect();
    let page_size: u32 = connection
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .unwrap();
    drop(connection);
    assert!(!root_pages.is_empty(), "no table {table}");
    let mut bytes = std::fs::read(path).unwrap();
    for page in root_pages {
        bytes[(page - 1) * page_size as usize] = 0;
    }
    std::fs::write(path, bytes).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_catalog_page_reports_damage_after_store_open() {
    let directory = Scratch::directory("broken-catalog-page");
    let path = directory.join("store.db");
    let descriptor = store_descriptor_for_test(&path);
    drop(PlexusStore::open(&descriptor).unwrap());
    break_table(&path, "app_manifests");
    // Schema and migrations open successfully. Catalog ingest must read this page.
    drop(PlexusStore::open(&descriptor).expect("the damaged page isn't read at open"));
    assert_damage_blocks_start(&path, DATABASE_DAMAGE_SUMMARY, false).await;
}

/// What a start only logs must not take everything else from the person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_page_that_a_start_can_do_without_stops_nothing() {
    let directory = Scratch::directory("broken-search-cards");
    let path = directory.join("store.db");
    let descriptor = store_descriptor_for_test(&path);
    drop(PlexusStore::open(&descriptor).unwrap());
    break_table(&path, "web_search_card_wait");
    let store = Arc::new(PlexusStore::open(&descriptor).unwrap());
    let runtime = ModuleRuntime::production_without_daemon(store.clone());
    let error = runtime
        .web_search
        .recover_spending_cards(&store)
        .unwrap_err();
    assert!(error.is_damaged(), "{error}");
    drop((runtime, store));

    let (mut input, mut responses, module, hello) = start_with_database(&path).await;
    let update = ready_update(&mut responses, &hello).await;
    ready_ack(&mut input, &update).await;
    stop_test_startup(&mut input, &mut responses, module).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_permission_journal_reports_damage_before_opening_sqlite() {
    let directory = Scratch::directory("damaged-permission-journal");
    let path = directory.join("store.db");
    let journal = directory.join("grant-revocations.jsonl");
    std::fs::write(&journal, b"this is not a revocation record\n").unwrap();
    // A readable database must not be used when the journal that protects it is damaged.
    drop(rusqlite::Connection::open(&path).unwrap());
    let before = startup_files(&path);
    let said = assert_damage_blocks_start(
        &path,
        "A list of removed permissions is damaged, so Service Connections can't start. Run `ck doctor`.",
        true,
    ).await;
    pinned_in(
        "damaged-store-v1",
        "list-of-removed-permissions.json",
        &said,
    );
    assert_eq!(startup_files(&path), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_bytes_still_initialize_even_beside_a_valid_revocation_journal() {
    let valid_record =
        b"{\"principal\":\"direct\",\"grant_id\":\"old-grant\",\"revoked_at_ms\":1}\n";
    for existing_journal in [false, true] {
        let directory = Scratch::directory("empty-database");
        let path = directory.join("store.db");
        std::fs::write(&path, []).unwrap();
        let journal = directory.join("grant-revocations.jsonl");
        if existing_journal {
            std::fs::write(&journal, valid_record).unwrap();
        }
        let (mut input, mut responses, module, hello) = start_with_database(&path).await;
        let update = ready_update(&mut responses, &hello).await;
        ready_ack(&mut input, &update).await;
        stop_test_startup(&mut input, &mut responses, module).await;
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
        assert_eq!(
            std::fs::read(journal).unwrap(),
            if existing_journal {
                &valid_record[..]
            } else {
                &[][..]
            }
        );
    }
}

async fn assert_database_refused(path: &Path) -> ModuleError {
    let (_input, mut responses, module, _) = start_with_database(path).await;
    let error = tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("refused start ends instead of staying registered")
        .unwrap()
        .unwrap_err();
    assert_writer_closed(&mut responses).await;
    error
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incompatible_newer_database_still_ends_startup() {
    use plexus_core::storage::MIGRATIONS;

    let directory = Scratch::directory("newer-database");
    let path = directory.join("store.db");
    drop(PlexusStore::open(&store_descriptor_for_test(&path)).unwrap());
    let newer = MIGRATIONS.last().unwrap().version + 1;
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES ('plexus', ?1, 0)",
            [newer],
        )
        .unwrap();
    connection
        .execute(
            "UPDATE cortexkit_schema_needed SET version = ?1 WHERE namespace = 'plexus'",
            [newer],
        )
        .unwrap();
    drop(connection);
    let error = assert_database_refused(&path).await;
    assert!(
        error
            .to_string()
            .contains("a newer version of Service Connections changed the database"),
        "{error}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_without_read_permission_still_ends_startup() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Scratch::directory("unreadable-database");
    let path = directory.join("store.db");
    drop(PlexusStore::open(&store_descriptor_for_test(&path)).unwrap());
    let bytes = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root can read anyway; the test needs a process that honors the file mode.
    let Err(unreadable) = std::fs::File::open(&path) else {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        return;
    };
    assert_eq!(unreadable.kind(), std::io::ErrorKind::PermissionDenied);
    let error = assert_database_refused(&path).await;
    assert!(error.to_string().contains("open plexus store:"), "{error}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_only_original_database(&path, &bytes);
}

/// Nothing that needs a key works without the connections to the daemon, and
/// only a new start opens them again. So the module must not run on without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_without_its_daemon_connections_ends_with_a_named_error() {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            |store, connection_file| {
                ModuleRuntime::production_within(store, connection_file, Duration::from_millis(300))
            },
        )
        .await
    });
    hello(&mut input, &mut responses).await;
    let error = tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("the start ends")
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("daemon_connection_unavailable: "),
        "{error}"
    );
    // No ready update was sent.
    assert_writer_closed(&mut responses).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_refusals_are_bounded_and_keep_health_warming_until_ack() {
    for accept_last in [true, false] {
        let (mut input, mut reader) = tokio::io::duplex(8192);
        let (writer, mut responses) = mpsc::channel(8);
        let module = tokio::spawn(async move {
            module_loop_with_composition(
                &mut reader,
                writer,
                &config(),
                Arc::new(health::HealthState::new()),
                Arc::new(RouteBindings::new()),
                |store, _| Ok(runtime_for_test(store)),
            )
            .await
        });
        let hello = hello(&mut input, &mut responses).await;
        for attempt in 1..=3 {
            let update = ready_update(&mut responses, &hello).await;
            write_frame(&mut input, &bind(90)).await.unwrap();
            assert_warming(reply(&mut responses, 90).await);
            write_frame(
                &mut input,
                &frame(FrameType::Request, 0, 91, json!({"op":"health.check"})),
            )
            .await
            .unwrap();
            let health: Value =
                serde_json::from_slice(&reply(&mut responses, 91).await.body).unwrap();
            assert_eq!(health["metrics"]["ready"], false);
            if attempt == 3 && accept_last {
                ready_ack(&mut input, &update).await;
            } else {
                write_frame(
                    &mut input,
                    &frame(
                        FrameType::Error,
                        0,
                        update.header.corr,
                        json!({"code":"temporarily_unavailable", "message":"retry"}),
                    ),
                )
                .await
                .unwrap();
            }
        }
        if accept_last {
            tokio::time::timeout(RESPONSE_DEADLINE, async {
                loop {
                    write_frame(
                        &mut input,
                        &frame(FrameType::Request, 0, 93, json!({"op":"health.check"})),
                    )
                    .await
                    .unwrap();
                    let health: Value =
                        serde_json::from_slice(&reply(&mut responses, 93).await.body).unwrap();
                    if health["metrics"]["ready"] == true {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("readiness ACK opens the health gate");
            write_frame(&mut input, &bind(92)).await.unwrap();
            assert_eq!(
                reply(&mut responses, 92).await.header.ty,
                FrameType::Response
            );
            write_frame(&mut input, &stop_notice()).await.unwrap();
        }
        let result = tokio::time::timeout(RESPONSE_DEADLINE, module)
            .await
            .expect("readiness attempts finish")
            .unwrap();
        assert_eq!(result.is_ok(), accept_last);
        assert_writer_closed(&mut responses).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_while_waiting_for_readiness_ack_closes_without_retry() {
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            |store, _| Ok(runtime_for_test(store)),
        )
        .await
    });
    let hello = hello(&mut input, &mut responses).await;
    let _update = ready_update(&mut responses, &hello).await;
    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("stop must not wait for readiness ACK")
        .unwrap()
        .unwrap();
    assert_writer_closed(&mut responses).await;
}

#[tokio::test]
async fn draining_fences_claim_mint_and_logs_racing_refusal_once_at_debug() {
    use subc_client_rs::registration::{ClaimError, ClaimMinter};
    use subc_protocol::claim::{ClaimMintRequest, ClaimPurpose};
    use subc_protocol::error_codes::CLAIM_UNREDEEMED_LIMIT;
    use tracing_subscriber::prelude::*;

    let logs = plexus_core::test_scratch::Scratch::directory("draining-claim-mint-log");
    let mut log_config = cortexkit_log::Config::in_dir("plexus", logs.path());
    log_config.spec = Some("debug".into());
    let (layer, handle) = crate::bus::safe_log_layer(log_config).unwrap();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::Registry::default().with(layer));

    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let bindings = Arc::new(RouteBindings::new());
    let pending = Arc::clone(&bindings.control_replies);
    let (minter, registration) = registration::Minter::new(&writer, PROTOCOL_VERSION, pending);
    let request = || ClaimMintRequest::new(ClaimPurpose::SelfConnection);
    let dispatcher = dispatch_loop_starting(
        &mut reader,
        writer.clone(),
        Arc::new(health::HealthState::new()),
        Arc::clone(&bindings),
        Arc::clone(&bindings.control_replies),
        std::future::pending(),
        Some(DispatchSettings {
            connection_file: Path::new("unused-startup-fixture-connection"),
            managed: None,
            registration: Some(&registration),
        }),
    );
    let daemon = async {
        let mint = recv_within(responses.recv(), RESPONSE_DEADLINE, "claim.mint request").await;
        assert_eq!(mint.header.ty, FrameType::Request);
        assert_eq!((mint.header.channel, mint.header.epoch), (0, 0));
        assert_eq!(
            serde_json::from_slice::<Value>(&mint.body).unwrap()["op"],
            "claim.mint"
        );
        let refusal = frame(
            FrameType::Error,
            0,
            mint.header.corr,
            json!({"code": CLAIM_UNREDEEMED_LIMIT, "message": "refused"}),
        );
        // Queue both frames together. The current-thread dispatch loop handles
        // Draining before the woken mint future can process its refusal.
        let mut incoming = Vec::new();
        write_frame(&mut incoming, &refusal).await.unwrap();
        write_frame(&mut incoming, &stop_notice()).await.unwrap();
        input.write_all(&incoming).await.unwrap();
    };
    let (stopped, (), raced) = tokio::time::timeout(RESPONSE_DEADLINE, async {
        tokio::join!(dispatcher, daemon, minter.mint(request()))
    })
    .await
    .expect("drain and racing mint finish");
    stopped.unwrap();

    // Keep the writer and lifetime alive, just as they can be while background
    // tasks unwind. A new mint must refuse locally rather than enqueue a frame.
    let fenced = tokio::select! {
        biased;
        result = minter.mint(request()) => matches!(result, Err(ClaimError::Unavailable)),
        _ = responses.recv() => false,
    };
    let no_extra_mints =
        fenced && matches!(responses.try_recv(), Err(mpsc::error::TryRecvError::Empty));

    let log = std::fs::read_to_string(handle.path()).unwrap();
    let mint_lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("registration claim.mint"))
        .collect();
    assert!(matches!(raced, Err(ClaimError::Unavailable)) && no_extra_mints && mint_lines.len() == 1,
        "Draining must stop retries and log the refusal once; racing result: {raced:?}; no extra mints: {no_extra_mints}; mint logs: {mint_lines:?}");
    test_logging::assert_diagnostic(
        mint_lines[0],
        cortexkit_log::ParsedLevel::Debug,
        "plexus.wire",
        &format!(
            "registration claim.mint refused during shutdown refusal_code={CLAIM_UNREDEEMED_LIMIT}"
        ),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_notice_during_warmup_exits_without_waiting_for_startup() {
    let (composed, composing) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let (finished, finishing) = oneshot::channel();
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(8);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            move |store, _| {
                let runtime = runtime_for_test(store);
                composed.send(()).unwrap();
                let _ = released.recv_timeout(crate::bounded::HANG_GUARD);
                let _ = finished.send(());
                Ok(runtime)
            },
        )
        .await
    });
    hello(&mut input, &mut responses).await;
    // Composition starts only after the store is created, migrated and has
    // ingested the catalog, so wait for the fixture to reach the hold point.
    recv_within(
        async { composing.await.ok() },
        RESPONSE_DEADLINE,
        "composition delay reached",
    )
    .await;
    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .expect("stop must not wait for composition")
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(RESPONSE_DEADLINE, responses.recv())
            .await
            .expect("writer closes on stop")
            .is_none(),
        "the daemon writer is released on stop"
    );
    release.send(()).unwrap();
    recv_within(
        async { finishing.await.ok() },
        RESPONSE_DEADLINE,
        "cancelled startup cleanup",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_settings_are_reviewed_while_warming_and_applied_before_readiness() {
    use subc_client_rs::config::*;

    let data = Scratch::directory("managed-startup");
    let catalog = data.join("catalog");
    std::fs::create_dir(&catalog).unwrap();
    std::fs::write(
        catalog.join("deepwiki.jsonc"),
        include_bytes!("../../../catalog/deepwiki.jsonc"),
    )
    .unwrap();
    let descriptor = plexus_core::storage::plexus_store_descriptor(
        data.join("plexus.db")
            .into_os_string()
            .into_string()
            .unwrap(),
    );
    let (mut input, mut reader) = tokio::io::duplex(8192);
    let (writer, mut responses) = mpsc::channel(16);
    let module = tokio::spawn(async move {
        module_loop_with_composition(
            &mut reader,
            writer,
            &config(),
            Arc::new(health::HealthState::new()),
            Arc::new(RouteBindings::new()),
            |store, _| {
                let manifests = store.list_manifest_summaries("direct").unwrap();
                assert_eq!(manifests.len(), 1);
                assert_eq!(manifests[0].key, "deepwiki");
                Ok(runtime_for_test(store))
            },
        )
        .await
    });
    let hello: ModuleHelloBody =
        serde_json::from_slice(&reply(&mut responses, HELLO_CORRELATION).await.body).unwrap();
    assert!(hello
        .control_ops
        .as_ref()
        .unwrap()
        .iter()
        .any(|op| op == CONFIG_REVIEW_OP));
    let ack = ModuleHelloAckBody {
        negotiated_ver: PROTOCOL_VERSION,
        subc_ops: vec!["catalog.update".into()],
        subc_capabilities: vec![CONFIG_GATE_CAPABILITY.into()],
        machine_id: None,
        storage: Some(serde_json::to_value(descriptor).unwrap()),
        resume_token: None,
    };
    write_frame(
        &mut input,
        &frame(
            FrameType::HelloAck,
            0,
            HELLO_CORRELATION,
            serde_json::to_value(ack).unwrap(),
        ),
    )
    .await
    .unwrap();
    let control = |frame: &Frame, op| {
        assert_eq!(frame.header.ty, FrameType::Request);
        assert_eq!(frame.header.channel, 0);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["op"], op);
        body
    };
    let declare = recv_within(responses.recv(), RESPONSE_DEADLINE, "config declaration").await;
    let declaration = control(&declare, CONFIG_DECLARE_OP);
    write_frame(
        &mut input,
        &frame(
            FrameType::Response,
            0,
            declare.header.corr,
            json!({"op":CONFIG_DECLARE_OP}),
        ),
    )
    .await
    .unwrap();
    let get = recv_within(responses.recv(), RESPONSE_DEADLINE, "initial config fetch").await;
    control(&get, CONFIG_GET_OP);

    let review = ConfigReviewRequest::new(
        0,
        vec![ConfigLayerSnapshot::file(
            DEFAULT_MODULE_ID,
            ConfigLayer::User,
            declaration["user_file"].as_str().unwrap(),
            Some(br#"{"audit_retention_days":6}"#.to_vec()),
        )],
        None,
    );
    write_frame(
        &mut input,
        &frame(
            FrameType::Request,
            0,
            77,
            serde_json::to_value(review).unwrap(),
        ),
    )
    .await
    .unwrap();
    let response = reply(&mut responses, 77).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let refused: ConfigReviewReply = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(refused.refusals[0].paths, ["/audit_retention_days"]);

    for (generation, get, catalog_dir, expected_result) in [
        (1, Some(get), "catalog", "ack"),
        (2, None, "catalog", "ack"),
        (3, None, "other-catalog", "nack"),
    ] {
        let get = if let Some(get) = get {
            get
        } else {
            let hint = ConfigChanged::new(generation, vec![]);
            write_frame(
                &mut input,
                &frame(FrameType::Push, 0, 0, serde_json::to_value(hint).unwrap()),
            )
            .await
            .unwrap();
            let get = recv_within(
                responses.recv(),
                RESPONSE_DEADLINE,
                "refreshed config fetch",
            )
            .await;
            control(&get, CONFIG_GET_OP);
            get
        };
        let mut view = ConfigView::new(
            generation,
            json!({"catalog_dir":catalog_dir,"audit_retention_days": 10 + generation,
                "approvals":{"card_check":"tap_and_id"}}),
            Default::default(),
            vec![],
            ConfigStatus::Pending,
        );
        view.attempt = Some(generation + 50);
        let delivery = serde_json::to_value(ConfigGetReply::new(None, Some(view))).unwrap();
        write_frame(
            &mut input,
            &frame(FrameType::Response, 0, get.header.corr, delivery),
        )
        .await
        .unwrap();
        if generation == 1 {
            let ready = ready_update(&mut responses, &hello).await;
            ready_ack(&mut input, &ready).await;
        }
        let applied = recv_within(responses.recv(), RESPONSE_DEADLINE, "apply result").await;
        let body = control(&applied, CONFIG_APPLIED_OP);
        assert_eq!(body["result"], expected_result);
        assert_eq!(body["generation"], generation);
        assert_eq!(body["attempt"], generation + 50);
        write_frame(
            &mut input,
            &frame(
                FrameType::Response,
                0,
                applied.header.corr,
                json!({"op":CONFIG_APPLIED_OP}),
            ),
        )
        .await
        .unwrap();
    }

    write_frame(&mut input, &stop_notice()).await.unwrap();
    tokio::time::timeout(RESPONSE_DEADLINE, module)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_writer_closed(&mut responses).await;
}
