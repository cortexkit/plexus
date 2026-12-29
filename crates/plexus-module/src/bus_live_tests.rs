//! Real broker coverage for the shared session. The fake ckbus serves throwaway
//! credentials to any principal; these tests do not cover vault authorization.

use super::*;
use bus_fixture::{BusFixture, CredentialProvider, ACCOUNT};
use futures_util::StreamExt;
use plexus_core::{
    storage::catalog_plugins::{PluginAccessState, PluginGrantOutcome, PluginPairChange},
    test_scratch::Scratch,
    web_search::{routing::RouteFactPublisher, WebSearchService},
};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

static LIVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const LIMIT: Duration = crate::bounded::HANG_GUARD;

#[path = "../tests/support/bus.rs"]
mod bus_fixture;
#[path = "fleet_watches_live_tests.rs"]
mod fleet_watches_live_tests;
#[path = "hub_events_tests.rs"]
mod hub_events_tests;
#[path = "bus_live_revoke_tests.rs"]
mod revoke_tests;

#[test]
fn cingulate_card_vectors_match_upstream_checksums() {
    use sha2::{Digest, Sha256};
    let sums = include_bytes!("../tests/fixtures/card-settled-v1/SHA256SUMS");
    assert_eq!(
        format!("{:x}", Sha256::digest(sums)),
        "2718117337670cfccd3b5596cd921325ad614ed7347a4780c952fd8344cebc1d"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/card-settled-v1");
    for line in std::str::from_utf8(sums).unwrap().lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(std::fs::read(root.join(name)).unwrap())
            ),
            digest,
            "{name}"
        );
    }
}

struct LiveRig {
    provider: CredentialProvider,
    _bus: BusFixture,
    _scratch: Scratch,
    daemon: tokio::task::JoinHandle<()>,
    path: PathBuf,
    admin: async_nats::jetstream::Context,
}
impl Drop for LiveRig {
    fn drop(&mut self) {
        self.daemon.abort();
    }
}

impl LiveRig {
    async fn start(durable: bool) -> Self {
        let scratch = Scratch::directory("shared-bus-live");
        let bus = BusFixture::start(scratch.join("nats")).await;
        let stream = bus.create_event_stream().await;
        if durable {
            let names = AccountNames::derive(ACCOUNT).unwrap();
            stream
                .create_consumer(async_nats::jetstream::consumer::pull::Config {
                    durable_name: Some(AccountNames::module_consumer_name("plexus").unwrap()),
                    filter_subjects: vec![names
                        .event_subject_with_reader("cingulate", "card_settled", 1, "plexus")
                        .unwrap()],
                    ack_policy: async_nats::jetstream::consumer::AckPolicy::Explicit,
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        let path = scratch.join("connection.json");
        let config_path = scratch.join("daemon.jsonc");
        std::fs::write(&config_path,json!({"version":1,"storage":{"backend":"sqlite","data_home":scratch.join("home")},"modules":{}}).to_string()).unwrap();
        let config = subc_daemon::bootstrap::BootstrapConfig::new(&path, 0)
            .with_capture_logs_dir(scratch.join("logs"))
            .with_daemon_config_path(&config_path)
            .unwrap();
        let daemon = tokio::spawn(async move {
            subc_daemon::bootstrap::run_with_config(config)
                .await
                .unwrap();
        });
        tokio::time::timeout(LIMIT, async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let provider = bus
            .start_credential_provider(&path, crate::manifest::build("ckbus"))
            .await;
        Self {
            provider,
            admin: bus.admin.clone(),
            _bus: bus,
            _scratch: scratch,
            daemon,
            path,
        }
    }
    async fn session(&self) -> BusSession {
        tokio::time::timeout(LIMIT, build_session(self.path.clone()))
            .await
            .unwrap()
            .unwrap()
    }
    async fn publish(&self, subject: String, id: &str, body: &[u8]) {
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", id);
        self.admin
            .publish_with_headers(subject, headers, body.to_vec().into())
            .await
            .unwrap()
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_notice_matches_captured_030_publisher_bytes() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let session = rig.session().await;
    let subject = "ck.box_example.event.plexus.github_issue_changed.v1";
    let receipt = session
        .publisher
        .publish(
            subject,
            "fixture-fact",
            ContentDigest::of_bytes(b"github-wire-fixture"),
            BTreeMap::from([
                ("kind".into(), "github_issue_changed".into()),
                ("repo".into(), "owner/repo".into()),
                ("project".into(), "project-a".into()),
            ]),
        )
        .await
        .unwrap();
    assert!(!receipt.duplicate());
    let stream = rig
        .admin
        .get_stream(&session.account.streams().event)
        .await
        .unwrap();
    let message = stream.get_raw_message(1).await.unwrap();
    let mut headers = BTreeMap::new();
    for (key, values) in message.headers.iter() {
        headers.insert(
            key.to_string(),
            values
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>(),
        );
    }
    // The fixture was captured through bus-nats 0.3.0 against a real broker,
    // before replacing that backend. Only the account token differs here.
    let mut captured: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/github-notice-bus-nats-0.3.0.json"
    ))
    .unwrap();
    captured["subject"] = json!(subject);
    assert_eq!(
        json!({"subject":message.subject.as_str(),"payload":message.payload.to_vec(),"headers":headers}),
        captured
    );
    assert_eq!(
        rig.provider.issued_count(),
        1,
        "one shared credential for all session paths"
    );
}

async fn plugin_access_capture(
    rig: &LiveRig,
    session: &BusSession,
) -> (RouteFactBus, async_nats::Subscriber) {
    // Capture either stream so a misplaced live publication is compared too.
    rig.admin
        .create_stream(async_nats::jetstream::stream::Config {
            name: "plugin_access_live_capture".into(),
            subjects: vec!["ck.box_example.live.>".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let client = session.client.as_ref().unwrap().connection().client();
    let messages = client
        .subscribe("ck.box_example.>".to_owned())
        .await
        .unwrap();
    client.flush().await.unwrap();
    let bus = RouteFactBus::default();
    bus.bind(session.client.as_ref().unwrap());
    (bus, messages)
}

async fn capture_plugin_access_change(
    bus: &RouteFactBus,
    messages: &mut async_nats::Subscriber,
    change: &PluginPairChange,
) -> (Value, Value) {
    bus.publish_plugin_access(
        &change.agent_id,
        &change.package,
        crate::plugin_access::event_body(change)
            .to_string()
            .into_bytes(),
    )
    .await
    .unwrap();

    let message = tokio::time::timeout(LIMIT, messages.next())
        .await
        .unwrap()
        .unwrap();
    let mut headers = BTreeMap::new();
    for (key, values) in message.headers.unwrap().iter() {
        headers.insert(
            key.to_string(),
            values
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect::<Vec<_>>(),
        );
    }
    let id = headers.get_mut("Nats-Msg-Id").unwrap();
    assert_eq!(id.len(), 1);
    assert!(!id[0].is_empty());
    id[0] = "<message-id>".into();
    let body = serde_json::from_slice(&message.payload).unwrap();
    (
        json!({"subject":message.subject.as_str(), "headers":headers, "payload":message.payload.to_vec()}),
        body,
    )
}

fn pin_plugin_access_capture(file: &str, captured: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-access-v1")
        .join(file);
    if std::env::var_os("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").is_some() {
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(captured).unwrap()),
        )
        .unwrap();
    } else {
        let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(*captured, expected, "{file}");
    }
}

pub(crate) async fn pin_plugin_access_offer_change(change: &PluginPairChange) {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let session = rig.session().await;
    let (bus, mut messages) = plugin_access_capture(&rig, &session).await;
    let (captured, body) = capture_plugin_access_change(&bus, &mut messages, change).await;
    assert_eq!(body["cause"], "tools_changed");
    pin_plugin_access_capture("offer-change-publish.json", &captured);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_access_grant_instances_match_captured_publications() {
    use crate::plugin_access::tests::{get_from_direct, install, live_grant_rows};

    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let session = rig.session().await;
    let (bus, mut messages) = plugin_access_capture(&rig, &session).await;
    let (scratch, store) = tests::test_store("live-plugin-access-notice");
    install(&store, "v1", true);
    let agent = "agent_0000000000000001";
    let package = "@cortexkit/plugin-notion";
    let grant = |request| {
        let PluginGrantOutcome::Applied {
            state,
            pair_changes,
        } = store
            .grant_catalog_plugin_access(agent, package, "v1", request)
            .unwrap()
        else {
            panic!("grant was not applied");
        };
        assert_eq!(state, PluginAccessState::Granted);
        let [change]: [_; 1] = pair_changes.try_into().unwrap();
        change
    };
    let (initial, granted) =
        capture_plugin_access_change(&bus, &mut messages, &grant("fixture-grant")).await;
    let get = get_from_direct(store.clone(), agent).await;
    let reread = get_from_direct(store.clone(), agent).await;
    let first = get["result"]["grant_instance"]
        .as_str()
        .expect("granted get names the instance");
    assert_eq!(get, reread);
    assert_eq!(granted["grant_instance"], first);
    assert_eq!(granted["cause"], "granted");

    let revoked = store
        .revoke_catalog_plugin_access(agent, package, "direct")
        .unwrap();
    let [revoked]: [_; 1] = revoked.try_into().unwrap();
    let (off, withdrawn) = capture_plugin_access_change(&bus, &mut messages, &revoked).await;
    assert_eq!(
        withdrawn["grant_instance"], first,
        "off must name the withdrawn instance"
    );
    assert_eq!(withdrawn["cause"], "revoked");
    let off_get = get_from_direct(store.clone(), agent).await;
    assert_eq!(off_get, json!({"result":{"state":"none"}}));

    let (on_again, regranted) =
        capture_plugin_access_change(&bus, &mut messages, &grant("fixture-regrant")).await;
    let second_get = get_from_direct(store.clone(), agent).await;
    let second = second_get["result"]["grant_instance"]
        .as_str()
        .expect("regranted get names the instance");
    assert_ne!(
        second, first,
        "regrant must not reuse the withdrawn instance"
    );
    assert_eq!(regranted["grant_instance"], second);
    assert_eq!(regranted["cause"], "granted");

    let rows = live_grant_rows(scratch.as_ref());
    let (carrier, _) = rows.iter().find(|(_, agent)| agent.is_none()).unwrap();
    let lost = store
        .revoke_catalog_plugin_grant_audited(
            "direct",
            carrier,
            "direct",
            plexus_core::storage::history_reports::PressBy::command(false),
            &|_| {
                plexus_core::storage::AuditRecord::ceremony(
                    "direct",
                    None,
                    None,
                    "revoke_grant",
                    "read",
                    None,
                )
            },
        )
        .unwrap()
        .unwrap();
    let [lost]: [_; 1] = lost.try_into().unwrap();
    let (carrier_off, withdrawn) = capture_plugin_access_change(&bus, &mut messages, &lost).await;
    assert_eq!(
        withdrawn["grant_instance"], second,
        "module revoke must name the withdrawn pair"
    );
    assert_eq!(withdrawn["cause"], "revoked");
    let carrier_off_get = get_from_direct(store.clone(), agent).await;
    assert_eq!(carrier_off_get, off_get);
    assert_eq!(
        live_grant_rows(scratch.as_ref()),
        rows.into_iter()
            .filter(|(_, agent)| agent.is_some())
            .collect::<Vec<_>>()
    );

    let (carrier_on, restored) =
        capture_plugin_access_change(&bus, &mut messages, &grant("fixture-module-regrant")).await;
    let third_get = get_from_direct(store.clone(), agent).await;
    let third = third_get["result"]["grant_instance"]
        .as_str()
        .expect("restored get names the instance");
    assert_ne!(third, first);
    assert_ne!(
        third, second,
        "module regrant must not reuse the withdrawn instance"
    );
    assert_eq!(restored["grant_instance"], third);
    assert_eq!(restored["cause"], "granted");

    pin_plugin_access_capture("notice-publish.json", &initial);
    pin_plugin_access_capture(
        "grant-instances.json",
        &json!([
            {"step":"grant", "get":get, "publication":initial},
            {"step":"reread", "get":reread},
            {"step":"revoke", "get":off_get, "publication":off},
            {"step":"regrant", "get":second_get, "publication":on_again},
            {"step":"revoke_module_grant", "get":carrier_off_get, "publication":carrier_off},
            {"step":"restore_after_module_revoke", "get":third_get, "publication":carrier_on},
        ]),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_skills_notice_matches_captured_publication() {
    use futures_util::StreamExt;

    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let session = rig.session().await;
    rig.admin
        .create_stream(async_nats::jetstream::stream::Config {
            name: "plugin_skills_live_capture".into(),
            subjects: vec!["ck.box_example.live.>".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let client = session.client.as_ref().unwrap().connection().client();
    let mut messages = client
        .subscribe("ck.box_example.>".to_owned())
        .await
        .unwrap();
    client.flush().await.unwrap();

    let (_scratch, store) = tests::test_store("live-plugin-skills-notice");
    let runtime = crate::runtime_for_test(store);
    let bus = Arc::new(RouteFactBus::default());
    bus.bind(session.client.as_ref().unwrap());
    assert!(runtime
        .catalog_plugin_wakes
        .skills_sink
        .set(crate::plugin_skills::bus_sink(bus))
        .is_ok());
    let state = ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    };
    crate::plugin_skills::publish_changes(
        &state,
        ["agent_0000000000000001".to_owned()].into_iter().collect(),
    );

    let message = tokio::time::timeout(LIMIT, messages.next())
        .await
        .unwrap()
        .unwrap();
    let mut headers = BTreeMap::new();
    for (key, values) in message.headers.unwrap().iter() {
        headers.insert(
            key.to_string(),
            values
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect::<Vec<_>>(),
        );
    }
    let id = headers.get_mut("Nats-Msg-Id").unwrap();
    assert_eq!(id.len(), 1);
    assert!(!id[0].is_empty());
    id[0] = "<message-id>".into();
    let captured = json!({"subject":message.subject.as_str(), "headers":headers, "payload":message.payload.to_vec()});
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-skills-v1/notice-publish.json");
    if std::env::var_os("PLEXUS_REGENERATE_PLUGIN_SKILLS_FIXTURES").is_some() {
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&captured).unwrap()),
        )
        .unwrap();
    } else {
        let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(captured, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_fact_exact_body_id_ack_and_duplicate_drain() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let session = rig.session().await;
    let (_scratch, store) = tests::test_store("live-route-facts");
    let publisher = Arc::new(RouteFactBus::default());
    publisher.bind(session.client.as_ref().unwrap());
    struct Gated {
        inner: Arc<RouteFactBus>,
        release: tokio::sync::Notify,
        entered: tokio::sync::Notify,
    }
    impl RouteFactPublisher for Gated {
        fn publish_event<'a>(
            &'a self,
            event: &'a str,
            version: u32,
            reader: Option<&'a str>,
            id: &'a str,
            body: &'a [u8],
        ) -> plexus_core::web_search::routing::RouteFactPublish<'a> {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                self.inner
                    .publish_event(event, version, reader, id, body)
                    .await
            })
        }
    }
    let gate = Arc::new(Gated {
        inner: publisher,
        release: Default::default(),
        entered: Default::default(),
    });
    let service = WebSearchService::production().with_route_fact_publisher(gate.clone());
    for (id, at) in [("z:outcome", 1), ("a:outcome", 2)] {
        store
            .enqueue_route_fact(id, &json!({"decision_id":id,"outcome":"completed"}), at)
            .unwrap();
    }
    let original = store.pending_route_facts(10).unwrap();
    let db = store.clone();
    let drain = tokio::spawn(async move { service.drain_route_facts(&db, 10).await });
    tokio::time::timeout(LIMIT, gate.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        store.pending_route_facts(10).unwrap(),
        original,
        "no deletion before acceptance"
    );
    // Simulate a publish-before-delete crash: the first stored fact is already
    // accepted. Its duplicate receipt must still let the outbox delete the row.
    let row = &original[0];
    assert!(!session
        .client
        .as_ref()
        .unwrap()
        .publish_event("route_fact", 1, None, &row.msg_id, row.body.clone())
        .await
        .unwrap()
        .duplicate());
    gate.release.notify_one();
    tokio::time::timeout(LIMIT, gate.entered.notified())
        .await
        .unwrap();
    // Accepted rows are deleted together at the end of the batch, because a
    // repeat after a crash is a duplicate that the stream drops.
    assert_eq!(store.pending_route_facts(10).unwrap(), original);
    gate.release.notify_one();
    assert_eq!(
        tokio::time::timeout(LIMIT, drain)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        2
    );
    assert!(store.pending_route_facts(10).unwrap().is_empty());
    let mut stream = rig
        .admin
        .get_stream(&session.account.streams().event)
        .await
        .unwrap();
    assert_eq!(stream.info().await.unwrap().state.messages, 2);
    for (seq, row) in (1..).zip(original) {
        let message = stream.get_raw_message(seq).await.unwrap();
        assert_eq!(
            message.subject.as_str(),
            "ck.box_example.event.plexus.route_fact.v1"
        );
        assert_eq!(message.payload.as_ref(), row.body.as_bytes());
        assert_eq!(
            message.headers.get("Nats-Msg-Id").unwrap().as_str(),
            row.msg_id
        );
    }
}

struct RegistryPeer(Mutex<Vec<(String, Value)>>);
impl plexus_core::github_identity::PrefrontalRoutePeer for RegistryPeer {
    fn call(
        &self,
        op: &str,
        params: Value,
    ) -> Result<Value, plexus_core::github_identity::PrefrontalRouteError> {
        self.0.lock().unwrap().push((op.into(), params.clone()));
        Ok(
            json!({"result":{"agent_id":params["agent_id"],"status":"live","gone":null,"merged_into":null,"generation":1,"incarnation":"first"}}),
        )
    }
}

fn state_with_registry(store: Arc<PlexusStore>, peer: Arc<RegistryPeer>) -> Arc<ModuleState> {
    let mut runtime = crate::runtime_for_test(store);
    runtime.agent_registry = Arc::new(plexus_core::agent_registry::EntorhinalAgentRegistry::new(
        peer,
    ));
    Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entorhinal_agents_bucket_reaches_full_retirement_sweep() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(true).await;
    let session = rig.session().await;
    let (_scratch, store) = tests::test_store("live-retirement");
    let peer = Arc::new(RegistryPeer(Mutex::new(vec![])));
    seed_pending_card(&store);
    let state = state_with_registry(store, peer.clone());
    let bucket = rig
        .admin
        .create_key_value(async_nats::jetstream::kv::Config {
            bucket: session
                .account
                .module_bucket_name("entorhinal", "changes")
                .unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _watch = crate::bus_wakes::spawn_change_watch(
        state,
        session.client.as_ref().unwrap().connection(),
        &session.account,
    )
    .unwrap();
    bucket
        .put(
            "agents",
            br#"{"generation":1,"incarnation":"first"}"#.as_slice().into(),
        )
        .await
        .unwrap();
    until(|| peer.0.lock().unwrap().len() == 1).await;
    let calls = peer.0.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "agent.resolve");
    assert_eq!(calls[0].1, json!({"agent_id":"agent"}));
}

fn seed_pending_card(store: &PlexusStore) {
    store
        .put_github_handle(&plexus_core::storage::github_store::GithubHandle {
            app_handle_id: "app".into(),
            agent_id: "agent".into(),
            app_id: 7,
            installation_id: None,
            credential_reference: "github_app:app".into(),
            credential_generation: 1,
            status: "enabled".into(),
            proven_at: None,
            connection_principal: "direct".into(),
            connection_id: "conn".into(),
        })
        .unwrap();
    assert!(store
        .save_github_manifest_binding(
            &plexus_core::storage::github_manifest_binding::BindingRecord {
                app_handle_id: "app".into(),
                repository: "org/repo".into(),
                agent_id: "agent".into(),
                proposal_id: Some("proposal".into()),
                state: "pending".into(),
                card_id: Some("el_2".into()),
                present: true,
                revision: -1,
                refusal_code: None,
            },
            None
        )
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_card_pointer_schedules_one_pending_manifest_pass_only() {
    use futures_util::FutureExt;
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(true).await;
    let session = rig.session().await;
    let (_scratch, store) = tests::test_store("live-card-pointer");
    seed_pending_card(&store);
    let state = state_with_registry(store, Arc::new(RegistryPeer(Mutex::new(vec![]))));
    let mut reader =
        crate::bus_wakes::session_reader(session.client.as_ref().unwrap().clone(), state.clone());
    let body = include_bytes!("../tests/fixtures/card-settled-v1/plexus.plexus.body.json");
    let subject = include_str!("../tests/fixtures/card-settled-v1/plexus.plexus.subject.txt");
    let headers: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/card-settled-v1/plexus.plexus.headers.json"
    ))
    .unwrap();
    for (id, bytes) in [
        (headers["Nats-Msg-Id"].as_str().unwrap(), body.as_slice()),
        ("el_2:plexus:3", body.as_slice()),
        (
            "unrelated",
            br#"{"elicitation_id":"other","feed":"answers","seq":4}"#.as_slice(),
        ),
    ] {
        rig.publish(subject.into(), id, bytes).await;
        assert!(tokio::time::timeout(
            LIMIT,
            crate::bus_wakes::read_module_event_once(reader.as_mut())
        )
        .await
        .unwrap()
        .unwrap());
    }
    assert!(state
        .runtime
        .manifest_binding_wake
        .notified()
        .now_or_never()
        .is_some());
    assert!(
        state
            .runtime
            .manifest_binding_wake
            .notified()
            .now_or_never()
            .is_none(),
        "burst coalesces into one scheduled pass"
    );
    rig.publish(
        subject.into(),
        "unrelated-2",
        br#"{"elicitation_id":"other","feed":"answers","seq":5}"#,
    )
    .await;
    assert!(tokio::time::timeout(
        LIMIT,
        crate::bus_wakes::read_module_event_once(reader.as_mut())
    )
    .await
    .unwrap()
    .unwrap());
    assert!(state
        .runtime
        .manifest_binding_wake
        .notified()
        .now_or_never()
        .is_none());
}

async fn until(predicate: impl FnMut() -> bool) {
    until_within(LIMIT, predicate).await;
}

async fn until_within(bound: Duration, mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(bound, async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_durable_keeps_publisher_and_outbox_wake_running() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (_scratch, store) = tests::test_store("live-missing-durable");
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.web_search = Arc::new(
        WebSearchService::production().with_route_fact_publisher(runtime.route_facts.clone()),
    );
    let state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), rx, session_factory(Some(rig.path.clone())));
    until(|| rig.provider.issued_count() == 1).await;
    // Retries to attach the durable must leave the outbox task running and
    // able to drain newly enqueued facts.
    tokio::time::sleep(Duration::from_millis(50)).await;
    store
        .enqueue_route_fact(
            "missing:outcome",
            &json!({"decision_id":"missing","outcome":"completed"}),
            1,
        )
        .unwrap();
    // The enqueue must wake this session before the outbox's 30-second fallback.
    until_within(Duration::from_secs(20), || {
        store.pending_route_facts(1).unwrap().is_empty()
    })
    .await;
    assert!(!task.is_finished());
    assert!(state.health.last_publish_error().is_none());
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

struct TrackedSessions {
    path: PathBuf,
    client: Arc<Mutex<Option<std::sync::Weak<BusClient>>>>,
}
#[async_trait]
impl SessionFactory for TrackedSessions {
    fn needs_idle_session(&self) -> bool {
        true
    }
    async fn open(&self) -> Result<BusSession, BusConnectError> {
        let session = build_session(self.path.clone()).await?;
        *self.client.lock().unwrap() = session.client.as_ref().map(Arc::downgrade);
        Ok(session)
    }
}
struct Role(std::sync::atomic::AtomicBool);
impl crate::role_lease::RolePeer for Role {
    fn call(&self, _: &str, _: Value) -> Result<Value, subc_protocol::ErrorBody> {
        Ok(
            json!({"role":"watch.github","epoch":1,"known":true,"held_here":self.0.load(Ordering::SeqCst),"stale":false,"holder":null,"holder_name":null,"source":null}),
        )
    }
}

/// The shared session runs on every computer, so losing `watch.github`
/// keeps it open: outbox rows, route facts, change-register wakes and the
/// module-event reader keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_loss_keeps_the_shared_session_and_all_its_paths() {
    use futures_util::FutureExt;
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(true).await;
    let (_scratch, store) = tests::test_store("live-role-loss");
    let peer = Arc::new(RegistryPeer(Mutex::new(vec![])));
    let role = Arc::new(Role(std::sync::atomic::AtomicBool::new(true)));
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.watch_github = Arc::new(crate::role_lease::RoleLease::new(role.clone()));
    runtime.watch_github.refresh().unwrap();
    runtime.agent_registry = Arc::new(plexus_core::agent_registry::EntorhinalAgentRegistry::new(
        peer.clone(),
    ));
    runtime.web_search = Arc::new(
        WebSearchService::production().with_route_fact_publisher(runtime.route_facts.clone()),
    );
    let state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(crate::health::HealthState::new()),
    });
    let client = Arc::new(Mutex::new(None));
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(
        state.clone(),
        rx,
        Arc::new(TrackedSessions {
            path: rig.path.clone(),
            client: client.clone(),
        }),
    );
    until(|| client.lock().unwrap().is_some()).await;
    let names = AccountNames::derive("box_example").unwrap();
    seed_pending_card(&store);
    let bucket = rig
        .admin
        .create_key_value(async_nats::jetstream::kv::Config {
            bucket: names.module_bucket_name("entorhinal", "changes").unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    bucket
        .put(
            "agents",
            br#"{"generation":1,"incarnation":"first"}"#.as_slice().into(),
        )
        .await
        .unwrap();
    until(|| peer.0.lock().unwrap().len() == 1).await;
    role.0.store(false, Ordering::SeqCst);
    state.runtime.watch_github.refresh().unwrap();
    let sub = tests::seed_connection_and_subscription(&store, "conn-1");
    let key = "f".repeat(64);
    tests::insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    store
        .enqueue_route_fact(
            "after:outcome",
            &json!({"decision_id":"after","outcome":"completed"}),
            1,
        )
        .unwrap();
    bucket
        .put(
            "agents",
            br#"{"generation":2,"incarnation":"first"}"#.as_slice().into(),
        )
        .await
        .unwrap();
    rig.publish(
        names
            .event_subject_with_reader("cingulate", "card_settled", 1, "plexus")
            .unwrap(),
        "after-card",
        include_bytes!("../tests/fixtures/card-settled-v1/plexus.plexus.body.json"),
    )
    .await;
    // New rows must wake the existing session before the outbox's 30-second fallback.
    until_within(Duration::from_secs(20), || {
        store.pending_route_facts(10).unwrap().is_empty()
            && store
                .canonical_event_by_key(&key)
                .unwrap()
                .unwrap()
                .published_at_ms
                .is_some()
    })
    .await;
    until(|| {
        state
            .runtime
            .manifest_binding_wake
            .notified()
            .now_or_never()
            .is_some()
    })
    .await;
    assert!(client
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|client| client.upgrade().is_some()));
    assert_eq!(rig.provider.issued_count(), 1);
    assert!(!task.is_finished());
    stop.send(()).await.unwrap();
    task.await.unwrap();
}
