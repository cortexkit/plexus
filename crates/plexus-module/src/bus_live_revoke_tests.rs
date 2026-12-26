use super::*;
use crate::bus_revokes::{apply_next, DURABLE};
use crate::permissions_tests::rule_tests::{
    add, exact_allow, seed_mail, DESTINATION, DRAFT, MAIL, SEND,
};
use async_nats::jetstream::{consumer::PullConsumer, stream::Stream as JsStream};
use futures_util::StreamExt;
use plexus_core::{
    governance::{AuthorizationRequest, Denial, PolicyDenial},
    permissions::{self, GrantRevokeGate},
    scope::CallScope,
    storage::{
        target_rules::{RuleEffect, RuleHolder, RuleOrigin, RuleTarget},
        GrantInput,
    },
};

const REVOKE: &str = "ck.box_example.event.cingulate.grant_revoke.v1.plexus";
const CONFIRM: &str = "ck.box_example.event.plexus.grant_revoke_applied.v1.cingulate";

async fn stream(rig: &LiveRig) -> JsStream {
    let names = AccountNames::derive("box_example").unwrap();
    rig.admin.get_stream(&names.streams().event).await.unwrap()
}

async fn provision(rig: &LiveRig) -> (PullConsumer, PullConsumer) {
    let stream = stream(rig).await;
    let provision = |durable: &'static str, subject: &'static str| {
        let stream = &stream;
        async move {
            let spec = cortexkit_bus_naming::EVENT_CONSUMERS
                .iter()
                .find(|row| row.durable == durable)
                .unwrap();
            assert!(spec
                .filter_subjects
                .contains(&subject.strip_prefix("ck.box_example.").unwrap()));
            stream
                .create_consumer(async_nats::jetstream::consumer::pull::Config {
                    durable_name: Some(durable.into()),
                    filter_subject: subject.into(),
                    ack_wait: Duration::from_millis(250),
                    ..Default::default()
                })
                .await
                .unwrap()
        }
    };
    (
        provision(DURABLE, REVOKE).await,
        provision("m_cingulate_revokes", CONFIRM).await,
    )
}

async fn send_revoke(rig: &LiveRig, message: &str, body: Value) {
    rig.publish(REVOKE.to_owned(), message, body.to_string().as_bytes())
        .await;
}

async fn confirmation(consumer: &PullConsumer) -> Value {
    let mut batch = consumer
        .fetch()
        .max_messages(1)
        .expires(LIMIT)
        .messages()
        .await
        .unwrap();
    let message = tokio::time::timeout(LIMIT, batch.next())
        .await
        .unwrap()
        .expect("confirmation published")
        .unwrap();
    let body = serde_json::from_slice(&message.payload).unwrap();
    message.double_ack().await.unwrap();
    body
}

fn runtime(store: Arc<PlexusStore>) -> Arc<ModuleState> {
    let mut runtime = crate::runtime_for_test(store);
    runtime.engine = runtime
        .engine
        .with_grant_revoke_gate(Arc::new(GrantRevokeGate::default()));
    Arc::new(ModuleState {
        runtime,
        health: Arc::new(HealthState::new()),
    })
}

fn module_search_grant(store: &PlexusStore, id: &str, app: &str) {
    store
        .insert_connection("direct", id, app, "active", &json!({}))
        .unwrap();
    store
        .insert_grant(&GrantInput {
            grant_id: id.into(),
            principal: "direct".into(),
            connection_id: id.into(),
            grantee_principal: "reserved:broca".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applies_upgraded_row_keeps_newer_row_and_confirms_repeat() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (_revokes, confirmations) = provision(&rig).await;
    let (scratch, store) = tests::test_store("live-revoke-apply");
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    let row = || {
        permissions::list(&store, None, now_ms())
            .unwrap()
            .into_iter()
            .find(|row| row.to_wire()["scope"] == "web_search")
            .unwrap()
            .to_wire()
    };
    module_search_grant(&store, "exa", "exa_rest");
    db.execute(
        "UPDATE grants SET created_at_ms=100000 WHERE grant_id='exa'",
        [],
    )
    .unwrap();
    let before = row();
    module_search_grant(&store, "tavily", "tavily_rest");
    db.execute(
        "UPDATE grants SET created_at_ms=200000 WHERE grant_id='tavily'",
        [],
    )
    .unwrap();
    let upgraded = row();
    assert_eq!(upgraded["id"], before["id"]);
    assert_eq!(upgraded["granted_at_ms"], 200_000);
    let state = runtime(store.clone());
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(state, rx, session_factory(Some(rig.path.clone())));

    for (message, revoke_id, requested, expected) in [
        // Within seconds of each other, the removal wins.
        ("message-1", "early-revoke", 180_000, "kept_regranted"),
        ("message-2", "later-revoke", 199_000, "revoked"),
        ("message-3", "later-revoke", 199_000, "not_found"),
    ] {
        send_revoke(
            &rig,
            message,
            json!({
                "module":"plexus", "grant_id":before["id"], "revoke_id":revoke_id,
                "granted_at_ms":before["granted_at_ms"], "requested_at_ms":requested
            }),
        )
        .await;
        let applied = confirmation(&confirmations).await;
        assert_eq!(applied["revoke_id"], revoke_id);
        assert_eq!(applied["grant_id"], before["id"]);
        assert_eq!(applied["outcome"], expected);
        assert!(applied["applied_at_ms"].as_i64().unwrap() >= requested);
        for id in ["exa", "tavily"] {
            assert_eq!(
                store.grant_by_id("direct", id).unwrap().is_some(),
                expected == "kept_regranted"
            );
        }
    }
    let actors: i64 = db.query_row("SELECT count(*) FROM audit_journal WHERE reason_code='permissions_revoke' AND acting_principal='reserved:cingulate'", [], |row| row.get(0)).unwrap();
    assert_eq!(actors, 2);
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_confirmation_leaves_delivery_unacked_until_publish_succeeds() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (mut revokes, confirmations) = provision(&rig).await;
    let stream = stream(&rig).await;
    let mut config = stream.cached_info().config.clone();
    config.max_messages = 1;
    config.discard = async_nats::jetstream::stream::DiscardPolicy::New;
    rig.admin.update_stream(&config).await.unwrap();
    send_revoke(&rig, "message-1", json!({
        "module":"plexus", "grant_id":"plxr_absent", "revoke_id":"ordered-revoke", "requested_at_ms":1
    })).await;
    let (_scratch, store) = tests::test_store("live-revoke-publish-order");
    let state = runtime(store);
    let session = rig.session().await;
    let client = session.client.as_ref().unwrap();
    let mut reader = client.event_reader(DURABLE).await.unwrap();
    assert_eq!(
        apply_next(&state, client, &mut reader).await,
        Err("publish confirmation")
    );
    assert_eq!(revokes.info().await.unwrap().num_ack_pending, 1);
    config.max_messages = 10;
    rig.admin.update_stream(&config).await.unwrap();
    tokio::time::timeout(LIMIT, apply_next(&state, client, &mut reader))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        confirmation(&confirmations).await["revoke_id"],
        "ordered-revoke"
    );
    assert_eq!(revokes.info().await.unwrap().num_ack_pending, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_module_is_terminated_without_removal_or_confirmation() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (mut revokes, confirmations) = provision(&rig).await;
    let client = rig.admin.client();
    let stream = stream(&rig).await.cached_info().config.name.clone();
    let mut terminated = client
        .subscribe(format!(
            "$JS.EVENT.ADVISORY.CONSUMER.MSG_TERMINATED.{stream}.{DURABLE}"
        ))
        .await
        .unwrap();
    client.flush().await.unwrap();
    let (_scratch, store) = tests::test_store("live-revoke-foreign");
    seed_mail(&store, "direct");
    let id = exact_allow(&store, "direct");
    send_revoke(
        &rig,
        "message-foreign",
        json!({
            "module":"aft", "grant_id":id, "revoke_id":"foreign", "requested_at_ms":now_ms()
        }),
    )
    .await;
    send_revoke(&rig, "message-sentinel", json!({
        "module":"plexus", "grant_id":"plxr_absent", "revoke_id":"sentinel", "requested_at_ms":now_ms()
    })).await;
    let state = runtime(store.clone());
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(state, rx, session_factory(Some(rig.path.clone())));
    assert_eq!(confirmation(&confirmations).await["revoke_id"], "sentinel");
    let advisory = tokio::time::timeout(crate::bounded::HANG_GUARD, terminated.next())
        .await
        .expect("wrong-module delivery must be terminated, not acked")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&advisory.payload).unwrap()["stream_seq"],
        1
    );
    tokio::time::timeout(LIMIT, async {
        while revokes.info().await.unwrap().ack_floor.consumer_sequence < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        store.list_target_rules("direct", None).unwrap()[0].rule_id,
        id
    );
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

fn scope() -> CallScope {
    CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "local-head".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some("agent-a".into()),
        delegates: true,
        owner_authorized: true,
        flow_id: None,
    }
}

fn mail_grant(store: &PlexusStore, grantee: &str, action: &str) {
    store
        .insert_grant(&GrantInput {
            grant_id: format!("{grantee}-{action}"),
            principal: "direct".into(),
            connection_id: MAIL.into(),
            grantee_principal: grantee.into(),
            risk_ceiling: "write".into(),
            action_selectors: vec![action.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_rule_waits_two_seconds_then_files_card_and_works_after_first_drain() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (mut revokes, confirmations) = provision(&rig).await;
    let mut config = stream(&rig).await.cached_info().config.clone();
    config.max_messages = 1;
    config.discard = async_nats::jetstream::stream::DiscardPolicy::New;
    rig.admin.update_stream(&config).await.unwrap();
    send_revoke(&rig, "message-before-drain", json!({
        "module":"plexus", "grant_id":"plxr_absent", "revoke_id":"pre-drain", "requested_at_ms":now_ms()
    })).await;
    let (scratch, store) = tests::test_store("live-revoke-gate");
    seed_mail(&store, "direct");
    store
        .set_connection_filters("direct", MAIL, &json!({"write_enabling":["to"]}))
        .unwrap();
    mail_grant(&store, "direct", SEND);
    exact_allow(&store, "direct");
    let mut state = runtime(store.clone());
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.engine = runtime
        .engine
        .clone()
        .with_scope_reader(crate::consent_test_support::live_reader(scope()))
        .with_consent_cards(crate::consent_test_support::pending_cards());
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), rx, session_factory(Some(rig.path.clone())));
    tokio::time::timeout(LIMIT, async {
        while revokes.info().await.unwrap().num_ack_pending == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let authorize = |state: Arc<ModuleState>| {
        tokio::task::spawn_blocking(move || {
            state.runtime.engine.authorize(
                AuthorizationRequest::new("direct", MAIL, SEND, json!({"to":DESTINATION}))
                    .with_scope_attribution_only(scope()),
            )
        })
    };
    let started = std::time::Instant::now();
    let result = authorize(state.clone()).await.unwrap();
    let Err(Denial::ActionRequestCreated { request_id }) = result else {
        panic!("a gated rule must leave the request pending: {result:?}");
    };
    assert!(started.elapsed() >= Duration::from_secs(2));
    let card: Option<String> = rusqlite::Connection::open(scratch.path())
        .unwrap()
        .query_row(
            "SELECT elicitation_id FROM action_requests WHERE request_id=?1",
            [request_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(card.is_some(), "the request must have filed a card");

    // The first drain could not finish while JetStream rejected confirmations.
    config.max_messages = 10;
    rig.admin.update_stream(&config).await.unwrap();
    assert_eq!(confirmation(&confirmations).await["revoke_id"], "pre-drain");
    authorize(state)
        .await
        .unwrap()
        .expect("drain lets the rule cover the call");
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denial_and_module_grants_work_before_first_drain() {
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    let (scratch, store) = tests::test_store("live-revoke-ungated");
    seed_mail(&store, "direct");
    mail_grant(&store, "direct", DRAFT);
    add(
        &store,
        "direct",
        RuleHolder::Agent("agent-a".into()),
        RuleTarget::Action,
        RuleEffect::Deny,
        RuleOrigin::Card("deny-card".into()),
    );
    store
        .set_policy("direct", MAIL, DRAFT, "allow", None)
        .unwrap();

    let source =
        subc_jsonc::jsonc_to_json(include_str!("../../../catalog/exa_rest.jsonc")).unwrap();
    let mut exa: Value = serde_json::from_str(&source).unwrap();
    exa["auth"] = json!({"mode":"none"});
    exa["credential_bindings"] = json!([]);
    let exa = plexus_core::ingest_value(exa).unwrap();
    store
        .upsert_manifest(plexus_core::storage::CATALOG_PRINCIPAL, &exa)
        .unwrap();
    store
        .insert_connection("direct", "default-exa", "exa_rest", "active", &json!({}))
        .unwrap();
    store
        .seed_catalog_from_manifest("direct", "default-exa", "exa_rest")
        .unwrap();
    rusqlite::Connection::open(scratch.path())
        .unwrap()
        .execute(
            "UPDATE connections SET ceiling_risk='read', ceiling_selectors='[\"search\"]'
         WHERE principal='direct' AND connection_id='default-exa'",
            [],
        )
        .unwrap();
    store.ensure_default_search_grants().unwrap();
    store
        .insert_grant(&GrantInput {
            grant_id: "operator-search".into(),
            principal: "direct".into(),
            connection_id: "default-exa".into(),
            grantee_principal: "reserved:aft".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();

    let state = runtime(store);
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(state.clone(), rx, session_factory(Some(rig.path.clone())));
    until(|| rig.provider.issued_count() != 0).await;
    tokio::task::spawn_blocking(move || {
        let engine = &state.runtime.engine;
        let result = engine.authorize(
            AuthorizationRequest::new("direct", MAIL, DRAFT, json!({}))
                .with_scope_attribution_only(scope()),
        );
        assert!(
            matches!(result, Err(Denial::Policy(PolicyDenial::TargetDenied))),
            "{result:?}"
        );
        engine
            .authorize(AuthorizationRequest::new(
                "reserved:aft",
                "default-exa",
                "search",
                json!({"query":"fixture"}),
            ))
            .expect("operator module grant is not gated");
        engine
            .authorize(AuthorizationRequest::new(
                "reserved:broca",
                "default-exa",
                "search",
                json!({"query":"fixture"}),
            ))
            .expect("built-in search label grant is not gated");
    })
    .await
    .unwrap();
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

struct FirstTransport {
    runtime: SessionRuntime,
    maintenance: watch::Receiver<u64>,
}

struct InterruptibleSessions {
    path: PathBuf,
    first_transport: Mutex<Option<tokio::sync::oneshot::Sender<FirstTransport>>>,
}

#[async_trait]
impl SessionFactory for InterruptibleSessions {
    fn needs_idle_session(&self) -> bool {
        true
    }

    async fn open(&self) -> Result<BusSession, BusConnectError> {
        let mut session = build_session(self.path.clone()).await?;
        if let Some(first) = self.first_transport.lock().unwrap().take() {
            // Let the test shut down the first transport without stopping the outbox.
            let transport = FirstTransport {
                runtime: session._transport.take().unwrap(),
                maintenance: session.client.as_ref().unwrap().connection_changes(),
            };
            assert!(first.send(transport).is_ok());
        }
        Ok(session)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_session_keeps_a_card_authorized_reservation_unsent_until_drain() {
    use plexus_core::governance::TransportOutcome;
    let _serial = LIVE.lock().await;
    let rig = LiveRig::start(false).await;
    provision(&rig).await;
    let (_scratch, store) = tests::test_store("live-revoke-replacement");
    seed_mail(&store, "direct");
    store
        .set_connection_filters("direct", MAIL, &json!({"write_enabling":["to"]}))
        .unwrap();
    mail_grant(&store, "direct", SEND);
    let rule_id = exact_allow(&store, "direct");
    let state = runtime(store.clone());
    let sub = tests::seed_connection_and_subscription(&store, "conn-1");
    let (first_transport, transport) = tokio::sync::oneshot::channel();
    let (stop, rx) = mpsc::channel(1);
    let task = spawn_outbox_drain(
        state.clone(),
        rx,
        Arc::new(InterruptibleSessions {
            path: rig.path.clone(),
            first_transport: Mutex::new(Some(first_transport)),
        }),
    );
    let FirstTransport {
        runtime,
        mut maintenance,
    } = tokio::time::timeout(LIMIT, transport)
        .await
        .unwrap()
        .unwrap();
    let engine = state.runtime.engine.clone();
    let reservation = tokio::task::spawn_blocking(move || {
        engine
            .authorize(
                AuthorizationRequest::new("direct", MAIL, SEND, json!({"to":DESTINATION}))
                    .with_scope_attribution_only(scope()),
            )
            .unwrap()
    })
    .await
    .unwrap();

    // Delete the durable before publishing the revoke so JetStream retains it
    // but cannot deliver it to either session until the durable is recreated.
    stream(&rig).await.delete_consumer(DURABLE).await.unwrap();
    send_revoke(
        &rig,
        "message-during-replacement",
        json!({
            "module":"plexus", "grant_id":rule_id, "revoke_id":"replacement-revoke",
            "requested_at_ms":now_ms()
        }),
    )
    .await;
    drop(runtime);
    tokio::time::timeout(LIMIT, maintenance.wait_for(|_| false))
        .await
        .expect("the first session's maintenance task shut down")
        .expect_err("the maintenance watch must close");
    // Wake the outbox even when idle. A successful publish proves the
    // outbox has opened the replacement and started its readers.
    let key = "a".repeat(64);
    tests::insert_test_event(
        &store,
        &sub,
        &key,
        "github_issue_changed",
        "owner/repo",
        &json!({}),
    );
    until(|| {
        store
            .canonical_event_by_key(&key)
            .unwrap()
            .unwrap()
            .published_at_ms
            .is_some()
    })
    .await;
    assert_eq!(rig.provider.issued_count(), 2);
    assert_eq!(
        store.list_target_rules("direct", None).unwrap()[0].rule_id,
        rule_id
    );
    let engine = state.runtime.engine.clone();
    let outcome = tokio::task::spawn_blocking(move || engine.revalidate_and_dispatch(&reservation))
        .await
        .unwrap();
    assert!(
        matches!(&outcome.outcome, TransportOutcome::NotSent { code, .. } if code == "aborted_stale_authorization"),
        "dispatch must refuse before the pending revoke is applied: {:?}",
        outcome.outcome
    );

    let (_revokes, confirmations) = provision(&rig).await;
    let applied = confirmation(&confirmations).await;
    assert_eq!(applied["revoke_id"], "replacement-revoke");
    assert_eq!(applied["outcome"], "revoked");
    stop.send(()).await.unwrap();
    task.await.unwrap();
}
