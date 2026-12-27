use super::*;
use crate::github_read_frame_tests::bot_read_tests::{head, send_bound};
use crate::test_fixtures::{imported_runtime_with_actions, open_file_store};
use crate::ModuleRuntime;
use cortexkit_role_agent_data::release::ReleaseReply;
use plexus_core::github::credential::test_support::ScriptedPolicyToken;
use plexus_core::github::receipt::Claim;
use plexus_core::test_scratch::Scratch;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
};

mod arrival;
mod restored;
mod restrictions;
mod review_tests;

const AGENT: &str = "agent-x";
const CUT: &str = "0123456789abcdef0123456789abcdef";
const RESTORE: &str = "1234567890abcdef1234567890abcdef";
const BOX: &str = "fedcba9876543210fedcba9876543210";
const ARCHIVE: &str = "abcdef0123456789abcdef0123456789";

#[derive(Default)]
struct PeersFixture {
    streams: Mutex<BTreeMap<String, Vec<u8>>>,
    present: AtomicBool,
    lost: AtomicBool,
    status_reads: AtomicUsize,
    calls: AtomicUsize,
}

impl Peers for PeersFixture {
    async fn call(
        &self,
        target: Target,
        method: &'static str,
        params: Value,
    ) -> Result<Value, ErrorBody> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match (target, method) {
            (Target::Vault, "github_app.present") => {
                Ok(json!({"present":self.present.load(Ordering::SeqCst)}))
            }
            (Target::Driver, "agent.move_status") => {
                assert_eq!(params, json!({"cut_id":RESTORE}));
                self.status_reads.fetch_add(1, Ordering::SeqCst);
                Ok(if self.lost.load(Ordering::SeqCst) {
                    json!({"losses":[{"participant":"claustrum","reason":"fleet_key_unavailable","count":1}]})
                } else {
                    json!({"step":"activating"})
                })
            }
            (Target::Door, _) => {
                let session = params["sessionRef"].as_str().unwrap();
                let mut streams = self.streams.lock().unwrap();
                match method {
                    "session.admit" => {
                        let body = hex::decode(params["bytes"].as_str().unwrap()).unwrap();
                        assert!(body.len() <= 1_048_576);
                        let already = streams.entry(session.into()).or_default();
                        if params["fromOffset"].as_u64() != Some(already.len() as u64) {
                            let mut error = ErrorBody::new(
                                RefusalCode::from_code("offset_mismatch"),
                                "already admitted",
                            );
                            error.detail = Some(json!({"expectedOffset":already.len()}));
                            return Err(error);
                        }
                        already.extend(body);
                        Ok(json!({"durableOffset":already.len()}))
                    }
                    "session.read" => {
                        let cut = params["cutId"].as_str();
                        if let Some(cut) = cut {
                            assert!(matches!(cut, CUT | RESTORE | ARCHIVE));
                        }
                        let Some(body) = streams.get(session) else {
                            return Err(ErrorBody::new(
                                RefusalCode::from_code("cut_item_missing"),
                                "no item",
                            ));
                        };
                        let from = params["fromOffset"].as_u64().unwrap() as usize;
                        let limit = params["limit"].as_u64().unwrap() as usize;
                        assert!(limit <= 1_048_576);
                        let end = (from + limit).min(body.len());
                        let mut reply = json!({"floor":0,"fromOffset":from,"endOffset":end,"streamEnd":body.len(),
                            "midstate":{"chaining":"6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19","tail":""},
                            "bytes":hex::encode(&body[from..end]),"digest":plexus_core::jcs::sha256_hex(body)});
                        if cut == Some(RESTORE) {
                            reply["sourceCutId"] = json!(CUT);
                        }
                        Ok(reply)
                    }
                    _ => panic!("unexpected door call {method}"),
                }
            }
            _ => panic!("unexpected peer call {method}"),
        }
    }
}

fn params(cut: &str, agent: &str) -> Value {
    json!({"cutId":cut,"refs":[{"ref_kind":"agent","ref":agent}]})
}

async fn run(
    store: &Arc<PlexusStore>,
    peers: &PeersFixture,
    op: Op,
    params: &Value,
) -> Result<Value, ErrorBody> {
    let request = Request::decode(op.method(), params).expect("valid contract request");
    let bytes =
        serde_json::to_vec(&json!({"method":op.method(),"params":request.params()})).unwrap();
    dispatch(store, peers, &bytes).await
}

async fn accepted<T: serde::de::DeserializeOwned>(
    store: &Arc<PlexusStore>,
    peers: &PeersFixture,
    op: Op,
    params: &Value,
) -> T {
    let result = run(store, peers, op, params)
        .await
        .unwrap_or_else(|error| panic!("{}: {error:?}", op.method()));
    serde_json::from_value(result).unwrap()
}

fn empty_store() -> (Arc<PlexusStore>, Scratch) {
    let scratch = Scratch::database("github-agent-move");
    (Arc::new(open_file_store(&scratch)), scratch)
}

#[tokio::test]
async fn participant_route_admits_only_the_unscoped_driver_and_uses_role_envelopes() {
    use crate::{ModuleState, RouteBindings};
    use subc_protocol::{
        call_mode::CallMode,
        scope::{ScopeKind, ScopeStamp},
        session::ModuleControlRequest,
        BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget,
    };

    async fn exchange(
        state: &Arc<ModuleState>,
        routes: &Arc<RouteBindings>,
        channel: u16,
        epoch: u32,
        body: Value,
    ) -> (FrameType, Value) {
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let (writer, mut reader) = tokio::sync::mpsc::channel(2);
        assert!(crate::handle_frame(frame, &writer, state, routes)
            .await
            .unwrap());
        let frame = crate::bounded::recv_within(
            reader.recv(),
            crate::bounded::HANG_GUARD,
            "agent-data response",
        )
        .await;
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }

    let (store, _scratch) = empty_store();
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store),
    });
    let driver = Principal::Reserved {
        module_id: "entorhinal".into(),
    };
    let wrong = Principal::Reserved {
        module_id: "entorhinal-x".into(),
    };
    let stamp = ScopeStamp::new(driver.clone(), "agent:example", 1, ScopeKind::Head);
    for (principal, scope, admitted) in [
        (wrong, None, false),
        (Principal::Direct, None, false),
        (driver.clone(), Some(stamp), false),
        (driver, None, true),
    ] {
        let routes = Arc::new(RouteBindings::new());
        let bound = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: 42,
            epoch: 5,
            target: RouteTarget::InternalService {
                module_id: "plexus".into(),
                service_id: cortexkit_role_agent_data::SERVICE_ID.into(),
            },
            identity: BindIdentity::new("agent-move-test", "module"),
            principal: Some(principal),
            scope,
            call_mode: Some(CallMode::Classic),
            role_versions: None,
            consumer_capabilities: None,
            admission_facts: None,
        })
        .unwrap();
        let (frame, reply) = exchange(&state, &routes, 0, 0, bound).await;
        assert_eq!(frame == FrameType::Response, admitted, "{reply}");
        if admitted {
            let (frame, reply) = exchange(
                &state,
                &routes,
                42,
                5,
                json!({"method":Op::Describe.method(),"params":{}}),
            )
            .await;
            assert_eq!(frame, FrameType::Response, "{reply}");
            let describe: DescribeReply = serde_json::from_value(reply["result"].clone()).unwrap();
            assert_eq!(describe.stores.len(), 1);
            let (frame, reply) = exchange(
                &state,
                &routes,
                42,
                5,
                json!({"method":Op::Prepare.method(),"params":{}}),
            )
            .await;
            assert_eq!(frame, FrameType::Error, "{reply}");
            assert_eq!(reply["code"], "invalid_request");
        }
    }
}

fn count_policy_keys(runtime: &mut ModuleRuntime, token_requests: Arc<AtomicUsize>) {
    runtime
        .engine
        .set_github_policy_tokens(Arc::new(ScriptedPolicyToken(move || {
            token_requests.fetch_add(1, Ordering::SeqCst);
            Ok(plexus_core::ResolvedCredential::anonymous())
        })));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn residence_admits_reads_without_a_role_and_refuses_a_remote_fonso() {
    use plexus_core::agent_registry::{AgentLookup, AgentRegistry, AgentResidence, BotResidence};
    struct Remote;
    impl AgentRegistry for Remote {
        fn lookup(&self, _: &str) -> AgentLookup {
            AgentLookup::Known
        }

        fn bot_residence(&self, _: &str) -> BotResidence {
            BotResidence::Remote(Some(AgentResidence {
                holder_box: BOX.into(),
                epoch: 5,
            }))
        }
    }

    let token_requests = Arc::new(AtomicUsize::new(0));
    let (mut state, _, transport, _scratch) = imported_runtime_with_actions(&["github.repo.get"]);
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    count_policy_keys(runtime, token_requests.clone());
    runtime.without_a_role();
    // The watch uses the same connection only inside its still-leased poll.
    let guard = runtime.watch_github.dispatch_guard();
    let connection = "github-handle-app-x";
    assert_eq!(guard(connection), None);
    assert!(
        plexus_core::transport::as_github_watch_leg_for_test(connection, || guard(connection))
            .is_some()
    );
    transport.set_response(plexus_core::MockResponse::Success(
        json!({"status":200,"body":{"full_name":"o/x"},"next_page":null,"rate_limit":null}),
    ));
    let read = json!({"name":"github_read","arguments":{"action":"github.repo.get","repository":"o/x","args":{"path":""}}});
    let response: Value =
        serde_json::from_slice(&send_bound(&state, "aft", Some(head(Some(AGENT))), &read).await)
            .unwrap();
    assert!(response["result"].is_object(), "{response}");
    assert_eq!(transport.requests().len(), 1);

    Arc::get_mut(&mut state).unwrap().runtime.agent_registry = Arc::new(Remote);
    let before = token_requests.load(Ordering::SeqCst);
    assert_eq!(before, 1);
    for body in [
        read,
        json!({"name":"github","arguments":{"op":"bot_request","request_nonce":"remote",
        "request":{"action":"issue reaction","repository":"o/x","target":{"number":2},"body":{"reaction":"eyes"}}}}),
    ] {
        let principal = Principal::Reserved {
            module_id: "aft".into(),
        };
        let stamp = subc_protocol::scope::ScopeStamp::new(
            principal,
            "head-session",
            1,
            subc_protocol::scope::ScopeKind::Head,
        )
        .with_attributes(
            subc_protocol::scope::ScopeAttributes::new()
                .with_agent_id(Some(AGENT.into()))
                .with_delegates(true),
        )
        .with_owner_authorized(true);
        let response: Value =
            serde_json::from_slice(&send_bound(&state, "aft", Some(stamp), &body).await).unwrap();
        assert_eq!(response["error"]["code"], "agent_moved", "{response}");
        assert_eq!(response["error"]["detail"]["holder_box"], BOX);
        assert_eq!(response["error"]["transmission"], "not_sent");
    }
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(token_requests.load(Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn move_round_trip_fences_source_and_serves_new_bindings_on_destination() {
    let token_requests = Arc::new(AtomicUsize::new(0));
    let (mut source_runtime, source, transport, _source_scratch) =
        imported_runtime_with_actions(&["github.repo.get"]);
    count_policy_keys(
        &mut Arc::get_mut(&mut source_runtime).unwrap().runtime,
        token_requests.clone(),
    );
    let (destination, destination_scratch) = empty_store();
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let cut = params(CUT, AGENT);

    let prepared: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    assert_eq!(prepared.items.len(), 1);
    assert!(prepared.items[0].frozen);
    let read = json!({"name":"github_read","arguments":{"action":"github.repo.get","repository":"o/x","args":{}}});
    let bytes = send_bound(&source_runtime, "aft", Some(head(Some(AGENT))), &read).await;
    let refusal: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(refusal["error"]["code"], "agent_moving");
    assert_eq!(refusal["error"]["transmission"], "not_sent");
    assert_eq!(refusal["error"]["retryable"], true);
    assert_eq!(token_requests.load(Ordering::SeqCst), 0);
    assert!(transport.requests().is_empty());

    let exported: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    assert_eq!(exported.items[0].end_offset, prepared.items[0].end_offset);
    let diverged: DivergedReply = accepted(&destination, &peers, Op::Diverged, &cut).await;
    assert_eq!(diverged.refs[0].state, DivergedState::AtCut);
    let imported: ImportReply = accepted(&destination, &peers, Op::Import, &cut).await;
    assert_eq!(imported.items[0].digest, prepared.items[0].digest);
    let before = destination.github_repo_binding_generation().unwrap();
    assert!(destination.github_handle_for_repo("o/x").unwrap().is_none());
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&destination, &peers, Op::Activate, &cut).await;
    let bound =
        plexus_core::github::control::bindings_read_for_agent(&destination, "reserved:aft", AGENT)
            .unwrap();
    assert!(bound["repo_binding_generation"].as_i64().unwrap() > before);
    assert_eq!(bound["bindings"][0]["repository"], "o/x");
    let db = rusqlite::Connection::open(&destination_scratch).unwrap();
    let audit_cut: String = db
        .query_row(
            "SELECT request_id FROM audit_journal WHERE action='agent_move_in'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audit_cut, CUT);

    let mut release = cut.clone();
    release["holder"] = json!("author");
    release["holderBox"] = json!(BOX);
    let released: ReleaseReply = accepted(&source, &peers, Op::Release, &release).await;
    assert!(released.enforced);
    let bytes = send_bound(&source_runtime, "aft", Some(head(Some(AGENT))), &read).await;
    let moved: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(moved["error"]["code"], "agent_moved");
    assert_eq!(moved["error"]["detail"]["holder_box"], BOX);
    assert!(source.github_handle_for_repo("o/x").unwrap().is_none());
    release["holderBox"] = json!(CUT);
    assert_eq!(
        run(&source, &peers, Op::Release, &release)
            .await
            .unwrap_err()
            .code,
        RefusalCode::IdReused
    );
}

#[tokio::test]
async fn claimed_receipt_and_waiting_card_refuse_prepare() {
    let (_, store, _, scratch) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let busy = json!({"refs":[{"ref_kind":"agent","ref":AGENT}]});
    let cut = params(CUT, AGENT);
    let now = plexus_core::storage::now_ms();
    let claim = store
        .claim_github_receipt(
            AGENT,
            "writing",
            "same",
            "owner",
            &json!({}),
            &[],
            None,
            now,
            120,
        )
        .unwrap();
    assert!(matches!(claim, Claim::Owned(_)));
    let reply: BusyReply = accepted(&store, &peers, Op::Busy, &busy).await;
    assert_eq!(
        reply.refs[0].reason_code.as_deref(),
        Some("write_in_flight")
    );
    let denied = run(&store, &peers, Op::Prepare, &cut).await.unwrap_err();
    assert_eq!(denied.code, RefusalCode::Busy);
    assert!(denied.typed_detail().unwrap().is_some());
    assert_eq!(peers.calls.load(Ordering::SeqCst), 0);
    assert!(store.github_bot_move_gate(AGENT).unwrap().is_none());
    store
        .release_github_claim(AGENT, "writing", "owner", now)
        .unwrap();

    let db = rusqlite::Connection::open(&scratch).unwrap();
    db.execute("INSERT INTO github_manifest_binding (agent_id,app_handle_id,repository,state,card_id,present)
        VALUES ('agent-x','app-x','o/new','pending','card-42',1)", []).unwrap();
    let reply: BusyReply = accepted(&store, &peers, Op::Busy, &busy).await;
    assert_eq!(
        reply.refs[0].detail.as_ref().unwrap()["refs"][0],
        json!({"repository":"o/new","card_id":"card-42"})
    );
    let denied = run(&store, &peers, Op::Prepare, &cut).await.unwrap_err();
    assert_eq!(denied.code, RefusalCode::Busy);
    assert!(denied.detail.unwrap()["refs"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("o/new is waiting for approval card card-42"));
    assert_eq!(peers.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn no_bot_moves_empty_and_replays_every_completed_op() {
    let (source, _source_scratch) = empty_store();
    let (destination, _destination_scratch) = empty_store();
    let peers = PeersFixture::default();
    let cut = params(CUT, "no-bot");
    let described: DescribeReply = accepted(&source, &peers, Op::Describe, &json!({})).await;
    assert_eq!(described.ref_kinds, ["agent"]);
    assert_eq!(described.stores[0].name, "github-bot");
    assert_eq!(described.stores[0].sync_class, "agent");
    assert_eq!(
        serde_json::to_value(described).unwrap(),
        json!({
            "ref_kinds":["agent"],"stores":[{"name":"github-bot","sync_class":"agent"}],
            "archive":true,"external":false,"formats":{"writes":{"agent":"plexus-agent/1"},"reads":["plexus-agent/1"]}
        })
    );
    let prepared: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    assert!(prepared.items.is_empty());
    let exported: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    assert!(exported.items.is_empty());
    let imported: ImportReply = accepted(&destination, &peers, Op::Import, &cut).await;
    assert!(imported.items.is_empty());
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&destination, &peers, Op::Activate, &cut).await;
    let mut release = cut.clone();
    release["holder"] = json!("author");
    assert!(
        accepted::<ReleaseReply>(&source, &peers, Op::Release, &release)
            .await
            .enforced
    );
    assert_eq!(
        accepted::<PrepareReply>(&source, &peers, Op::Prepare, &cut).await,
        prepared
    );
    assert_eq!(
        accepted::<ImportReply>(&destination, &peers, Op::Import, &cut).await,
        imported
    );
    assert!(
        accepted::<ReleaseReply>(&source, &peers, Op::Release, &release)
            .await
            .enforced
    );
    assert!(peers.streams.lock().unwrap().is_empty());
}

fn local_handle(
    agent: &str,
    id: &str,
    app: i64,
) -> plexus_core::storage::github_store::GithubHandle {
    plexus_core::storage::github_store::GithubHandle {
        app_handle_id: id.into(),
        agent_id: agent.into(),
        app_id: app,
        installation_id: None,
        credential_reference: format!("github_app:{id}"),
        credential_generation: 0,
        status: "enabled".into(),
        proven_at: None,
        connection_principal: "direct".into(),
        connection_id: format!("github-handle-{id}"),
    }
}

#[tokio::test]
async fn abort_unfreezes_source_and_clears_destination_reservations() {
    use plexus_core::storage::github_store::GithubHandleBind;
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, _destination_scratch) = empty_store();
    let (untouched, _untouched_scratch) = empty_store();
    let peers = PeersFixture::default();
    let cut = params(CUT, AGENT);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&untouched, &peers, Op::Abort, &cut).await;
    let status: StatusReply = accepted(&untouched, &peers, Op::Status, &cut).await;
    assert_eq!(status.step, cortexkit_role_agent_data::step::Step::Aborted);
    assert_eq!(
        run(&untouched, &peers, Op::Import, &cut)
            .await
            .unwrap_err()
            .code,
        RefusalCode::InvalidState
    );

    let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    let _: ImportReply = accepted(&destination, &peers, Op::Import, &cut).await;
    destination
        .put_github_handle(&local_handle("another", "another-handle", 3))
        .unwrap();
    let bind = GithubHandleBind {
        app_handle_id: "another-handle".into(),
        repositories: vec!["o/x".into()],
        installation: vec!["o/x".into()],
        dry_run: true,
    };
    assert_eq!(
        destination
            .bind_github_handle_repos(&bind)
            .unwrap()
            .unwrap_err(),
        "repository_reserved_by_move"
    );
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&destination, &peers, Op::Abort, &cut).await;
    let _: cortexkit_role_agent_data::EmptyReply = accepted(&source, &peers, Op::Abort, &cut).await;
    assert!(destination.bind_github_handle_repos(&bind).unwrap().is_ok());
    assert!(source.github_bot_move_gate(AGENT).unwrap().is_none());
    assert!(source.github_handle_for_repo("o/x").unwrap().is_some());
    assert_eq!(
        run(&destination, &peers, Op::Activate, &cut)
            .await
            .unwrap_err()
            .code,
        RefusalCode::InvalidState
    );
}

#[tokio::test]
async fn divergence_names_conflicts_and_activate_holds_only_for_a_new_conflict() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, destination_scratch) = empty_store();
    let peers = PeersFixture::default();
    let cut = params(CUT, AGENT);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    let div: DivergedReply = accepted(&destination, &peers, Op::Diverged, &cut).await;
    assert_eq!(div.refs[0].state, DivergedState::AtCut);
    destination
        .put_github_handle(&local_handle(AGENT, "other-app", 1))
        .unwrap();
    let div: DivergedReply = accepted(&destination, &peers, Op::Diverged, &cut).await;
    assert_eq!(div.refs[0].state, DivergedState::Advanced);
    assert!(div.refs[0]
        .reason
        .as_ref()
        .unwrap()
        .contains("GitHub App 1"));
    assert_eq!(
        run(&destination, &peers, Op::Import, &cut)
            .await
            .unwrap_err()
            .code,
        RefusalCode::LocalAdvanced
    );
    let db = rusqlite::Connection::open(&destination_scratch).unwrap();
    db.execute(
        "UPDATE github_app_handle SET agent_id='other-agent',app_id=999 WHERE app_handle_id='other-app'",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO github_repo_binding (repository,app_handle_id) VALUES ('o/x','other-app')",
        [],
    )
    .unwrap();
    let div: DivergedReply = accepted(&destination, &peers, Op::Diverged, &cut).await;
    assert_eq!(div.refs[0].state, DivergedState::AtCut);
    let conflict = run(&destination, &peers, Op::Import, &cut)
        .await
        .unwrap_err();
    assert_eq!(conflict.code, RefusalCode::LocalAdvanced);
    assert!(conflict.message.contains("o/x"));
    db.execute("DELETE FROM github_repo_binding WHERE repository='o/x'", [])
        .unwrap();
    let _: ImportReply = accepted(&destination, &peers, Op::Import, &cut).await;
    // A different local handle can still appear after import, even though
    // binding its repositories is barred by the reservation.
    destination
        .put_github_handle(&local_handle(AGENT, "arrived-late", 77))
        .unwrap();
    let denied = run(&destination, &peers, Op::Activate, &cut)
        .await
        .unwrap_err();
    assert_eq!(denied.code, RefusalCode::LocalAdvanced);
    assert!(denied.message.contains("77"));
    assert!(destination.github_handle_for_repo("o/x").unwrap().is_none());
}

#[tokio::test]
async fn archive_restore_handles_live_missing_and_already_absent_keys() {
    for (was_live, restore_key, lost) in [
        (true, true, false),
        (true, false, true),
        (false, false, false),
    ] {
        let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
        let (destination, _destination_scratch) = empty_store();
        let peers = PeersFixture::default();
        peers.present.store(was_live, Ordering::SeqCst);
        let cut = params(CUT, AGENT);
        let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
        let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
        let mut archive = cut;
        archive["archive"] = json!(ARCHIVE);
        assert!(
            accepted::<ReleaseReply>(&source, &peers, Op::Release, &archive)
                .await
                .enforced
        );
        assert_eq!(
            source
                .github_bot_move_gate(AGENT)
                .unwrap()
                .unwrap()
                .detail(),
            Some(json!({"archive":ARCHIVE}))
        );

        let mut restore = params(RESTORE, AGENT);
        restore["sourceCutId"] = json!(CUT);
        let imported: ImportReply = accepted(&destination, &peers, Op::Import, &restore).await;
        assert_eq!(imported.items[0].session_ref, session_ref(AGENT, CUT));
        peers.present.store(restore_key, Ordering::SeqCst);
        peers.lost.store(lost, Ordering::SeqCst);
        let _: cortexkit_role_agent_data::EmptyReply =
            accepted(&destination, &peers, Op::Activate, &restore).await;
        let _: cortexkit_role_agent_data::EmptyReply =
            accepted(&destination, &peers, Op::Activate, &restore).await;
        assert_eq!(peers.status_reads.load(Ordering::SeqCst), usize::from(lost));
        let handles = destination.github_handles_for_agent(AGENT).unwrap();
        assert_eq!(handles[0].status, if lost { "disabled" } else { "enabled" });
        assert_eq!(handles[0].repositories.is_empty(), lost);
        let bindings = plexus_core::github::control::bindings_read_for_agent(
            &destination,
            "reserved:aft",
            AGENT,
        )
        .unwrap();
        assert_eq!(bindings["bindings"].as_array().unwrap().is_empty(), lost);
    }
}

/// Archives keep packages that name the signed policy an older version had
/// applied. They must open unchanged, and the bot gets nothing from that member.
#[tokio::test]
async fn an_archived_package_that_names_an_applied_policy_still_restores() {
    const MAGIC: &[u8] = b"ck-plexus-agent/1\n";
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let cut = params(CUT, AGENT);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    let _: ExportReply = accepted(&source, &peers, Op::Export, &cut).await;
    let session = session_ref(AGENT, CUT);
    let written = peers.streams.lock().unwrap()[&session].clone();
    let package: Value = serde_json::from_slice(written.strip_prefix(MAGIC).unwrap()).unwrap();
    // An older version refuses a package that lacks the member.
    assert_eq!(package.get("policy_applied"), Some(&Value::Null));

    let applied = json!({"service":"github","agent":AGENT,"policy_version":41,
        "policy_sha256":"ab".repeat(32),"manifest_version":9,
        "grant_ids":"[\"policy:github:agent-x:github-handle-app-x:v41\"]","applied_at_ms":1});
    let mut other_agent = applied.clone();
    other_agent["agent"] = json!("agent-y");
    let mut unknown_member = applied.clone();
    unknown_member["extra"] = json!(1);
    for (member, opens) in [
        (applied, true),
        (other_agent, false),
        (unknown_member, false),
    ] {
        let mut older = package.clone();
        older["policy_applied"] = member;
        let mut bytes = MAGIC.to_vec();
        bytes.extend(plexus_core::jcs::canonicalize(&older).unwrap());
        peers.streams.lock().unwrap().insert(session.clone(), bytes);
        let (destination, destination_scratch) = empty_store();
        let mut restore = params(RESTORE, AGENT);
        restore["sourceCutId"] = json!(CUT);
        if !opens {
            assert!(run(&destination, &peers, Op::Import, &restore)
                .await
                .is_err());
            continue;
        }
        let _: ImportReply = accepted(&destination, &peers, Op::Import, &restore).await;
        let _: cortexkit_role_agent_data::EmptyReply =
            accepted(&destination, &peers, Op::Activate, &restore).await;
        let handles = destination.github_handles_for_agent(AGENT).unwrap();
        assert_eq!(handles[0].status, "enabled");
        assert_eq!(handles[0].repositories, ["o/x"]);
        let applied_rows: i64 = rusqlite::Connection::open(&destination_scratch)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM policy_applied", [], |row| row.get(0))
            .unwrap();
        assert_eq!(applied_rows, 0);
    }
}

#[tokio::test]
async fn export_aborts_if_vault_presence_changed_during_prepare_pass() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let cut = params(CUT, AGENT);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &cut).await;
    peers.present.store(true, Ordering::SeqCst);
    let error = run(&source, &peers, Op::Export, &cut).await.unwrap_err();
    assert_eq!(error.code, RefusalCode::ParticipantFailed);
    assert_eq!(
        error
            .participant_failed_detail()
            .unwrap()
            .unwrap()
            .reason
            .as_deref(),
        Some("key_state_changed")
    );
    let _: cortexkit_role_agent_data::EmptyReply = accepted(&source, &peers, Op::Abort, &cut).await;
    assert!(source.github_bot_move_gate(AGENT).unwrap().is_none());
}
