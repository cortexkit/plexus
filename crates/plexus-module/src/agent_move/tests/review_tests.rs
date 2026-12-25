use super::*;

mod followup;
mod governance_races;
mod lifecycle;

const CONNECTION: &str = "github-handle-app-x";
const DEFAULT_GRANT: &str = "github-default:basal:github-handle-app-x";

fn scope_cut() -> Value {
    params(CUT, AGENT)
}

async fn stage(source: &Arc<PlexusStore>, destination: &Arc<PlexusStore>, peers: &PeersFixture) {
    let cut = scope_cut();
    let _: PrepareReply = accepted(source, peers, Op::Prepare, &cut).await;
    let _: ExportReply = accepted(source, peers, Op::Export, &cut).await;
    let _: ImportReply = accepted(destination, peers, Op::Import, &cut).await;
}

#[tokio::test]
async fn boot_preserves_the_moved_default_grant_decision_and_its_revocation_history() {
    for revoked in [false, true] {
        let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
        if revoked {
            assert!(source.revoke_grant("direct", DEFAULT_GRANT).unwrap());
        }
        source
            .insert_grant(&plexus_core::GrantInput {
                grant_id: "source-narrow-basal".into(),
                principal: "direct".into(),
                connection_id: CONNECTION.into(),
                grantee_principal: "reserved:basal".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["github.issue.get".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
        let (destination, destination_scratch) = empty_store();
        let peers = PeersFixture::default();
        stage(&source, &destination, &peers).await;
        let _: cortexkit_role_agent_data::EmptyReply =
            accepted(&destination, &peers, Op::Activate, &scope_cut()).await;
        let rows = |sql: &rusqlite::Connection| -> Vec<(String, String)> {
            sql.prepare("SELECT grant_id, action_selectors FROM grants WHERE connection_id=?1 AND grantee_principal='reserved:basal' ORDER BY grant_id")
                .unwrap().query_map([CONNECTION], |row| Ok((row.get(0)?, row.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
        };
        let before = rows(&rusqlite::Connection::open(&destination_scratch).unwrap());
        assert_eq!(before.len(), if revoked { 1 } else { 2 });
        drop(destination);
        let reopened = open_file_store(&destination_scratch);
        reopened.ensure_default_grants().unwrap();
        let sql = rusqlite::Connection::open(&destination_scratch).unwrap();
        assert_eq!(rows(&sql), before);
        let tombstone: bool = sql
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM label_grant_revocations
            WHERE principal='direct' AND grant_id=?1)",
                [DEFAULT_GRANT],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tombstone, revoked);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_routes_the_first_resident_read_and_release_unregisters_the_source() {
    use plexus_core::{
        agent_registry::StubAgentRegistry, github::credential::test_support::FixedHandleReadToken,
    };
    let (endpoint, vendor) = crate::test_http::FixedRequestServer::start(
        2,
        "moved bot first read",
        |index, raw| {
            let body = if index == 0 {
                assert!(raw.starts_with("GET /repos/o/x HTTP/"), "{raw}");
                r#"{"full_name":"o/x"}"#
            } else {
                assert!(
                    raw.starts_with("GET /repos/o/x/issues/1/comments HTTP/"),
                    "{raw}"
                );
                r#"[{"id":99}]"#
            };
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        },
    );
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime_with_actions(&[
        "github.repo.get",
        "github.issue_comments.list",
    ]);
    let (destination, _destination_scratch) = empty_store();
    destination
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &crate::test_fixtures::github_manifest(),
        )
        .unwrap();
    let mut runtime = crate::ModuleRuntime::production(
        destination.clone(),
        std::path::Path::new("missing-agent-move-daemon"),
    );
    runtime.endpoint_override = Some(endpoint.clone());
    runtime.agent_registry = Arc::new(StubAgentRegistry::default().with_local_bots());
    runtime.engine = runtime
        .engine
        .clone()
        .with_github_agent_registry(runtime.agent_registry.clone());
    runtime
        .engine
        .set_github_policy_tokens(Arc::new(FixedHandleReadToken(
            plexus_core::ResolvedCredential::new(b"fixture".to_vec(), None, 1),
        )));
    assert!(!runtime.watch_github.held());
    assert!(!runtime.rest_transport.has_connection(CONNECTION));
    let state = Arc::new(crate::ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime,
    });
    let peers = PeersFixture::default();
    destination.assume_github_vault_view();
    stage(&source, &destination, &peers).await;
    dispatch_live(&state, &peers, &envelope(Op::Activate, scope_cut()))
        .await
        .unwrap();
    let body = json!({"name":"github_read","arguments":{"action":"github.repo.get","repository":"o/x","args":{"path":""}}});
    let reply: Value =
        serde_json::from_slice(&send_bound(&state, "aft", Some(head(Some(AGENT))), &body).await)
            .unwrap();
    assert_eq!(reply["result"]["body"]["full_name"], "o/x", "{reply}");
    let invoke = json!({"name":"invoke","arguments":{"op":"call","connection":CONNECTION,"action":"github.issue_comments.list",
        "args":{"repository":"o/x","owner":"o","repo":"x","issue_number":1}}});
    let reply: Value =
        serde_json::from_slice(&send_bound(&state, "aft", Some(head(Some(AGENT))), &invoke).await)
            .unwrap();
    assert_eq!(reply["result"]["transmission"], "completed", "{reply}");
    vendor.join().unwrap();

    let source_runtime = crate::runtime_for_test(source.clone());
    source_runtime
        .reconciler
        .register_connection_transport("direct", CONNECTION, Some(&endpoint))
        .unwrap();
    assert!(source_runtime.rest_transport.has_connection(CONNECTION));
    let source = Arc::new(crate::ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: source_runtime,
    });
    let mut release = scope_cut();
    release["holder"] = json!(BOX);
    release["holderBox"] = json!(BOX);
    dispatch_live(&source, &peers, &envelope(Op::Release, release))
        .await
        .unwrap();
    assert!(!source.runtime.rest_transport.has_connection(CONNECTION));
}

fn envelope(op: Op, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method":op.method(),"params":params})).unwrap()
}

fn receipt(sql: &rusqlite::Connection, nonce: &str, value: &str) {
    sql.execute("INSERT INTO github_bot_receipt(agent_id,request_nonce,request_fingerprint,state,outcome,created_at,updated_at)
        VALUES (?1,?2,'fingerprint','completed',?3,1,1)", (AGENT, nonce, value)).unwrap();
}

#[tokio::test]
async fn an_existing_unmatched_receipt_survives_and_an_after_import_edit_holds_the_cut() {
    for edit in [false, true] {
        let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
        let (destination, destination_scratch) = empty_store();
        let sql = rusqlite::Connection::open(&destination_scratch).unwrap();
        receipt(&sql, "local-only", "{}");
        let peers = PeersFixture::default();
        stage(&source, &destination, &peers).await;
        if edit {
            sql.execute("UPDATE github_bot_receipt SET outcome='{\"changed\":true}' WHERE request_nonce='local-only'", []).unwrap();
        }
        let result = run(&destination, &peers, Op::Activate, &scope_cut()).await;
        if edit {
            assert_eq!(result.unwrap_err().code, RefusalCode::LocalAdvanced);
            assert!(destination.github_handle_for_repo("o/x").unwrap().is_none());
        } else {
            result.unwrap();
            assert!(destination.github_handle_for_repo("o/x").unwrap().is_some());
        }
        assert!(destination
            .github_receipt(AGENT, "local-only")
            .unwrap()
            .is_some());
    }
}

#[tokio::test]
async fn frozen_connection_admin_effects_refuse_and_activation_preserves_narrow_filters() {
    let (_, source, _, source_scratch) = crate::test_fixtures::imported_runtime();
    source.bind_github_repo("o/y", "app-x").unwrap();
    let sql = rusqlite::Connection::open(&source_scratch).unwrap();
    let narrow = json!({"values":{"owner":["o"],"repo":["x"]},"write_enabling":["repo"]});
    sql.execute(
        "UPDATE connections SET resource_filters=?1 WHERE connection_id=?2",
        (narrow.to_string(), CONNECTION),
    )
    .unwrap();
    source
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "move-admin".into(),
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["*".into()],
            authority_kind: "connection_admin".into(),
            expires_at: None,
        })
        .unwrap();
    let peers = PeersFixture::default();
    let (destination, destination_scratch) = empty_store();
    stage(&source, &destination, &peers).await;
    let configure = source
        .configure_connection_filters_if_admin("direct", CONNECTION, "direct", &narrow)
        .unwrap();
    assert!(
        matches!(configure, plexus_core::ConfigureOutcome::AgentMoving),
        "{configure:?}"
    );
    assert_eq!(
        source
            .revoke_connection_if_admin("direct", CONNECTION, "direct")
            .unwrap(),
        plexus_core::ConnectionAdminRevokeOutcome::AgentMoving
    );
    assert!(sql
        .execute(
            "UPDATE connections SET status='revoked' WHERE connection_id=?1",
            [CONNECTION]
        )
        .is_err());
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let filters: String = rusqlite::Connection::open(&destination_scratch)
        .unwrap()
        .query_row(
            "SELECT resource_filters FROM connections WHERE connection_id=?1",
            [CONNECTION],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&filters).unwrap(), narrow);
}

#[tokio::test]
async fn only_a_current_pending_or_approved_request_holds_a_bot_approval_open() {
    let (_, source, _, source_scratch) = crate::test_fixtures::imported_runtime();
    let sql = rusqlite::Connection::open(&source_scratch).unwrap();
    let deadline = plexus_core::now_ms() + 60_000;
    sql.execute("INSERT INTO action_requests(principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,agent_id)
        VALUES ('direct','approval',?1,'add_reaction','{}','schema','aft','pending',?2,1,?3)", (CONNECTION, deadline, AGENT)).unwrap();
    sql.execute("INSERT INTO github_bot_receipt(agent_id,request_nonce,request_fingerprint,state,claim_owner,action_request_id,created_at,updated_at)
        VALUES (?1,'waiting','fingerprint','pending_approval','worker','approval',1,1)", [AGENT]).unwrap();
    assert_eq!(
        source.github_move_busy(AGENT).unwrap().state,
        cortexkit_role_agent_data::busy::BusyState::Busy
    );
    for (status, expiry) in [
        ("denied", deadline),
        ("expired", deadline),
        ("pending", 1),
        ("approved", 1),
    ] {
        sql.execute(
            "UPDATE action_requests SET status=?1, expires_at=?2 WHERE request_id='approval'",
            (status, expiry),
        )
        .unwrap();
        assert_eq!(
            source.github_move_busy(AGENT).unwrap().state,
            cortexkit_role_agent_data::busy::BusyState::Idle
        );
    }
    let _: PrepareReply =
        accepted(&source, &PeersFixture::default(), Op::Prepare, &scope_cut()).await;
}

#[tokio::test]
async fn the_door_pages_and_checks_the_whole_item_even_when_the_bot_has_large_receipts() {
    let (_, source, _, source_scratch) = crate::test_fixtures::imported_runtime();
    let sql = rusqlite::Connection::open(&source_scratch).unwrap();
    let outcome = json!({"fixture": "a".repeat(1_100_000)}).to_string();
    receipt(&sql, "large", &outcome);
    let (destination, destination_scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    let stream = session_ref(AGENT, CUT);
    let bytes = peers.streams.lock().unwrap()[&stream].clone();
    assert!(bytes.len() > 1_048_576);
    // Admission may already have stored both pages when the first reply is lost.
    door::upload(&peers, &stream, &bytes).await.unwrap();
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let imported: String = rusqlite::Connection::open(&destination_scratch)
        .unwrap()
        .query_row(
            "SELECT outcome FROM github_bot_receipt WHERE request_nonce='large'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(imported, outcome);
}

#[tokio::test]
async fn sealed_read_refusals_distinguish_terminal_failures_from_not_ready() {
    struct Fault(&'static str);
    impl Peers for Fault {
        async fn call(
            &self,
            _: Target,
            method: &'static str,
            _: Value,
        ) -> Result<Value, ErrorBody> {
            assert_eq!(method, "session.read");
            Err(ErrorBody::new(
                RefusalCode::from_code(self.0),
                "fixture door refusal",
            ))
        }
    }
    for (wire, code) in [
        ("cut_digest_mismatch", RefusalCode::DigestMismatch),
        ("cut_takeover_closed", RefusalCode::DigestMismatch),
        ("cut_range_not_local", RefusalCode::DigestMismatch),
        ("offset_out_of_range", RefusalCode::DigestMismatch),
        ("cut_import_pending", RefusalCode::CutNotReady),
        ("cut_not_published", RefusalCode::CutNotReady),
    ] {
        let Err(reply) =
            door::download(&Fault(wire), Op::Import, session_ref(AGENT, CUT), CUT).await
        else {
            panic!("expected a refusal for {wire}");
        };
        assert_eq!(reply.code, code, "{wire}");
    }
}

#[tokio::test]
async fn preflight_returns_one_result_per_ref_and_restore_refuses_an_unaddressable_live_copy() {
    let (store, _scratch) = empty_store();
    let peers = PeersFixture::default();
    let multi = json!({"cutId":RESTORE,"refs":[{"ref_kind":"agent","ref":"agent-no-bot"},{"ref_kind":"agent","ref":AGENT}]});
    store
        .put_github_handle(&local_handle(AGENT, "same-app", 1))
        .unwrap();
    let busy: BusyReply = accepted(&store, &peers, Op::Busy, &json!({"refs":multi["refs"]})).await;
    assert_eq!(busy.refs.len(), 2);
    let report: DivergedReply = accepted(&store, &peers, Op::Diverged, &multi).await;
    assert_eq!(report.refs[0].state, DivergedState::AtCut);
    assert_eq!(report.refs[1].state, DivergedState::Advanced);
    assert_eq!(
        run(&store, &peers, Op::Import, &multi)
            .await
            .unwrap_err()
            .code,
        RefusalCode::InvalidRequest
    );
}

#[tokio::test]
async fn restore_divergence_uses_only_local_checkpoints_for_tombstones_and_live_rows() {
    struct NoDoor;
    impl Peers for NoDoor {
        async fn call(
            &self,
            _: Target,
            method: &'static str,
            _: Value,
        ) -> Result<Value, ErrorBody> {
            panic!("restore diverged must not call {method}");
        }
    }
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, destination_scratch) = empty_store();
    let archive = || envelope(Op::Diverged, params(RESTORE, AGENT));
    let check = |body: Value| {
        serde_json::from_value::<DivergedReply>(body)
            .unwrap()
            .refs
            .into_iter()
            .next()
            .unwrap()
    };
    let empty = check(dispatch(&destination, &NoDoor, &archive()).await.unwrap());
    assert_eq!(empty.state, DivergedState::AtCut);

    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    let mut release = scope_cut();
    release["holder"] = json!("author");
    release["holderBox"] = json!(BOX);
    let _: ReleaseReply = accepted(&source, &peers, Op::Release, &release).await;
    let tombstoned = check(dispatch(&source, &NoDoor, &archive()).await.unwrap());
    assert_eq!(tombstoned.state, DivergedState::AtCut);

    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let unchanged = check(dispatch(&destination, &NoDoor, &archive()).await.unwrap());
    assert_eq!(unchanged.state, DivergedState::AtCut);

    let sql = rusqlite::Connection::open(&destination_scratch).unwrap();
    receipt(&sql, "after-restore-checkpoint", "{}");
    let changed = check(dispatch(&destination, &NoDoor, &archive()).await.unwrap());
    assert_eq!(changed.state, DivergedState::Advanced);
    assert!(changed.reason.unwrap().contains("github_bot_receipt"));
}

#[tokio::test]
async fn restore_import_refuses_a_door_reply_for_a_different_source_cut() {
    struct WrongArchive(PeersFixture);
    impl Peers for WrongArchive {
        async fn call(
            &self,
            target: Target,
            method: &'static str,
            params: Value,
        ) -> Result<Value, ErrorBody> {
            let mut reply = self.0.call(target, method, params).await?;
            if method == "session.read" {
                reply["sourceCutId"] = json!(BOX);
            }
            Ok(reply)
        }
    }
    let peers = WrongArchive(PeersFixture::default());
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, _destination_scratch) = empty_store();
    let _: PrepareReply = accepted(&source, &peers.0, Op::Prepare, &scope_cut()).await;
    let mut request = params(RESTORE, AGENT);
    request["sourceCutId"] = json!(CUT);
    let Err(error) = dispatch(&destination, &peers, &envelope(Op::Import, request)).await else {
        panic!("accepted a different archive source");
    };
    assert_eq!(error.code, RefusalCode::DigestMismatch);
}

fn generic_handle_read() -> plexus_core::AuthorizationRequest {
    plexus_core::AuthorizationRequest::new(
        "reserved:aft",
        CONNECTION,
        "github.issue_comments.list",
        json!({"repository":"o/x","owner":"o","repo":"x","issue_number":1}),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn governance_fences_generic_handle_reads_before_vault_and_after_mint() {
    use plexus_core::agent_registry::{AgentLookup, AgentRegistry, AgentResidence, BotResidence};
    use plexus_core::github::credential::test_support::ScriptedPolicyToken;
    use plexus_core::TransportOutcome;
    use std::sync::mpsc;
    struct Registry(AtomicBool);
    impl AgentRegistry for Registry {
        fn lookup(&self, _: &str) -> AgentLookup {
            AgentLookup::Known
        }

        fn bot_residence(&self, _: &str) -> BotResidence {
            if self.0.load(Ordering::SeqCst) {
                BotResidence::Local
            } else {
                BotResidence::Remote(Some(AgentResidence {
                    holder_box: BOX.into(),
                    epoch: 5,
                }))
            }
        }
    }
    let (runtime, store, transport, _scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
    let registry = Arc::new(Registry(AtomicBool::new(true)));
    let called = Arc::new(AtomicUsize::new(0));
    let (began, minted) = mpsc::sync_channel(1);
    let (unblock, resume) = mpsc::sync_channel(1);
    let resume = Mutex::new(resume);
    let count = called.clone();
    let engine = runtime
        .runtime
        .engine
        .clone()
        .with_github_agent_registry(registry.clone())
        .with_test_github_policy_tokens(ScriptedPolicyToken(move || {
            count.fetch_add(1, Ordering::SeqCst);
            began.send(()).unwrap();
            resume
                .lock()
                .unwrap()
                .recv_timeout(crate::bounded::HANG_GUARD)
                .unwrap();
            Ok(plexus_core::ResolvedCredential::anonymous())
        }));
    let remote = engine.authorize(generic_handle_read()).unwrap();
    registry.0.store(false, Ordering::SeqCst);
    let result = engine.revalidate_and_dispatch(&remote);
    assert!(
        matches!(result.outcome, TransportOutcome::NotSent { code, .. } if code == "agent_moved")
    );
    assert_eq!(called.load(Ordering::SeqCst), 0);

    registry.0.store(true, Ordering::SeqCst);
    let late = tokio::task::spawn_blocking({
        let engine = engine.clone();
        move || {
            plexus_core::github::reads::read_scoped(
                &engine,
                "reserved:aft",
                "github.issue_comments.list",
                &json!("o/x"),
                &json!({"issue_number":1}),
                None,
            )
        }
    });
    tokio::task::spawn_blocking(move || minted.recv_timeout(crate::bounded::HANG_GUARD).unwrap())
        .await
        .unwrap();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&store, &peers, Op::Prepare, &scope_cut()).await;
    let new = engine.authorize(generic_handle_read()).unwrap_err();
    assert_eq!(new.reason_code(), "agent_moving");
    unblock.send(()).unwrap();
    let result = late.await.unwrap();
    assert!(
        matches!(result, Err(plexus_core::github::reads::ReadError::Dispatch(outcome))
        if matches!(&outcome.outcome, TransportOutcome::NotSent { code, .. } if code == "agent_moving"))
    );
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert!(transport.requests().is_empty());
}
