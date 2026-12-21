use super::*;

#[tokio::test]
async fn status_and_repeated_activate_require_live_registration() {
    let (_, source, _, source_scratch) = crate::test_fixtures::imported_runtime();
    rusqlite::Connection::open(&source_scratch)
        .unwrap()
        .execute(
            "UPDATE connections SET status='degraded' WHERE connection_id=?1",
            [CONNECTION],
        )
        .unwrap();
    let (destination, _scratch) = empty_store();
    let state = Arc::new(crate::ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(destination.clone()),
    });
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    let activate = envelope(Op::Activate, scope_cut());
    let status = envelope(Op::Status, scope_cut());
    for (name, body) in [
        ("activate", &activate),
        ("status", &status),
        ("repeat activate", &activate),
    ] {
        assert_eq!(
            dispatch_live(&state, &peers, body).await.unwrap_err().code,
            RefusalCode::Unavailable,
            "{name}"
        );
        assert!(!state.runtime.rest_transport.has_connection(CONNECTION));
    }
    destination
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &crate::test_fixtures::github_manifest(),
        )
        .unwrap();
    let reply: StatusReply =
        serde_json::from_value(dispatch_live(&state, &peers, &status).await.unwrap()).unwrap();
    assert_eq!(reply.step, cortexkit_role_agent_data::step::Step::Activated);
    assert!(state.runtime.rest_transport.has_connection(CONNECTION));
    dispatch_live(&state, &peers, &activate).await.unwrap();
}

#[tokio::test]
async fn import_refuses_a_bare_transport_id_owned_by_someone_else() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, _scratch) = empty_store();
    destination
        .insert_connection(
            "other-owner",
            CONNECTION,
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    let refusal = run(&destination, &peers, Op::Import, &scope_cut())
        .await
        .unwrap_err();
    assert_eq!(refusal.code, RefusalCode::LocalAdvanced);
    assert!(destination
        .connection("direct", CONNECTION)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn import_accepts_the_same_checkpoint_that_diverged_calls_at_cut() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, _scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let mut restore = params(RESTORE, AGENT);
    let diverged: DivergedReply = accepted(&destination, &peers, Op::Diverged, &restore).await;
    assert_eq!(diverged.refs[0].state, DivergedState::AtCut);
    restore["sourceCutId"] = json!(CUT);
    let _: ImportReply = accepted(&destination, &peers, Op::Import, &restore).await;
    run(&destination, &peers, Op::Activate, &restore)
        .await
        .unwrap();
}

#[tokio::test]
async fn import_rejects_receipts_if_any_identity_or_result_field_disagrees() {
    let (_, source, _, source_scratch) = crate::test_fixtures::imported_runtime();
    let source_db = rusqlite::Connection::open(&source_scratch).unwrap();
    receipt(&source_db, "shared-nonce", "{}");
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    for (column, value) in [
        ("request_fingerprint", "other"),
        ("state", "refused"),
        ("outcome", "{\"other\":1}"),
    ] {
        let (destination, scratch) = empty_store();
        let db = rusqlite::Connection::open(&scratch).unwrap();
        receipt(&db, "shared-nonce", "{}");
        db.execute(
            &format!("UPDATE github_bot_receipt SET {column}=?1"),
            [value],
        )
        .unwrap();
        let refusal = run(&destination, &peers, Op::Import, &scope_cut())
            .await
            .unwrap_err();
        assert_eq!(refusal.code, RefusalCode::LocalAdvanced, "{column}");
        assert!(refusal.message.contains("receipt"), "{refusal:?}");
        assert!(destination.github_handle_for_repo("o/x").unwrap().is_none());
    }
}

#[tokio::test]
async fn all_installed_bot_state_is_in_the_post_import_fingerprint() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    for (table, sql) in [
        (
            "catalog_actions",
            "UPDATE catalog_actions SET generation=generation+1 WHERE connection_id=?1",
        ),
        (
            "policy_applied",
            "INSERT OR REPLACE INTO policy_applied VALUES ('github',?1,1,'example',1,'[]',1)",
        ),
        (
            "github_bot_package_decision",
            "INSERT OR REPLACE INTO github_bot_package_decision VALUES (?1,'ensure',1,1,1,NULL,1)",
        ),
    ] {
        let (_, destination, _, scratch) = crate::test_fixtures::imported_runtime();
        let old_peers = PeersFixture::default();
        let mut old_cut = params(ARCHIVE, AGENT);
        let _: PrepareReply = accepted(&destination, &old_peers, Op::Prepare, &old_cut).await;
        let _: ExportReply = accepted(&destination, &old_peers, Op::Export, &old_cut).await;
        old_cut["holder"] = json!("author");
        old_cut["holderBox"] = json!(BOX);
        let _: ReleaseReply = accepted(&destination, &old_peers, Op::Release, &old_cut).await;
        let _: ImportReply = accepted(&destination, &peers, Op::Import, &scope_cut()).await;
        let key = if table == "catalog_actions" {
            CONNECTION
        } else {
            AGENT
        };
        let db = rusqlite::Connection::open(&scratch).unwrap();
        assert!(db.execute(sql, [key]).unwrap() > 0);
        assert_eq!(
            run(&destination, &peers, Op::Activate, &scope_cut())
                .await
                .unwrap_err()
                .code,
            RefusalCode::LocalAdvanced,
            "{table}"
        );
    }
}

#[tokio::test]
async fn the_connection_generation_can_advance_without_changing_captured_rows() {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    db.execute(
        "INSERT INTO github_bot_package_decision VALUES (?1,'ensure',1,1,0,NULL,1)",
        [AGENT],
    )
    .unwrap();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    assert_eq!(
        db.execute(
            "UPDATE connections SET generation=generation+1 WHERE connection_id=?1",
            [CONNECTION]
        )
        .unwrap(),
        1
    );
    source
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &crate::test_fixtures::github_manifest(),
        )
        .unwrap();
    for sql in [
        "UPDATE connections SET status='revoked' WHERE connection_id=?1",
        "UPDATE connections SET resource_filters='{}' WHERE connection_id=?1",
        "UPDATE connections SET credential_binding=x'01' WHERE connection_id=?1",
        "UPDATE connections SET transport_config='{\"changed\":true}' WHERE connection_id=?1",
        "UPDATE catalog_actions SET generation=generation+1 WHERE connection_id=?1",
        "DELETE FROM catalog_actions WHERE connection_id=?1",
    ] {
        assert!(
            db.execute(sql, [CONNECTION])
                .unwrap_err()
                .to_string()
                .contains("agent_moving"),
            "{sql}"
        );
    }
    for sql in [
        "UPDATE github_bot_package_decision SET acked=1 WHERE agent_id=?1",
        "DELETE FROM github_bot_package_decision WHERE agent_id=?1",
    ] {
        assert!(
            db.execute(sql, [AGENT])
                .unwrap_err()
                .to_string()
                .contains("agent_moving"),
            "{sql}"
        );
    }
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&source, &peers, Op::Abort, &scope_cut()).await;
    assert_eq!(
        db.execute(
            "UPDATE github_bot_package_decision SET acked=1 WHERE agent_id=?1",
            [AGENT]
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn status_accepts_multiple_refs_but_keeps_the_cut_level_wire_shape() {
    let (_, source, _, _scratch) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    let params = json!({"cutId":CUT,"refs":[{"ref_kind":"agent","ref":"no-bot"},{"ref_kind":"agent","ref":AGENT}]});
    let body = run(&source, &peers, Op::Status, &params).await.unwrap();
    assert_eq!(body, json!({"step":"prepared"}));
    assert_eq!(
        run(&source, &peers, Op::Prepare, &params)
            .await
            .unwrap_err()
            .code,
        RefusalCode::InvalidRequest
    );
}

#[tokio::test]
async fn terminal_bot_approvals_move_as_replayable_refusals_without_requests_rows() {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    let now = plexus_core::now_ms();
    for (nonce, status, expires) in [
        ("denied", "denied", now + 60_000),
        ("elapsed", "approved", now - 1),
    ] {
        db.execute("INSERT INTO action_requests(principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,agent_id)
            VALUES ('direct',?1,?2,'add_reaction','{\"request_marker\":\"not_in_the_cut\"}','schema','aft',?3,?4,1,?5)", (nonce, CONNECTION,status,expires,AGENT)).unwrap();
        db.execute("INSERT INTO github_bot_receipt(agent_id,request_nonce,request_fingerprint,state,claim_owner,action_request_id,authority_baseline,created_at,updated_at)
            VALUES (?1,?2,'fingerprint','pending_approval','worker',?2,'{\"scope\":\"not_in_the_cut\"}',1,1)", (AGENT, nonce)).unwrap();
    }
    let (destination, dest_scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    let raw = peers.streams.lock().unwrap()[&session_ref(AGENT, CUT)].clone();
    let document: Value =
        serde_json::from_slice(raw.splitn(2, |byte| *byte == b'\n').nth(1).unwrap()).unwrap();
    assert_eq!(document["approval_decisions"].as_array().unwrap().len(), 2);
    assert_eq!(
        document["approval_decisions"][0],
        json!({"nonce":"denied","request_id":"denied","expires_at":now+60_000})
    );
    assert!(!String::from_utf8_lossy(&raw).contains("not_in_the_cut"));
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    for (nonce, code) in [
        ("denied", "approval_denied"),
        ("elapsed", "approval_expired"),
    ] {
        let claim = destination
            .claim_github_receipt(
                AGENT,
                nonce,
                "fingerprint",
                "new-worker",
                &json!({}),
                &[],
                None,
                now,
                120,
            )
            .unwrap();
        assert!(
            matches!(claim, Claim::Replay(ref row) if row.refusal_code.as_deref() == Some(code)),
            "{claim:?}"
        );
    }
    let count: i64 = rusqlite::Connection::open(&dest_scratch)
        .unwrap()
        .query_row("SELECT count(*) FROM action_requests", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepare_during_the_final_residence_lookup_still_fences_the_minted_read() {
    use plexus_core::agent_registry::{AgentLookup, AgentRegistry, BotResidence};
    use plexus_core::github::credential::test_support::ScriptedPolicyToken;
    use std::{sync::mpsc, time::Duration};

    struct PausedResidence {
        minted: Arc<AtomicBool>,
        entered: mpsc::SyncSender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }
    impl AgentRegistry for PausedResidence {
        fn lookup(&self, _: &str) -> AgentLookup {
            AgentLookup::Known
        }

        fn bot_residence(&self, _: &str) -> BotResidence {
            if self.minted.swap(false, Ordering::SeqCst) {
                self.entered.send(()).unwrap();
                self.resume
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            BotResidence::Local
        }
    }

    let (state, store, transport, _scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
    let minted = Arc::new(AtomicBool::new(false));
    let (entered, entered_rx) = mpsc::sync_channel(1);
    let (resume, resume_rx) = mpsc::sync_channel(1);
    let engine = state
        .runtime
        .engine
        .clone()
        .with_github_agent_registry(Arc::new(PausedResidence {
            minted: minted.clone(),
            entered,
            resume: Mutex::new(resume_rx),
        }))
        .with_test_github_policy_tokens(ScriptedPolicyToken(move || {
            minted.store(true, Ordering::SeqCst);
            Ok(plexus_core::ResolvedCredential::anonymous())
        }));
    let reservation = engine.authorize(generic_handle_read()).unwrap();
    let inflight =
        tokio::task::spawn_blocking(move || engine.revalidate_and_dispatch(&reservation));
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();
    let _: PrepareReply =
        accepted(&store, &PeersFixture::default(), Op::Prepare, &scope_cut()).await;
    resume.send(()).unwrap();
    let sent = inflight.await.unwrap();
    assert!(
        matches!(sent.outcome, plexus_core::TransportOutcome::NotSent { code, .. } if code == "agent_moving")
    );
    assert!(transport.requests().is_empty());
}

pub(super) fn bot_stamp() -> subc_protocol::scope::ScopeStamp {
    head(Some(AGENT)).with_attributes(
        subc_protocol::scope::ScopeAttributes::new()
            .with_agent_id(Some(AGENT.into()))
            .with_delegates(true),
    )
}

pub(super) fn bot_request(nonce: &str) -> Value {
    json!({"name":"github","arguments":{"op":"bot_request","request_nonce":nonce,
        "request":{"action":"issue reaction","repository":"o/x","target":{"number":2},"body":{"reaction":"eyes"}}}})
}

pub(super) fn bot_write_fixture(
    effect: &str,
) -> (
    Arc<crate::ModuleState>,
    Arc<PlexusStore>,
    Arc<plexus_core::MockTransport>,
    Scratch,
) {
    let (mut state, store, transport, scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["add_reaction"]);
    rusqlite::Connection::open(&scratch)
        .unwrap()
        .execute(
            "UPDATE github_app_handle SET proven_at=?1 WHERE agent_id=?2",
            (plexus_core::now_ms(), AGENT),
        )
        .unwrap();
    let grant = |id: &str, grantee: &str, kind: &str| plexus_core::GrantInput {
        grant_id: id.into(),
        principal: "direct".into(),
        connection_id: CONNECTION.into(),
        grantee_principal: grantee.into(),
        risk_ceiling: "write".into(),
        action_selectors: vec!["add_reaction".into()],
        authority_kind: kind.into(),
        expires_at: None,
    };
    store
        .insert_agent_grant_for_test(&grant("test-agent", "reserved:aft", "invoke"), AGENT)
        .unwrap();
    store
        .insert_grant(&grant("test-admin", "direct", "connection_admin"))
        .unwrap();
    store
        .set_policy("direct", CONNECTION, "add_reaction", effect, None)
        .unwrap();
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    let home = Arc::new(crate::connector_home::ConnectorHome::unavailable());
    runtime.connector_home = home.clone();
    runtime.engine = runtime
        .engine
        .clone()
        .with_scope_reader(crate::consent_test_support::live_reader(
            crate::CallScope::from_stamp(&bot_stamp()),
        ))
        .with_connector_home_guard(home.governance_guard(store.clone()))
        .with_github_agent_registry(runtime.agent_registry.clone());
    transport.set_response(plexus_core::MockResponse::Success(
        json!({"id":9,"content":"eyes"}),
    ));
    (state, store, transport, scratch)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_home_bot_approval_is_only_a_decision_until_the_fonso_replays_its_nonce() {
    use crate::github_read_frame_tests::bot_read_tests::send_bound_with_principal;
    let (state, _store, transport, scratch) = bot_write_fixture("ask_first");
    let call = bot_request("approve-off-home");
    let reply: Value =
        serde_json::from_slice(&send_bound(&state, "aft", Some(bot_stamp()), &call).await).unwrap();
    assert_eq!(reply["result"]["status"], "pending_approval", "{reply}");
    let id = reply["result"]["action_request_id"].as_str().unwrap();
    assert!(transport.requests().is_empty());

    let approve = json!({"name":"requests","arguments":{"op":"approve","request_id":id}});
    let reply: Value = serde_json::from_slice(
        &send_bound_with_principal(&state, subc_protocol::Principal::Direct, None, &approve).await,
    )
    .unwrap();
    assert_eq!(
        reply["result"]["response"]["code"], "approved_waiting",
        "{reply}"
    );
    assert_eq!(reply["result"]["transmission"], "not_sent");
    let status: String = rusqlite::Connection::open(&scratch)
        .unwrap()
        .query_row(
            "SELECT status FROM action_requests WHERE principal='direct' AND request_id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "approved");
    assert!(
        transport.requests().is_empty(),
        "approval must not dispatch the generic action"
    );
    for _ in 0..2 {
        let reply: Value =
            serde_json::from_slice(&send_bound(&state, "aft", Some(bot_stamp()), &call).await)
                .unwrap();
        assert_eq!(reply["result"]["status"], "completed", "{reply}");
    }
    assert_eq!(transport.requests().len(), 1);

    let denied: Value = serde_json::from_slice(
        &send_bound(
            &state,
            "aft",
            Some(bot_stamp()),
            &bot_request("deny-off-home"),
        )
        .await,
    )
    .unwrap();
    let deny = json!({"name":"requests","arguments":{"op":"deny","request_id":denied["result"]["action_request_id"]}});
    let reply: Value = serde_json::from_slice(
        &send_bound_with_principal(&state, subc_protocol::Principal::Direct, None, &deny).await,
    )
    .unwrap();
    assert_eq!(reply["result"]["denied"], true, "{reply}");
    assert_eq!(transport.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_marked_bot_write_checks_residence_again_after_mint() {
    use plexus_core::agent_registry::{AgentLookup, AgentRegistry, BotResidence};
    use plexus_core::github::credential::test_support::ScriptedPolicyToken;
    struct Residence(Arc<AtomicBool>);
    impl AgentRegistry for Residence {
        fn lookup(&self, _: &str) -> AgentLookup {
            AgentLookup::Known
        }

        fn bot_residence(&self, _: &str) -> BotResidence {
            if self.0.load(Ordering::SeqCst) {
                BotResidence::Unavailable
            } else {
                BotResidence::Local
            }
        }
    }
    let (mut state, _store, transport, _scratch) = bot_write_fixture("allow");
    let minted = Arc::new(AtomicBool::new(false));
    let registry = Arc::new(Residence(minted.clone()));
    let mint_signal = minted.clone();
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.agent_registry = registry.clone();
    runtime.engine = runtime
        .engine
        .clone()
        .with_github_agent_registry(registry)
        .with_test_github_policy_tokens(ScriptedPolicyToken(move || {
            mint_signal.store(true, Ordering::SeqCst);
            Ok(plexus_core::ResolvedCredential::anonymous())
        }));
    let reply: Value = serde_json::from_slice(
        &send_bound(
            &state,
            "aft",
            Some(bot_stamp()),
            &bot_request("residence-after-mint"),
        )
        .await,
    )
    .unwrap();
    assert!(
        minted.load(Ordering::SeqCst),
        "the test never reached token mint: {reply}"
    );
    assert_eq!(reply["result"]["code"], "stale_authority", "{reply}");
    assert_eq!(reply["result"]["dimension"], "residence");
    assert_eq!(reply["result"]["transmission"], "not_sent");
    assert_eq!(reply["result"]["retry_same_nonce"], true);
    assert_eq!(reply["result"]["status"], "refused");
    assert!(transport.requests().is_empty());
}
