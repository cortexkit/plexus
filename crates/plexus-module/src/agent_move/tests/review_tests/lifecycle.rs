use super::*;

fn release_to_holder(mut cut: Value) -> Value {
    cut["holder"] = json!("author");
    cut["holderBox"] = json!(BOX);
    cut
}

#[tokio::test]
async fn an_unchanged_live_checkpoint_cannot_be_replaced_by_a_different_app() {
    let (_, live_source, _, _live_scratch) = crate::test_fixtures::imported_runtime();
    let (_, archive_source, _, archive_scratch) = crate::test_fixtures::imported_runtime();
    rusqlite::Connection::open(&archive_scratch)
        .unwrap()
        .execute(
            "UPDATE github_app_handle SET app_id=2 WHERE agent_id=?1",
            [AGENT],
        )
        .unwrap();
    let (destination, scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&live_source, &destination, &peers).await;
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();

    // The local checkpoint still matches, but the archive contains a fork.
    let archive_peers = PeersFixture::default();
    let _: PrepareReply =
        accepted(&archive_source, &archive_peers, Op::Prepare, &scope_cut()).await;
    let mut restore = params(RESTORE, AGENT);
    let diverged: DivergedReply =
        accepted(&destination, &archive_peers, Op::Diverged, &restore).await;
    assert_eq!(diverged.refs[0].state, DivergedState::AtCut);
    restore["sourceCutId"] = json!(CUT);
    let refusal = run(&destination, &archive_peers, Op::Import, &restore)
        .await
        .unwrap_err();
    assert_eq!(refusal.code, RefusalCode::LocalAdvanced);
    assert!(
        refusal.message.contains("different GitHub App"),
        "{refusal:?}"
    );
    let app: i64 = rusqlite::Connection::open(&scratch)
        .unwrap()
        .query_row(
            "SELECT app_id FROM github_app_handle WHERE agent_id=?1",
            [AGENT],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(app, 1);
}

#[tokio::test]
async fn a_denied_nonce_can_move_back_to_the_machine_that_recorded_the_decision() {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    let now = plexus_core::now_ms();
    db.execute("INSERT INTO action_requests(principal,request_id,connection_id,action,args_snapshot,schema_hash,requester,status,expires_at,created_at_ms,agent_id)
        VALUES ('direct','denial',?1,'add_reaction','{}','schema','aft','denied',?2,1,?3)", (CONNECTION, now + 60_000, AGENT)).unwrap();
    db.execute("INSERT INTO github_bot_receipt(agent_id,request_nonce,request_fingerprint,state,action_request_id,created_at,updated_at)
        VALUES (?1,'same-nonce','fingerprint','pending_approval','denial',1,1)", [AGENT]).unwrap();
    let (destination, _scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    let _: ReleaseReply = accepted(
        &source,
        &peers,
        Op::Release,
        &release_to_holder(scope_cut()),
    )
    .await;
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let back = params(ARCHIVE, AGENT);
    let _: PrepareReply = accepted(&destination, &peers, Op::Prepare, &back).await;
    let _: ExportReply = accepted(&destination, &peers, Op::Export, &back).await;
    let _: ImportReply = accepted(&source, &peers, Op::Import, &back).await;
    let _: ReleaseReply = accepted(
        &destination,
        &peers,
        Op::Release,
        &release_to_holder(back.clone()),
    )
    .await;
    run(&source, &peers, Op::Activate, &back).await.unwrap();
    let claim = source
        .claim_github_receipt(
            AGENT,
            "same-nonce",
            "fingerprint",
            "worker",
            &json!({}),
            &[],
            None,
            now + 60_001,
            120,
        )
        .unwrap();
    assert!(
        matches!(claim, Claim::Replay(ref row) if row.refusal_code.as_deref() == Some("approval_denied")),
        "{claim:?}"
    );
}

#[tokio::test]
async fn overlapping_receipts_must_agree_on_refusal_and_effect_evidence() {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    receipt(&db, "refusal", "{}");
    receipt(&db, "unknown", "{}");
    db.execute("UPDATE github_bot_receipt SET state='refused',outcome=NULL,refusal_code='approval_denied' WHERE request_nonce='refusal'", []).unwrap();
    db.execute("UPDATE github_bot_receipt SET state='outcome_unknown',effects='[{\"effect\":\"create\",\"dispatch_attempted_at\":41}]' WHERE request_nonce='unknown'", []).unwrap();
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    for (code, attempted, expect_conflict) in [
        ("approval_denied", 41, false),
        ("approval_expired", 41, true),
        ("approval_denied", 42, true),
    ] {
        let (destination, scratch) = empty_store();
        let db = rusqlite::Connection::open(&scratch).unwrap();
        receipt(&db, "refusal", "{}");
        receipt(&db, "unknown", "{ } ");
        db.execute("UPDATE github_bot_receipt SET state='refused',outcome=NULL,refusal_code=?1 WHERE request_nonce='refusal'", [code]).unwrap();
        db.execute("UPDATE github_bot_receipt SET state='outcome_unknown',effects=?1 WHERE request_nonce='unknown'",
            [json!([{"dispatch_attempted_at":attempted,"effect":"create"}]).to_string()]).unwrap();
        let import = run(&destination, &peers, Op::Import, &scope_cut()).await;
        if expect_conflict {
            assert_eq!(
                import.unwrap_err().code,
                RefusalCode::LocalAdvanced,
                "{code}/{attempted}"
            );
        } else {
            import.unwrap();
        }
    }
}

#[tokio::test]
async fn a_refused_receipt_needs_a_replay_result() {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    receipt(&db, "refusal", "{}");
    db.execute(
        "UPDATE github_bot_receipt SET state='refused',outcome=NULL,refusal_code=NULL",
        [],
    )
    .unwrap();
    let peers = PeersFixture::default();
    let error = run(&source, &peers, Op::Prepare, &scope_cut())
        .await
        .unwrap_err();
    assert_eq!(error.code, RefusalCode::ParticipantFailed);
    assert!(peers.streams.lock().unwrap().is_empty());
}

const PIN: &str = "github.issue_comments.list";
const MISSING: &str = "github.repo.get";

async fn frozen_catalog() -> (Arc<PlexusStore>, Scratch, PeersFixture, String) {
    let (_, source, _, scratch) = crate::test_fixtures::imported_runtime();
    let old = json!({"type":"object","additionalProperties":true}).to_string();
    let db = rusqlite::Connection::open(&scratch).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE catalog_actions SET schema_json=?1 WHERE connection_id=?2 AND name=?3",
            (&old, CONNECTION, PIN)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.execute(
            "DELETE FROM catalog_actions WHERE connection_id=?1 AND name=?2",
            (CONNECTION, MISSING)
        )
        .unwrap(),
        1
    );
    let peers = PeersFixture::default();
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    source
        .upsert_manifest(
            plexus_core::storage::CATALOG_PRINCIPAL,
            &crate::test_fixtures::github_manifest(),
        )
        .unwrap();
    assert!(source
        .catalog_action("direct", CONNECTION, MISSING)
        .unwrap()
        .is_none());
    (source, scratch, peers, old)
}

fn schema(store: &PlexusStore) -> Value {
    store
        .catalog_action("direct", CONNECTION, PIN)
        .unwrap()
        .unwrap()
        .schema
}

#[tokio::test]
async fn startup_repin_skips_frozen_rows_and_abort_repins_them() {
    let (source, scratch, peers, placeholder) = frozen_catalog().await;
    drop(source);
    let source = Arc::new(open_file_store(&scratch));
    assert!(source
        .pin_handle_placeholder_schemas()
        .unwrap()
        .pinned
        .is_empty());
    assert_eq!(
        schema(&source),
        serde_json::from_str::<Value>(&placeholder).unwrap()
    );
    run(&source, &peers, Op::Abort, &scope_cut()).await.unwrap();
    assert_ne!(
        schema(&source),
        serde_json::from_str::<Value>(&placeholder).unwrap()
    );
}

#[tokio::test]
async fn releasing_repins_the_tombstone_without_seeding_or_enabling_it() {
    let (source, _scratch, peers, placeholder) = frozen_catalog().await;
    let _: ExportReply = accepted(&source, &peers, Op::Export, &scope_cut()).await;
    let _: ReleaseReply = accepted(
        &source,
        &peers,
        Op::Release,
        &release_to_holder(scope_cut()),
    )
    .await;
    assert_ne!(
        schema(&source),
        serde_json::from_str::<Value>(&placeholder).unwrap()
    );
    assert!(source
        .catalog_action("direct", CONNECTION, MISSING)
        .unwrap()
        .is_none());
    assert_eq!(
        source
            .connection("direct", CONNECTION)
            .unwrap()
            .unwrap()
            .status,
        "disabled"
    );
    assert_eq!(
        source.github_bot_move_gate(AGENT).unwrap().unwrap().code(),
        "agent_moved"
    );
}

#[tokio::test]
async fn abort_catches_up_the_current_reviewed_catalog() {
    let (source, _scratch, peers, _) = frozen_catalog().await;
    run(&source, &peers, Op::Abort, &scope_cut()).await.unwrap();
    assert!(source
        .catalog_action("direct", CONNECTION, MISSING)
        .unwrap()
        .is_some());
    assert!(source.github_bot_move_gate(AGENT).unwrap().is_none());
}

#[tokio::test]
async fn a_key_loss_restore_is_ready_without_a_manifest_or_a_route() {
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let (destination, _scratch) = empty_store();
    let state = Arc::new(crate::ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(destination.clone()),
    });
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let _: PrepareReply = accepted(&source, &peers, Op::Prepare, &scope_cut()).await;
    let _: ExportReply = accepted(&source, &peers, Op::Export, &scope_cut()).await;
    let mut archive = scope_cut();
    archive["archive"] = json!(ARCHIVE);
    let _: ReleaseReply = accepted(&source, &peers, Op::Release, &archive).await;
    let mut restore = params(RESTORE, AGENT);
    restore["sourceCutId"] = json!(CUT);
    let _: ImportReply = accepted(&destination, &peers, Op::Import, &restore).await;
    peers.present.store(false, Ordering::SeqCst);
    peers.lost.store(true, Ordering::SeqCst);
    let activate = envelope(Op::Activate, restore);
    let status = envelope(Op::Status, params(RESTORE, AGENT));
    dispatch_live(&state, &peers, &activate).await.unwrap();
    assert_eq!(
        dispatch_live(&state, &peers, &status).await.unwrap(),
        json!({"step":"activated"})
    );
    dispatch_live(&state, &peers, &activate).await.unwrap();
    assert!(!state.runtime.rest_transport.has_connection(CONNECTION));
    assert_eq!(
        destination
            .connection("direct", CONNECTION)
            .unwrap()
            .unwrap()
            .status,
        "disabled"
    );
}

#[tokio::test]
async fn a_delayed_release_cannot_unregister_the_current_activation() {
    use std::time::Duration;
    let (_, source, _, _source_scratch) = crate::test_fixtures::imported_runtime();
    let state = Arc::new(crate::ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(source.clone()),
    });
    let (destination, _scratch) = empty_store();
    let peers = PeersFixture::default();
    stage(&source, &destination, &peers).await;
    run(
        &source,
        &peers,
        Op::Release,
        &release_to_holder(scope_cut()),
    )
    .await
    .unwrap();
    let (_, captured, _) = source.github_move_transport(CUT, false).unwrap().unwrap();
    run(&destination, &peers, Op::Activate, &scope_cut())
        .await
        .unwrap();
    let back = params(ARCHIVE, AGENT);
    let _: PrepareReply = accepted(&destination, &peers, Op::Prepare, &back).await;
    let _: ExportReply = accepted(&destination, &peers, Op::Export, &back).await;
    let _: ReleaseReply = accepted(
        &destination,
        &peers,
        Op::Release,
        &release_to_holder(back.clone()),
    )
    .await;
    let _: ImportReply = accepted(&source, &peers, Op::Import, &back).await;
    dispatch_live(&state, &peers, &envelope(Op::Activate, back.clone()))
        .await
        .unwrap();
    assert!(state.runtime.rest_transport.has_connection(CONNECTION));

    let lock = move_lock(MoveLock::Transport, CONNECTION);
    let held = lock.lock_owned().await;
    let delayed = reconcile_transport(&state, CUT.into(), captured, false);
    tokio::pin!(delayed);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut delayed)
            .await
            .is_err(),
        "router changes must use the bare connection lock"
    );
    drop(held);
    delayed.await.unwrap();
    assert!(state.runtime.rest_transport.has_connection(CONNECTION));

    let (_, captured, _) = source
        .github_move_transport(ARCHIVE, true)
        .unwrap()
        .unwrap();
    let final_peers = PeersFixture::default();
    let _: PrepareReply =
        accepted(&source, &final_peers, Op::Prepare, &params(RESTORE, AGENT)).await;
    let _: ExportReply = accepted(&source, &final_peers, Op::Export, &params(RESTORE, AGENT)).await;
    dispatch_live(
        &state,
        &final_peers,
        &envelope(Op::Release, release_to_holder(params(RESTORE, AGENT))),
    )
    .await
    .unwrap();
    reconcile_transport(&state, ARCHIVE.into(), captured, true)
        .await
        .unwrap();
    assert!(!state.runtime.rest_transport.has_connection(CONNECTION));
}
