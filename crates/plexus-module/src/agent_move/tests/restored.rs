//! A Fonso's bot in a backup that is older than its last move, or from the middle of one.

use super::*;
use crate::restore::tests::Fixture;
use cortexkit_restore::answer::AnswerResult as Answered;

/// The fixture's data folder with the given database in the backup, put back.
fn put_back(database: &std::path::Path) -> (Fixture, Arc<PlexusStore>) {
    let fixture = Fixture::new();
    into_backup(&fixture, database);
    let answer = fixture.call(&["<folder>", "--json"], &fixture.backup);
    assert_eq!(answer.result, Answered::Placed, "{answer:?}");
    let store =
        plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
            fixture.data.join("store.db").to_str().unwrap(),
        ))
        .unwrap();
    (fixture, Arc::new(store))
}

fn into_backup(fixture: &Fixture, database: &std::path::Path) {
    std::fs::remove_file(&fixture.source).unwrap();
    rusqlite::Connection::open(database)
        .unwrap()
        .execute("VACUUM INTO ?1", [fixture.source.to_str().unwrap()])
        .unwrap();
}

fn claim(store: &PlexusStore, nonce: &str) {
    let now = plexus_core::storage::now_ms();
    let claim = store
        .claim_github_receipt(
            AGENT,
            nonce,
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
}

/// The laptop's bot after the Fonso left the lost computer: it wrote something since.
async fn leave(source: &Arc<PlexusStore>, peers: &PeersFixture) -> Value {
    let cut = params(CUT, AGENT);
    let _: PrepareReply = accepted(source, peers, Op::Prepare, &cut).await;
    let _: ExportReply = accepted(source, peers, Op::Export, &cut).await;
    cut
}

#[tokio::test]
async fn an_unused_bot_from_a_backup_gives_way_to_the_one_that_arrives() {
    let (_runtime, source, _, source_file) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    // The backup was made while a write was under way and a card was open. Since then
    // the write ended, and the bot got the repository of another Fonso's bot.
    claim(&source, "early");
    let db = rusqlite::Connection::open(&source_file).unwrap();
    db.execute(
        "INSERT INTO github_manifest_binding (agent_id,app_handle_id,repository,state,card_id,present)
         VALUES (?1,'app-x','o/new','pending','card-42',1)",
        [AGENT],
    )
    .unwrap();
    source
        .put_github_handle(&local_handle("agent-y", "app-y", 9))
        .unwrap();
    db.execute(
        "INSERT INTO github_repo_binding (repository,app_handle_id) VALUES ('o/y','app-y')",
        [],
    )
    .unwrap();
    let (_restored, here) = put_back(source_file.path());
    db.execute_batch(
        "DELETE FROM github_manifest_binding;
         UPDATE github_bot_receipt SET state='completed', outcome='{}', claim_owner=NULL,
             claim_lease_expires_at=NULL;
         UPDATE github_repo_binding SET app_handle_id='app-x' WHERE repository='o/y';",
    )
    .unwrap();
    let cut = leave(&source, &peers).await;

    let diverged: DivergedReply = accepted(&here, &peers, Op::Diverged, &cut).await;
    assert_eq!(diverged.refs[0].state, DivergedState::AtCut);
    let _: ImportReply = accepted(&here, &peers, Op::Import, &cut).await;
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&here, &peers, Op::Activate, &cut).await;
    for repository in ["o/x", "o/y"] {
        let bot = here.github_handle_for_repo(repository).unwrap().unwrap();
        assert_eq!(bot.agent_id, AGENT, "{repository}");
    }
    let early = here.github_receipt(AGENT, "early").unwrap().unwrap();
    assert_eq!(early.state, "completed");
    // From now on it's an ordinary bot of this computer.
    assert_eq!(here.github_move_restored_bots().unwrap(), ["agent-y"]);
}

#[tokio::test]
async fn a_restored_bot_that_wrote_something_here_asks_the_person() {
    let (_runtime, source, _, source_file) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let (_restored, here) = put_back(source_file.path());
    let cut = leave(&source, &peers).await;
    claim(&here, "later");
    let diverged: DivergedReply = accepted(&here, &peers, Op::Diverged, &cut).await;
    assert_eq!(diverged.refs[0].state, DivergedState::Advanced);
    let refused = run(&here, &peers, Op::Import, &cut).await.unwrap_err();
    assert_eq!(refused.code, RefusalCode::LocalAdvanced);
}

/// Also with this computer's own backup: nobody goes on with the move.
#[tokio::test]
async fn a_move_in_the_middle_of_a_backup_ends_with_the_restore() {
    let (_runtime, source, _, source_file) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    let cut = leave(&source, &peers).await;
    let (_left, was_leaving) = put_back(source_file.path());
    assert!(was_leaving.github_bot_move_gate(AGENT).unwrap().is_none());
    // The same Fonso can move later.
    let again = params(RESTORE, AGENT);
    let _: PrepareReply = accepted(&was_leaving, &peers, Op::Prepare, &again).await;

    let (receiver, receiver_file) = empty_store();
    let _: ImportReply = accepted(&receiver, &peers, Op::Import, &cut).await;
    let (_arrived, was_arriving) = put_back(receiver_file.path());
    let db = rusqlite::Connection::open(_arrived.data.join("store.db")).unwrap();
    let reserved: i64 = db
        .query_row("SELECT count(*) FROM agent_move_repositories", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(reserved, 0);
    drop(was_arriving);
}

#[tokio::test]
async fn another_computers_backup_does_not_replace_a_bot_that_moved_here() {
    let (_runtime, source, _, source_file) = crate::test_fixtures::imported_runtime();
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let (here, here_file) = empty_store();
    let cut = leave(&source, &peers).await;
    let _: ImportReply = accepted(&here, &peers, Op::Import, &cut).await;
    let _: cortexkit_role_agent_data::EmptyReply =
        accepted(&here, &peers, Op::Activate, &cut).await;
    drop(here);

    let fixture = Fixture::new();
    into_backup(&fixture, source_file.path());
    let live = fixture.data.join("store.db");
    std::fs::create_dir_all(&fixture.data).unwrap();
    rusqlite::Connection::open(here_file.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [live.to_str().unwrap()])
        .unwrap();
    for args in [
        &["<folder>", "--check", "--json"][..],
        &["<folder>", "--json"],
    ] {
        let answer = fixture.call(args, &fixture.backup);
        assert_eq!(answer.result, Answered::Refused);
        assert_eq!(answer.code, "fonso_not_made_here");
        assert_eq!(answer.extra["ids"], json!([AGENT]));
        let answer = serde_json::to_value(&answer).unwrap();
        assert_eq!(answer["causes"][0]["code"], "fonso_not_made_here");
    }
    fixture.own_backup();
    let answer = fixture.call(&["<folder>", "--check", "--json"], &fixture.backup);
    assert_eq!(answer.result, Answered::WouldPlace);
}
