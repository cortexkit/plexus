//! What a person forbade a bot moves with the bot. The journal beside each
//! computer's store must follow, or that computer's next start would put back
//! a restriction the person lifted while the bot lived elsewhere.

use super::*;
use plexus_core::storage::github_store::{GithubHandle, GithubImportRow, GithubImportedPolicy};

const CONNECTION: &str = "github-handle-app-x";

fn restrictions(scratch: &Scratch) -> Vec<Value> {
    std::fs::read_to_string(scratch.with_file_name("restrictions.jsonl"))
        .unwrap()
        .lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            json!([
                line["subject"]["action_selector"],
                line["restriction"]["effect"]
            ])
        })
        .collect()
}

/// The stored restrictions as (id without its number, action).
fn stored(scratch: &Scratch) -> Vec<(String, String)> {
    rusqlite::Connection::open(scratch)
        .unwrap()
        .prepare("SELECT policy_id,action_selector FROM policies WHERE effect<>'allow' ORDER BY action_selector")
        .unwrap()
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let kind = match id.rsplit_once(':') {
                Some((kind, _)) if id.starts_with("agent-move:") => kind.to_owned(),
                _ => id,
            };
            Ok((kind, row.get(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

async fn move_bot(from: &Arc<PlexusStore>, to: &Arc<PlexusStore>, cut: &str) {
    let peers = PeersFixture::default();
    peers.present.store(true, Ordering::SeqCst);
    let cut = params(cut, AGENT);
    let _: PrepareReply = accepted(from, &peers, Op::Prepare, &cut).await;
    let _: ExportReply = accepted(from, &peers, Op::Export, &cut).await;
    let _: ImportReply = accepted(to, &peers, Op::Import, &cut).await;
    let _: cortexkit_role_agent_data::EmptyReply = accepted(to, &peers, Op::Activate, &cut).await;
    let mut release = cut.clone();
    release["holder"] = json!("author");
    release["holderBox"] = json!(BOX);
    let _: ReleaseReply = accepted(from, &peers, Op::Release, &release).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restrictions_follow_a_bot_and_never_return_on_the_other_computer() {
    let (source, source_scratch) = empty_store();
    source
        .upsert_manifest("system", &crate::test_fixtures::github_manifest())
        .unwrap();
    source
        .import_github_handles(&[GithubImportRow {
            handle: GithubHandle {
                app_handle_id: "app-x".into(),
                agent_id: AGENT.into(),
                app_id: 1,
                installation_id: None,
                credential_reference: "github_app:app-x".into(),
                credential_generation: 0,
                status: "enabled".into(),
                proven_at: None,
                connection_principal: "direct".into(),
                connection_id: CONNECTION.into(),
            },
            repositories: vec!["o/x".into()],
            grants: vec![],
            module_actions: vec!["github.repo.get".into()],
            policies: vec![GithubImportedPolicy {
                agent: true,
                action: "close_issue".into(),
                effect: "block".into(),
            }],
        }])
        .unwrap();
    source
        .set_policy("direct", CONNECTION, "create_issue", "block", None)
        .unwrap();
    source
        .set_policy(AGENT, CONNECTION, "add_reaction", "ask_first", None)
        .unwrap();
    let set = [
        json!(["create_issue", "block"]),
        json!(["add_reaction", "ask_first"]),
    ];
    assert_eq!(restrictions(&source_scratch), set);

    let (destination, destination_scratch) = empty_store();
    move_bot(&source, &destination, CUT).await;
    // The import default arrives under an id that still says what it is, and
    // isn't recorded as something the person did.
    let person = format!("agent-move:{CUT}:policy");
    assert_eq!(
        stored(&destination_scratch),
        [
            (person.clone(), "add_reaction".into()),
            (
                format!("agent-move:{CUT}:import-policy"),
                "close_issue".into()
            ),
            (person, "create_issue".into()),
        ]
    );
    let mut arrived = restrictions(&destination_scratch);
    arrived.sort_by_key(Value::to_string);
    assert_eq!(arrived, [set[1].clone(), set[0].clone()]);
    drop(destination);
    let destination = Arc::new(open_file_store(&destination_scratch));
    assert_eq!(restrictions(&destination_scratch).len(), 2);

    // Lifted on the second computer, then the bot returns.
    destination
        .set_policy("direct", CONNECTION, "create_issue", "allow", None)
        .unwrap();
    move_bot(&destination, &source, ARCHIVE).await;
    let expected = [
        (
            format!("agent-move:{ARCHIVE}:policy"),
            "add_reaction".into(),
        ),
        (
            format!("agent-move:{ARCHIVE}:import-policy"),
            "close_issue".into(),
        ),
    ];
    assert_eq!(stored(&source_scratch), expected);
    let recorded = restrictions(&source_scratch);
    drop(source);
    let source = open_file_store(&source_scratch);
    assert_eq!(stored(&source_scratch), expected);
    assert_eq!(restrictions(&source_scratch), recorded);
    drop(source);
}
