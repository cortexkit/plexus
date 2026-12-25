//! What a caller reads when the person hasn't given the bot a permission yet,
//! from the vault's recorded answer to the reply of the tool.

use super::*;

const VAULT_REPLIES: &str =
    include_str!("../../../../../plexus-core/tests/fixtures/vault-policy-token-mode-v1/cases.json");
const RUN_ACTIONS: &[&str] = &[
    "github.actions.run.get",
    "rerun_workflow_run",
    "cancel_workflow_run",
];

fn not_given() -> Value {
    serde_json::from_str::<Value>(VAULT_REPLIES).unwrap()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "grants_not_in_effect")
        .unwrap()["body"]
        .clone()
}

fn sentence(action: &str) -> String {
    format!(
        "Your GitHub bot doesn't have the permission for this yet ({action} on org/repo). \
         The person gives it on an approval card."
    )
}

fn write_refusal(action: &str) -> Value {
    json!({"status":"refused", "refusal_code":"bot_permission_not_given",
        "code":"bot_permission_not_given", "detail":{"message":sentence(action)},
        "transmission":"not_sent", "retryable":false, "retry_same_nonce":true})
}

fn read_refusal(action: &str) -> Value {
    json!({"code":"read_dispatch_failed", "transmission":"not_sent", "retryable":false,
        "outcome":{"code":"bot_permission_not_given", "message":sentence(action),
            "transmission":"not_sent", "retryable":false}})
}

fn run(action: &str) -> Value {
    json!({"action":action,"repository":REPO,"target":{"run_id":123}})
}

fn sent(f: &Fixture) -> Vec<String> {
    let requests = f.transport.requests();
    requests.into_iter().map(|request| request.action).collect()
}

fn run_fixture() -> Fixture {
    let f = Fixture::with_actions(RUN_ACTIONS);
    f.transport.set_response_for_method(
        "github.actions.run.get",
        "",
        MockResponse::Success(json!({"id":123,"repository":{"full_name":REPO},
            "head_repository":{"full_name":REPO}})),
    );
    f
}

/// The refusal names what the Fonso asked for, also when the read before the
/// write was the part that the vault refused. Once the person has given the
/// permission, the same nonce does the work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_says_which_permission_is_missing_and_goes_through_once_it_is_given() {
    for (verb, action, first_kind, done) in [
        (
            "run rerun",
            "github.actions.run.rerun",
            "github.actions.run.get",
            &["github.actions.run.get", "rerun_workflow_run"][..],
        ),
        (
            "run cancel",
            "github.actions.run.cancel",
            "github.actions.run.cancel",
            &["cancel_workflow_run"][..],
        ),
    ] {
        let f = run_fixture();
        f.vault.set_token_reply(not_given());
        for _ in 0..2 {
            let reply = f.write("not-given", run(verb)).await;
            assert_eq!(reply["result"], write_refusal(action), "{reply}");
        }
        // The second try asked the vault again.
        assert_eq!(
            f.vault.calls(),
            [narrowed(first_kind), narrowed(first_kind)]
        );
        assert!(f.transport.requests().is_empty());

        f.vault.set_token_reply(granted("issue_none_kind"));
        let reply = f.write("not-given", run(verb)).await;
        assert_eq!(reply["result"]["status"], "completed", "{reply}");
        assert_eq!(sent(&f), done);
    }
}

/// The read before the write can have its key while the write has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_refused_after_its_read_was_not_sent() {
    let f = run_fixture();
    f.vault.refuse_kind("github.actions.run.rerun", not_given());
    let reply = f.write("after-read", run("run rerun")).await;
    assert_eq!(
        reply["result"],
        write_refusal("github.actions.run.rerun"),
        "{reply}"
    );
    assert_eq!(sent(&f), ["github.actions.run.get"]);
}

/// The comment of a close is out when the vault refuses to close. The reply
/// says so, and a later try with the same nonce doesn't post it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_between_two_writes_keeps_the_first() {
    let f = Fixture::with_actions(&["close_issue"]);
    f.vault.refuse_kind("close_issue", not_given());
    let close = json!({"verb":"issue close","repository":REPO,"number":"42","comment":"done"});
    let reply = f.write("close", close.clone()).await;
    let mut expected = write_refusal("close");
    expected.as_object_mut().unwrap().remove("transmission");
    expected["legs_sent"] = json!(["add_issue_comment"]);
    assert_eq!(reply["result"], expected, "{reply}");

    f.vault.kind_replies.lock().unwrap().clear();
    let reply = f.write("close", close).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(sent(&f), ["add_issue_comment", "close_issue"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reaction_says_which_permission_is_missing() {
    let f = Fixture::with_actions(&["add_reaction"]);
    f.vault.set_token_reply(not_given());
    let reply = f.send("github_react", react("react", "eyes")).await;
    assert_eq!(reply["result"], write_refusal("reaction"), "{reply}");
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_says_which_permission_is_missing() {
    let f = Fixture::new();
    f.vault.set_token_reply(not_given());
    for (path, action) in [("", "github.repo.get"), ("issues/42", "github.issue.get")] {
        let reply = f.read_root(path).await;
        assert_eq!(reply["error"], read_refusal(action), "{reply}");
        let bulk = json!({"method":"github.read.bulk","params":{
            "action":"github.repo.get","repository":REPO,"args":{"path":path,"query":{}}}});
        let reply: Value = serde_json::from_slice(
            &crate::github_react_tests::send_github_request(
                &f.state,
                "aft",
                Some(stamp(true, false)),
                bulk,
            )
            .await,
        )
        .unwrap();
        assert_eq!(reply["error"], read_refusal(action), "{reply}");
    }
    assert!(f.transport.requests().is_empty());

    // This one reads through the bot's connection with the module's grant.
    let f = issue_search_fixture();
    f.vault.repo_replies.lock().unwrap().clear();
    f.vault.set_token_reply(not_given());
    let search = json!({"action":SEARCH_ACTION,"repository":[REPO],"args":{"terms":"bug"}});
    let reply = f.send("github_read", search).await;
    assert_eq!(reply["error"], read_refusal(SEARCH_KIND), "{reply}");
    assert!(f.transport.requests().is_empty());
}

/// Every other refusal of the vault is still a fault in the bot's setup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_the_vault_cannot_find_is_no_missing_permission() {
    let f = run_fixture();
    f.vault.set_token_reply(
        json!({"result":{"error":{"code":"not_found","class":"permanent","mode":"grants"}}}),
    );
    let reply = f.write("not-found", run("run cancel")).await;
    let code = "handle_credential_unresolvable{class: permanent}";
    assert_eq!(
        reply["result"],
        json!({"status":"refused","refusal_code":code,"retry_same_nonce":false}),
        "{reply}"
    );
    let reply = f.read_root("").await;
    assert_eq!(reply["error"]["outcome"]["code"], code, "{reply}");
}

/// The samples that the owner of the `gh` shim builds against.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_samples_of_a_missing_permission_match_the_replies() {
    use sha2::{Digest, Sha256};
    const REGENERATE: &str = "PLEXUS_REGENERATE_NOT_GIVEN_SAMPLES";
    let f = run_fixture();
    f.vault.set_token_reply(not_given());
    let request = run("run rerun");
    let write = json!({"request":request, "reply":f.write("sample", request.clone()).await});
    let arguments = json!({"repository":REPO,"action":"github.repo.get","args":{"path":"issues/42","query":{}}});
    let read = json!({"request":arguments, "reply":f.send("github_read", arguments.clone()).await});

    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bot-permission-not-given-v1");
    let regenerate = std::env::var(REGENERATE).as_deref() == Ok("1");
    let mut sums = String::new();
    for (name, mut sample) in [("bot-request.json", write), ("github-read.json", read)] {
        sample.sort_all_objects();
        let rendered = serde_json::to_string_pretty(&sample).unwrap() + "\n";
        if regenerate {
            std::fs::write(directory.join(name), &rendered).unwrap();
        }
        let recorded = std::fs::read_to_string(directory.join(name)).unwrap();
        assert_eq!(recorded, rendered, "{name}: rerun with {REGENERATE}=1");
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(&rendered)));
    }
    if regenerate {
        std::fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
    }
    let recorded = std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap();
    assert_eq!(recorded, sums);
}
