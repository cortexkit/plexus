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

fn write_reply(message: &str) -> Value {
    json!({"status":"refused", "refusal_code":"bot_permission_not_given",
        "code":"bot_permission_not_given", "detail":{"message":message},
        "transmission":"not_sent", "retryable":false, "retry_same_nonce":true})
}

fn write_refusal(action: &str) -> Value {
    write_reply(&sentence(action))
}

fn read_reply(message: &str) -> Value {
    json!({"code":"read_dispatch_failed", "transmission":"not_sent", "retryable":false,
        "outcome":{"code":"bot_permission_not_given", "message":message,
            "transmission":"not_sent", "retryable":false}})
}

fn read_refusal(action: &str) -> Value {
    read_reply(&sentence(action))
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

pub(super) fn paused_sentence(action: &str) -> String {
    format!(
        "Your GitHub bot's permissions are paused until this computer has caught up with the \
         person's other computers ({action} on org/repo). It goes on by itself once one of them is on."
    )
}

/// The pause ends without the person, so the same nonce may try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_says_that_the_permissions_are_paused() {
    let f = run_fixture();
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"grant_paused", "class":"transient", "mode":"grants"}}}));
    let reply = f.write("paused", run("run cancel")).await;
    let result = &reply["result"];
    assert_eq!(
        result["refusal_code"], "handle_credential_unresolvable{class: transient}",
        "{reply}"
    );
    let message = &result["detail"]["message"];
    assert_eq!(message, &paused_sentence("github.actions.run.cancel"));
    assert_eq!(result["retry_same_nonce"], true);
    assert!(f.transport.requests().is_empty());

    f.vault.set_token_reply(granted("issue_none_kind"));
    let reply = f.write("paused", run("run cancel")).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_bot_delete_is_sent_without_the_vault_permission() {
    let permission = "github.collaborator_permission.get";
    for (segment, read, write, action) in [
        (
            "issues",
            "github.issue_comment.get",
            "delete_issue_comment",
            "comment_delete",
        ),
        (
            "pulls",
            "github.review_comment.get",
            "delete_review_comment",
            "review_comment_delete",
        ),
    ] {
        let f = Fixture::with_actions(&[read, permission, write]);
        f.vault.action_capability.store(true, Ordering::SeqCst);
        f.vault.refuse_kind(write, not_given());
        f.transport.set_response_for_method(read, "", MockResponse::Success(json!({
            "id":123, "html_url":"https://github.com/org/repo/issues/1#issuecomment-123",
            "user":{"login":"ada", "type":"User"}, "author_association":"NONE",
            "created_at":"2026-12-26T01:02:03Z", "updated_at":"2026-12-26T01:02:03Z", "body":"text"
        })));
        f.transport.set_response_for_method(
            permission,
            "",
            MockResponse::Success(json!({
                "permission":"none", "role_name":"none"
            })),
        );
        let reply = f
            .write(
                "delete-denied",
                json!({
                    "action":format!("api:DELETE:/repos/*/*/{segment}/comments/*"),
                    "repository":REPO, "target":{"comment_id":"123"}
                }),
            )
            .await;
        assert_eq!(reply["result"], write_refusal(action), "{reply}");
        assert_eq!(sent(&f), [read, permission]);
        let calls = f.vault.calls();
        assert_eq!(calls.len(), 3);
        for ((_, args), kind) in calls.iter().zip([read, permission, write]) {
            assert_eq!(args["kind"], kind);
            assert_eq!(args["action"], action);
            assert!(args["action_digest"].is_string());
        }
    }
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

/// A grants-mode `policy_token_scope_unavailable` refusal, with `extra` added
/// to the vault's error object.
fn scope_reply(extra: Value) -> Value {
    let mut error = json!({
        "code":"policy_token_scope_unavailable", "class":"permanent", "mode":"grants"
    });
    for (key, value) in extra.as_object().unwrap() {
        error[key] = value.clone();
    }
    json!({"result":{"error":error}})
}

const MOVED: &str =
    "If the repository was moved to another account or an organization, that page doesn't offer it \
     until the app belongs to that account, too: the person transfers the app to it, in the app's \
     settings at GitHub under \"Advanced\", and then installs it there. In an organization, an \
     owner may have to install it.";

fn app_repo_sentence(action: &str) -> String {
    format!(
        "Your GitHub bot's app can't use {REPO} yet ({action}). The person adds it at \
         https://github.com/apps/app-fixture/installations/new, under \"Repository access\". {MOVED}"
    )
}

fn app_permission_sentence(action: &str, permissions: &str) -> String {
    format!(
        "Your GitHub bot's app lacks a permission at GitHub for this: {permissions} \
         ({action} on {REPO}). The person adds it in the app's settings at GitHub. \
         If the app asks for it already, they accept it at \
         https://github.com/apps/app-fixture/installations/new."
    )
}

fn app_fallback_sentence(action: &str) -> String {
    format!(
        "Your GitHub bot's app can't do this at GitHub yet ({action} on {REPO}). \
         Mostly the app can't use the repository: the person adds it at \
         https://github.com/apps/app-fixture/installations/new, under \"Repository access\". \
         If it's there already, the app lacks a permission, or a new one waits there to be accepted. \
         {MOVED}"
    )
}

/// A bot write, a bot read and `github.read.bulk` all answer with the code and
/// sentence of the row, and nothing sent to GitHub or kept from a canary.
async fn assert_app_refusal(say: &dyn Fn(&str) -> String, extra: Value) {
    let f = run_fixture();
    f.vault.set_token_reply(scope_reply(extra));
    let reply = f.write("app-scope", run("run rerun")).await;
    assert_eq!(
        reply["result"],
        write_reply(&say("github.actions.run.rerun")),
        "{reply}"
    );
    assert!(!reply.to_string().contains("canary"), "{reply}");
    for (path, action) in [("", "github.repo.get"), ("issues/42", "github.issue.get")] {
        let reply = f.read_root(path).await;
        assert_eq!(reply["error"], read_reply(&say(action)), "{reply}");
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
        assert_eq!(reply["error"], read_reply(&say(action)), "{reply}");
        assert!(!reply.to_string().contains("canary"), "{reply}");
    }
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_scope_refusals_say_what_the_person_does_on_github() {
    assert_app_refusal(
        &app_repo_sentence,
        json!({
            "reason":"repository_not_accessible",
            "missing":["canary_missing:write"],
            "slug":"canary-slug",
            "message":"canary-message"
        }),
    )
    .await;

    for (missing, listed) in [
        (json!(["actions:write"]), "actions (write)".to_owned()),
        (
            json!(["actions:write", "issues:read"]),
            "actions (write) and issues (read)".to_owned(),
        ),
        (
            json!(["actions:write", "issues:read", "pull_requests:admin"]),
            "actions (write), issues (read) and pull_requests (admin)".to_owned(),
        ),
        (
            json!(["a:read", "b:write", "c:admin", "d:read",
                   "e:write", "f:read", "g:admin", "h:write"]),
            "a (read), b (write), c (admin), d (read), e (write), f (read), g (admin) and h (write)"
                .to_owned(),
        ),
    ] {
        let say = move |action: &str| app_permission_sentence(action, &listed);
        assert_app_refusal(&say, json!({
            "reason":"permission_not_granted",
            "missing":missing,
            "slug":"canary-slug",
            "app_slug":"canary-slug"
        }))
        .await;
    }

    for (extra, expected) in [
        (
            json!({"reason":"repository_not_accessible"}),
            app_repo_sentence(SEARCH_KIND),
        ),
        (json!({}), app_fallback_sentence(SEARCH_KIND)),
    ] {
        let f = issue_search_fixture();
        f.vault.repo_replies.lock().unwrap().clear();
        f.vault.set_token_reply(scope_reply(extra));
        let search = json!({"action":SEARCH_ACTION,"repository":[REPO],"args":{"terms":"bug"}});
        let reply = f.send("github_read", search).await;
        assert_eq!(reply["error"], read_reply(&expected), "{reply}");
        assert!(f.transport.requests().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_scope_refusals_fall_back_for_unknown_or_unchecked_reasons() {
    let fallback_cases = [
        json!({}),
        json!({"reason":null}),
        json!({"reason":42}),
        json!({"reason":"canary_future_reason","missing":["actions:write"]}),
        json!({"detail":{"reason":"repository_not_accessible"}}),
        json!({"reason":"permission_not_granted"}),
        json!({"reason":"permission_not_granted","missing":null}),
        json!({"reason":"permission_not_granted","missing":[]}),
        json!({"reason":"permission_not_granted","missing":"actions:write"}),
        json!({"reason":"permission_not_granted","missing":[
            "a:read", "b:read", "c:read", "d:read",
            "e:read", "f:read", "g:read", "h:read", "canary_ninth:read"
        ]}),
        json!({"reason":"permission_not_granted","missing":["actions:write","canary-bad:write"]}),
        json!({"reason":"permission_not_granted","missing":["canaryUpper:write"]}),
        json!({"reason":"permission_not_granted","missing":["actions:canary_level"]}),
        json!({"reason":"permission_not_granted","missing":["actions:write:canary"]}),
        json!({"reason":"permission_not_granted","missing":[":write"]}),
        json!({"reason":"permission_not_granted","missing":["actions:"]}),
        json!({"reason":"permission_not_granted","missing":["canary space:write"]}),
        json!({"reason":"permission_not_granted","missing":["actions:write",42]}),
    ];
    for extra in fallback_cases {
        let mut with_decoys = extra.clone();
        with_decoys["slug"] = json!("canary-slug");
        with_decoys["message"] = json!("canary-message");
        with_decoys["repository"] = json!("canary/repo");
        assert_app_refusal(&app_fallback_sentence, with_decoys).await;
    }
}

/// The vault's App refusal releases the claim like `grant_not_in_effect`: the
/// same nonce does the write once the App has what it lacks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_scope_refusals_go_through_with_the_same_nonce_once_allowed() {
    let rows = [
        (
            json!({"reason":"repository_not_accessible"}),
            app_repo_sentence as fn(&str) -> String,
        ),
        (
            json!({"reason":"permission_not_granted","missing":["actions:write"]}),
            |action| app_permission_sentence(action, "actions (write)"),
        ),
        (json!({}), |action| app_fallback_sentence(action)),
    ];
    for (extra, say) in rows {
        let f = run_fixture();
        f.vault.set_token_reply(scope_reply(extra));
        for _ in 0..2 {
            let reply = f.write("app-retry", run("run rerun")).await;
            let action = "github.actions.run.rerun";
            assert_eq!(reply["result"], write_reply(&say(action)), "{reply}");
        }
        assert_eq!(
            f.vault.calls(),
            [
                narrowed("github.actions.run.get"),
                narrowed("github.actions.run.get")
            ]
        );
        assert!(f.transport.requests().is_empty());

        f.vault.set_token_reply(granted("issue_none_kind"));
        let reply = f.write("app-retry", run("run rerun")).await;
        assert_eq!(reply["result"]["status"], "completed", "{reply}");
        assert_eq!(sent(&f), ["github.actions.run.get", "rerun_workflow_run"]);
    }
}

/// When a write already went out, `legs_sent` names it and a later try with
/// the same nonce sends only what is still unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_scope_refusal_between_two_writes_keeps_the_first() {
    let f = Fixture::with_actions(&["close_issue"]);
    f.vault.refuse_kind(
        "close_issue",
        scope_reply(json!({"reason":"repository_not_accessible"})),
    );
    let close = json!({"verb":"issue close","repository":REPO,"number":"42","comment":"done"});
    let reply = f.write("app-close", close.clone()).await;
    let mut expected = write_reply(&app_repo_sentence("close"));
    expected.as_object_mut().unwrap().remove("transmission");
    expected["legs_sent"] = json!(["add_issue_comment"]);
    assert_eq!(reply["result"], expected, "{reply}");

    f.vault.kind_replies.lock().unwrap().clear();
    let reply = f.write("app-close", close).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(sent(&f), ["add_issue_comment", "close_issue"]);
}

/// Only `policy_token_scope_unavailable` in grants mode changes. `action_required`
/// and a reply that names no grants mode keep the permanent credential fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_scope_refusals_keep_the_permanent_credential_fault() {
    let f = Fixture::new();
    for error in [
        json!({"code":"policy_token_scope_unavailable","class":"permanent"}),
        json!({"code":"action_required","class":"permanent","mode":"grants"}),
    ] {
        f.vault
            .set_token_reply(json!({"result":{"error":error.clone()}}));
        let reply = f.write("other-scope", run("run cancel")).await;
        assert_eq!(
            reply["result"],
            json!({"status":"refused",
                "refusal_code":"handle_credential_unresolvable{class: permanent}",
                "retry_same_nonce":false}),
            "{error}: {reply}"
        );
        let reply = f.read_root("").await;
        assert_eq!(
            reply["error"],
            json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":false,
                "outcome":{"transmission":"not_sent","retryable":false,
                    "code":"handle_credential_unresolvable{class: permanent}",
                    "message":"GitHub read dispatch did not complete"}}),
            "{error}: {reply}"
        );
    }
    assert!(f.transport.requests().is_empty());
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

    // A repository the App can't use yet, before the vault names a `reason`.
    let app = run_fixture();
    app.vault.set_token_reply(scope_reply(json!({})));
    let request = run("run rerun");
    let app_write =
        json!({"request":request, "reply":app.write("sample-app", request.clone()).await});
    let app_read =
        json!({"request":arguments, "reply":app.send("github_read", arguments.clone()).await});

    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bot-permission-not-given-v1");
    let regenerate = std::env::var(REGENERATE).as_deref() == Ok("1");
    let mut sums = String::new();
    for (name, mut sample) in [
        ("bot-request.json", write),
        ("github-read.json", read),
        ("scope-unavailable-bot-request.json", app_write),
        ("scope-unavailable-github-read.json", app_read),
    ] {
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
