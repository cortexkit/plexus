use super::v22::Run;
use super::*;
use plexus_core::github::credential::{BotCredentialFailure, GithubPolicyTokens, RepoGetFailure};
use plexus_core::github::vocabulary::{self, ActionBinding};
use std::sync::Mutex;

const READ: &str = "github.issue.get";
const LIST: &str = "github.label.list";
const ADD: &str = "add_labels_to_issue";
const REMOVE: &str = "remove_labels_from_issue";
const ISSUE_LINE: &str = "GET /repos/org/repo/issues/42 HTTP/1.1";
const EDIT: &str = "edit_issue";
const OLD_ADD: &str = "add_issue_labels";
const OLD_REMOVE: &str = "remove_issue_label";
const GRANTS: &[(&str, &str)] = &[
    (READ, "read"),
    (LIST, "read"),
    (EDIT, "write"),
    (OLD_ADD, "write"),
    (OLD_REMOVE, "write"),
    (ADD, "write"),
    (REMOVE, "write"),
];

type Mint = (String, String, String);
#[derive(Clone, Default)]
struct Vault {
    requests: Arc<Mutex<Vec<Mint>>>,
    refusal: Option<BotCredentialDenial>,
}

impl GithubPolicyTokens for Vault {
    fn prepare(
        &self,
        _: &str,
        _: &str,
        kind: &str,
        repository: &str,
        binding: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        assert_eq!(repository, "org/repo");
        let binding = binding.expect("the vault receives an action and digest for every leg");
        self.requests.lock().unwrap().push((
            kind.into(),
            binding.action().into(),
            binding.digest().into(),
        ));
        if binding.action() == "issue_label" {
            if let Some(denial) = self.refusal {
                return Err(denial.into());
            }
        }
        Ok(ResolvedCredential::anonymous())
    }

    fn prepare_handle_read(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
    ) -> Result<ResolvedCredential, BotCredentialFailure> {
        unreachable!()
    }

    fn prepare_repo_get_suffix(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &Value,
        _: Option<&ActionBinding>,
    ) -> Result<ResolvedCredential, RepoGetFailure> {
        unreachable!()
    }

    fn bind_repo_get_suffix(
        &self,
        _: &str,
        _: &Value,
        _: Option<&str>,
    ) -> Result<ActionBinding, &'static str> {
        unreachable!()
    }

    fn record_leg(&self) {}
}

fn request(body: Value) -> Value {
    json!({"action":"issue edit","repository":"org/repo","target":{"number":42},"body":body})
}

fn label(name: &str, id: &str) -> Value {
    json!({"name":name,"node_id":id})
}

fn issue(login: &str, kind: &str, labels: Value) -> Value {
    json!({"number":42,"id":420,"node_id":"I_example","repository_url":"https://api.github.com/repos/org/repo",
        "html_url":"https://github.com/org/repo/issues/42","user":{"login":login,"type":kind},"labels":labels})
}

pub(super) fn stranger() -> Value {
    issue("ada", "User", json!([label("triaged", "LA_old")]))
}

pub(super) fn repository_labels() -> Value {
    json!([
        label("Area/API", "LA_api"),
        label("triaged", "LA_old"),
        label("not-set", "LA_absent")
    ])
}

pub(super) fn response(action: &str) -> Value {
    let field = if action == ADD {
        "addLabelsToLabelable"
    } else {
        "removeLabelsFromLabelable"
    };
    json!({"data":{field:{"labelable":{"id":"I_example"}}}})
}

fn full_page() -> Value {
    json!((0..100)
        .map(|i| label(&format!("other-{i}"), &format!("LA_other{i}")))
        .collect::<Vec<_>>())
}

fn run(responses: Vec<(u16, Value)>) -> Run {
    Run::with_grants(responses, "", GRANTS)
}

fn digest(action: &str) -> String {
    vocabulary::check(action, None, []).unwrap().digest().into()
}

#[test]
fn issue_label_uses_its_own_digest_and_only_resolved_ids() {
    let vault = Vault::default();
    let run = Run::with_tokens(
        vec![
            (200, stranger()),
            (200, repository_labels()),
            (200, response(ADD)),
            (200, response(REMOVE)),
        ],
        "",
        GRANTS,
        vault.clone(),
    );
    let request = request(json!({"add_labels":["area/api"],"remove_labels":["TRIAGED","not-set"]}));
    let edit_digest = digest("issue_edit");
    let label_digest = digest("issue_label");
    let reply = run.call_with_digest(&request, &json!(edit_digest));
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(run.wire()[0].0, ISSUE_LINE);
    assert_eq!(
        run.wire()[1].0,
        "GET /repos/org/repo/labels?page=1&per_page=100 HTTP/1.1"
    );
    for (index, id, mutation) in [
        (2, "LA_api", "addLabelsToLabelable"),
        (3, "LA_old", "removeLabelsFromLabelable"),
    ] {
        let (line, body) = &run.wire()[index];
        assert_eq!(line, "POST /graphql HTTP/1.1");
        assert_eq!(
            body["variables"],
            json!({"labelableId":"I_example","labelIds":[id]})
        );
        assert!(body["query"].as_str().unwrap().contains(mutation));
        assert!(!body.to_string().contains("area/api"));
    }
    assert_eq!(
        *vault.requests.lock().unwrap(),
        vec![
            (READ.into(), "issue_edit".into(), edit_digest),
            (LIST.into(), "issue_label".into(), label_digest.clone()),
            (ADD.into(), "issue_label".into(), label_digest.clone()),
            (REMOVE.into(), "issue_label".into(), label_digest),
        ]
    );
    let receipt = run.receipt();
    assert_eq!(receipt.authority_baseline["write_plan"], "issue_label");
    assert_eq!(
        receipt
            .effects
            .iter()
            .map(|effect| effect.effect.as_str())
            .collect::<Vec<_>>(),
        [ADD, REMOVE]
    );
    assert_eq!(run.call(&request), reply);
    run.server.join().unwrap();
}

#[test]
fn issue_label_keeps_own_issues_on_rest_even_with_an_old_vault() {
    let vault = Vault {
        refusal: Some(BotCredentialDenial::ActionDigestUnsupported),
        ..Vault::default()
    };
    let run = Run::with_tokens(
        vec![
            (200, issue("app-fixture[bot]", "Bot", json!([]))),
            (200, json!([])),
        ],
        "",
        GRANTS,
        vault.clone(),
    );
    let reply = run.call(&request(json!({"add_labels":["new"]})));
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(
        run.wire()[1],
        (
            "POST /repos/org/repo/issues/42/labels HTTP/1.1".into(),
            json!({"labels":["new"]})
        )
    );
    assert_eq!(
        vault
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|(kind, action, _)| (kind.as_str(), action.as_str()))
            .collect::<Vec<_>>(),
        [(READ, "issue_edit"), (OLD_ADD, "issue_edit")]
    );
    assert!(run.receipt().authority_baseline.get("write_plan").is_none());
    run.server.join().unwrap();
}

#[test]
fn issue_label_old_vault_and_missing_permission_never_reach_the_label_list() {
    for (denial, code) in [
        (
            BotCredentialDenial::ActionDigestUnsupported,
            "issue_edit_not_own",
        ),
        (BotCredentialDenial::NotGiven, "bot_permission_not_given"),
    ] {
        let run = Run::with_tokens(
            vec![(200, stranger())],
            "",
            GRANTS,
            Vault {
                refusal: Some(denial),
                ..Vault::default()
            },
        );
        let reply = run.call(&request(json!({"add_labels":["area/api"]})));
        assert_eq!(reply["result"]["refusal_code"], code, "{reply}");
        assert_eq!(reply["result"]["transmission"], "not_sent");
        assert_eq!(run.wire().len(), 1);
        assert!(run.receipt().authority_baseline.get("write_plan").is_none());
        assert_eq!(run.receipt().effects[0].effect, OLD_ADD);
        // The request was right, so the reply says what is missing instead of how
        // to ask.
        let told = reply["result"]["detail"]["message"].as_str().unwrap();
        assert!(
            told.contains(if code == "bot_permission_not_given" {
                "issue_label on org/repo"
            } else {
                "only after an update of Credential Vault"
            }),
            "{told}"
        );
        run.server.join().unwrap();
    }
}

#[test]
fn issue_label_stops_on_a_short_page_or_at_ten_full_pages() {
    for pages in [0, 3, 10] {
        let mut responses = vec![(200, stranger())];
        responses.extend((0..pages).map(|_| (200, full_page())));
        if pages != 10 {
            responses.push((200, repository_labels()));
        }
        let contacts = responses.len();
        let run = run(responses);
        let reply = run.call(&request(
            json!({"add_labels":["area/api"],"remove_labels":["desing-approved"]}),
        ));
        assert_eq!(
            reply["result"]["refusal_code"],
            if pages == 10 {
                "labels_not_readable"
            } else {
                "label_not_found"
            },
            "{reply}"
        );
        assert_eq!(reply["result"]["transmission"], "not_sent");
        if pages != 10 {
            assert_eq!(reply["result"]["detail"]["label"], "desing-approved");
        }
        assert_eq!(run.wire().len(), contacts);
        for (page, (line, _)) in run.wire().into_iter().enumerate().skip(1) {
            assert!(line.starts_with("GET /repos/org/repo/labels?"));
            assert!(line
                .split(['?', '&', ' '])
                .any(|arg| arg == format!("page={page}")));
        }
        run.server.join().unwrap();
    }
}

#[test]
fn issue_label_read_back_uses_promoted_action_and_does_not_repeat_the_write() {
    for (action, current, body) in [
        (
            ADD,
            json!([label("area/renamed", "LA_api")]),
            json!({"add_labels":["area/api"]}),
        ),
        (REMOVE, json!([]), json!({"remove_labels":["triaged"]})),
    ] {
        let vault = Vault::default();
        let run = Run::with_tokens(
            vec![
                (200, stranger()),
                (200, repository_labels()),
                (500, Value::Null),
                (200, issue("ada", "User", current)),
            ],
            "",
            GRANTS,
            vault.clone(),
        );
        let request = request(body);
        let reply = run.call(&request);
        assert_eq!(reply["result"]["status"], "completed", "{reply}");
        assert_eq!(run.call(&request), reply);
        assert_eq!(run.wire().len(), 4);
        assert_eq!(run.wire()[3].0, ISSUE_LINE);
        let requests = vault.requests.lock().unwrap();
        assert_eq!(requests[2].0, action);
        assert_eq!(
            requests[3],
            (READ.into(), "issue_label".into(), digest("issue_label"))
        );
        assert!(run.receipt().effects[0].outcome.is_some());
        run.server.join().unwrap();
    }
}

#[test]
fn issue_label_retry_keeps_the_receipt_plan_if_the_read_now_shows_a_bot_issue() {
    let run = run(vec![
        (200, stranger()),
        (200, repository_labels()),
        (200, response(ADD)),
        (500, Value::Null),
        (200, stranger()),
        (
            200,
            issue(
                "app-fixture[bot]",
                "Bot",
                json!([label("triaged", "LA_old")]),
            ),
        ),
    ]);
    let request = request(json!({"add_labels":["area/api"],"remove_labels":["triaged"]}));
    let first = run.call(&request);
    assert_eq!(first["result"]["legs_sent"], json!([ADD]), "{first}");
    assert_eq!(first["result"]["retry_same_nonce"], true, "{first}");
    let retry = run.call(&request);
    assert_eq!(
        retry["result"]["refusal_code"], "issue_edit_not_own",
        "{retry}"
    );
    assert_eq!(retry["result"]["legs_sent"], json!([ADD]));
    assert!(retry["result"].get("transmission").is_none());
    assert_eq!(run.wire().len(), 6);
    assert_eq!(
        run.receipt().authority_baseline["write_plan"],
        "issue_label"
    );
    assert!(run.receipt().effects[0].outcome.is_some());
    assert!(run.receipt().effects[1].outcome.is_none());
    run.server.join().unwrap();
}

#[test]
fn issue_label_downgrade_and_restore_never_resend_an_attempted_effect() {
    let run = run(vec![
        (200, stranger()),
        (200, repository_labels()),
        (200, response(ADD)),
        (503, json!({"message":"Busy"})),
    ]);
    let request = request(json!({"add_labels":["area/api"],"remove_labels":["triaged"]}));
    let first = run.call(&request);
    assert_eq!(first["result"]["legs_sent"], json!([ADD]), "{first}");
    run.db().execute("UPDATE github_bot_receipt SET authority_baseline=json_remove(authority_baseline, '$.write_plan')", []).unwrap();
    let reply = run.call(&request);
    assert_eq!(reply["result"]["status"], "outcome_unknown", "{reply}");
    assert_eq!(run.wire().len(), 4);
    run.server.join().unwrap();
}

#[test]
fn issue_label_refuses_mismatched_target_and_too_many_names_before_listing() {
    let mut wrong_repo = stranger();
    wrong_repo["repository_url"] = json!("https://api.github.com/repos/org/elsewhere");
    let mut wrong_number = stranger();
    wrong_number["number"] = json!(43);
    for (issue, labels, code) in [
        (
            wrong_repo,
            vec!["area/api"],
            "pre_dispatch_read_incomplete{reason: invalid_response}",
        ),
        (
            wrong_number,
            vec!["area/api"],
            "pre_dispatch_read_incomplete{reason: invalid_response}",
        ),
        (
            stranger(),
            vec!["area/api"; 11],
            "request_field_forbidden{field: body}",
        ),
    ] {
        let run = run(vec![(200, issue)]);
        let reply = run.call(&request(json!({"add_labels":labels})));
        assert_eq!(reply["result"]["refusal_code"], code, "{reply}");
        assert_eq!(reply["result"]["transmission"], "not_sent");
        assert_eq!(run.wire().len(), 1);
        run.server.join().unwrap();
    }
}

type Sample = (&'static str, Value, Vec<Value>, Vec<Value>, Value);

pub(super) fn reply_samples() -> Vec<Sample> {
    let mut pr = stranger();
    pr["pull_request"] = json!({"url":"https://api.github.com/repos/org/repo/pulls/42"});
    let mut capped = vec![(200, stranger())];
    capped.extend((0..10).map(|_| (200, full_page())));
    [
        (
            "issue-label-added",
            json!({"add_labels":["area/api"]}),
            vec![
                (200, stranger()),
                (200, full_page()),
                (200, repository_labels()),
                (200, response(ADD)),
            ],
            "completed",
        ),
        (
            "issue-label-removed",
            json!({"remove_labels":["triaged"]}),
            vec![
                (200, stranger()),
                (200, repository_labels()),
                (200, response(REMOVE)),
            ],
            "completed",
        ),
        (
            "issue-label-edit-not-own",
            json!({"title":"Rewrite","add_labels":["area/api"]}),
            vec![(200, stranger())],
            "issue_edit_not_own",
        ),
        (
            "issue-label-pr-not-own",
            json!({"add_labels":["area/api"]}),
            vec![(200, pr)],
            "issue_edit_not_own",
        ),
        (
            "issue-label-not-found",
            json!({"add_labels":["desing-approved"]}),
            vec![(200, stranger()), (200, repository_labels())],
            "label_not_found",
        ),
        (
            "issue-labels-not-readable",
            json!({"add_labels":["desing-approved"]}),
            capped,
            "labels_not_readable",
        ),
        (
            "issue-label-partial",
            json!({"add_labels":["area/api"],"remove_labels":["triaged"]}),
            vec![
                (200, stranger()),
                (200, repository_labels()),
                (200, response(ADD)),
                (403, Value::Null),
            ],
            "vendor_rejected{status: 403}",
        ),
        (
            "issue-label-permission-not-given",
            json!({"add_labels":["area/api"]}),
            vec![(200, stranger())],
            "bot_permission_not_given",
        ),
    ]
    .into_iter()
    .map(|(name, body, responses, expected)| {
        let vault = Vault {
            refusal: (expected == "bot_permission_not_given")
                .then_some(BotCredentialDenial::NotGiven),
            ..Vault::default()
        };
        let run = Run::with_tokens(responses.clone(), "", GRANTS, vault);
        let request = request(body);
        let reply = run.call(&request);
        let result = &reply["result"];
        assert_eq!(
            result["refusal_code"]
                .as_str()
                .or_else(|| result["status"].as_str()),
            Some(expected),
            "{name}: {reply}"
        );
        if name == "issue-label-partial" {
            assert_eq!(result["legs_sent"], json!([ADD]));
            assert_eq!(run.receipt().outcome.as_ref(), Some(result));
        }
        let wire = run.wire();
        assert_eq!(wire.len(), responses.len(), "{name}: {reply}");
        run.server.join().unwrap();
        let (writes, reads) = wire
            .into_iter()
            .zip(responses)
            .map(|((line, body), (status, response))| {
                let response = if response
                    .as_array()
                    .is_some_and(|labels| labels.len() == 100)
                {
                    // These pages repeat only unrelated labels. Record their size
                    // without copying hundreds of entries into a caller sample.
                    json!({"full_page_of_unrelated_labels":100})
                } else {
                    response
                };
                json!({"request_line":line,"request_body":body,"status":status,"response":response})
            })
            .partition(|call| call["request_line"].as_str().unwrap().starts_with("POST "));
        (name, request, reads, writes, reply)
    })
    .collect()
}

#[test]
fn issue_label_reply_samples_match() {
    let samples: std::collections::BTreeMap<_, _> = reply_samples().into_iter().map(|(name, request, reads, writes, reply)| {
        (name, json!({"request":request,"github_reads":reads,"github_writes":writes,"reply":reply}))
    }).collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/github_facade/issue-label-replies.json");
    let rendered = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    if std::env::var("PLEXUS_REGENERATE_ISSUE_LABEL_REPLIES").as_deref() == Ok("1") {
        std::fs::write(path, rendered).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), rendered);
    }
}
