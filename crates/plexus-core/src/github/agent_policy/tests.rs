use super::check::check_github;
use super::model::{Action, Kind, Rules};
use super::*;
use crate::manifest::AppManifest;
use serde_json::{json, Value};

fn catalog() -> AppManifest {
    let source = include_str!("../../../../../catalog/github_rest.jsonc");
    serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap()
}

/// The carried rules as JSON, so that a test can change one of them.
fn document() -> Value {
    let carried = crate::github::vocabulary::rules();
    json!({
        "kinds": crate::github::vocabulary::newest_kinds(),
        "actions": carried.actions,
    })
}

/// The rules without the kind that reads every other repository path.
fn named_kinds_only() -> Value {
    let mut document = document();
    document["kinds"]
        .as_array_mut()
        .unwrap()
        .retain(|kind| kind.get("fallback").is_none());
    document
}

fn read_rules(document: &Value) -> Result<Rules, String> {
    let kinds: Vec<Kind> =
        serde_json::from_value(document["kinds"].clone()).map_err(|error| error.to_string())?;
    let actions: Vec<Action> = serde_json::from_value(document["actions"].clone()).unwrap();
    Rules::new("0".repeat(64), kinds, actions)
}

fn rules(document: &Value) -> Rules {
    read_rules(document).unwrap()
}

fn row<'a>(document: &'a mut Value, collection: &str, key: &str, name: &str) -> &'a mut Value {
    document[collection]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row[key] == name)
        .unwrap()
}

fn kind<'a>(document: &'a mut Value, name: &str) -> &'a mut Value {
    row(document, "kinds", "kind", name)
}

fn action<'a>(document: &'a mut Value, name: &str) -> &'a mut Value {
    row(document, "actions", "action", name)
}

fn checked(document: &Value) -> CheckedGitHub {
    check_github(&rules(document), &catalog().actions_baseline)
}

#[test]
fn every_carried_kind_is_served_except_the_denied_ones_and_the_node_check() {
    let mut document = document();
    let result = checked(&document);
    assert_eq!(
        result.unserved,
        [Unserved {
            name: "node_repository".into(),
            reason: "policy_kind_not_catalogued"
        }]
    );
    for kind in document["kinds"].as_array().unwrap() {
        let name = kind["kind"].as_str().unwrap();
        let expected = kind["class"] != "denied" && name != "node_repository";
        assert_eq!(result.serves_kind(name), expected, "{name}");
    }
    for collection in ["kinds", "actions"] {
        document[collection].as_array_mut().unwrap().reverse();
    }
    assert_eq!(checked(&document), result, "the order says nothing");
}

/// The paths below a repository that `gh` reads, with the queries it sends.
/// Each selects its own kind, so that the vault can narrow the key to it.
#[test]
fn the_paths_that_gh_reads_select_their_own_kind() {
    let rules = rules(&named_kinds_only());
    let selected = |path: &str, query: &Value| {
        let args = json!({"owner":"cortexkit","repo":"aft","path":path,"query":query});
        match rules.match_repo_get_suffix("cortexkit/aft", &args) {
            SuffixMatch::Unique(kind) => Some(kind.to_owned()),
            SuffixMatch::None => None,
            SuffixMatch::Ambiguous => panic!("{path} is ambiguous"),
        }
    };
    let page = json!({"per_page":"100","page":"2"});
    let sha = "a".repeat(40);
    for (path, query, expected) in [
        ("actions/runs/123", json!({}), "github.actions.run.get"),
        (
            "actions/runs/123/jobs",
            json!({"per_page":"100"}),
            "github.actions.run.jobs",
        ),
        (
            "actions/runs/123/attempts/2/jobs",
            page.clone(),
            "github.actions.run.attempt_jobs",
        ),
        (
            "actions/runs/123/artifacts",
            json!({"per_page":"100"}),
            "github.actions.run.artifacts",
        ),
        (
            "actions/runs",
            json!({"per_page":"20","branch":"main","status":"failure"}),
            "github.actions.runs.list",
        ),
        ("actions/jobs/123", json!({}), "github.actions.job.get"),
        (
            "actions/workflows",
            json!({"per_page":"100"}),
            "github.actions.workflows.list",
        ),
        (
            "actions/workflows/ci.yml",
            json!({}),
            "github.actions.workflow.get",
        ),
        (
            "actions/workflows/12345",
            json!({}),
            "github.actions.workflow.get",
        ),
        (
            "actions/workflows/ci.yml/runs",
            json!({"per_page":"20","event":"push"}),
            "github.actions.workflow.runs",
        ),
        (
            "actions/caches",
            json!({"key":"cargo-","ref":"refs/heads/main","sort":"size_in_bytes","direction":"desc"}),
            "github.actions.caches.list",
        ),
        // The usage names no query, which leaves the query open.
        (
            "actions/cache/usage",
            json!({"page":"2"}),
            "github.actions.cache.usage",
        ),
        ("commits/6f1c2e0", json!({}), "github.commit.get"),
        (
            "commits/main",
            json!({"per_page":"100"}),
            "github.commit.get",
        ),
        ("commits/6f1c2e0/status", json!({}), "github.commit.status"),
        (
            &format!("commits/{sha}/check-runs"),
            json!({"filter":"latest"}),
            "github.commit.check_runs",
        ),
        (
            "contents/.github/workflows/ci.yml",
            json!({"ref":"main"}),
            "github.workflow_file.get",
        ),
        (
            "git/matching-refs/heads/feature/x",
            json!({}),
            "github.git.matching_refs",
        ),
        (
            "issues/949/comments",
            page.clone(),
            "github.issue_comments.list",
        ),
        (
            "issues/949/events",
            json!({"page":"2"}),
            "github.issue_events.list",
        ),
        ("pulls/42", json!({}), "github.pull_request.get"),
        ("pulls/42/files", page.clone(), "github.pull_request.files"),
        ("pulls/42/commits", json!({}), "github.pull_request.commits"),
        (
            "pulls/42/comments",
            json!({"since":"2026-12-01T00:00:00Z","sort":"created","direction":"asc"}),
            "github.pull_request.review_comments",
        ),
    ] {
        assert_eq!(
            selected(path, &query).as_deref(),
            Some(expected),
            "{path} {query}"
        );
    }
    for (path, query) in [
        ("actions/artifacts/9/zip", json!({})),
        ("actions/runs/123/attempts/x/jobs", json!({})),
        ("actions/caches/123", json!({})),
        ("actions/cache/usage-policy", json!({})),
        ("commits", json!({})),
        ("contents/README.md", json!({})),
        ("contents/.github/CODEOWNERS", json!({})),
        ("contents/.github/workflows/nested/ci.yml", json!({})),
        ("issues/949/events", json!({"state":"open"})),
        (
            "issues/949/comments",
            json!({"since":"2026-12-01T00:00:00Z"}),
        ),
        ("pulls/42/files", json!({"state":"open"})),
        ("pulls/42/comments", json!({"state":"open"})),
        ("pulls/42/comments/7", json!({})),
        ("pulls/42/requested_reviewers", json!({})),
        ("pulls/x/files", json!({})),
    ] {
        assert_eq!(selected(path, &query), None, "{path} {query}");
    }
}

const FALLBACK: &str = "github.repo.read_other";

#[test]
fn the_fallback_kind_serves_only_reads_that_no_other_kind_names() {
    let document = document();
    assert!(checked(&document).serves_kind("github.repo.read_other"));
    let rules = rules(&document);
    let matched = |repository: &str, path: &str, query: Value| {
        let args = json!({"owner":"cortexkit","repo":"aft","path":path,"query":query});
        match rules.match_repo_get_suffix(repository, &args) {
            SuffixMatch::Unique(kind) => Some(kind.to_owned()),
            SuffixMatch::None => None,
            SuffixMatch::Ambiguous => panic!("{path} is ambiguous"),
        }
    };
    for (path, query, expected) in [
        ("pulls/42/files", json!({}), "github.pull_request.files"),
        ("commits/6f1c2e0/status", json!({}), "github.commit.status"),
        (
            "contents/src/lib.rs",
            json!({"ref":"main"}),
            "github.repo.read_other",
        ),
        ("compare/main...topic", json!({}), "github.repo.read_other"),
        ("git/ref/heads/main", json!({}), "github.repo.read_other"),
        (
            "check-suites/7/check-runs",
            json!({}),
            "github.repo.read_other",
        ),
    ] {
        assert_eq!(
            matched("cortexkit/aft", path, query).as_deref(),
            Some(expected),
            "{path}"
        );
    }
    assert_eq!(matched("cortexkit/other", "compare/a...b", json!({})), None);
    for path in ["contents/../../other", "contents/%2e%2e/x", "contents//x"] {
        assert_eq!(matched("cortexkit/aft", path, json!({})), None, "{path}");
    }
}

#[test]
fn a_denied_or_approval_kind_keeps_its_path_from_the_fallback_whatever_the_query() {
    for change in [json!({"class":"denied"}), json!({"approval":"once"})] {
        let mut document = document();
        let guarded = kind(&mut document, "github.commit.status");
        for (member, value) in change.as_object().unwrap() {
            guarded[member] = value.clone();
        }
        guarded["requests"][0]["rest"]["query"] = json!({"optional":["page"]});
        let rules = rules(&document);
        for (path, query, expected) in [
            (
                "commits/6f1c2e0/status",
                json!({}),
                SuffixMatch::Unique("github.commit.status"),
            ),
            (
                "commits/6f1c2e0/status",
                json!({"x":"1"}),
                SuffixMatch::None,
            ),
            (
                "commits/6f1c2e0/pulls",
                json!({"x":"1"}),
                SuffixMatch::Unique("github.repo.read_other"),
            ),
        ] {
            let args = json!({"owner":"cortexkit","repo":"aft","path":path,"query":query});
            assert_eq!(
                rules.match_repo_get_suffix("cortexkit/aft", &args),
                expected,
                "{change} {path} {query}"
            );
        }
    }
}

#[test]
fn only_the_reviewed_repository_read_may_be_a_fallback() {
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut document = document();
        change(kind(&mut document, FALLBACK));
        read_rules(&document).is_err()
    };
    assert!(!refused(&|_| {}));
    assert!(refused(&|kind| kind["fallback"] = json!(false)));
    assert!(refused(&|kind| kind["class"] = json!("speech")));
    assert!(refused(&|kind| kind["approval"] = json!("once")));
    assert!(refused(&|kind| {
        kind["ownership"] = json!({"check":"own_issue","reads":["github.issue.get"]});
    }));
    assert!(refused(&|kind| {
        kind["requests"][0]["rest"]["method"] = json!("POST");
    }));
    assert!(refused(&|kind| {
        kind["requests"][0]["rest"]["path"] = json!("/{path*}");
    }));
    let mut document = document();
    let mut second = kind(&mut document, FALLBACK).clone();
    second["kind"] = json!("fixture.second");
    document["kinds"].as_array_mut().unwrap().push(second);
    assert!(read_rules(&document).is_err());
}

#[test]
fn suffix_match_checks_repository_whole_path_and_query() {
    let mut document = named_kinds_only();
    let read = kind(&mut document, "github.issue.get");
    read["requests"][0]["rest"]["query"] = json!({"optional":["page"]});
    let mut overlap = read.clone();
    overlap["kind"] = json!("fixture.other_kind");

    let args = json!({"owner":"Org_EMU", "repo":"Repo.Name", "path":"issues/7",
        "query":{"page":"9"}});
    let rules = rules(&document);
    assert_eq!(
        rules.match_repo_get_suffix("org_emu/repo.name", &args),
        SuffixMatch::Unique("github.issue.get")
    );
    for repository in ["other/repo.name", "org_emu/other"] {
        assert_eq!(
            rules.match_repo_get_suffix(repository, &args),
            SuffixMatch::None
        );
    }
    let mut bad = args.clone();
    bad["query"] = json!({"per_page":"9"});
    assert_eq!(
        rules.match_repo_get_suffix("org_emu/repo.name", &bad),
        SuffixMatch::None
    );
    for path in [
        "issues/7/unmatched",
        "issues/7/",
        "issues//7",
        "issues/%2e%2e/7",
        "issues/7%2Fextra",
        "issues/7%5C",
        "issues/7%00",
    ] {
        bad["query"] = json!({});
        bad["path"] = json!(path);
        assert_eq!(
            rules.match_repo_get_suffix("org_emu/repo.name", &bad),
            SuffixMatch::None,
            "{path}"
        );
    }
    document["kinds"].as_array_mut().unwrap().push(overlap);
    assert_eq!(
        read_rules(&document)
            .unwrap()
            .match_repo_get_suffix("org_emu/repo.name", &args),
        SuffixMatch::Ambiguous
    );
}

#[test]
fn suffix_match_uses_decoded_and_bounded_extractor_types() {
    let mut document = named_kinds_only();
    let rest = kind(&mut document, "github.issue.get")["requests"][0]["rest"].clone();
    let distinct = [
        ("number-test", "{number}"),
        ("id-test", "{id}"),
        ("sha-test", "{sha}"),
        ("name-test", "{name}"),
        ("tail-test", "{path*}"),
    ];
    for (route, segment) in distinct {
        let mut request = rest.clone();
        request["path"] = json!(format!("/repos/{{owner}}/{{repo}}/{route}/{segment}"));
        let mut entry = kind(&mut document, "github.issue.get").clone();
        entry["kind"] = json!(route);
        entry["requests"] = json!([{"rest":request}]);
        document["kinds"].as_array_mut().unwrap().push(entry);
    }
    let rules = rules(&document);
    let expect = |route, path: &str, matched| {
        let args = json!({"owner":"org","repo":"repo","path":format!("{route}/{path}")});
        assert_eq!(
            rules.match_repo_get_suffix("org/repo", &args),
            if matched {
                SuffixMatch::Unique(route)
            } else {
                SuffixMatch::None
            },
            "{route}/{path}"
        );
    };
    for (route, value, matched) in [
        ("number-test", "%37", true),
        ("number-test", "2147483647", true),
        ("number-test", "2147483648", false),
        ("number-test", "07", false),
        ("id-test", "9007199254740991", true),
        ("id-test", "9007199254740992", false),
        ("id-test", "0", false),
        ("id-test", "+7", false),
        ("sha-test", "cafef00d", false),
        ("name-test", "release%20notes", true),
        ("name-test", "%C3%A9", true),
        ("name-test", "%FF", false),
        ("name-test", "nested/path", false),
        ("tail-test", "nested/path", true),
        ("tail-test", "", false),
    ] {
        expect(route, value, matched);
    }
    expect("sha-test", &"a".repeat(40), true);
    expect("sha-test", &"a".repeat(64), true);
    expect("sha-test", &"A".repeat(40), false);
    expect("name-test", &"a".repeat(255), true);
    expect("name-test", &"a".repeat(256), false);
    let full_tail = format!("{0}/{0}/{0}/{0}/a", "a".repeat(254));
    assert_eq!(full_tail.len(), 1021);
    expect("tail-test", &format!("{full_tail}aaa"), true);
    expect("tail-test", &format!("{full_tail}aaaa"), false);
}

fn refused(result: &CheckedGitHub, name: &str, reason: &str) {
    assert!(!result.served.iter().any(|served| served == name));
    assert!(
        result
            .unserved
            .iter()
            .any(|u| u.name == name && u.reason == reason),
        "expected {name} refused as {reason}: {:?}",
        result.unserved
    );
}

#[test]
fn a_wrong_rest_path_refuses_the_kind_and_its_actions_by_name() {
    let mut document = document();
    let rest = &mut kind(&mut document, "add_issue_comment")["requests"][0]["rest"];
    rest["path"] = json!("/repos/{owner}/{repo}/issues/{id}/comments");
    let result = checked(&document);
    refused(&result, "add_issue_comment", "policy_rest_mismatch");
    refused(&result, "comment", "policy_leg_unserved");
    assert!(result.served.contains(&"comment_edit".into()));
}

#[test]
fn a_wrong_graphql_root_or_operation_refuses_the_kind_by_name() {
    let mut document = document();
    let graphql = &mut kind(&mut document, "resolve_review_thread")["requests"][0]["graphql"];
    graphql["fields"] = json!(["unresolveReviewThread"]);
    refused(
        &checked(&document),
        "resolve_review_thread",
        "policy_graphql_mismatch",
    );
    let graphql = &mut kind(&mut document, "resolve_review_thread")["requests"][0]["graphql"];
    graphql["fields"] = json!(["resolveReviewThread"]);
    graphql["operation"] = json!("query");
    refused(
        &checked(&document),
        "resolve_review_thread",
        "policy_graphql_mismatch",
    );
    kind(&mut document, "resolve_review_thread")["requests"] = json!([
        {"rest":{"method":"POST","host":"api.github.com","path":"/graphql"}}
    ]);
    refused(
        &checked(&document),
        "resolve_review_thread",
        "policy_rest_mismatch",
    );
}

#[test]
fn wrong_leg_order_or_optionality_refuses_the_action_by_name() {
    let mut document = document();
    let legs = action(&mut document, "close")["legs"]
        .as_array_mut()
        .unwrap();
    legs.swap(0, 1);
    refused(&checked(&document), "close", "policy_legs_mismatch");
    let legs = action(&mut document, "close")["legs"]
        .as_array_mut()
        .unwrap();
    legs.swap(0, 1);
    legs[0]["optional"] = json!(false);
    refused(&checked(&document), "close", "policy_legs_mismatch");
}

#[test]
fn missing_ownership_refuses_both_comment_edits_by_name() {
    let mut document = document();
    kind(&mut document, "update_issue_comment")["ownership"] = Value::Null;
    let result = checked(&document);
    refused(&result, "comment_edit", "policy_ownership_mismatch");
    refused(&result, "comment_edit_last", "policy_ownership_mismatch");
}

#[test]
fn an_optional_once_leg_still_refuses_the_action_by_name() {
    let mut document = document();
    let comment = kind(&mut document, "add_issue_comment");
    comment["approval"] = json!("once");
    comment["consent"] = json!({"fields":["body"]});
    let result = checked(&document);
    refused(&result, "comment", "policy_approval_unsupported");
    refused(&result, "close", "policy_approval_unsupported");
}

#[test]
fn a_once_read_is_unserved_and_cannot_satisfy_an_ownership_check() {
    let mut document = document();
    let issue = kind(&mut document, "github.issue.get");
    issue["approval"] = json!("once");
    issue["consent"] = json!({"fields":["number"]});
    let result = checked(&document);
    refused(&result, "github.issue.get", "policy_approval_unsupported");
    refused(&result, "issue_edit", "policy_ownership_mismatch");
}

#[test]
fn denied_kinds_and_unknown_actions_are_unserved_by_name() {
    let mut document = document();
    let comment = kind(&mut document, "add_issue_comment");
    comment["class"] = json!("denied");
    comment["requests"] = json!([]);
    comment["credential"] = Value::Null;
    action(&mut document, "comment")["action"] = json!("unknown_action");
    let result = checked(&document);
    refused(&result, "add_issue_comment", "policy_kind_denied");
    refused(&result, "unknown_action", "policy_action_unknown");
    refused(&result, "close", "policy_leg_unserved");
}

#[test]
fn an_unknown_member_of_a_rule_is_rejected_by_name() {
    let mut document = document();
    kind(&mut document, "add_issue_comment")["requests"][0]["rest"]["new_field"] = json!(true);
    let error = read_rules(&document).unwrap_err();
    assert!(error.contains("unknown field `new_field`"), "{error}");
}

#[test]
fn two_rules_of_one_name_are_rejected() {
    for (collection, key) in [("kinds", "kind"), ("actions", "action")] {
        let mut document = document();
        let rows = document[collection].as_array_mut().unwrap();
        let name = rows[0][key].clone();
        rows[1][key] = name;
        assert!(read_rules(&document).is_err(), "{collection}");
    }
}
