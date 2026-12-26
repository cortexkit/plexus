use super::*;
use crate::manifest::AppManifest;
use crate::storage::built_in_connections::BUILT_IN_CONNECTIONS;
use crate::storage::github_key_auto;

pub(crate) fn manifest(source: &str) -> AppManifest {
    let source = subc_jsonc::jsonc_to_json(source).unwrap();
    crate::manifest::ingest_value(serde_json::from_str(&source).unwrap())
        .unwrap()
        .manifest
}

fn github() -> AppManifest {
    manifest(include_str!("../../../catalog/github.jsonc"))
}

/// The input schema of a GitHub tool as its server lists it.
pub(crate) fn github_schema(tool: &str) -> Value {
    let text = |about: &str| json!({"type":"string","description":about});
    let number = |about: &str| json!({"type":"number","description":about});
    let page = json!({"type":"number","description":"Page number","minimum":1});
    let per_page = json!({"type":"number","description":"Results per page (min 1, max 100)",
        "minimum":1,"maximum":100});
    let properties = match tool {
        "list_issues" => json!({
            "owner":text("Repository owner"),"repo":text("Repository name"),
            "after":text("Cursor for pagination"),"perPage":per_page,
            "since":text("Filter by date (ISO 8601 timestamp)"),
            "labels":{"type":"array","items":{"type":"string"}},
            "orderBy":{"type":"string","enum":["CREATED_AT","UPDATED_AT","COMMENTS"]},
            "direction":{"type":"string","enum":["ASC","DESC"]},
            "state":{"type":"string","enum":["OPEN","CLOSED"]}}),
        "list_pull_requests" => json!({
            "owner":text("Repository owner"),"repo":text("Repository name"),
            "page":page,"perPage":per_page,"base":text("Filter by base branch"),
            "sort":{"type":"string","enum":["created","updated","popularity","long-running"]},
            "direction":{"type":"string","enum":["asc","desc"]},
            "state":{"type":"string","enum":["open","closed","all"]}}),
        "issue_read" => json!({
            "owner":text("Repository owner"),"repo":text("Repository name"),
            "issue_number":number("The number of the issue"),"page":page,"perPage":per_page,
            "method":{"type":"string","enum":["get","get_comments","get_sub_issues","get_labels"]}}),
        "pull_request_read" => json!({
            "owner":text("Repository owner"),"repo":text("Repository name"),
            "pullNumber":number("Pull request number"),"page":page,"perPage":per_page,
            "method":{"type":"string","enum":["get","get_diff","get_comments","get_review_comments"]}}),
        "get_latest_release" => {
            json!({"owner":text("Repository owner"),"repo":text("Repository name")})
        }
        other => panic!("no schema for {other}"),
    };
    let required = match tool {
        "issue_read" => json!(["method", "owner", "repo", "issue_number"]),
        "pull_request_read" => json!(["method", "owner", "repo", "pullNumber"]),
        _ => json!(["owner", "repo"]),
    };
    json!({"type":"object","properties":properties,"required":required})
}

fn taken(tool: &str, schema: &Value) -> bool {
    let manifest = github();
    let action = manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == tool)
        .unwrap();
    still_taken("github", action, schema)
}

/// Every tool that Plexus uses on a connection it makes by itself has examples
/// here. Without them such a tool would be held after any change.
#[test]
fn every_tool_plexus_uses_by_itself_has_its_requests_here() {
    let github = github();
    let plan = github_key_auto::plan();
    for connection in &plan.connections {
        if connection.app_key != "github" {
            continue;
        }
        for name in connection
            .grants
            .iter()
            .flat_map(|grant| &grant.action_selectors)
        {
            let action = github
                .actions_baseline
                .iter()
                .find(|action| action.name == *name)
                .unwrap();
            assert!(sends("github", action), "{name}");
            assert!(taken(name, &github_schema(name)), "{name}");
        }
    }
    let grep_app = manifest(include_str!("../../../catalog/grep_app.jsonc"));
    for built_in in BUILT_IN_CONNECTIONS {
        assert_eq!(built_in.app_key, grep_app.key);
        let action = grep_app
            .actions_baseline
            .iter()
            .find(|action| action.name == built_in.action)
            .unwrap();
        assert!(sends(built_in.app_key, action));
    }
    for provider in crate::web_search::providers::PROVIDER_NAMES {
        if provider.app_key != "zai" {
            assert!(provider.app_key.ends_with("_rest"), "{}", provider.name);
        }
    }
    let zai = manifest(include_str!("../../../catalog/zai.jsonc"));
    assert!(sends("zai", &zai.actions_baseline[0]));
}

#[test]
fn a_change_that_asks_for_nothing_new_is_taken() {
    let mut described = github_schema("list_issues");
    described["properties"]["since"]["description"] = json!("Only issues updated since then");
    assert!(taken("list_issues", &described));

    let mut widened = github_schema("list_issues");
    widened["properties"]["fields"] = json!({"type":"array","items":{"type":"string"}});
    widened["properties"]["orderBy"]["enum"] = json!(["UPDATED_AT"]);
    widened["properties"]["owner"] = json!({"anyOf":[{"type":"string"},{"type":"null"}]});
    widened["additionalProperties"] = json!(false);
    assert!(taken("list_issues", &widened));

    // Every request for pull requests names its page, the first one too.
    let mut paged = github_schema("list_pull_requests");
    paged["required"] = json!(["owner", "repo", "page"]);
    paged["properties"]["page"]["maximum"] = json!(10);
    assert!(taken("list_pull_requests", &paged));

    // An argument that Plexus never sends may go.
    let mut narrowed = github_schema("list_issues");
    narrowed["properties"]
        .as_object_mut()
        .unwrap()
        .remove("labels");
    assert!(taken("list_issues", &narrowed));
}

#[test]
fn a_change_that_a_request_would_miss_is_not() {
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 10] = [
        ("an argument is gone", |schema| {
            schema["properties"]
                .as_object_mut()
                .unwrap()
                .remove("since");
        }),
        ("the argument for a further page is gone", |schema| {
            schema["properties"]
                .as_object_mut()
                .unwrap()
                .remove("after");
        }),
        ("another argument is required", |schema| {
            schema["required"] = json!(["owner", "repo", "state"]);
        }),
        // The first request of a watch has no date yet.
        ("one that is sent only later is required", |schema| {
            schema["required"] = json!(["owner", "repo", "after"]);
        }),
        ("another type", |schema| {
            schema["properties"]["perPage"] = json!({"type":"string"});
        }),
        ("the order is no choice any more", |schema| {
            schema["properties"]["orderBy"]["enum"] = json!(["CREATED_AT"]);
        }),
        ("smaller pages", |schema| {
            schema["properties"]["perPage"]["maximum"] = json!(20);
        }),
        ("shorter names", |schema| {
            schema["properties"]["repo"]["maxLength"] = json!(50);
        }),
        ("a rule nobody here knows", |schema| {
            schema["properties"]["owner"]["pattern"] = json!("^[a-z]+$");
        }),
        ("a rule across arguments", |schema| {
            schema["oneOf"] = json!([{"required":["since"]},{"required":["labels"]}]);
        }),
    ];
    for (change, apply) in changes {
        let mut schema = github_schema("list_issues");
        apply(&mut schema);
        assert!(!taken("list_issues", &schema), "{change}");
    }

    let pages: [(&str, Change); 3] = [
        ("the argument for the page is gone", |schema| {
            schema["properties"].as_object_mut().unwrap().remove("page");
        }),
        // A busy repository is read up to its tenth page.
        ("fewer pages", |schema| {
            schema["properties"]["page"]["maximum"] = json!(9);
        }),
        // A watch that has seen nothing yet reads all of them at once.
        ("smaller pages than the first poll reads", |schema| {
            schema["properties"]["perPage"]["maximum"] = json!(50);
        }),
    ];
    for (change, apply) in pages {
        let mut schema = github_schema("list_pull_requests");
        apply(&mut schema);
        assert!(!taken("list_pull_requests", &schema), "{change}");
    }

    let mut comments = github_schema("issue_read");
    comments["properties"]["method"]["enum"] = json!(["get", "get_labels"]);
    assert!(!taken("issue_read", &comments));
}

#[test]
fn only_reviewed_reads_that_plexus_uses_count() {
    let manifest = github();
    let mut action = manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == "list_issues")
        .unwrap()
        .clone();
    let schema = github_schema("list_issues");
    assert!(still_taken("github", &action, &schema));
    assert!(!still_taken("another", &action, &schema));
    action.risk = Risk::Write;
    assert!(!still_taken("github", &action, &schema));
    let unused = manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == "search_code")
        .unwrap();
    assert!(!sends("github", unused));
}

#[test]
fn both_spellings_of_the_zai_query_are_known() {
    let zai = manifest(include_str!("../../../catalog/zai.jsonc"));
    let action = &zai.actions_baseline[0];
    for name in ["query", "search_query"] {
        let schema =
            json!({"type":"object","properties":{name:{"type":"string"}},"required":[name]});
        assert!(still_taken("zai", action, &schema), "{name}");
    }
    let other =
        json!({"type":"object","properties":{"text":{"type":"string"}},"required":["text"]});
    assert!(!still_taken("zai", action, &other));
}
