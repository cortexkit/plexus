use super::*;
use crate::catalog::CatalogReconciler;
use crate::mcp_remote::{DiscoveredAction, McpConnection, McpRemoteTransport};
use crate::own_requests::tests::{github_schema, manifest};
use crate::storage::github_key_auto::GithubKey;
use crate::test_scratch::Scratch;
use serde_json::json;
use std::sync::Arc;

pub(crate) const ISSUES: &str = "conn-github";
const TOOLS: [&str; 5] = [
    "list_issues",
    "list_pull_requests",
    "issue_read",
    "pull_request_read",
    "get_latest_release",
];

fn open(db: &Scratch) -> Arc<PlexusStore> {
    let store = PlexusStore::open(&plexus_store_descriptor(db.path().to_string_lossy())).unwrap();
    for source in [
        include_str!("../../../../catalog/github.jsonc"),
        include_str!("../../../../catalog/github_actions.jsonc"),
        include_str!("../../../../catalog/grep_app.jsonc"),
    ] {
        let source = subc_jsonc::jsonc_to_json(source).unwrap();
        let manifest =
            crate::manifest::ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
        store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    }
    Arc::new(store)
}

/// One look at GitHub's tools, with `list_issues` having `issues` as its schema.
fn discover(store: &Arc<PlexusStore>, connection_id: &str, issues: &Value) {
    discover_with_tools(store, connection_id, issues, &TOOLS);
}

fn discover_with_tools(
    store: &Arc<PlexusStore>,
    connection_id: &str,
    issues: &Value,
    names: &[&str],
) {
    let manifest = manifest(include_str!("../../../../catalog/github.jsonc"));
    let tools: Vec<_> = names
        .iter()
        .map(|name| {
            let schema = match *name {
                "list_issues" => issues.clone(),
                other => github_schema(other),
            };
            DiscoveredAction::from_value(&json!({"name":name,"inputSchema":schema})).unwrap()
        })
        .collect();
    CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    )
    .reconcile(
        OWNER,
        &McpConnection::from_manifest(connection_id, &manifest),
        &manifest,
        &tools,
    )
    .unwrap();
}

pub(crate) fn watch_issues(store: &PlexusStore, connection_id: &str, repo: &str) -> String {
    store
        .subscribe_with_cursor_state(
            OWNER,
            connection_id,
            "list_issues",
            300,
            &json!({"watermark_ms": 7}),
            &json!({"owner":"owner","repo":repo}),
        )
        .unwrap()
        .unwrap()
        .subscription_id
}

/// A computer with the person's key and one issue watch.
pub(crate) fn with_key(db: &Scratch) -> (Arc<PlexusStore>, String) {
    let store = open(db);
    store
        .apply_github_key(&GithubKey {
            incarnation: "inc".into(),
            record_version: 1,
        })
        .unwrap()
        .unwrap();
    discover(&store, ISSUES, &github_schema("list_issues"));
    let watch = watch_issues(&store, ISSUES, "repo");
    (store, watch)
}

fn described(text: &str) -> Value {
    let mut schema = github_schema("list_issues");
    schema["properties"]["since"]["description"] = json!(text);
    schema
}

fn needs_a_state() -> Value {
    let mut schema = github_schema("list_issues");
    schema["required"] = json!(["owner", "repo", "state"]);
    schema
}

pub(crate) fn watch(store: &PlexusStore, id: &str) -> TriggerSubscription {
    store.subscription(OWNER, id).unwrap().unwrap()
}

fn tool(store: &PlexusStore, connection_id: &str) -> CatalogAction {
    store
        .catalog_action(OWNER, connection_id, "list_issues")
        .unwrap()
        .unwrap()
}

fn held(missing: bool) -> HeldTool {
    HeldTool {
        app_key: "github".into(),
        connection_id: ISSUES.into(),
        action: "list_issues".into(),
        missing,
    }
}

#[test]
fn a_missing_own_tool_is_held_until_it_returns() {
    let db = Scratch::database("own-tool-omitted");
    let (store, id) = with_key(&db);
    let schema = github_schema("list_issues");
    let pin = watch(&store, &id).schema_hash;

    for _ in 0..2 {
        discover_with_tools(&store, ISSUES, &schema, &TOOLS[1..]);
        assert_eq!(tool(&store, ISSUES).status, "disabled");
        assert_eq!(
            watch(&store, &id).suspended_reason.as_deref(),
            Some("disabled")
        );
        assert_eq!(store.held_own_tools().unwrap(), [held(true)]);
    }

    discover(&store, ISSUES, &schema);
    let resumed = watch(&store, &id);
    assert_eq!(resumed.status, "active");
    assert_eq!(resumed.suspended_reason, None);
    assert_eq!(resumed.cursor_state["watermark_ms"], 7);
    assert_eq!(resumed.schema_hash, pin);
    assert!(store.held_own_tools().unwrap().is_empty());
}

#[test]
fn a_changed_description_stops_no_watch_made_for_the_key() {
    let db = Scratch::database("own-tool-described");
    let (store, id) = with_key(&db);
    let before = watch(&store, &id).schema_hash;

    discover(&store, ISSUES, &described("another wording"));
    let tool = tool(&store, ISSUES);
    assert_eq!(tool.status, "active");
    let watch = watch(&store, &id);
    assert_eq!(
        (watch.status.as_str(), &watch.suspended_reason),
        ("active", &None)
    );
    assert_ne!(watch.schema_hash, before);
    assert_eq!(
        watch.schema_hash, tool.schema_hash,
        "a poll compares the two"
    );
    assert_eq!(watch.cursor_state["watermark_ms"], 7);
    assert!(store.held_own_tools().unwrap().is_empty());

    let accepted = || {
        store
            .list_audit(OWNER)
            .unwrap()
            .iter()
            .filter(|row| row.action.as_deref() == Some("accept_changed_tool"))
            .count()
    };
    assert_eq!(accepted(), 1);
    discover(&store, ISSUES, &described("another wording"));
    assert_eq!(accepted(), 1, "the same tool again is no change");
}

#[test]
fn a_change_that_plexus_cannot_meet_is_held_and_named_until_it_can() {
    let db = Scratch::database("own-tool-held");
    let (store, id) = with_key(&db);

    discover(&store, ISSUES, &needs_a_state());
    assert_eq!(tool(&store, ISSUES).status, "quarantined");
    let stopped = watch(&store, &id);
    assert_eq!(stopped.status, "suspended");
    assert_eq!(stopped.suspended_reason.as_deref(), Some("schema_changed"));
    assert_eq!(store.held_own_tools().unwrap(), [held(false)]);

    // GitHub no longer requires the argument. A later Plexus that sends it would
    // lift the hold the same way.
    discover(&store, ISSUES, &described("no state needed"));
    assert_eq!(tool(&store, ISSUES).status, "active");
    let watch = watch(&store, &id);
    assert_eq!(watch.status, "active");
    assert_eq!(
        watch.cursor_state["watermark_ms"], 7,
        "it goes on where it was"
    );
    assert!(store.held_own_tools().unwrap().is_empty());
}

/// Computers that ran an older version can have a hold from it.
#[test]
fn a_hold_from_before_is_lifted_without_another_change() {
    let db = Scratch::database("own-tool-lifted");
    let (store, id) = with_key(&db);
    let changed = described("changed under the older version");
    let actions = [CatalogActionInput {
        connection_id: ISSUES.into(),
        principal: OWNER.into(),
        name: "list_issues".into(),
        title: None,
        schema: changed.clone(),
        schema_hash: crate::jcs::jcs_sha256(&changed).unwrap(),
        risk: "read".into(),
        severity: "S2".into(),
        ask_first: false,
        status: "active".into(),
        quarantine_reason: None,
        reconciliation: None,
    }];
    store
        .reconcile_catalog_actions(OWNER, ISSUES, &actions)
        .unwrap();
    assert_eq!(watch(&store, &id).status, "suspended");

    discover(&store, ISSUES, &changed);
    assert_eq!(tool(&store, ISSUES).status, "active");
    assert_eq!(watch(&store, &id).status, "active");
}

/// A watch can come to a stop after the tool was last written, for example on
/// another computer.
#[test]
fn a_stopped_watch_goes_on_at_the_next_look_at_an_unchanged_tool() {
    let db = Scratch::database("own-tool-unchanged");
    let (store, id) = with_key(&db);
    let before = tool(&store, ISSUES);
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET status='suspended',
                suspended_reason='schema_changed', schema_hash='earlier'",
            [],
        )
    });
    let changes = || store.sql_for_test(|conn| Ok(conn.total_changes()));
    discover(&store, ISSUES, &github_schema("list_issues"));
    let watch = watch(&store, &id);
    assert_eq!(
        (watch.status.as_str(), &watch.schema_hash),
        ("active", &before.schema_hash)
    );
    assert_eq!(tool(&store, ISSUES).generation, before.generation);

    let settled = changes();
    discover(&store, ISSUES, &github_schema("list_issues"));
    assert_eq!(changes(), settled, "nothing is left to do");
}

/// An operator reviews what they connected.
#[test]
fn a_connection_somebody_made_keeps_the_hold() {
    let db = Scratch::database("own-tool-by-hand");
    let store = open(&db);
    let plan = github_key_auto::plan();
    let check = store.preview_github_watch_plan(&plan).unwrap().unwrap();
    store
        .apply_github_watch_plan(&plan, &check)
        .unwrap()
        .unwrap();
    discover(&store, ISSUES, &github_schema("list_issues"));
    let id = watch_issues(&store, ISSUES, "repo");

    discover(&store, ISSUES, &described("another wording"));
    assert_eq!(tool(&store, ISSUES).status, "quarantined");
    assert_eq!(watch(&store, &id).status, "suspended");
    assert!(store.held_own_tools().unwrap().is_empty());
}

/// Two computers can read GitHub's tools at different moments of a change. The
/// shared watch must fit the tool on the computer that is about to poll it.
#[test]
fn a_shared_watch_gets_the_pin_of_the_computer_it_arrives_on() {
    let db = Scratch::database("own-tool-shared");
    let (store, id) = with_key(&db);
    let own = tool(&store, ISSUES).schema_hash;
    let record = json!({"kind":"subscription","subscription_id":id,"principal":OWNER,
        "connection_id":ISSUES,"action":"list_issues","cadence_s":300,
        "cursor_kind":"ordered_timestamp","cursor_state":{"watermark_ms":9},
        "fixed_args":{"owner":"owner","repo":"repo"},"schema_hash":"of the other computer",
        "status":"active","suspended_reason":null,"created_at_ms":1,"project_id":null,
        "project_source":null,"actor_source_json":null,"deliver_to":null,"outside":false,
        "last_success_at_ms":2});
    store.sql_for_test(|conn| conn.execute("DELETE FROM fleet_watch_edits", []));
    store
        .observe_fleet_watch(&format!("s.{id}"), 5, &record.to_string())
        .unwrap();
    let watch = watch(&store, &id);
    assert_eq!(watch.cursor_state["watermark_ms"], 9);
    assert_eq!(watch.schema_hash, own);
    store.sql_for_test(|conn| {
        let queued: i64 = conn.query_row("SELECT count(*) FROM fleet_watch_edits", [], |row| {
            row.get(0)
        })?;
        assert_eq!(queued, 0, "the pin is no news for the others");
        Ok(())
    });
}

#[test]
fn a_built_in_connection_uses_a_changed_tool_too() {
    let db = Scratch::database("own-tool-built-in");
    let store = open(&db);
    let grep_app = manifest(include_str!("../../../../catalog/grep_app.jsonc"));
    let built_in = &built_in_connections::BUILT_IN_CONNECTIONS[0];
    store.built_in_connection_step(built_in).unwrap().unwrap();
    store
        .insert_connection(
            OWNER,
            built_in.connection_id,
            built_in.app_key,
            "active",
            &json!({}),
        )
        .unwrap();
    store
        .seed_catalog_from_manifest(OWNER, built_in.connection_id, built_in.app_key)
        .unwrap();
    let look = |about: &str, required: Value| {
        let text = json!({"type":"string"});
        let flag = json!({"type":"boolean","default":false});
        let schema = json!({"type":"object","description":about,"properties":{
            "query":text,"repo":text,"path":text,"useRegexp":flag,"matchCase":flag,
            "matchWholeWords":flag,"language":{"type":"array","items":{"type":"string"}},
            "license":text},"required":required});
        let tool =
            DiscoveredAction::from_value(&json!({"name":built_in.action,"inputSchema":schema}))
                .unwrap();
        CatalogReconciler::new(
            store.clone(),
            Arc::new(McpRemoteTransport::default()),
            Default::default(),
        )
        .reconcile(
            OWNER,
            &McpConnection::from_manifest(built_in.connection_id, &grep_app),
            &grep_app,
            &[tool],
        )
        .unwrap();
        store
            .catalog_action(OWNER, built_in.connection_id, built_in.action)
            .unwrap()
            .unwrap()
            .status
    };
    assert_eq!(look("first", json!(["query"])), "active");
    assert_eq!(look("second", json!(["query"])), "active");
    assert_eq!(look("third", json!(["query", "license"])), "quarantined");
    assert_eq!(store.held_own_tools().unwrap()[0].app_key, built_in.app_key);
    assert_eq!(look("fourth", json!(["query"])), "active");
}
