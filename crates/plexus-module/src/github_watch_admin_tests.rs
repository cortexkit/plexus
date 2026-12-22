use super::web_search_provider_admin_tests::{
    count, install, request, snapshot, sql, Fixture, Outcome,
};
use super::*;
use plexus_core::credentials::{CkcredRouteError, CkcredRoutePeer, StubCredentialSource};
use plexus_core::manifest::Risk;

const EXPORT: &str = manifest::ADMIN_GITHUB_WATCH_EXPORT_OP;
const PROVISION: &str = manifest::ADMIN_GITHUB_WATCH_PROVISION_OP;
const WATCH: &str = "fixture-issue-watch";
const ACTOR: &str = "fixture-actor-source";
const PROBE: &str = "conn-github-actions";
const KEY: &str = "apikey:github";

pub(super) struct MetadataVault(pub(super) bool);

impl CkcredRoutePeer for MetadataVault {
    fn call(&self, operation: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(operation, "credential.list_scoped");
        assert_eq!(params, json!({}));
        let operations = if self.0 {
            json!(["read"])
        } else {
            json!(["list"])
        };
        Ok(json!({"result":{"credentials":[{"id":KEY,"state":"active","operations":operations}]}}))
    }
}

fn fixture(label: &str, actions_manifest: bool, key_readable: bool) -> Fixture {
    let path = DiagnosticStorePath::new(label);
    let store = Arc::new(crate::test_support::open_file_store(&path));
    install(&store, "github");
    if actions_manifest {
        install(&store, "github_actions");
    }
    let mut runtime = runtime_for_test(store.clone());
    runtime.vault_peer = Some(Arc::new(MetadataVault(key_readable)));
    let state = Arc::new(ModuleState {
        runtime,
        health: Arc::new(health::HealthState::new()),
    });
    Fixture { path, store, state }
}

fn mirror(store: &PlexusStore, expires: i64) {
    store.observe_fleet_watch("s.issue", 1, &json!({
        "kind":"subscription","subscription_id":"issue","principal":"direct","status":"active",
        "connection_id":WATCH,"action":"list_issues","cadence_s":900,"cursor_kind":"ordered_timestamp",
        "fixed_args":{"owner":"outside","repo":"repo"},"schema_hash":"test","cursor_state":{},
        "created_at_ms":1,"outside":true,
        "actor_source_json":json!({"connection_id":ACTOR,"action":"list_workflow_runs"}).to_string(),
    }).to_string()).unwrap();
    store.observe_fleet_watch("a.issue.666C6F77.7", 2, &json!({
        "kind":"attachment","subscription_id":"issue","agent_id":"flow-agent","flow_id":"flow",
        "repository":"outside/repo","item_kind":"issue","number":7,"expires_at_ms":expires,
        "created_at_ms":1,"last_public_check_at_ms":1,"last_public_attempt_at_ms":1,"repo_id":1234,
    }).to_string()).unwrap();
}

fn connect(store: &PlexusStore, id: &str, app: &str, selectors: &[&str], filters: Value) {
    store
        .insert_connection("direct", id, app, "pending", &filters)
        .unwrap();
    let ticket = store
        .create_binding_ticket_bounded(
            "direct",
            id,
            "credential_reference",
            KEY.as_bytes(),
            &plexus_core::storage::Ceiling {
                risk: Risk::Read,
                action_selectors: selectors.iter().map(|value| (*value).into()).collect(),
            },
        )
        .unwrap();
    assert!(store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .is_some());
}

fn grant(
    id: &str,
    connection: &str,
    grantee: &str,
    kind: &str,
    selectors: &[&str],
    expiry: Option<i64>,
) -> plexus_core::GrantInput {
    plexus_core::GrantInput {
        grant_id: id.into(),
        principal: "direct".into(),
        connection_id: connection.into(),
        grantee_principal: grantee.into(),
        authority_kind: kind.into(),
        risk_ceiling: "read".into(),
        action_selectors: selectors
            .iter()
            .map(|selector| (*selector).into())
            .collect(),
        expires_at: expiry,
    }
}

async fn call(fixture: &Fixture, method: &str, params: Value) -> Outcome {
    request(
        &fixture.state,
        &fixture.path,
        json!({"method":method,"params":params}),
        Ok(()),
    )
    .await
}

pub(super) fn plan() -> Value {
    json!({"version":1,"connections":[
        {"connection_id":PROBE,"app_key":"github_actions","credential_id":KEY,"ceiling_risk":"read",
         "ceiling_selectors":["get_repository"],"resource_filters":{},"grants":[
             {"grantee":"direct","authority_kind":"poll","risk_ceiling":"read","action_selectors":["get_repository"],"expires_at_ms":null}]},
        {"connection_id":WATCH,"app_key":"github","credential_id":KEY,"ceiling_risk":"read",
         "ceiling_selectors":["list_issues"],"resource_filters":{},"grants":[
             {"grantee":"direct","authority_kind":"poll","risk_ceiling":"read","action_selectors":["list_issues"],"expires_at_ms":null}]}
    ]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exported_plan_provisions_a_running_candidate_and_reruns_without_writes() {
    let expires = plexus_core::now_ms() + 60 * 60 * 1000;
    let source = fixture("github-watch-source", true, true);
    connect(
        &source.store,
        WATCH,
        "github",
        &["list_issues", "issue_read"],
        json!({}),
    );
    let filters = json!({"required":[],"write_enabling":[],"values":{"owner":"outside"}});
    connect(
        &source.store,
        ACTOR,
        "github_actions",
        &["*"],
        filters.clone(),
    );
    connect(
        &source.store,
        PROBE,
        "github_actions",
        &["get_repository"],
        json!({}),
    );
    connect(
        &source.store,
        "unwatched",
        "github",
        &["list_issues"],
        json!({}),
    );
    for grant in [
        grant(
            "issue-poll",
            WATCH,
            "direct",
            "poll",
            &["list_issues"],
            None,
        ),
        grant(
            "issue-invoke",
            WATCH,
            "direct",
            "invoke",
            &["issue_read"],
            None,
        ),
        grant(
            "outside-poll",
            WATCH,
            "reserved:basal",
            "poll",
            &["list_issues"],
            Some(expires),
        ),
        grant(
            "other-basal",
            WATCH,
            "reserved:basal",
            "poll",
            &["issue_read"],
            None,
        ),
        grant(
            "other-module",
            WATCH,
            "reserved:other",
            "poll",
            &["list_issues"],
            None,
        ),
        grant("expired", WATCH, "direct", "poll", &["issue_read"], Some(1)),
        grant(
            "probe-poll",
            PROBE,
            "direct",
            "poll",
            &["get_repository"],
            None,
        ),
        grant(
            "actor-poll",
            ACTOR,
            "direct",
            "poll",
            &["list_workflow_runs"],
            None,
        ),
        grant("actor-invoke", ACTOR, "direct", "invoke", &["*"], None),
    ] {
        source.store.insert_grant(&grant).unwrap();
    }
    source
        .store
        .insert_agent_grant_for_test(
            &grant("agent-poll", WATCH, "direct", "poll", &["issue_read"], None),
            "fixture-agent",
        )
        .unwrap();
    mirror(&source.store, expires);

    let export = call(&source, EXPORT, json!({})).await;
    assert!(export.prompts.is_empty());
    let plan = export.reply["result"].clone();
    assert_eq!(plan["version"], 1, "{}", export.reply);
    let connections = plan["connections"].as_array().unwrap();
    assert_eq!(
        connections
            .iter()
            .map(|c| c["connection_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [PROBE, ACTOR, WATCH]
    );
    assert_eq!(connections[1]["resource_filters"], filters);
    assert_eq!(connections[1]["ceiling_selectors"], json!(["*"]));
    assert_eq!(
        connections[1]["grants"][0]["action_selectors"],
        json!(["*"])
    );
    assert_eq!(
        connections[2]["grants"],
        json!([
            {"grantee":"direct","authority_kind":"invoke","risk_ceiling":"read","action_selectors":["issue_read"],"expires_at_ms":null},
            {"grantee":"direct","authority_kind":"poll","risk_ceiling":"read","action_selectors":["list_issues"],"expires_at_ms":null},
            {"grantee":"reserved:basal","authority_kind":"poll","risk_ceiling":"read","action_selectors":["list_issues"],"expires_at_ms":expires}
        ])
    );

    let mut target = fixture("github-watch-target", true, true);
    mirror(&target.store, expires);
    let scratch = plexus_core::test_scratch::Scratch::directory("watch-provision-no-peer");
    let absent_daemon = scratch.join("not-running.json");
    let watcher = Arc::new(crate::connector_home::ConnectorHome::github_watch(
        &absent_daemon,
    ));
    Arc::get_mut(&mut target.state)
        .unwrap()
        .runtime
        .watch_github = watcher.clone();
    let (_ready, ready) = tokio::sync::watch::channel(true);
    let (stop, stop_rx) = mpsc::channel(1);
    let store = target.store.clone();
    let task = tokio::spawn(async move {
        crate::connector_home::client::run_github_watch(
            watcher,
            store,
            &absent_daemon,
            stop_rx,
            Arc::new(StubCredentialSource::with_default_success(
                b"unused-fixture-secret".to_vec(),
            )),
            ready,
        )
        .await;
    });
    let health =
        || serde_json::to_value(crate::background::connector_home_health(&target.state)).unwrap();
    let wait = |expected: bool| async move {
        // The store's change must wake the ineligible candidate before its 30-second recheck.
        let bound = if expected {
            std::time::Duration::from_secs(20)
        } else {
            crate::bounded::HANG_GUARD
        };
        tokio::time::timeout(bound, async {
            loop {
                let metrics = &health()["metrics"]["watchGithub"];
                if metrics["candidate"] == expected
                    && (expected || metrics["candidateReason"] == "github_connection_unavailable")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the live candidate check should observe the store change");
    };
    wait(false).await;
    let before = snapshot(&target.path, true);
    let preview = call(&target, PROVISION, json!({"plan":plan})).await;
    assert!(preview.prompts.is_empty());
    assert_eq!(
        preview.reply["result"]["connections"][1]["status"],
        "create"
    );
    assert_eq!(
        preview.reply["result"]["connections"][1]["connection"]["ceiling_selectors"],
        json!(["*"])
    );
    assert_eq!(
        preview.reply["result"]["connections"][2]["connection"]["grants"][2]["grantee"],
        "reserved:basal"
    );
    assert_eq!(snapshot(&target.path, true), before);

    let applied = call(&target, PROVISION, json!({"plan":plan,"dry_run":false})).await;
    assert_eq!(
        applied.reply["result"]["dry_run"], false,
        "{}",
        applied.reply
    );
    assert!(applied.reply.get("warning").is_none(), "{}", applied.reply);
    assert_eq!(applied.prompts.len(), 1);
    assert!(applied.prompts[0].contains("literal *"));
    wait(true).await;
    drop(stop);
    task.await.unwrap();
    assert!(count(&target.path, "SELECT COUNT(*) FROM catalog_actions WHERE name='list_issues' AND connection_id='fixture-issue-watch'") > 0);
    assert_eq!(
        count(
            &target.path,
            "SELECT COUNT(*) FROM audit_journal WHERE action='github_watch_provision'"
        ),
        3
    );
    assert_eq!(
        count(
            &target.path,
            "SELECT COUNT(*) FROM audit_journal WHERE action='grant'"
        ),
        6
    );
    assert_eq!(call(&target, EXPORT, json!({})).await.reply["result"], plan);

    let after_apply = snapshot(&target.path, true);
    let rerun = call(&target, PROVISION, json!({"plan":plan,"dry_run":false})).await;
    assert!(rerun.prompts.is_empty());
    assert!(rerun.reply["result"]["connections"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["status"] == "already_identical"));
    assert_eq!(snapshot(&target.path, true), after_apply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicts_never_plan_to_narrow_or_widen_and_refuse_the_whole_apply() {
    let target = fixture("github-watch-conflict", true, true);
    connect(
        &target.store,
        WATCH,
        "github",
        &["list_issues", "issue_read"],
        json!({}),
    );
    let before = snapshot(&target.path, true);
    let mut wider = plan();
    wider["connections"][1]["ceiling_selectors"] = json!(["*"]);
    for (plan, dry_run) in [(plan(), true), (plan(), false), (wider, false)] {
        let reply = call(&target, PROVISION, json!({"plan":plan, "dry_run":dry_run})).await;
        assert!(reply.prompts.is_empty());
        let error = &reply.reply["error"];
        assert_eq!(error["code"], "github_watch_conflict", "{}", reply.reply);
        assert!(error["message"].as_str().unwrap().contains(WATCH));
        assert_eq!(error["connections"][0]["status"], "create");
        assert_eq!(error["connections"][1]["status"], "conflicting");
        assert_eq!(
            error["connections"][1]["difference"],
            "ceiling_selectors differ"
        );
        assert_eq!(snapshot(&target.path, true), before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_manifest_or_vault_read_refuses_before_confirmation() {
    let mut bad_selectors = plan();
    bad_selectors["connections"][1]["ceiling_selectors"] = json!(["list_*"]);
    let mut missing_key = plan();
    missing_key["connections"][1]["credential_id"] = json!("apikey:github:missing");
    for (fixture, plan, refusal) in [
        (
            fixture("github-watch-missing-manifest", false, true),
            plan(),
            "github_watch_manifest_missing",
        ),
        (
            fixture("github-watch-missing-read", true, false),
            plan(),
            "github_watch_credential_missing",
        ),
        (
            fixture("github-watch-missing-key", true, true),
            missing_key,
            "github_watch_credential_missing",
        ),
        (
            fixture("github-watch-selector", true, true),
            bad_selectors,
            "github_watch_invalid_plan",
        ),
    ] {
        let before = snapshot(&fixture.path, true);
        let reply = call(&fixture, PROVISION, json!({"plan":plan,"dry_run":false})).await;
        assert!(reply.prompts.is_empty());
        assert_eq!(reply.reply["error"]["code"], refusal, "{}", reply.reply);
        assert_eq!(snapshot(&fixture.path, true), before);
    }
}

#[tokio::test]
async fn empty_mirror_never_falls_back_to_builtin_connection_ids() {
    let fixture = fixture("github-watch-empty", true, false);
    connect(
        &fixture.store,
        "conn-github",
        "github",
        &["list_issues"],
        json!({}),
    );
    let before = snapshot(&fixture.path, true);
    let reply = call(&fixture, EXPORT, json!({})).await;
    assert!(reply.prompts.is_empty());
    assert_eq!(reply.reply["result"], json!({"version":1,"connections":[]}));
    let reply = call(
        &fixture,
        PROVISION,
        json!({"plan":reply.reply["result"],"dry_run":false}),
    )
    .await;
    assert!(reply.prompts.is_empty());
    assert_eq!(reply.reply["result"]["connections"], json!([]));
    assert_eq!(snapshot(&fixture.path, true), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_second_connection_rolls_back_connections_catalog_grants_and_audit() {
    let target = fixture("github-watch-rollback", true, true);
    sql(&target.path, "CREATE TRIGGER reject_watch_grant BEFORE INSERT ON grants
        WHEN NEW.connection_id='fixture-issue-watch' BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END");
    let before = snapshot(&target.path, true);
    let reply = call(&target, PROVISION, json!({"plan":plan(),"dry_run":false})).await;
    assert_eq!(reply.prompts.len(), 1);
    assert!(reply.reply.get("error").is_some(), "{}", reply.reply);
    assert_eq!(snapshot(&target.path, true), before);
}
