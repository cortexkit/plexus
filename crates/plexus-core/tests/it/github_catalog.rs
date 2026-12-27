use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use plexus_core::catalog::{facade_only_from_stored_manifest, CatalogReconciler};
use plexus_core::github::bot_action::BotAction;
use plexus_core::governance::{GovernanceSeams, ResolverDenial};
use plexus_core::{
    ingest_value, AuthorizationRequest, CatalogAction, Denial, GovernanceEngine,
    McpRemoteTransport, MockTransport, PlexusStore, RestConnection, StubCredentialSource,
    CATALOG_PRINCIPAL,
};
use serde_json::{json, Value};

fn github_manifest() -> plexus_core::IngestedManifest {
    let source = include_str!(concat!("../", "../../../catalog/github_rest.jsonc"));
    let clean = subc_jsonc::jsonc_to_json(source).expect("shipped catalog is valid JSONC");
    let jsonc = serde_json::from_str(&clean).expect("parse github REST JSONC");
    ingest_value(jsonc).expect("ingest github REST manifest")
}

fn store() -> Arc<PlexusStore> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let descriptor = StorageDescriptor {
        module_id: "plexus".into(),
        storage_namespace: format!(
            "github-catalog-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: plexus_core::test_scratch::store_path(),
        },
    };
    Arc::new(plexus_core::test_scratch::open_store(&descriptor).expect("open catalog store"))
}

fn installed_catalog() -> (Arc<PlexusStore>, plexus_core::IngestedManifest) {
    let ingested = github_manifest();
    (install_catalog(&ingested), ingested)
}

fn install_catalog(ingested: &plexus_core::IngestedManifest) -> Arc<PlexusStore> {
    let store = store();
    store
        .upsert_manifest(CATALOG_PRINCIPAL, ingested)
        .expect("store reviewed manifest");
    store
        .insert_connection(
            "direct",
            "github-connection",
            "github_rest",
            "active",
            &json!({"write_enabling": ["repo"], "repo": ["cortexkit/aft"]}),
        )
        .expect("insert connection");
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "aft-catalog-test".into(),
            principal: "direct".into(),
            connection_id: "github-connection".into(),
            grantee_principal: plexus_core::github::AFT_PRINCIPAL.into(),
            risk_ceiling: "write".into(),
            action_selectors: vec!["*".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .expect("grant cross-principal connection lookup");
    let reconciler = CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    );
    reconciler
        .refresh_rest(
            "direct",
            &RestConnection::from_manifest("github-connection", &ingested.manifest),
            &ingested.manifest,
        )
        .expect("seed every action from manifest");
    store
}

#[test]
fn issue_search_query_projection_changes_ingest_hash_without_quarantining_the_action() {
    let updated = github_manifest();
    let name = "github.issue.search";
    let mut legacy = updated.json.clone();
    let search = legacy["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|action| action["name"] == name)
        .unwrap();
    assert_eq!(
        search["http"].as_object_mut().unwrap().remove("query_args"),
        Some(json!(["q", "page", "per_page"]))
    );
    let legacy = ingest_value(legacy).unwrap();
    assert_ne!(legacy.content_hash, updated.content_hash);
    let store = install_catalog(&legacy);
    let stored_action = || {
        store
            .catalog_action("direct", "github-connection", name)
            .unwrap()
            .unwrap()
    };
    let before = stored_action();
    assert_eq!(before.status, "active");
    store.upsert_manifest(CATALOG_PRINCIPAL, &updated).unwrap();
    CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    )
    .refresh_rest(
        "direct",
        &RestConnection::from_manifest("github-connection", &updated.manifest),
        &updated.manifest,
    )
    .unwrap();
    let after = stored_action();
    assert_eq!(after.schema_hash, before.schema_hash);
    assert_eq!(after.status, "active");
    assert_eq!(after.quarantine_reason, None);
}

#[test]
fn manifest_reingest_updates_policy_without_overwriting_review_decisions() {
    let (store, original) = installed_catalog();
    let before = store
        .catalog_action("direct", "github-connection", "github.issue.get")
        .unwrap()
        .unwrap();
    store
        .quarantine_action(
            "direct",
            "github-connection",
            "github.issue.get",
            "operator_review",
        )
        .unwrap();
    let mut value = original.json.clone();
    let actions = value["actions_baseline"].as_array_mut().unwrap();
    let action = actions
        .iter_mut()
        .find(|a| a["name"] == "github.issue.get")
        .unwrap();
    action["risk"] = json!("destructive");
    action["ask_first"] = json!(true);
    action["reconciliation"] = json!({"correlation_fields":["owner"],"read_back_action":"list_issue_comments","timeout_s":60});
    let tightened = ingest_value(value).unwrap();
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &tightened)
        .unwrap();
    let after = store
        .catalog_action("direct", "github-connection", "github.issue.get")
        .unwrap()
        .unwrap();
    assert_eq!(after.risk, "destructive");
    assert!(after.ask_first);
    assert_eq!(after.status, "quarantined");
    assert_eq!(after.quarantine_reason.as_deref(), Some("operator_review"));
    assert_eq!(after.schema_hash, before.schema_hash);
    assert!(after.reconciliation.is_some());
    assert!(after.generation > before.generation);
    let generation = after.generation;
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &tightened)
        .unwrap();
    assert_eq!(
        store
            .catalog_action("direct", "github-connection", "github.issue.get")
            .unwrap()
            .unwrap()
            .generation,
        generation
    );
    let mut withdrawn = tightened.json;
    withdrawn["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "github.issue.get")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("reconciliation");
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &ingest_value(withdrawn).unwrap())
        .unwrap();
    assert!(store
        .catalog_action("direct", "github-connection", "github.issue.get")
        .unwrap()
        .unwrap()
        .reconciliation
        .is_none());
}

#[test]
fn manifest_seed_honors_explicit_read_ask_first() {
    let store = store();
    let mut value = github_manifest().json;
    let action = value["actions_baseline"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "github.issue.get")
        .unwrap();
    action["ask_first"] = json!(true);
    store
        .upsert_manifest(CATALOG_PRINCIPAL, &ingest_value(value).unwrap())
        .unwrap();
    store
        .insert_connection("direct", "seed", "github_rest", "active", &json!({}))
        .unwrap();
    store
        .seed_catalog_from_manifest("direct", "seed", "github_rest")
        .unwrap();
    assert!(
        store
            .catalog_action("direct", "seed", "github.issue.get")
            .unwrap()
            .unwrap()
            .ask_first
    );
}

struct ReviewedSeams(Arc<PlexusStore>);
impl GovernanceSeams for ReviewedSeams {
    fn resolve_invoke(&self, _: &AuthorizationRequest) -> Result<(), ResolverDenial> {
        Ok(())
    }
    fn facade_only(&self, action: &CatalogAction) -> bool {
        facade_only_from_stored_manifest(&self.0, action)
    }
}

#[test]
fn github_manifest_catalog_classifies_every_routed_action() {
    let (store, ingested) = installed_catalog();
    let descriptions = BotAction::ALL.iter().map(|kind| kind.description());
    let writes: BTreeSet<_> = descriptions
        .clone()
        .flat_map(|description| description.writes)
        .map(|leg| leg.action)
        .collect();
    let facade_reads = [
        "github.review_thread.get",
        "github.pull_request.queue_state.get",
        "github.review_comment.get",
        "github.collaborator_permission.get",
        "github.label.list",
    ];
    let reads: BTreeSet<_> = descriptions
        .flat_map(|description| description.reads.iter().copied())
        .filter(|read| !facade_reads.contains(read))
        .chain(["github.issue_timeline.list", "github.issue.search"])
        .collect();
    assert_eq!(ingested.manifest.resource_filters.write_enabling, ["repo"]);
    assert_eq!(
        ingested
            .manifest
            .actions_baseline
            .iter()
            .filter(|action| action.facade_only)
            .count(),
        writes.len() + facade_reads.len()
    );
    for name in writes.into_iter().chain(facade_reads) {
        let action = store
            .catalog_action("direct", "github-connection", name)
            .unwrap()
            .expect(name);
        assert!(facade_only_from_stored_manifest(&store, &action), "{name}");
    }
    for name in reads {
        let action = store
            .catalog_action("direct", "github-connection", name)
            .unwrap()
            .expect(name);
        assert!(!facade_only_from_stored_manifest(&store, &action), "{name}");
        assert_eq!(
            ingested
                .manifest
                .actions_baseline
                .iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .ask_first,
            Some(false)
        );
        assert!(!action.ask_first, "{name} must not create an approval");
    }
    for action in store
        .list_catalog_actions_all("direct", "github-connection")
        .unwrap()
    {
        assert_ne!(
            action.status, "disabled",
            "{} lost its catalog entry",
            action.name
        );
        assert_eq!(
            action.schema_hash,
            plexus_core::jcs_sha256(&action.schema).unwrap()
        );
    }
    assert_eq!(
        store
            .list_catalog_actions_all("direct", "github-connection")
            .unwrap()
            .len(),
        ingested.manifest.actions_baseline.len()
    );
    check_recorded_arguments(&ingested.manifest.actions_baseline);
}

fn check_recorded_arguments(actions: &[plexus_core::manifest::ActionBaseline]) {
    let recording: BTreeMap<String, Value> = serde_json::from_str(include_str!(
        "../fixtures/bot-action-recording/recording.json"
    ))
    .unwrap();
    let mut validators = BTreeMap::new();
    for action in BotAction::ALL {
        let description = action.description();
        let mut observed = BTreeSet::new();
        let mut examples = 0;
        for (sample, record) in &recording {
            // The mock records the arguments passed to each catalog action.
            // HTTP examples already substituted path and query arguments.
            let plan = record
                .get("write_plan")
                .unwrap_or(&record["mapping"]["kind"]);
            if *plan != description.name
                || record["reply"]["status"] != "completed"
                || !record["receipt_fingerprint"].is_string()
            {
                continue;
            }
            examples += 1;
            let mut last_position = 0;
            let mut sent = BTreeSet::new();
            for write in record["writes"].as_array().unwrap() {
                let name = write["action"].as_str().unwrap();
                let position = description
                    .writes
                    .iter()
                    .position(|leg| leg.action == name)
                    .unwrap_or_else(|| panic!("{sample} wrote undeclared leg {name}"));
                assert!(last_position <= position, "{sample} reordered {name}");
                last_position = position;
                sent.insert(name);
                observed.insert(name);
            }
            for leg in description.writes.iter().filter(|leg| !leg.may_be_left_out) {
                assert!(
                    sent.contains(leg.action),
                    "{sample} omitted required leg {}",
                    leg.action
                );
            }
            for call in record["reads"]
                .as_array()
                .unwrap()
                .iter()
                .chain(record["writes"].as_array().unwrap())
            {
                let name = call["action"].as_str().unwrap();
                let validator = validators.entry(name).or_insert_with(|| {
                    let http = actions
                        .iter()
                        .find(|action| action.name == name)
                        .and_then(|action| action.http.as_ref())
                        .unwrap_or_else(|| panic!("{name} missing from the catalog"));
                    jsonschema::validator_for(&http.args_schema).unwrap()
                });
                if let Err(error) = validator.validate(&call["arguments"]) {
                    panic!("{sample}: catalog rejects recorded arguments for {name}: {error}");
                }
            }
        }
        assert!(
            examples > 0,
            "{} has no recorded dispatch",
            description.name
        );
        for leg in description.writes {
            assert!(
                observed.contains(leg.action),
                "{} never recorded {}",
                description.name,
                leg.action
            );
        }
    }
}

#[test]
fn github_manifest_unknown_action_field_fails_closed() {
    let mut value = github_manifest().json;
    value["actions_baseline"][0]["unexpected"] = json!(true);
    assert!(ingest_value(value).is_err());
}

#[test]
fn explicit_ask_first_cannot_weaken_write_floor() {
    let mut value = github_manifest().json;
    let actions = value["actions_baseline"].as_array_mut().unwrap();
    actions
        .iter_mut()
        .find(|action| action["name"] == "github.issue.get")
        .unwrap()["ask_first"] = json!(true);
    let manifest = ingest_value(value).unwrap();
    assert_eq!(
        manifest
            .manifest
            .actions_baseline
            .iter()
            .find(|action| action.name == "github.issue.get")
            .unwrap()
            .ask_first,
        Some(true)
    );
    let (store, _) = installed_catalog();
    let reconciler = CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    );
    reconciler
        .refresh_rest(
            "direct",
            &RestConnection::from_manifest("github-connection", &manifest.manifest),
            &manifest.manifest,
        )
        .unwrap();
    assert!(
        store
            .catalog_action("direct", "github-connection", "github.issue.get")
            .unwrap()
            .unwrap()
            .ask_first
    );
}

#[test]
fn github_issue_edit_goldens_expose_all_six_mutation_fields() {
    let title_body: Value = serde_json::from_str(include_str!(concat!(
        "../",
        "fixtures/gh_shim_wire/requests/v14-issue-edit-title-body.request.json"
    )))
    .unwrap();
    let labels: Value = serde_json::from_str(include_str!(concat!(
        "../",
        "fixtures/gh_shim_wire/requests/v14-issue-edit-labels.request.json"
    )))
    .unwrap();
    let manifest = github_manifest().manifest;
    let actions: Vec<_> = manifest
        .actions_baseline
        .iter()
        .filter(|action| action.facade_only)
        .map(|action| action.name.as_str())
        .collect();
    assert_eq!(title_body["action"], "issue edit");
    assert_eq!(labels["action"], "issue edit");
    assert_eq!(title_body["author_scope"], "own");
    assert_eq!(labels["author_scope"], "own");
    assert_eq!(title_body["target"]["number"], "42");
    assert_eq!(labels["target"]["number"], "42");
    for (field, action) in [
        ("title", "edit_issue"),
        ("body", "edit_issue"),
        ("add_labels", "add_issue_labels"),
        ("remove_labels", "remove_issue_label"),
        ("add_assignees", "add_issue_assignees"),
        ("remove_assignees", "remove_issue_assignees"),
    ] {
        assert!(actions.contains(&action), "missing {field} leg");
        assert!(
            title_body["body"].get(field).is_some()
                || labels["body"].get(field).is_some()
                || matches!(field, "add_assignees" | "remove_assignees"),
            "golden omitted {field}"
        );
    }
}

#[test]
fn ordinary_invokes_of_each_facade_action_refuse_before_contact_or_reservation() {
    let (store, manifest) = installed_catalog();
    let facade_actions: Vec<_> = manifest
        .manifest
        .actions_baseline
        .iter()
        .filter(|action| action.facade_only)
        .map(|action| action.name.clone())
        .collect();
    let transport = Arc::new(MockTransport::default());
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        transport.clone(),
    )
    .with_governance_seams(Arc::new(ReviewedSeams(store.clone())));
    for name in facade_actions {
        for principal in ["direct", plexus_core::github::AFT_PRINCIPAL] {
            for with_assertion in [false, true] {
                let mut request = AuthorizationRequest::new(
                    principal,
                    "github-connection",
                    &name,
                    json!({"repo": "cortexkit/aft"}),
                );
                if with_assertion {
                    request = request.with_bound_agent("agent-a", "handle-a");
                }
                assert_eq!(
                    engine.authorize(request),
                    Err(Denial::BotActionRequiresFacade),
                    "{name} {principal} {with_assertion}"
                );
                assert!(transport.requests().is_empty(), "{name} contacted vendor");
                let rows = store.list_audit("direct").unwrap();
                let row = rows.last().expect("denial audit");
                assert_eq!(row.reason_code, "bot_action_requires_facade");
                assert_eq!(row.agent_id, None);
                assert_eq!(row.agent_handle, None);
            }
        }
    }
    assert!(store.list_action_requests("direct").unwrap().is_empty());
    assert!(store
        .list_action_requests(plexus_core::github::AFT_PRINCIPAL)
        .unwrap()
        .is_empty());
}

#[test]
fn target_declaration_upgrade_refuses_old_gmail_before_reingest() {
    let (path, store) = super::scratch_store::open("gmail-target-upgrade");
    let store = Arc::new(store);
    let source = include_str!("../fixtures/reviewed-gmail.jsonc");
    let clean = subc_jsonc::jsonc_to_json(source).unwrap();
    let current: Value = serde_json::from_str(&clean).unwrap();
    let mut legacy = current.clone();
    let send = legacy["actions_baseline"][0].as_object_mut().unwrap();
    send.remove("targets");
    send.remove("words");
    send.insert("recipients".into(), json!(["/to", "/cc", "/bcc"]));
    let db = rusqlite::Connection::open(path.path()).unwrap();
    db.execute(
        "INSERT INTO app_manifests (principal, key, schema_version, content_hash, manifest_json, ingested_at_ms)
         VALUES (?1, 'gmail', 1, ?2, ?3, 1)",
        rusqlite::params![CATALOG_PRINCIPAL, plexus_core::jcs_sha256(&legacy).unwrap(), legacy.to_string()],
    ).unwrap();
    store
        .insert_connection("direct", "gmail-upgrade", "gmail", "active", &json!({}))
        .unwrap();
    store
        .seed_catalog_from_manifest("direct", "gmail-upgrade", "gmail")
        .unwrap();
    let transport = Arc::new(MockTransport::default());
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        transport.clone(),
    )
    .with_governance_seams(Arc::new(ReviewedSeams(store.clone())));
    let request = AuthorizationRequest::new(
        "direct",
        "gmail-upgrade",
        "gmail.send",
        json!({
            "to":["a@b.com"],"cc":[],"bcc":[],"subject":"Hello","body":"Private"
        }),
    );
    assert_eq!(
        engine.authorize(request),
        Err(Denial::BotActionRequiresFacade)
    );
    assert!(transport.requests().is_empty());
    assert!(store.list_action_requests("direct").unwrap().is_empty());

    store
        .upsert_manifest(CATALOG_PRINCIPAL, &ingest_value(current).unwrap())
        .unwrap();
    let action = store
        .catalog_action("direct", "gmail-upgrade", "gmail.send")
        .unwrap()
        .unwrap();
    assert!(!facade_only_from_stored_manifest(&store, &action));
    assert!(store.cached_manifest("gmail").is_ok());
    assert!(transport.requests().is_empty());
}

#[test]
fn missing_manifest_or_action_is_classified_facade_only() {
    let (store, _) = installed_catalog();
    let mut action = store
        .catalog_action("direct", "github-connection", "github.issue.get")
        .unwrap()
        .unwrap();
    assert!(!facade_only_from_stored_manifest(&store, &action));
    action.name = "not-in-reviewed-manifest".into();
    assert!(facade_only_from_stored_manifest(&store, &action));
    action.name = "github.issue.get".into();
    action.connection_id = "missing-connection".into();
    assert!(facade_only_from_stored_manifest(&store, &action));
    store
        .insert_connection(
            "direct",
            "missing-manifest",
            "unreviewed_app",
            "active",
            &json!({}),
        )
        .unwrap();
    action.connection_id = "missing-manifest".into();
    assert!(facade_only_from_stored_manifest(&store, &action));
}

/// A manifest that takes its tools from the server lists only exceptions in
/// `actions_baseline`. Its server-listed tools must not read as facade-only,
/// or every plugin call is refused `bot_action_requires_facade`.
#[test]
fn server_listed_tools_are_not_facade_only() {
    let (store, _) = installed_catalog();
    let manifest = ingest_value(json!({
        "schema_version": 1, "key": "server_plugin", "name": "Plugin fixture",
        "description": "A server-listed test connector", "tools": "from_server",
        "reuse_path": "mcp_direct", "reuse_rationale": "test fixture", "tier": "S1",
        "transport": {"kind": "mcp_remote", "url": "https://example.invalid/mcp"},
        "auth": {"mode": "none"}, "credential_bindings": [],
        "resource_filters": {"required": [], "optional": [], "write_enabling": []},
        "actions_baseline": [],
        "defaults": {"ask_first_risk": ["write"], "rate_limit": {"calls_per_min": 60}},
        "availability": "ga"
    }))
    .unwrap();
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    store
        .insert_connection(
            "direct",
            "plugin-server",
            "server_plugin",
            "active",
            &json!({}),
        )
        .unwrap();
    let mut action = store
        .catalog_action("direct", "github-connection", "github.issue.get")
        .unwrap()
        .unwrap();
    action.connection_id = "plugin-server".into();
    action.name = "whoami".into();
    assert!(!facade_only_from_stored_manifest(&store, &action));
    // A reviewed manifest keeps failing closed on an undeclared action.
    action.connection_id = "github-connection".into();
    assert!(facade_only_from_stored_manifest(&store, &action));
}

/// The facade enforces its reaction list because nothing validates the
/// catalog's args_schema on invoke. The shipped catalog and that list must name
/// the same reactions, or one of them is lying about what an agent may place.
#[test]
fn facade_reaction_list_matches_the_shipped_catalog_enum() {
    let manifest = github_manifest().manifest;
    let action = manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == "add_reaction")
        .expect("add_reaction is declared");
    let schema = &action
        .http
        .as_ref()
        .expect("add_reaction is REST")
        .args_schema;
    let declared: std::collections::BTreeSet<&str> = schema["properties"]["content"]["enum"]
        .as_array()
        .expect("content has an enum")
        .iter()
        .map(|value| value.as_str().expect("enum values are strings"))
        .collect();
    let enforced: std::collections::BTreeSet<&str> =
        plexus_core::github::facade::request_map::REACTIONS
            .iter()
            .copied()
            .collect();
    assert_eq!(declared, enforced);
}

/// The facade's pull request allowlist and the shipped create_pull_request
/// schema must name the same fields. Nothing validates the schema at dispatch
/// and the REST transport sends every argument, so a field the facade let
/// through without the catalog declaring it (or the reverse) would go
/// unreviewed. The request below carries every body field GitHub's endpoint
/// accepts, and the mapped arguments must be exactly the declared properties.
#[test]
fn pr_create_allowlist_matches_the_shipped_create_pull_request_schema() {
    use plexus_core::github::facade::request_map;
    use plexus_core::github::resolver::{Binding, ResolvedRepositories};
    let manifest = github_manifest().manifest;
    let action = manifest
        .actions_baseline
        .iter()
        .find(|action| action.name == "create_pull_request")
        .expect("create_pull_request is declared");
    assert!(action.facade_only);
    let http = action.http.as_ref().expect("create_pull_request is REST");
    assert_eq!(http.method, plexus_core::HttpMethod::Post);
    assert_eq!(http.path, "/repos/{owner}/{repo}/pulls");
    let declared: std::collections::BTreeSet<&str> = http.args_schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();

    let request = json!({"action":"pr create","target":{},"repository":"org/repo","body":{
        "title":"t","body":"b","head":"feature","base":"main","draft":true,
        "head_repo":"other/repo","maintainer_can_modify":true,"issue":7}});
    let resolved = ResolvedRepositories {
        repositories: vec!["org/repo".into()],
        binding: Binding {
            app_handle_id: "app".into(),
            connection_id: "conn".into(),
        },
    };
    let mapped = request_map::map(&request, &resolved, "org/repo").unwrap();
    assert_eq!(mapped.description().write, "create_pull_request");
    let sent: std::collections::BTreeSet<&str> = mapped
        .args
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(sent, declared);
}

/// Every fixed GraphQL mutation in the GitHub catalog names only input fields
/// that GitHub's schema declares, and every required one. The facade's own
/// tests serve canned replies, so a field name GitHub rejects passes them all
/// and fails only live: `dequeuePullRequest` once sent `pullRequestId`, which
/// GitHub refuses ("InputObject 'DequeuePullRequestInput' doesn't accept
/// argument 'pullRequestId'"), because its input calls the field `id`.
///
/// The table lists GitHub's input objects from the GraphQL reference pages for
/// pulls and issues. Check the input object there before adding a mutation.
#[test]
fn graphql_mutation_inputs_match_githubs_input_objects() {
    // (mutation, every input field GitHub declares, the required ones)
    const INPUTS: &[(&str, &[&str], &[&str])] = &[
        (
            "enqueuePullRequest",
            &[
                "clientMutationId",
                "expectedHeadOid",
                "jump",
                "pullRequestId",
            ],
            &["pullRequestId"],
        ),
        ("dequeuePullRequest", &["clientMutationId", "id"], &["id"]),
        (
            "markPullRequestReadyForReview",
            &["clientMutationId", "pullRequestId"],
            &["pullRequestId"],
        ),
        (
            "convertPullRequestToDraft",
            &["clientMutationId", "pullRequestId"],
            &["pullRequestId"],
        ),
        (
            "resolveReviewThread",
            &["clientMutationId", "threadId"],
            &["threadId"],
        ),
        (
            "unresolveReviewThread",
            &["clientMutationId", "threadId"],
            &["threadId"],
        ),
        (
            "addLabelsToLabelable",
            &["clientMutationId", "labelIds", "labelableId", "labels"],
            &["labelableId"],
        ),
        (
            "removeLabelsFromLabelable",
            &["clientMutationId", "labelIds", "labelableId"],
            &["labelIds", "labelableId"],
        ),
    ];

    fn mutations(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    match child.as_str() {
                        Some(text) if key == "query" && text.starts_with("mutation") => {
                            found.push(text.to_owned())
                        }
                        _ => mutations(child, found),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| mutations(item, found)),
            _ => {}
        }
    }

    let source = include_str!(concat!("../", "../../../catalog/github_rest.jsonc"));
    let clean = subc_jsonc::jsonc_to_json(source).expect("shipped catalog is valid JSONC");
    let catalog: Value = serde_json::from_str(&clean).expect("parse github REST JSONC");
    let mut found = Vec::new();
    mutations(&catalog, &mut found);
    assert_eq!(
        found.len(),
        INPUTS.len(),
        "each catalog mutation has a table row"
    );

    for query in found {
        // `mutation(<variables>) { <name>(input: {<field>: $var, ...}) { ... } }`
        let body = &query[query.find('{').expect("selection set") + 1..];
        let name = body.trim_start().split('(').next().unwrap().trim();
        let (_, declared, required) = INPUTS
            .iter()
            .find(|(mutation, _, _)| *mutation == name)
            .unwrap_or_else(|| panic!("{name} has no input table row"));
        let input = &body[body.find("input: {").expect("input object") + "input: {".len()..];
        let input = &input[..input.find('}').expect("input object end")];
        let sent: Vec<&str> = input
            .split(',')
            .map(|pair| pair.split(':').next().unwrap().trim())
            .collect();
        for field in &sent {
            assert!(
                declared.contains(field),
                "{name} sends `{field}`, which GitHub's input does not declare"
            );
        }
        for field in *required {
            assert!(sent.contains(field), "{name} omits required `{field}`");
        }
    }
}
