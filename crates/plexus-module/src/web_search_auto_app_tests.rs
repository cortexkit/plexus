use super::*;
use plexus_core::agent_registry::{AgentLookup, BotResidence, StubAgentRegistry};
use plexus_core::credentials::{InstallationRepositories, ResolvedCredential};
use plexus_core::github::{
    agent_policy::{check_github, ActivePolicy},
    control::{self, InstallationReader, Inventory, InventoryHandle},
    credential::HandleCredentialProvider,
};
use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;

const SLUG: &str = "attested-vector";
const RECORD: &str = "github_app:attested-vector";
/// A second App for the same Fonso.
const SUCCESSOR: &str = "github_app:successor";
const AGENT: &str = "agent_0123456789abcdef";
const APP_ID: i64 = 9_007_199_254_740_993;
const CONNECTION: &str = "github-handle-attested-vector";

#[derive(Default)]
struct OwnToken(AtomicUsize);

impl HandleCredentialProvider for OwnToken {
    fn prepare(
        &self,
        handle: &str,
        generation: i64,
        reference: &str,
    ) -> Result<ResolvedCredential, &'static str> {
        assert_eq!((handle, generation, reference), (SLUG, 0, RECORD));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ResolvedCredential::new(
            b"installation-token".to_vec(),
            None,
            1,
        ))
    }

    fn vendor_status(&self, _: &str, _: i64, _: &str, _: u16) {}
}

struct Installation(AtomicBool);

impl InstallationReader for Installation {
    fn repositories(&self, credential_id: &str) -> Result<InstallationRepositories, String> {
        assert!([RECORD, SUCCESSOR].contains(&credential_id));
        if !self.0.load(Ordering::SeqCst) {
            return Err("installation_repositories_github_unavailable".into());
        }
        Ok(InstallationRepositories::selected(["org/one", "org/two"]))
    }
}

struct Fixture {
    state: Arc<ModuleState>,
    registry: Arc<StubAgentRegistry>,
    token: Arc<OwnToken>,
    reader: Arc<Installation>,
    watcher: Reconciler,
}

impl Fixture {
    fn new(lookup: AgentLookup, prove: bool) -> Self {
        let store = Arc::new(crate::test_support::open_memory_store("vault-app-import"));
        let catalog = include_str!("../../../catalog/github_rest.jsonc");
        let manifest = plexus_core::ingest_value(
            serde_json::from_str(&subc_jsonc::jsonc_to_json(catalog).unwrap()).unwrap(),
        )
        .unwrap();
        store.upsert_manifest("system", &manifest).unwrap();
        let mut runtime = crate::runtime_for_test(store);
        let registry = Arc::new(StubAgentRegistry::with_default_response(lookup).with_local_bots());
        let token = Arc::new(OwnToken::default());
        let reader = Arc::new(Installation(AtomicBool::new(prove)));
        runtime.agent_registry = registry.clone();
        runtime.github_handle_credentials = Some(token.clone());
        runtime.github_control_reader = Some(reader.clone());
        Self {
            state: Arc::new(ModuleState {
                health: Arc::new(crate::health::HealthState::new()),
                runtime,
            }),
            registry,
            token,
            reader,
            watcher: Reconciler::default(),
        }
    }

    fn reconcile(&mut self, reply: &Value) {
        self.watcher
            .reconcile(&self.state, reply, 17, true)
            .unwrap();
    }

    fn attest(&mut self) {
        self.reconcile(&vault_case("github_app_attestation"));
    }

    fn attest_at(&mut self, now: i64) {
        self.watcher
            .reconcile(
                &self.state,
                &vault_case("github_app_attestation"),
                now,
                true,
            )
            .unwrap();
    }

    fn handle(
        &self,
    ) -> Option<(
        plexus_core::storage::github_store::GithubHandle,
        Vec<String>,
    )> {
        self.state.store().github_handle_and_bindings(SLUG).unwrap()
    }

    fn imports(&self) -> Value {
        match self.state.health.report() {
            subc_protocol::session::ModuleControlResponse::HealthCheck {
                metrics: Some(metrics),
                ..
            } => metrics["agentPolicy"]["imports"].clone(),
            other => panic!("expected health metrics: {other:?}"),
        }
    }
}

#[test]
fn attested_app_imports_only_the_reviewed_module_grants_and_registers_transport() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.attest();
    let (handle, bindings) = f.handle().expect("attested vault App should import");
    let store = f.state.store();
    assert_eq!(store.github_handles_for_agent(AGENT).unwrap().len(), 1);
    assert_eq!(handle.agent_id, AGENT);
    assert_eq!(handle.app_id, APP_ID);
    assert_eq!(handle.credential_reference, RECORD);
    assert_eq!(handle.connection_id, CONNECTION);
    assert_eq!(handle.status, "enabled");
    assert!(handle.proven_at.is_some());
    assert!(bindings.is_empty());
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert!(f.state.runtime.rest_transport.has_connection(CONNECTION));
    assert!(store.grants_held_by_agent(AGENT).unwrap().is_empty());
    let grants = store.list_all_grants(OWNER).unwrap();
    let expected: &[(&str, &str, &str, &[&str])] = &[
        (
            "reserved:aft",
            "invoke",
            "write",
            &[
                "github.actions.job.get",
                "github.actions.job_log",
                "github.actions.run.get",
                "github.issue.get",
                "github.issue.search",
                "github.issue_comment.get",
                "github.issue_comments.list",
                "github.pr.review_threads",
                "github.pull_request.get",
                "github.pull_request.queue_state.get",
                "github.pulls.open",
                "github.repo.get",
                "github.search.code",
                "github.search.issues",
                "github.review_thread.get",
                "github.stack.get",
                "add_issue_assignees",
                "add_issue_comment",
                "add_issue_labels",
                "add_pr_review",
                "add_reaction",
                "add_to_pull_request_stack",
                "close_issue",
                "convert_pull_request_to_draft",
                "create_issue",
                "create_pull_request",
                "create_pull_request_stack",
                "edit_issue",
                "edit_pull_request",
                "mark_pull_request_ready",
                "remove_issue_assignees",
                "remove_issue_label",
                "reopen_issue",
                "reply_to_review_comment",
                "resolve_review_thread",
                "unresolve_review_thread",
                "unstack_pull_requests",
                "update_issue_comment",
                "dequeue_pull_request",
                "enqueue_pull_request",
                "cancel_workflow_run",
                "force_cancel_workflow_run",
                "rerun_workflow_run",
                "rerun_failed_workflow_jobs",
                "rerun_workflow_job",
                "dispatch_workflow",
            ],
        ),
        (
            "reserved:prefrontal",
            "invoke",
            "write",
            &[
                "github.issue.get",
                "github.issue_comments.list",
                "github.issue.search",
                "github.pr.review_threads",
                "add_reaction",
            ],
        ),
        (
            "reserved:basal",
            "invoke",
            "write",
            &[
                "github.issue.get",
                "github.issue.search",
                "github.issue_comment.get",
                "github.issue_comments.list",
                "add_reaction",
            ],
        ),
        ("direct", "poll", "read", &["github.issue_timeline.list"]),
    ];
    assert_eq!(grants.len(), expected.len());
    let selectors = |actions: &[String]| actions.iter().cloned().collect::<BTreeSet<_>>();
    for (module, kind, risk, actions) in expected {
        let grant = grants
            .iter()
            .find(|grant| grant.grantee_principal == *module)
            .unwrap();
        assert_eq!(
            (
                &*grant.connection_id,
                &*grant.authority_kind,
                &*grant.risk_ceiling
            ),
            (CONNECTION, *kind, *risk)
        );
        assert_eq!(
            selectors(&grant.action_selectors),
            actions.iter().map(|s| (*s).to_owned()).collect()
        );
    }
    let ceiling = store
        .connection_ceiling(OWNER, CONNECTION)
        .unwrap()
        .unwrap();
    assert_eq!(ceiling.risk, plexus_core::manifest::Risk::Write);
    assert_eq!(
        selectors(&ceiling.action_selectors),
        expected
            .iter()
            .flat_map(|(_, _, _, actions)| *actions)
            .map(|s| (*s).to_owned())
            .collect()
    );
    assert_eq!(
        f.imports(),
        json!({"imported":[SLUG], "pending":[], "conflicts":[]})
    );
}

#[test]
fn hand_added_and_invalid_apps_do_not_reach_the_registry_or_import() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.reconcile(&vault_case("github_app_identity"));
    assert!(f
        .state
        .store()
        .connection(OWNER, "github-handle-listing-vector")
        .unwrap()
        .is_none());
    for (field, value) in [
        ("slug", json!("not-attested-vector")),
        ("app_id", json!("042")),
        ("agent", json!("agent_0123456789ABCDEF")),
        ("agent", json!("agent_0123456789")),
    ] {
        let mut reply = vault_case("github_app_attestation");
        reply["result"]["credentials"][0]["github_app"][field] = value;
        f.reconcile(&reply);
        assert!(f.handle().is_none(), "imported invalid {field}");
    }
    assert!(f.registry.requests().is_empty());
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
}

#[test]
fn an_app_of_a_fonso_with_a_short_id_is_imported() {
    let short = "agent_01234567";
    let mut f = Fixture::new(AgentLookup::Unknown, true);
    f.registry.set_response(short, AgentLookup::Known);
    let mut reply = vault_case("github_app_attestation");
    reply["result"]["credentials"][0]["github_app"]["agent"] = json!(short);
    f.reconcile(&reply);
    assert!(f.handle().is_some());
    assert_eq!(f.registry.requests(), [short]);
}

#[test]
fn agent_must_be_live_and_next_listing_rechecks_liveness() {
    for lookup in [
        AgentLookup::Retired,
        AgentLookup::Unknown,
        AgentLookup::Unavailable,
    ] {
        let mut f = Fixture::new(lookup, true);
        f.attest();
        assert!(f.handle().is_none());
        assert_eq!(f.registry.requests(), [AGENT]);
        assert_eq!(f.imports()["pending"][0]["slug"], SLUG);
        assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
        f.registry.set_response(AGENT, AgentLookup::Known);
        f.attest();
        assert!(f.handle().is_some());
        assert_eq!(f.registry.requests(), [AGENT, AGENT]);
        assert_eq!(f.imports()["pending"], json!([]));
    }
}

#[test]
fn existing_app_id_or_agent_conflict_replaces_nothing() {
    for (app_id, agent) in [(42, AGENT), (APP_ID, "agent_0123456789abcdee")] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        control::import_listed(
            f.state.store(),
            OWNER,
            &Inventory {
                version: "github-grant-import.v1".into(),
                handles: vec![InventoryHandle {
                    app_handle_id: SLUG.into(),
                    agent_id: agent.into(),
                    app_id,
                    installation_id: None,
                    credential_id: RECORD.into(),
                    status: "enabled".into(),
                    grants: vec![],
                }],
            },
            &BTreeMap::from([(SLUG.into(), vec![])]),
            false,
        )
        .unwrap();
        let grants_before = f.state.store().list_all_grants(OWNER).unwrap().len();
        f.attest();
        f.attest();
        let (handle, bindings) = f.handle().unwrap();
        assert_eq!((handle.app_id, &*handle.agent_id), (app_id, agent));
        assert!(handle.proven_at.is_none());
        assert!(bindings.is_empty());
        assert_eq!(
            f.state.store().list_all_grants(OWNER).unwrap().len(),
            grants_before
        );
        assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
        assert_eq!(f.imports()["conflicts"].as_array().unwrap().len(), 1);
        assert_eq!(f.imports()["conflicts"][0]["slug"], SLUG);
    }
}

/// The person deleted the Fonso's App on GitHub and made a new one. The Fonso
/// keeps its old bot, so health has to say why the new one does nothing.
#[test]
fn a_second_app_for_a_fonso_is_explained() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.attest();
    let mut reply = vault_case("github_app_attestation");
    let rows = reply["result"]["credentials"].as_array_mut().unwrap();
    let row = rows.iter_mut().find(|row| row["id"] == RECORD).unwrap();
    let old = row.clone();
    row["id"] = json!(SUCCESSOR);
    row["github_app"]["slug"] = json!("successor");
    row["github_app"]["app_id"] = json!("4711");
    let notes = |f: &Fixture| {
        let status = f.state.health.agent_policy.lock().unwrap().status();
        status["notes"].clone()
    };
    assert_eq!(notes(&f), json!([]));
    f.reconcile(&reply);
    assert_eq!(f.imports()["conflicts"][0]["slug"], "successor");
    assert_eq!(
        notes(&f),
        json!([format!(
            "the GitHub bot \"successor\" can't be used: its Fonso ({AGENT}) already has another \
             bot, \"{SLUG}\", whose GitHub App is gone, and this version can't replace a bot"
        )])
    );

    // Both Apps are there.
    reply["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(old);
    f.reconcile(&reply);
    assert_eq!(
        notes(&f),
        json!([format!(
            "the GitHub bot \"successor\" can't be used: its Fonso ({AGENT}) already has the bot \
             \"{SLUG}\", and a Fonso can have one"
        )])
    );
}

#[test]
fn identical_listing_does_not_probe_or_write_again() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.attest();
    let before = f.handle().unwrap().0;
    let health = f.imports();
    let grants_before = f.state.store().list_all_grants(OWNER).unwrap().len();
    f.watcher
        .reconcile(&f.state, &vault_case("github_app_attestation"), 200, true)
        .unwrap();
    assert_eq!(f.registry.requests(), [AGENT]);
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert_eq!(f.handle().unwrap().0.proven_at, before.proven_at);
    assert_eq!(
        f.state.store().list_all_grants(OWNER).unwrap().len(),
        grants_before
    );
    assert_eq!(f.imports(), health);
}

#[test]
fn failed_installation_proof_leaves_handle_disabled() {
    let mut f = Fixture::new(AgentLookup::Known, false);
    f.attest();
    let (handle, bindings) = f
        .handle()
        .expect("a failed proof must not lose the imported handle");
    assert_eq!(handle.status, "disabled");
    assert!(handle.proven_at.is_none());
    assert!(bindings.is_empty());
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert!(f.state.runtime.rest_transport.has_connection(CONNECTION));
    assert_eq!(f.imports()["pending"][0]["slug"], SLUG);
}

/// The vaults of several computers can list the same App. Only the computer
/// the Fonso lives on imports it, and a Fonso nobody can place is imported
/// once Agents and Projects answers.
#[test]
fn an_app_is_imported_only_where_its_fonso_lives() {
    for (elsewhere, wait) in [
        (BotResidence::Remote(None), PROBE_INTERVAL),
        (BotResidence::Archived(None), PROBE_INTERVAL),
        (BotResidence::NotHere, PROBE_INTERVAL),
        (BotResidence::Moving, MIN_RETRY_MS),
        (BotResidence::Unavailable, MIN_RETRY_MS),
    ] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        f.registry.set_bot_residence(AGENT, elsewhere.clone());
        f.attest_at(0);
        assert!(f.handle().is_none(), "{elsewhere:?}");
        assert!(f.imports()["pending"].as_array().unwrap().is_empty());
        assert!(!f.watcher.due(wait - 1), "{elsewhere:?}");
        assert!(f.watcher.due(wait), "{elsewhere:?}");

        f.registry.set_bot_residence(AGENT, BotResidence::Local);
        f.attest_at(wait);
        assert_eq!(f.handle().unwrap().0.status, "enabled", "{elsewhere:?}");
        assert_eq!(f.imports()["imported"], json!([SLUG]));
    }
}

/// The Fonso leaves while the vault lists the installation.
#[test]
fn a_fonso_leaving_during_the_vault_read_is_not_imported() {
    struct Leaves(Arc<StubAgentRegistry>);
    impl InstallationReader for Leaves {
        fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
            self.0.set_bot_residence(AGENT, BotResidence::Moving);
            Ok(InstallationRepositories::selected(["org/one"]))
        }
    }
    let mut f = Fixture::new(AgentLookup::Known, true);
    let reader = Arc::new(Leaves(f.registry.clone()));
    Arc::get_mut(&mut f.state)
        .unwrap()
        .runtime
        .github_control_reader = Some(reader);
    f.attest();
    assert!(f.handle().is_none());
}

/// The Fonso leaves while the vault lists the installation for a second try.
#[test]
fn a_fonso_leaving_during_a_reprobe_is_not_enabled() {
    struct Leaves(Arc<StubAgentRegistry>);
    impl InstallationReader for Leaves {
        fn repositories(&self, _: &str) -> Result<InstallationRepositories, String> {
            self.0.set_bot_residence(AGENT, BotResidence::Moving);
            Ok(InstallationRepositories::selected(["org/one"]))
        }
    }
    let mut f = Fixture::new(AgentLookup::Known, false);
    f.attest_at(FIRST_PROBE);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    let reader = Arc::new(Leaves(f.registry.clone()));
    Arc::get_mut(&mut f.state)
        .unwrap()
        .runtime
        .github_control_reader = Some(reader);
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
}

/// Two Apps in the vault and an Entorhinal that doesn't answer.
#[test]
fn an_unanswered_call_ends_the_import_pass() {
    use plexus_core::agent_registry::{AgentRegistry, NoAnswer};
    struct Silent {
        calls: AtomicUsize,
        lookup_answers: bool,
    }
    impl AgentRegistry for Silent {
        fn lookup(&self, _: &str) -> AgentLookup {
            unreachable!("the import must notice a missing answer")
        }
        fn try_lookup(&self, _: &str) -> Result<AgentLookup, NoAnswer> {
            if self.lookup_answers {
                return Ok(AgentLookup::Known);
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(NoAnswer)
        }
        fn try_bot_residence(&self, _: &str) -> Result<BotResidence, NoAnswer> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(NoAnswer)
        }
    }
    let mut reply = vault_case("github_app_attestation");
    let rows = reply["result"]["credentials"].as_array_mut().unwrap();
    let mut second = rows[0].clone();
    second["id"] = json!("github_app:second-app");
    second["github_app"]["slug"] = json!("second-app");
    second["github_app"]["agent"] = json!("agent_0123456789abcdee");
    rows.push(second);
    for lookup_answers in [false, true] {
        let mut f = Fixture::new(AgentLookup::Known, true);
        let registry = Arc::new(Silent {
            calls: AtomicUsize::new(0),
            lookup_answers,
        });
        Arc::get_mut(&mut f.state).unwrap().runtime.agent_registry = registry.clone();
        f.reconcile(&reply);
        assert_eq!(registry.calls.load(Ordering::SeqCst), 1);
        assert!(f.handle().is_none());
        assert!(f.watcher.due(17 + MIN_RETRY_MS));
    }
}

#[test]
fn an_imported_app_is_bound_only_when_policy_apply_is_enabled() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    let mut seed: Value = serde_json::from_str(include_str!(
        "../../plexus-core/tests/fixtures/vault-wire/agent-policy-v1/github.json"
    ))
    .unwrap();
    seed["source"] = json!({"release":"cortexkit-defaults-2026.11", "sha256":"0".repeat(64)});
    let text = json!({
        "schema":"ck-agent-policy/v1", "version":1, "issued_at_unix_secs":1,
        "root_key_id":"56fae12f77164627", "rule_sets":{"github":seed},
        "bindings":[{"agent":AGENT,"identity":RECORD,"resources":["org/one", "org/two"],"service":"github"}]
    });
    let active = ActivePolicy {
        policy: serde_json::from_value(text).unwrap(),
        policy_sha256: "0".repeat(64),
        manifest_version: 1,
        rollout: None,
    };
    f.attest();
    let store = f.state.store();
    let manifest = store.cached_manifest("github_rest").unwrap();
    let checked = check_github(&active.policy, &manifest.actions_baseline);
    store.apply_github_policy((&active, &checked)).unwrap();
    assert!(f
        .handle()
        .expect("policy target must be imported first")
        .1
        .is_empty());
    assert!(store.grants_held_by_agent(AGENT).unwrap().is_empty());
    store.set_github_policy_apply(true).unwrap();
    store.apply_github_policy((&active, &checked)).unwrap();
    assert_eq!(f.handle().unwrap().1, ["org/one", "org/two"]);
    assert!(!store.grants_held_by_agent(AGENT).unwrap().is_empty());
}

#[test]
fn a_first_list_without_permissions_changes_nothing_about_an_imported_app() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    f.attest();
    let stored = |f: &Fixture| {
        let store = f.state.store();
        (
            format!("{:?}", f.handle().unwrap()),
            store.list_all_grants(OWNER).unwrap(),
            store.connection(OWNER, CONNECTION).unwrap(),
            store.list_audit(OWNER).unwrap().len(),
        )
    };
    let before = stored(&f);
    for answer in answers_without_search_permission() {
        f.watcher = Reconciler::default();
        f.watcher
            .list_and_reconcile(&f.state, &AnsweringVault(answer.clone()), 18, true);
        assert_eq!(stored(&f), before, "{answer}");
        assert!(f.state.runtime.rest_transport.has_connection(CONNECTION));
    }
    f.attest();
    assert_eq!(stored(&f), before);
    assert_eq!(f.imports()["imported"], json!([SLUG]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_watch_wake_retries_a_pending_app_on_a_fresh_listing() {
    let mut f = Fixture::new(AgentLookup::Unknown, true);
    let vault = Arc::new(MockVault {
        reply: Mutex::new(vault_case("github_app_attestation")),
        calls: AtomicUsize::new(0),
        watches: Mutex::default(),
    });
    Arc::get_mut(&mut f.state).unwrap().runtime.vault_peer = Some(vault.clone());
    let (stop, receiver) = mpsc::channel(1);
    let task = spawn(f.state.clone(), receiver);
    until(|| !vault.watches.lock().unwrap().is_empty()).await;
    let watch = vault.watches.lock().unwrap()[0].clone();
    watch.send(vault_case("watch_opening")).await.unwrap();
    until(|| f.imports()["pending"][0]["reason"] == "agent_unknown").await;
    assert!(f.handle().is_none());

    f.registry.set_response(AGENT, AgentLookup::Known);
    watch
        .send(vault_case("watch_category_changed"))
        .await
        .unwrap();
    until(|| f.imports()["imported"] == json!([SLUG])).await;
    stop.send(()).await.unwrap();
    task.await.unwrap();
    assert_eq!(vault.calls.load(Ordering::SeqCst), 2);
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
}

const FIRST_PROBE: i64 = 1_000;
const PROBE_INTERVAL: i64 = 15 * 60 * 1000;

#[tokio::test]
async fn a_failed_attested_probe_recovers_at_fifteen_minutes_even_after_watcher_restart() {
    let mut f = Fixture::new(AgentLookup::Known, false);
    f.attest_at(FIRST_PROBE);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    f.reader.0.store(true, Ordering::SeqCst);
    f.watcher = Reconciler::default();
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL - 1);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert!(f.watcher.due(FIRST_PROBE + PROBE_INTERVAL));
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL);
    let (handle, bindings) = f.handle().unwrap();
    assert_eq!(
        handle.status, "enabled",
        "the attested re-probe should enable the handle"
    );
    assert!(handle.proven_at.is_some());
    assert!(bindings.is_empty());
    assert_eq!(f.imports()["imported"], json!([SLUG]));
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        f.state.health.agent_policy_wake.notified(),
    )
    .await
    .expect("recovery wakes policy apply");
    tokio::time::timeout(
        crate::bounded::HANG_GUARD,
        f.state.runtime.manifest_binding_wake.notified(),
    )
    .await
    .expect("recovery wakes one-tap");
}

#[test]
fn every_failed_reprobe_reserves_another_fifteen_minutes() {
    let mut f = Fixture::new(AgentLookup::Known, false);
    f.attest_at(FIRST_PROBE);
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL);
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    f.reader.0.store(true, Ordering::SeqCst);
    f.attest_at(FIRST_PROBE + 2 * PROBE_INTERVAL - 1);
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    f.attest_at(FIRST_PROBE + 2 * PROBE_INTERVAL);
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert_eq!(f.handle().unwrap().0.status, "enabled");
}

#[test]
fn revoking_the_connection_after_failed_proof_prevents_automatic_recovery() {
    let mut f = Fixture::new(AgentLookup::Known, false);
    f.attest_at(FIRST_PROBE);
    f.state
        .store()
        .revoke_connection(OWNER, CONNECTION)
        .unwrap();
    f.reader.0.store(true, Ordering::SeqCst);
    f.watcher = Reconciler::default();
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert!(!f.watcher.due(i64::MAX));
}

#[test]
fn a_manually_imported_disabled_handle_never_qualifies_for_reprobe() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    control::import_listed(
        f.state.store(),
        OWNER,
        &Inventory {
            version: "github-grant-import.v1".into(),
            handles: vec![InventoryHandle {
                app_handle_id: SLUG.into(),
                agent_id: AGENT.into(),
                app_id: APP_ID,
                installation_id: None,
                credential_id: RECORD.into(),
                status: "disabled".into(),
                grants: vec![],
            }],
        },
        &BTreeMap::from([(SLUG.into(), vec![])]),
        false,
    )
    .unwrap();
    f.attest_at(FIRST_PROBE + PROBE_INTERVAL);
    assert_eq!(f.handle().unwrap().0.status, "disabled");
    assert_eq!(f.token.0.load(Ordering::SeqCst), 0);
    assert!(!f.watcher.due(i64::MAX));
}

/// A new installation: the vault has an App, but Plexus has no handle, no
/// operator GitHub connection and no fleet role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_installation_imports_its_first_app_without_any_role() {
    let mut f = Fixture::new(AgentLookup::Known, true);
    let vault = Arc::new(MockVault {
        reply: Mutex::new(vault_case("github_app_attestation")),
        calls: AtomicUsize::new(0),
        watches: Mutex::default(),
    });
    let runtime = &mut Arc::get_mut(&mut f.state).unwrap().runtime;
    runtime.without_a_role();
    runtime.vault_peer = Some(vault.clone());

    let (stop, receiver) = mpsc::channel(1);
    let task = spawn(f.state.clone(), receiver);
    until(|| !vault.watches.lock().unwrap().is_empty()).await;
    let watch = vault.watches.lock().unwrap()[0].clone();
    watch.send(vault_case("watch_opening")).await.unwrap();
    until(|| {
        f.handle()
            .is_some_and(|(handle, _)| handle.status == "enabled")
    })
    .await;
    assert!(!f.state.runtime.watch_github.held());
    stop.send(()).await.unwrap();
    task.await.unwrap();
}
