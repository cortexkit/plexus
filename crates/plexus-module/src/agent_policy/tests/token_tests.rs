use super::*;
use crate::github_react_tests::{react, runtime_with_actions_and_provider, send, stamp, AGENT};
use plexus_core::credentials::CkcredCredentialSource;
use plexus_core::github::credential::HandleCredentialPreparer;
use plexus_core::{
    ActorSource, MockResponse, MockTransport, PollCycle, Poller, TriggerEvent,
    ACTOR_TIMELINE_ACTION, AUTHORITY_POLL,
};
use std::sync::atomic::{AtomicBool, Ordering};

const REPO: &str = "org/repo";
/// The id a handle import gives the connection of the bot `app-fixture`. A bot
/// serves its Fonso only on a connection named this way.
const IMPORTED_CONNECTION: &str = "github-handle-app-fixture";
const IDENTITY: &str = "github_app:app-fixture";
const FIXTURE: &str =
    include_str!("../../../../plexus-core/tests/fixtures/vault-policy-token-v1/cases.json");
const DRAFT: &str = include_str!(
    "../../../../plexus-core/tests/fixtures/agent_policy/github-rules-revision-2-kinds.draft.json"
);
const SEARCH_RULES: &str =
    include_str!("../../../../plexus-core/tests/fixtures/agent_policy/github-rules-2026.12.6.json");
const SEARCH_KIND: &str = "github.search.issues";
const SEARCH_DIGEST: &str = "2cbf0e03742c6c3162ab574e191fa1bdaeebd8d1c9099263ae48e520d64938d2";
const SEARCH_ACTION: &str = "github.issue.search";
const SECOND_REPO: &str = "org/second";
const COMMENT_DIGEST: &str = "050bff41fb2c09da3e0554b5d32d0de0c3b865a568cfaea81eba4a20d079619c";
const RUN_CANCEL_DIGEST: &str = "80243775ec75afd5373fa4d6c42600c4d56a314309bd244f9dc820c543fcf34b";
const REPO_DIGEST: &str = "a287d5850f77faa962b925b23092270ded62651ea4d76c24c558427b5680fe9e";
const ISSUE_DIGEST: &str = "f1b5b722c455cee2c8a00420c04c6bbe34751fb3545ba470f3a6721d8293d0fb";
const ISSUE_EDIT_DIGEST: &str = "8a937a0a3e88ad4f638fdd2b5fb81893d94250ea045d2531f2066d6011195e33";
const WRONG_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn draft_policy() -> Value {
    let mut reply = ready_for(2, AGENT, IDENTITY, REPO);
    let mut policy: Value =
        serde_json::from_str(reply["result"]["policy_text"].as_str().unwrap()).unwrap();
    let rules = &mut policy["rule_sets"]["github"];
    rules["revision"] = json!(2);
    rules["kinds"]
        .as_array_mut()
        .unwrap()
        .extend(serde_json::from_str::<Vec<Value>>(DRAFT).unwrap());
    let text = policy.to_string();
    reply["result"]["policy_sha256"] = json!(format!("{:x}", Sha256::digest(&text)));
    reply["result"]["policy_text"] = json!(text);
    reply
}

fn vector(name: &str) -> Value {
    serde_json::from_str::<Value>(FIXTURE).unwrap()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()["body"]
        .clone()
}

struct TokenVault {
    active: Vault,
    reply: Mutex<Result<Value, CkcredRouteError>>,
    repo_replies: Mutex<BTreeMap<String, Value>>,
    calls: Mutex<Vec<(String, Value)>>,
    action_capability: AtomicBool,
}

impl TokenVault {
    fn set_token_reply(&self, reply: Value) {
        *self.reply.lock().unwrap() = Ok(reply);
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CkcredRoutePeer for TokenVault {
    fn supports_policy_token_action(&self) -> bool {
        self.action_capability.load(Ordering::Relaxed)
    }

    fn call(&self, op: &str, args: Value) -> Result<Value, CkcredRouteError> {
        if op == "policy.active" {
            return self.active.call(op, args);
        }
        let resource = args["resource"].as_str().unwrap_or("").to_owned();
        self.calls.lock().unwrap().push((op.into(), args));
        match op {
            "credential.policy_token" => {
                if let Some(reply) = self.repo_replies.lock().unwrap().get(&resource) {
                    return Ok(reply.clone());
                }
                self.reply.lock().unwrap().clone()
            }
            "credential.get_scoped" => Ok(json!({"result":{
                "credential_id":IDENTITY,"record_version":1,
                "expires_at_ms":4_102_444_800_000_i64,"payload":[98,114,111,97,100]
            }})),
            _ => panic!("unexpected vault operation {op}"),
        }
    }

    fn watch_policy(&self) -> Result<CkcredWatch, CkcredRouteError> {
        self.active.watch_policy()
    }

    fn bot_grants_active(&self) -> Result<Value, CkcredRouteError> {
        self.active.bot_grants_active()
    }

    fn watch_bot_grants(&self) -> Result<CkcredWatch, CkcredRouteError> {
        self.active.watch_bot_grants()
    }
}

struct Fixture {
    state: Arc<ModuleState>,
    transport: Arc<MockTransport>,
    vault: Arc<TokenVault>,
    scratch: Scratch,
}

impl Fixture {
    fn new(apply: bool) -> Self {
        Self::with_policy(apply, ready_for(1, AGENT, IDENTITY, REPO))
    }

    fn with_policy(apply: bool, active: Value) -> Self {
        Self::with_policy_and_actions(apply, active, &[])
    }

    fn with_policy_and_actions(apply: bool, active: Value, extra_actions: &[&str]) -> Self {
        Self::with_credential_setup(apply, active, extra_actions, true)
    }

    fn with_credential_setup(
        apply: bool,
        active: Value,
        extra_actions: &[&str],
        configure_policy_tokens: bool,
    ) -> Self {
        Self::on_connection(
            "conn-react",
            apply,
            active,
            extra_actions,
            configure_policy_tokens,
        )
    }

    /// A bot on an imported handle's connection, with version 1 applied, on a
    /// computer that holds no role.
    fn without_a_role() -> Self {
        let active = ready_for(1, AGENT, IDENTITY, REPO);
        let mut fixture = Self::on_connection(IMPORTED_CONNECTION, true, active, &[], true);
        let runtime = &mut Arc::get_mut(&mut fixture.state).unwrap().runtime;
        runtime.without_a_role();
        fixture
    }

    fn on_connection(
        connection: &str,
        apply: bool,
        active: Value,
        extra_actions: &[&str],
        configure_policy_tokens: bool,
    ) -> Self {
        let version = active["result"]["version"].clone();
        let vault = Arc::new(TokenVault {
            active: Vault::new(active),
            reply: Mutex::new(Ok(vector("issue_none_kind"))),
            repo_replies: Mutex::default(),
            calls: Mutex::default(),
            action_capability: AtomicBool::new(false),
        });
        let provider = Arc::new(HandleCredentialPreparer::new(
            CkcredCredentialSource::new(vault.clone()),
            Arc::new(plexus_core::now_ms),
        ));
        let mut actions = vec![
            "github.issue.get",
            "edit_issue",
            "add_issue_comment",
            "github.repo.get",
            "github.search.code",
            "github.issue_timeline.list",
        ];
        actions.extend_from_slice(extra_actions);
        let (mut state, transport, scratch) = runtime_with_actions_and_provider(
            "policy-token",
            "aft",
            &actions,
            connection,
            provider,
        );
        // Ordinary handle imports set a write ceiling. The react test fixture
        // creates the connection directly, so supply the ceiling apply expects.
        rusqlite::Connection::open(scratch.path())
            .unwrap()
            .execute(
                "UPDATE connections SET ceiling_risk='write', ceiling_selectors='[\"*\"]'
             WHERE principal='operator' AND connection_id=?1",
                [connection],
            )
            .unwrap();
        let state_mut = Arc::get_mut(&mut state).unwrap();
        state_mut.runtime.vault_peer = Some(vault.clone());
        if configure_policy_tokens {
            configure_tokens(&mut state_mut.runtime, &state_mut.health);
        }
        state.store().set_github_policy_apply(apply).unwrap();
        assert!(refresh(&state, vault.as_ref()));
        if apply {
            let status = health(&state);
            assert_eq!(status["apply"]["applied_version"], version, "{status}");
        }
        transport.set_response_for_method(
            "github.issue.get",
            "",
            MockResponse::Success(
                json!({"number":42,"user":{"login":"app-fixture[bot]","type":"Bot"}}),
            ),
        );
        transport.set_response_for_method(
            "github.repo.get",
            "",
            MockResponse::Success(json!({"status":200,"body":{"ok":true},"next_page":null})),
        );
        transport.set_response(MockResponse::Success(json!({"id":123,"number":42})));
        Self {
            state,
            transport,
            vault,
            scratch,
        }
    }

    /// Start the policy worker and wait until it holds both vault watches.
    async fn start_worker(&self) -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
        let (stop, rx) = mpsc::channel(1);
        let worker = spawn(
            self.state.clone(),
            rx,
            self.state.health.agent_policy_wakes.clone(),
        );
        let vault = &self.vault.active;
        until(|| {
            !vault.watches.lock().unwrap().is_empty()
                && !vault.grants_watches.lock().unwrap().is_empty()
        })
        .await;
        (stop, worker)
    }

    /// Publish a new policy version and tell the first policy watch about it.
    async fn publish_policy(&self, version: i64) {
        self.vault
            .active
            .reply(ready_for(version, AGENT, IDENTITY, REPO));
        let watch = self.vault.active.watches.lock().unwrap()[0].clone();
        watch
            .send(
                json!({"kind":"changed","epoch":"00112233445566778899aabbccddeeff",
                "seq":version,"version":null,"policy_sha256":null}),
            )
            .await
            .expect("the worker still holds its first policy watch");
        until(|| health(&self.state)["apply"]["applied_version"] == version).await;
    }

    async fn send(&self, tool: &str, arguments: Value) -> Value {
        serde_json::from_slice(
            &send(
                &self.state,
                "aft",
                Some(stamp(true, false)),
                tool,
                arguments,
            )
            .await,
        )
        .unwrap()
    }

    async fn write(&self, nonce: &str, request: Value) -> Value {
        self.send(
            "github",
            json!({"op":"bot_request","request_nonce":nonce,"request":request}),
        )
        .await
    }

    async fn read_root(&self, path: &str) -> Value {
        self.read_repo(REPO, path, json!({})).await
    }

    async fn read_repo(&self, repository: &str, path: &str, query: Value) -> Value {
        self.send(
            "github_read",
            json!({"repository":repository,"action":"github.repo.get","args":{"path":path,"query":query}}),
        )
        .await
    }

    fn restart_without_active_policy(&self) {
        *self.state.health.agent_policy.lock().unwrap() = Snapshot::default();
        self.vault.active.reply(no_policy());
        assert!(refresh(&self.state, self.vault.as_ref()));
        assert_eq!(health(&self.state)["state"], "none");
    }

    fn reopen(self) -> Self {
        let Self {
            state,
            transport,
            vault,
            scratch,
        } = self;
        drop(state);
        let provider = Arc::new(HandleCredentialPreparer::new(
            CkcredCredentialSource::new(vault.clone()),
            Arc::new(plexus_core::now_ms),
        ));
        let mut descriptor =
            plexus_core::storage::plexus_store_descriptor(scratch.to_str().unwrap());
        descriptor.storage_namespace = "github-react-policy-token".into();
        let store = Arc::new(plexus_core::test_scratch::open_store(&descriptor).unwrap());
        let mut runtime =
            crate::github_react_tests::bot_runtime(store, transport.clone(), provider, "aft");
        runtime.vault_peer = Some(vault.clone());
        let health = Arc::new(crate::health::HealthState::new());
        configure_tokens(&mut runtime, &health);
        Self {
            state: Arc::new(ModuleState { runtime, health }),
            transport,
            vault,
            scratch,
        }
    }

    async fn assert_reader_woken(&self) {
        tokio::time::timeout(
            std::time::Duration::ZERO,
            self.state.health.agent_policy_wakes.read.notified(),
        )
        .await
        .expect("credential refusal should wake the policy reader");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_without_a_role_loads_the_policy_and_serves_its_fonsos_bot() {
    // The store keeps version 1 applied, as after a move or a restart.
    let f = Fixture::without_a_role();
    *f.state.health.agent_policy.lock().unwrap() = Snapshot::default();
    f.vault.active.reply(ready_for(2, AGENT, IDENTITY, REPO));

    let (stop, worker) = f.start_worker().await;
    assert!(!f.state.runtime.watch_github.held());
    assert_loaded(&f.state, 2, &ready_for(2, AGENT, IDENTITY, REPO));
    assert_eq!(health(&f.state)["apply"]["applied_version"], 2);
    let reply = f.write("without-a-role", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(f.vault.calls(), [narrowed("add_issue_comment", 2)]);
    assert_eq!(f.transport.requests().len(), 1);
    stop.send(()).await.unwrap();
    worker.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_change_notice_applies_without_a_role() {
    let f = Fixture::without_a_role();
    let (stop, worker) = f.start_worker().await;
    let reads = f.vault.active.calls();

    f.publish_policy(2).await;
    assert!(!f.state.runtime.watch_github.held());
    assert_eq!(f.vault.active.calls(), reads + 1);
    let reply = f.write("after-notice", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(f.vault.calls(), [narrowed("add_issue_comment", 2)]);
    stop.send(()).await.unwrap();
    worker.await.unwrap();
}

fn grants_view(generation: u64, repositories: &[&str]) -> Value {
    let bindings = if repositories.is_empty() {
        json!([])
    } else {
        json!([{"service":"github","agent":AGENT,"identity":IDENTITY,"resources":repositories}])
    };
    json!({"result":{"mode":"grants","generation":generation,"bindings":bindings}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_grants_switch_and_revoke_notices_reread_and_move_binding_generation() {
    let f = Fixture::new(false);
    let v = &f.vault.active;
    *v.grants_view.lock().unwrap() =
        Some(json!({"result":{"mode":"policy","generation":null,"bindings":null}}));
    let (stop, rx) = mpsc::channel(1);
    let worker = spawn(
        f.state.clone(),
        rx,
        f.state.health.agent_policy_wakes.clone(),
    );
    until(|| !v.grants_watches.lock().unwrap().is_empty()).await;
    let watch = v.grants_watches.lock().unwrap()[0].clone();
    let store = f.state.store();
    let start = store.github_repo_binding_generation().unwrap();
    assert!(store.github_handle_for_repo(REPO).unwrap().is_some());
    let reads = v.grants_reads.load(Ordering::SeqCst);
    *v.grants_view.lock().unwrap() = Some(grants_view(7, &[SECOND_REPO]));
    watch.send(json!({"mode":"grants","generation":1,"kind":"changed","epoch":"00000000000000000000000000000000","seq":2})).await.unwrap();
    until(|| store.github_handle_for_repo(SECOND_REPO).unwrap().is_some()).await;
    assert_eq!(v.grants_reads.load(Ordering::SeqCst), reads + 1);
    assert!(store.github_handle_for_repo(REPO).unwrap().is_none());
    assert_eq!(store.github_repo_binding_generation().unwrap(), start + 2);
    assert_eq!(store.github_policy_applied_version(AGENT).unwrap(), None);
    // The `gh` shim takes a repository's Fonso from these two reads alone, so
    // they must follow the grants with their members unchanged.
    let bindings =
        json!([{"agent_id":AGENT,"app_handle_id":"app-fixture","repository":SECOND_REPO}]);
    let by_agent = json!({"op":"bindings.read_for_agent","agent_id":AGENT});
    assert_eq!(
        f.send("github", by_agent).await["result"],
        json!({"repo_binding_generation":start + 2,"bindings":bindings,"unusable":[]})
    );
    let list = json!({"action":"github.bindings.list"});
    assert_eq!(
        f.send("github_read", list).await,
        json!({"result":{"generation":start + 2,"bindings":bindings,"unusable":[]}})
    );

    *v.grants_view.lock().unwrap() = Some(grants_view(8, &[]));
    watch.send(json!({"mode":"grants","generation":8,"kind":"changed","epoch":"00000000000000000000000000000000","seq":3})).await.unwrap();
    until(|| store.github_handle_for_repo(SECOND_REPO).unwrap().is_none()).await;
    assert_eq!(store.github_repo_binding_generation().unwrap(), start + 3);
    assert_eq!(v.grants_reads.load(Ordering::SeqCst), reads + 2);
    stop.send(()).await.unwrap();
    worker.await.unwrap();
}

/// The requests on workflow runs are newer than the carried vocabulary. Even a
/// bot that already holds the action gets a refusal that names the reason, and
/// the vault isn't asked for a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_request_names_its_own_permission_to_the_vault() {
    let f = Fixture::with_policy_and_actions(false, ready(1), &["cancel_workflow_run"]);
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    assert!(refresh(&f.state, f.vault.as_ref()));
    grants_token(&f);
    let request = json!({"action":"run cancel","repository":REPO,"target":{"run_id":123}});
    let reply = f.write("run-cancel", request).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    let calls = f.vault.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].1["action"], "github.actions.run.cancel");
    assert_eq!(calls[0].1["action_digest"], RUN_CANCEL_DIGEST);
    assert_eq!(f.transport.requests().len(), 1);
}

async fn grants_comment(f: &Fixture, nonce: &str) -> Value {
    f.send(
        "github",
        write_arguments(nonce, comment(), Some(&json!(COMMENT_DIGEST))),
    )
    .await
}

fn grants_token(f: &Fixture) {
    f.vault.action_capability.store(true, Ordering::SeqCst);
    let mut reply = vector("issue_none_kind");
    reply["result"]["mode"] = json!("grants");
    f.vault.set_token_reply(reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_absent_from_frozen_policy_mints_grants_tokens_for_covered_legs() {
    let f = Fixture::with_policy(false, ready(1));
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    assert!(refresh(&f.state, f.vault.as_ref()));
    assert_eq!(
        f.state
            .store()
            .github_policy_applied_version(AGENT)
            .unwrap(),
        None
    );
    grants_token(&f);
    // A null policy reply does not replace the frozen rule sets with an empty set.
    f.vault.active.reply(no_policy());
    assert!(refresh(&f.state, f.vault.as_ref()));
    let reply = grants_comment(&f, "grants-only-agent").await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    let calls = f.vault.calls();
    assert_eq!(
        calls,
        [(
            "credential.policy_token".into(),
            json!({
                "identity": IDENTITY, "service": "github", "kind": "add_issue_comment", "resource": REPO,
                "action": "comment", "action_digest": COMMENT_DIGEST,
            })
        )]
    );
    assert_eq!(f.transport.requests().len(), 1);
}

/// A new computer never had a signed policy. The vault's grants bind its bots,
/// and the carried vocabulary says which requests exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_any_signed_policy_the_vocabulary_serves_the_bots_the_vault_binds() {
    let f = Fixture::with_policy(true, no_policy());
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    grants_token(&f);
    assert!(refresh(&f.state, f.vault.as_ref()));
    let reply = f.write("no-policy-comment", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    for path in [
        "",
        "issues/42",
        "commits/6f1c2e0/status",
        "compare/main...topic",
    ] {
        let reply = f.read_root(path).await;
        assert_eq!(reply["result"]["status"], 200, "{path} {reply}");
    }
    let named: Vec<_> = f
        .vault
        .calls()
        .into_iter()
        .map(|(_, args)| {
            assert!(args.get("policy_version").is_none(), "{args}");
            args["action"].clone()
        })
        .collect();
    assert_eq!(
        json!(named),
        json!([
            "comment",
            "github.repo.get",
            "github.issue.get",
            "github.commit.status",
            "github.repo.read_other"
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_grants_startup_fence_refuses_read_and_write_until_a_successful_read() {
    let f = Fixture::with_policy(false, draft_policy());
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    assert!(refresh(&f.state, f.vault.as_ref()));

    let f = f.reopen();
    assert!(
        f.state
            .store()
            .github_handle_for_repo(REPO)
            .unwrap()
            .is_some(),
        "the stale binding survived restart"
    );
    *f.vault.active.grants_view.lock().unwrap() = None;
    *f.vault.active.reply.lock().unwrap() = Err(CkcredRouteError::NotSent);
    refresh(&f.state, f.vault.as_ref());
    let reply = grants_comment(&f, "wait-for-view").await;
    assert_eq!(
        reply["result"]["refusal_code"], "handle_credential_unresolvable{class: transient}",
        "{reply}"
    );
    assert_eq!(reply["result"]["retry_same_nonce"], true);
    assert_transient_code_read_refusal(
        f.send("github_read", read_arguments("", REPO_DIGEST)).await,
        true,
    );
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());

    grants_token(&f);
    f.vault.active.reply(draft_policy());
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    refresh(&f.state, f.vault.as_ref());
    let reply = grants_comment(&f, "wait-for-view").await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    let reply = f.send("github_read", read_arguments("", REPO_DIGEST)).await;
    assert_eq!(reply["result"]["status"], 200, "{reply}");
    assert_eq!(f.transport.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_suffix_reads_narrow_to_their_concrete_kinds() {
    let f = Fixture::with_policy(true, draft_policy());
    let sha = "a4ac141eb425b37be8767bec0288378eac16e9b5f1";
    for (path, query) in [
        (
            format!("commits/{sha}/check-runs"),
            json!({"filter":"latest"}),
        ),
        ("git/matching-refs/heads/feature/x".into(), json!({})),
        ("actions/runs/123/jobs".into(), json!({"per_page":"100"})),
        ("issues/7".into(), json!({})),
        ("pulls/8".into(), json!({})),
        ("actions/jobs/123".into(), json!({})),
    ] {
        let reply = f.read_repo(REPO, &path, query).await;
        assert!(reply.get("result").is_some(), "{path}: {reply}");
    }
    let refused = f.read_repo("org/other", "issues/7", json!({})).await;
    assert_eq!(refused["error"]["code"], "repository_not_visible");
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("github.commit.check_runs", 2),
            narrowed("github.git.matching_refs", 2),
            narrowed("github.actions.run.jobs", 2),
            narrowed("github.issue.get", 2),
            narrowed("github.pull_request.get", 2),
            narrowed("github.actions.job.get", 2),
        ]
    );
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":6,"broad":0,"without_action":{}})
    );
}

#[test]
fn draft_timeline_narrows_as_a_named_catalog_leg() {
    let f = Fixture::with_policy(true, draft_policy());
    let engine = &f.state.runtime.engine;
    let action = "github.issue_timeline.list";
    let request = plexus_core::AuthorizationRequest::new(
        "reserved:aft",
        "conn-react",
        action,
        json!({"owner":"org","repo":"repo","issue_number":7,"page":1}),
    );
    let dispatch = engine
        .authorize_and_dispatch_github_leg_for_test(request, AGENT, "app-fixture", REPO)
        .unwrap();
    assert!(
        matches!(
            dispatch.outcome,
            plexus_core::TransportOutcome::Completed { .. }
        ),
        "{:?}",
        dispatch.outcome
    );
    assert_eq!(f.vault.calls(), [narrowed(action, 2)]);
    let status = health(&f.state);
    assert_eq!(
        status["token_legs"],
        json!({"narrowed":1,"broad":0,"without_action":{"github.issue_timeline.list":1}})
    );
}

fn poll_actor_timeline(f: &Fixture) -> TriggerEvent {
    use plexus_core::{CatalogActionInput, GrantInput};

    const OWNER: &str = "operator";
    const FEED: &str = "poll_fixture_issues";
    const COMMENTS: &str = "poll_fixture_comments";
    const CONNECTION: &str = "poll-fixture";
    let store = f.state.store();
    let manifest = plexus_core::ingest_value(json!({
        "schema_version":1,"key":"poll_fixture","name":"Poll Fixture",
        "description":"Issue feed and comments for polling tests",
        "reuse_path":"mcp_direct","reuse_rationale":"in-process poll fixture",
        "tier":"S2","transport":{"kind":"mcp_remote","url":"https://example.invalid/mcp"},
        "auth":{"mode":"none"},"credential_bindings":[],
        "resource_filters":{"required":[],"optional":[],"write_enabling":[]},
        "actions_baseline":[
            {"name":FEED,"risk":"read","poll":{"item_kind":"issue","cursor_kind":"sync_token"}},
            {"name":COMMENTS,"risk":"read"}
        ],
        "defaults":{"ask_first_risk":[],"rate_limit":{"calls_per_min":30}},"availability":"ga"
    }))
    .unwrap();
    store
        .upsert_manifest(plexus_core::storage::CATALOG_PRINCIPAL, &manifest)
        .unwrap();
    store
        .insert_connection(OWNER, CONNECTION, "poll_fixture", "active", &json!({}))
        .unwrap();
    for (name, args) in [
        (
            FEED,
            json!({"owner":{"type":"string"},"repo":{"type":"string"},"sync_token":{"type":"string"}}),
        ),
        (
            COMMENTS,
            json!({"owner":{},"repo":{},"method":{},"issue_number":{},"perPage":{}}),
        ),
    ] {
        let schema = json!({"type":"object","properties":args});
        store
            .upsert_catalog_action(&CatalogActionInput {
                principal: OWNER.into(),
                connection_id: CONNECTION.into(),
                name: name.into(),
                title: None,
                schema_hash: plexus_core::jcs_sha256(&schema).unwrap(),
                schema,
                risk: "read".into(),
                severity: "S2".into(),
                ask_first: false,
                status: "active".into(),
                quarantine_reason: None,
                reconciliation: None,
            })
            .unwrap();
    }
    for (connection, actions) in [
        (CONNECTION, vec![FEED.into(), COMMENTS.into()]),
        ("conn-react", vec![ACTOR_TIMELINE_ACTION.into()]),
    ] {
        store
            .insert_grant(&GrantInput {
                grant_id: format!("poll-{connection}"),
                principal: OWNER.into(),
                connection_id: connection.into(),
                grantee_principal: OWNER.into(),
                risk_ceiling: "read".into(),
                action_selectors: actions,
                authority_kind: AUTHORITY_POLL.into(),
                expires_at: Some(i64::MAX / 2),
            })
            .unwrap();
    }
    let subscription = store
        .subscribe_with_cursor_state(
            OWNER,
            CONNECTION,
            FEED,
            30,
            &json!({}),
            &json!({"owner":"org","repo":"repo"}),
        )
        .unwrap()
        .unwrap()
        .subscription_id;
    store
        .set_subscription_actor_source(
            OWNER,
            &subscription,
            Some(&ActorSource {
                connection_id: CONNECTION.into(),
                action: COMMENTS.into(),
                methods: vec!["get_comments".into()],
            }),
        )
        .unwrap();
    f.transport
        .set_response_for_method(COMMENTS, "get_comments", MockResponse::Success(json!([])));
    f.transport.set_response_for_method(ACTOR_TIMELINE_ACTION, "", MockResponse::Success(json!([
        {"actor":{"login":"timeline-reviewer"},"event":"labeled","created_at":"2026-08-20T12:01:00Z"}
    ])));
    let poller = Poller::new(f.state.runtime.engine.clone());
    for (title, token) in [("before", "one"), ("after", "two")] {
        f.transport.set_response_for_method(
            FEED,
            "",
            MockResponse::Success(json!({
                "items":[{"id":"issue-17","number":17,"title":title}],"next_cursor":token
            })),
        );
        let result = poller.poll_once(OWNER, &subscription);
        assert!(
            matches!(result, PollCycle::Completed { inserted: 1, .. }),
            "{result:?}"
        );
        if title == "before" {
            // Put the previous observation before the timeline event without
            // relying on the clock at which the test happens to run.
            rusqlite::Connection::open(f.scratch.path()).unwrap().execute(
                "UPDATE trigger_events SET activity_at_ms=1787227200500 WHERE subscription_id=?1",
                [&subscription],
            ).unwrap();
            assert!(f.vault.calls().is_empty());
        }
    }
    store
        .list_events(OWNER, None, Some(&subscription))
        .unwrap()
        .into_iter()
        .find(|event| event.payload["title"] == "after")
        .unwrap()
}

fn name_the_timeline_action(args: &mut Value) {
    args["action"] = json!(ACTOR_TIMELINE_ACTION);
    args["action_digest"] =
        json!("aeabe3beee7581ebae14e88f4c932bc9b8e36191840c4c57548ddaf17e39cbf2");
}

#[test]
fn poll_actor_timeline_uses_only_the_narrowed_handle_token() {
    let f = issue_search_fixture();
    let event = poll_actor_timeline(&f);
    let (op, mut args) = narrowed(ACTOR_TIMELINE_ACTION, 6);
    name_the_timeline_action(&mut args);
    assert_eq!(f.vault.calls(), [(op, args)]);
    assert_eq!(event.actor_logins, Some(vec!["timeline-reviewer".into()]));
    let timeline = f
        .transport
        .requests()
        .into_iter()
        .find(|request| request.action == ACTOR_TIMELINE_ACTION)
        .unwrap();
    assert_eq!(
        timeline.args,
        json!({"owner":"org","repo":"repo","issue_number":17,"page":1,"per_page":100})
    );
}

#[test]
fn poll_actor_timeline_uncovered_kind_never_reads_a_credential() {
    let f = Fixture::new(true);
    let event = poll_actor_timeline(&f);
    assert_eq!(f.vault.calls(), []);
    assert_handle_read_not_sent(&f, &event);
}

fn assert_handle_read_not_sent(f: &Fixture, event: &TriggerEvent) {
    assert!(!f
        .transport
        .requests()
        .iter()
        .any(|request| request.action == ACTOR_TIMELINE_ACTION));
    assert_eq!(event.actor_logins, None);
    assert!(event.actor_unknown.is_some());
    let rows = f.state.store().list_audit("operator").unwrap();
    assert!(rows.iter().any(|row| {
        row.action.as_deref() == Some(ACTOR_TIMELINE_ACTION)
            && row.outcome.as_deref() == Some("not_sent")
            && row.reason_code == "handle_credential_unresolvable{class: transient}"
    }));
}

#[test]
fn poll_actor_timeline_requires_a_grants_token_without_an_applied_policy() {
    for token_is_grants in [true, false] {
        let policy = issue_search_policy(ready_for(6, "other-agent", "github_app:other-app", REPO));
        let f = Fixture::with_policy(false, policy);
        *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
        assert!(refresh(&f.state, f.vault.as_ref()));
        assert_eq!(
            f.state
                .store()
                .github_policy_applied_version(AGENT)
                .unwrap(),
            None
        );
        if token_is_grants {
            grants_token(&f);
        } else {
            f.vault.action_capability.store(true, Ordering::SeqCst);
        }
        let event = poll_actor_timeline(&f);
        let (op, mut args) = narrowed(ACTOR_TIMELINE_ACTION, 6);
        name_the_timeline_action(&mut args);
        args.as_object_mut().unwrap().remove("policy_version");
        assert_eq!(f.vault.calls(), [(op, args)]);
        if token_is_grants {
            assert_eq!(event.actor_logins, Some(vec!["timeline-reviewer".into()]));
            assert!(f
                .transport
                .requests()
                .iter()
                .any(|request| request.action == ACTOR_TIMELINE_ACTION));
        } else {
            assert_handle_read_not_sent(&f, &event);
        }
    }
}

#[test]
fn poll_actor_timeline_is_fenced_even_with_a_checked_and_applied_policy() {
    let f = issue_search_fixture();
    *f.vault.active.grants_view.lock().unwrap() = Some(grants_view(1, &[REPO]));
    assert!(refresh(&f.state, f.vault.as_ref()));
    let f = f.reopen();
    *f.vault.active.grants_view.lock().unwrap() = None;
    assert!(refresh(&f.state, f.vault.as_ref()));
    assert_eq!(health(&f.state)["version"], 6);
    assert!(f
        .state
        .store()
        .github_policy_applied_version(AGENT)
        .unwrap()
        .is_some());

    let event = poll_actor_timeline(&f);
    assert!(f.vault.calls().is_empty());
    assert_handle_read_not_sent(&f, &event);
}

fn issue_edit() -> Value {
    json!({"action":"issue edit","repository":REPO,"target":{"number":"42"},
        "body":{"title":"changed"},"author_scope":"own"})
}

fn comment() -> Value {
    json!({"action":"issue comment","repository":REPO,"target":{"number":"42"},
        "body":{"body":"verified"}})
}

fn narrowed(kind: &str, version: i64) -> (String, Value) {
    (
        "credential.policy_token".into(),
        json!({"identity":IDENTITY,"service":"github",
        "kind":kind,"resource":REPO,"policy_version":version}),
    )
}

fn issue_search_policy(mut reply: Value) -> Value {
    let mut policy: Value =
        serde_json::from_str(reply["result"]["policy_text"].as_str().unwrap()).unwrap();
    let mut rules: Value = serde_json::from_str(SEARCH_RULES).unwrap();
    rules["source"] = json!({"release":"cortexkit-defaults-2026.12.6",
        "sha256":format!("{:x}", Sha256::digest(SEARCH_RULES))});
    policy["rule_sets"]["github"] = rules;
    policy["bindings"][0]["resources"] = json!([REPO, SECOND_REPO]);
    let text = policy.to_string();
    reply["result"]["policy_sha256"] = json!(format!("{:x}", Sha256::digest(&text)));
    reply["result"]["policy_text"] = json!(text);
    reply
}

fn issue_search_fixture() -> Fixture {
    let reply = issue_search_policy(ready_for(6, AGENT, IDENTITY, REPO));
    let f = Fixture::with_policy_and_actions(true, reply, &[SEARCH_ACTION, SEARCH_KIND]);
    f.vault.action_capability.store(true, Ordering::Relaxed);
    for (repository, token) in [(REPO, "first-narrowed"), (SECOND_REPO, "second-narrowed")] {
        f.vault.repo_replies.lock().unwrap().insert(
            repository.into(),
            json!({"result":{
                "token":token,"expires_at_ms":4_102_444_800_000_i64,"repositories":[repository],
                "permissions":{"issues":"read","pull_requests":"read"}
            }}),
        );
    }
    f
}

fn search_mint(repository: &str) -> (String, Value) {
    let (op, mut args) = narrowed(SEARCH_KIND, 6);
    args["resource"] = json!(repository);
    args["action"] = json!(SEARCH_KIND);
    args["action_digest"] = json!(SEARCH_DIGEST);
    (op, args)
}

fn issue_search_page(total: usize, items: Value) -> MockResponse {
    MockResponse::Success(json!({"total_count":total,"incomplete_results":false,"items":items}))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automation_issue_search_mints_one_key_per_repository_and_merges_their_pages() {
    if !crate::tests::diagnostic_child() {
        return;
    }
    let f = issue_search_fixture();
    let item = |repository, id, created_at| {
        json!({"id":id,"created_at":created_at,
        "repository":{"full_name":repository}})
    };
    let date = |day| format!("2026-10-{day:02}T00:00:00Z");
    f.transport.set_response_sequence_for_method(
        SEARCH_ACTION,
        "",
        vec![
            issue_search_page(
                4,
                json!([
                    item(REPO, 10, date(2)),
                    item(REPO, 8, date(2)),
                    item(REPO, 2, date(1))
                ]),
            ),
            issue_search_page(
                3,
                json!([
                    item(SECOND_REPO, 5, date(3)),
                    item(SECOND_REPO, 10, date(2)),
                    item(SECOND_REPO, 11, date(2))
                ]),
            ),
        ],
    );
    let reply = f
        .send(
            "github_read",
            json!({"action":SEARCH_ACTION,"repository":[REPO,SECOND_REPO],
        "args":{"terms":"bug","page":2,"per_page":5}}),
        )
        .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let ids: Vec<_> = reply["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, [5, 11, 10, 8, 2]);
    assert_eq!(reply["result"]["total_count"], 5);
    assert_eq!(reply["result"]["incomplete"], true);
    assert_eq!(reply["result"]["incomplete_results"], true);
    assert_eq!(
        f.vault.calls(),
        [search_mint(REPO), search_mint(SECOND_REPO)]
    );
    assert_eq!(
        f.transport.authorization_headers(),
        [
            b"Bearer first-narrowed".to_vec(),
            b"Bearer second-narrowed".to_vec()
        ]
    );
    for (req, repository) in f.transport.requests().iter().zip([REPO, SECOND_REPO]) {
        assert_eq!(req.action, SEARCH_ACTION);
        assert_eq!(
            req.args,
            json!({"q":format!("bug sort:created-desc repo:{repository}"),
            "repositories":[REPO,SECOND_REPO],"terms":"bug"})
        );
    }
    let db = rusqlite::Connection::open(f.scratch.path()).unwrap();
    let reads: i64 = db
        .query_row("SELECT SUM(units) FROM github_bot_read_ledger", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(reads, 2);
    let status = health(&f.state);
    assert_eq!(
        status["token_legs"],
        json!({"narrowed":2,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automation_issue_search_refuses_if_a_later_mint_fails() {
    let f = issue_search_fixture();
    f.transport
        .set_response_for_method(SEARCH_ACTION, "", issue_search_page(0, json!([])));
    f.vault.repo_replies.lock().unwrap().insert(
        SECOND_REPO.into(),
        json!({"result":{"error":{
            "code":"policy_token_scope_unavailable", "class":"permanent"
        }}}),
    );
    let reply = f
        .send(
            "github_read",
            json!({"action":SEARCH_ACTION,"repository":[REPO,SECOND_REPO],"args":{}}),
        )
        .await;
    assert_eq!(
        f.vault.calls(),
        [search_mint(REPO), search_mint(SECOND_REPO)]
    );
    assert_eq!(
        f.transport.authorization_headers(),
        [b"Bearer first-narrowed".to_vec()]
    );
    assert_eq!(reply["error"]["code"], "read_dispatch_failed", "{reply}");
    assert_eq!(reply["error"]["transmission"], "not_sent");
    assert_eq!(
        reply["error"]["outcome"]["code"],
        "handle_credential_unresolvable{class: permanent}"
    );
    assert_eq!(reply["error"]["retryable"], false);
    assert!(reply.get("result").is_none(), "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_repository_issue_search_uses_the_same_narrowed_kind_as_bot_search() {
    let f = issue_search_fixture();
    f.transport
        .set_response_for_method(SEARCH_ACTION, "", issue_search_page(0, json!([])));
    f.transport.set_response_for_method(
        SEARCH_KIND,
        "",
        MockResponse::Success(json!({"status":200,
        "body":{"total_count":0,"incomplete_results":false,"items":[]},"next_page":null})),
    );
    let automation = f
        .send(
            "github_read",
            json!({"action":SEARCH_ACTION,"repository":[REPO],"args":{"terms":"bug"}}),
        )
        .await;
    let bot = f
        .send(
            "github_read",
            json!({"action":SEARCH_KIND,"repository":REPO,"action_digest":SEARCH_DIGEST,
        "args":{"q":"bug"}}),
        )
        .await;
    assert!(automation.get("result").is_some(), "{automation}");
    assert!(bot.get("result").is_some(), "{bot}");
    assert_eq!(f.vault.calls(), [search_mint(REPO), search_mint(REPO)]);
    assert_eq!(
        f.transport.authorization_headers(),
        vec![b"Bearer first-narrowed".to_vec(); 2]
    );
    assert_eq!(f.transport.requests()[0].args["q"], "bug repo:org/repo");
    assert_eq!(f.transport.requests()[1].args["q"], "bug repo:org/repo");
}

fn write_arguments(nonce: &str, request: Value, digest: Option<&Value>) -> Value {
    let mut args = json!({"op":"bot_request","request_nonce":nonce,"request":request});
    if let Some(digest) = digest {
        args["action_digest"] = digest.clone();
    }
    args
}

fn read_arguments(path: &str, digest: &str) -> Value {
    json!({"repository":REPO,"action":"github.repo.get","action_digest":digest,"args":{"path":path}})
}

fn assert_digest_write_refusal(reply: &Value) {
    assert_eq!(
        reply["result"],
        json!({
            "status":"refused", "refusal_code":"action_digest_unsupported",
            "code":"action_digest_unsupported", "transmission":"not_sent",
            "retryable":false, "retry_same_nonce":false
        })
    );
}

async fn assert_digest_refuses_before_claim(request: Value, digest: &str) {
    let f = Fixture::new(true);
    let nonce = "refused";
    let args = write_arguments(nonce, request, Some(&json!(digest)));
    let reply = f.send("github", args).await;
    assert_digest_write_refusal(&reply);
    assert!(f
        .state
        .store()
        .github_receipt(AGENT, nonce)
        .unwrap()
        .is_none());
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_mismatch_never_claims() {
    assert_digest_refuses_before_claim(comment(), WRONG_DIGEST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_unknown_action_never_claims() {
    let mut unknown = comment();
    unknown["action"] = json!("synthetic-unknown-action");
    assert_digest_refuses_before_claim(unknown, COMMENT_DIGEST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_uncovered_pre_read_never_claims() {
    assert_digest_refuses_before_claim(issue_edit(), ISSUE_EDIT_DIGEST).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_is_not_part_of_the_fingerprint_or_terminal_reply() {
    let f = Fixture::new(true);
    let legacy = f.write("legacy", comment()).await;
    assert_eq!(legacy["result"]["status"], "completed", "{legacy}");
    let checked = f
        .send(
            "github",
            write_arguments("checked", comment(), Some(&json!(COMMENT_DIGEST))),
        )
        .await;
    assert_eq!(
        serde_json::to_vec(&checked).unwrap(),
        serde_json::to_vec(&legacy).unwrap()
    );
    let store = f.state.store();
    let fingerprint = |nonce| {
        store
            .github_receipt(AGENT, nonce)
            .unwrap()
            .unwrap()
            .request_fingerprint
    };
    assert_eq!(fingerprint("checked"), fingerprint("legacy"));
    for digest in [json!(WRONG_DIGEST), Value::Null] {
        let replay = f
            .send(
                "github",
                write_arguments("legacy", comment(), Some(&digest)),
            )
            .await;
        assert_eq!(replay, legacy);
    }
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("add_issue_comment", 1),
            narrowed("add_issue_comment", 1)
        ]
    );
    assert_eq!(f.transport.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_malformed_refuses_by_field_on_writes_and_reads() {
    let f = Fixture::new(true);
    for digest in [
        json!("F".repeat(64)),
        json!({"authorization":"not a digest"}),
        Value::Null,
    ] {
        let reply = f
            .send(
                "github",
                write_arguments("malformed", comment(), Some(&digest)),
            )
            .await;
        assert_eq!(
            reply["result"]["refusal_code"], "invalid_request",
            "{reply}"
        );
        assert_eq!(reply["result"]["field"], "action_digest");
        assert_eq!(reply["result"]["transmission"], "not_sent");
        let mut read = read_arguments("", REPO_DIGEST);
        read["action_digest"] = digest;
        let reply = f.send("github_read", read).await;
        assert_eq!(
            reply["error"],
            json!({"code":"invalid_request","field":"action_digest","transmission":"not_sent"})
        );
    }
    assert!(f
        .state
        .store()
        .github_receipt(AGENT, "malformed")
        .unwrap()
        .is_none());
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_vault_capability_controls_pair_and_suffix_names_its_own_action() {
    for supported in [false, true] {
        let f = Fixture::new(true);
        f.vault
            .action_capability
            .store(supported, Ordering::Relaxed);
        for (path, action, digest) in [
            ("", "github.repo.get", REPO_DIGEST),
            ("issues/42", "github.issue.get", ISSUE_DIGEST),
        ] {
            let reply = f.send("github_read", read_arguments(path, digest)).await;
            assert_eq!(reply["result"]["status"], 200, "{reply}");
            let mut expected = narrowed(action, 1);
            if supported {
                expected.1["action"] = json!(action);
                expected.1["action_digest"] = json!(digest);
            }
            assert_eq!(f.vault.calls().last(), Some(&expected));
        }
        for path in ["issues/42", "not-a-vocabulary-path"] {
            let reply = f
                .send("github_read", read_arguments(path, REPO_DIGEST))
                .await;
            assert_eq!(
                reply["error"],
                json!({"code":"action_digest_unsupported","transmission":"not_sent","retryable":false})
            );
        }
        assert_eq!(f.vault.calls().len(), 2);
        assert_eq!(f.transport.requests().len(), 2);
    }
}

/// Automations' reactions and older callers send no digest. The request still
/// says what it does, so each key request names that action.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_a_digest_still_names_its_action_to_the_vault() {
    let active = ready_for(1, AGENT, IDENTITY, REPO);
    let f = Fixture::with_policy_and_actions(true, active, &["add_reaction"]);
    f.vault.action_capability.store(true, Ordering::Relaxed);
    for path in ["", "issues/42"] {
        let reply = f.read_root(path).await;
        assert_eq!(reply["result"]["status"], 200, "{reply}");
    }
    for (nonce, request) in [("no-digest-edit", issue_edit()), ("no-digest", comment())] {
        let reply = f.write(nonce, request).await;
        assert_eq!(reply["result"]["status"], "completed", "{reply}");
    }
    let reply = f
        .send("github_react", react("no-digest-react", "eyes"))
        .await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");

    let named: Vec<_> = f
        .vault
        .calls()
        .into_iter()
        .map(|(_, args)| {
            let digest = args["action_digest"].as_str().unwrap_or_default();
            assert_eq!(digest.len(), 64, "{args}");
            (args["kind"].clone(), args["action"].clone())
        })
        .collect();
    assert_eq!(
        json!(named),
        json!([
            ["github.repo.get", "github.repo.get"],
            ["github.issue.get", "github.issue.get"],
            ["github.issue.get", "issue_edit"],
            ["edit_issue", "issue_edit"],
            ["add_issue_comment", "comment"],
            ["add_reaction", "reaction"],
        ])
    );
    assert_eq!(health(&f.state)["token_legs"]["without_action"], json!({}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_vault_refusal_is_permanent_and_not_sent() {
    let f = Fixture::new(true);
    f.vault.action_capability.store(true, Ordering::Relaxed);
    let transcript: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/claustrum-broker-action/cases.json"
    ))
    .unwrap();
    let mismatch = transcript["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "issue_action_wrong_digest")
        .unwrap();
    f.vault.set_token_reply(mismatch["body"].clone());
    let write = f
        .send(
            "github",
            write_arguments("vault-refused", comment(), Some(&json!(COMMENT_DIGEST))),
        )
        .await;
    assert_digest_write_refusal(&write);
    let read = f.send("github_read", read_arguments("", REPO_DIGEST)).await;
    assert_eq!(
        read["error"],
        json!({"code":"action_digest_unsupported","transmission":"not_sent","retryable":false})
    );
    assert!(f.transport.requests().is_empty());
    assert_eq!(f.vault.calls().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn action_digest_reply_contract() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../plexus-core/tests/fixtures/gh_shim_wire/action-digest-replies");
    let regenerate = std::env::var("PLEXUS_REGENERATE_GH_ROUTE_REPLIES").as_deref() == Ok("1");
    if regenerate {
        std::fs::create_dir_all(&directory).unwrap();
    }
    let mut unknown_arguments = write_arguments(
        "contract-unknown-field",
        comment(),
        Some(&json!(COMMENT_DIGEST)),
    );
    unknown_arguments["unexpected"] = json!(true);
    for (name, tool, args, sent) in [
        (
            "bot-request-matching",
            "github",
            write_arguments("contract-matching", comment(), Some(&json!(COMMENT_DIGEST))),
            true,
        ),
        (
            "bot-request-mismatching",
            "github",
            write_arguments(
                "contract-mismatching",
                comment(),
                Some(&json!(WRONG_DIGEST)),
            ),
            false,
        ),
        (
            "bot-request-unknown-field",
            "github",
            unknown_arguments,
            false,
        ),
        (
            "github-read-matching",
            "github_read",
            read_arguments("", REPO_DIGEST),
            true,
        ),
        (
            "github-read-mismatching",
            "github_read",
            read_arguments("", WRONG_DIGEST),
            false,
        ),
    ] {
        let f = Fixture::new(true);
        let reply = f.send(tool, args.clone()).await;
        assert_eq!(
            f.transport.requests().len(),
            usize::from(sent),
            "{name}: {reply}"
        );
        if name == "bot-request-unknown-field" {
            assert_eq!(
                reply["error"],
                json!({"code":"invalid_request","field":"unexpected",
                    "reason":"unknown_field","transmission":"not_sent",
                    "retry_same_nonce":true}),
                "{reply}"
            );
            assert!(f
                .state
                .store()
                .github_receipt(AGENT, "contract-unknown-field")
                .unwrap()
                .is_none());
        } else {
            match (tool, sent) {
                ("github", true) => assert_eq!(reply["result"]["status"], "completed", "{reply}"),
                ("github", false) => assert_digest_write_refusal(&reply),
                (_, true) => assert_eq!(
                    reply["result"],
                    json!({"status":200,"body":{"ok":true},"next_page":null})
                ),
                (_, false) => assert_eq!(
                    reply["error"],
                    json!({"code":"action_digest_unsupported","transmission":"not_sent","retryable":false})
                ),
            }
        }
        let mut sample =
            json!({"name":name,"request":{"name":tool,"arguments":args},"reply":reply});
        sample.sort_all_objects();
        let rendered = serde_json::to_string_pretty(&sample).unwrap() + "\n";
        let path = directory.join(format!("{name}.json"));
        if regenerate {
            std::fs::write(path, rendered).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), rendered, "{name}");
        }
    }
}

fn assert_transient_code_read_refusal(reply: Value, retryable: bool) {
    assert_eq!(
        reply["error"],
        json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":retryable,
            "outcome":{"transmission":"not_sent","retryable":retryable,
                "code":"handle_credential_unresolvable{class: transient}",
                "message":"GitHub read dispatch did not complete"}}),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_missing_provider_refuses_without_vault_io() {
    let f = Fixture::with_credential_setup(true, ready_for(1, AGENT, IDENTITY, REPO), &[], false);
    assert_transient_code_read_refusal(f.read_root("").await, true);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_unapplied_policy_refuses_without_vault_io() {
    let f = Fixture::new(false);
    assert_transient_code_read_refusal(f.read_root("").await, true);
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_unmatched_suffix_refuses_without_vault_io() {
    let f = Fixture::with_policy(true, draft_policy());
    assert_transient_code_read_refusal(f.read_root("branches/main/protection").await, false);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_ambiguous_suffix_refuses_without_vault_io() {
    let mut reply = draft_policy();
    let mut policy: Value =
        serde_json::from_str(reply["result"]["policy_text"].as_str().unwrap()).unwrap();
    let kinds = policy["rule_sets"]["github"]["kinds"]
        .as_array_mut()
        .unwrap();
    let mut duplicate = kinds
        .iter()
        .find(|k| k["kind"] == "github.issue.get")
        .unwrap()
        .clone();
    duplicate["kind"] = json!("github.issue.other_get");
    kinds.push(duplicate);
    let text = policy.to_string();
    reply["result"]["policy_sha256"] = json!(format!("{:x}", Sha256::digest(&text)));
    reply["result"]["policy_text"] = json!(text);
    let f = Fixture::with_policy(true, reply);
    assert_transient_code_read_refusal(f.read_root("issues/42").await, false);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_unsupported_vault_refuses_after_policy_token_probe() {
    for code in ["unknown_method", "unsupported_method"] {
        let f = Fixture::new(true);
        f.vault.set_token_reply(json!({"code":code}));
        assert_transient_code_read_refusal(f.read_root("").await, true);
        assert_eq!(f.vault.calls(), [narrowed("github.repo.get", 1)]);
        assert!(f.transport.requests().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_read_bulk_reply_contract() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../plexus-core/tests/fixtures/gh_shim_wire/policy-token-refusals-v1");
    let regenerate = std::env::var("PLEXUS_REGENERATE_GH_ROUTE_REPLIES").as_deref() == Ok("1");
    for (name, apply, path) in [
        ("unmatched-suffix", true, "branches/main/protection"),
        ("policy-not-applied", false, ""),
    ] {
        let f = Fixture::with_policy(apply, draft_policy());
        let request = json!({"method":"github.read.bulk","params":{
            "action":"github.repo.get","repository":REPO,"args":{"path":path,"query":{}}
        }});
        let body = crate::github_react_tests::send_github_request(
            &f.state,
            "aft",
            Some(stamp(true, false)),
            request.clone(),
        )
        .await;
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_transient_code_read_refusal(reply.clone(), !apply);
        assert!(f.vault.calls().is_empty());
        assert!(f.transport.requests().is_empty());
        let mut sample = json!({"name":name,"request":request,"reply":reply});
        sample.sort_all_objects();
        let rendered = serde_json::to_string_pretty(&sample).unwrap() + "\n";
        let path = directory.join(format!("{name}.json"));
        if regenerate {
            std::fs::write(path, rendered).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), rendered, "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_token_cutover_never_requests_scoped_app_credentials() {
    let f = Fixture::new(false);
    let _ = f.write("unapplied", issue_edit()).await;
    let _ = f.read_root("").await;
    let _ = f.read_root("issues/42").await;
    f.state.store().set_github_policy_apply(true).unwrap();
    assert!(refresh(&f.state, f.vault.as_ref()));
    assert_eq!(
        f.write("applied", issue_edit()).await["result"]["status"],
        "completed"
    );
    for (op, args) in f.vault.calls() {
        assert!(
            !(op == "credential.get_scoped"
                && args["credential_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("github_app:"))),
            "bot requested a scoped App credential: {args}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_agent_refuses_bot_legs_after_restart_without_active_policy() {
    let f = Fixture::new(true);
    f.restart_without_active_policy();
    let reads_before = f.vault.active.calls();

    let reply = f.write("restart-no-policy", comment()).await;
    assert_eq!(
        reply["result"],
        json!({"status":"refused",
            "refusal_code":"handle_credential_unresolvable{class: transient}",
            "retry_same_nonce":true}),
        "{reply}"
    );
    f.assert_reader_woken().await;
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    f.assert_reader_woken().await;
    assert_eq!(f.vault.active.calls(), reads_before);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unapplied_agent_refuses_bot_legs_without_active_policy() {
    let f = Fixture::new(false);
    f.restart_without_active_policy();
    let reply = f.write("restart-unapplied", comment()).await;
    assert_eq!(
        reply["result"],
        json!({"status":"refused",
        "refusal_code":"handle_credential_unresolvable{class: transient}",
        "retry_same_nonce":true}),
        "{reply}"
    );
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":0,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_write_leg_uses_its_own_policy_kind() {
    let f = Fixture::new(true);
    let reply = f.write("issue-edit", issue_edit()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(
        f.transport
            .requests()
            .iter()
            .map(|r| r.action.as_str())
            .collect::<Vec<_>>(),
        ["github.issue.get", "edit_issue"]
    );
    assert_eq!(
        f.vault.calls(),
        [narrowed("github.issue.get", 1), narrowed("edit_issue", 1)]
    );
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":2,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_agent_still_narrows_when_automatic_apply_is_disabled() {
    let f = Fixture::new(true);
    f.state.store().set_github_policy_apply(false).unwrap();
    let reply = f.write("apply-disabled", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(f.vault.calls(), [narrowed("add_issue_comment", 1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repo_get_root_uses_its_kind_and_a_v1_suffix_uses_its_matching_kind() {
    let f = Fixture::new(true);
    for path in ["issues/42", "", ""] {
        let reply = f.read_root(path).await;
        assert!(reply.get("result").is_some(), "{reply}");
    }
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("github.issue.get", 1),
            narrowed("github.repo.get", 1),
            narrowed("github.repo.get", 1)
        ]
    );
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":3,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_token_scope_unavailable_is_a_non_retryable_bot_read() {
    let f = Fixture::new(true);
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"policy_token_scope_unavailable", "class":"permanent"
    }}}));
    let body = send(
        &f.state,
        "aft",
        Some(stamp(true, false)),
        "github_read",
        json!({"repository":REPO,"action":"github.repo.get","args":{"path":"issues/42","query":{}}}),
    )
    .await;
    let reply: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(f.vault.calls(), [narrowed("github.issue.get", 1)]);
    assert!(f.transport.requests().is_empty());
    assert_eq!(reply["error"]["code"], "read_dispatch_failed");
    assert_eq!(reply["error"]["transmission"], "not_sent");
    assert_eq!(
        reply["error"]["outcome"]["code"],
        "handle_credential_unresolvable{class: permanent}"
    );
    assert_eq!(reply["error"]["retryable"], false, "{reply}");
    assert_eq!(reply["error"]["outcome"]["retryable"], false, "{reply}");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/github-read-bot/refused-policy-token-scope-unavailable.reply.json");
    if std::env::var("PLEXUS_REGENERATE_BOT_READ_VECTORS").as_deref() == Ok("1") {
        let text = format!("{}\n", serde_json::to_string_pretty(&reply).unwrap());
        std::fs::write(path, text).unwrap();
    } else {
        let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(body, serde_json::to_vec(&expected).unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_paused_is_a_retryable_bot_read() {
    let f = Fixture::new(true);
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"grant_paused", "class":"transient", "mode":"grants"
    }}}));
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    assert_eq!(f.vault.calls(), [narrowed("github.issue.get", 1)]);
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_action_required_log_fixture() {
    if !crate::tests::diagnostic_child() {
        return;
    }
    let f = Fixture::new(true);
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"action_required", "class":"permanent", "mode":"grants"
    }}}));
    for path in ["issues/42", ""] {
        let reply = f.read_root(path).await;
        assert_eq!(
            reply["error"],
            json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":false,
                "outcome":{"transmission":"not_sent","retryable":false,
                    "code":"handle_credential_unresolvable{class: permanent}",
                    "message":"GitHub read dispatch did not complete"}})
        );
    }
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("github.issue.get", 1),
            narrowed("github.repo.get", 1)
        ]
    );
    assert!(f.transport.requests().is_empty());
}

#[test]
fn grants_action_required_warns_once_and_keeps_permanent_read_refusal() {
    let stderr = crate::tests::module_diagnostic_output(
        "agent_policy::tests::token_tests::grants_action_required_log_fixture",
    );
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("vault requires an action binding"))
        .collect();
    assert_eq!(lines.len(), 1, "{stderr}");
    crate::test_logging::assert_diagnostic(
        lines[0],
        cortexkit_log::ParsedLevel::Warn,
        "plexus.governance",
        "vault requires an action binding code=action_required permission_kind=github.issue.get",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn narrowed_refusal_log_fixture() {
    if !crate::tests::diagnostic_child() {
        return;
    }
    let f = Fixture::new(true);
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"not_installed", "class":"permanent", "message":"vault-message-canary"
    }}}));
    for _ in 0..2 {
        let reply = f.read_repo(REPO, "issues/42", json!({})).await;
        assert_eq!(
            reply["error"],
            json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":false,
                "outcome":{"transmission":"not_sent","retryable":false,
                    "code":"handle_credential_unresolvable{class: permanent}",
                    "message":"GitHub read dispatch did not complete"}})
        );
    }
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("github.issue.get", 1),
            narrowed("github.issue.get", 1)
        ]
    );
    assert!(f.transport.requests().is_empty());
    let rows = f.state.store().list_audit("operator").unwrap();
    let denials: Vec<_> = rows
        .iter()
        .filter(|row| row.outcome.as_deref() == Some("not_sent"))
        .collect();
    assert_eq!(denials.len(), 2);
    for row in denials {
        assert_eq!(row.action.as_deref(), Some("github.repo.get"));
        assert_eq!(
            row.reason_code,
            "handle_credential_unresolvable{class: permanent}"
        );
    }
}

#[test]
fn narrowed_vault_refusal_is_logged_once_without_changing_the_read_refusal() {
    let fixture = "agent_policy::tests::token_tests::narrowed_refusal_log_fixture";
    let stderr = crate::tests::module_diagnostic_output(fixture);
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("GitHub bot credential refused"))
        .collect();
    assert_eq!(lines.len(), 1, "{stderr}");
    crate::test_logging::assert_diagnostic(
        lines[0],
        cortexkit_log::ParsedLevel::Warn,
        "plexus.governance",
        "GitHub bot credential refused app_handle_id=app-fixture action=github.repo.get policy_kind=github.issue.get repository=org/repo key_path_mode=narrowed operation=credential.policy_token vault_refusal_code=not_installed vault_class=permanent refusal_count=1",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn different_kinds_log_separately_fixture() {
    if !crate::tests::diagnostic_child() {
        return;
    }
    let f = Fixture::new(true);
    f.vault.set_token_reply(json!({"result":{"error":{
        "code":"not_installed", "class":"permanent", "message":"vault-message-canary"
    }}}));
    // Two github.repo.get reads on the same repository with different policy
    // kinds: a suffix read selects github.issue.get while the root read uses
    // the github.repo.get kind itself. Both vault refusals share the code and
    // class, so only the kind separates their rate-limit keys.
    for path in ["issues/42", ""] {
        let reply = f.read_repo(REPO, path, json!({})).await;
        assert_eq!(
            reply["error"],
            json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":false,
                "outcome":{"transmission":"not_sent","retryable":false,
                    "code":"handle_credential_unresolvable{class: permanent}",
                    "message":"GitHub read dispatch did not complete"}})
        );
    }
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("github.issue.get", 1),
            narrowed("github.repo.get", 1)
        ]
    );
    assert!(f.transport.requests().is_empty());
}

#[test]
fn different_policy_kinds_are_logged_separately_within_the_minute() {
    let stderr = crate::tests::module_diagnostic_output(
        "agent_policy::tests::token_tests::different_kinds_log_separately_fixture",
    );
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("GitHub bot credential refused"))
        .collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    for (line, kind) in lines
        .into_iter()
        .zip(["github.issue.get", "github.repo.get"])
    {
        crate::test_logging::assert_diagnostic(
            line,
            cortexkit_log::ParsedLevel::Warn,
            "plexus.governance",
            &format!("GitHub bot credential refused app_handle_id=app-fixture action=github.repo.get policy_kind={kind} repository=org/repo key_path_mode=narrowed operation=credential.policy_token vault_refusal_code=not_installed vault_class=permanent refusal_count=1"),
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_agent_refuses_while_a_newer_checked_policy_is_pending() {
    let f = Fixture::new(true);
    f.vault.active.reply(ready_for(2, AGENT, IDENTITY, REPO));
    f.state.health.agent_policy.lock().unwrap().observe(
        read_active(f.vault.as_ref()),
        read_catalog(&f.state).as_ref(),
    );
    assert_eq!(health(&f.state)["version"], 2);
    assert_eq!(health(&f.state)["apply"]["applied_version"], 1);
    assert_transient_code_read_refusal(f.read_root("").await, true);
    f.assert_reader_woken().await;
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    f.assert_reader_woken().await;
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_agent_refuses_when_checked_policy_no_longer_serves_the_kind() {
    let f = Fixture::new(true);
    {
        let mut snapshot = f.state.health.agent_policy.lock().unwrap();
        let checked = snapshot.checked.as_mut().unwrap();
        checked.github = check_github(&checked.active.policy, &[]);
    }

    assert_transient_code_read_refusal(f.read_root("").await, false);
    f.assert_reader_woken().await;
    assert_transient_code_read_refusal(f.read_root("issues/42").await, false);
    f.assert_reader_woken().await;
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_applied_policy_store_never_falls_back_to_broad() {
    let f = Fixture::new(false);
    f.restart_without_active_policy();
    rusqlite::Connection::open(f.scratch.path())
        .unwrap()
        .execute("DROP TABLE policy_applied", [])
        .unwrap();

    assert_transient_code_read_refusal(f.read_root("").await, true);
    f.assert_reader_woken().await;
    assert_transient_code_read_refusal(f.read_root("issues/42").await, true);
    f.assert_reader_woken().await;
    assert!(f.vault.calls().is_empty());
    assert!(f.transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_and_route_refusals_stop_the_leg_without_broad_fallback() {
    let f = Fixture::new(true);
    for (name, class, retry) in [
        ("issue_ungranted", "permanent", false),
        ("issue_wrong_service", "permanent", false),
        (
            "issue_unbound_resource_without_approval",
            "permanent",
            false,
        ),
        ("issue_no_approval_members", "permanent", false),
        ("issue_policy_changed", "permanent", false),
        ("issue_store_error", "transient", true),
        ("issue_provider_error", "transient", true),
        ("issue_needs_reauth", "auth_required", false),
        ("issue_retired", "auth_required", false),
        ("issue_deleted_record", "permanent", false),
        ("issue_record_changed_twice", "transient", true),
        ("issue_old_policy_without_proof", "transient", true),
        ("route-unavailable", "transient", true),
    ] {
        if name == "route-unavailable" {
            *f.vault.reply.lock().unwrap() = Err(CkcredRouteError::OutcomeUnknown);
        } else {
            f.vault.set_token_reply(vector(name));
        }
        let code = format!("handle_credential_unresolvable{{class: {class}}}");
        let reply = f.write(name, comment()).await;
        assert_eq!(
            reply["result"],
            json!({"status":"refused","refusal_code":code,
            "retry_same_nonce":retry}),
            "{name}: {reply}"
        );
        let reply = f.read_root("").await;
        assert_eq!(
            reply["error"],
            json!({"code":"read_dispatch_failed","transmission":"not_sent","retryable":retry,
            "outcome":{"transmission":"not_sent","code":code,"retryable":retry,"message":"GitHub read dispatch did not complete"}}),
            "{name}: {reply}"
        );
    }
    assert!(f.transport.requests().is_empty());
    let expected: Vec<_> = (0..13)
        .flat_map(|_| {
            [
                narrowed("add_issue_comment", 1),
                narrowed("github.repo.get", 1),
            ]
        })
        .collect();
    assert_eq!(f.vault.calls(), expected);
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":0,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_record_uses_the_retried_narrowed_token_for_the_leg() {
    let f = Fixture::new(true);
    f.vault
        .set_token_reply(vector("issue_record_replaced_during_mint"));
    let reply = f.write("record-replaced", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(f.vault.calls(), [narrowed("add_issue_comment", 1)]);
    let requests = f.transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "add_issue_comment");
    assert_eq!(
        f.transport.authorization_headers(),
        [b"Bearer fixture-token-6".to_vec()]
    );
    assert_eq!(
        health(&f.state)["token_legs"],
        json!({"narrowed":1,"broad":0,"without_action":{}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_version_refusal_wakes_policy_reread_and_releases_the_nonce() {
    let f = Fixture::new(true);
    let (stop, rx) = mpsc::channel(1);
    let worker = spawn(
        f.state.clone(),
        rx,
        Arc::clone(&f.state.health.agent_policy_wakes),
    );
    until(|| !f.vault.active.watches.lock().unwrap().is_empty()).await;
    let calls_before = f.vault.active.calls();
    f.vault.active.reply(ready_for(2, AGENT, IDENTITY, REPO));
    f.vault
        .set_token_reply(vector("issue_old_policy_without_proof"));
    let reply = f.write("retry-after-policy", comment()).await;
    assert_eq!(reply["result"]["retry_same_nonce"], true, "{reply}");
    assert!(f.transport.requests().is_empty());
    until(|| health(&f.state)["apply"]["applied_version"] == 2).await;
    assert_eq!(f.vault.active.calls(), calls_before + 1);
    f.vault.set_token_reply(vector("issue_none_kind"));
    let reply = f.write("retry-after-policy", comment()).await;
    assert_eq!(reply["result"]["status"], "completed", "{reply}");
    assert_eq!(
        f.vault.calls(),
        [
            narrowed("add_issue_comment", 1),
            narrowed("add_issue_comment", 2)
        ]
    );
    assert_eq!(f.transport.requests().len(), 1);
    stop.send(()).await.unwrap();
    worker.await.unwrap();
}
