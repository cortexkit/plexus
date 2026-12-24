use super::{
    followup::{bot_request, bot_stamp, bot_write_fixture},
    *,
};
use cortexkit_role_agent_data::busy::BusyState;
use plexus_core::{
    agent_registry::{AgentLookup, AgentRegistry, BotResidence},
    github::credential::test_support::ScriptedPolicyToken,
    ResolvedCredential, Transport, TransportRequest, TransportResponse,
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Pause {
    entered: mpsc::SyncSender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

impl Pause {
    fn new() -> (Self, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (resume, resume_rx) = mpsc::sync_channel(1);
        (
            Self {
                entered,
                resume: Mutex::new(resume_rx),
            },
            entered_rx,
            resume,
        )
    }

    fn block(&self) {
        self.entered.send(()).unwrap();
        self.resume
            .lock()
            .unwrap()
            .recv_timeout(crate::bounded::HANG_GUARD)
            .unwrap();
    }
}

struct PausedResidence {
    armed: Arc<AtomicBool>,
    pause: Pause,
}

impl AgentRegistry for PausedResidence {
    fn lookup(&self, _: &str) -> AgentLookup {
        AgentLookup::Known
    }

    fn bot_residence(&self, _: &str) -> BotResidence {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.pause.block();
        }
        BotResidence::Local
    }
}

async fn at_barrier(entered: mpsc::Receiver<()>) {
    tokio::task::spawn_blocking(move || entered.recv_timeout(crate::bounded::HANG_GUARD).unwrap())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_change_during_final_residence_lookup_stops_a_minted_write() {
    let (state, store, transport, _scratch) = bot_write_fixture("allow");
    let reply = edit_during_minted_write(state, || {
        store
            .set_policy("direct", CONNECTION, "add_reaction", "block", None)
            .unwrap();
    })
    .await;
    assert_eq!(reply["result"]["status"], "refused", "{reply}");
    assert!(transport.requests().is_empty());
}

struct Installed;

impl plexus_core::github::control::InstallationReader for Installed {
    fn repositories(
        &self,
        _: &str,
    ) -> Result<plexus_core::credentials::InstallationRepositories, String> {
        Ok(plexus_core::credentials::InstallationRepositories::selected(["o/x"]))
    }
}

/// The write has its token when the vault's list replaces the bot. With the same
/// slug the new bot even has the old one's connection and handle id, and with a
/// new card the same repository.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_of_a_replaced_bot_is_refused_before_it_is_sent() {
    use plexus_core::github::control::{AttestedApp, AttestedImport};
    for slug in ["app-new", "app-x"] {
        let (state, store, transport, _scratch) = bot_write_fixture("allow");
        let reply = edit_during_minted_write(state, || {
            let (old, _) = store.github_handle_and_bindings("app-x").unwrap().unwrap();
            let app = AttestedApp {
                slug,
                agent: AGENT,
                app_id: 2,
            };
            let imported = app.replace(&store, &Installed, 2, &|| true, &old);
            assert!(matches!(
                imported,
                Ok(AttestedImport::Imported { proven: true })
            ));
            store.bind_github_repo("o/x", slug).unwrap();
        })
        .await;
        assert_eq!(reply["result"]["status"], "refused", "{reply}");
        assert!(transport.requests().is_empty(), "{slug}");
        let (new, bound) = store.github_handle_and_bindings(slug).unwrap().unwrap();
        assert_eq!((new.app_id, bound), (2, vec!["o/x".to_owned()]));
    }
}

async fn edit_during_minted_write(
    mut state: Arc<crate::ModuleState>,
    edit: impl FnOnce(),
) -> Value {
    let armed = Arc::new(AtomicBool::new(false));
    let (pause, entered, resume) = Pause::new();
    let registry = Arc::new(PausedResidence {
        armed: armed.clone(),
        pause,
    });
    let runtime = &mut Arc::get_mut(&mut state).unwrap().runtime;
    runtime.agent_registry = registry.clone();
    runtime.engine = runtime
        .engine
        .clone()
        .with_github_agent_registry(registry)
        .with_test_github_policy_tokens(ScriptedPolicyToken(move || {
            armed.store(true, Ordering::SeqCst);
            Ok(ResolvedCredential::anonymous())
        }));
    let inflight = tokio::spawn(async move {
        send_bound(
            &state,
            "aft",
            Some(bot_stamp()),
            &bot_request("change-after-mint"),
        )
        .await
    });
    at_barrier(entered).await;
    edit();
    resume.send(()).unwrap();
    serde_json::from_slice(&inflight.await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn narrower_connection_filters_during_residence_lookup_stop_a_minted_write() {
    let (state, store, transport, _scratch) = bot_write_fixture("allow");
    store.bind_github_repo("o/y", "app-x").unwrap();
    let before = store
        .connection("direct", CONNECTION)
        .unwrap()
        .unwrap()
        .generation;
    let reply = edit_during_minted_write(state, || {
        let filters = json!({"values":{"owner":["o"],"repo":["y"]},"write_enabling":["repo"]});
        assert!(matches!(
            store
                .configure_connection_filters_if_admin("direct", CONNECTION, "direct", &filters)
                .unwrap(),
            plexus_core::ConfigureOutcome::Configured(_)
        ));
        assert!(
            store
                .connection("direct", CONNECTION)
                .unwrap()
                .unwrap()
                .generation
                > before
        );
        assert!(store.github_handle_for_repo("o/x").unwrap().is_some());
    })
    .await;
    assert_eq!(reply["result"]["status"], "refused", "{reply}");
    assert!(transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_matching_grant_cannot_cover_revocation_of_the_pinned_grant() {
    let (state, store, transport, _scratch) = bot_write_fixture("allow");
    store
        .insert_grant(&plexus_core::GrantInput {
            grant_id: "read-only-reaction-selector".into(),
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            grantee_principal: "reserved:aft".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["add_reaction".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    let reply = edit_during_minted_write(state, || {
        assert!(store
            .revoke_grant("direct", "github-import:app-x:aft")
            .unwrap());
        assert!(store
            .grant_by_id("direct", "read-only-reaction-selector")
            .unwrap()
            .is_some());
    })
    .await;
    assert_eq!(reply["result"]["status"], "refused", "{reply}");
    assert!(transport.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_pinned_grant_must_cover_the_current_catalog_risk() {
    let (state, store, transport, scratch) = bot_write_fixture("allow");
    let before = store
        .connection("direct", CONNECTION)
        .unwrap()
        .unwrap()
        .generation;
    let reply = edit_during_minted_write(state, || {
        // A reviewed risk change updates the catalog independently of the connection.
        assert_eq!(rusqlite::Connection::open(&scratch).unwrap().execute("UPDATE catalog_actions SET risk='destructive',generation=generation+1 WHERE connection_id=?1 AND name='add_reaction'", [CONNECTION]).unwrap(), 1);
        assert_eq!(store.connection("direct", CONNECTION).unwrap().unwrap().generation, before);
    }).await;
    assert_eq!(reply["result"]["status"], "refused", "{reply}");
    assert!(transport.requests().is_empty());
}

struct PausedTransport {
    pause: Pause,
    mock: Arc<plexus_core::MockTransport>,
}

impl Transport for PausedTransport {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.pause.block();
        self.mock.dispatch(request, credential)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_at_the_transport_edge_blocks_the_cut_until_it_settles() {
    use plexus_core::storage::github_store::GithubGovernanceSeams;
    use plexus_core::{GovernanceEngine, StubCredentialSource, TransportOutcome};
    let (_, store, mock, _scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
    let (pause, entered, resume) = Pause::new();
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::default()),
        Arc::new(PausedTransport { pause, mock }),
    )
    .with_governance_seams(Arc::new(GithubGovernanceSeams {
        store: store.clone(),
        credential_provider: Some(crate::test_fixtures::anonymous_handle_credentials()),
    }))
    .with_test_github_policy_tokens(ScriptedPolicyToken(|| Ok(ResolvedCredential::anonymous())));
    let reservation = engine.authorize(generic_handle_read()).unwrap();
    let inflight =
        tokio::task::spawn_blocking(move || engine.revalidate_and_dispatch(&reservation));
    at_barrier(entered).await;
    let peers = PeersFixture::default();
    let busy: BusyReply = accepted(
        &store,
        &peers,
        Op::Busy,
        &json!({"refs":[{"ref_kind":"agent","ref":AGENT}]}),
    )
    .await;
    assert_eq!(busy.refs[0].state, BusyState::Busy);
    let refusal = run(&store, &peers, Op::Prepare, &scope_cut())
        .await
        .unwrap_err();
    assert_eq!(refusal.code, RefusalCode::Busy);
    assert_eq!(refusal.detail.unwrap()["refs"][0]["ref"], AGENT);
    assert!(store.github_bot_move_gate(AGENT).unwrap().is_none());
    resume.send(()).unwrap();
    assert!(matches!(
        inflight.await.unwrap().outcome,
        TransportOutcome::Completed { .. }
    ));
    let _: PrepareReply = accepted(&store, &peers, Op::Prepare, &scope_cut()).await;
}

/// A transport whose connection is busy: the call waits, and only then asks
/// whether it may still go out.
struct BusyConnection {
    pause: Pause,
    mock: Arc<plexus_core::MockTransport>,
}

impl Transport for BusyConnection {
    fn dispatch_after_check(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
        _github_facade: bool,
        before_send: &mut plexus_core::transport::BeforeSend<'_>,
    ) -> TransportResponse {
        self.pause.block();
        if before_send() {
            self.mock.dispatch(request, credential)
        } else {
            TransportResponse::transient_not_sent()
        }
    }

    fn dispatch(&self, _: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
        unreachable!("governance dispatches with a check")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bot_that_moves_away_while_its_call_waits_for_the_connection_sends_nothing() {
    use plexus_core::storage::github_store::GithubGovernanceSeams;
    use plexus_core::{GovernanceEngine, StubCredentialSource, TransportOutcome};
    for moves in [true, false] {
        let (_, store, mock, _scratch) =
            crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
        let (pause, entered, resume) = Pause::new();
        let local = Arc::new(AtomicBool::new(true));
        let engine = GovernanceEngine::new(
            store.clone(),
            Arc::new(StubCredentialSource::default()),
            Arc::new(BusyConnection {
                pause,
                mock: mock.clone(),
            }),
        )
        .with_governance_seams(Arc::new(GithubGovernanceSeams {
            store: store.clone(),
            credential_provider: Some(crate::test_fixtures::anonymous_handle_credentials()),
        }))
        .with_github_agent_registry(Arc::new(Residence(local.clone())))
        .with_test_github_policy_tokens(ScriptedPolicyToken(
            || Ok(ResolvedCredential::anonymous()),
        ));
        let reservation = engine.authorize(generic_handle_read()).unwrap();
        let inflight =
            tokio::task::spawn_blocking(move || engine.revalidate_and_dispatch(&reservation));
        at_barrier(entered).await;
        local.store(!moves, Ordering::SeqCst);
        resume.send(()).unwrap();
        let outcome = inflight.await.unwrap();
        if moves {
            assert!(
                matches!(&outcome.outcome, TransportOutcome::NotSent { code, .. } if code == "agent_moved"),
                "{outcome:?}"
            );
            assert!(mock.requests().is_empty());
        } else {
            assert!(
                matches!(outcome.outcome, TransportOutcome::Completed { .. }),
                "{outcome:?}"
            );
            assert_eq!(mock.requests().len(), 1);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_and_deny_recheck_admin_after_the_residence_lookup() {
    for approve in [true, false] {
        let (state, store, transport, scratch) = bot_write_fixture("ask_first");
        let reply: Value = serde_json::from_slice(
            &send_bound(
                &state,
                "aft",
                Some(bot_stamp()),
                &bot_request("revoke-admin-while-deciding"),
            )
            .await,
        )
        .unwrap();
        assert_eq!(reply["result"]["status"], "pending_approval", "{reply}");
        let id = reply["result"]["action_request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (pause, entered, resume) = Pause::new();
        let engine = state
            .runtime
            .engine
            .clone()
            .with_github_agent_registry(Arc::new(PausedResidence {
                armed: Arc::new(AtomicBool::new(true)),
                pause,
            }));
        let inflight = tokio::task::spawn_blocking({
            let id = id.clone();
            move || {
                if approve {
                    engine.approve_request("direct", &id, "direct").map(|_| ())
                } else {
                    engine.deny_request("direct", &id, "direct").map(|_| ())
                }
            }
        });
        at_barrier(entered).await;
        assert!(store.revoke_grant("direct", "test-admin").unwrap());
        resume.send(()).unwrap();
        assert_eq!(
            inflight.await.unwrap().unwrap_err().reason_code(),
            "connection_admin_required",
            "approve={approve}"
        );
        let status: String = rusqlite::Connection::open(&scratch)
            .unwrap()
            .query_row(
                "SELECT status FROM action_requests WHERE request_id=?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "pending");
        assert!(transport.requests().is_empty());
    }
}

struct Residence(Arc<AtomicBool>);

impl AgentRegistry for Residence {
    fn lookup(&self, _: &str) -> AgentLookup {
        AgentLookup::Known
    }

    fn bot_residence(&self, _: &str) -> BotResidence {
        if self.0.load(Ordering::SeqCst) {
            BotResidence::Local
        } else {
            BotResidence::Remote(None)
        }
    }
}

#[test]
fn authorizing_a_nonresident_handle_cannot_file_a_consent_card() {
    let (state, store, _transport, scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
    store
        .set_policy(
            "direct",
            CONNECTION,
            "github.issue_comments.list",
            "ask_first",
            None,
        )
        .unwrap();
    let local = Arc::new(AtomicBool::new(false));
    let scope = crate::CallScope::from_stamp(&bot_stamp());
    let engine = state
        .runtime
        .engine
        .clone()
        .with_github_agent_registry(Arc::new(Residence(local.clone())))
        .with_scope_reader(crate::consent_test_support::live_reader(scope.clone()))
        .with_consent_cards(crate::consent_test_support::pending_cards());
    let request = generic_handle_read().with_scope_attribution_only(scope);
    assert_eq!(
        engine.authorize(request.clone()).unwrap_err().reason_code(),
        "agent_moved"
    );
    let db = rusqlite::Connection::open(&scratch).unwrap();
    let count = || {
        db.query_row(
            "SELECT count(*) FROM action_requests WHERE elicitation_id IS NOT NULL",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(count(), 0);
    local.store(true, Ordering::SeqCst);
    let local = engine.authorize(request);
    assert!(
        matches!(local, Err(plexus_core::Denial::ActionRequestCreated { .. })),
        "{local:?}"
    );
    assert_eq!(count(), 1);
}

#[test]
fn retrying_a_keyed_handle_invoke_matches_its_normalized_consent_arguments() {
    let (state, store, _transport, scratch) =
        crate::test_fixtures::imported_runtime_with_actions(&["github.issue_comments.list"]);
    store
        .set_policy(
            "direct",
            CONNECTION,
            "github.issue_comments.list",
            "ask_first",
            None,
        )
        .unwrap();
    let scope = crate::CallScope::from_stamp(&bot_stamp());
    let engine = state
        .runtime
        .engine
        .clone()
        .with_scope_reader(crate::consent_test_support::live_reader(scope.clone()))
        .with_consent_cards(crate::consent_test_support::pending_cards());
    let request = generic_handle_read()
        .with_scope_attribution_only(scope)
        .with_call_key("same-consent-call");
    // The test route records the card but cannot wait for an answer. Retrying
    // must reach the same card and the same wait result, not call_key_reused.
    let first = engine
        .invoke_held(request.clone(), Instant::now() + TIMEOUT)
        .unwrap_err();
    let retry = engine
        .invoke_held(request, Instant::now() + TIMEOUT)
        .unwrap_err();
    assert!(
        matches!((&first,&retry), (
        plexus_core::Denial::AccessPending { elicitation_id: first, .. },
        plexus_core::Denial::AccessPending { elicitation_id: second, .. }
    ) if first == second),
        "first: {first:?}; retry: {retry:?}"
    );
    let db = rusqlite::Connection::open(&scratch).unwrap();
    let args: String = db.query_row("SELECT args_snapshot FROM action_requests WHERE call_key='same-consent-call' AND elicitation_id IS NOT NULL", [], |row| row.get(0)).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&args).unwrap(),
        json!({"owner":"o","repo":"x","issue_number":1})
    );
}
