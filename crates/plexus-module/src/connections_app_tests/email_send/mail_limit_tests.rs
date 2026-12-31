use super::*;
use plexus_core::mail_limit::{Entry, OwnerSnapshot, OwnerState};
use plexus_core::storage::catalog_plugins::{
    AddMcpOutcome, AddedMcpManifest, InstallPicks, McpAuth,
};

const SEARCH: &str = "search_threads";
const LIMITED: &str = "limited_to_assigned_mail";

fn snapshot(google: &Google, revision: &str, limited: bool) {
    google
        .engine
        .apply_mail_limits(OwnerSnapshot::Restrictions {
            entries: &[Entry {
                agent_id: AGENT.into(),
                restriction_revision: revision.into(),
                broad_access_restricted: limited,
            }],
            state: OwnerState::Current,
            group: None,
            complete: true,
        })
        .unwrap();
}

fn read(connection: &str) -> AuthorizationRequest {
    AuthorizationRequest::new(
        PLUGIN_CARRIER,
        connection,
        SEARCH,
        json!({"query":"in:inbox"}),
    )
}

fn invoke(
    google: &Google,
    request: AuthorizationRequest,
) -> Result<plexus_core::DispatchOutcome, Denial> {
    google
        .engine
        .invoke_held(request, Instant::now() + Duration::from_secs(10))
}

fn expect_limited(google: &Google, request: AuthorizationRequest) {
    let reply = invoke(google, request);
    assert!(
        google.calls().is_empty(),
        "the limited call reached Gmail: {reply:?}"
    );
    let refusal = crate::replies::denial_response(&reply.unwrap_err());
    assert_eq!(refusal["error"]["code"], LIMITED, "{refusal}");
    assert_eq!(
        refusal["error"]["message"],
        "Your person limited your mail to the assigned addresses. Use mail_gmail."
    );
    assert_eq!(refusal["error"]["transmission"], "not_sent");
    assert_eq!(refusal["error"]["retryable"], false);
}

fn check_read_path(bind: impl Fn(AuthorizationRequest) -> AuthorizationRequest) {
    let google = Google::gmail("approve");
    snapshot(&google, "9", true);
    expect_limited(&google, bind(read(&google.connection)));
    snapshot(&google, "10", false);
    let outcome = invoke(&google, bind(read(&google.connection))).unwrap();
    assert_eq!(outcome.transmission, TransmissionState::Sent, "{outcome:?}");
    assert_eq!(google.ran().len(), 1);
}

#[test]
fn acting_fonso_cannot_search_gmail() {
    check_read_path(|request| request.with_scope(scope()));
}

#[test]
fn limited_fonso_cannot_send_even_with_an_always_allow_rule() {
    let google = Google::gmail("approve");
    google
        .store
        .put_email_rule(
            &google.connection,
            &sender(),
            AGENT,
            &Recipients::Exact(TO.into()),
            RuleEffect::Allow,
        )
        .unwrap();
    let request = || {
        AuthorizationRequest::new(
            PLUGIN_CARRIER,
            &google.connection,
            ACTION,
            json!({"to":[TO],"subject":"Status","body":"Hello"}),
        )
        .with_scope(scope())
    };
    snapshot(&google, "9", true);
    expect_limited(&google, request());
    assert!(google.cards().is_empty());
    snapshot(&google, "10", false);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(google.ran().len(), 1);
}

#[test]
fn flow_cannot_read_gmail_for_its_limited_fonso() {
    check_read_path(|request| {
        request.with_plugin_flow_scope(CallScope {
            flow_id: Some("fixture-flow".into()),
            delegates: false,
            ..scope()
        })
    });
}

#[test]
fn worker_cannot_read_gmail_on_behalf_of_a_limited_fonso() {
    let google = Google::gmail("approve");
    let install = google
        .store
        .catalog_plugin_installs()
        .unwrap()
        .pop()
        .unwrap();
    let worker = "agent-worker";
    google
        .store
        .grant_catalog_plugin_access(
            worker,
            &install.package,
            &install.manifest_sha256,
            "worker-review",
        )
        .unwrap();
    let request = || {
        read(&google.connection)
            .with_scope(CallScope {
                agent_id: Some(worker.into()),
                ..scope()
            })
            .with_on_behalf_of_agent(AGENT)
    };
    snapshot(&google, "9", true);
    expect_limited(&google, request());
    snapshot(&google, "10", false);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(google.ran().len(), 1);
}

#[test]
fn checked_program_run_cannot_read_gmail_for_its_limited_fonso() {
    check_read_path(|request| {
        request.with_plugin_run_scope(
            CallScope {
                delegates: false,
                ..scope()
            },
            "run-read".into(),
        )
    });
}

#[test]
fn owner_silence_closes_first_gmail_call_and_no_feature_does_not_override_a_row() {
    let google = Google::with_ready_owner(
        "google-gmail",
        "gmail.json",
        "approve",
        Question::AboutThisCall,
        false,
    );
    let request = || read(&google.connection).with_scope(scope());
    let first = invoke(&google, request());
    assert!(
        google.calls().is_empty(),
        "the first call reached Gmail: {first:?}"
    );
    let reply = crate::replies::denial_response(&first.unwrap_err());
    assert_eq!(reply["error"]["code"], "mail_limits_unknown");
    assert_eq!(reply["error"]["transmission"], "not_sent");
    assert_eq!(reply["error"]["retryable"], true);
    snapshot(&google, "9", true);
    google
        .engine
        .apply_mail_limits(OwnerSnapshot::NoFeature)
        .unwrap();
    expect_limited(&google, request());
    snapshot(&google, "10", false);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
}

#[test]
fn limit_arriving_after_authorization_is_checked_in_the_claim() {
    let google = Google::gmail("approve");
    let request = || read(&google.connection).with_scope(scope());
    let reservation = google.engine.authorize(request()).unwrap();
    snapshot(&google, "9", true);
    let outcome = google.engine.revalidate_and_dispatch(&reservation);
    assert!(
        google.calls().is_empty(),
        "a previously authorized call reached Gmail"
    );
    assert!(
        matches!(outcome.outcome, TransportOutcome::NotSent { ref code, .. } if code == LIMITED),
        "{outcome:?}"
    );
    snapshot(&google, "10", false);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
}

fn add_server(google: &Google, address: &str) -> String {
    let manifest = AddedMcpManifest::new("Manual inbox", address, McpAuth::None).unwrap();
    let AddMcpOutcome::Added(installed) = google
        .store
        .add_mcp(
            manifest,
            None,
            InstallPicks {
                review_id: "added-inbox-review".into(),
                agent_ids: [AGENT.to_owned()].into(),
            },
            |_| Some("plugin:local.manualinbox/v1".into()),
        )
        .unwrap()
    else {
        panic!("the server was not added")
    };
    let id = installed.changed_connections.into_iter().next().unwrap();
    let credentials = CkcredCredentialSource::new(Arc::new(Vault::new()));
    plexus_core::CatalogReconciler::new(
        google.store.clone(),
        google.transport.clone(),
        Default::default(),
    )
    .discover_for_connection(OWNER, &id, &credentials, Some(&google.endpoint))
    .unwrap();
    id
}

#[test]
fn operator_added_server_at_gmail_is_also_limited() {
    let google = Google::gmail("approve");
    let id = add_server(&google, "https://gmailmcp.googleapis.com/manual");
    let request = || read(&id).with_scope(scope());
    snapshot(&google, "9", true);
    expect_limited(&google, request());
    snapshot(&google, "10", false);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
    assert_eq!(google.ran().len(), 1);
}

#[test]
fn address_changed_to_gmail_is_limited_without_rebuilding_the_tool_list() {
    let google = Google::gmail("approve");
    let id = add_server(&google, "https://example.org/manual");
    let request = || read(&id).with_scope(scope());
    snapshot(&google, "9", true);
    assert_eq!(
        invoke(&google, request()).unwrap().transmission,
        TransmissionState::Sent
    );
    google.received.lock().unwrap().calls.clear();
    change_address_to_gmail(&google, &id);
    expect_limited(&google, request());
}

fn change_address_to_gmail(google: &Google, id: &str) {
    let record = google.store.connection(OWNER, id).unwrap().unwrap();
    rusqlite::Connection::open(google._scratch.path())
        .unwrap()
        .execute(
            "UPDATE app_manifests SET manifest_json=json_set(manifest_json,'$.transport.url',?1)
         WHERE principal='system' AND key=?2",
            ("https://gmailmcp.googleapis.com/manual", &record.app_key),
        )
        .unwrap();
}

fn hold_search(google: &Google, request: AuthorizationRequest) -> String {
    google
        .store
        .set_policy(OWNER, &request.connection_id, SEARCH, "ask_first", None)
        .unwrap();
    match google.engine.authorize(request) {
        Err(Denial::ActionRequestCreated { request_id }) => request_id,
        other => panic!("expected a held search: {other:?}"),
    }
}

#[test]
fn a_stored_approved_card_cannot_send_for_a_limited_fonso() {
    let google = Google::gmail("pending");
    let connection = add_server(&google, "https://example.org/manual");
    let request = || read(&connection).with_scope(scope());
    let id = hold_search(&google, request());
    assert_eq!(google.cards().len(), 1);
    assert!(google
        .store
        .decide_action_request(OWNER, &id, true, "operator")
        .unwrap());
    snapshot(&google, "9", true);
    // The limit didn't end this approval: at the time its server wasn't Gmail.
    assert_eq!(
        google
            .store
            .action_request(OWNER, &id)
            .unwrap()
            .unwrap()
            .status,
        "approved"
    );
    change_address_to_gmail(&google, &connection);
    let authorization = google.engine.authorize(request().approved_from(id.clone()));
    if let Ok(reservation) = &authorization {
        google.engine.revalidate_and_dispatch(reservation);
    }
    assert!(google.calls().is_empty(), "the recorded yes reached Gmail");
    assert_eq!(authorization.unwrap_err(), Denial::LimitedToAssignedMail);
    expect_limited(&google, request().approved_from(id.clone()));
    snapshot(&google, "10", false);
    let approved = google
        .engine
        .authorize(request().approved_from(id))
        .unwrap();
    assert_eq!(
        google
            .engine
            .revalidate_and_dispatch(&approved)
            .transmission,
        TransmissionState::Sent
    );
}

#[test]
fn restriction_ends_a_question_that_was_open() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CardsClosed(AtomicUsize);
    impl ElicitationRoute for CardsClosed {
        fn supports_transient_preview(&self) -> bool {
            true
        }
        fn call_scoped(
            &self,
            _: &CallScope,
            method: &str,
            _: Value,
            _: Duration,
        ) -> Result<Value, ElicitationCallError> {
            match method {
                "consent.request" => Ok(json!({"elicitation_id":"pending-search-card"})),
                "consent.withdraw" => {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"state":"withdrawn"}))
                }
                _ => Err(ElicitationCallError::NotSent),
            }
        }
    }
    let mut google = Google::gmail("pending");
    let closed = Arc::new(CardsClosed(AtomicUsize::new(0)));
    google.engine = google
        .engine
        .clone()
        .with_consent_cards(Arc::new(ConsentCards::new(closed.clone())));
    let id = hold_search(&google, read(&google.connection).with_scope(scope()));
    assert_eq!(
        google
            .store
            .action_request(OWNER, &id)
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );
    snapshot(&google, "9", true);
    let held = google.store.action_request(OWNER, &id).unwrap().unwrap();
    assert_eq!(held.status, "cancelled");
    assert_eq!(
        held.scope_outcome.as_deref(),
        Some("not_run:limited_to_assigned_mail")
    );
    assert_eq!(closed.0.load(Ordering::SeqCst), 1);
    assert!(google.calls().is_empty());
}

#[test]
fn a_limit_ends_legacy_scoped_questions_without_a_known_fonso() {
    let google = Google::gmail("pending");
    let id = hold_search(&google, read(&google.connection).with_scope(scope()));
    let database = rusqlite::Connection::open(google._scratch.path()).unwrap();
    database
        .execute(
            "UPDATE action_requests SET agent_id=NULL, mail_scope_recorded=0 WHERE request_id=?1",
            [&id],
        )
        .unwrap();
    google
        .engine
        .apply_mail_limits(OwnerSnapshot::NoFeature)
        .unwrap();
    assert_eq!(
        google
            .store
            .action_request(OWNER, &id)
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );
    snapshot(&google, "9", true);
    let old = google.store.action_request(OWNER, &id).unwrap().unwrap();
    assert_eq!(old.status, "cancelled");
    assert_eq!(
        old.scope_outcome.as_deref(),
        Some("not_run:limited_to_assigned_mail")
    );
}

#[test]
fn restriction_ends_a_held_program_call_without_sending() {
    let google = Google::gmail("pending");
    google
        .store
        .set_policy(OWNER, &google.connection, SEARCH, "ask_first", None)
        .unwrap();
    let request = read(&google.connection)
        .with_plugin_run_scope(scope(), "run-search".into())
        .with_call_key("held-search")
        .held_for_program("gmail_search_threads");
    let held = invoke(&google, request);
    assert!(
        matches!(held, Err(Denial::AccessPending { .. })),
        "{held:?}"
    );
    snapshot(&google, "9", true);
    let results = google
        .store
        .late_results(PLUGIN_CARRIER, 0, 100, usize::MAX)
        .unwrap()
        .rows;
    let [result] = results.as_slice() else {
        panic!("expected one result for the held call")
    };
    assert_eq!(result.call_key, "held-search");
    assert_eq!(result.reason.as_deref(), Some(LIMITED));
    assert!(google.calls().is_empty());
}

#[test]
fn catalog_and_access_list_hide_gmail_and_catalog_pins_follow_the_revision() {
    let google = Google::gmail("approve");
    let plugins = crate::tool_provider::PluginTools::new(&google.store).current();
    let installs = google.store.catalog_plugin_installs().unwrap();
    let [install] = installs.as_slice() else {
        panic!("expected one installed plugin")
    };
    let tag = install.capability_tag.as_deref().unwrap();
    let arguments = json!({"preset":"head","params":{"tools":[tag]}});
    let catalog = || {
        crate::tool_provider::reply_for_snapshot(
            cortexkit_role_tool_provider::ops::TOOL_CATALOG,
            arguments.as_object().unwrap(),
            &plugins,
            Some(AGENT),
            Some(&google.store),
        )
        .unwrap()
    };
    let access = || google.store.catalog_plugin_access_list(AGENT).unwrap();
    let operator = || {
        google
            .store
            .catalog_plugin_access_for_operator(AGENT)
            .unwrap()
    };
    let before = catalog();
    assert!(!before["tools"].as_array().unwrap().is_empty());
    assert_eq!(access().len(), 1);
    assert!(!operator()[0].limited);
    let original_state = operator()[0].state;
    snapshot(&google, "9", true);
    let limited = catalog();
    assert_eq!(limited["tools"], json!([]));
    assert!(access().is_empty());
    let visible = operator();
    assert_eq!(visible.len(), 1);
    assert!(visible[0].limited);
    assert_eq!(visible[0].state, original_state);
    snapshot(&google, "10", true);
    let raised = catalog();
    snapshot(&google, "11", false);
    let lifted = catalog();
    for (old, new) in [(&before, &limited), (&limited, &raised), (&raised, &lifted)] {
        assert_ne!(old["generation"], new["generation"]);
        assert_ne!(old["catalog_digest"], new["catalog_digest"]);
    }
    assert_eq!(before["tools"], lifted["tools"]);
    assert_eq!(access().len(), 1);
    assert!(!operator()[0].limited);
}

/// What the Abilities page gets for a limited Fonso: the limit and the ordinary permission are
/// two facts, so the page can say what comes back when the person ends the limit.
#[test]
fn the_access_list_says_the_limit_beside_the_permission() {
    let google = Google::gmail("approve");
    let list = || {
        let entries = google
            .store
            .catalog_plugin_access_for_operator(AGENT)
            .unwrap();
        crate::plugin_access::list_reply(&entries)
    };
    let not_limited = list();
    snapshot(&google, "9", true);
    let limited = list();
    let package = google.store.catalog_plugin_installs().unwrap()[0]
        .package
        .clone();
    google
        .store
        .revoke_catalog_plugin_access(AGENT, &package, "operator")
        .unwrap();
    let limited_without_permission = list();
    snapshot(&google, "10", false);
    let row = |reply: &Value| reply["result"]["plugins"][0].clone();
    assert_eq!(row(&limited)["limited"], true);
    assert_eq!(row(&limited)["state"], "granted");
    assert_eq!(row(&limited_without_permission)["limited"], true);
    assert_eq!(row(&limited_without_permission)["state"], "none");
    assert!(row(&list()).get("limited").is_none());

    let recorded = json!({
        "limited": limited,
        "limited_without_permission": limited_without_permission,
        "not_limited": not_limited,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/plugin-access-v1/list-mail-limit.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&recorded).unwrap());
    if std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(path, text).unwrap();
    } else {
        assert_eq!(text, std::fs::read_to_string(path).unwrap());
    }
}
