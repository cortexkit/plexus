use super::*;
use plexus_core::storage::history_reports::ReportKind;

const PERMISSIONS_REVOKE: &str = plexus_core::permissions::REVOKE_METHOD;
const ADMIN_REVOKE: &str = manifest::ADMIN_REVOKE_GRANT_OP;

async fn confirm_revoke(method: &str, summary: &str) {
    let path = Scratch::database("direct-revoke-confirmation");
    let store = Arc::new(test_support::open_file_store(&path));
    install(&store, "v1", true);
    let (state, notices, transport) = module(store.clone(), FixtureFleet(Ok(fleet())));
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    let cingulate = bind(&state, reserved("cingulate"), CallMode::Classic, None).await;
    assert_eq!(
        approve(&state, &direct, A, "let Ada use Notion workspace").await,
        json!({"result":{"state":"granted"}})
    );
    take(&notices);
    let a = instance(&store, A);
    let before = live_grant_rows(&path);
    let permission_list = Call::start(&state, &cingulate, json!({"method":"permissions.list"}))
        .reply()
        .await;
    let permission_id = &permission_list["result"]["grants"][0]["id"];
    let agent_grant = &before
        .iter()
        .find(|row| row.1.as_deref() == Some(A))
        .unwrap()
        .0;
    let body = match method {
        REVOKE => request(REVOKE, A),
        PERMISSIONS_REVOKE => json!({"method":method,"params":{"id":permission_id}}),
        ADMIN_REVOKE => json!({"method":method,"params":{"grant_id":agent_grant}}),
        _ => unreachable!(),
    };

    let mut refusals = serde_json::Map::new();
    let before_audit = store.list_audit("direct").unwrap().len();
    for (error, code) in [
        (Some("operator_declined"), "operator_confirmation_declined"),
        (
            Some("operator_presence_unavailable"),
            "operator_confirmation_unavailable",
        ),
        (None, "operator_confirmation_unavailable"),
    ] {
        let route = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let mut call = Call::start(&state, &route, body.clone());
        let prompt = call.prompt(method, summary).await;
        assert_eq!(live_grant_rows(&path), before);
        assert!(take(&notices).is_empty());
        if error.is_none() {
            route.remove(17, 3).unwrap();
        }
        call.answer(prompt, error);
        let reply = call.reply().await;
        assert_eq!(reply["error"]["code"], code);
        refusals.insert(error.unwrap_or("route_closed").into(), reply);
        assert_eq!(live_grant_rows(&path), before);
        assert!(take(&notices).is_empty());
        assert!(transport.requests().is_empty());
        let audit = store.list_audit("direct").unwrap();
        assert_eq!(audit.len(), before_audit + refusals.len());
        let audit: Vec<_> = audit
            .iter()
            .filter(|record| record.action.as_deref() == Some(method))
            .collect();
        assert_eq!(audit.len(), refusals.len());
        assert!(audit.iter().all(|record| record.decision == "deny"
            && record.gate.as_deref() == Some("operator_confirmation")
            && record.outcome.as_deref() == Some("refused")));
        assert_eq!(
            audit.iter().filter(|row| row.reason_code == code).count(),
            if error.is_none() { 2 } else { 1 }
        );
    }
    // The operation name is bound in the request, not embedded in the refusal.
    let refusals = Value::Object(refusals);
    if method == ADMIN_REVOKE {
        assert_eq!(
            refusals,
            json!({
                "operator_declined": {"error": {"code":"operator_confirmation_declined", "message":"operator_declined: Fixture operator response"}},
                "operator_presence_unavailable": {"error":{"code":"operator_confirmation_unavailable", "message":"operator_presence_unavailable: Fixture operator response"}},
                "route_closed": {"error":{"code":"operator_confirmation_unavailable", "message":"the caller route closed while waiting for you to verify it's you"}},
            })
        );
    } else if method == REVOKE
        || std::env::var("PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES").as_deref() != Ok("1")
    {
        pin("revoke-confirmation-refusals.json", refusals);
    }

    let mut call = Call::start(&state, &direct, body.clone());
    let prompt = call.prompt(method, summary).await;
    call.answer(prompt, None);
    let (revoked, absent) = match method {
        REVOKE => (
            state_reply(PluginAccessState::None),
            state_reply(PluginAccessState::None),
        ),
        PERMISSIONS_REVOKE => (
            json!({"result":{"outcome":"revoked"}}),
            json!({"result":{"outcome":"not_found"}}),
        ),
        ADMIN_REVOKE => (
            json!({"result":{"revoked":true}}),
            json!({"result":{"revoked":false}}),
        ),
        _ => unreachable!(),
    };
    assert_eq!(call.reply().await, revoked);
    assert!(!live_grant_rows(&path)
        .iter()
        .any(|row| row.1.as_deref() == Some(A)));
    assert_eq!(take(&notices), [notice(A, "none", &a)]);
    assert_eq!(revoked_by(&path, A), ["direct"], "{method}");
    assert_eq!(
        Call::start(&state, &direct, body.clone()).reply().await,
        absent
    );

    if method == PERMISSIONS_REVOKE {
        approve(&state, &direct, A, "let Ada use Notion workspace").await;
        assert_eq!(Call::start(&state, &cingulate, body).reply().await, revoked);
        assert!(live_grant_rows(&path).is_empty());
        assert_eq!(revoked_by(&path, A), ["direct", "reserved:cingulate"]);
    }
}

#[tokio::test]
async fn removal_history_service_revoke_is_audited_but_not_reported() {
    let path = Scratch::database("prefrontal-revoke-record");
    let store = Arc::new(test_support::open_file_store(&path));
    install(&store, "v1", true);
    let (state, _, _) = module(store, FixtureFleet(Ok(fleet())));
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    approve(&state, &direct, A, "let Ada use Notion workspace").await;
    let service = bind(&state, reserved("prefrontal"), CallMode::Classic, None).await;
    assert_eq!(
        Call::start(&state, &service, request(REVOKE, A))
            .reply()
            .await,
        state_reply(PluginAccessState::None)
    );
    assert_eq!(revoked_by(&path, A), ["reserved:prefrontal"]);
    assert!(live_grant_rows(&path).is_empty());
    assert!(state
        .store()
        .first_history_report(ReportKind::Removed, plexus_core::storage::now_ms())
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn plugin_access_revoke_requires_person() {
    confirm_revoke(REVOKE, "stop Ada using Notion workspace").await;
}

#[tokio::test]
async fn permissions_revoke_requires_person() {
    confirm_revoke(PERMISSIONS_REVOKE, "stop Ada using Notion workspace").await;
}

#[tokio::test]
async fn admin_revoke_grant_requires_person() {
    confirm_revoke(ADMIN_REVOKE, "Stop Ada using Notion workspace").await;
}

#[tokio::test]
async fn retirement_sweep_revokes_without_asking_for_presence() {
    use plexus_core::agent_registry::{AgentLookup, StubAgentRegistry};

    let path = Scratch::database("retirement-revocation");
    let store = Arc::new(test_support::open_file_store(&path));
    install(&store, "v1", true);
    let (state, _, _) = module(store.clone(), FixtureFleet(Ok(fleet())));
    let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
    approve(&state, &direct, A, "let Ada use Notion workspace").await;
    assert!(live_grant_rows(&path)
        .iter()
        .any(|row| row.1.as_deref() == Some(A)));

    let registry = StubAgentRegistry::with_default_response(AgentLookup::Retired);
    let confirmations = operator_confirmation::test_confirmation_calls();
    let sweep = plexus_core::agent_retirement::sweep_retired_agents(&store, &registry).unwrap();
    assert_eq!(sweep.grants_revoked, 1);
    assert!(live_grant_rows(&path).iter().all(|row| row.1.is_none()));
    assert_eq!(
        operator_confirmation::test_confirmation_calls(),
        confirmations
    );
}

/// Several Fonsos may use one plugin, and their grants differ only in the
/// Fonso. The person has to see whose they end.
#[tokio::test]
async fn the_terminals_list_of_grants_names_the_fonso() {
    let silent = || {
        catalog_consumer::Refusal::new("fleet_unavailable", "Agents and Projects doesn't answer")
    };
    for (names, label) in [(Ok(fleet()), Some("Ada")), (Err(silent()), None)] {
        let answers = names.is_ok();
        let store = Arc::new(test_support::open_memory_store("grants-name-the-fonso"));
        install(&store, "v1", true);
        store
            .grant_catalog_plugin_access(A, PACKAGE, "v1", "named-grant")
            .unwrap();
        let (state, _, _) = module(store, FixtureFleet(names));
        let direct = bind(&state, Principal::Direct, CallMode::Classic, None).await;
        let list = json!({"method":manifest::ADMIN_LIST_GRANTS_OP,"params":{}});
        let reply = Call::start(&state, &direct, list).reply().await;
        let grants = reply["result"]["grants"].as_array().unwrap();
        let mut held = 0;
        for grant in grants.iter().filter(|grant| !grant["agent_id"].is_null()) {
            held += 1;
            assert_eq!(grant["agent_id"], A, "{answers}: {grant}");
            assert_eq!(grant["agent_name"].as_str(), label, "{answers}: {grant}");
            assert!(grant["connection_id"].is_string());
        }
        assert_ne!(held, 0, "{reply}");
    }
}
