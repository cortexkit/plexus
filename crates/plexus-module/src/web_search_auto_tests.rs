use super::*;
use base64::Engine;
use plexus_core::credentials::{CkcredRouteError, CkcredWatch};
use plexus_core::test_scratch::Scratch;
use plexus_core::usage::ChargeBasis;
use plexus_core::web_search::budget::CatalogBudgetPeer;
use plexus_core::web_search::routing::{fake::FakeRouter, RouteRef, RoutingCallError, RoutingPeer};
use plexus_core::web_search::{ChargeBasisSource, WebSearchService};
use plexus_core::{
    GovernanceEngine, GrantMintRequest, MockResponse, MockTransport, PlexusStore,
    StubCredentialSource,
};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

#[test]
fn scoped_app_metadata_requires_the_record_slug_and_canonical_string() {
    let reply = json!({"result":{"credentials":[
        {"id":"github_app:manual","github_app":{"app_id":"42","slug":"manual"}},
        {"id":"github_app:vault","github_app":{"app_id":"43","slug":"vault","created_by":"vault","created_at_ms":5}},
        {"id":"github_app:wrong-slug","github_app":{"app_id":"44","slug":"manual"}},
        {"id":"github_app:integer","github_app":{"app_id":45,"slug":"integer"}},
        {"id":"github_app:leading-zero","github_app":{"app_id":"046","slug":"leading-zero"}},
        {"id":"github_app:old"},
        {"id":"other:manual","github_app":{"app_id":"47","slug":"manual"}}
    ]}});
    assert_eq!(
        listed_app_ids(&reply),
        Some(BTreeMap::from([
            ("github_app:manual".into(), 42),
            ("github_app:vault".into(), 43),
        ]))
    );
    assert_eq!(
        listed_app_ids(&json!({"result":{"credentials":[]}})),
        Some(BTreeMap::new())
    );
    assert_eq!(
        listed_app_ids(&json!({"error":{"code":"unknown_method"}})),
        None
    );
}

#[test]
fn scoped_app_metadata_replays_vault_app_identity() {
    let reply = vault_case("github_app_identity");
    assert_eq!(
        listed_app_ids(&reply),
        Some(BTreeMap::from([(
            "github_app:listing-vector".into(),
            9_007_199_254_740_993,
        )]))
    );
}

fn vault_charge_cases() -> Value {
    let bytes = include_bytes!("../tests/fixtures/vault-charge-basis-v1/scoped.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "c3cf1ede52ed84f2cbd71a24f703d23d7af9a81d1f8783d6570ebf59f4acbaca"
    );
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn scoped_charge_metadata_marks_the_recorded_monthly_allowance() {
    let bytes = include_bytes!("../tests/fixtures/vault-charge-allowance-v1/scoped.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "28db5412d4d1f0cb68ee8ba0e75082e14d5eb04eddab5506a5a54c7557d3ac09"
    );
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    let mut row = fixture["list_scoped_row"].clone();
    assert!(charge_metadata(&row).unwrap().has_monthly_allowance);
    row.as_object_mut().unwrap().remove("charge_allowance");
    assert!(!charge_metadata(&row).unwrap().has_monthly_allowance);
    row["charge_allowance"] = Value::Null;
    assert!(!charge_metadata(&row).unwrap().has_monthly_allowance);
}

#[test]
fn scoped_charge_metadata_replays_vault_listing_and_digest_wakes() {
    use ChargeBasis::{MeteredApi, SubscriptionIncluded};
    use ChargeBasisSource::{Method, Override, Plan};

    let sample = vault_charge_cases();
    for (name, expected) in [
        (
            "no_copy",
            [None, None, None, None, Some((MeteredApi, Override)), None],
        ),
        (
            "saved_copy",
            [
                None,
                Some((SubscriptionIncluded, Method)),
                Some((SubscriptionIncluded, Method)),
                Some((SubscriptionIncluded, Method)),
                Some((MeteredApi, Override)),
                Some((SubscriptionIncluded, Plan)),
            ],
        ),
    ] {
        let rows = sample[name]["result"]["credentials"].as_array().unwrap();
        assert_eq!(rows.len(), expected.len());
        for (row, expected) in rows.iter().zip(expected) {
            let metadata = charge_metadata(row).unwrap();
            assert_eq!(
                metadata.basis,
                expected.map(|(basis, _)| basis),
                "{}",
                row["id"]
            );
            assert_eq!(
                metadata.source,
                expected.map(|(_, source)| source),
                "{}",
                row["id"]
            );
        }
    }
    let mut previous_view = None;
    for (index, name) in [
        "watch_before_copy",
        "watch_after_copy",
        "watch_at_expiry",
        "watch_after_clear",
    ]
    .into_iter()
    .enumerate()
    {
        let event = &sample[name];
        assert_eq!(event["kind"], "changed");
        assert_eq!(event["seq"], index + 1);
        assert!(event["view"].is_string());
        assert_ne!(previous_view, event["view"].as_str());
        previous_view = event["view"].as_str();
        assert_eq!(event["keys"], sample["watch_before_copy"]["keys"]);
        assert!(event.get("charge_basis").is_none());
        assert!(event.get("charge_basis_source").is_none());
    }
    assert_eq!(
        sample["watch_before_copy"]["view"],
        sample["no_copy"]["result"]["view"]
    );
    assert_eq!(
        sample["watch_after_copy"]["view"],
        sample["saved_copy"]["result"]["view"]
    );
}

#[test]
fn scoped_search_keys_refuse_unknown_basis_and_source() {
    for (member, value) in [
        ("charge_basis", "unknown"),
        ("charge_basis_source", "future_source"),
    ] {
        let mut reply = only("exa");
        reply["result"]["credentials"][0][member] = json!(value);
        assert!(
            listed_search_keys(&reply).is_err(),
            "accepted {member}={value}"
        );
    }
}

fn vault_case(name: &str) -> Value {
    let bytes = include_bytes!("../../plexus-core/tests/fixtures/vault-wire/list-scoped-v2.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "23ffce58ba90532171bc5661d8d4afda7659eab3f33a63a291b1ccebdfe6ed36"
    );
    let vectors: Value = serde_json::from_slice(bytes).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == name)
        .unwrap_or_else(|| panic!("missing vault fixture case {name}"));
    let reply = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(case["reply_b64url"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&reply)),
        case["reply_sha256"]
    );
    serde_json::from_slice(&reply).unwrap()
}

fn catalog() -> Value {
    vault_case("catalog_and_lifecycle")
}

fn only(provider: &str) -> Value {
    let mut reply = catalog();
    reply["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["provider"] == provider);
    reply
}

fn fixture(seed_callers: bool) -> Arc<ModuleState> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let store = Arc::new(crate::test_support::open_memory_store(format!(
        "search-auto-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fixture_with_store(store, seed_callers)
}

fn fixture_with_store(store: Arc<PlexusStore>, seed_callers: bool) -> Arc<ModuleState> {
    for provider in plexus_core::web_search::providers::PROVIDER_NAMES {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(provider.manifest);
        let source = std::fs::read_to_string(path).unwrap();
        let manifest = plexus_core::ingest_value(
            serde_json::from_str(&subc_jsonc::jsonc_to_json(&source).unwrap()).unwrap(),
        )
        .unwrap();
        store.upsert_manifest("system", &manifest).unwrap();
    }
    let state = Arc::new(ModuleState {
        health: Arc::new(crate::health::HealthState::new()),
        runtime: crate::runtime_for_test(store.clone()),
    });
    if seed_callers {
        let provider = plexus_core::web_search::providers::provider_named("tavily").unwrap();
        let (_, reply) = web_search_provider_admin::auto_plan_and_apply(
            &state,
            OWNER,
            provider,
            "apikey:tavily",
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(reply["result"]["applied"], true, "{reply}");
        store
            .mint_grant_bounded(&GrantMintRequest {
                principal: OWNER,
                connection_id: provider.connection_id,
                grantee_principal: "reserved:broca",
                authority_kind: "invoke",
                requested_risk: "read",
                requested_selectors: &["search".into()],
                expires_at: None,
            })
            .unwrap()
            .unwrap();
    }
    state
}

fn connections(store: &PlexusStore, app: &str) -> Vec<plexus_core::storage::ConnectionSummary> {
    store
        .list_connections(OWNER)
        .unwrap()
        .into_iter()
        .filter(|connection| connection.app_key == app)
        .collect()
}

/// The search connections in `connections.overview`.
fn listed_for_apps(state: &ModuleState) -> Vec<String> {
    let overview = state.store().connections_overview(1, false).unwrap();
    serde_json::to_value(overview).unwrap()["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["app_key"] == "exa_rest")
        .map(|row| row["connection_id"].as_str().unwrap().to_owned())
        .collect()
}

fn grant_count(store: &PlexusStore, id: &str) -> usize {
    store
        .list_all_grants(OWNER)
        .unwrap()
        .iter()
        .filter(|grant| grant.connection_id == id)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn later_auto_connection_inherits_default_search_without_confirmation() {
    let state = fixture(false);
    let store = state.store();
    store.ensure_default_search_grants().unwrap();
    let before = crate::operator_confirmation::test_confirmation_calls();
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    assert_eq!(
        crate::operator_confirmation::test_confirmation_calls(),
        before
    );
    assert_eq!(connections(store, "exa_rest")[0].status, "active");
    assert_eq!(
        store
            .web_search_candidate_connection_ids(
                "reserved:thalamus-harness",
                "exa_rest",
                plexus_core::storage::now_ms()
            )
            .unwrap(),
        ["conn-exa-rest"]
    );
    assert_eq!(grant_count(store, "conn-exa-rest"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_exa_connects_once_with_grants_and_no_confirmation() {
    let state = fixture(true);
    let mut reconciler = Reconciler::default();
    let before = crate::operator_confirmation::test_confirmation_calls();
    reconciler.reconcile(&state, &only("exa"), 0, true).unwrap();
    assert_eq!(
        crate::operator_confirmation::test_confirmation_calls(),
        before,
        "auto-connect must not call confirm_operator"
    );
    let store = state.store();
    assert_eq!(connections(store, "exa_rest").len(), 1);
    assert_eq!(connections(store, "exa_rest")[0].status, "active");
    assert_eq!(
        store
            .connection_credential_reference(OWNER, "conn-exa-rest")
            .unwrap()
            .as_deref(),
        Some("apikey:exa")
    );
    assert_eq!(grant_count(store, "conn-exa-rest"), 1);
    let grant = store
        .list_all_grants(OWNER)
        .unwrap()
        .into_iter()
        .find(|grant| grant.connection_id == "conn-exa-rest")
        .unwrap();
    assert_eq!(
        (
            grant.grantee_principal.as_str(),
            grant.authority_kind.as_str(),
            grant.risk_ceiling.as_str()
        ),
        ("reserved:broca", "invoke", "read")
    );
    assert_eq!(grant.action_selectors, ["search"]);
    let audit = store.list_audit(OWNER).unwrap();
    for action in ["issue_ticket", "grant", "auto_connected"] {
        assert!(
            audit
                .iter()
                .any(|row| row.connection_id.as_deref() == Some("conn-exa-rest")
                    && row.action.as_deref() == Some(action)),
            "missing {action}: {audit:?}"
        );
    }
    let source = audit
        .iter()
        .find(|row| row.action.as_deref() == Some("auto_connected"))
        .unwrap();
    let source: Value =
        serde_json::from_str(source.args_redaction_summary.as_deref().unwrap()).unwrap();
    assert_eq!(
        (
            source["credential_id"].as_str(),
            source["incarnation"].as_str(),
            source["record_version"].as_u64()
        ),
        (
            Some("apikey:exa"),
            Some("00000000000000000000000000000001"),
            Some(1)
        )
    );
    reconciler.reconcile(&state, &only("exa"), 1, true).unwrap();
    assert_eq!(
        store.list_audit(OWNER).unwrap().len(),
        audit.len(),
        "repeat notice must write nothing"
    );
    assert_eq!(grant_count(store, "conn-exa-rest"), 1);
    assert_eq!(connections(store, "exa_rest").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catalog_maps_kimi_and_ignores_nonactive_unmapped_and_searxng() {
    let state = fixture(true);
    let mut reply = catalog();
    for service in ["searxng", "unknown", "moonshot"] {
        let mut row = only("exa")["result"]["credentials"][0].clone();
        row["provider"] = json!(service);
        row["id"] = json!(format!("apikey:{service}"));
        row["provider_ids"] = json!(["exa"]);
        reply["result"]["credentials"]
            .as_array_mut()
            .unwrap()
            .push(row);
    }
    Reconciler::default()
        .reconcile(&state, &reply, 0, true)
        .unwrap();
    let store = state.store();
    assert_eq!(connections(store, "kimi_rest").len(), 1);
    assert_eq!(
        store
            .connection_credential_reference(OWNER, "conn-web-search-kimi")
            .unwrap()
            .as_deref(),
        Some("apikey:kimi-for-coding")
    );
    for app in ["brave_rest", "searxng_rest", "ollama_rest"] {
        assert!(connections(store, app).is_empty(), "{app}");
    }
    assert_eq!(
        connections(store, "tavily_rest").len(),
        1,
        "retired key must not create another connection"
    );
    assert_eq!(store.auto_search_connections(OWNER).unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_metadata_selects_vendor_but_ticket_binds_exact_record_name() {
    let state = fixture(false);
    let mut reply = only("exa");
    reply["result"]["credentials"][0]["id"] = json!("apikey:search-account");
    reply["result"]["credentials"][0]["provider_ids"] = json!(["brave"]);
    Reconciler::default()
        .reconcile(&state, &reply, 0, true)
        .unwrap();
    assert_eq!(
        state
            .store()
            .connection_credential_reference(OWNER, "conn-exa-rest")
            .unwrap()
            .as_deref(),
        Some("apikey:search-account")
    );
    assert!(connections(state.store(), "brave_rest").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_or_incomplete_vault_never_guesses_names_or_provider_ids() {
    let state = fixture(false);
    let mut reconciler = Reconciler::default();
    let mut mixed = catalog();
    mixed["result"]["credentials"][2]
        .as_object_mut()
        .unwrap()
        .remove("incarnation");
    for reply in [
        mixed,
        vault_case("older_vault_unknown_method"),
        {
            let mut reply = only("exa");
            reply["result"]["credentials"][0]
                .as_object_mut()
                .unwrap()
                .remove("provider");
            reply["result"]["credentials"][0]["provider_ids"] = json!(["exa"]);
            reply
        },
        {
            let mut reply = only("exa");
            reply["result"]["credentials"][0]
                .as_object_mut()
                .unwrap()
                .remove("incarnation");
            reply
        },
    ] {
        reconciler.reconcile(&state, &reply, 0, true).unwrap();
        assert!(state.store().list_connections(OWNER).unwrap().is_empty());
        assert!(state
            .store()
            .auto_search_connections(OWNER)
            .unwrap()
            .is_empty());
    }
    assert!(reconciler.warned_unsupported);
    assert!(unknown_method(&vault_case("older_vault_unknown_method")));
}

/// Earlier versions stored an order of providers in a table that is still in
/// the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_stored_order_neither_stops_a_connection_nor_changes() {
    let db = Scratch::database("old-search-order");
    let store = Arc::new(
        plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
            db.path().to_string_lossy(),
        ))
        .unwrap(),
    );
    let old = rusqlite::Connection::open(db.path()).unwrap();
    old.execute(
        "INSERT INTO web_search_order (singleton, providers) VALUES (1, '[1]')",
        [],
    )
    .unwrap();
    let state = fixture_with_store(store, false);
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    assert_eq!(connections(state.store(), "exa_rest")[0].status, "active");
    assert!(state.store().auto_search_connections(OWNER).unwrap()[0]
        .appended_at_ms
        .is_some());
    let kept: String = old
        .query_row("SELECT providers FROM web_search_order", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(kept, "[1]");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_or_missing_revokes_normally_and_keeps_same_consent_revoked() {
    for state_name in ["retired", "missing"] {
        let state = fixture(true);
        let mut reconciler = Reconciler::default();
        let active = only("exa");
        reconciler.reconcile(&state, &active, 0, true).unwrap();
        let mut inactive = active.clone();
        if state_name == "missing" {
            inactive["result"]["credentials"] = json!([]);
        } else {
            inactive["result"]["credentials"][0]["state"] = json!(state_name);
        }
        reconciler.reconcile(&state, &inactive, 1, true).unwrap();
        assert_eq!(
            connections(state.store(), "exa_rest")[0].status,
            "revoked",
            "{state_name}"
        );
        assert!(!state.runtime.rest_transport.has_connection("conn-exa-rest"));
        assert!(state.store().auto_search_connections(OWNER).unwrap()[0]
            .revoked_at_ms
            .is_some());
        assert!(state
            .store()
            .list_audit(OWNER)
            .unwrap()
            .iter()
            .any(|row| row.action.as_deref() == Some("auto_key_removed")));
        assert!(listed_for_apps(&state).is_empty(), "its key is gone");
        reconciler.reconcile(&state, &active, 2, true).unwrap();
        assert_eq!(
            connections(state.store(), "exa_rest").len(),
            1,
            "same consent must not recreate a revoked connection"
        );
        assert_eq!(connections(state.store(), "exa_rest")[0].status, "revoked");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn present_search_keys_wait_and_keep_the_same_connection() {
    let state = fixture(true);
    let mut reconciler = Reconciler::default();
    let active = only("exa");
    reconciler.reconcile(&state, &active, 0, true).unwrap();
    let id = connections(state.store(), "exa_rest")[0]
        .connection_id
        .clone();
    for (key_state, expected) in [
        ("needs_reauth", "auth_required"),
        ("corrupt", "active"),
        ("future_state", "active"),
    ] {
        let mut listed = active.clone();
        listed["result"]["credentials"][0]["state"] = json!(key_state);
        reconciler.reconcile(&state, &listed, 1, true).unwrap();
        assert_eq!(
            connections(state.store(), "exa_rest")[0].status,
            expected,
            "{key_state}"
        );
        assert!(state.store().auto_search_connections(OWNER).unwrap()[0]
            .revoked_at_ms
            .is_none());
        reconciler.reconcile(&state, &active, 2, true).unwrap();
        let rows = connections(state.store(), "exa_rest");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].connection_id, id);
        assert_eq!(rows[0].status, "active");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn person_revoke_is_sticky_across_restart_but_a_key_stored_anew_connects_new_id() {
    let state = fixture(true);
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    state
        .store()
        .revoke_connection(OWNER, "conn-exa-rest")
        .unwrap();
    let mut reconciler = Reconciler::default();
    reconciler.reconcile(&state, &only("exa"), 1, true).unwrap();
    assert_eq!(connections(state.store(), "exa_rest").len(), 1);
    assert_eq!(connections(state.store(), "exa_rest")[0].status, "revoked");
    assert!(state
        .store()
        .list_audit(OWNER)
        .unwrap()
        .iter()
        .any(|row| row.action.as_deref() == Some("auto_person_revoked")));
    // The person switched this one off, and an app says so.
    assert_eq!(listed_for_apps(&state), ["conn-exa-rest"]);
    let mut new = only("exa");
    new["result"]["credentials"][0]["incarnation"] = json!("new-incarnation");
    reconciler.reconcile(&state, &new, 2, true).unwrap();
    assert_eq!(connections(state.store(), "exa_rest").len(), 2);
    assert_eq!(
        state
            .store()
            .connection(OWNER, "conn-exa-rest")
            .unwrap()
            .unwrap()
            .status,
        "revoked"
    );
    assert_eq!(
        state
            .store()
            .connection(OWNER, "conn-web-search-exa-1")
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(grant_count(state.store(), "conn-web-search-exa-1"), 1);
    // Both name the same vault record, so only the working one is listed for the apps.
    assert_eq!(listed_for_apps(&state), ["conn-web-search-exa-1"]);
    assert_eq!(
        state
            .store()
            .web_search_candidate_connection_ids(
                "reserved:broca",
                "exa_rest",
                plexus_core::storage::now_ms()
            )
            .unwrap(),
        ["conn-web-search-exa-1"]
    );
}

/// `ck auth put --replace` raises the version and leaves the incarnation. What the
/// person set on the connection must not get lost with the old key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_key_keeps_its_connection_and_what_the_person_forbade_on_it() {
    let state = fixture(true);
    let mut reconciler = Reconciler::default();
    let mut list = |version: u64, key_state: &str| {
        let mut reply = only("exa");
        let row = &mut reply["result"]["credentials"][0];
        row["record_version"] = json!(version);
        row["state"] = json!(key_state);
        reconciler.reconcile(&state, &reply, 0, true).unwrap();
    };
    list(1, "active");
    let store = state.store();
    store
        .insert_policy(&plexus_core::PolicyInput {
            policy_id: "block-search".into(),
            principal: OWNER.into(),
            connection_id: "conn-exa-rest".into(),
            action_selector: "search".into(),
            effect: "block".into(),
            expires_at: None,
        })
        .unwrap();
    let grant = store.list_grants(OWNER, "conn-exa-rest").unwrap()[0]
        .grant_id
        .clone();
    assert!(store.revoke_grant(OWNER, &grant).unwrap());

    let expect = |status: &str| {
        let rows = connections(store, "exa_rest");
        assert_eq!(rows.len(), 1, "no other connection is made");
        assert_eq!(rows[0].connection_id, "conn-exa-rest");
        assert_eq!(rows[0].status, status);
        let grants = store.list_grants(OWNER, "conn-exa-rest").unwrap();
        assert!(grants.iter().all(|grant| grant.revoked_at_ms.is_some()));
        assert_eq!(
            store
                .list_policies(OWNER, Some("conn-exa-rest"))
                .unwrap()
                .len(),
            1
        );
    };
    list(2, "active");
    expect("active");
    // The service has refused the key for a while, and the person puts in another one.
    list(2, "needs_reauth");
    expect("auth_required");
    list(3, "active");
    expect("active");
    let known = store.auto_search_connections(OWNER).unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].key.record_version, 3);
    let audit = store.list_audit(OWNER).unwrap();
    let count = |action: &str| {
        audit
            .iter()
            .filter(|row| row.action.as_deref() == Some(action))
            .count()
    };
    assert_eq!(count("auto_key_replaced"), 2);
    assert_eq!(count("auto_key_removed"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_connection_is_reused_without_duplicate_grants() {
    let state = fixture(true);
    let provider = plexus_core::web_search::providers::provider_named("exa").unwrap();
    let (_, reply) = web_search_provider_admin::auto_plan_and_apply(
        &state,
        OWNER,
        provider,
        "apikey:exa",
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(reply["result"]["applied"], true);
    let before = grant_count(state.store(), "conn-exa-rest");
    assert_eq!(before, 1);
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    assert_eq!(grant_count(state.store(), "conn-exa-rest"), before);
    assert_eq!(connections(state.store(), "exa_rest").len(), 1);
    let tickets = state
        .store()
        .list_audit(OWNER)
        .unwrap()
        .into_iter()
        .filter(|row| {
            row.connection_id.as_deref() == Some("conn-exa-rest")
                && row.action.as_deref() == Some("issue_ticket")
        })
        .count();
    assert_eq!(tickets, 1, "reuse must not issue another ticket");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_connect_with_zero_default_callers_is_allowed() {
    let state = fixture(false);
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    assert_eq!(connections(state.store(), "exa_rest")[0].status, "active");
    assert_eq!(grant_count(state.store(), "conn-exa-rest"), 0);
    state
        .store()
        .revoke_connection(OWNER, "conn-exa-rest")
        .unwrap();
    let mut new = only("exa");
    new["result"]["credentials"][0]["incarnation"] = json!("replacement");
    Reconciler::default()
        .reconcile(&state, &new, 1, true)
        .unwrap();
    assert_eq!(
        state
            .store()
            .connection(OWNER, "conn-web-search-exa-1")
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(grant_count(state.store(), "conn-web-search-exa-1"), 0);
}

struct RejectingVendor {
    url: String,
    running: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RejectingVendor {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let active = running.clone();
        let thread = std::thread::spawn(move || {
            while active.load(Ordering::Acquire) {
                if let Ok((stream, _)) = listener.accept() {
                    drop(stream);
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        Self {
            url,
            running,
            thread: Some(thread),
        }
    }
}

impl Drop for RejectingVendor {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}

fn with_endpoint(state: &Arc<ModuleState>, endpoint: &str) -> Arc<ModuleState> {
    let mut runtime = crate::runtime_for_test(state.runtime.store.clone());
    runtime.endpoint_override = Some(endpoint.into());
    Arc::new(ModuleState {
        health: state.health.clone(),
        runtime,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_failure_keeps_connection_inert_then_next_notice_completes_it() {
    let state = fixture(true);
    let mut reply = only("exa");
    reply["result"]["credentials"][0]["provider"] = json!("zai");
    reply["result"]["credentials"][0]["id"] = json!("apikey:zai");
    let key = listed_search_keys(&reply)
        .unwrap()
        .active
        .into_keys()
        .next()
        .unwrap();
    let vendor = RejectingVendor::start();
    let failing = with_endpoint(&state, &vendor.url);
    let mut reconciler = Reconciler::default();
    reconciler.reconcile(&failing, &reply, 0, true).unwrap();
    assert_eq!(
        connections(state.store(), "zai").len(),
        1,
        "manual connect semantics keep an inert connection"
    );
    assert_eq!(grant_count(state.store(), "conn-web-search-zai"), 0);
    assert!(state.store().auto_search_connections(OWNER).unwrap()[0]
        .appended_at_ms
        .is_none());
    assert_eq!(reconciler.retries[&key], (60_000, 60_000));
    let before = state.store().list_audit(OWNER).unwrap().len();
    reconciler
        .reconcile(&failing, &reply, 59_999, false)
        .unwrap();
    assert_eq!(
        state.store().list_audit(OWNER).unwrap().len(),
        before,
        "timer must honor backoff"
    );
    reconciler
        .reconcile(&failing, &reply, 60_000, false)
        .unwrap();
    assert_eq!(reconciler.retries[&key], (180_000, 120_000));
    reconciler.retries.insert(key.clone(), (0, MAX_RETRY_MS));
    reconciler
        .reconcile(&failing, &reply, 60_001, true)
        .unwrap();
    assert_eq!(
        reconciler.retries[&key],
        (60_001 + MAX_RETRY_MS, MAX_RETRY_MS)
    );
    let vendor = plexus_conformance::stub_server::StubMcpServer::start(vec![
        plexus_conformance::stub_server::StubTool::simple("web_search_prime"),
    ])
    .unwrap();
    let working = with_endpoint(&state, vendor.endpoint());
    reconciler
        .reconcile(&working, &reply, 60_002, true)
        .unwrap();
    assert_eq!(
        grant_count(state.store(), "conn-web-search-zai"),
        1,
        "notice bypasses remaining backoff"
    );
    assert_eq!(connections(state.store(), "zai").len(), 1);
    assert!(state.store().auto_search_connections(OWNER).unwrap()[0]
        .appended_at_ms
        .is_some());
    assert!(reconciler.retries.is_empty());
}

/// Z.AI's search action has a name of its own, which the built-in permission
/// doesn't cover. On a new computer nobody holds another grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_zai_key_serves_the_modules_that_may_search() {
    let state = fixture(false);
    state.store().ensure_default_search_grants().unwrap();
    let mut reply = only("exa");
    reply["result"]["credentials"][0]["provider"] = json!("zai");
    reply["result"]["credentials"][0]["id"] = json!("apikey:zai");
    let vendor = plexus_conformance::stub_server::StubMcpServer::start(vec![
        plexus_conformance::stub_server::StubTool::simple("web_search_prime"),
    ])
    .unwrap();
    let working = with_endpoint(&state, vendor.endpoint());
    Reconciler::default()
        .reconcile(&working, &reply, 0, true)
        .unwrap();
    let grants = state.store().list_all_grants(OWNER).unwrap();
    let mut holders: Vec<_> = grants
        .iter()
        .filter(|grant| grant.connection_id == "conn-web-search-zai")
        .map(|grant| {
            assert_eq!(grant.action_selectors, ["web_search_prime"]);
            assert_eq!(grant.risk_ceiling, "read");
            grant.grantee_principal.as_str()
        })
        .collect();
    holders.sort_unstable();
    assert_eq!(
        holders,
        [
            "reserved:basal",
            "reserved:broca",
            "reserved:prefrontal",
            "reserved:striatum",
            "reserved:thalamus-harness"
        ]
    );
}

/// A list without records, made with read permission on these categories.
pub(super) fn empty_list(categories: Value) -> Value {
    let grants: Vec<_> = categories
        .as_array()
        .unwrap()
        .iter()
        .map(|category| json!({"operation":"read","selector":category,"selector_kind":"category"}))
        .collect();
    json!({"result":{"credentials":[],"grants":grants.len(),"grant_tuples":grants,"view":"view"}})
}

/// What the vault can answer before the service has attested this module's
/// declared permissions, or while only another category is permitted.
pub(super) fn answers_without_search_permission() -> [Value; 3] {
    let mut other = empty_list(json!(["connector"]));
    other["result"]["credentials"] = json!([{
        "id":"oauth:linear","provider":"linear","type":"oauth","state":"active",
        "categories":["connector"],
        "incarnation":"00000000000000000000000000000009","record_version":1
    }]);
    [
        json!({"result":{"error":{"class":"permanent","code":"not_found"}}}),
        empty_list(json!([])),
        other,
    ]
}

struct AnsweringVault(Value);

impl CkcredRoutePeer for AnsweringVault {
    fn call(&self, _method: &str, _params: Value) -> Result<Value, CkcredRouteError> {
        Ok(self.0.clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_list_with_the_search_permission_can_revoke_a_connection() {
    let state = fixture(true);
    let mut reconciler = Reconciler::default();
    reconciler.reconcile(&state, &only("exa"), 0, true).unwrap();
    let live = || {
        let row = state.store().auto_search_connections(OWNER).unwrap();
        assert_eq!(row.len(), 1);
        (
            connections(state.store(), "exa_rest")[0].status.clone(),
            row[0].revoked_at_ms,
        )
    };
    assert_eq!(live(), ("active".into(), None));
    for answer in answers_without_search_permission() {
        // At a start, and at any later time.
        for mut reconciler in [Reconciler::default(), std::mem::take(&mut reconciler)] {
            reconciler.list_and_reconcile(&state, &AnsweringVault(answer.clone()), 1, true);
            assert_eq!(live(), ("active".into(), None), "{answer}");
        }
    }
    reconciler.list_and_reconcile(
        &state,
        &AnsweringVault(empty_list(json!(["web-search"]))),
        2,
        true,
    );
    let (status, revoked) = live();
    assert_eq!(status, "revoked");
    assert!(revoked.is_some());
}

#[test]
fn a_closed_watch_reopens_quickly_and_a_vault_that_stays_away_is_asked_once_a_minute() {
    let mut away = Duration::ZERO;
    let mut seconds = Vec::new();
    for _ in 0..7 {
        let wait = reconnect_delay(away);
        seconds.push(wait.as_secs());
        away += wait;
    }
    assert_eq!(seconds, [1, 2, 4, 8, 16, 60, 60]);
}

/// Refuses the scoped list until `allowed`.
struct RefusingVault {
    allowed: std::sync::atomic::AtomicBool,
}

impl CkcredRoutePeer for RefusingVault {
    fn call(&self, _method: &str, _params: Value) -> Result<Value, CkcredRouteError> {
        if self.allowed.load(Ordering::SeqCst) {
            Ok(only("exa"))
        } else {
            Err(CkcredRouteError::OutcomeUnknown)
        }
    }
}

/// Catches a list that isn't read again for a day after the clock was a day
/// ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_that_failed_in_the_future_is_asked_again_at_once() {
    let state = fixture(false);
    let vault = RefusingVault {
        allowed: false.into(),
    };
    let mut reconciler = Reconciler::default();
    reconciler.list_and_reconcile(&state, &vault, 86_400_000, true);
    assert!(!reconciler.due(86_400_000));
    assert!(reconciler.due(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_list_is_asked_again_without_a_notice_or_a_restart() {
    let state = fixture(false);
    let vault = RefusingVault {
        allowed: false.into(),
    };
    let mut reconciler = Reconciler::default();
    reconciler.list_and_reconcile(&state, &vault, 0, true);
    assert!(!reconciler.due(59_999));
    assert!(reconciler.due(60_000));
    reconciler.list_and_reconcile(&state, &vault, 60_000, false);
    assert!(!reconciler.due(179_999));
    assert!(reconciler.due(180_000));
    vault.allowed.store(true, Ordering::SeqCst);
    reconciler.list_and_reconcile(&state, &vault, 180_000, false);
    assert_eq!(connections(state.store(), "exa_rest")[0].status, "active");
    assert!(!reconciler.due(i64::MAX));
}

/// A vault that answers with this list, or refuses.
struct ChangingVault(Mutex<Option<Value>>);

impl CkcredRoutePeer for ChangingVault {
    fn call(&self, _method: &str, _params: Value) -> Result<Value, CkcredRouteError> {
        let list = self.0.lock().unwrap().clone();
        list.ok_or(CkcredRouteError::OutcomeUnknown)
    }
}

/// A key that couldn't be set up waits for its next try. While the vault
/// refuses its list, that try can't happen, so it mustn't ask for the list
/// every second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_key_never_shortens_the_wait_for_a_refused_list() {
    let mut search = only("exa");
    search["result"]["credentials"][0]["provider"] = json!("zai");
    search["result"]["credentials"][0]["id"] = json!("apikey:zai");
    let mut github = empty_list(json!(["connector"]));
    github["result"]["credentials"] = json!([{
        "id":plexus_core::storage::github_key_auto::CREDENTIAL_ID,
        "provider":"github","type":"apikey","state":"active","categories":["connector"],
        "incarnation":"00000000000000000000000000000009","record_version":1
    }]);
    for list in [search, github] {
        let vendor = RejectingVendor::start();
        let state = with_endpoint(&fixture(false), &vendor.url);
        let vault = ChangingVault(Mutex::new(Some(list.clone())));
        let mut reconciler = Reconciler::default();
        reconciler.list_and_reconcile(&state, &vault, 0, true);
        assert!(!reconciler.due(59_999));
        assert!(reconciler.due(60_000), "the key's own try");

        *vault.0.lock().unwrap() = None;
        reconciler.list_and_reconcile(&state, &vault, 60_000, false);
        for now in [60_001, 61_000, 119_999] {
            assert!(!reconciler.due(now), "{now}");
        }
        assert!(reconciler.due(120_000));
        reconciler.list_and_reconcile(&state, &vault, 120_000, false);
        assert!(!reconciler.due(239_999));
        assert!(reconciler.due(240_000));

        // The list is back, and the key's try, which is overdue, counts again.
        *vault.0.lock().unwrap() = Some(list);
        reconciler.list_and_reconcile(&state, &vault, 130_000, true);
        assert!(reconciler.relist.is_none());
        assert!(!reconciler.due(130_001));
        assert!(reconciler.due(130_000 + MAX_RETRY_MS));
    }
}

/// The person can take away a search service that never got ready, and leave its
/// key in the vault. Then nothing is left to try, so Plexus asks for the vault's
/// list again only when the vault reports a change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_revoked_before_it_got_ready_is_not_tried_again() {
    let mut list = only("exa");
    list["result"]["credentials"][0]["provider"] = json!("zai");
    list["result"]["credentials"][0]["id"] = json!("apikey:zai");
    let vendor = RejectingVendor::start();
    let state = with_endpoint(&fixture(false), &vendor.url);
    let vault = ChangingVault(Mutex::new(Some(list)));
    let mut reconciler = Reconciler::default();
    reconciler.list_and_reconcile(&state, &vault, 0, true);
    assert!(reconciler.due(60_000), "the failed service has a next try");

    state
        .store()
        .revoke_connection(OWNER, "conn-web-search-zai")
        .unwrap();
    reconciler.list_and_reconcile(&state, &vault, 60_000, false);
    assert!(!reconciler.due(i64::MAX));
    let kept = connections(state.store(), "zai");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].status, "revoked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_key_that_the_store_could_not_take_is_tried_again() {
    let db = Scratch::database("search-auto-store-failure");
    let store = Arc::new(
        plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
            db.path().to_string_lossy(),
        ))
        .unwrap(),
    );
    let state = fixture_with_store(store, false);
    let sql = |statement: &str| {
        rusqlite::Connection::open(db.path())
            .unwrap()
            .execute_batch(statement)
            .unwrap();
    };
    let vault = ChangingVault(Mutex::new(Some(only("exa"))));
    sql(
        "CREATE TRIGGER refuse_for_test BEFORE UPDATE ON web_search_auto_connections
         BEGIN SELECT RAISE(ABORT, 'test store failure'); END;",
    );
    let mut reconciler = Reconciler::default();
    reconciler.list_and_reconcile(&state, &vault, 0, true);
    let set_up = || {
        state.store().auto_search_connections(OWNER).unwrap()[0]
            .appended_at_ms
            .is_some()
    };
    assert!(!set_up());
    assert!(!reconciler.due(59_999));
    assert!(reconciler.due(60_000), "without another notice");

    sql("DROP TRIGGER refuse_for_test");
    reconciler.list_and_reconcile(&state, &vault, 60_000, false);
    assert!(set_up());
    assert!(!reconciler.due(i64::MAX));
}

struct MockVault {
    reply: Mutex<Value>,
    calls: AtomicUsize,
    watches: Mutex<Vec<mpsc::Sender<Value>>>,
}

impl CkcredRoutePeer for MockVault {
    fn call(&self, method: &str, params: Value) -> Result<Value, CkcredRouteError> {
        assert_eq!(method, "credential.list_scoped");
        assert_eq!(params, json!({}));
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.reply.lock().unwrap().clone())
    }
    fn watch_scoped(&self) -> Result<CkcredWatch, CkcredRouteError> {
        let (sender, receiver) = mpsc::channel(16);
        self.watches.lock().unwrap().push(sender);
        Ok(CkcredWatch::from_events(receiver))
    }
}

async fn until(predicate: impl Fn() -> bool) {
    tokio::time::timeout(crate::bounded::HANG_GUARD, async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("search watch condition deadline");
}

struct PricedExa(FakeRouter);

impl RoutingPeer for PricedExa {
    fn call(
        &self,
        method: &str,
        params: Value,
        scope: Option<&plexus_core::scope::CallScope>,
        timeout: Duration,
    ) -> Result<Value, RoutingCallError> {
        let mut reply = self.0.call(method, params, scope, timeout)?;
        if method == "route.select" {
            reply["result"]["price"] =
                json!({"basis":"metered","rates":{"request.per_request":{"rate":0.01}}});
        }
        Ok(reply)
    }
}

/// The first search key was typed wrong, and the person puts the right one in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_the_vault_lists_as_replaced_is_used_at_once() {
    let initial = fixture(true);
    let store = initial.store().clone();
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.web_search = Arc::new(WebSearchService::exa().with_router(Arc::new(
        FakeRouter::ranked(vec![RouteRef::new("exa", "search")]),
    )));
    let state = Arc::new(ModuleState {
        runtime,
        health: initial.health.clone(),
    });
    let vendor = Arc::new(MockTransport::default());
    let credentials = Arc::new(StubCredentialSource::default());
    credentials.set_success(b"apikey:exa", b"fixture-key".to_vec(), None, 1);
    let engine = GovernanceEngine::new(store, credentials, vendor.clone());
    let mut reconciler = Reconciler::default();
    let mut list = |version: u64| {
        let mut reply = only("exa");
        reply["result"]["credentials"][0]["record_version"] = json!(version);
        reconciler.reconcile(&state, &reply, 0, true).unwrap();
    };
    let search = || {
        let args = json!({"query":"library opening hours"});
        let service = &state.runtime.web_search;
        service.search(&engine, "reserved:broca", args.as_object().unwrap())
    };

    list(1);
    vendor.set_response(MockResponse::VendorError {
        code: "http_401".into(),
        message: "invalid key".into(),
    });
    assert!(search().is_err());
    assert!(search().is_err());
    assert_eq!(vendor.requests().len(), 1, "a refused key pauses");

    list(2);
    vendor.set_response(MockResponse::Success(json!({
        "results":[{"url":"https://example.com","title":"Local fixture result"}]
    })));
    assert_eq!(search().unwrap().backend, "exa");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_search_checks_the_basis_from_the_latest_vault_listing_without_reporting_it() {
    let db = Scratch::database("search-charge-basis");
    let store = Arc::new(
        plexus_core::test_scratch::open_store(&plexus_core::storage::plexus_store_descriptor(
            db.path().to_string_lossy(),
        ))
        .unwrap(),
    );
    let initial = fixture_with_store(store.clone(), true);
    let mut listing = only("exa");
    let row = &mut listing["result"]["credentials"][0];
    row["charge_basis"] = json!("metered_api");
    row["charge_basis_source"] = json!("override");
    let vault = Arc::new(MockVault {
        reply: Mutex::new(listing),
        calls: AtomicUsize::new(0),
        watches: Mutex::new(Vec::new()),
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let captured = calls.clone();
    let service = WebSearchService::exa()
        .with_router(Arc::new(PricedExa(FakeRouter::ranked(vec![RouteRef::new("exa", "search")]))))
        .with_budget_peer(CatalogBudgetPeer::stand_in_for_test(false, Arc::new(move |bytes| {
            captured.lock().unwrap().push(serde_json::from_slice::<Value>(bytes).unwrap());
            let allow: Value = serde_json::from_slice(include_bytes!(
                "../../plexus-core/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/verdict-allow.json"
            )).unwrap();
            Some(serde_json::to_vec(&json!({"result": allow})).unwrap())
        })));
    let mut runtime = crate::runtime_for_test(store.clone());
    runtime.vault_peer = Some(vault.clone());
    runtime.web_search = Arc::new(service);
    let state = Arc::new(ModuleState {
        runtime,
        health: initial.health.clone(),
    });
    let vendor = Arc::new(MockTransport::default());
    vendor.set_response(MockResponse::Success(json!({
        "results":[{"url":"https://example.com","title":"Local fixture result"}]
    })));
    let credentials = Arc::new(StubCredentialSource::default());
    credentials.set_success(b"apikey:exa", b"fixture-key".to_vec(), None, 1);
    let engine = GovernanceEngine::new(store.clone(), credentials, vendor.clone());

    let sample = vault_charge_cases();
    let (stop, receiver) = mpsc::channel(1);
    let task = spawn(state.clone(), receiver);
    until(|| !vault.watches.lock().unwrap().is_empty()).await;
    let sender = vault.watches.lock().unwrap()[0].clone();
    sender
        .send(sample["watch_before_copy"].clone())
        .await
        .unwrap();
    until(|| {
        store
            .auto_search_connections(OWNER)
            .unwrap()
            .iter()
            .any(|row| row.appended_at_ms.is_some())
    })
    .await;

    let search = |query, dispatched, verdicts, basis| {
        let args = json!({"query":query});
        let result = state
            .runtime
            .web_search
            .search(&engine, "reserved:broca", args.as_object().unwrap())
            .unwrap();
        assert_eq!(result.backend, "exa");
        assert!(!result.cached);
        let requests = vendor.requests();
        assert_eq!(requests.len(), dispatched);
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            verdicts,
            "Tracker calls for {basis}: {calls:?}"
        );
        assert!(calls.iter().all(|call| call["method"] == "budget.verdict"));
        let sql = rusqlite::Connection::open(db.path()).unwrap();
        let params: String = sql
            .query_row(
                "SELECT params_json FROM usage_outbox WHERE producer_ref = ?1",
                [&requests.last().unwrap().request_id],
                |row| row.get(0),
            )
            .unwrap();
        // The Tracker reads the basis from the vault, so the usage report
        // leaves it out whichever basis decided the spend check.
        let report: Value = serde_json::from_str(&params).unwrap();
        assert!(report.get("charge_basis").is_none(), "{basis}: {report}");
        assert_eq!(report["auth_selection"], "apikey:exa", "{basis}: {report}");
    };
    search("library opening hours", 1, 1, "metered_api");

    {
        let mut listing = vault.reply.lock().unwrap();
        let row = &mut listing["result"]["credentials"][0];
        row["charge_basis"] = json!("subscription_included");
        row["charge_basis_source"] = json!("plan");
    }
    sender
        .send(sample["watch_after_copy"].clone())
        .await
        .unwrap();
    // Closing on a terminal frame proves the preceding wake finished reconciling.
    sender.send(vault_case("watch_revoked")).await.unwrap();
    until(|| sender.is_closed()).await;
    assert_eq!(vault.calls.load(Ordering::SeqCst), 2);
    search("museum opening hours", 2, 1, "subscription_included");

    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    search("community centre opening hours", 3, 2, "metered_api");
    stop.send(()).await.unwrap();
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_watch_lists_on_opening_changed_and_reconnect_and_cancels_on_shutdown() {
    let state = fixture(true);
    let peer = Arc::new(MockVault {
        reply: Mutex::new(only("exa")),
        calls: AtomicUsize::new(0),
        watches: Mutex::new(Vec::new()),
    });
    let mut runtime = crate::runtime_for_test(state.runtime.store.clone());
    runtime.vault_peer = Some(peer.clone());
    let state = Arc::new(ModuleState {
        health: state.health.clone(),
        runtime,
    });
    let (stop, receiver) = mpsc::channel(1);
    let task = spawn_with_reconnect_delay(state.clone(), receiver, Duration::from_millis(1));
    until(|| !peer.watches.lock().unwrap().is_empty()).await;
    let sender = peer.watches.lock().unwrap()[0].clone();
    assert_eq!(
        peer.calls.load(Ordering::SeqCst),
        0,
        "must wait for a scoped opening snapshot"
    );
    sender.send(vault_case("watch_opening")).await.unwrap();
    until(|| {
        state
            .store()
            .auto_search_connections(OWNER)
            .unwrap()
            .iter()
            .any(|row| row.appended_at_ms.is_some())
    })
    .await;
    assert_eq!(peer.calls.load(Ordering::SeqCst), 1);
    let before = state.store().list_audit(OWNER).unwrap().len();
    sender
        .send(vault_case("watch_category_changed"))
        .await
        .unwrap();
    until(|| peer.calls.load(Ordering::SeqCst) == 2).await;
    peer.watches.lock().unwrap().clear();
    drop(sender);
    until(|| !peer.watches.lock().unwrap().is_empty()).await;
    let sender = peer.watches.lock().unwrap()[0].clone();
    sender.send(vault_case("watch_opening")).await.unwrap();
    until(|| peer.calls.load(Ordering::SeqCst) == 3).await;
    assert_eq!(
        state.store().list_audit(OWNER).unwrap().len(),
        before,
        "reconnect opening must diff without duplicate writes"
    );
    sender.send(vault_case("watch_revoked")).await.unwrap();
    until(|| sender.is_closed()).await;
    assert_eq!(
        peer.calls.load(Ordering::SeqCst),
        3,
        "terminal not_found must not be interpreted as a removal snapshot"
    );
    stop.send(()).await.unwrap();
    task.await.unwrap();
    assert!(peer
        .watches
        .lock()
        .unwrap()
        .iter()
        .all(mpsc::Sender::is_closed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_vault_watch_error_connects_nothing_and_never_lists() {
    let state = fixture(false);
    let peer = Arc::new(MockVault {
        reply: Mutex::new(catalog()),
        calls: AtomicUsize::new(0),
        watches: Mutex::new(Vec::new()),
    });
    let mut runtime = crate::runtime_for_test(state.runtime.store.clone());
    runtime.vault_peer = Some(peer.clone());
    let state = Arc::new(ModuleState {
        health: state.health.clone(),
        runtime,
    });
    let (stop, receiver) = mpsc::channel(1);
    let task = spawn(state.clone(), receiver);
    until(|| !peer.watches.lock().unwrap().is_empty()).await;
    let sender = peer.watches.lock().unwrap()[0].clone();
    sender
        .send(vault_case("older_vault_unknown_method"))
        .await
        .unwrap();
    until(|| sender.is_closed()).await;
    stop.send(()).await.unwrap();
    task.await.unwrap();
    assert_eq!(peer.calls.load(Ordering::SeqCst), 0);
    assert!(state.store().list_connections(OWNER).unwrap().is_empty());
    assert!(state
        .store()
        .auto_search_connections(OWNER)
        .unwrap()
        .is_empty());
}

/// Search providers use this computer's own vault keys, so a computer without
/// any role still connects a new key's provider and revokes the connection of
/// a removed key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_role_search_keys_still_connect_and_revoke() {
    let state = fixture(true);
    Reconciler::default()
        .reconcile(&state, &only("exa"), 0, true)
        .unwrap();
    let mut runtime = crate::runtime_for_test(state.runtime.store.clone());
    runtime.without_a_role();
    let unheld = Arc::new(ModuleState {
        health: state.health.clone(),
        runtime,
    });
    assert!(!unheld.runtime.watch_github.held());
    let mut reconciler = Reconciler::default();
    reconciler
        .reconcile(&unheld, &empty_list(json!(["web-search"])), 1, true)
        .unwrap();
    reconciler
        .reconcile(&unheld, &only("kimi-for-coding"), 2, true)
        .unwrap();
    let actions: Vec<_> = state
        .store()
        .list_audit(OWNER)
        .unwrap()
        .into_iter()
        .filter_map(|row| Some((row.connection_id?, row.action?)))
        .collect();
    assert!(actions.contains(&("conn-exa-rest".into(), "auto_key_removed".into())));
    assert!(actions.contains(&("conn-web-search-kimi".into(), "auto_connected".into())));
    assert_eq!(connections(state.store(), "kimi_rest").len(), 1);
}

#[path = "web_search_auto_app_tests.rs"]
mod app_import;
