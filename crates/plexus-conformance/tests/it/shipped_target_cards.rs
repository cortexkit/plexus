use std::sync::{Arc, Mutex};
use std::time::Duration;

use plexus_conformance::{ConnectorFixture, StubMcpServer, StubTool};
use plexus_core::consent_card::CONSENT_REQUEST;
use plexus_core::scope::{CallScope, ScopeDescription, ScopeReadError, ScopeReader, ScopeStatus};
use plexus_core::storage::plexus_store_descriptor;
use plexus_core::test_scratch::Scratch;
use plexus_core::{
    ingest_value, AuthorizationRequest, CatalogReconciler, ConsentCards, Denial,
    ElicitationCallError, ElicitationRoute, GovernanceEngine, GrantInput, IngestedManifest,
    McpConnection, McpRemoteTransport, MockTransport, ResolvedCredential, Risk,
    StubCredentialSource, AUTHORITY_INVOKE, CATALOG_PRINCIPAL,
};
use serde_json::{json, Value};

pub(super) fn load(vendor: &str) -> IngestedManifest {
    let source =
        std::fs::read_to_string(super::catalog_dir().join(format!("{vendor}.jsonc"))).unwrap();
    plexus_conformance::drift::ingest_manifest(&source).unwrap()
}

#[derive(Default)]
struct Cards(Mutex<Vec<Value>>);

impl ElicitationRoute for Cards {
    fn supports_transient_preview(&self) -> bool {
        true
    }

    fn call_scoped(
        &self,
        _: &CallScope,
        operation: &str,
        body: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        assert_eq!(operation, CONSENT_REQUEST);
        self.0.lock().unwrap().push(body);
        Ok(json!({"elicitation_id":"card-sample"}))
    }
}

struct LiveScope(CallScope);

impl ScopeReader for LiveScope {
    fn describe(&self, _: &str, _: &str) -> Result<ScopeDescription, ScopeReadError> {
        Ok(ScopeDescription {
            parent: None,
            expires_at_ms: None,
            status: ScopeStatus::Live,
            owner_synced: true,
            owner_configured: true,
            live: Some(self.0.clone()),
        })
    }
}

fn cards_for(vendor: &str, calls: Vec<(StubTool, Value)>) -> Vec<Value> {
    let shipped = load(vendor);
    let mut manifest = serde_json::to_value(&shipped.manifest).unwrap();
    // Higher-risk actions normally need a different approval path. Lower the
    // severity in the test copy so the local card uses the shipped declarations.
    manifest["tier"] = json!("S2");
    let actions = manifest["actions_baseline"].as_array_mut().unwrap();
    actions.retain(|action| calls.iter().any(|(tool, _)| action["name"] == tool.name));
    assert_eq!(actions.len(), calls.len());
    for action in actions {
        if action["risk"] == "destructive" {
            action["risk"] = json!("write");
        }
    }
    let manifest = ingest_value(manifest).unwrap();
    let scratch = Scratch::database("shipped-target-cards");
    let store = Arc::new(
        plexus_core::test_scratch::open_store(&plexus_store_descriptor(scratch.to_str().unwrap()))
            .unwrap(),
    );
    store.upsert_manifest(CATALOG_PRINCIPAL, &manifest).unwrap();
    store
        .insert_connection("direct", "connection", vendor, "active", &json!({}))
        .unwrap();
    store
        .seed_catalog_from_manifest("direct", "connection", vendor)
        .unwrap();
    store
        .insert_grant(&GrantInput {
            grant_id: "invoke".into(),
            principal: "direct".into(),
            connection_id: "connection".into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "write".into(),
            action_selectors: calls.iter().map(|(tool, _)| tool.name.clone()).collect(),
            authority_kind: AUTHORITY_INVOKE.into(),
            expires_at: None,
        })
        .unwrap();

    let stub = StubMcpServer::start(calls.iter().map(|(tool, _)| tool.clone()).collect()).unwrap();
    CatalogReconciler::new(
        store.clone(),
        Arc::new(McpRemoteTransport::default()),
        Default::default(),
    )
    .refresh(
        "direct",
        &McpConnection::new("connection", stub.endpoint()),
        &manifest.manifest,
        &ResolvedCredential::anonymous(),
    )
    .unwrap();
    let scope = CallScope {
        owner: "reserved:prefrontal".into(),
        scope_ref: "staff".into(),
        scope_epoch: 1,
        kind: Some("head".into()),
        parent: None,
        parent_state: None,
        agent_id: Some("agent-a".into()),
        delegates: true,
        owner_authorized: true,
        flow_id: None,
    };
    let capture = Arc::new(Cards::default());
    let transport = Arc::new(MockTransport::default());
    let engine = GovernanceEngine::new(
        store,
        Arc::new(StubCredentialSource::default()),
        transport.clone(),
    )
    .with_scope_reader(Arc::new(LiveScope(scope.clone())))
    .with_consent_cards(Arc::new(
        ConsentCards::new(capture.clone())
            .with_fleet_labels(|_| [("agent-a".into(), "ALF".into())].into()),
    ));
    for (tool, args) in calls {
        let result = engine.authorize(
            AuthorizationRequest::new("direct", "connection", &tool.name, args)
                .with_scope_attribution_only(scope.clone()),
        );
        assert!(
            matches!(result, Err(Denial::ActionRequestCreated { .. })),
            "{vendor}/{}: {result:?}",
            tool.name
        );
    }
    assert!(transport.requests().is_empty());
    let captured = capture.0.lock().unwrap().clone();
    captured
}

#[test]
fn resend_card_covers_to_and_cc_when_bcc_is_omitted() {
    let send = ConnectorFixture::by_name("resend")
        .unwrap()
        .stub_tools()
        .into_iter()
        .find(|tool| tool.name == "send-email")
        .unwrap();
    let cards = cards_for(
        "resend",
        vec![(
            send,
            json!({
                "to":["bob@example.com"], "cc":["alice@example.com"], "from":"sender@vendor.example",
                "subject":"Status", "text":"Everything is ready."
            }),
        )],
    );
    let card = &cards[0];
    assert_eq!(
        card["options"],
        json!([
            {"id":"approve","effect":"grant","label":"Allow once"},
            {"id":"always_exact","effect":"grant","label":"Always allow ALF to send mail to these 2 addresses"},
            {"id":"always_scope","effect":"grant","label":"Always allow ALF to send mail to anyone at example.com"},
            {"id":"deny","effect":"decline","label":"Don't allow"}
        ])
    );
    let preview = card["transient_preview"]["text"].as_str().unwrap();
    assert!(
        preview.contains("bob@example.com") && preview.contains("alice@example.com"),
        "{preview}"
    );
    println!(
        "Resend card sample: {}",
        json!({
            "target": card["target"], "options": card["options"],
            "transient_preview": card["transient_preview"]
        })
    );
}

#[test]
fn browserbase_card_offers_the_registered_domain_and_its_subdomains() {
    let navigate = ConnectorFixture::by_name("browserbase")
        .unwrap()
        .stub_tools()
        .into_iter()
        .find(|tool| tool.name == "navigate")
        .unwrap();
    let cards = cards_for(
        "browserbase",
        vec![(navigate, json!({"url":"https://www.example.com/x"}))],
    );
    let options = cards[0]["options"].as_array().unwrap();
    let ids = options
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["approve", "always_exact", "always_scope", "deny"]);
    assert_eq!(
        options[2]["label"],
        "Always allow ALF to navigate to example.com and its subdomains"
    );
}

#[test]
fn workspace_writes_remain_targetless_and_offer_only_action_rules() {
    for vendor in ["linear", "notion", "sentry", "neon", "supabase"] {
        let calls: Vec<_> = load(vendor)
            .manifest
            .actions_baseline
            .into_iter()
            .filter(|action| action.risk != Risk::Read)
            .map(|action| {
                assert!(
                    action.targets.is_none(),
                    "{vendor}/{} is targetless",
                    action.name
                );
                (StubTool::simple(action.name), json!({}))
            })
            .collect();
        assert!(!calls.is_empty(), "{vendor} declares writes");
        let count = calls.len();
        let cards = cards_for(vendor, calls);
        assert_eq!(cards.len(), count, "{vendor}");
        for card in cards {
            let ids = card["options"]
                .as_array()
                .unwrap()
                .iter()
                .map(|option| option["id"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(ids, ["approve", "always_action", "deny"], "{vendor}");
        }
    }
}
