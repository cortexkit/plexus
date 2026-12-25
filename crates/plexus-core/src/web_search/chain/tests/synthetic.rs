//! Shipped Synthetic Search manifest exercised through governed dispatch and
//! the real REST response path. No live provider or vault is contacted.
//! `perplexity.rs` tests the errors that the chain treats alike for every provider.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::transport::{TransportRequest, TransportResponse};
use std::sync::Mutex;

const CONNECTION: &str = "synthetic-rest";
const CREDENTIAL: &str = "apikey:synthetic";

#[derive(Default)]
struct RecordingVault {
    requested: Mutex<Vec<String>>,
}

impl CredentialSource for RecordingVault {
    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        self.requested.lock().unwrap().push(id.into());
        Ok(ResolvedCredential::new(
            b"test-credential".to_vec(),
            None,
            7,
        ))
    }
}

fn manifest() -> crate::manifest::AppManifest {
    crate::manifest::ingest_value(
        serde_json::from_str(
            &subc_jsonc::jsonc_to_json(include_str!(
                "../../../../../../catalog/synthetic_rest.jsonc"
            ))
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
    .manifest
}

fn connect(engine: &Engine) {
    let store = engine.store();
    store
        .insert_connection(
            "direct",
            CONNECTION,
            "synthetic_rest",
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", CONNECTION, CREDENTIAL.as_bytes())
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    let schema = manifest().actions_baseline[0]
        .http
        .as_ref()
        .unwrap()
        .args_schema
        .clone();
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            name: "search".into(),
            title: None,
            schema_hash: crate::jcs_sha256(&schema).unwrap(),
            schema,
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    store
        .insert_grant(&GrantInput {
            principal: "direct".into(),
            connection_id: CONNECTION.into(),
            grant_id: "synthetic-direct".into(),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
    order(engine, &["synthetic", "exa"]);
}

fn service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(SyntheticRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    request: String,
    vault: Arc<RecordingVault>,
}

fn recorded_search(record: &str) -> Recorded {
    let records: Value =
        serde_json::from_str(include_str!("../../backend/synthetic/fixtures.json")).unwrap();
    let response = records[record].clone();
    let (fixture, _) =
        super::super::super::tests::granted_exa_engine(&format!("chain-synthetic-{record}"));
    connect(&fixture);
    fixture
        .store()
        .set_web_search_order(&["synthetic".into()])
        .unwrap();
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "synthetic",
        std::time::Duration::from_secs(30),
        {
            let received = received.clone();
            move |_, request| {
                *received.lock().unwrap() = request.to_string();
                let body = response["body"].as_str().unwrap();
                format!("HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    response["status"].as_u64().unwrap(), response["headers"].as_str().unwrap(), body.len())
            }
        },
    );
    let mut config = RestConfig::from_manifest(&manifest());
    config.base_url = endpoint;
    let vault = Arc::new(RecordingVault::default());
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        vault.clone(),
        Arc::new(RestTransport::new(config)),
    );
    let service = service();
    let result = service.search(
        &engine,
        "direct",
        json!({
            "query": "weather report", "max_results": 3
        })
        .as_object()
        .unwrap(),
    );
    server
        .join()
        .unwrap_or_else(|error| panic!("{record}: {error}; {result:?}"));
    let request = received.lock().unwrap().clone();
    Recorded {
        result,
        service,
        request,
        vault,
    }
}

#[test]
fn keyed_search_post_sends_named_bearer_credential_and_query_only() {
    let recorded = recorded_search("success");
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "synthetic");
    assert_eq!(response.results.len(), 2);
    assert_eq!(response.results[0].url, "https://example.com/article");
    assert_eq!(
        response.results[0].excerpt,
        "A relevant excerpt from the page."
    );
    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("POST /v2/search HTTP/1.1\r\n"),
        "Search must use POST /v2/search: {head}"
    );
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-credential")),
        "the vault key must travel as a bearer token: {head}"
    );
    let sent: Value = serde_json::from_str(body).unwrap();
    assert_eq!(sent, json!({"query": "weather report"}));
    assert_eq!(*recorded.vault.requested.lock().unwrap(), [CREDENTIAL]);
    assert!(recorded.service.chain_cooldowns.lock().unwrap().is_empty());
}

#[test]
fn full_tool_boundary_dispatches_and_uses_one_allowance() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("synthetic-boundary");
    connect(&engine);
    engine
        .store()
        .set_web_search_order(&["synthetic".into()])
        .unwrap();
    engine
        .store()
        .set_web_search_allowance("synthetic", 5)
        .unwrap();
    transport.set_response(crate::transport::MockResponse::Success(
        json!({"results": []}),
    ));
    let service = service();
    let response = service
        .search(
            &engine,
            "direct",
            json!({
                "query": "é".repeat(500), "max_results": 20
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(response.backend, "synthetic");
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(
        engine
            .store()
            .web_search_allowance_used("synthetic", "direct", NOW)
            .unwrap(),
        1
    );
    assert!(service.chain_cooldowns.lock().unwrap().is_empty());
}

struct LocalOutcome {
    response: TransportResponse,
    dispatched: Mutex<Vec<String>>,
}

impl crate::transport::Transport for LocalOutcome {
    fn dispatch(&self, request: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
        self.dispatched
            .lock()
            .unwrap()
            .push(request.connection_id.clone());
        if request.connection_id == CONNECTION {
            self.response.clone()
        } else {
            TransportResponse::success(
                json!({"results": [{"url": "https://fallback.example/", "title": "Fallback", "text": "Fallback excerpt"}]}),
            )
        }
    }
}

#[test]
fn authorization_denial_does_not_dispatch_or_cool_synthetic() {
    let (fixture, _) = super::super::super::tests::granted_exa_engine("synthetic-denial");
    connect(&fixture);
    let vault = Arc::new(RecordingVault::default());
    let transport = Arc::new(LocalOutcome {
        response: TransportResponse::success(json!({"results": []})),
        dispatched: Mutex::new(Vec::new()),
    });
    let engine = GovernanceEngine::new(fixture.store().clone(), vault.clone(), transport.clone());
    let service = service();
    let result = service.search(
        &engine,
        "ungranted-caller",
        json!({"query": "weather report"}).as_object().unwrap(),
    );
    assert!(
        matches!(
            result,
            Err(WebSearchRefusal::NotGranted | WebSearchRefusal::Grant(_))
        ),
        "{result:?}"
    );
    assert!(vault.requested.lock().unwrap().is_empty());
    assert!(transport.dispatched.lock().unwrap().is_empty());
    assert!(service.chain_cooldowns.lock().unwrap().is_empty());
}
