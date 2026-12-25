//! A documented Jina reply, sent through the real REST transport built from the
//! shipped `catalog/jina_rest.jsonc` and served by the chain.
//! The chain treats every provider's errors, empty replies and skips alike;
//! `perplexity.rs`, `parallel.rs` and `outcomes.rs` test those.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::web_search::backend::JinaRestBackend;
use std::sync::Mutex;

const CONNECTION: &str = "jina-rest";

/// Records which vault credential each dispatch asked for.
#[derive(Default)]
struct RecordingVault {
    requested: Mutex<Vec<String>>,
}

impl CredentialSource for RecordingVault {
    fn get_by_id(&self, id: &str) -> Result<ResolvedCredential, CredentialError> {
        self.requested.lock().unwrap().push(id.to_string());
        Ok(ResolvedCredential::new(
            b"test-credential".to_vec(),
            None,
            7,
        ))
    }
}

fn shipped_manifest() -> crate::manifest::AppManifest {
    let source = include_str!("../../../../../../catalog/jina_rest.jsonc");
    crate::manifest::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap()
    .manifest
}

/// Connect the Jina REST connection for the `direct` principal, which owns it
/// and is the caller every search in these tests runs as. It is bound to the
/// vault credential `apikey:jina`, with `search` reviewed under the shipped
/// schema and an invoke grant for `search` to `direct`.
fn connect(store: &PlexusStore, schema: Value) {
    store
        .insert_connection(
            "direct",
            CONNECTION,
            "jina_rest",
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", CONNECTION, b"apikey:jina")
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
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
            grant_id: format!("{CONNECTION}-direct"),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec!["search".into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
}

fn jina_service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(JinaRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    /// The request sent in Jina's attempt.
    request: String,
    vault: Arc<RecordingVault>,
}

impl Recorded {
    fn cooldown(&self) -> Option<i64> {
        self.service
            .chain_cooldowns
            .lock()
            .unwrap()
            .get(CONNECTION)
            .map(|until| until - NOW)
    }
}

/// One search for `query`, answered by the documented success.
fn recorded_success(query: &str) -> Recorded {
    let recordings: Value =
        serde_json::from_str(include_str!("../../backend/jina/fixtures.json")).unwrap();
    let response = recordings["success"].clone();
    let manifest = shipped_manifest();
    let (fixture, _) = super::super::super::tests::granted_exa_engine("chain-jina-success");
    connect(
        fixture.store(),
        manifest.actions_baseline[0]
            .http
            .as_ref()
            .unwrap()
            .args_schema
            .clone(),
    );
    order(&fixture, &["jina"]);
    // Complete durable setup first. Admission then follows the server's lifetime,
    // so preparation before dispatch cannot expire its listener.
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "jina",
        std::time::Duration::from_secs(30),
        {
            let received = received.clone();
            move |_, request| {
                *received.lock().unwrap() = request.to_string();
                let body = response["body"].as_str().unwrap();
                format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    response["status"].as_u64().unwrap(),
                    response["headers"].as_str().unwrap(),
                    body.len()
                )
            }
        },
    );
    let mut config = RestConfig::from_manifest(&manifest);
    config.base_url = endpoint;
    let vault = Arc::new(RecordingVault::default());
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        vault.clone(),
        Arc::new(RestTransport::new(config)),
    );
    let service = jina_service();
    let result = service.search(
        &engine,
        "direct",
        json!({
            "query": query,
            "max_results": 3,
            "include_domains": ["jina.ai"]
        })
        .as_object()
        .unwrap(),
    );
    server.join().unwrap_or_else(|error| {
        panic!("the search did not reach the endpoint: {error}; {result:?}")
    });
    let request = received.lock().unwrap().clone();
    Recorded {
        result,
        service,
        request,
        vault,
    }
}

/// The request head's lines, without the request line.
fn header_lines(head: &str) -> Vec<String> {
    head.lines().skip(1).map(str::to_ascii_lowercase).collect()
}

#[test]
fn a_documented_success_is_served_from_a_bearer_get_with_the_query_as_the_path() {
    let recorded = recorded_success("jina reader");
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "jina");
    assert_eq!(
        response
            .results
            .iter()
            .map(|result| (result.url.as_str(), result.title.as_str()))
            .collect::<Vec<_>>(),
        [
            ("https://jina.ai/reader/", "Reader API - Jina AI"),
            (
                "https://github.com/jina-ai/reader",
                "jina-ai/reader: Convert any URL to an LLM-friendly input"
            )
        ]
    );
    assert_eq!(recorded.cooldown(), None);

    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("GET /jina%20reader?count=3 HTTP/1.1\r\n"),
        "the query is the whole path and count a query parameter: {head}"
    );
    assert_eq!(body, "", "a GET sends no body");
    let headers = header_lines(head);
    assert!(
        headers
            .iter()
            .all(|header| !header.starts_with("x-assert-status-code:")),
        "Jina searches must not request a page-status assertion"
    );
    assert!(
        headers.contains(&"authorization: bearer test-credential".to_string()),
        "the key travels as a bearer token: {head}"
    );
    assert!(
        headers.contains(&"x-site: jina.ai".to_string()),
        "the one requested domain travels in X-Site: {head}"
    );
    assert!(
        headers.contains(&"x-respond-with: no-content".to_string()),
        "Jina is asked not to fetch each result page: {head}"
    );
    assert!(headers.contains(&"accept: application/json".to_string()));
    assert_eq!(
        *recorded.vault.requested.lock().unwrap(),
        ["apikey:jina"],
        "the credential is read from the vault by name at dispatch"
    );
}

#[test]
fn a_query_with_path_and_query_characters_stays_one_path_segment() {
    let recorded = recorded_success("a/b?c=d#e %");
    assert_eq!(recorded.result.unwrap().backend, "jina");
    assert!(
        recorded
            .request
            .starts_with("GET /a%2Fb%3Fc%3Dd%23e%20%25?count=3 HTTP/1.1\r\n"),
        "every reserved character is escaped: {}",
        recorded.request
    );
}
