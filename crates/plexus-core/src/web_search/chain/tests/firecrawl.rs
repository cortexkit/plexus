//! A documented Firecrawl reply, sent through the real REST transport built from
//! the shipped `catalog/firecrawl_rest.jsonc` and served by the chain.
//! The chain treats every provider's errors, empty replies and skips alike;
//! `perplexity.rs`, `parallel.rs` and `outcomes.rs` test those.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::web_search::backend::FirecrawlRestBackend;
use std::sync::Mutex;

const CONNECTION: &str = "firecrawl-rest";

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
    let source = include_str!("../../../../../../catalog/firecrawl_rest.jsonc");
    crate::manifest::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap()
    .manifest
}

/// Connect `connection` of `app_key` for the `direct` principal, which owns
/// it and is the caller every search in these tests runs as. The connection
/// is bound to the vault credential `credential`, with `action` reviewed under
/// `schema` and an invoke grant for `action` to `direct`.
fn connect(
    store: &PlexusStore,
    connection: &str,
    app_key: &str,
    credential: &[u8],
    action: &str,
    schema: Value,
) {
    store
        .insert_connection(
            "direct",
            connection,
            app_key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", connection, credential)
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: "direct".into(),
            connection_id: connection.into(),
            name: action.into(),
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
            connection_id: connection.into(),
            grant_id: format!("{connection}-direct"),
            grantee_principal: "direct".into(),
            risk_ceiling: "read".into(),
            action_selectors: vec![action.into()],
            authority_kind: "invoke".into(),
            expires_at: None,
        })
        .unwrap();
}

fn firecrawl_service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(FirecrawlRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    /// The request sent in Firecrawl's attempt.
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

/// One search answered by the documented success.
fn recorded_success() -> Recorded {
    let recordings: Value =
        serde_json::from_str(include_str!("../../backend/firecrawl/fixtures.json")).unwrap();
    let response = recordings["success"].clone();
    let manifest = shipped_manifest();
    let (fixture, _) = super::super::super::tests::granted_exa_engine("chain-firecrawl-success");
    connect(
        fixture.store(),
        CONNECTION,
        "firecrawl_rest",
        b"apikey:firecrawl",
        "search",
        manifest.actions_baseline[0]
            .http
            .as_ref()
            .unwrap()
            .args_schema
            .clone(),
    );
    order(&fixture, &["firecrawl"]);
    // Complete durable setup first. Admission then follows the server's lifetime,
    // so preparation before dispatch cannot expire its listener.
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "firecrawl",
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
    let service = firecrawl_service();
    let result = service.search(
        &engine,
        "direct",
        json!({
            "query": "firecrawl",
            "max_results": 3,
            "include_domains": ["docs.firecrawl.dev", "github.com"],
            "recency": "month"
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

#[test]
fn a_documented_success_is_served_from_a_bearer_post_to_v2_search() {
    let recorded = recorded_success();
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "firecrawl");
    assert_eq!(
        response
            .results
            .iter()
            .map(|result| (result.url.as_str(), result.title.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                "https://www.firecrawl.dev/",
                "Firecrawl - The Web Data API for AI"
            ),
            (
                "https://github.com/firecrawl/firecrawl",
                "firecrawl/firecrawl: Turn entire websites into LLM-ready markdown"
            )
        ]
    );
    assert_eq!(recorded.cooldown(), None);

    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("POST /v2/search HTTP/1.1\r\n"), "{head}");
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-credential")),
        "the key travels as a bearer token: {head}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({
            "query": "firecrawl",
            "limit": 3,
            "sources": [{"type": "web"}],
            "includeDomains": ["docs.firecrawl.dev", "github.com"],
            "tbs": "qdr:m"
        }),
        "query, limit, web sources, domains and the tbs recency filter travel in the body"
    );
    assert_eq!(
        *recorded.vault.requested.lock().unwrap(),
        ["apikey:firecrawl"],
        "the credential is read from the vault by name at dispatch"
    );
}
