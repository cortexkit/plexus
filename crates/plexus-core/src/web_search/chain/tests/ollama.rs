//! A documented Ollama reply, sent through the real REST transport built from
//! the shipped `catalog/ollama_rest.jsonc` and served by the chain.
//! The chain treats every provider's errors, empty replies and skips alike;
//! `perplexity.rs`, `parallel.rs` and `outcomes.rs` test those.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::web_search::backend::OllamaRestBackend;
use std::sync::Mutex;

const CONNECTION: &str = "ollama-rest";
/// The vault credential the Ollama connection is bound to: an ollama.com
/// account key, as `crate::web_search::providers` names it.
const CREDENTIAL: &str = "apikey:ollama-cloud";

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
    let source = include_str!("../../../../../../catalog/ollama_rest.jsonc");
    crate::manifest::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap()
    .manifest
}

/// Connect the Ollama REST connection for the `direct` principal, which owns
/// it and is the caller every search in these tests runs as. It is bound to
/// the vault credential `apikey:ollama-cloud`, with `search` reviewed under
/// the shipped schema and an invoke grant for `search` to `direct`.
fn connect(store: &PlexusStore, schema: Value) {
    store
        .insert_connection(
            "direct",
            CONNECTION,
            "ollama_rest",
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

fn ollama_service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(OllamaRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    /// The request sent in Ollama's attempt.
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
        serde_json::from_str(include_str!("../../backend/ollama/fixtures.json")).unwrap();
    let response = recordings["success"].clone();
    let ollama_manifest = shipped_manifest();
    let (fixture, _) = super::super::super::tests::granted_exa_engine("chain-ollama-success");
    connect(
        fixture.store(),
        ollama_manifest.actions_baseline[0]
            .http
            .as_ref()
            .unwrap()
            .args_schema
            .clone(),
    );
    order(&fixture, &["ollama"]);
    // Complete durable setup first. Admission then follows the server's lifetime,
    // so preparation before dispatch cannot expire its listener.
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "ollama",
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
    let mut config = RestConfig::from_manifest(&ollama_manifest);
    config.base_url = endpoint;
    let vault = Arc::new(RecordingVault::default());
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        vault.clone(),
        Arc::new(RestTransport::new(config)),
    );
    let service = ollama_service();
    let result = service.search(
        &engine,
        "direct",
        json!({"query": "what is ollama?", "max_results": 3})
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
fn a_documented_success_is_served_from_a_bearer_post_to_api_web_search() {
    let recorded = recorded_success();
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "ollama");
    assert_eq!(
        response
            .results
            .iter()
            .map(|result| (
                result.url.as_str(),
                result.title.as_str(),
                result.excerpt.as_str(),
                result.published_at.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "https://ollama.com/",
                "Ollama",
                "Cloud models are now available...",
                None
            ),
            (
                "https://www.hostinger.com/tutorials/what-is-ollama",
                "What is Ollama? Introduction to the AI model management tool",
                "Ariffud M. 6min Read...",
                None
            ),
            (
                "https://www.geeksforgeeks.org/artificial-intelligence/ollama-explained-transforming-ai-accessibility-and-language-processing/",
                "Ollama Explained: Transforming AI Accessibility and Language ...",
                "Data Science Data Science Projects Data Analysis...",
                None
            )
        ],
        "results map to title, url and content"
    );
    assert_eq!(recorded.cooldown(), None);

    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("POST /api/web_search HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-credential")),
        "the key travels as a bearer token: {head}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"query": "what is ollama?", "max_results": 3}),
        "only query and max_results are sent"
    );
    assert_eq!(
        *recorded.vault.requested.lock().unwrap(),
        [CREDENTIAL],
        "the credential is read from the vault by name at dispatch"
    );
}
