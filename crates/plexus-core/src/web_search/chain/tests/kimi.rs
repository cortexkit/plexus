//! A documented Kimi reply, sent through the real REST transport built from the
//! shipped `catalog/kimi_rest.jsonc` and served by the chain.
//! The chain treats every provider's errors, empty replies and skips alike;
//! `perplexity.rs`, `parallel.rs` and `outcomes.rs` test those.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::web_search::backend::KimiRestBackend;
use std::sync::Mutex;

const CONNECTION: &str = "kimi-rest";
/// The vault credential the Kimi connection is bound to: a Kimi Code console
/// key, as `crate::web_search::providers` names it.
const CREDENTIAL: &str = "apikey:kimi-for-coding";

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
    let source = include_str!("../../../../../../catalog/kimi_rest.jsonc");
    crate::manifest::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap()
    .manifest
}

/// Connect the Kimi REST connection for the `direct` principal, which owns it
/// and is the caller every search in these tests runs as. It is bound to the
/// vault credential `apikey:kimi-for-coding`, with `search` reviewed under
/// the shipped schema and an invoke grant for `search` to `direct`.
fn connect(store: &PlexusStore, schema: Value) {
    store
        .insert_connection(
            "direct",
            CONNECTION,
            "kimi_rest",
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

fn kimi_service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(KimiRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    /// The request sent in Kimi's attempt.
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
        serde_json::from_str(include_str!("../../backend/kimi/fixtures.json")).unwrap();
    let response = recordings["success"].clone();
    let kimi_manifest = shipped_manifest();
    let (fixture, _) = super::super::super::tests::granted_exa_engine("chain-kimi-success");
    connect(
        fixture.store(),
        kimi_manifest.actions_baseline[0]
            .http
            .as_ref()
            .unwrap()
            .args_schema
            .clone(),
    );
    order(&fixture, &["kimi"]);
    // Complete durable setup first. Admission then follows the server's lifetime,
    // so preparation before dispatch cannot expire its listener.
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "kimi",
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
    let mut config = RestConfig::from_manifest(&kimi_manifest);
    config.base_url = endpoint;
    let vault = Arc::new(RecordingVault::default());
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        vault.clone(),
        Arc::new(RestTransport::new(config)),
    );
    let service = kimi_service();
    let result = service.search(
        &engine,
        "direct",
        json!({"query": "Kimi K2 model release", "max_results": 3})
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
fn a_documented_success_is_served_from_a_bearer_post_to_coding_v1_search() {
    let recorded = recorded_success();
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "kimi");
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
                "https://platform.kimi.ai/docs/api/overview",
                "API Overview - Kimi API Open Platform",
                "Documentation entry of the Kimi API open platform.",
                Some("2026-06-01T00:00:00.000Z")
            ),
            (
                "https://github.com/MoonshotAI/kimi-cli",
                "MoonshotAI/kimi-cli - GitHub",
                "Kimi Code CLI is an AI agent that runs in the terminal.",
                None
            )
        ],
        "search_results map to title, url, snippet and date"
    );
    assert_eq!(recorded.cooldown(), None);

    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("POST /coding/v1/search HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-credential")),
        "the key travels as a bearer token: {head}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"text_query": "Kimi K2 model release", "limit": 3}),
        "only text_query and limit are sent"
    );
    assert_eq!(
        *recorded.vault.requested.lock().unwrap(),
        [CREDENTIAL],
        "the credential is read from the vault by name at dispatch"
    );
}
