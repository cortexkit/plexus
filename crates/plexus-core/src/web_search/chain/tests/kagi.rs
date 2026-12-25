//! A documented Kagi reply, sent through the real REST transport built from the
//! shipped `catalog/kagi_rest.jsonc` and served by the chain.
//! The chain treats every provider's errors, empty replies and skips alike;
//! `perplexity.rs`, `parallel.rs` and `outcomes.rs` test those.

use super::*;
use crate::credentials::{CredentialError, ResolvedCredential};
use crate::rest_api::{RestConfig, RestTransport};
use crate::web_search::backend::KagiRestBackend;
use std::sync::Mutex;

const CONNECTION: &str = "kagi-rest";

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
    let source = include_str!("../../../../../../catalog/kagi_rest.jsonc");
    crate::manifest::ingest_value(
        serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
    )
    .unwrap()
    .manifest
}

/// Connect the Kagi REST connection for the `direct` principal, which owns it
/// and is the caller every search in these tests runs as. It is bound to the
/// vault credential `apikey:kagi`, with `search` reviewed under the shipped
/// schema and an invoke grant for `search` to `direct`.
fn connect(store: &PlexusStore, schema: Value) {
    store
        .insert_connection(
            "direct",
            CONNECTION,
            "kagi_rest",
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    let ticket = store
        .create_binding_ticket("direct", CONNECTION, b"apikey:kagi")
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

fn kagi_service() -> WebSearchService {
    WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
        .with_stored_order_router_for_test()
        .with_chain_backend(Arc::new(KagiRestBackend))
}

struct Recorded {
    result: Result<WebSearchResponse, WebSearchRefusal>,
    service: WebSearchService,
    /// The request sent in Kagi's attempt.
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
        serde_json::from_str(include_str!("../../backend/kagi/fixtures.json")).unwrap();
    let response = recordings["success"].clone();
    let kagi_manifest = shipped_manifest();
    let (fixture, _) = super::super::super::tests::granted_exa_engine("chain-kagi-success");
    connect(
        fixture.store(),
        kagi_manifest.actions_baseline[0]
            .http
            .as_ref()
            .unwrap()
            .args_schema
            .clone(),
    );
    order(&fixture, &["kagi"]);
    // Complete durable setup first. Admission then follows the server's lifetime,
    // so preparation before dispatch cannot expire its listener.
    let received = Arc::new(Mutex::new(String::new()));
    let (endpoint, server) = crate::test_http::FixedRequestServer::start_with_deadline(
        1,
        "kagi",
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
    let mut config = RestConfig::from_manifest(&kagi_manifest);
    config.base_url = endpoint;
    let vault = Arc::new(RecordingVault::default());
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        vault.clone(),
        Arc::new(RestTransport::new(config)),
    );
    let service = kagi_service();
    let result = service.search(
        &engine,
        "direct",
        json!({
            "query": "steve jobs",
            "max_results": 3,
            "include_domains": ["wikipedia.org", "apple.com"],
            "recency": "week"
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
fn a_documented_success_is_served_from_a_bearer_post_to_api_v1_search() {
    let recorded = recorded_success();
    let response = recorded.result.as_ref().unwrap();
    assert_eq!(response.backend, "kagi");
    assert_eq!(
        response
            .results
            .iter()
            .map(|result| (
                result.url.as_str(),
                result.title.as_str(),
                result.published_at.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "https://en.wikipedia.org/wiki/Steve_Jobs",
                "Steve Jobs - Wikipedia",
                Some("2012-02-23T07:00:59.000Z")
            ),
            (
                "https://www.apple.com/stevejobs/",
                "Remembering Steve Jobs - Apple",
                None
            )
        ],
        "only data.search results are served; the direct answer and infobox are dropped"
    );
    assert_eq!(recorded.cooldown(), None);

    let (head, body) = recorded.request.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("POST /api/v1/search HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("authorization: Bearer test-credential")),
        "the key travels as a bearer token: {head}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({
            "query": "steve jobs",
            "workflow": "search",
            "limit": 3,
            "lens": {"sites_included": ["apple.com", "wikipedia.org"]},
            "filters": {"after": "2026-09-14"}
        }),
        "domains travel in lens.sites_included and recency in filters.after"
    );
    assert_eq!(
        *recorded.vault.requested.lock().unwrap(),
        ["apikey:kagi"],
        "the credential is read from the vault by name at dispatch"
    );
}
