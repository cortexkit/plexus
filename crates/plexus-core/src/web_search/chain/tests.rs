use super::*;
use crate::governance::CatalogDenial;
use crate::storage::{CatalogActionInput, GrantInput};
use crate::web_search::routing::fake::FakeRouter;
use crate::{MockTransport, StubCredentialSource};
use std::sync::atomic::{AtomicUsize, Ordering};

mod allowance;
mod brave;
mod cache;
mod deadline;
mod deepseek;
mod firecrawl;
mod jina;
mod kagi;
mod kimi;
mod no_provider;
mod ollama;
mod outcomes;
mod parallel;
mod perplexity;
mod routed;
mod searxng;
mod spend_wait;
mod synthetic;
mod tavily;
mod tinyfish;
mod zai;

const NOW: i64 = 1_790_000_000_000;
type Engine = GovernanceEngine<StubCredentialSource, MockTransport>;

struct TestBackend {
    name: &'static str,
    preparations: Arc<AtomicUsize>,
}

impl WebSearchBackend for TestBackend {
    fn name(&self) -> &'static str {
        self.name
    }
    fn app_key(&self) -> &'static str {
        providers::provider_named(self.name).unwrap().app_key
    }
    fn action(&self) -> &'static str {
        "search"
    }
    fn capability(&self) -> capability::WebSearchCapability {
        let mut capability = ExaRestBackend.capability();
        if self.name == "deepseek" {
            capability.query_length.max = 128;
        }
        capability
    }
    fn vendor_args(&self, query: &WebSearchQuery, now_ms: i64) -> Value {
        self.preparations.fetch_add(1, Ordering::SeqCst);
        ExaRestBackend.vendor_args(query, now_ms)
    }
    fn map_reply(
        &self,
        reply: &Value,
        max_results: usize,
        at: i64,
    ) -> Result<Vec<WebSearchResult>, backend::ReplyShapeError> {
        ExaRestBackend.map_reply(reply, max_results, at)
    }
}

/// Every provider that [`service`] can search.
const ALL: &[&str] = &["exa", "tavily", "deepseek"];

/// A service that searches `names` out of [`ALL`]; see [`searching`].
fn service(names: &[&str]) -> WebSearchService {
    let mut service = WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW));
    for name in ["tavily", "deepseek"] {
        service = service.with_chain_backend(Arc::new(TestBackend {
            name,
            preparations: Arc::new(AtomicUsize::new(0)),
        }));
    }
    searching(service, names)
}

/// Leave `service` only the providers in `names`, which routing prefers in
/// this order.
fn searching(mut service: WebSearchService, names: &[&str]) -> WebSearchService {
    for name in names {
        assert!(
            service.chain_backends.contains_key(*name),
            "{name} has no backend"
        );
    }
    service
        .chain_backends
        .retain(|name, _| names.contains(name));
    service.with_router(FakeRouter::preferring(names))
}

fn add_connection(engine: &Engine, id: &str, provider: &str, caller: Option<&str>) {
    add_connection_with_key(engine, id, provider, caller, Some(b"test:search"));
}

fn add_connection_with_key(
    engine: &Engine,
    id: &str,
    provider: &str,
    caller: Option<&str>,
    key: Option<&[u8]>,
) {
    let store = engine.store();
    store
        .insert_connection(
            "direct",
            id,
            providers::provider_named(provider).unwrap().app_key,
            "pending",
            &json!({"required": [], "optional": [], "write_enabling": []}),
        )
        .unwrap();
    let instance = (provider == "searxng")
        .then(|| crate::instance_url::InstanceUrl::parse("https://fixture.invalid/").unwrap());
    if instance.is_some() {
        let manifest = crate::manifest::ingest_value(
            serde_json::from_str(
                &subc_jsonc::jsonc_to_json(include_str!(
                    "../../../../../catalog/searxng_rest.jsonc"
                ))
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        store.upsert_manifest("system", &manifest).unwrap();
    }
    let ticket = store
        .create_binding_ticket_with_instance(
            "direct",
            id,
            key.map_or(crate::NO_CREDENTIAL_REF_ROLE, |_| "credential_reference"),
            key.unwrap_or_default(),
            instance.as_ref(),
        )
        .unwrap();
    store
        .connect_with_ticket("direct", &ticket.ticket_id)
        .unwrap()
        .unwrap();
    let schema = json!({"type":"object"});
    store
        .upsert_catalog_action(&CatalogActionInput {
            principal: "direct".into(),
            connection_id: id.into(),
            name: "search".into(),
            title: None,
            schema: schema.clone(),
            schema_hash: crate::jcs_sha256(&schema).unwrap(),
            risk: "read".into(),
            severity: "S1".into(),
            ask_first: false,
            status: "active".into(),
            quarantine_reason: None,
            reconciliation: None,
        })
        .unwrap();
    if let Some(caller) = caller {
        store
            .insert_grant(&GrantInput {
                principal: "direct".into(),
                connection_id: id.into(),
                grant_id: format!("{id}-{caller}"),
                grantee_principal: caller.into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["search".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
    }
}

fn search(
    service: &WebSearchService,
    engine: &Engine,
    caller: &str,
) -> Result<WebSearchResponse, WebSearchRefusal> {
    service.search(
        engine,
        caller,
        json!({"query":"weather report"}).as_object().unwrap(),
    )
}

fn unavailable(names: &[(&str, SkipReason)]) -> WebSearchRefusal {
    WebSearchRefusal::WebSearchUnavailable {
        providers: names
            .iter()
            .map(|(name, reason)| ProviderSkip {
                provider: name.to_string(),
                reason: *reason,
            })
            .collect(),
    }
}

#[test]
fn capability_precedes_grant_but_every_check_two_counts() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-capability-order");
    let service = service(&["deepseek", "exa"]);
    let args = json!({"query":"x".repeat(200)});
    assert_eq!(
        service.search(&engine, "stranger", args.as_object().unwrap()),
        Err(WebSearchRefusal::NotGranted)
    );
    // Exa has an admitting grant, so the capability reason must now be visible.
    assert_eq!(
        service.search(&engine, "direct", args.as_object().unwrap()),
        Err(unavailable(&[
            ("deepseek", SkipReason::Capability),
            ("exa", SkipReason::Unavailable)
        ]))
    );
    assert_eq!(
        transport.requests().len(),
        1,
        "audit: {:?}",
        engine.store().list_audit("direct").unwrap()
    );
}

#[test]
fn all_ungranted_flow_names_the_module_capability_with_the_first_providers_cause() {
    let (engine, transport, path) =
        super::super::tests::granted_exa_engine_with_path("chain-first-grant-cause");
    let sql = rusqlite::Connection::open(&*path).unwrap();
    sql.execute(
        "UPDATE grants SET expires_at = 1 WHERE connection_id = 'exa'",
        [],
    )
    .unwrap();
    let scope = CallScope {
        flow_id: Some("flow".into()),
        owner: "direct".into(),
        scope_ref: "head".into(),
        scope_epoch: 1,
        kind: None,
        parent: None,
        parent_state: None,
        agent_id: None,
        delegates: false,
        owner_authorized: true,
    };
    let result = service(&["exa", "deepseek"]).search_scoped(
        &engine,
        "direct",
        json!({"query":"x".repeat(200)}).as_object().unwrap(),
        Some(&scope),
        None,
        None,
    );
    let Err(WebSearchRefusal::Grant(refusal)) = result else {
        panic!("expected first provider grant refusal: {result:?}")
    };
    let target = crate::grant_refusal::GrantTarget::decode(&refusal.detail().grant).unwrap();
    assert_eq!(target.tool, "web_search");
    // Web search is granted per module, so the refusal names no provider.
    assert_eq!(target.connection.as_deref(), None);
    assert_eq!(target.grantee, "direct");
    assert_eq!(refusal.detail().cause, crate::grant_refusal::Cause::Expired);
    assert!(transport.requests().is_empty());
}

#[test]
fn ambiguous_alone_and_mixed_with_not_granted_are_unavailable() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-ambiguous");
    add_connection(&engine, "exa-two", "exa", Some("direct"));
    for name in ["exa", "tavily"] {
        engine.store().set_web_search_allowance(name, 1).unwrap();
    }
    for names in [&["exa"][..], &["exa", "tavily"][..]] {
        let service = service(names);
        let mut expected = vec![("exa", SkipReason::Ambiguous)];
        if names.len() == 2 {
            expected.push(("tavily", SkipReason::NotGranted));
        }
        assert_eq!(
            search(&service, &engine, "direct"),
            Err(unavailable(&expected))
        );
        for name in names {
            assert_eq!(
                engine
                    .store()
                    .web_search_allowance_used(name, "direct", NOW)
                    .unwrap(),
                0
            );
        }
    }
    assert!(transport.requests().is_empty());
}

#[test]
fn grant_before_charge_preserves_every_provider_bucket() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-grant-before-charge");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    let service = service(&["exa", "tavily"]);
    for name in ["exa", "tavily"] {
        engine
            .store()
            .set_web_search_limits(
                name,
                crate::storage::web_search_store::WebSearchLimits {
                    per_caller_per_minute: 1,
                    per_backend_per_minute: 1,
                },
            )
            .unwrap();
    }
    for _ in 0..4 {
        assert_eq!(
            search(&service, &engine, "stranger"),
            Err(WebSearchRefusal::NotGranted)
        );
    }
    // The default mock reply has no search results array. Both providers
    // must dispatch before mapping fails: an ungranted caller must not have
    // spent either provider's shared bucket.
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[
            ("exa", SkipReason::Unavailable),
            ("tavily", SkipReason::Unavailable),
        ]))
    );
    assert_eq!(
        transport.requests().len(),
        2,
        "audit: {:?}",
        engine.store().list_audit("direct").unwrap()
    );
}

#[test]
fn connection_status_policy_cooldown_then_rate_is_the_failure_order() {
    let (engine, transport, path) =
        super::super::tests::granted_exa_engine_with_path("chain-check-order");
    let sql = rusqlite::Connection::open(&*path).unwrap();
    let service = service(&["exa"]);
    let key = CallerKey {
        principal: "direct".into(),
        agent_id: None,
    };
    let limits = crate::storage::web_search_store::WebSearchLimits {
        per_caller_per_minute: 1,
        per_backend_per_minute: 1,
    };
    engine.store().set_web_search_limits("exa", limits).unwrap();
    service
        .limiter
        .try_acquire("exa", &key, limits, NOW)
        .unwrap();
    service
        .chain_cooldowns
        .lock()
        .unwrap()
        .insert("exa".into(), NOW + 60_000);
    sql.execute(
        "UPDATE connections SET status = 'auth_required' WHERE connection_id = 'exa'",
        [],
    )
    .unwrap();
    sql.execute(
        "UPDATE catalog_actions SET status = 'quarantined' WHERE connection_id = 'exa'",
        [],
    )
    .unwrap();
    engine
        .store()
        .set_policy("direct", "exa", "search", "block", None)
        .unwrap();
    // Governance's own order: connection health, then the action's status,
    // then policy.
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[("exa", SkipReason::ConnectionUnusable)]))
    );
    sql.execute(
        "UPDATE connections SET status = 'active' WHERE connection_id = 'exa'",
        [],
    )
    .unwrap();
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[("exa", SkipReason::Quarantined)]))
    );
    sql.execute(
        "UPDATE catalog_actions SET status = 'active' WHERE connection_id = 'exa'",
        [],
    )
    .unwrap();
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[("exa", SkipReason::Policy)]))
    );
    engine
        .store()
        .set_policy("direct", "exa", "search", "ask_first", None)
        .unwrap();
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[("exa", SkipReason::Policy)]))
    );
    engine
        .store()
        .set_policy("direct", "exa", "search", "allow", None)
        .unwrap();
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(unavailable(&[("exa", SkipReason::Cooldown)]))
    );
    service.chain_cooldowns.lock().unwrap().clear();
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RateLimited {
            retry_after_ms: 60_000
        })
    );
    assert!(transport.requests().is_empty());
}

/// Catches a provider that stays paused, and a search that is refused, for a day
/// after the clock was a day ahead.
#[test]
fn pauses_from_a_clock_that_was_ahead_are_over() {
    const DAY: i64 = 86_400_000;
    let now = Arc::new(std::sync::atomic::AtomicI64::new(NOW + DAY));
    let mut service = service(&["exa"]);
    service.clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    service.pause(
        "exa",
        SkipReason::Quota,
        3_600_000,
        service.used_key("test:exa"),
    );
    assert_eq!(service.cooldown_remaining_ms("exa"), 3_600_000);
    let unreachable = (NOW + DAY + DESCRIBE_RETRY_MS, "unreachable".to_owned());
    service.routing_describe.state.lock().unwrap().failed = Some(unreachable);
    let router = FakeRouter::preferring(&["exa"]);
    let asks = || service.routing_facts(&*router, Duration::from_secs(5));
    assert!(asks().is_err());

    now.store(NOW, Ordering::SeqCst);
    assert_eq!(service.cooldown_remaining_ms("exa"), 0);
    assert!(asks().is_ok());
    // A pause that begins now isn't taken for the shorter one.
    service.pause(
        "exa",
        SkipReason::Unavailable,
        60_000,
        service.used_key("test:exa"),
    );
    assert_eq!(service.cooldown_remaining_ms("exa"), 60_000);
}

#[test]
fn all_rate_limited_returns_smallest_retry() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-rate-terminal");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    let service = service(&["exa", "tavily"]);
    let key = CallerKey {
        principal: "direct".into(),
        agent_id: None,
    };
    let limits = crate::storage::web_search_store::WebSearchLimits {
        per_caller_per_minute: 1,
        per_backend_per_minute: 1,
    };
    for (name, at) in [("exa", NOW - 30_000), ("tavily", NOW - 10_000)] {
        engine.store().set_web_search_limits(name, limits).unwrap();
        service.limiter.try_acquire(name, &key, limits, at).unwrap();
    }
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RateLimited {
            retry_after_ms: 30_000
        })
    );
    assert!(transport.requests().is_empty());
}

#[test]
fn a_dispatch_guard_refusal_is_authorize_unavailable_without_dispatch() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-home");
    let checks = Arc::new(AtomicUsize::new(0));
    let observed = checks.clone();
    let engine = engine.with_dispatch_guard(Arc::new(move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        Some(Denial::GithubWatchNotHeld {
            state: json!({"secret":"not held"}),
        })
    }));
    let refusal = search(&service(&["exa"]), &engine, "direct").unwrap_err();
    assert_eq!(refusal, unavailable(&[("exa", SkipReason::Unavailable)]));
    assert_eq!(
        refusal.to_wire()["error"]["detail"],
        json!([{"provider":"exa", "reason":"unavailable"}])
    );
    assert!(transport.requests().is_empty());
    assert_eq!(
        checks.load(Ordering::SeqCst),
        1,
        "the guard must run once inside authorize"
    );
}

#[test]
fn validation_and_code_lookup_precede_all_provider_work() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-once-only");
    let count = Arc::new(AtomicUsize::new(0));
    let service = service(&["exa", "tavily"])
        .with_chain_backend(Arc::new(TestBackend {
            name: "exa",
            preparations: count.clone(),
        }))
        .with_chain_backend(Arc::new(TestBackend {
            name: "tavily",
            preparations: count.clone(),
        }));
    assert!(matches!(
        service.search(&engine, "direct", json!({"query":""}).as_object().unwrap()),
        Err(WebSearchRefusal::InvalidQuery { .. })
    ));
    assert_eq!(
        service.search(
            &engine,
            "direct",
            json!({"query":"site:github.com/a/b/blob/main/lib.rs"})
                .as_object()
                .unwrap()
        ),
        Err(WebSearchRefusal::CodeLookup { next_step: None })
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(transport.requests().is_empty());
}

#[test]
fn authorize_denial_reasons_follow_legacy_mapping() {
    use crate::governance::{GrantDenial, PolicyDenial};
    for (denial, reason) in [
        (Denial::Grant(GrantDenial::Missing), SkipReason::NotGranted),
        (Denial::Policy(PolicyDenial::AskFirst), SkipReason::Policy),
        (
            Denial::Catalog(CatalogDenial::Quarantined),
            SkipReason::Quarantined,
        ),
        (
            Denial::GithubWatchNotHeld {
                state: json!({"secret":"redacted"}),
            },
            SkipReason::Unavailable,
        ),
        (Denial::RequestDeadlineExceeded, SkipReason::Unavailable),
    ] {
        assert_eq!(
            SkipReason::for_refusal(&WebSearchService::refusal_for_denial(
                "exa", "direct", &denial
            )),
            reason
        );
    }
}

#[test]
fn first_serving_provider_stops_the_walk_even_when_empty() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-first-serve");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    transport.set_response(crate::transport::MockResponse::Success(
        json!({"results":[]}),
    ));
    assert_eq!(
        search(&service(&["exa", "tavily"]), &engine, "direct"),
        Ok(WebSearchResponse {
            results: vec![],
            backend: "exa".into(),
            cached: false,
        })
    );
    assert_eq!(transport.requests().len(), 1);
    let rows = engine.store().list_audit("direct").unwrap();
    let row = rows
        .iter()
        .find(|row| row.gate.as_deref() == Some("web_search"))
        .unwrap();
    assert_eq!(row.connection_id.as_deref(), Some("exa"));
    assert_eq!(
        serde_json::from_str::<Value>(row.args_redaction_summary.as_deref().unwrap()).unwrap(),
        json!({"served_by":"exa","skipped":[]})
    );
}

#[test]
fn connection_resolution_is_per_caller_not_per_provider() {
    let (engine, transport) = super::super::tests::granted_exa_engine("chain-per-caller");
    add_connection(&engine, "exa-two", "exa", Some("other"));
    transport.set_response(crate::transport::MockResponse::Success(
        json!({"results":[]}),
    ));
    let service = service(&["exa"]);
    assert!(search(&service, &engine, "direct").is_ok());
    // A different query: chain results are shared across callers, so the same
    // query would be a cache hit and never reach the second connection.
    assert!(service
        .search(
            &engine,
            "other",
            json!({"query":"other weather report"}).as_object().unwrap()
        )
        .is_ok());
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].connection_id, "exa");
    assert_eq!(requests[1].connection_id, "exa-two");
}
