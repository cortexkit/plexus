use super::*;
use crate::credentials::ResolvedCredential;
use crate::transport::{MockResponse, TransportRequest, TransportResponse};
use crate::web_search::{
    providers, routing,
    tests::{granted_exa_engine, granted_exa_engine_with_path},
    ExaRestBackend, WebSearchBackend,
};
use crate::{MockTransport, StubCredentialSource};
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicI64};

const EXPIRES: i64 = 1_790_000_000_000;
const RESUME: &str = "wsr-expiry-test";
const REQUEST: &str = "plexus:ws:expiry-test";
const OWNER: &str = "tracker";

fn ready_card(store: &PlexusStore, payload: &str) {
    store
        .insert_search_card(&WaitingSearchRow {
            resume_id: RESUME.into(),
            caller: json!(["direct", null, null]).to_string(),
            payload: payload.into(),
            budget_owner: OWNER.into(),
            request_id: REQUEST.into(),
            first_pending_at_ms: EXPIRES - CARD_LIFETIME_MS,
            expires_at_ms: EXPIRES,
            next_check_at_ms: EXPIRES + 1_000,
        })
        .unwrap();
    assert!(store.hand_out_search_card(RESUME).unwrap());
}

fn stored_card(store: &PlexusStore) -> Option<(String, String, String, i64)> {
    use rusqlite::OptionalExtension;
    store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT state, payload, caller, next_check_at_ms FROM web_search_card_wait WHERE resume_id = ?1",
            [RESUME],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
    })
}

fn assert_queued(store: &PlexusStore, retry_at_ms: i64) {
    assert_eq!(
        stored_card(store),
        Some(("withdraw".into(), String::new(), String::new(), retry_at_ms))
    );
}

fn service(now: Arc<AtomicI64>, respond: budget::BudgetStandIn) -> WebSearchService {
    WebSearchService::with_clock(
        Arc::new(ExaRestBackend),
        Arc::new(move || now.load(Ordering::SeqCst)),
    )
    .with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(true, respond))
}

fn frame(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn withdraw_frame() -> Value {
    json!({"method": "budget.withdraw", "params": {"request_id": REQUEST}})
}

fn ready_priced_search(store: &PlexusStore) {
    let query = WebSearchQuery::parse(
        json!({"query": "public library hours"})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    let (provider, model) = providers::search_route("exa").unwrap();
    let search = StoredSearch {
        vendor_args: ExaRestBackend.vendor_args(&query, EXPIRES - 1),
        query,
        provider: "exa".into(),
        connection_id: "exa".into(),
        connection_owner: "direct".into(),
        schema_hash: store
            .catalog_action("direct", "exa", "search")
            .unwrap()
            .unwrap()
            .schema_hash,
        route: routing::RouteRef::new(provider, model),
        prices_results: false,
        decision_id: "decision-test".into(),
        routing_facts: routing::DescribeFacts {
            attempt_outcomes: false,
            report_outcomes: false,
            route_fact_stream: false,
        },
        card: budget::SpendingCard {
            owner: OWNER.into(),
            request: budget::SearchVerdictRequest::Priced(contract::VerdictRequest::new(
                REQUEST,
                contract::Kind::Search,
                500,
            )),
            limit: serde_json::from_value(json!({
                "scope": "overall", "period": "day", "limit_nanos": 1000,
                "spent_nanos": 800, "resets_at_ms": EXPIRES + 100_000,
            }))
            .unwrap(),
            card_id: "budget-expiry-test".into(),
        },
    };
    let mut payload = serde_json::to_value(search).unwrap();
    // The version that only checked priced searches stored these params
    // directly, without a variant tag or another request envelope.
    payload["card"]["request"] = json!({
        "request_id": REQUEST, "kind": "search", "est_cost_nanos": 500,
    });
    ready_card(store, &payload.to_string());
}

fn allow_reply() -> Vec<u8> {
    serde_json::to_vec(&json!({"result": {
        "decision": "allow", "hold_id": "expiry-hold", "hold_expires_at_ms": EXPIRES + 100_000,
    }}))
    .unwrap()
}

#[test]
fn unpriced_search_parks_and_resumes_after_reopening_the_store() {
    const STORE_NAMESPACE: &str = "unpriced-search-restart";
    let (engine, transport, path) = granted_exa_engine_with_path(STORE_NAMESPACE);
    let wall = Arc::new(AtomicI64::new(EXPIRES));
    let mono = Instant::now();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let attribution = budget::Attribution {
        agent_id: Some("agent-search".into()),
        project_id: Some("project-search".into()),
    };
    let call = || SearchCall {
        started_at: None,
        principal: "direct",
        scope: None,
        relay_origin: None,
        federated: None,
        federated_wait: None,
        budget_attribution: Some(&attribution),
        deadline: mono
            + super::super::WEB_SEARCH_ATTEMPT_BOUND
            + DISPATCH_MARGIN
            + Duration::from_secs(1),
        wait_for_spending_card: true,
        cancellation: None,
        defer_handoff: false,
    };
    let service = |reply: &'static [u8]| {
        let captured = calls.clone();
        let time = wall.clone();
        let elapsed = wall.clone();
        let sleep = wall.clone();
        WebSearchService::with_clock(
            Arc::new(ExaRestBackend),
            Arc::new(move || time.load(Ordering::SeqCst)),
        )
        .with_router(routing::fake::FakeRouter::preferring(&["exa"]))
        .with_budget_peer(budget::CatalogBudgetPeer::stand_in_with_unpriced_for_test(
            true,
            true,
            Arc::new(move |bytes| {
                captured.lock().unwrap().push(frame(bytes));
                Some(serde_json::to_vec(&frame(reply)["reply"]).unwrap())
            }),
        ))
        .with_card_wait_clock_for_test(
            Arc::new(move || {
                mono + Duration::from_millis((elapsed.load(Ordering::SeqCst) - EXPIRES) as u64)
            }),
            Arc::new(move |duration| {
                sleep.fetch_add(duration.as_millis() as i64, Ordering::SeqCst);
            }),
        )
    };

    let initial = service(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/pending-at-limit.json"
    ));
    let args = json!({"query": "public library hours"});
    let refusal = initial
        .search_call(&engine, args.as_object().unwrap(), call(), |_| {})
        .unwrap_err();
    assert!(!refusal.to_wire()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("$0"));
    let WebSearchRefusal::SpendApprovalPending(detail) = refusal else {
        panic!("a paid search without a price should park when the Tracker asks for approval");
    };
    assert!(transport.requests().is_empty());
    drop(initial);
    drop(engine);

    let mut descriptor = crate::storage::plexus_store_descriptor(path.to_string_lossy());
    descriptor.storage_namespace = STORE_NAMESPACE.into();
    let store = Arc::new(PlexusStore::open(&descriptor).unwrap());
    let resumed = service(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/allow-with-hold.json"
    ));
    resumed.recover_spending_cards(&store).unwrap();
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::with_default_success(
            b"test-credential".to_vec(),
        )),
        transport.clone(),
    );
    transport.set_response(MockResponse::Success(json!({"results":[]})));
    wall.fetch_add(POLL_MS, Ordering::SeqCst);
    let args = json!({"resume_id": detail.resume_id});
    assert_eq!(
        resumed
            .search(&engine, "direct", args.as_object().unwrap())
            .unwrap()
            .backend,
        "exa"
    );
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(
        resumed
            .search(&engine, "direct", args.as_object().unwrap())
            .unwrap_err(),
        WebSearchRefusal::ResumeUnavailable
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1]);
    assert_eq!(calls[1]["method"], contract::VERDICT);
    let params = &calls[1]["params"];
    assert_eq!(params["agent_id"], "agent-search");
    assert_eq!(params["project_id"], "project-search");
    assert!(params.get("est_cost_nanos").is_none());
    let rows = store.pending_usage(10).unwrap();
    assert_eq!(rows.len(), 1);
    let report: Value = serde_json::from_str(&rows[0].params_json).unwrap();
    assert_eq!(report["budget_request_id"], params["request_id"]);
    assert_eq!(
        report["owner"],
        json!({"agent_id":"agent-search", "project_id":"project-search"})
    );
}

#[test]
fn expired_ready_card_is_withdrawn_once_even_if_already_answered() {
    let (engine, _) = granted_exa_engine("search-card-expired-ready");
    let store = engine.store();
    ready_card(store, "reviewed search");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let service = service(Arc::new(AtomicI64::new(EXPIRES)), {
        let calls = calls.clone();
        Arc::new(move |bytes| {
            calls.lock().unwrap().push(frame(bytes));
            Some(br#"{"result":{"withdrawn":false}}"#.to_vec())
        })
    });

    assert_eq!(store.prune_search_cards(EXPIRES - 1).unwrap(), 0);
    assert_eq!(store.prune_search_cards(EXPIRES).unwrap(), 1);
    let queued = store.pending_search_card_withdrawals(8, EXPIRES).unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(
        (&*queued[0].owner, &*queued[0].request_id),
        (OWNER, REQUEST)
    );
    assert_queued(store, EXPIRES);

    service.retry_spending_withdrawals(store).unwrap();
    assert_eq!(stored_card(store), None);
    service.retry_spending_withdrawals(store).unwrap();
    assert_eq!(*calls.lock().unwrap(), [withdraw_frame()]);
}

#[test]
fn refused_expired_card_withdrawal_survives_housekeeping_and_defers_retry() {
    let (engine, _) = granted_exa_engine("search-card-expired-retry");
    let store = engine.store();
    ready_card(store, "reviewed search");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let accept = Arc::new(AtomicBool::new(false));
    let now = Arc::new(AtomicI64::new(EXPIRES));
    let service = service(now.clone(), {
        let calls = calls.clone();
        let accept = accept.clone();
        Arc::new(move |bytes| {
            calls.lock().unwrap().push(frame(bytes));
            Some(if accept.load(Ordering::SeqCst) {
                br#"{"result":{"withdrawn":true}}"#.to_vec()
            } else {
                br#"{"error":{"code":"unavailable"}}"#.to_vec()
            })
        })
    });

    store.prune_search_cards(EXPIRES).unwrap();
    service.retry_spending_withdrawals(store).unwrap();
    assert_eq!(*calls.lock().unwrap(), [withdraw_frame()]);
    assert!(service.withdrawal_outage.load(Ordering::Relaxed));
    assert_queued(store, EXPIRES + 30_000);

    now.store(EXPIRES + 29_999, Ordering::SeqCst);
    assert_eq!(store.prune_search_cards(service.now_ms()).unwrap(), 0);
    service.retry_spending_withdrawals(store).unwrap();
    assert_eq!(*calls.lock().unwrap(), [withdraw_frame()]);
    assert_queued(store, EXPIRES + 30_000);

    accept.store(true, Ordering::SeqCst);
    now.store(EXPIRES + 30_000, Ordering::SeqCst);
    service.retry_spending_withdrawals(store).unwrap();
    assert_eq!(stored_card(store), None);
    assert_eq!(*calls.lock().unwrap(), [withdraw_frame(), withdraw_frame()]);
    assert!(!service.withdrawal_outage.load(Ordering::Relaxed));
}

#[test]
fn expired_card_cannot_be_resumed_before_or_after_housekeeping() {
    let (engine, transport) = granted_exa_engine("search-card-expired-resume");
    let store = engine.store();
    ready_card(store, "reviewed search");
    let service = service(
        Arc::new(AtomicI64::new(EXPIRES)),
        Arc::new(|_| panic!("a resume after expiry must not contact the Tracker")),
    );
    let args = json!({"resume_id": RESUME});
    let assert_resume_unavailable = || {
        let denial = service
            .search(&engine, "direct", args.as_object().unwrap())
            .unwrap_err();
        assert_eq!(denial, WebSearchRefusal::ResumeUnavailable);
        assert_eq!(denial.to_wire()["error"]["code"], "invalid_request");
    };
    assert_resume_unavailable();
    store.prune_search_cards(EXPIRES).unwrap();
    assert_resume_unavailable();
    assert_queued(store, EXPIRES);
    assert!(transport.requests().is_empty());
}

#[test]
fn live_poll_that_detects_expiry_queues_withdrawal() {
    let (engine, transport) = granted_exa_engine("search-card-expired-live-poll");
    let store = engine.store();
    ready_priced_search(store);
    let now = Arc::new(AtomicI64::new(EXPIRES - 1));
    let service = service(
        now.clone(),
        Arc::new(|_| panic!("the poll already expired")),
    );
    let result = service.search_call(
        &engine,
        json!({"resume_id": RESUME}).as_object().unwrap(),
        SearchCall {
            started_at: None,
            principal: "direct",
            scope: None,
            relay_origin: None,
            federated: None,
            federated_wait: None,
            budget_attribution: None,
            deadline: Instant::now() + Duration::from_secs(120),
            wait_for_spending_card: false,
            cancellation: None,
            defer_handoff: false,
        },
        |_| now.store(EXPIRES, Ordering::SeqCst),
    );
    assert!(
        matches!(result, Err(WebSearchRefusal::SpendLimitReached { .. })),
        "{result:?}"
    );
    assert_queued(store, EXPIRES);
    assert!(transport.requests().is_empty());
}

#[test]
fn expiry_during_allow_reply_releases_hold_before_queuing_withdrawal() {
    assert_expiry_releases_hold(true);
}

#[test]
fn expiry_during_authorization_releases_hold_before_queuing_withdrawal() {
    assert_expiry_releases_hold(false);
}

fn assert_expiry_releases_hold(expire_during_reply: bool) {
    let (engine, transport) = granted_exa_engine("search-card-expired-allow");
    let store = engine.store().clone();
    ready_priced_search(&store);
    let now = Arc::new(AtomicI64::new(EXPIRES - 1));
    let allowed = Arc::new(AtomicBool::new(false));
    let engine = engine.with_clock({
        let now = now.clone();
        let allowed = allowed.clone();
        Arc::new(move || {
            if !expire_during_reply && allowed.load(Ordering::SeqCst) {
                now.store(EXPIRES, Ordering::SeqCst);
            }
            EXPIRES - 1
        })
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let service = service(now.clone(), {
        let calls = calls.clone();
        let store = store.clone();
        Arc::new(move |bytes| {
            let request = frame(bytes);
            calls.lock().unwrap().push(request.clone());
            match request["method"].as_str().unwrap() {
                contract::VERDICT => {
                    assert_eq!(request["params"]["request_id"], REQUEST);
                    assert_eq!(request["params"]["est_cost_nanos"], 500);
                    allowed.store(true, Ordering::SeqCst);
                    if expire_during_reply {
                        now.store(EXPIRES, Ordering::SeqCst);
                    }
                    Some(allow_reply())
                }
                contract::RELEASE => {
                    assert_eq!(request["params"]["hold_id"], "expiry-hold");
                    assert_eq!(stored_card(&store).unwrap().0, "in_flight");
                    assert!(store
                        .pending_search_card_withdrawals(8, EXPIRES)
                        .unwrap()
                        .is_empty());
                    Some(br#"{"result":{"released":true}}"#.to_vec())
                }
                contract::WITHDRAW => Some(br#"{"result":{"withdrawn":false}}"#.to_vec()),
                method => panic!("unexpected Tracker method {method}"),
            }
        })
    });
    let result = service.search(
        &engine,
        "direct",
        json!({"resume_id": RESUME}).as_object().unwrap(),
    );
    assert!(
        matches!(result, Err(WebSearchRefusal::SpendLimitReached { .. })),
        "{result:?}"
    );
    assert!(transport.requests().is_empty());
    assert_queued(&store, EXPIRES);

    service.retry_spending_withdrawals(&store).unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .map(|request| request["method"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [contract::VERDICT, contract::RELEASE, contract::WITHDRAW]
    );
    assert_eq!(calls[2], withdraw_frame());
    assert_eq!(stored_card(&store), None);
}

struct ExpiringTransport {
    service: Arc<WebSearchService>,
    store: Arc<PlexusStore>,
    now: Arc<AtomicI64>,
}

impl Transport for ExpiringTransport {
    fn dispatch(
        &self,
        request: TransportRequest,
        credential: &ResolvedCredential,
    ) -> TransportResponse {
        self.now.store(EXPIRES, Ordering::SeqCst);
        self.store.prune_search_cards(EXPIRES).unwrap();
        self.service
            .retry_spending_withdrawals(&self.store)
            .unwrap();
        assert_eq!(stored_card(&self.store).unwrap().0, "in_flight");

        let transport = MockTransport::default();
        transport.set_response(MockResponse::Success(json!({"results": []})));
        transport.dispatch(request, credential)
    }
}

#[test]
fn expiry_during_vendor_dispatch_does_not_withdraw_the_live_claim() {
    let (engine, _) = granted_exa_engine("search-card-expired-dispatch");
    let store = engine.store().clone();
    ready_priced_search(&store);
    let now = Arc::new(AtomicI64::new(EXPIRES - 1));
    let service = Arc::new(service(
        now.clone(),
        Arc::new(|bytes| {
            assert_eq!(
                frame(bytes)["method"],
                contract::VERDICT,
                "a sent search must not withdraw or release its hold"
            );
            Some(allow_reply())
        }),
    ));
    let engine = GovernanceEngine::new(
        store.clone(),
        Arc::new(StubCredentialSource::with_default_success(
            b"fixture".to_vec(),
        )),
        Arc::new(ExpiringTransport {
            service: service.clone(),
            store: store.clone(),
            now,
        }),
    );

    let response = service
        .search(
            &engine,
            "direct",
            json!({"resume_id": RESUME}).as_object().unwrap(),
        )
        .unwrap();
    assert_eq!(response.backend, "exa");
    assert_eq!(
        service.now_ms(),
        EXPIRES,
        "the mock vendor must have been reached"
    );
    assert_eq!(stored_card(&store), None);
}

/// The person approved this search. A reason that passes by itself must not
/// throw the approval away, or the next search would ask them again.
#[test]
fn an_approved_search_that_was_not_sent_can_be_resumed_again() {
    let start = EXPIRES - CARD_LIFETIME_MS / 2;
    for (case, code) in [
        ("rate limit", "rate_limited"),
        ("pause", "web_search_unavailable"),
        ("not sent", "web_search_unavailable"),
    ] {
        let (engine, transport) = granted_exa_engine("search-card-kept");
        let store = engine.store();
        ready_priced_search(store);
        let now = Arc::new(AtomicI64::new(start));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let service = service(now.clone(), {
            let calls = calls.clone();
            Arc::new(move |bytes| {
                calls.lock().unwrap().push(frame(bytes));
                Some(allow_reply())
            })
        });
        let hit = MockResponse::Success(json!({"results":[
            {"url":"https://example.org", "title":"Library", "text":"Open at nine"}
        ]}));
        transport.set_response(hit.clone());
        match case {
            "rate limit" => {
                let limits = crate::storage::web_search_store::WebSearchLimits {
                    per_caller_per_minute: 1,
                    per_backend_per_minute: 1,
                };
                store.set_web_search_limits("exa", limits).unwrap();
                let key = super::super::CallerKey {
                    principal: "direct".into(),
                    agent_id: None,
                };
                service
                    .limiter
                    .try_acquire("exa", &key, limits, start)
                    .unwrap();
            }
            "pause" => {
                service
                    .chain_cooldowns
                    .lock()
                    .unwrap()
                    .insert("exa".into(), start + 60_000);
            }
            _ => transport.set_response(MockResponse::TransientNotSent {
                message: "network is down".into(),
            }),
        }
        let args = json!({"resume_id": RESUME});
        let refusal = service
            .search(&engine, "direct", args.as_object().unwrap())
            .unwrap_err();
        let error = refusal.to_wire()["error"].clone();
        assert_eq!(error["code"], code, "{case}: {error}");
        assert_eq!(error["resume_id"], RESUME, "{case}");
        assert_eq!(error["retry_after_ms"], 60_000, "{case}");
        let text = error["message"].as_str().unwrap();
        assert!(
            text.contains(&format!(
                r#"call web_search with {{"resume_id":"{RESUME}"}} in 60 seconds"#
            )),
            "{case}: {text}"
        );
        assert_eq!(stored_card(store).unwrap().0, "ready", "{case}");

        let tried = transport.requests().len();
        now.store(start + 60_000, Ordering::SeqCst);
        transport.set_response(hit);
        let served = service
            .search(&engine, "direct", args.as_object().unwrap())
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        assert_eq!(served.results.len(), 1, "{case}");
        assert_eq!(transport.requests().len(), tried + 1, "{case}");
        assert_eq!(stored_card(store), None, "{case}");
        let calls = calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .filter(|call| call["method"] == contract::VERDICT)
                .all(|call| call["params"]["request_id"] == REQUEST),
            "{case}: no second approval is asked for: {calls:?}"
        );
    }
}
