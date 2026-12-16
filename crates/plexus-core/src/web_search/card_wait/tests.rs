use super::*;
use crate::credentials::ResolvedCredential;
use crate::transport::{MockResponse, TransportRequest, TransportResponse};
use crate::web_search::{
    providers, routing, tests::granted_exa_engine, ExaRestBackend, WebSearchBackend,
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
            route_fact_stream: false,
        },
        card: budget::PricedCard {
            owner: OWNER.into(),
            request: contract::VerdictRequest::new(REQUEST, contract::Kind::Search, 500),
            limit: serde_json::from_value(json!({
                "scope": "overall", "period": "day", "limit_nanos": 1000,
                "spent_nanos": 800, "resets_at_ms": EXPIRES + 100_000,
            }))
            .unwrap(),
            card_id: "budget-expiry-test".into(),
        },
    };
    ready_card(store, &serde_json::to_string(&search).unwrap());
}

fn allow_reply() -> Vec<u8> {
    serde_json::to_vec(&json!({"result": {
        "decision": "allow", "hold_id": "expiry-hold", "hold_expires_at_ms": EXPIRES + 100_000,
    }}))
    .unwrap()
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
