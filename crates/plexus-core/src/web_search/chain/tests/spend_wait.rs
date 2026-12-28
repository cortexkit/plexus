use super::*;
use crate::transport::MockResponse;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const ALLOW: &str = r#"{"result":{"decision":"allow","hold_id":"example-hold","hold_expires_at_ms":1790000060000,"limits":"set"}}"#;
const KEY_LIMIT: &str = r#"{"result":{"decision":"refuse","limit":{"scope":"sign_in","id":"test:exa","period":"month","limit_nanos":5000000000,"spent_nanos":5000000000,"resets_at_ms":1900000900000}}}"#;
const WAIT: &str = r#"{"result":{"decision":"wait","retry_after_ms":250}}"#;

#[derive(Default)]
struct Tracker {
    elapsed: AtomicU64,
    calls: Mutex<Vec<(u64, Value)>>,
    answers: Mutex<VecDeque<Option<&'static str>>>,
    remaining: Option<&'static str>,
}

impl Tracker {
    fn answer(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let frame: Value = serde_json::from_slice(bytes).unwrap();
        let method = frame["method"].as_str().unwrap().to_owned();
        self.calls
            .lock()
            .unwrap()
            .push((self.elapsed.load(SeqCst), frame));
        match method.as_str() {
            "budget.verdict" => self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(self.remaining)
                .map(|answer| answer.as_bytes().to_vec()),
            "budget.release" => Some(br#"{"result":{"released":true}}"#.to_vec()),
            _ => panic!("unexpected method {method}"),
        }
    }

    fn verdicts(&self) -> Vec<(u64, Value)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, frame)| frame["method"] == "budget.verdict")
            .map(|(at, frame)| (*at, frame["params"].clone()))
            .collect()
    }

    fn assert_released(&self) {
        let calls = self.calls.lock().unwrap();
        let releases: Vec<_> = calls
            .iter()
            .filter(|(_, frame)| frame["method"] == "budget.release")
            .collect();
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].1["params"], json!({"hold_id":"example-hold"}));
    }

    fn assert_schedule(&self, expected: &[u64]) {
        let verdicts = self.verdicts();
        let times: Vec<_> = verdicts.iter().map(|(at, _)| *at).collect();
        assert_eq!(times, expected);
        for (_, params) in &verdicts {
            assert_eq!(params, &verdicts[0].1);
        }
    }
}

struct Setup {
    engine: Engine,
    transport: Arc<MockTransport>,
    tracker: Arc<Tracker>,
    router: Arc<FakeRouter>,
    start: Instant,
}

impl Setup {
    fn new(name: &str, answers: &[Option<&'static str>], remaining: Option<&'static str>) -> Self {
        let (engine, transport) = super::super::super::tests::granted_exa_engine(name);
        add_connection(&engine, "free-fallback", "tavily", Some("direct"));
        engine.store().set_web_search_allowance("exa", 1).unwrap();
        engine
            .store()
            .set_web_search_limits(
                "exa",
                crate::storage::web_search_store::WebSearchLimits {
                    per_caller_per_minute: 1,
                    per_backend_per_minute: 1,
                },
            )
            .unwrap();
        transport.set_response(MockResponse::Success(json!({"results":[]})));
        Self {
            engine,
            transport,
            tracker: Arc::new(Tracker {
                answers: Mutex::new(answers.iter().copied().collect()),
                remaining,
                ..Default::default()
            }),
            router: FakeRouter::preferring(&["exa", "tavily"]),
            start: Instant::now(),
        }
    }

    fn service(
        &self,
        priced: bool,
        limits_known: bool,
        sleeping: impl Fn() + Send + Sync + 'static,
    ) -> WebSearchService {
        let clock = self.tracker.clone();
        let now = self.tracker.clone();
        let sleep = self.tracker.clone();
        let answer = self.tracker.clone();
        let start = self.start;
        let service = WebSearchService::with_clock(
            Arc::new(ExaRestBackend),
            Arc::new(move || NOW + clock.elapsed.load(SeqCst) as i64),
        )
        .with_card_wait_clock_for_test(
            Arc::new(move || start + Duration::from_millis(now.elapsed.load(SeqCst))),
            Arc::new(move |duration| {
                sleeping();
                sleep.elapsed.fetch_add(duration.as_millis() as u64, SeqCst);
            }),
        )
        .with_budget_peer(budget::CatalogBudgetPeer::stand_in_with_limits_for_test(
            false,
            !priced,
            limits_known,
            Arc::new(move |bytes| answer.answer(bytes)),
        ))
        .with_chain_backend(Arc::new(TestBackend {
            name: "tavily",
            preparations: Arc::default(),
        }));
        if priced {
            service.with_router(Arc::new(routed::PricedRouter(self.router.clone())))
        } else {
            service.with_router(self.router.clone())
        }
    }

    fn search(
        &self,
        service: &WebSearchService,
        wait_for_card: bool,
        deadline_secs: u64,
        token: Option<Arc<CardWaitCancellation>>,
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        self.search_at(
            service,
            "test search",
            wait_for_card,
            deadline_secs,
            (token, None),
        )
    }

    fn search_at(
        &self,
        service: &WebSearchService,
        query: &str,
        wait_for_card: bool,
        deadline_secs: u64,
        (token, scope): (Option<Arc<CardWaitCancellation>>, Option<&CallScope>),
    ) -> Result<WebSearchResponse, WebSearchRefusal> {
        service.search_call(
            &self.engine,
            json!({"query":query}).as_object().unwrap(),
            SearchCall {
                principal: "direct",
                scope,
                relay_origin: None,
                federated: None,
                federated_wait: None,
                budget_attribution: None,
                started_at: Some(self.start),
                deadline: self.start + Duration::from_secs(deadline_secs),
                wait_for_spending_card: wait_for_card,
                cancellation: token,
                defer_handoff: false,
            },
            |_| {},
        )
    }

    fn elapsed(&self) -> u64 {
        self.tracker.elapsed.load(SeqCst)
    }

    fn assert_count(&self, used: u32) {
        assert_eq!(
            self.engine
                .store()
                .web_search_allowance_used("exa", "direct", NOW)
                .unwrap(),
            used
        );
        assert_eq!(self.transport.requests().len(), used as usize);
    }
}

/// While earlier spending is being added up, the search stays with its key. What
/// comes out of that can still be the key's limit, and then another key is next.
#[test]
fn a_key_that_has_no_room_after_the_wait_leaves_the_search_to_another() {
    let setup = Setup::new(
        "spend-wait-key",
        &[Some(WAIT), Some(WAIT), Some(KEY_LIMIT)],
        Some(ALLOW),
    );
    let service = setup.service(true, true, || ());
    let answer = setup.search(&service, false, 120, None).unwrap();
    assert_eq!(answer.backend, "tavily");
    let keys: Vec<_> = setup
        .tracker
        .verdicts()
        .iter()
        .map(|(_, params)| {
            assert_eq!(params["card"], "never");
            params["credential_id"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(keys, ["test:exa", "test:exa", "test:exa", "test:search"]);
    assert_eq!(
        setup
            .engine
            .store()
            .web_search_allowance_used("exa", "direct", NOW)
            .unwrap(),
        0
    );
    assert_eq!(setup.transport.requests().len(), 1);
}

#[test]
fn outage_repeats_the_question_and_counts_only_the_second_reservation() {
    let setup = Setup::new("spend-resume", &[None, None, Some(ALLOW)], None);
    let store = setup.engine.store().clone();
    let service = setup.service(true, true, move || {
        assert_eq!(
            store
                .web_search_allowance_used("exa", "direct", NOW)
                .unwrap(),
            0
        );
    });
    assert_eq!(
        setup.search(&service, true, 300, None).unwrap().backend,
        "exa"
    );
    setup.tracker.assert_schedule(&[0, 1000, 3000]);
    setup.assert_count(1);
    assert_eq!(setup.router.params("route.select").len(), 1);
    let verdicts = setup.tracker.verdicts();
    let reports = setup.engine.store().pending_usage(10).unwrap();
    let report: Value = serde_json::from_str(&reports[0].params_json).unwrap();
    assert_eq!(report["budget_request_id"], verdicts[0].1["request_id"]);
    assert_ne!(
        format!("plexus:ws:{}", report["producer_ref"].as_str().unwrap()),
        verdicts[0].1["request_id"]
    );
}

#[test]
fn a_ready_route_retries_without_waiting_for_the_next_scheduled_question() {
    let setup = Setup::new("spend-ready-route", &[None, None, None, Some(ALLOW)], None);
    let ready_at = setup.tracker.clone();
    let answer = setup.tracker.clone();
    let service = setup.service(true, true, || {}).with_budget_peer(
        budget::CatalogBudgetPeer::stand_in_with_limits_for_test(
            false,
            false,
            true,
            Arc::new(move |bytes| answer.answer(bytes)),
        )
        .with_ready_generation_for_test(move || {
            (ready_at.elapsed.load(SeqCst) >= 4000).then_some(1)
        }),
    );
    assert_eq!(
        setup.search(&service, true, 300, None).unwrap().backend,
        "exa"
    );
    setup.tracker.assert_schedule(&[0, 1000, 3000, 4000]);
    setup.assert_count(1);
}

#[test]
fn silent_tracker_stops_at_the_first_applicable_deadline() {
    for (wait_for_card, caller_deadline, end, schedule) in [
        (
            true,
            300,
            60_000,
            &[0, 1000, 3000, 7000, 15_000, 30_000, 45_000][..],
        ),
        (
            false,
            300,
            55_000,
            &[0, 1000, 3000, 7000, 15_000, 30_000, 45_000][..],
        ),
        (true, 74, 4_000, &[0, 1000, 3000][..]),
    ] {
        let setup = Setup::new("spend-silent", &[], None);
        let service = setup.service(true, true, || {});
        assert_eq!(
            setup.search(&service, wait_for_card, caller_deadline, None),
            Err(WebSearchRefusal::SpendCheckTimedOut)
        );
        assert_eq!(setup.elapsed(), end);
        setup.tracker.assert_schedule(schedule);
        setup.assert_count(0);
        assert_eq!(setup.router.params("route.select").len(), 1);
    }
}

#[test]
fn flow_spending_wait_counts_time_already_spent_in_the_queue() {
    let setup = Setup::new("spend-flow", &[], None);
    setup.tracker.elapsed.store(5000, SeqCst);
    let service = setup.service(true, true, || {});
    let scope = CallScope {
        owner: "basal".into(),
        scope_ref: "run".into(),
        scope_epoch: 1,
        kind: None,
        parent: None,
        parent_state: None,
        agent_id: None,
        flow_id: Some("flow".into()),
        delegates: false,
        owner_authorized: true,
    };
    assert_eq!(
        setup.search_at(&service, "flow search", false, 300, (None, Some(&scope))),
        Err(WebSearchRefusal::SpendCheckTimedOut)
    );
    assert_eq!(setup.elapsed(), 15_000);
    setup.tracker.assert_schedule(&[5000, 6000, 8000, 12_000]);
    setup.assert_count(0);
}

#[test]
fn a_cancelled_spend_wait_never_retries_or_sends() {
    let setup = Setup::new("spend-cancel", &[], None);
    let token = Arc::new(CardWaitCancellation::default());
    let cancel = token.clone();
    let service = setup.service(true, true, move || cancel.cancel());
    assert_eq!(
        setup.search(&service, true, 300, Some(token)),
        Err(WebSearchRefusal::Cancelled)
    );
    setup.tracker.assert_schedule(&[0]);
    setup.assert_count(0);
}

#[test]
fn unsettled_search_uses_owner_advice_and_counts_once_after_allow() {
    let setup = Setup::new(
        "spend-unsettled-resume",
        &[
            Some(r#"{"result":{"decision":"wait","retry_after_ms":1}}"#),
            Some(r#"{"result":{"decision":"wait","retry_after_ms":10000}}"#),
            Some(r#"{"result":{"decision":"wait","retry_after_ms":"unreadable"}}"#),
            Some(ALLOW),
        ],
        None,
    );
    let service = setup.service(true, true, || {});
    assert_eq!(
        setup.search(&service, true, 300, None).unwrap().backend,
        "exa"
    );
    setup.tracker.assert_schedule(&[0, 250, 5250, 6250]);
    setup.assert_count(1);
}

#[test]
fn unsettled_search_never_uses_an_outage_permission_and_cannot_extend_the_wait() {
    for (answers, remaining, limits_known, end) in [
        (&[Some(WAIT)][..], None, false, 30_000),
        (&[][..], Some(WAIT), true, 30_000),
        (
            &[None, None, None, None, None, None, Some(WAIT)][..],
            Some(WAIT),
            true,
            60_000,
        ),
    ] {
        let setup = Setup::new("spend-unsettled-stop", answers, remaining);
        let service = setup.service(true, limits_known, || {});
        assert_eq!(
            setup.search(&service, true, 300, None),
            Err(WebSearchRefusal::SpendingUnsettled)
        );
        assert_eq!(setup.elapsed(), end);
        let verdicts = setup.tracker.verdicts();
        assert!(verdicts.iter().all(|(_, params)| params == &verdicts[0].1));
        if end == 60_000 {
            assert_eq!(
                verdicts[6].0, 45_000,
                "the first Wait arrives after a long outage"
            );
        }
        setup.assert_count(0);
        assert_eq!(setup.router.params("route.select").len(), 1);
    }
}

#[test]
fn grant_revocation_or_a_closed_connection_keeps_an_old_allow_from_sending() {
    for revoke_grant in [false, true] {
        let setup = Setup::new("spend-revoke", &[None, Some(ALLOW)], None);
        let store = setup.engine.store().clone();
        let service = setup.service(true, true, move || {
            if revoke_grant {
                assert!(store.revoke_grant("direct", "web-search-grant").unwrap());
            } else {
                store.revoke_connection("direct", "exa").unwrap();
            }
        });
        let refusal = setup.search(&service, true, 300, None).unwrap_err();
        assert_eq!(
            refusal.code(),
            if revoke_grant {
                "web_search_not_granted"
            } else {
                "backend_unavailable"
            },
            "{refusal:?}"
        );
        setup.tracker.assert_released();
        setup.assert_count(0);
        assert_eq!(setup.router.params("route.select").len(), 1);
    }
}

#[test]
fn a_changed_paying_key_cannot_use_the_old_hold() {
    let setup = Setup::new("spend-key-change", &[None, Some(ALLOW)], None);
    let store = setup.engine.store().clone();
    let service = setup.service(true, true, move || {
        let connection = store.connection("direct", "exa").unwrap().unwrap();
        assert!(store
            .rebind_credential_reference("direct", "exa", connection.generation, "test:other-key")
            .unwrap());
    });
    assert_eq!(
        setup.search(&service, true, 300, None),
        Err(WebSearchRefusal::SpendCheckTimedOut)
    );
    setup.tracker.assert_schedule(&[0, 1000]);
    setup.tracker.assert_released();
    setup.assert_count(0);
}

#[test]
fn unpriced_search_waits_if_the_tracker_checks_unpriced_requests() {
    let setup = Setup::new("spend-unpriced", &[None, Some(ALLOW)], None);
    let service = setup.service(false, true, || {});
    assert_eq!(
        setup.search(&service, true, 300, None).unwrap().backend,
        "exa"
    );
    setup.tracker.assert_schedule(&[0, 1000]);
    assert!(setup.tracker.verdicts()[0]
        .1
        .get("est_cost_nanos")
        .is_none());
    setup.assert_count(1);
}

#[test]
fn parked_search_leaves_the_last_allowance_for_a_concurrent_search() {
    let setup = Setup::new(
        "spend-parallel",
        &[
            None,
            Some(r#"{"result":{"decision":"allow","limits":"set"}}"#),
            Some(ALLOW),
        ],
        None,
    );
    setup
        .engine
        .store()
        .set_web_search_limits(
            "exa",
            crate::storage::web_search_store::WebSearchLimits {
                per_caller_per_minute: 2,
                per_backend_per_minute: 2,
            },
        )
        .unwrap();
    let (parked, parking) = std::sync::mpsc::channel();
    let (wake, parked_waiter) = std::sync::mpsc::channel();
    let parked_waiter = Mutex::new(parked_waiter);
    let service = setup.service(true, true, move || {
        parked.send(()).unwrap();
        parked_waiter
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_millis(900))
            .unwrap();
    });
    std::thread::scope(|scope| {
        let first = scope.spawn(|| setup.search(&service, true, 300, None));
        parking.recv_timeout(Duration::from_millis(900)).unwrap();
        let second = setup.search_at(&service, "other search", true, 300, (None, None));
        wake.send(()).unwrap();
        assert_eq!(second.unwrap().backend, "exa");
        assert_eq!(
            first.join().unwrap(),
            Err(unavailable(&[("exa", SkipReason::Allowance)]))
        );
    });
    let verdicts = setup.tracker.verdicts();
    assert_eq!(verdicts.len(), 3);
    assert_eq!(verdicts[0].1, verdicts[2].1);
    assert_ne!(verdicts[0].1["request_id"], verdicts[1].1["request_id"]);
    setup.tracker.assert_released();
    setup.assert_count(1);
}
