//! Provider choice through routing: what plexus offers a router, how it acts
//! on the answer, and what it reports back.

use super::*;
use crate::transport::MockResponse;
use crate::web_search::routing::fake::{FakeMode, FakeRouter};
use crate::web_search::routing::RouteRef;
use std::sync::atomic::AtomicI64;

#[derive(Default)]
struct BodyPublisher(std::sync::Mutex<Vec<(String, Value)>>);
impl routing::RouteFactPublisher for BodyPublisher {
    fn publish_event<'a>(
        &'a self,
        event: &'a str,
        version: u32,
        reader: Option<&'a str>,
        msg_id: &'a str,
        body: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!((event, version, reader), ("route_fact", 1, None));
            self.0
                .lock()
                .unwrap()
                .push((msg_id.into(), serde_json::from_slice(body).unwrap()));
            Ok(())
        })
    }
}

#[test]
fn search_returns_while_route_fact_publisher_is_stuck() {
    struct StuckPublisher(Arc<tokio::sync::Notify>);
    impl routing::RouteFactPublisher for StuckPublisher {
        fn publish_event<'a>(
            &'a self,
            _: &'a str,
            _: u32,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            self.0.notify_one();
            Box::pin(std::future::pending())
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let (engine, transport) =
            super::super::super::tests::granted_exa_engine("routed-stuck-publisher");
        transport.set_response(hit());
        let router = router(&["exa"]);
        let mut describe = FakeRouter::serving_search_describe();
        describe["capabilities"]
            .as_array_mut()
            .unwrap()
            .push(json!("route_fact_stream"));
        router.set_describe(describe);
        let publishing = Arc::new(tokio::sync::Notify::new());
        let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
            .with_route_fact_publisher(Arc::new(StuckPublisher(publishing.clone())));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut drain = Box::pin(service.drain_route_facts(engine.store(), 1));
        engine
            .store()
            .enqueue_route_fact(
                "old:outcome",
                &json!({"decision_id":"old","outcome":"completed"}),
                NOW,
            )
            .unwrap();
        // Poll an actual drain to its blocked publication, not just a publisher
        // that would block if some later caller invoked it.
        runtime.block_on(async {
            tokio::select! {
                drained = drain.as_mut() => panic!("nothing was published: {drained:?}"),
                () = publishing.notified() => {}
            }
        });
        let result = search(&service, &engine, "direct");
        tx.send((
            result.is_ok(),
            engine.store().pending_route_facts(10).unwrap().len(),
            router.params("route.report").len(),
        ))
        .unwrap();
    });
    assert_eq!(
        rx.recv_timeout(crate::bounded::HANG_GUARD)
            .expect("search must not wait for publish"),
        (true, 2, 0)
    );
    worker.join().unwrap();
}

#[test]
fn route_reports_call_until_advertised_then_return_to_dual_delivery() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-stream");
    transport.set_response(hit());
    let router = router(&["exa"]);
    let clock = Arc::new(AtomicI64::new(NOW));
    let publisher = Arc::new(BodyPublisher::default());
    let service = routed_service(&router, &clock).with_route_fact_publisher(publisher.clone());
    search(&service, &engine, "direct").unwrap();
    assert_eq!(router.params("route.report").len(), 1);
    let row = engine.store().pending_route_facts(10).unwrap().remove(0);
    assert_eq!(row.msg_id, "dec_000000000000:outcome");
    assert_eq!(
        serde_json::from_str::<Value>(&row.body).unwrap(),
        json!({"op":"route.report", "params":router.params("route.report")[0]})
    );

    let mut describe = FakeRouter::serving_search_describe();
    describe["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("route_fact_stream"));
    router.set_describe(describe);
    clock.store(NOW + routing::DESCRIBE_TTL_MS, Ordering::SeqCst);
    service
        .search(
            &engine,
            "direct",
            json!({"query":"different query"}).as_object().unwrap(),
        )
        .unwrap();
    assert_eq!(router.params("route.report").len(), 1);
    assert_eq!(engine.store().pending_route_facts(10).unwrap().len(), 2);
    assert!(
        publisher.0.lock().unwrap().is_empty(),
        "search waited on publication"
    );

    router.set_describe(FakeRouter::serving_search_describe());
    clock.store(NOW + 2 * routing::DESCRIBE_TTL_MS, Ordering::SeqCst);
    service
        .search(
            &engine,
            "direct",
            json!({"query":"third query"}).as_object().unwrap(),
        )
        .unwrap();
    assert_eq!(router.params("route.report").len(), 2);
    assert_eq!(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(service.drain_route_facts(engine.store(), 10))
            .unwrap(),
        3
    );
    assert!(engine.store().pending_route_facts(1).unwrap().is_empty());
    assert_eq!(publisher.0.lock().unwrap().len(), 3);
}

/// The bus session dies in the middle of a batch. What it had accepted is
/// deleted, and the rest waits for the next session.
#[test]
fn a_failed_publish_keeps_only_the_reports_that_were_not_accepted() {
    struct FailingAt(usize, std::sync::Mutex<Vec<String>>);
    impl routing::RouteFactPublisher for FailingAt {
        fn publish_event<'a>(
            &'a self,
            _: &'a str,
            _: u32,
            _: Option<&'a str>,
            msg_id: &'a str,
            _: &'a [u8],
        ) -> routing::RouteFactPublish<'a> {
            Box::pin(async move {
                let mut sent = self.1.lock().unwrap();
                sent.push(msg_id.into());
                if sent.len() == self.0 {
                    return Err("route_fact_publish_failed".into());
                }
                Ok(())
            })
        }
    }
    let (engine, _) = super::super::super::tests::granted_exa_engine("routed-stream-batch");
    let store = engine.store();
    let ids: Vec<_> = (0..50).map(|n| format!("{n:02}:outcome")).collect();
    for (at, id) in ids.iter().enumerate() {
        store
            .enqueue_route_fact(id, &json!({"decision_id": id}), at as i64)
            .unwrap();
    }
    let publisher = FailingAt(17, Default::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut drained = None;
    let store_calls = store.count_store_calls_for_test(|| {
        drained = Some(runtime.block_on(routing::drain_route_facts(store, &publisher, 50)));
    });
    assert_eq!(drained, Some(Err("route_fact_publish_failed".into())));
    assert_eq!(store_calls, 0, "the async thread never waits for the store");
    let waiting = || -> Vec<_> {
        let rows = store.pending_route_facts(100).unwrap();
        rows.into_iter().map(|row| row.msg_id).collect()
    };
    assert_eq!(waiting(), ids[16..]);

    assert_eq!(
        runtime.block_on(routing::drain_route_facts(store, &publisher, 50)),
        Ok(34)
    );
    assert!(waiting().is_empty());
    let mut sent = publisher.1.into_inner().unwrap();
    assert_eq!(sent.remove(17), ids[16], "the refused report goes again");
    assert_eq!(sent, ids);
}

#[test]
fn missing_publisher_and_failed_insert_keep_reports_call_only() {
    let (engine, _) = super::super::super::tests::granted_exa_engine("routed-stream-fallback");
    let router = router(&["exa"]);
    let clock = Arc::new(AtomicI64::new(NOW));
    let service = routed_service(&router, &clock);
    let facts = routing::DescribeFacts {
        attempt_outcomes: true,
        report_outcomes: true,
        route_fact_stream: true,
    };
    service.report_attempt(
        engine.store(),
        router.as_ref(),
        "no-publisher",
        routing::AttemptStatus::Served,
        facts,
        None,
    );
    assert_eq!(router.params("route.report").len(), 1);
    assert!(engine.store().pending_route_facts(1).unwrap().is_empty());

    engine.store().fail_route_fact_insert_for_test();
    let service = service.with_route_fact_publisher(Arc::new(BodyPublisher::default()));
    service.report_attempt(
        engine.store(),
        router.as_ref(),
        "failed-insert",
        routing::AttemptStatus::Served,
        facts,
        None,
    );
    assert_eq!(router.params("route.report").len(), 2);
    assert!(engine.store().pending_route_facts(1).unwrap().is_empty());
}

#[test]
fn failed_routing_describe_is_shared_until_retry_is_due() {
    let router = router(&["exa"]);
    router.set_mode(FakeMode::Unreachable);
    let clock = Arc::new(AtomicI64::new(NOW));
    let service = routed_service(&router, &clock);
    for at in [NOW, NOW + 4_999] {
        clock.store(at, Ordering::SeqCst);
        assert!(service
            .routing_facts(router.as_ref(), Duration::from_secs(1))
            .is_err());
    }
    assert_eq!(
        router.params("role.describe").len(),
        1,
        "the second call must reuse the failed refresh"
    );
    router.set_mode(FakeMode::Serve);
    clock.store(NOW + 5_000, Ordering::SeqCst);
    assert!(service
        .routing_facts(router.as_ref(), Duration::from_secs(1))
        .is_ok());
    assert_eq!(router.params("role.describe").len(), 2);
}

#[test]
fn in_flight_describe_does_not_block_stale_reads_or_overrun_a_cold_wait() {
    use std::sync::mpsc;
    use std::sync::Mutex;

    struct GatedDescribe {
        started: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl routing::RoutingPeer for GatedDescribe {
        fn call(
            &self,
            method: &str,
            _: Value,
            _: Option<&crate::scope::CallScope>,
            _: Duration,
        ) -> Result<Value, routing::RoutingCallError> {
            assert_eq!(method, "role.describe");
            self.started.send(()).unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(crate::bounded::HANG_GUARD)
                .unwrap();
            Ok(json!({"result": FakeRouter::serving_search_describe()}))
        }
    }

    for seed_stale in [false, true] {
        let router = router(&["exa"]);
        let clock = Arc::new(AtomicI64::new(NOW));
        let service = routed_service(&router, &clock);
        if seed_stale {
            service
                .routing_facts(router.as_ref(), Duration::from_secs(1))
                .unwrap();
            clock.store(NOW + routing::DESCRIBE_TTL_MS, Ordering::SeqCst);
        }
        let (started, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let gated = GatedDescribe {
            started,
            release: Mutex::new(released),
        };
        std::thread::scope(|threads| {
            let refresh = threads.spawn(|| service.routing_facts(&gated, Duration::from_secs(3)));
            arrived.recv_timeout(crate::bounded::HANG_GUARD).unwrap();
            let (done, answer) = mpsc::channel();
            let service = &service;
            let gated = &gated;
            threads.spawn(move || {
                let result = service.routing_facts(gated, Duration::from_millis(30));
                let _ = done.send(result);
            });
            let concurrent = answer.recv_timeout(crate::bounded::HANG_GUARD);
            release.send(()).unwrap();
            assert!(refresh.join().unwrap().is_ok());
            let concurrent = concurrent.expect("a concurrent search must not wait for the peer");
            assert_eq!(concurrent.is_ok(), seed_stale);
            assert!(
                arrived.try_recv().is_err(),
                "only one refresh should enter the peer"
            );
        });
    }
}

#[test]
fn unreachable_describe_preserves_last_stream_advertisement() {
    let router = router(&["exa"]);
    let mut describe = FakeRouter::serving_search_describe();
    describe["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("route_fact_stream"));
    router.set_describe(describe);
    let clock = Arc::new(AtomicI64::new(NOW));
    let service = routed_service(&router, &clock);
    assert!(
        service
            .routing_facts(router.as_ref(), Duration::from_secs(1))
            .unwrap()
            .route_fact_stream
    );
    router.set_mode(FakeMode::Unreachable);
    clock.store(NOW + routing::DESCRIBE_TTL_MS, Ordering::SeqCst);
    assert!(
        service
            .routing_facts(router.as_ref(), Duration::from_secs(1))
            .unwrap()
            .route_fact_stream
    );
}

fn route(provider: &str) -> Value {
    json!({"model": "search", "provider": provider})
}

/// Exa and Tavily services choosing through `router` on a movable clock.
fn routed_service(router: &Arc<FakeRouter>, now: &Arc<AtomicI64>) -> WebSearchService {
    let clock = now.clone();
    WebSearchService::with_clock(
        Arc::new(ExaRestBackend),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_chain_backend(Arc::new(TestBackend {
        name: "tavily",
        preparations: Arc::new(AtomicUsize::new(0)),
    }))
    .with_router(router.clone())
}

fn router(ranking: &[&str]) -> Arc<FakeRouter> {
    Arc::new(FakeRouter::ranked(
        ranking
            .iter()
            .map(|provider| RouteRef::new(*provider, "search"))
            .collect(),
    ))
}

fn hit() -> MockResponse {
    MockResponse::Success(
        json!({"results":[{"url":"https://example.org", "title":"Report", "text":"Weather"}]}),
    )
}

#[test]
fn paid_search_reports_each_possible_dispatch_without_a_verdict_owner() {
    struct Metered(FakeRouter);
    impl routing::RoutingPeer for Metered {
        fn call(
            &self,
            method: &str,
            params: Value,
            scope: Option<&CallScope>,
            timeout: Duration,
        ) -> Result<Value, routing::RoutingCallError> {
            let mut answer = self.0.call(method, params, scope, timeout)?;
            if method == "route.select" {
                answer["result"]["price"] = json!({"basis":"metered","rates":{
                    "request.per_request":{"rate":0.01},"output.per_result":{"rate":0.001}
                }});
            }
            Ok(answer)
        }
    }

    for (response, outcome, measured_results) in [
        (hit(), "completed", Some(1)),
        (MockResponse::OutcomeUnknown, "unknown", None),
        (
            MockResponse::TransientNotSent {
                message: "fixture".into(),
            },
            "not_sent",
            None,
        ),
    ] {
        let (engine, transport) = super::super::super::tests::granted_exa_engine("paid-usage");
        transport.set_response(response);
        let service = WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW))
            .with_router(Arc::new(Metered(FakeRouter::ranked(vec![RouteRef::new(
                "exa", "search",
            )]))));
        let _ = search(&service, &engine, "direct");
        let request = transport.requests().pop().unwrap();
        let rows = engine.store().pending_usage(10).unwrap();
        assert_eq!(rows.len(), usize::from(outcome != "not_sent"));
        let audit = engine.store().list_audit("direct").unwrap();
        assert!(audit
            .iter()
            .any(|row| row.gate.as_deref() == Some("dispatch")
                && row.request_id.as_deref() == Some(request.request_id.as_str())
                && row.outcome.as_deref() == Some(outcome)));
        if let Some(row) = rows.first() {
            let params: Value = serde_json::from_str(&row.params_json).unwrap();
            assert_eq!(row.producer_ref, request.request_id);
            assert_eq!(params["provider"], "exa");
            assert_eq!(params["model"], "search");
            assert_eq!(params["measurements"][0]["quantity_units"], 1);
            assert_eq!(params["measurements"][0]["role"], "request");
            assert_eq!(
                params["measurements"].as_array().unwrap().len(),
                if measured_results.is_some() { 2 } else { 1 }
            );
            if let Some(count) = measured_results {
                assert_eq!(params["measurements"][1]["quantity_units"], count);
            }
            assert!(params.get("budget_request_id").is_none());
            // The Tracker takes the charge basis from the vault, not from usage.
            assert!(params.get("charge_basis").is_none(), "{params}");
            // It finds that basis through the credential the dispatch used.
            assert_eq!(params["auth_selection"], "test:exa", "{params}");
        }
    }
}

#[test]
fn local_search_carries_session_scope_on_select_and_report() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-scope");
    transport.set_response(hit());
    let router = router(&["exa"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    let scope = CallScope {
        owner: "direct".into(),
        scope_ref: "head".into(),
        scope_epoch: 1,
        kind: None,
        parent: None,
        parent_state: None,
        agent_id: None,
        flow_id: Some("flow".into()),
        delegates: false,
        owner_authorized: true,
    };
    let args = json!({"query":"weather report"});
    let response = service
        .search_scoped(
            &engine,
            "direct",
            args.as_object().unwrap(),
            Some(&scope),
            None,
            None,
        )
        .unwrap();
    assert_eq!(response.backend, "exa");
    for method in ["route.select", "route.report"] {
        assert_eq!(router.scopes(method), [Some(scope.clone())], "{method}");
    }
}

#[test]
fn monthly_search_limit_offers_priced_routes_and_drops_exhausted_ones() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-allowance");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    transport.set_response(hit());
    let router = router(&["tavily", "exa"]);
    let verdicts = Arc::new(Mutex::new(Vec::new()));
    let captured = verdicts.clone();
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
        .with_router(Arc::new(PricedRouter(router.clone())))
        .with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(false, Arc::new(move |bytes| {
            let request: Value = serde_json::from_slice(bytes).unwrap();
            assert_eq!(request["method"], "budget.verdict");
            captured.lock().unwrap().push(request);
            Some(br#"{"result":{"decision":"allow","hold_id":"example-hold","hold_expires_at_ms":1790000060000}}"#.to_vec())
        })));
    engine
        .store()
        .set_web_search_allowance("tavily", 2)
        .unwrap();
    assert_eq!(
        search(&service, &engine, "direct").unwrap().backend,
        "tavily"
    );
    // A cap with searches left does not offer a free route. Only the Tracker's
    // credits enter allowance_left, and a capped paid provider still pays.
    assert_eq!(
        router.params("route.select")[0],
        json!({
            "allowance_left": [],
            "consumer": "plexus.web_search",
            "eligible_routes": [route("exa"), route("tavily")],
            "kind": "search",
            "privacy": "remote_allowed",
            "requirements": {"iq": 75},
        })
    );
    let reports = engine.store().pending_usage(10).unwrap();
    assert_eq!(reports.len(), 1);
    let report: Value = serde_json::from_str(&reports[0].params_json).unwrap();
    assert_eq!(report["provider"], "tavily");
    {
        let verdicts = verdicts.lock().unwrap();
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0]["params"]["est_cost_nanos"], 10_000_000);
        assert_eq!(
            report["budget_request_id"],
            verdicts[0]["params"]["request_id"]
        );
        assert_eq!(verdicts[0]["params"]["credential_id"], "test:search");
        assert_eq!(report["auth_selection"], "test:search");
    }
    // The second search reaches Tavily's monthly limit; from then on it is not
    // offered at all, so routing cannot choose it.
    service
        .search(
            &engine,
            "direct",
            json!({"query":"second report"}).as_object().unwrap(),
        )
        .unwrap();
    let third = service
        .search(
            &engine,
            "direct",
            json!({"query":"third report"}).as_object().unwrap(),
        )
        .unwrap();
    assert_eq!(third.backend, "exa");
    let selects = router.params("route.select");
    assert_eq!(selects[2]["eligible_routes"], json!([route("exa")]));
    assert_eq!(selects[2]["allowance_left"], json!([]));
    assert_eq!(
        engine
            .store()
            .web_search_allowance_used("tavily", "direct", NOW)
            .unwrap(),
        2
    );
}

/// The person can set a limit for one key. The search then goes on to a provider
/// that is paid with another one, and no card asks about it. Only when nothing
/// else can serve is the first choice asked about once more, in the ordinary way.
/// Every other limit counts for the other key, too, and ends the search.
#[test]
fn a_search_goes_on_with_another_key_until_none_has_room() {
    struct Case {
        name: &'static str,
        /// The limit that is reached for the keys of Tavily and Exa.
        limits: [Option<&'static str>; 2],
        /// The answer of Exa, if it isn't results.
        exa_fails: Option<&'static str>,
        served_by: Option<&'static str>,
        /// The key of each question, and whether it may file a card.
        asked: &'static [(&'static str, bool)],
        limit: &'static str,
    }
    const TAVILY: &str = "test:search";
    const EXA: &str = "test:exa";
    let cases = [
        Case {
            name: "one key",
            limits: [Some("sign_in"), None],
            exa_fails: None,
            served_by: Some("exa"),
            asked: &[(TAVILY, false), (EXA, false)],
            limit: "",
        },
        Case {
            name: "both keys",
            limits: [Some("sign_in"), Some("sign_in")],
            exa_fails: None,
            served_by: None,
            asked: &[(TAVILY, false), (EXA, false), (TAVILY, true)],
            limit: "sign_in",
        },
        Case {
            name: "one key, and the other service is down",
            limits: [Some("sign_in"), None],
            exa_fails: Some("http_503"),
            served_by: None,
            asked: &[(TAVILY, false), (EXA, false), (TAVILY, true)],
            limit: "sign_in",
        },
        Case {
            name: "one key, and the other service refuses its key",
            limits: [Some("sign_in"), None],
            exa_fails: Some("http_401"),
            served_by: None,
            asked: &[(TAVILY, false), (EXA, false), (TAVILY, true)],
            limit: "sign_in",
        },
        Case {
            name: "everything",
            limits: [Some("overall"), Some("overall")],
            exa_fails: None,
            served_by: None,
            asked: &[(TAVILY, false), (TAVILY, true)],
            limit: "overall",
        },
        Case {
            name: "spending that isn't added up yet",
            limits: [Some("sign_in totals_unsynced"), None],
            exa_fails: None,
            served_by: None,
            asked: &[(TAVILY, false), (TAVILY, true)],
            limit: "sign_in",
        },
        Case {
            name: "one key, then the project",
            limits: [Some("sign_in"), Some("project")],
            exa_fails: None,
            served_by: None,
            asked: &[(TAVILY, false), (EXA, false), (EXA, true)],
            limit: "project",
        },
    ];
    for case in cases {
        for files_cards in [false, true] {
            let name = format!("{}, cards {files_cards}", case.name);
            let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-key");
            add_connection(&engine, "tavily", "tavily", Some("direct"));
            // Asking again about the first choice mustn't count as another search.
            engine
                .store()
                .set_web_search_limits(
                    "tavily",
                    crate::storage::web_search_store::WebSearchLimits {
                        per_caller_per_minute: 1,
                        per_backend_per_minute: 1,
                    },
                )
                .unwrap();
            transport.set_response(match case.exa_fails {
                Some(code) => MockResponse::VendorError {
                    code: code.into(),
                    message: "no results".into(),
                },
                None => hit(),
            });
            let router = router(&["tavily", "exa"]);
            let questions = Arc::new(Mutex::new(Vec::<Value>::new()));
            let captured = questions.clone();
            let limits = case.limits;
            let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
                .with_router(Arc::new(PricedRouter(router.clone())))
                .with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(
                    false,
                    Arc::new(move |bytes| {
                        let question: Value = serde_json::from_slice(bytes).unwrap();
                        let params = question["params"].clone();
                        let limit = limits[usize::from(params["credential_id"] == EXA)];
                        let reply = match limit {
                            None => json!({"result": {"decision":"allow"}}),
                            Some(scope) => {
                                // The second word is a reason, as the Tracker sends it.
                                let (scope, reason) =
                                    scope.split_once(' ').unwrap_or((scope, "limit_reached"));
                                let id = match scope {
                                    "sign_in" => params["credential_id"].clone(),
                                    "project" => json!("example-project"),
                                    _ => Value::Null,
                                };
                                let mut limit = json!({
                                    "scope":scope, "period":"month",
                                    "limit_nanos":5_000_000_000_u64,
                                    "spent_nanos":5_000_000_000_u64,
                                    "resets_at_ms":1_900_000_900_000_i64,
                                });
                                if !id.is_null() {
                                    limit["id"] = id;
                                }
                                if files_cards && params.get("card").is_none() {
                                    json!({"result": {"decision":"pending", "limit":limit,
                                        "card_id":"example-card"}})
                                } else {
                                    if reason != "limit_reached" {
                                        limit["reason"] = json!(reason);
                                    }
                                    json!({"result": {"decision":"refuse", "limit":limit}})
                                }
                            }
                        };
                        captured.lock().unwrap().push(params);
                        Some(serde_json::to_vec(&reply).unwrap())
                    }),
                ));
            let answer = search(&service, &engine, "direct");
            match case.served_by {
                Some(provider) => assert_eq!(answer.unwrap().backend, provider, "{name}"),
                None if case.exa_fails == Some("http_401") && !files_cards => {
                    let error = answer.unwrap_err().to_wire()["error"].clone();
                    assert_eq!(error["code"], "web_search_unavailable", "{name}");
                    assert_eq!(
                        error["message"],
                        "Exa refused the key. The person can replace it in Alfonso under 'Sign-ins \
                         & keys'.\nThe spending limit that the person set for the Tavily key is \
                         reached. The person can change it in Alfonso.\nSearching again fails the \
                         same way until then.",
                        "{name}"
                    );
                }
                None => {
                    let refused = answer.unwrap_err();
                    assert_eq!(refused.code(), "spend_limit_reached", "{name}");
                    let detail = refused.to_wire()["error"]["detail"].clone();
                    assert_eq!(detail["limit"]["scope"], case.limit, "{name}");
                    assert_eq!(detail["card_id"].is_string(), files_cards, "{name}");
                }
            }
            let questions = questions.lock().unwrap();
            let asked: Vec<_> = questions
                .iter()
                .map(|params| {
                    let card = params.get("card");
                    assert!(card.is_none_or(|card| card == "never"), "{name}: {card:?}");
                    (params["credential_id"].as_str().unwrap(), card.is_none())
                })
                .collect();
            assert_eq!(asked, case.asked, "{name}");
            // Nothing went to a service whose key had no room.
            assert_eq!(
                transport.requests().len(),
                usize::from(case.served_by.is_some() || case.exa_fails.is_some()),
                "{name}"
            );
        }
    }
}

/// Without another service, the first question is the ordinary one.
#[test]
fn a_search_with_one_key_asks_once() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-one-key");
    let router = router(&["exa"]);
    let questions = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured = questions.clone();
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
        .with_router(Arc::new(PricedRouter(router.clone())))
        .with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(
            false,
            Arc::new(move |bytes| {
                let question: Value = serde_json::from_slice(bytes).unwrap();
                captured.lock().unwrap().push(question["params"].clone());
                Some(
                    serde_json::to_vec(&json!({"result": {"decision":"refuse", "limit": {
                        "scope":"sign_in", "id":"test:exa", "period":"month",
                        "limit_nanos":5_000_000_000_u64, "spent_nanos":5_000_000_000_u64,
                        "resets_at_ms":1_900_000_900_000_i64,
                    }}}))
                    .unwrap(),
                )
            }),
        ));
    let refused = search(&service, &engine, "direct").unwrap_err();
    assert_eq!(refused.code(), "spend_limit_reached");
    let questions = questions.lock().unwrap();
    assert_eq!(questions.len(), 1, "{questions:?}");
    assert!(questions[0].get("card").is_none(), "{questions:?}");
    assert!(transport.requests().is_empty());
}

pub(super) struct PricedRouter(pub(super) Arc<FakeRouter>);

impl RoutingPeer for PricedRouter {
    fn call(
        &self,
        method: &str,
        params: Value,
        scope: Option<&CallScope>,
        timeout: Duration,
    ) -> Result<Value, routing::RoutingCallError> {
        let mut reply = self.0.call(method, params, scope, timeout)?;
        if method == "route.select" {
            reply["result"]["price"] =
                json!({"basis":"metered","rates":{"request.per_request":{"rate":0.01}}});
        }
        Ok(reply)
    }
}

#[test]
fn spending_exempt_searches_skip_verdicts_but_hosted_keyed_searches_still_report() {
    struct ZeroPrice(Arc<FakeRouter>);
    impl RoutingPeer for ZeroPrice {
        fn call(
            &self,
            method: &str,
            params: Value,
            scope: Option<&CallScope>,
            timeout: Duration,
        ) -> Result<Value, routing::RoutingCallError> {
            let mut reply = self.0.call(method, params, scope, timeout)?;
            if method == "route.select" {
                reply["result"]["price"] =
                    json!({"basis":"metered","rates":{"request.per_request":{"rate":0}}});
            }
            Ok(reply)
        }
    }

    for (case, provider, expects_report) in [
        ("zero rate", "exa", true),
        ("subscription", "exa", true),
        ("legacy Tracker with no known price", "exa", true),
        ("own server with key", "searxng", false),
        ("fixed endpoint without key", "tavily", false),
    ] {
        let (engine, transport) =
            super::super::super::tests::granted_exa_engine("covered-search-budget");
        let store = engine.store();
        let router = router(&[provider]);
        let verdict_calls = Arc::new(AtomicUsize::new(0));
        let calls = verdict_calls.clone();
        let mut service = routed_service(&router, &Arc::new(AtomicI64::new(NOW))).with_budget_peer(
            budget::CatalogBudgetPeer::stand_in_with_unpriced_for_test(
                false,
                case != "legacy Tracker with no known price",
                Arc::new(move |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let exchange: Value = serde_json::from_slice(include_bytes!(
                        "../../../../tests/fixtures/budget-unpriced-v1/refuse-at-limit.json"
                    ))
                    .unwrap();
                    Some(serde_json::to_vec(&exchange["reply"]).unwrap())
                }),
            ),
        );
        match case {
            "zero rate" => service = service.with_router(Arc::new(ZeroPrice(router.clone()))),
            "legacy Tracker with no known price" => (),
            "subscription" => service.replace_vault_charge_metadata([(
                "test:exa".into(),
                VaultChargeMetadata {
                    basis: Some(crate::usage::ChargeBasis::SubscriptionIncluded),
                    ..Default::default()
                },
            )]),
            "own server with key" => {
                add_connection(&engine, "private-search", provider, Some("direct"));
                service = service.with_chain_backend(Arc::new(SearxngRestBackend));
            }
            "fixed endpoint without key" => {
                let mut manifest = crate::manifest::catalog_fixture("tavily_rest.jsonc");
                manifest["auth"] = json!({"mode":"none"});
                manifest["credential_bindings"] = json!([]);
                store
                    .upsert_manifest(
                        crate::storage::CATALOG_PRINCIPAL,
                        &crate::ingest_value(manifest).unwrap(),
                    )
                    .unwrap();
                add_connection_with_key(&engine, "free-search", provider, Some("direct"), None);
            }
            _ => unreachable!(),
        }
        transport.set_response(MockResponse::Success(json!({"results":[]})));
        assert_eq!(
            search(&service, &engine, "direct")
                .unwrap_or_else(|error| panic!("{case}: {error:?}"))
                .backend,
            provider
        );
        assert_eq!(transport.requests().len(), 1, "{case}");
        assert_eq!(verdict_calls.load(Ordering::SeqCst), 0, "{case}");
        let reports = store.pending_usage(10).unwrap();
        assert_eq!(reports.len(), usize::from(expects_report), "{case}");
        if let Some(report) = reports.first() {
            let report: Value = serde_json::from_str(&report.params_json).unwrap();
            assert_eq!(report["auth_selection"], "test:exa", "{case}");
            assert!(report.get("budget_request_id").is_none(), "{case}");
        }
    }
}

fn monthly_credit_metadata() -> VaultChargeMetadata {
    VaultChargeMetadata {
        has_monthly_allowance: true,
        ..Default::default()
    }
}

#[test]
fn tracker_credits_prefer_only_active_positive_balances_without_skipping_spend_checks() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-key-credit");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    transport.set_response(hit());
    let router = router(&["tavily", "exa"]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let captured = calls.clone();
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
        .with_router(Arc::new(PricedRouter(router.clone())))
        .with_budget_peer(budget::CatalogBudgetPeer::stand_in_with_unpriced_for_test(
            false,
            true,
            Arc::new(move |bytes| {
                let request: Value = serde_json::from_slice(bytes).unwrap();
                let mut calls = captured.lock().unwrap();
                let reply = match request["method"].as_str().unwrap() {
                    "allowance.left" => {
                        let mut keys = vec![json!({"credential":"test:search", "status":"active", "left":"2", "computers_missing":["peer"]})];
                        match calls.len() {
                            0 => keys.push(json!({"credential":"test:exa", "status":"active", "left":"0"})),
                            2 => keys.push(json!({"credential":"test:exa", "status":"none"})),
                            4 => keys.push(json!({"credential":"test:exa", "status":"future_status", "left":"4"})),
                            6 | 8 => (), // A missing requested key is not preferred either.
                            _ => unreachable!(),
                        }
                        json!({"result":{"month":"2026-01", "time_zone":"UTC", "keys":keys}})
                    }
                    "budget.verdict" => json!({"result":{"decision":"allow"}}),
                    _ => panic!("unexpected Tracker call: {request}"),
                };
                calls.push(request);
                Some(serde_json::to_vec(&reply).unwrap())
            }),
        ));
    service.replace_vault_charge_metadata([
        ("test:exa".into(), monthly_credit_metadata()),
        ("test:search".into(), monthly_credit_metadata()),
    ]);
    for (index, query) in ["town hall", "library", "museum", "park"]
        .into_iter()
        .enumerate()
    {
        let args = json!({"query":query});
        assert_eq!(
            service
                .search(&engine, "direct", args.as_object().unwrap())
                .unwrap()
                .backend,
            "tavily"
        );
        assert_eq!(
            router.params("route.select")[index]["allowance_left"],
            json!([route("tavily")])
        );
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2 * (index + 1));
        assert_eq!(
            calls[2 * index],
            json!({"method":"allowance.left", "params":{"credentials":["test:exa", "test:search"]}})
        );
        assert_eq!(calls[2 * index + 1]["method"], "budget.verdict");
        assert_eq!(calls[2 * index + 1]["params"]["est_cost_nanos"], 10_000_000);
    }
    // Credits aren't an exemption from verdicts when routing omits the price either.
    let service = service.with_router(router.clone());
    assert_eq!(
        service
            .search(
                &engine,
                "direct",
                json!({"query":"unpriced with Tracker credits"})
                    .as_object()
                    .unwrap()
            )
            .unwrap()
            .backend,
        "tavily"
    );
    assert_eq!(
        router.params("route.select")[4]["allowance_left"],
        json!([route("tavily")])
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 10);
    assert_eq!(calls[9]["method"], "budget.verdict");
    assert!(calls[9]["params"].get("est_cost_nanos").is_none());
}

/// Somebody types their first key wrong and then puts the right one in its place: the next
/// search must work, whatever the wrong one led to. The same for a plan that was used up.
#[test]
fn a_replaced_key_searches_at_once() {
    for (code, says) in [
        ("http_401", "Exa refused the key."),
        ("http_402", "Exa has no credit left"),
    ] {
        let (engine, transport) = super::super::super::tests::granted_exa_engine(code);
        transport.set_response(MockResponse::VendorError {
            code: code.into(),
            message: "refused".into(),
        });
        let router = router(&["exa"]);
        let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
        let listed = |version| {
            service.note_listed_keys([("test:exa".into(), "key-1".into(), version)]);
        };
        let refusal = || {
            let refusal = search(&service, &engine, "direct").unwrap_err().to_wire();
            refusal["error"]["message"].as_str().unwrap().to_owned()
        };
        listed(1);
        assert!(refusal().starts_with(says), "{code}");
        assert_eq!(
            router.params("route.report")[0]["attempt_outcome"],
            json!({"status":"rejected"}),
            "{code}"
        );
        // The same key isn't sent again, also when the vault lists it once more.
        listed(1);
        assert!(refusal().starts_with(says), "{code}");
        assert_eq!(transport.requests().len(), 1, "{code}");

        listed(2);
        transport.set_response(hit());
        assert!(search(&service, &engine, "direct").is_ok(), "{code}");
        assert_eq!(service.cooldown_remaining_ms("exa"), 0, "{code}");
    }
}

/// A new key doesn't bring back a provider that is down.
#[test]
fn a_replaced_key_ends_no_other_pause() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("replaced-down");
    transport.set_response(MockResponse::VendorError {
        code: "http_503".into(),
        message: "down".into(),
    });
    let router = router(&["exa"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    service.note_listed_keys([("test:exa".into(), "key-1".into(), 1)]);
    assert!(search(&service, &engine, "direct").is_err());
    service.note_listed_keys([("test:exa".into(), "key-2".into(), 1)]);
    assert!(search(&service, &engine, "direct").is_err());
    assert_eq!(transport.requests().len(), 1);
}

#[test]
fn only_tracker_credits_change_allowance_left() {
    let request = |mode: &str| {
        let (engine, transport) = super::super::super::tests::granted_exa_engine(mode);
        add_connection(&engine, "tavily", "tavily", Some("direct"));
        transport.set_response(hit());
        engine.store().set_web_search_allowance("exa", 2).unwrap();
        let router = router(&["exa", "tavily"]);
        let mut service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
        let calls = Arc::new(AtomicUsize::new(0));
        if mode != "baseline" {
            service
                .replace_vault_charge_metadata([("test:search".into(), monthly_credit_metadata())]);
            let captured = calls.clone();
            let responds = mode == "available";
            service = service.with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(
                false,
                Arc::new(move |bytes| {
                    captured.fetch_add(1, Ordering::SeqCst);
                    let request: Value = serde_json::from_slice(bytes).unwrap();
                    // Exa has a local search limit but no Tracker credits.
                    assert_eq!(
                        request,
                        json!({"method":"allowance.left", "params":{"credentials":["test:search"]}})
                    );
                    responds.then(|| {
                        serde_json::to_vec(&json!({"result": {
                            "month":"2026-01", "time_zone":"UTC", "keys":[
                                {"credential":"test:search", "status":"active", "left":"2"}
                            ]
                        }}))
                        .unwrap()
                    })
                }),
            ));
        }
        search(&service, &engine, "direct").unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            usize::from(mode != "baseline")
        );
        router.params("route.select").pop().unwrap()
    };
    let baseline = request("baseline");
    // The local limit keeps Exa eligible without putting it into allowance_left.
    assert_eq!(baseline["allowance_left"], json!([]));
    assert_eq!(
        serde_json::to_vec(&request("outage")).unwrap(),
        serde_json::to_vec(&baseline).unwrap()
    );
    assert_eq!(
        request("available")["allowance_left"],
        json!([route("tavily")])
    );
}

#[test]
fn failed_attempt_selects_again_without_the_failed_route() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-failover");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    transport.set_response_sequence_for_method(
        "search",
        "",
        vec![
            MockResponse::VendorError {
                code: "http_503".into(),
                message: "down".into(),
            },
            hit(),
        ],
    );
    let router = router(&["exa", "tavily"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    let response = search(&service, &engine, "direct").unwrap();
    assert_eq!(response.backend, "tavily");
    let selects = router.params("route.select");
    assert_eq!(selects.len(), 2);
    assert_eq!(
        selects[0]["eligible_routes"],
        json!([route("exa"), route("tavily")])
    );
    assert_eq!(selects[1]["eligible_routes"], json!([route("tavily")]));
    assert_eq!(
        router.params("route.report"),
        [
            json!({"decision_id": "dec_000000000000", "outcome": "failed",
                "attempt_outcome": {"status": "unavailable"}}),
            json!({"decision_id": "dec_000000000001", "outcome": "completed",
                "attempt_outcome": {"status": "served"}}),
        ]
    );
    assert_eq!(transport.requests().len(), 2);
}

#[test]
fn zero_results_are_served_and_end_the_walk() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-empty");
    add_connection(&engine, "tavily", "tavily", Some("direct"));
    transport.set_response(MockResponse::Success(json!({"results": []})));
    let router = router(&["exa", "tavily"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    let response = search(&service, &engine, "direct").unwrap();
    assert_eq!(
        (response.backend.as_str(), response.results.len()),
        ("exa", 0)
    );
    assert_eq!(router.params("route.select").len(), 1);
    assert_eq!(
        router.params("route.report"),
        [
            json!({"decision_id": "dec_000000000000", "outcome": "completed",
            "attempt_outcome": {"status": "served_empty"}})
        ]
    );
    assert_eq!(transport.requests().len(), 1);
}

#[test]
fn unreachable_routing_refuses_retryably_without_vendor_contact_but_cache_answers() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-unreachable");
    transport.set_response(hit());
    let router = router(&["exa"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    assert!(!search(&service, &engine, "direct").unwrap().cached);
    router.set_mode(FakeMode::Unreachable);
    let calls = router.methods().len();
    let cached = search(&service, &engine, "direct").unwrap();
    assert!(cached.cached, "a cache hit answers while routing is down");
    assert_eq!(
        router.methods().len(),
        calls,
        "a cache hit sends no select or report"
    );
    let refusal = service
        .search(
            &engine,
            "direct",
            json!({"query":"uncached"}).as_object().unwrap(),
        )
        .unwrap_err();
    assert_eq!(refusal, WebSearchRefusal::RoutingUnavailable);
    assert_eq!(
        refusal.to_wire(),
        json!({"error": {
            "code": "backend_unavailable",
            "backend": "routing",
            "message": "web search provider selection is unavailable right now; retry shortly",
        }})
    );
    assert_eq!(transport.requests().len(), 1, "no vendor was contacted");

    // A service with no router at all refuses the same way.
    let unrouted = WebSearchService::with_clock(Arc::new(ExaRestBackend), Arc::new(|| NOW));
    assert_eq!(
        search(&unrouted, &engine, "direct"),
        Err(WebSearchRefusal::RoutingUnavailable)
    );
    assert_eq!(transport.requests().len(), 1);
}

#[test]
fn routing_that_does_not_serve_search_is_unavailable() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-describe");
    let router = router(&["exa"]);
    let mut describe = FakeRouter::serving_search_describe();
    describe["capabilities"] = json!(["select_kind", "select_media", "select_eligible_routes"]);
    router.set_describe(describe);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RoutingUnavailable)
    );
    assert_eq!(router.methods(), ["role.describe"]);
    assert!(transport.requests().is_empty());
}

#[test]
fn a_select_refusal_other_than_no_route_is_routing_unavailable() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-refused");
    let router = router(&["exa"]);
    router.set_mode(FakeMode::RefuseSelect("consumer_not_owned".into()));
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RoutingUnavailable)
    );
    assert!(transport.requests().is_empty());
}

#[test]
fn no_route_just_after_adding_a_route_is_routing_unavailable() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-grace");
    let router = router(&["exa"]);
    router.set_mode(FakeMode::RefuseSelect("no_route".into()));
    let now = Arc::new(AtomicI64::new(NOW));
    let service = routed_service(&router, &now);
    // Before any route was added, no_route means no provider could serve.
    let no_route = Err(WebSearchRefusal::NoRoute {
        connected: vec!["Exa"],
        providers: vec![
            ProviderSkip {
                provider: "tavily".into(),
                reason: SkipReason::NotGranted,
            },
            ProviderSkip {
                provider: "exa".into(),
                reason: SkipReason::Unavailable,
            },
        ],
    });
    assert_eq!(search(&service, &engine, "direct"), no_route);
    service.note_routes_added();
    now.store(NOW + routing::DECLARATION_GRACE_MS - 1, Ordering::SeqCst);
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RoutingUnavailable)
    );
    now.store(NOW + routing::DECLARATION_GRACE_MS, Ordering::SeqCst);
    assert_eq!(search(&service, &engine, "direct"), no_route);
    assert!(transport.requests().is_empty());
}

#[test]
fn forbidden_reply_reports_unavailable_never_credential() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-forbidden");
    transport.set_response(MockResponse::VendorError {
        code: "http_403".into(),
        message: "forbidden".into(),
    });
    let router = router(&["exa"]);
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    assert!(search(&service, &engine, "direct").is_err());
    assert_eq!(
        router.params("route.report"),
        [
            json!({"decision_id": "dec_000000000000", "outcome": "failed",
            "attempt_outcome": {"status": "unavailable"}})
        ]
    );
}

#[test]
fn an_answer_naming_a_route_plexus_did_not_offer_is_refused() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-unoffered");
    let router = router(&["exa"]);
    router.set_mode(FakeMode::Answer(RouteRef::new("brave", "web-search")));
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    assert_eq!(
        search(&service, &engine, "direct"),
        Err(WebSearchRefusal::RoutingUnavailable)
    );
    assert!(transport.requests().is_empty());
}

/// A computer whose model catalog is older than this program has no row for a
/// provider that is connected here. Nobody was asked, so the reply must not say
/// that a request failed.
#[test]
fn a_connected_provider_that_routing_does_not_know_is_named() {
    let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-no-row");
    let router = router(&["exa"]);
    router.set_mode(FakeMode::RefuseSelect("no_route".into()));
    let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)));
    let refusal = search(&service, &engine, "direct").unwrap_err();
    assert_eq!(refusal.code(), "web_search_unavailable");
    let error = refusal.to_wire()["error"].clone();
    let text = error["message"].as_str().unwrap();
    assert!(
        text.starts_with(
            "AI Model Routing can't choose the connected provider for web search now (Exa). After a \
             failure it leaves a provider out for up to an hour, so a later search may work. If it \
             stays like this, the person can update CortexKit with `ck upgrade`"
        ),
        "{text}"
    );
    assert!(error["detail"]
        .as_array()
        .unwrap()
        .contains(&json!({"provider":"exa","reason":"unavailable"})));
    assert!(transport.requests().is_empty());
}

/// The person's own server costs nothing per search, so it is always offered as
/// free: next to a credit the Tracker reports, and when the Tracker is silent.
#[test]
fn an_own_search_server_is_always_offered_as_free() {
    for (name, credits) in [
        ("credits", Some("2")),
        ("no credits", Some("0")),
        ("silent", None),
    ] {
        let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-own");
        add_connection(&engine, "private-search", "searxng", Some("direct"));
        transport.set_response(MockResponse::Success(json!({"results":[]})));
        let router = router(&["searxng"]);
        let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
            .with_chain_backend(Arc::new(SearxngRestBackend))
            .with_budget_peer(budget::CatalogBudgetPeer::stand_in_for_test(
                false,
                Arc::new(move |_| {
                    let left = credits?;
                    Some(
                        serde_json::to_vec(&json!({"result": {
                            "month":"2026-01", "time_zone":"UTC", "keys":[
                                {"credential":"test:exa", "status":"active", "left":left}
                            ]
                        }}))
                        .unwrap(),
                    )
                }),
            ));
        service.replace_vault_charge_metadata([("test:exa".into(), monthly_credit_metadata())]);
        assert_eq!(
            search(&service, &engine, "direct").unwrap().backend,
            "searxng"
        );
        let select = &router.params("route.select")[0];
        assert_eq!(
            select["eligible_routes"],
            json!([route("exa"), route("searxng")])
        );
        let free = if credits == Some("2") {
            json!([route("exa"), route("searxng")])
        } else {
            json!([route("searxng")])
        };
        assert_eq!(select["allowance_left"], free, "{name}");
    }
}

/// Follow a provider from routing's choice to the Tracker: the spending check,
/// the usage report under the catalog's ids, and the monthly count.
#[test]
fn a_routed_search_is_checked_reported_and_counted_with_and_without_a_price() {
    let hits = json!([{"url":"https://example.org", "title":"Report", "description":"Weather"}]);
    for (name, price, estimate, reply) in [
        (
            "kagi",
            Some(0.012),
            Some(12_000_000),
            json!({"data":{"search":hits}}),
        ),
        ("jina", None, None, json!({"data":hits})),
    ] {
        let (engine, transport) = super::super::super::tests::granted_exa_engine("routed-followed");
        add_connection(&engine, name, name, Some("direct"));
        engine.store().set_web_search_allowance(name, 1).unwrap();
        transport.set_response(MockResponse::Success(reply));
        let router = router(&[name]);
        struct Priced(Arc<FakeRouter>, Option<f64>);
        impl RoutingPeer for Priced {
            fn call(
                &self,
                method: &str,
                params: Value,
                scope: Option<&CallScope>,
                timeout: Duration,
            ) -> Result<Value, routing::RoutingCallError> {
                let mut reply = self.0.call(method, params, scope, timeout)?;
                if let ("route.select", Some(rate)) = (method, self.1) {
                    reply["result"]["price"] =
                        json!({"basis":"metered","rates":{"request.per_request":{"rate":rate}}});
                }
                Ok(reply)
            }
        }
        let verdicts = Arc::new(Mutex::new(Vec::<Value>::new()));
        let captured = verdicts.clone();
        let service = routed_service(&router, &Arc::new(AtomicI64::new(NOW)))
            .with_chain_backend(
                super::super::super::registered_backend(providers::provider_named(name).unwrap())
                    .unwrap(),
            )
            .with_router(Arc::new(Priced(router.clone(), price)))
            .with_budget_peer(budget::CatalogBudgetPeer::stand_in_with_unpriced_for_test(
                false,
                true,
                Arc::new(move |bytes| {
                    captured
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(bytes).unwrap());
                    Some(br#"{"result":{"decision":"allow"}}"#.to_vec())
                }),
            ));
        assert_eq!(search(&service, &engine, "direct").unwrap().backend, name);

        // Take them out: the next search records its own verdict.
        let verdicts = std::mem::take(&mut *verdicts.lock().unwrap());
        assert_eq!(verdicts.len(), 1, "{name}: an unknown price is checked too");
        assert_eq!(verdicts[0]["method"], "budget.verdict");
        assert_eq!(
            verdicts[0]["params"].get("est_cost_nanos"),
            estimate.map(|nanos| json!(nanos)).as_ref(),
            "{name}"
        );
        let reports = engine.store().pending_usage(10).unwrap();
        assert_eq!(reports.len(), 1, "{name}");
        let report: Value = serde_json::from_str(&reports[0].params_json).unwrap();
        assert_eq!(report["provider"], name);
        assert_eq!(report["model"], "search");
        assert_eq!(report["measurements"][0]["quantity_units"], 1);

        // The one search of this month is used up, so the provider isn't offered.
        let args = json!({"query":"second report"});
        let _ = service.search(&engine, "direct", args.as_object().unwrap());
        assert_eq!(
            router.params("route.select")[1]["eligible_routes"],
            json!([route("exa")]),
            "{name}"
        );
        assert_eq!(
            engine
                .store()
                .web_search_allowance_used(name, "direct", NOW)
                .unwrap(),
            1
        );
    }
}
