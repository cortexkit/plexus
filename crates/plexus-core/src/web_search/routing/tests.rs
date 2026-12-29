use super::*;

#[test]
fn result_rate_presence_distinguishes_unpriced_from_explicit_zero() {
    for (result_rate, priced, estimate) in [
        (None, false, 10_000_000),
        (Some(json!(0)), true, 10_000_000),
        (Some(json!(0.001)), true, 15_000_000),
        (Some(json!(-1)), false, 10_000_000),
    ] {
        let mut rates = json!({"request.per_request":{"rate":0.01}});
        if let Some(rate) = result_rate {
            rates["output.per_result"] = json!({"rate":rate});
        }
        let reply = json!({"result":{
            "decision_id":"dec_1", "engine":{"provider":"exa", "model":"search"},
            "price":{"basis":"metered", "rates":rates}
        }});
        let SelectOutcome::Selected(selection) = read_select_reply(Ok(reply)) else {
            panic!("expected a selection");
        };
        assert_eq!(selection.prices_results(), priced);
        assert_eq!(selection.estimate_nanos(5), Ok(Some(estimate)));
    }
}

#[test]
fn budget_estimate_uses_routings_metered_price() {
    let estimate = |price: Option<Value>, max_results| {
        let mut answer =
            json!({"decision_id":"dec_1", "engine":{"provider":"exa", "model":"search"}});
        if let Some(price) = price {
            answer["price"] = price;
        }
        let SelectOutcome::Selected(selection) = read_select_reply(Ok(json!({"result":answer})))
        else {
            panic!("expected a selection");
        };
        selection.estimate_nanos(max_results)
    };
    let metered = json!({"basis":"metered", "rates":{
        "request.per_request":{"rate":0.01},
        "output.per_result":{"rate":0.001}
    }});
    assert_eq!(estimate(Some(metered), 5), Ok(Some(15_000_000)));
    assert_eq!(estimate(None, 5), Ok(None));
    assert_eq!(
        estimate(Some(json!({"basis":"subscription_equivalent"})), 5),
        Ok(None)
    );
    assert_eq!(
        estimate(
            Some(json!({"basis":"metered", "rates":{
                "request.per_request":{"rate":0.0000000001}
            }})),
            5
        ),
        Ok(Some(1))
    );
}

#[test]
fn only_an_absent_price_member_can_trigger_an_unpriced_budget_verdict() {
    let mut answer = json!({
        "decision_id":"dec_1", "engine":{"provider":"exa", "model":"search"}
    });
    for (price, omitted) in [
        (None, true),
        (Some(Value::Null), false),
        (Some(json!({"basis":"subscription_equivalent"})), false),
    ] {
        if let Some(price) = price {
            answer["price"] = price;
        }
        let SelectOutcome::Selected(selection) = read_select_reply(Ok(json!({"result":answer})))
        else {
            panic!("expected a selection");
        };
        assert_eq!(selection.omits_price(), omitted);
        assert_eq!(selection.estimate_nanos(5), Ok(None));
    }
}

#[test]
fn declarations_are_the_shape_routing_reads() {
    let declarations = role_declarations(&[
        RouteRef::new("tavily", "search"),
        RouteRef::new("exa", "search"),
        RouteRef::new("exa", "search"),
    ]);
    assert_eq!(
        serde_json::to_value(&declarations).unwrap(),
        json!({
            "routing/v1": {"consumers": [
                {"name": "plexus.web_search", "kind": "search", "selectors": ["plexus"]}
            ]},
            "search-provider/v1": {"routes": [
                {"provider": "exa", "model": "search"},
                {"provider": "tavily", "model": "search"}
            ]}
        })
    );
    assert_eq!(
        serde_json::to_value(role_declarations(&[])).unwrap()["search-provider/v1"],
        json!({"routes": []})
    );
}

#[test]
fn describe_must_serve_search_selection() {
    let serving = fake::FakeRouter::serving_search_describe();
    assert_eq!(
        read_describe_reply(Ok(json!({"result": serving.clone()}))),
        Ok(DescribeFacts {
            attempt_outcomes: true,
            report_outcomes: false,
            route_fact_stream: false,
        })
    );
    let mut legacy_reports = serving.clone();
    legacy_reports["capabilities"] = json!([
        "select_kind",
        "select_media",
        "select_search",
        "select_eligible_routes"
    ]);
    assert_eq!(
        read_describe_reply(Ok(json!({"result": legacy_reports}))),
        Ok(DescribeFacts {
            attempt_outcomes: false,
            report_outcomes: false,
            route_fact_stream: false,
        })
    );
    for (member, value) in [
        ("kinds", json!(["image"])),
        (
            "capabilities",
            json!(["select_kind", "select_media", "select_eligible_routes"]),
        ),
        (
            "capabilities",
            json!(["select_kind", "select_media", "select_search"]),
        ),
        ("version", json!(2)),
        ("role", json!("tools")),
    ] {
        let mut describe = serving.clone();
        describe[member] = value;
        assert!(
            read_describe_reply(Ok(json!({"result": describe}))).is_err(),
            "{member}"
        );
    }
    assert!(
        read_describe_reply(Ok(serving)).is_err(),
        "a bare answer is not a reply"
    );
}

#[test]
fn describe_reads_route_fact_stream_only_from_capabilities() {
    let mut answer = fake::FakeRouter::serving_search_describe();
    assert!(!routing_advertises_route_fact_stream(
        read_describe_reply(Ok(json!({"result":answer}))).unwrap()
    ));
    answer["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("route_fact_stream"));
    assert!(routing_advertises_route_fact_stream(
        read_describe_reply(Ok(json!({"result":answer}))).unwrap()
    ));
}

#[test]
fn outcome_report_message_ids_include_the_delivery_key() {
    assert_eq!(
        route_report_message_id(&report_params(
            "dec",
            AttemptStatus::Served,
            facts(true, true)
        )),
        Some("dec:outcome".into())
    );
    assert_eq!(
        route_report_message_id(&report_params(
            "dec",
            AttemptStatus::Served,
            facts(false, false)
        )),
        Some("dec:outcome".into())
    );
    assert_eq!(
        route_report_message_id(&json!({"decision_id":"dec", "usage":{}})),
        None
    );
    assert_eq!(
        route_report_message_id(&json!({"outcome":"completed"})),
        None
    );
}

#[test]
fn reports_pair_each_status_with_its_legacy_outcome() {
    let report = |status| report_params("dec", status, facts(true, true));
    for (status, name, outcome) in [
        (AttemptStatus::Served, "served", "completed"),
        (AttemptStatus::ServedEmpty, "served_empty", "completed"),
        (AttemptStatus::Unavailable, "unavailable", "failed"),
        (AttemptStatus::Rejected, "rejected", "cancelled"),
        (
            AttemptStatus::Throttled {
                retry_after_ms: None,
            },
            "throttled",
            "failed",
        ),
    ] {
        assert_eq!(
            report(status),
            json!({"decision_id": "dec", "outcome": outcome, "attempt_outcome": {"status": name}})
        );
    }
    assert_eq!(
        report(AttemptStatus::Throttled {
            retry_after_ms: Some(0)
        }),
        json!({"decision_id": "dec", "outcome": "failed",
            "attempt_outcome": {"status": "throttled", "retry_after_ms": 0}})
    );
    assert_eq!(
        report_params("dec", AttemptStatus::Rejected, facts(false, false)),
        json!({"decision_id": "dec", "outcome": "cancelled"})
    );
}

/// The two forms of `select_search.key_reports`, which never pause the provider's route.
#[test]
fn a_report_about_the_key_never_counts_against_the_route() {
    for (status, written_down) in [
        (
            AttemptStatus::KeyRefused,
            json!({"decision_id": "dec", "outcome": "refused", "refusal_class": "credential_refused"}),
        ),
        (
            AttemptStatus::KeyUsedUp,
            json!({"decision_id": "dec", "outcome": "failed", "runner_code": "quota_exhausted"}),
        ),
    ] {
        assert_eq!(
            report_params("dec", status, facts(true, true)),
            written_down
        );
        assert_eq!(
            report_params("dec", status, facts(true, false)),
            report_params("dec", AttemptStatus::Rejected, facts(true, false))
        );
    }
}

fn facts(attempt_outcomes: bool, report_outcomes: bool) -> DescribeFacts {
    DescribeFacts {
        attempt_outcomes,
        report_outcomes,
        route_fact_stream: false,
    }
}

#[test]
fn the_catalog_must_list_exactly_one_verified_routing_provider() {
    let entry = |module: &str, verified: bool, provides: &[&str]| {
        json!({"module_id": module, "roles": [], "control_ops": [], "nonce_verified": verified,
            "capabilities": {"provides": provides}})
    };
    let routing = entry("striatum", true, &["routing/v1"]);
    assert_eq!(
        routing_provider(&json!([
            entry("plexus", true, &["tool-provider/v1"]),
            routing
        ])),
        Ok("striatum".into())
    );
    assert_eq!(
        routing_provider(&json!([entry("striatum", false, &["routing/v1"])])),
        Err(DiscoveryFailure::None)
    );
    assert_eq!(routing_provider(&json!([])), Err(DiscoveryFailure::None));
    assert_eq!(
        routing_provider(&json!([routing, entry("other", true, &["routing/v1"])])),
        Err(DiscoveryFailure::Ambiguous)
    );
}

#[test]
fn terminal_and_unknown_routing_entries_count_as_absent() {
    let entry = |module: &str, state: Option<&str>| {
        let mut entry = json!({"module_id": module, "roles": [], "control_ops": [], "nonce_verified": true,
            "capabilities": {"provides": ["routing/v1"]}});
        if let Some(state) = state {
            entry["state"] = json!(state);
        }
        entry
    };
    assert_eq!(
        routing_provider(&json!([
            entry("striatum", Some("running")),
            entry("other", Some("stopped")),
        ])),
        Ok("striatum".into())
    );
    assert_eq!(
        routing_provider(&json!([entry("striatum", Some("stopped"))])),
        Err(DiscoveryFailure::None)
    );
    assert_eq!(
        routing_provider(&json!([entry("striatum", None)])),
        Ok("striatum".into())
    );
    assert_eq!(
        routing_provider(&json!([entry("striatum", Some("hibernating"))])),
        Err(DiscoveryFailure::None)
    );
    for state in ["failed", "disabled"] {
        assert_eq!(
            routing_provider(&json!([entry("striatum", Some(state))])),
            Err(DiscoveryFailure::None),
            "{state}"
        );
    }
}

#[test]
fn select_replies_name_a_route_or_say_why_not() {
    assert!(matches!(
        read_select_reply(Ok(json!({"result": {"decision_id": "d"}}))),
        SelectOutcome::Unavailable(_)
    ));
    assert!(matches!(
        read_select_reply(Ok(json!({
            "result": {"decision_id": "d", "engine": {"provider": "exa", "model": "search"}},
            "extra": 1
        }))),
        SelectOutcome::Unavailable(_)
    ));
    assert!(matches!(
        read_select_reply(Err(RoutingCallError::Unreachable("down".into()))),
        SelectOutcome::Unavailable(_)
    ));
}

#[test]
fn a_discovery_names_what_the_catalog_held() {
    let entry = |module: &str| {
        json!({"module_id": module, "roles": [], "control_ops": [], "nonce_verified": true,
            "capabilities": {"provides": ["routing/v1"]}})
    };
    let found = Discovery::of(Some(&json!([entry("striatum")])), 7);
    assert_eq!(
        found,
        Discovery {
            outcome: DiscoveryOutcome::Found,
            provider: Some("striatum".into()),
            at_ms: 7
        }
    );
    for (catalog, outcome) in [
        (Some(json!([])), DiscoveryOutcome::None),
        (
            Some(json!([entry("striatum"), entry("other")])),
            DiscoveryOutcome::Several,
        ),
        (None, DiscoveryOutcome::Unreachable),
    ] {
        let discovery = Discovery::of(catalog.as_ref(), 9);
        assert_eq!((discovery.outcome, discovery.provider), (outcome, None));
    }
    assert_eq!(
        [
            DiscoveryOutcome::Found,
            DiscoveryOutcome::None,
            DiscoveryOutcome::Several,
            DiscoveryOutcome::Unreachable
        ]
        .map(DiscoveryOutcome::name),
        ["found", "none", "several", "unreachable"]
    );
}
