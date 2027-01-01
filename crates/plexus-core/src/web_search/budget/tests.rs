use serde_json::json;
use sha2::{Digest, Sha256};

use super::CatalogBudgetPeer;
use super::{contract, decision_from_verdict, Decision, WebSearchRefusal};
use std::sync::Arc;

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/cortexkit-role-budget-0.1.7/budget-v1/",
            $name,
            ".json"
        ))
    };
}

fn result_body(vector: &[u8]) -> Vec<u8> {
    let result: serde_json::Value = serde_json::from_slice(vector).unwrap();
    serde_json::to_vec(&json!({"result": result})).unwrap()
}

#[test]
fn allowance_left_decodes_the_recorded_tracker_reply_body() {
    let bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../plexus-module/tests/fixtures/allowance-left-v1/exchanges.json"
    ));
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "1b0a1b1453d7796b07133ca1552886a7b49a7d8a53685fffcc320752631e7240"
    );
    let exchange: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let decode = |body: &serde_json::Value| {
        super::decode_allowance_left_reply(&serde_json::to_vec(body).unwrap())
    };
    assert_eq!(
        decode(&exchange["reply"]).unwrap(),
        ["apikey:tavily:search".into(), "apikey:openai:cash".into()]
            .into_iter()
            .collect()
    );
    assert!(decode(&exchange["reply"]["result"]).is_none());
    assert!(decode(&json!({"result": exchange["reply"]})).is_none());
}

#[test]
fn capable_owner_pending_vectors_retain_the_budget_card_id() {
    for body in [
        vector!("verdict-pending").as_slice(),
        vector!("verdict-pending-before-filing"),
        vector!("verdict-pending-filed"),
    ] {
        let reply = result_body(body);
        let peer = CatalogBudgetPeer::stand_in_for_test(
            true,
            Arc::new(move |request| {
                let request: serde_json::Value = serde_json::from_slice(request).unwrap();
                assert_eq!(request["method"], contract::VERDICT);
                assert_eq!(request["params"]["request_id"], "plexus:ws:attempt");
                assert_eq!(request["params"]["kind"], "search");
                assert_eq!(request["params"]["est_cost_nanos"], 500);
                Some(reply.clone())
            }),
        );
        let Ok(super::Check::Pending(card)) = peer.check_attempt(
            "attempt",
            Some(500),
            None,
            None,
            true,
            crate::usage::ChargeBasis::MeteredApi,
        ) else {
            panic!("a declared card wait must keep the original request");
        };
        let expected: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(card.card_id, expected["card_id"]);
        assert_eq!(json!(card.limit), expected["limit"]);
    }
}

#[test]
fn withdraw_uses_the_published_request_and_accepts_both_terminal_replies() {
    for body in [
        vector!("withdraw-withdrawn").as_slice(),
        vector!("withdraw-unknown"),
    ] {
        let peer = CatalogBudgetPeer::stand_in_for_test(
            true,
            Arc::new(move |bytes| {
                let request: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                let params: serde_json::Value =
                    serde_json::from_slice(vector!("withdraw-request")).unwrap();
                assert_eq!(
                    request,
                    json!({"method": "budget.withdraw", "params": params})
                );
                Some(result_body(body))
            }),
        );
        assert!(peer.withdraw("tracker", "example-search-request"));
    }
}

#[test]
fn pending_refusal_uses_the_published_detail_and_tells_the_caller_how_to_resume() {
    let expected: serde_json::Value =
        serde_json::from_slice(vector!("refusal-spend-approval-pending")).unwrap();
    let detail = serde_json::from_value(expected["detail"].clone()).unwrap();
    let wire = WebSearchRefusal::SpendApprovalPending(Box::new(detail)).to_wire();
    assert_eq!(wire["error"]["code"], expected["code"]);
    assert_eq!(wire["error"]["detail"], expected["detail"]);
    assert_eq!(wire["error"]["retryable"], true);
    assert_eq!(wire["error"]["transmission"], "not_sent");
    assert!(wire["error"]["message"]
        .as_str()
        .unwrap()
        .contains(r#"call web_search with {"resume_id":"example-resume"}"#));
}

macro_rules! reply {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../plexus-module/tests/fixtures/budget-owner-v1.2/",
            $name,
            ".reply.json"
        ))
    };
}

fn verdict(body: &[u8]) -> Option<Decision> {
    decision_from_verdict(
        contract::decode_verdict_reply(body).ok()?,
        false,
        false,
        |field, value| panic!("unexpected limit {field} {value:?}"),
    )
}

#[test]
fn reads_pinned_owner_verdict_replies() {
    for (name, body, hold_id) in [
        ("allow-no-hold", reply!("allow-no-hold").as_slice(), None),
        ("extend", reply!("extend"), Some("example-hold")),
        (
            "retry-no-hold",
            reply!("retry-no-hold"),
            Some("example-hold"),
        ),
        (
            "retry-refuse",
            reply!("retry-refuse"),
            Some("example-fresh-hold"),
        ),
        ("repeat-allow", reply!("repeat-allow"), Some("example-hold")),
        (
            "repeat-extension",
            reply!("repeat-extension"),
            Some("example-hold"),
        ),
    ] {
        assert_eq!(
            verdict(body),
            Some(Decision::Allow(hold_id.map(str::to_owned))),
            "{name}"
        );
    }

    for (name, body, limit_nanos, card_id) in [
        (
            "refuse",
            reply!("refuse").as_slice(),
            10_000_000_000_u64,
            None,
        ),
        (
            "pending",
            reply!("pending"),
            11_000_000_000,
            Some("example-card"),
        ),
        (
            "repeat-pending",
            reply!("repeat-pending"),
            11_000_000_000,
            Some("example-card"),
        ),
    ] {
        let decision = verdict(body);
        let Some(Decision::Refuse(Some(detail))) = decision else {
            panic!("{name}: expected a refusal with limit details, got {decision:?}");
        };
        assert_eq!(detail.card_id.as_deref(), card_id, "{name}");
        assert_eq!(
            json!(detail)["limit"],
            json!({
                "scope": "overall",
                "period": "day",
                "limit_nanos": limit_nanos,
                "spent_nanos": 9_000_000_000_u64,
                "resets_at_ms": 1_767_312_000_000_u64,
            }),
            "{name}",
        );
    }
}

#[test]
fn reads_pinned_owner_release_reply() {
    assert_eq!(
        contract::decode_release_reply(reply!("release")).unwrap(),
        contract::ReleaseReply::new(true)
    );
}

#[test]
fn bare_verdict_is_not_a_valid_reply() {
    assert_eq!(verdict(br#"{"decision":"allow"}"#), None);
}

/// The limit wasn't reached in either case. A person's no to the cost is also
/// no reason to try the search with another service's key.
#[test]
fn a_refusal_says_what_stopped_the_search_and_keeps_the_owners_reason() {
    for (reason, says) in [
        ("totals_unsynced", "other computers couldn't be checked"),
        ("declined", "didn't allow the cost"),
    ] {
        let body = format!(
            r#"{{"result":{{"decision":"refuse","limit":{{
            "scope":"sign_in","id":"apikey:exa","period":"day","limit_nanos":1000,"spent_nanos":50,
            "resets_at_ms":1767312000000,"reason":"{reason}"}}}}}}"#
        );
        let Some(Decision::Refuse(detail)) = verdict(body.as_bytes()) else {
            panic!("expected a refusal");
        };
        let refusal = WebSearchRefusal::SpendLimitReached { detail };
        assert!(!super::is_limit_of_the_key(&refusal, Some("apikey:exa")));
        let wire = refusal.to_wire();
        assert_eq!(wire["error"]["code"], "spend_limit_reached");
        assert_eq!(wire["error"]["detail"]["limit"]["reason"], reason);
        let message = wire["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(says) && !message.contains("reached"),
            "{message}"
        );
    }
}

fn cached_peer(cache: super::route::RouteCache) -> CatalogBudgetPeer {
    CatalogBudgetPeer {
        endpoint: super::Endpoint::Cached {
            cache: std::sync::Mutex::new(cache),
            calls: Default::default(),
        },
        outage: Default::default(),
        waiting_outage: Default::default(),
        memory: Arc::default(),
        credits: super::Credits::new(super::credits::FRESH_FOR),
        unknown_limits: Default::default(),
        stopped: Default::default(),
    }
}

fn with_cache(peer: &CatalogBudgetPeer, change: impl FnOnce(&mut super::route::RouteCache)) {
    let super::Endpoint::Cached { cache, .. } = &peer.endpoint else {
        unreachable!("built by cached_peer");
    };
    change(&mut cache.lock().unwrap());
}

fn route_calls(peer: &CatalogBudgetPeer) -> usize {
    let super::Endpoint::Cached { calls, .. } = &peer.endpoint else {
        unreachable!("built by cached_peer");
    };
    calls.load(std::sync::atomic::Ordering::Relaxed)
}

fn allowed_without_hold(peer: &CatalogBudgetPeer) -> bool {
    matches!(
        peer.check_attempt(
            "attempt",
            Some(1),
            None,
            None,
            false,
            crate::usage::ChargeBasis::MeteredApi
        ),
        Ok(super::Check::Allow(None))
    )
}

#[test]
fn unpriced_requests_and_replies_match_the_recorded_tracker_exchange() {
    fn sample(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap()
    }
    let allow = sample(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/allow-with-hold.json"
    ));
    let repeat = sample(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/allow-repeat.json"
    ));
    let refuse = sample(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/refuse-at-limit.json"
    ));
    let pending = sample(include_bytes!(
        "../../../tests/fixtures/budget-unpriced-v1/pending-at-limit.json"
    ));

    let request = super::SearchVerdictRequest::new(
        "example-lookup".into(),
        contract::Kind::Embedding,
        None,
        Some(&super::Attribution {
            agent_id: None,
            project_id: Some("pj-example".into()),
        }),
        None,
    );
    for (exchange, expected_decision) in [
        (allow, "allow"),
        (repeat, "allow"),
        (refuse, "refuse"),
        (pending, "pending"),
    ] {
        let expected_request = exchange["request"].clone();
        let reply = serde_json::to_vec(&exchange["reply"]).unwrap();
        let peer = CatalogBudgetPeer::stand_in_with_unpriced_for_test(
            true,
            true,
            Arc::new(move |bytes| {
                assert_eq!(sample(bytes), expected_request);
                Some(reply.clone())
            }),
        );
        let (_, decision) = peer.call_verdict(&request, None, true).unwrap();
        match (decision, expected_decision) {
            (Decision::Allow(Some(hold_id)), "allow") => assert_eq!(hold_id, "example-hold"),
            (Decision::Refuse(Some(detail)), "refuse") => {
                assert_eq!(json!(detail)["limit"], exchange["reply"]["result"]["limit"]);
            }
            (Decision::Pending { limit, card_id }, "pending") => {
                assert_eq!(json!(limit), exchange["reply"]["result"]["limit"]);
                assert_eq!(card_id, "example-card");
            }
            (decision, _) => panic!("expected {expected_decision}, got {decision:?}"),
        }
    }
}

#[test]
fn catalog_change_without_tracker_keeps_checking_but_does_not_warn() {
    use super::route::{RouteCache, VerdictFailure};
    const OUTAGE: &str = "Spending Tracker unavailable";

    // The last catalog read found no Tracker, so no route owner either.
    let mut cache = RouteCache::new();
    cache.catalog_read(false);
    cache.publish(Err(VerdictFailure::OwnerAbsent));
    let peer = cached_peer(cache);
    peer.memory.catalog_read(contract::CatalogAnswer::Legacy);
    assert!(peer.tracker_absent());
    assert!(allowed_without_hold(&peer));
    assert_eq!(route_calls(&peer), 0, "a known absent Tracker is not asked");

    // A new generation arrives and its catalog read has not finished.
    with_cache(&peer, RouteCache::catalog_changed);
    assert!(
        !peer.tracker_absent(),
        "an unread generation must still meter and check the search"
    );
    let mut allowed = false;
    let log = crate::test_log_capture::capture_logs(|| allowed = allowed_without_hold(&peer));
    assert!(allowed, "the search proceeds without a verdict");
    assert_eq!(
        route_calls(&peer),
        1,
        "the spend check still asks the route"
    );
    assert!(!log.contains(OUTAGE), "{log}");
    assert!(!log.contains("WARN"), "{log}");

    // Once a read finds the Tracker installed, a missing owner is an outage.
    with_cache(&peer, |cache| cache.catalog_read(true));
    let log = crate::test_log_capture::capture_logs(|| allowed = allowed_without_hold(&peer));
    assert!(allowed);
    assert_eq!(route_calls(&peer), 2);
    assert!(
        log.lines().any(|line| line.contains("WARN")
            && line.contains(OUTAGE)
            && line.contains("owner absent from the daemon catalog")),
        "{log}"
    );

    // A disconnect forgets the last read, since nothing is known.
    with_cache(&peer, |cache| {
        cache.catalog_read(false);
        cache.disconnected();
        assert!(!cache.tracker_absent());
        assert!(!cache.tracker_last_read_absent());
    });
}

#[test]
fn limits_word_is_learned_only_from_a_capable_owner_or_wait() {
    let allow =
        |word| serde_json::to_vec(&json!({"result":{"decision":"allow","limits":word}})).unwrap();
    for (capable, reply, expected) in [
        (true, allow("none"), Some(contract::Limits::None)),
        (true, allow("set"), Some(contract::Limits::Set)),
        (true, allow("future"), Some(contract::Limits::Set)),
        (
            true,
            br#"{"result":{"decision":"allow"}}"#.to_vec(),
            Some(contract::Limits::Set),
        ),
        (
            true,
            result_body(vector!("verdict-refuse-totals-unsynced")),
            Some(contract::Limits::Set),
        ),
        (
            true,
            result_body(vector!("verdict-pending-before-filing")),
            Some(contract::Limits::Set),
        ),
        (
            true,
            result_body(vector!("verdict-ask-default-media")),
            Some(contract::Limits::Set),
        ),
        (
            true,
            result_body(vector!("verdict-declined-media")),
            Some(contract::Limits::Set),
        ),
        (false, allow("none"), None),
        (
            false,
            result_body(vector!("verdict-refuse-totals-unsynced")),
            None,
        ),
        (
            false,
            br#"{"result":{"decision":"wait"}}"#.to_vec(),
            Some(contract::Limits::Set),
        ),
    ] {
        let context = String::from_utf8(reply.clone()).unwrap();
        let peer = CatalogBudgetPeer::stand_in_with_limits_for_test(
            true,
            false,
            capable,
            Arc::new(move |_| Some(reply.clone())),
        );
        let _ = allowed_without_hold(&peer);
        assert_eq!(peer.memory.word(), expected, "capable={capable}: {context}");
    }
}

#[test]
fn catalog_answers_govern_outages_even_before_the_next_catalog_read() {
    use contract::{CatalogAnswer as Answer, Limits, OwnerCatalog};
    for (answer, last, with_none, with_set) in [
        (Some(Answer::LimitsKnown), None, true, false),
        (Some(Answer::CompleteWithoutProvider), None, true, true),
        (Some(Answer::Legacy), None, true, true),
        (None, Some(Answer::LimitsKnown), true, false),
        (None, Some(Answer::CompleteWithoutProvider), true, true),
        (None, Some(Answer::Legacy), true, true),
        (None, None, false, false),
    ] {
        for (word, allowed) in [(Limits::None, with_none), (Limits::Set, with_set)] {
            let peer = cached_peer(super::route::RouteCache::new());
            let asked = peer.memory.asked();
            peer.memory.answered(
                asked,
                Some((&contract::Verdict::allow(), Some(word.clone()))),
            );
            if let Some(last) = last {
                with_cache(&peer, |cache| {
                    cache.spend_catalog_read(OwnerCatalog::Definite(last), &peer.memory)
                });
                with_cache(&peer, super::route::RouteCache::catalog_changed);
            }
            if let Some(answer) = answer {
                with_cache(&peer, |cache| {
                    cache.spend_catalog_read(OwnerCatalog::Definite(answer), &peer.memory)
                });
            }
            let checked = peer.check_attempt(
                "attempt",
                Some(1),
                None,
                None,
                false,
                crate::usage::ChargeBasis::MeteredApi,
            );
            let matches_expected = if allowed {
                matches!(checked, Ok(super::Check::Allow(None)))
            } else {
                matches!(
                    checked,
                    Ok(super::Check::Wait(super::WaitReason::NoVerdict))
                )
            };
            assert!(matches_expected, "{answer:?}, {last:?}, {word:?}");
        }
    }
}

#[test]
fn unsettled_wait_does_not_use_none_or_a_catalog_without_an_owner() {
    let peer = cached_peer(super::route::RouteCache::new());
    let question = super::SearchVerdictRequest::new(
        "plexus:ws:attempt".into(),
        contract::Kind::Search,
        Some(1),
        None,
        None,
    );
    with_cache(&peer, |cache| {
        cache.spend_catalog_read(
            contract::OwnerCatalog::Definite(contract::CatalogAnswer::LimitsKnown),
            &peer.memory,
        );
    });
    let asked = peer.memory.asked();
    peer.memory.answered(
        asked,
        Some((&contract::Verdict::allow(), Some(contract::Limits::None))),
    );
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::First),
        Ok(super::Check::Allow(None))
    ));
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::AfterWait),
        Ok(super::Check::Wait(super::WaitReason::NoVerdict))
    ));
    with_cache(&peer, |cache| {
        cache.catalog_read(false);
        cache.spend_catalog_read(
            contract::OwnerCatalog::Definite(contract::CatalogAnswer::CompleteWithoutProvider),
            &peer.memory,
        );
    });
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::AfterWait),
        Ok(super::Check::Wait(super::WaitReason::NoVerdict))
    ));
}

#[test]
fn an_unpriced_search_right_after_the_start_waits_for_the_first_catalog_read() {
    let peer = cached_peer(super::route::RouteCache::new());
    peer.memory
        .catalog_read(contract::CatalogAnswer::LimitsKnown);
    let question = super::SearchVerdictRequest::new(
        "plexus:ws:attempt".into(),
        contract::Kind::Search,
        None,
        None,
        None,
    );
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::First),
        Ok(super::Check::Wait(super::WaitReason::NoVerdict))
    ));
}

#[test]
fn an_unpriced_retry_uses_the_outage_rule_even_if_the_route_loses_unpriced_support() {
    let peer = cached_peer(super::route::RouteCache::new());
    with_cache(&peer, |cache| {
        cache.spend_catalog_read(
            contract::OwnerCatalog::Definite(contract::CatalogAnswer::LimitsKnown),
            &peer.memory,
        );
        cache.unpriced_read(false);
    });
    let question = super::SearchVerdictRequest::new(
        "plexus:ws:attempt".into(),
        contract::Kind::Search,
        None,
        None,
        None,
    );
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::First),
        Ok(super::Check::Allow(None))
    ));
    assert!(matches!(
        peer.check(&question, false, super::CheckPhase::AfterSilence),
        Ok(super::Check::Wait(super::WaitReason::NoVerdict))
    ));
}

#[test]
fn a_late_none_does_not_clear_set_and_the_word_survives_a_restart() {
    use contract::{CatalogAnswer, Limits, Verdict};
    let scratch = crate::test_scratch::Scratch::database("search-spend-memory");
    let open = || {
        Arc::new(
            crate::test_scratch::open_store(&crate::storage::plexus_store_descriptor(
                scratch.to_str().unwrap(),
            ))
            .unwrap(),
        )
    };
    let saved_position = {
        let store = open();
        let memory = super::SpendMemory::load(store.clone());
        memory.catalog_read(CatalogAnswer::LimitsKnown);
        let older = memory.asked();
        let newer = memory.asked();
        memory.answered(newer, Some((&Verdict::allow(), Some(Limits::Set))));
        let saved = store.web_search_spend_memory().unwrap().unwrap();
        memory.answered(older, Some((&Verdict::allow(), Some(Limits::None))));
        assert_eq!(memory.word(), Some(Limits::Set));
        let asked_again = memory.asked();
        memory.answered(asked_again, Some((&Verdict::allow(), Some(Limits::Set))));
        memory.catalog_read(CatalogAnswer::LimitsKnown);
        assert_eq!(
            store.web_search_spend_memory().unwrap().unwrap(),
            saved,
            "unchanged word and catalog don't store a new position"
        );
        newer + 1
    };
    let mut peer = cached_peer(super::route::RouteCache::new());
    peer.memory = Arc::new(super::SpendMemory::load(open()));
    assert_eq!(peer.memory.last_catalog(), Some(CatalogAnswer::LimitsKnown));
    assert_eq!(peer.memory.word(), Some(Limits::Set));
    assert!(!allowed_without_hold(&peer));
    let asked = peer.memory.asked();
    assert!(asked > saved_position);
    peer.memory
        .answered(asked, Some((&Verdict::allow(), Some(Limits::None))));
    assert!(allowed_without_hold(&peer));
}

/// The Tracker answers with `answers`, one after the other. `None` is silence.
fn peer_answering(answers: Vec<Option<serde_json::Value>>) -> CatalogBudgetPeer {
    let answers = std::sync::Mutex::new(answers.into_iter());
    CatalogBudgetPeer::stand_in_for_test(
        true,
        Arc::new(move |_| {
            let answer = answers.lock().unwrap().next().expect("one more question");
            answer.map(|result| serde_json::to_vec(&json!({"result": result})).unwrap())
        }),
    )
}

/// Silence lets a search go on, because nobody shall miss a search while the
/// Spending Tracker is away. After a "no" or a "wait" it would undo that answer,
/// so it doesn't count as a yes until the limit starts anew.
#[test]
fn silence_after_a_limit_or_a_card_is_no_yes() {
    let now = crate::storage::now_ms();
    let no = |resets_at_ms: i64| {
        json!({"decision": "refuse", "limit": {"scope": "overall", "period": "day",
            "limit_nanos": 1000, "spent_nanos": 1000, "resets_at_ms": resets_at_ms}})
    };
    let mut wait = no(now + 3_600_000);
    wait["decision"] = json!("pending");
    wait["card_id"] = json!("example-card");
    let ask = |peer: &CatalogBudgetPeer, key: &str| {
        let answer = peer.check_attempt(
            "attempt",
            Some(1),
            None,
            Some(key.into()),
            true,
            crate::usage::ChargeBasis::MeteredApi,
        );
        match answer {
            Ok(super::Check::Wait(_)) => panic!("a legacy Tracker doesn't start an outage wait"),
            Ok(super::Check::Allow(_)) => "goes on".to_owned(),
            Ok(super::Check::Pending(_)) => "waits".to_owned(),
            Err(refusal) => refusal.code().to_owned(),
        }
    };

    let peer = peer_answering(vec![None]);
    assert_eq!(ask(&peer, "exa"), "goes on", "nobody has said no");

    for stop in [no(now + 3_600_000), wait] {
        let allow = json!({"decision": "allow"});
        let peer = peer_answering(vec![Some(stop.clone()), None, None, Some(allow), None]);
        assert_ne!(ask(&peer, "exa"), "goes on", "{stop}");
        assert_eq!(ask(&peer, "exa"), "spend_check_unavailable", "{stop}");
        assert_eq!(ask(&peer, "brave"), "goes on", "another key, {stop}");
        assert_eq!(ask(&peer, "exa"), "goes on", "allowed again, {stop}");
        assert_eq!(ask(&peer, "exa"), "goes on", "{stop}");
    }

    let peer = peer_answering(vec![Some(no(now - 1)), None]);
    assert_eq!(ask(&peer, "exa"), "spend_limit_reached");
    assert_eq!(ask(&peer, "exa"), "goes on", "the limit has started anew");
}
