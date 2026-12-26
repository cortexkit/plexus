use super::*;

const BASE: i64 = 1_798_000_000_000;

fn shape(paged: bool) -> Value {
    let mut shape = json!({
        "item_kind": "pull_request",
        "cursor_kind": "sorted_head",
        "timestamp_field": "updated_at",
        "tiebreaker_id_field": "number",
        "request_page_size_field": "perPage",
        "request_constants": {"perPage": if paged { 10 } else { 100 }, "sort": "updated", "direction": "desc"}
    });
    if paged {
        shape["sorted_head_pagination"] = json!({"request_page_field": "page", "depth": 100});
    }
    shape
}

fn seed() -> Value {
    json!({"watermark_ms": BASE, "watermark_id": "0"})
}

fn row(number: i64, seconds: i64) -> Value {
    json!({"number": number, "updated_at": iso8601::format_millis(BASE + seconds * 1_000), "title": "original"})
}

fn rows(low: i64, high: i64) -> Vec<Value> {
    (low..=high)
        .rev()
        .map(|number| row(number, number))
        .collect()
}

fn page(items: Vec<Value>) -> MockResponse {
    MockResponse::Success(Value::Array(items))
}

fn subscribe(store: &PlexusStore, cursor_state: &Value) -> TriggerSubscription {
    store
        .subscribe_with_cursor_state(
            "direct",
            "connection",
            "read_action",
            30,
            cursor_state,
            &json!({}),
        )
        .unwrap()
        .unwrap()
}

struct Fixture {
    store: Arc<PlexusStore>,
    poller: Poller<StubCredentialSource, MockTransport>,
    transport: MockTransport,
    id: String,
}

impl Fixture {
    fn new(shape: Value, cursor_state: Value) -> Self {
        let (store, engine, transport) = poll_engine_with_shape(json!([]), shape);
        let id = subscribe(&store, &cursor_state).subscription_id;
        Self {
            store,
            poller: Poller::new(engine),
            transport,
            id,
        }
    }

    fn poll(&self, responses: Vec<MockResponse>) -> PollCycle {
        self.transport
            .set_response_sequence_for_method("read_action", "", responses);
        self.poller.poll_once("direct", &self.id)
    }

    fn calls(&self) -> Vec<(u64, Option<u64>)> {
        self.transport
            .requests()
            .iter()
            .map(|request| {
                assert_eq!(request.args["sort"], "updated");
                assert_eq!(request.args["direction"], "desc");
                (
                    request.args["perPage"].as_u64().unwrap(),
                    request.args["page"].as_u64(),
                )
            })
            .collect()
    }

    fn events(&self) -> Vec<crate::storage::TriggerEvent> {
        self.store
            .list_events("direct", None, Some(&self.id))
            .unwrap()
    }

    fn cursor(&self) -> Value {
        self.store
            .subscription("direct", &self.id)
            .unwrap()
            .unwrap()
            .cursor_state
    }

    fn assert_inserted(&self, responses: Vec<MockResponse>, count: usize) {
        assert!(
            matches!(self.poll(responses), PollCycle::Completed { inserted, .. } if inserted == count)
        );
    }
}

#[test]
fn quiet_poll_requests_one_small_page() {
    let watch = Fixture::new(shape(true), seed());
    watch.assert_inserted(vec![page(vec![row(1, -120)])], 0);
    assert_eq!(watch.calls(), [(10, Some(1))]);
    assert!(watch.events().is_empty());
    assert_eq!(watch.cursor(), seed());
}

#[test]
fn full_page_reaching_before_watermark_stops() {
    let watch = Fixture::new(shape(true), seed());
    let mut items = rows(1, 9);
    items.push(row(10, -120));
    watch.assert_inserted(vec![page(items)], 9);
    assert_eq!(watch.calls(), [(10, Some(1))]);
    assert!(watch.events().iter().all(|event| event.kind == "event"));
}

#[test]
fn a_row_that_became_visible_late_is_found_behind_a_busy_first_page() {
    let watch = Fixture::new(shape(true), seed());
    let mut first = rows(1, 9);
    first.push(row(10, -1));
    let late = vec![row(11, -2), row(12, -120)];
    watch.assert_inserted(vec![page(first.clone()), page(late.clone())], 11);
    assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(2))]);
    let events = watch.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.payload == row(11, -2))
            .count(),
        1
    );
    // The first page reached below the watermark, so no news can be missing.
    assert!(events.iter().all(|event| event.kind == "event"));

    watch.assert_inserted(vec![page(first), page(late)], 0);
}

#[test]
fn a_scan_that_ends_among_late_rows_keeps_its_depth_and_reports_no_gap() {
    let watch = Fixture::new(shape(true), seed());
    let late = |page: i64| (0..10).map(|n| row(page * 10 + n, -1)).collect::<Vec<_>>();
    watch.assert_inserted((0..11).map(|number| page(late(number))).collect(), 100);
    assert_eq!(watch.calls().len(), 10);
    assert!(watch.events().iter().all(|event| event.kind == "event"));
}

#[test]
fn twenty_five_updates_take_three_small_pages() {
    let watch = Fixture::new(shape(true), seed());
    watch.assert_inserted(
        vec![page(rows(16, 25)), page(rows(6, 15)), page(rows(1, 5))],
        25,
    );
    assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(2)), (10, Some(3))]);
    let ids: BTreeSet<_> = watch
        .events()
        .iter()
        .map(|event| event.payload["number"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, (1..=25).collect());
    assert_eq!(
        watch.cursor(),
        json!({"watermark_ms": BASE + 25_000, "watermark_id": "25"})
    );
}

#[test]
fn more_than_one_hundred_updates_record_the_original_gap() {
    let watch = Fixture::new(shape(true), seed());
    let pages = (0..10)
        .map(|offset| page(rows(96 - offset * 10, 105 - offset * 10)))
        .collect();
    watch.assert_inserted(pages, 100);
    assert_eq!(
        watch.calls(),
        (1..=10)
            .map(|number| (10, Some(number)))
            .collect::<Vec<_>>()
    );
    let events = watch.events();
    assert_eq!(events.len(), 101);
    let gap = events.iter().find(|event| event.kind == "gap").unwrap();
    assert_eq!(gap.gap_reason.as_deref(), Some(SATURATED_REASON));
    assert_eq!(gap.gap_from_ms, Some(BASE));
    assert_eq!(gap.gap_to_ms, Some(BASE + 6_000));
}

#[test]
fn item_moving_to_page_one_is_seen_on_the_next_poll() {
    // At whole-second precision the new update can tie the page-one watermark.
    // A lower-numbered PR at that timestamp must still be considered for replay.
    for update in [30, 31] {
        let watch = Fixture::new(shape(true), seed());
        let mut shifted = vec![row(21, 21)];
        shifted.extend(rows(16, 19));
        watch.assert_inserted(vec![page(rows(21, 30)), page(shifted)], 14);
        assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(2))]);
        assert_eq!(
            watch.cursor(),
            json!({"watermark_ms": BASE + 30_000, "watermark_id": "30"})
        );
        assert!(!watch
            .events()
            .iter()
            .any(|event| event.payload["number"] == 20));

        let mut head = vec![row(20, update)];
        head.extend(rows(22, 30));
        // Every row of this page is recent enough to have become visible late,
        // so one more page is read.
        let mut rest = vec![row(21, 21)];
        rest.extend(rows(16, 19));
        watch.assert_inserted(vec![page(head), page(rest)], 1);
        assert_eq!(watch.calls()[2..], [(10, Some(1)), (10, Some(2))]);
        assert!(watch
            .events()
            .iter()
            .any(|event| event.payload == row(20, update)));
    }
}

#[test]
fn item_pushed_to_the_second_page_keeps_its_first_payload() {
    let watch = Fixture::new(shape(true), seed());
    let first = rows(11, 20);
    let mut displaced = row(11, 11);
    // A changed payload for the same ID would not be dropped by payload hashing.
    displaced["title"] = json!("different payload in the same scan");
    watch.assert_inserted(vec![page(first), page(vec![displaced, row(10, 10)])], 11);
    assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(2))]);
    let events = watch.events();
    let payloads: Vec<_> = events
        .iter()
        .filter(|event| event.payload["number"] == 11)
        .map(|event| &event.payload)
        .collect();
    assert_eq!(payloads, [&row(11, 11)]);
}

#[test]
fn a_newer_item_on_a_later_page_does_not_move_the_head_watermark() {
    let watch = Fixture::new(shape(true), seed());
    // At least ten newer updates landed after page 1. One is visible on page
    // 2, but the scan cannot claim coverage of the newer head it did not read.
    let mut later = vec![row(100, 40)];
    later.extend(rows(12, 20));
    watch.assert_inserted(
        vec![
            page(rows(11, 20)),
            page(later),
            page(rows(1, 10)),
            page(vec![]),
        ],
        21,
    );
    assert_eq!(watch.calls().len(), 4);
    assert_eq!(
        watch.cursor(),
        json!({"watermark_ms": BASE + 20_000, "watermark_id": "20"})
    );
}

#[test]
fn watermark_tie_across_pages_keeps_changed_replay_but_not_exact_repeat() {
    let watch = Fixture::new(shape(true), seed());
    watch.assert_inserted(vec![page(vec![row(90, 60), row(4, 60)])], 2);
    let mut head = rows(101, 109);
    head.push(row(90, 60));
    let mut changed = row(4, 60);
    changed["title"] = json!("edited in the watermark second");
    watch.assert_inserted(
        vec![page(head), page(vec![changed.clone(), row(1, -120)])],
        10,
    );
    assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(1)), (10, Some(2))]);
    let events = watch.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.payload == row(90, 60))
            .count(),
        1
    );
    assert!(events.iter().any(|event| event.payload == changed));
    assert!(events.iter().all(|event| event.kind == "event"));
}

#[test]
fn second_page_failure_discards_the_prefix_and_retries_from_page_one() {
    let watch = Fixture::new(shape(true), seed());
    assert!(
        matches!(watch.poll(vec![page(rows(2, 11)), MockResponse::OutcomeUnknown]),
        PollCycle::Inconclusive { code } if code == "outcome_unknown")
    );
    assert_eq!(watch.calls(), [(10, Some(1)), (10, Some(2))]);
    assert_eq!(watch.cursor(), seed());
    assert!(watch.events().is_empty());
    watch.assert_inserted(vec![page(rows(2, 11)), page(rows(1, 1))], 11);
    assert_eq!(watch.calls()[2..], [(10, Some(1)), (10, Some(2))]);
}

#[test]
fn ledger_counts_every_row_and_labels_the_repeat_across_pages() {
    let poll_shape = serde_json::from_value(shape(true)).unwrap();
    let cursor = seed();
    let mut scan = SortedHeadScan::new(&poll_shape, &cursor).unwrap();
    assert!(scan.push(Some(&json!(rows(11, 20)))).unwrap().is_none());
    let mut advance = scan
        .push(Some(&json!([row(11, 11), row(10, 10), row(1, -120)])))
        .unwrap()
        .unwrap();
    assert_eq!(advance.items_examined, 13);
    assert_eq!(advance.events.len(), 11);
    assert_eq!(
        advance.dropped,
        [
            ("11".into(), DropReason::DuplicateWithinPoll),
            ("1".into(), DropReason::OlderThanWatermark)
        ]
    );
    let ids = advance
        .events
        .iter()
        .map(|event| TriggerEventInsertOutcome::Inserted {
            event_id: event.vendor_event_id.clone(),
        })
        .collect::<Vec<_>>();
    accounting::record_completion("sorted-head-pagination-ledger", &mut advance, &ids);
}

#[test]
fn exhausted_pass_budget_between_pages_never_dispatches_or_commits_the_prefix() {
    struct ExpireOnRead(MockTransport);

    impl Transport for ExpireOnRead {
        fn dispatch(
            &self,
            request: crate::transport::TransportRequest,
            credential: &crate::credentials::ResolvedCredential,
        ) -> crate::transport::TransportResponse {
            let response = self.0.dispatch(request, credential);
            budget::expire_deadline();
            response
        }
    }

    let (store, credentials) = poll_store_with_shape(shape(true));
    let transport = MockTransport::default();
    transport.set_response(page(rows(1, 10)));
    let sub = subscribe(&store, &seed());
    let id = &sub.subscription_id;
    let poller = Poller::new(GovernanceEngine::new(
        store.clone(),
        Arc::new(credentials),
        Arc::new(ExpireOnRead(transport.clone())),
    ));
    assert!(
        matches!(poller.poll_once("direct", id), PollCycle::Deferred { reason } if reason == "poll_pass_budget")
    );
    assert_eq!(transport.requests().len(), 1);
    assert_eq!(transport.requests()[0].args["perPage"], 10);
    assert_eq!(
        store
            .subscription("direct", id)
            .unwrap()
            .unwrap()
            .cursor_state,
        seed()
    );
    assert!(store
        .list_events("direct", None, Some(id))
        .unwrap()
        .is_empty());
}

#[test]
fn unseeded_timeout_leaves_the_full_depth_bootstrap_due_again() {
    let watch = Fixture::new(shape(true), json!({}));
    assert!(
        matches!(watch.poll(vec![MockResponse::OutcomeUnknown]), PollCycle::Inconclusive { code } if code == "outcome_unknown")
    );
    assert_eq!(watch.cursor(), json!({}));
    assert!(watch.events().is_empty());
    watch.assert_inserted(vec![page(rows(1, 100))], 100);
    assert_eq!(watch.calls(), [(100, Some(1)), (100, Some(1))]);
    assert!(watch.events().iter().all(|event| event.kind == "event"));
}

#[test]
fn catalog_without_pagination_keeps_the_single_large_page_and_saturation_gap() {
    let watch = Fixture::new(shape(false), seed());
    watch.assert_inserted(vec![page(rows(1, 100))], 100);
    assert_eq!(watch.calls(), [(100, None)]);
    let events = watch.events();
    assert_eq!(events.len(), 101);
    assert!(events
        .iter()
        .any(|event| event.gap_reason.as_deref() == Some(SATURATED_REASON)));
}
