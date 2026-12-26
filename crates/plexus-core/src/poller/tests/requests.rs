use super::*;
use serde_json::Map;

fn shape(value: Value) -> PollShape {
    serde_json::from_value(value).unwrap()
}

/// What a watch at `cursor` sends while the service answers with `pages`.
fn sent(shape: &Value, cursor: &Value, pages: Vec<Value>) -> Vec<Value> {
    let (store, engine, transport) = poll_engine_with_shape(json!([]), shape.clone());
    let watch = store
        .subscribe_with_cursor_state(
            "direct",
            "connection",
            "read_action",
            30,
            cursor,
            &json!({}),
        )
        .unwrap()
        .unwrap();
    transport.set_response_sequence_for_method(
        "read_action",
        "",
        pages.into_iter().map(MockResponse::Success).collect(),
    );
    let cycle = Poller::new(engine).poll_once("direct", &watch.subscription_id);
    assert!(matches!(cycle, PollCycle::Completed { .. }), "{cycle:?}");
    transport
        .requests()
        .iter()
        .map(|request| request.args.clone())
        .collect()
}

fn items(numbers: std::ops::RangeInclusive<i64>) -> Value {
    numbers
        .rev()
        .map(|number| {
            json!({"number": number,
                "updated_at": iso8601::format_millis(1_798_000_000_000 + number * 1_000)})
        })
        .collect()
}

#[test]
fn a_sorted_head_watch_sends_exactly_the_described_requests() {
    let declared = json!({
        "item_kind": "pull_request",
        "cursor_kind": "sorted_head",
        "timestamp_field": "updated_at",
        "tiebreaker_id_field": "number",
        "request_page_size_field": "perPage",
        "sorted_head_pagination": {"request_page_field": "page", "depth": 25},
        "request_constants": {"perPage": 10, "sort": "updated", "direction": "desc"}
    });
    let mut requests = sent(&declared, &json!({}), vec![items(1..=1)]);
    requests.extend(sent(
        &declared,
        &json!({"watermark_ms": 1_700_000_000_000_i64}),
        vec![items(21..=30), items(11..=20), items(1..=10)],
    ));
    assert_eq!(requests.len(), 4);
    assert_eq!(every_request(&shape(declared), &Map::new()), requests);
}

#[test]
fn an_ordered_watch_sends_exactly_the_described_requests() {
    let declared = json!({
        "item_kind": "issue",
        "cursor_kind": "ordered_timestamp",
        "timestamp_field": "updated_at",
        "tiebreaker_id_field": "number",
        "items_field": "issues",
        "request_since_field": "since",
        "request_page_size_field": "perPage",
        "pagination": {
            "request_cursor_field": "after",
            "response_cursor_pointer": "/pageInfo/endCursor"
        },
        "request_constants": {"perPage": 2, "orderBy": "UPDATED_AT", "direction": "ASC"}
    });
    let mut requests = Vec::new();
    for cursor in [json!({}), json!({"watermark_ms": 1_700_000_000_000_i64})] {
        requests.extend(sent(
            &declared,
            &cursor,
            vec![
                json!({"issues": items(1..=2), "pageInfo": {"endCursor": "cursor"}}),
                json!({"issues": [], "pageInfo": {}}),
            ],
        ));
    }
    assert_eq!(requests.len(), 4);
    assert_eq!(every_request(&shape(declared), &Map::new()), requests);
}
