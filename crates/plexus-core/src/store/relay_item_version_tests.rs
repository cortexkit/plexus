use super::*;

const KINDS: [(&str, &str, &str); 2] = [
    ("issues", "issue", "list_issues"),
    ("pull_request", "pull_request", "list_pull_requests"),
];

fn at(second: i64) -> String {
    format!("2026-12-24T10:16:{second:02}Z")
}

fn item(state: &str, second: i64) -> Value {
    json!({"number": 7, "state": state, "title": "Example",
        "created_at": "2026-12-24T10:00:00Z", "updated_at": at(second)})
}

/// What a webhook says about number 7 of `org/repo`.
fn webhook(seq: u64, event: &str, field: &str, action: &str, item: Value) -> Event {
    let mut body = json!({"repository": {"id": 101, "full_name": "org/repo"},
        "sender": {"login": "octocat"}});
    body[field] = item;
    Event {
        seq,
        delivery_id: format!("delivery-{seq}"),
        event: event.into(),
        action: Some(action.into()),
        installation_id: 42,
        received_at: "2026-12-24T10:20:00.000Z".into(),
        stub: None,
        body,
    }
}

fn deliver(store: &PlexusStore, event: &Event) -> CommitOutcome {
    store
        .commit_relay_event_with_outcome("github", "stream", event)
        .unwrap()
}

/// Store what a poll of the watch `action` read, and return the action that its
/// notice names.
fn polled(store: &PlexusStore, action: &str, state: &str, second: i64) -> Value {
    let kind = if action == "list_issues" {
        crate::event_key::GITHUB_ISSUE_CHANGED
    } else {
        crate::event_key::GITHUB_PR_CHANGED
    };
    let payload = item(state, second);
    let key = crate::event_key::derive_event_key(
        kind,
        &json!({"repo_id": 101, "number": 7, "updated_at": at(second)}),
    )
    .unwrap();
    let headers = EventHeaders {
        repo: "org/repo".into(),
        ..Default::default()
    };
    let input = KeyedPollEventInput {
        event: PollEventInput {
            vendor_event_id: "7",
            payload: &payload,
            observed_at_ms: 9,
            item_kind: Some("item"),
            activity_at_ms: parse_to_millis(&at(second)),
            actor: &ActorAttribution::NotEnriched,
        },
        identity: Some(KeyedEventIdentity {
            event_key: &key,
            event_name: kind,
            repo_id: 101,
            change: (action == "list_issues").then_some("updated"),
            headers: &headers,
        }),
        delivery_id: None,
        envelope_context: Default::default(),
    };
    let stored = store
        .commit_keyed_poll_success("direct", "github", action, &json!({}), &[input], 9, &[])
        .unwrap();
    assert!(matches!(
        stored[..],
        [TriggerEventInsertOutcome::Inserted { .. }]
    ));
    let row = store.canonical_event_by_key(&key).unwrap().unwrap();
    let body: Value = serde_json::from_str(row.envelope_v2.as_deref().unwrap()).unwrap();
    body["action"].clone()
}

fn ids(store: &PlexusStore) -> Vec<(String, Option<String>)> {
    store
        .inner
        .with_read(|conn| {
            conn.prepare("SELECT vendor_event_id, delivery_id FROM trigger_events ORDER BY rowid")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .unwrap()
}

#[test]
fn polling_compares_an_item_with_the_version_that_a_webhook_brought() {
    for (event, field, action) in KINDS {
        let store = paired_item_relay_store();
        polled(&store, action, "OPEN", 10);
        let mut closed = item("closed", 20);
        closed["closed_at"] = json!(at(20));
        assert_eq!(
            deliver(&store, &webhook(1, event, field, "closed", closed)),
            CommitOutcome::Stored
        );
        // The people who wrote after this moment made the next change.
        for (version, before) in [(5, None), (10, Some(10)), (15, Some(10)), (30, Some(20))] {
            assert_eq!(
                store
                    .previous_event_observed_at(
                        "direct",
                        "github",
                        action,
                        "7",
                        parse_to_millis(&at(version))
                    )
                    .unwrap(),
                before.and_then(|second| parse_to_millis(&at(second))),
                "{action} at {version}"
            );
        }
        assert_eq!(polled(&store, action, "CLOSED", 30), "updated", "{action}");
        assert_eq!(polled(&store, action, "OPEN", 40), "reopened", "{action}");
    }
}

#[test]
fn an_old_version_that_the_relay_delivers_late_is_not_the_newest() {
    for (event, field, action) in KINDS {
        let store = paired_item_relay_store();
        polled(&store, action, "CLOSED", 30);
        let edited = webhook(1, event, field, "edited", item("open", 20));
        assert_eq!(deliver(&store, &edited), CommitOutcome::Stored);
        assert_eq!(polled(&store, action, "CLOSED", 40), "updated", "{action}");
    }
}

/// Reading the comments takes a while, and a webhook can store a newer version
/// meanwhile. The poll's version is old then, and it tells no change of state.
#[test]
fn a_poll_that_a_webhook_overtook_tells_no_change_of_state() {
    for (event, field, action) in KINDS {
        let store = paired_item_relay_store();
        polled(&store, action, "OPEN", 10);
        let mut closed = item("closed", 30);
        closed["closed_at"] = json!(at(30));
        assert_eq!(
            deliver(&store, &webhook(1, event, field, "closed", closed)),
            CommitOutcome::Stored
        );
        assert_eq!(polled(&store, action, "OPEN", 20), "updated", "{action}");
        assert_eq!(polled(&store, action, "CLOSED", 40), "updated", "{action}");
    }
}

#[test]
fn a_webhook_is_stored_under_the_items_number_and_known_by_its_delivery() {
    for (event, field, _) in KINDS {
        let store = paired_item_relay_store();
        let mut delivery = webhook(1, event, field, "edited", item("open", 20));
        assert_eq!(deliver(&store, &delivery), CommitOutcome::Stored);
        let first = [("7".to_owned(), Some("delivery-1".to_owned()))];
        assert_eq!(ids(&store), first);

        // GitHub sends the same delivery again, or the same version with
        // another one.
        delivery.seq = 2;
        for id in ["delivery-1", "another"] {
            delivery.delivery_id = id.into();
            assert_eq!(
                deliver(&store, &delivery),
                CommitOutcome::Dropped(DropReason::AlreadyDelivered)
            );
            delivery.seq += 1;
        }
        assert_eq!(ids(&store), first);

        // A computer that takes the watching over compares with the same row.
        let events = store.pending_hub_events(10).unwrap();
        assert_eq!(events.len(), 1);
        let other = paired_item_relay_store();
        other.consume_hub_event(&events[0]).unwrap();
        other.consume_hub_event(&events[0]).unwrap();
        assert_eq!(ids(&other), [("7".to_owned(), None)]);
    }
}

/// Leaving the merge queue is no version of the pull request: it has no state
/// that a later version could be compared with.
#[test]
fn a_dequeue_is_not_a_version_of_the_pull_request() {
    let store = paired_item_relay_store();
    polled(&store, "list_pull_requests", "OPEN", 10);
    let mut pull = item("open", 20);
    pull["head"] = json!({"ref": "topic", "sha": "abc"});
    let mut dequeued = webhook(1, "pull_request", "pull_request", "dequeued", pull);
    dequeued.body["reason"] = json!("CI_FAILURE");
    assert_eq!(deliver(&store, &dequeued), CommitOutcome::Stored);
    assert_eq!(ids(&store)[1].0, "delivery-1");
    assert_eq!(polled(&store, "list_pull_requests", "CLOSED", 30), "closed");
}
