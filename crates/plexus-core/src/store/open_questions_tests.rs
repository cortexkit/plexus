use super::*;

fn store() -> PlexusStore {
    let store = crate::test_scratch::open_store(&plexus_store_descriptor(
        crate::test_scratch::store_path(),
    ))
    .unwrap();
    store
        .insert_connection(
            "direct",
            "connection",
            "mock",
            "revoked",
            &serde_json::json!({}),
        )
        .unwrap();
    store
}

/// An open request with a card that was filed by a program.
fn ask(store: &PlexusStore, card: &str) -> String {
    let scope = CallScope {
        kind: Some("ephemeral".into()),
        ..card_scope("reserved:prefrontal".into(), "program".into(), 1)
    };
    let id = store
        .create_action_request(
            "direct",
            "connection",
            "write_item",
            &serde_json::json!({"card": card}),
            "schema",
            "reserved:basal",
            now_ms() + QUESTION_MS,
            Some(&scope),
            None,
        )
        .unwrap();
    store.card_filed("direct", &id, card, &scope).unwrap();
    id
}

fn waits(store: &PlexusStore, request_id: &str) {
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO held_program_calls(carrier, call_key, principal, request_id, tool,
                 scope_owner, scope_ref, scope_epoch, agent_id, scope_owner_authorized, run_id,
                 held_at_ms)
             VALUES ('reserved:basal', ?1, 'direct', ?1, 'mail_write', 'reserved:prefrontal',
                     'program', 1, 'agent-a', 1, 'run', 1)",
            [request_id],
        )
    });
}

/// A deleted connection takes its requests along. The program still hears how its call ended,
/// and the card is closed.
#[test]
fn a_deleted_connection_leaves_the_late_entry_and_the_card_to_close() {
    let store = store();
    let id = ask(&store, "card-1");
    waits(&store, &id);
    store
        .delete_connection("direct", "connection", true)
        .unwrap();
    assert!(store.action_request("direct", &id).unwrap().is_none());
    let late = store.late_results("reserved:basal", 0, 10, 1_000).unwrap();
    assert_eq!(late.rows[0].kind, "not_started");
    assert_eq!(late.rows[0].reason.as_deref(), Some("withdrawn"));
    let card = store.next_card_to_close(now_ms()).unwrap().unwrap();
    assert_eq!((card.place.id.as_str(), card.approved), ("card-1", false));
    assert_eq!(card.place.scope.scope_ref, "program");
    store.card_closed("card-1").unwrap();
    assert_eq!(store.next_card_to_close(now_ms()).unwrap(), None);
}

#[test]
fn a_card_that_cant_be_closed_is_tried_again_until_it_ran_out() {
    let store = store();
    let now = now_ms();
    let id = ask(&store, "card-1");
    store
        .sql_for_test(|conn| end_question_on_conn(conn, "direct", &id, "not_run:tool_unavailable"));
    store.card_not_closed("card-1", now).unwrap();
    assert_eq!(store.next_card_to_close(now + 1).unwrap(), None);
    // A clock that was put back doesn't hold it up.
    assert!(store
        .next_card_to_close(now - QUESTION_MS)
        .unwrap()
        .is_some());
    let again = now + CLOSE_AGAIN_MS;
    assert!(store.next_card_to_close(again).unwrap().is_some());
    store.card_not_closed("card-1", now + QUESTION_MS).unwrap();
    assert_eq!(store.next_card_to_close(i64::MAX).unwrap(), None);
}

/// The card of a question that ran out has run out as well. One whose end a wrong clock wrote is
/// still open at Approvals.
#[test]
fn only_a_question_that_ends_before_its_card_has_it_closed() {
    let store = store();
    let now = now_ms();
    for (card, ends_at) in [("card-1", now - 1), ("card-2", now + 2 * QUESTION_MS)] {
        let id = ask(&store, card);
        store.sql_for_test(|conn| {
            conn.execute(
                "UPDATE action_requests SET expires_at=?2 WHERE request_id=?1",
                (&id, ends_at),
            )
        });
    }
    store.sql_for_test(|conn| expire_requests_on_conn(conn, now, 100));
    let rows = store.list_action_requests("direct").unwrap();
    assert!(rows.iter().all(|row| row.status == "expired"), "{rows:?}");
    let card = store.next_card_to_close(now).unwrap().unwrap();
    assert_eq!((card.place.id.as_str(), card.approved), ("card-2", false));
    store.card_closed("card-2").unwrap();
    assert_eq!(store.next_card_to_close(now).unwrap(), None);
}

/// A program hears that its call may ask again, and not only that the card is gone.
#[test]
fn a_held_call_hears_that_its_card_was_out_of_date() {
    let store = store();
    let id = ask(&store, "card-1");
    waits(&store, &id);
    store.sql_for_test(|conn| end_question_on_conn(conn, "direct", &id, OFFER_OUTDATED));
    let late = store.late_results("reserved:basal", 0, 10, 1_000).unwrap();
    assert_eq!(late.rows[0].reason.as_deref(), Some("withdrawn"));
    assert_eq!(late.rows[0].outcome, OUTDATED);
}

/// A damaged row must not keep the person from taking a permission away.
#[test]
fn a_request_that_cant_be_read_doesnt_stop_a_change() {
    let store = store();
    let broken = ask(&store, "card-1");
    let id = ask(&store, "card-2");
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE action_requests SET offered_rules_json='{' WHERE request_id=?1",
            [&broken],
        )
    });
    store.sql_for_test(end_unfounded_questions_on_conn);
    let row = store.action_request("direct", &id).unwrap().unwrap();
    assert_eq!(row.status, "cancelled");
    assert_eq!(
        row.scope_outcome.as_deref(),
        Some("not_run:connection_removed")
    );
}

#[test]
fn an_end_counts_only_within_the_time_that_a_thing_may_live() {
    let now = 1_000_000_000;
    for (ends_in, over) in [
        (0, true),
        (1, false),
        (YES_MS, false),
        (YES_MS + CLOCK_STEP_MS, false),
        (YES_MS + CLOCK_STEP_MS + 1, true),
    ] {
        assert_eq!(is_over(now + ends_in, YES_MS, now), over, "{ends_in}");
        let sql: bool = store().sql_for_test(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {} FROM (SELECT ?2 AS expires_at, 'approved' AS status)",
                    not_over_sql("?1")
                ),
                (now, now + ends_in),
                |row| row.get(0),
            )
        });
        assert_eq!(sql, !over, "{ends_in}");
    }
}
