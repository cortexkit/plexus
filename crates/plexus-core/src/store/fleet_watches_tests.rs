use super::*;
use crate::github_watch::OWNER;
use crate::storage::own_tools::tests::{watch, watch_issues, with_key, ISSUES};
use crate::test_scratch::Scratch;
use serde_json::json;

const OLD_HUB: &str = "aa";
const NEW_HUB: &str = "bb";

/// The hub takes every queued change, counting from `revision`.
fn accept_edits(store: &PlexusStore, mut revision: u64) {
    for edit in store.pending_fleet_watch_edits(100).unwrap() {
        store
            .finish_fleet_watch_edit(&edit, Some((revision, &edit.body)))
            .unwrap();
        revision += 1;
    }
}

fn queued(store: &PlexusStore) -> Vec<String> {
    store
        .pending_fleet_watch_edits(100)
        .unwrap()
        .into_iter()
        .map(|edit| edit.key)
        .collect()
}

fn poll_revision(store: &PlexusStore, id: &str) -> Option<u64> {
    store.fleet_watch_poll_revision(&watch(store, id)).unwrap()
}

#[test]
fn a_new_hub_gets_the_watches_and_none_is_polled_before_it_has_them() {
    let db = Scratch::database("fleet-new-hub");
    let (store, id) = with_key(&db);
    assert!(!store.enter_hub(OLD_HUB, 1).unwrap(), "nothing to give up");
    accept_edits(&store, 4000);
    assert_eq!(poll_revision(&store, &id), Some(4000));
    assert!(!store.enter_hub(OLD_HUB, 1).unwrap(), "the same hub again");
    assert_eq!(poll_revision(&store, &id), Some(4000));

    // The last position here is newer than the one the old hub had.
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET cursor_state='{\"watermark_ms\":99}'",
            [],
        )
    });
    assert!(store.enter_hub(NEW_HUB, 1).unwrap());
    assert_eq!(poll_revision(&store, &id), None);
    let edits = store.pending_fleet_watch_edits(100).unwrap();
    assert_eq!(edits.len(), 1);
    assert!(edits[0].seed, "what the new hub already has stays");
    assert_eq!(edits[0].revision, 0);
    let body: Value = serde_json::from_str(&edits[0].body).unwrap();
    assert_eq!(body["cursor_state"]["watermark_ms"], 99);
    assert_eq!(body["status"], "active");

    accept_edits(&store, 1);
    assert_eq!(poll_revision(&store, &id), Some(1));
    assert_eq!(watch(&store, &id).cursor_state["watermark_ms"], 99);
}

/// A computer that was its own hub joins another one, which already watches one
/// of the two repositories.
#[test]
fn joining_a_hub_adds_what_isnt_watched_there_yet() {
    let db = Scratch::database("fleet-join");
    let (store, both) = with_key(&db);
    let only_here = watch_issues(&store, ISSUES, "other");
    store.enter_hub(OLD_HUB, 1).unwrap();
    accept_edits(&store, 4000);
    store.enter_hub(NEW_HUB, 1).unwrap();

    let mut theirs: Value = serde_json::from_str(
        &store
            .pending_fleet_watch_edits(100)
            .unwrap()
            .into_iter()
            .find(|edit| edit.key == format!("s.{both}"))
            .unwrap()
            .body,
    )
    .unwrap();
    theirs["subscription_id"] = json!("theirs");
    theirs["fixed_args"]["owner"] = json!("OWNER");
    store
        .observe_fleet_watch("s.theirs", 3, &theirs.to_string())
        .unwrap();
    store.discard_unshared_legacy_watches().unwrap();

    assert_eq!(queued(&store), [format!("s.{only_here}")]);
    assert_eq!(watch(&store, &both).status, "retired");
    assert_eq!(watch(&store, "theirs").status, "active");
    accept_edits(&store, 4);
    assert_eq!(poll_revision(&store, &only_here), Some(4));
    assert_eq!(watch(&store, &only_here).status, "active");
}

/// What the old hub never heard of: a watch that ended while it was gone.
#[test]
fn a_watch_that_ended_before_the_move_ends_on_the_new_hub_too() {
    let db = Scratch::database("fleet-ended");
    let (store, id) = with_key(&db);
    store.enter_hub(OLD_HUB, 1).unwrap();
    accept_edits(&store, 4000);
    store.unsubscribe(OWNER, &id).unwrap();
    let before = queued(&store);
    assert_eq!(before, [format!("s.{id}")]);
    store.enter_hub(NEW_HUB, 1).unwrap();
    assert_eq!(queued(&store), before);
    let edit = store.pending_fleet_watch_edits(1).unwrap().pop().unwrap();
    assert!(
        !edit.seed,
        "it replaces what another computer gives the hub"
    );
}

/// Another computer's record can win at any time. The poll made here still
/// counts, or the watch would be due again at once.
#[test]
fn a_lost_position_doesnt_make_a_watch_due_again() {
    let db = Scratch::database("fleet-lost-position");
    let (store, id) = with_key(&db);
    accept_edits(&store, 7);
    let polled = now_ms();
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET last_polled_at_ms=?1",
            [polled],
        )?;
        conn.execute(
            "INSERT INTO fleet_watch_cursors VALUES ('s.' || ?1,'6','{\"kind\":\"subscription\"}')",
            [&id],
        )
    });
    let edit = store.pending_fleet_watch_cursors(1).unwrap().pop().unwrap();
    store.finish_fleet_watch_cursor(&edit, None).unwrap();
    let watch = watch(&store, &id);
    assert_eq!(watch.cursor_state["watermark_ms"], 7, "the hub's position");
    assert_eq!(watch.last_polled_at_ms, Some(polled));
}

/// The connection to the relay ends after the first frame is stored here and
/// before its position reaches the hub, as with a long backlog after a move.
#[test]
fn a_first_relay_position_that_was_lost_goes_out_again() {
    use crate::storage::relay::{Event, Hello, Stub, GITHUB_SOURCE};
    let db = Scratch::database("fleet-first-relay-position");
    let (store, _) = with_key(&db);
    let hello = |next_seq| {
        let hello = Hello {
            v: 1,
            source: GITHUB_SOURCE.into(),
            stream_id: "stream".into(),
            next_seq,
            oldest_seq: 1,
            last_acked_seq: 0,
        };
        store.fleet_relay_hello(GITHUB_SOURCE, &hello).unwrap();
    };
    let deliver = |seq| {
        let event = Event {
            seq,
            delivery_id: format!("delivery-{seq}"),
            event: "issues".into(),
            action: None,
            installation_id: 1,
            received_at: "2026-01-02T03:04:05.000Z".into(),
            stub: Some(Stub::Overflow),
            body: json!({}),
        };
        store
            .commit_relay_event(GITHUB_SOURCE, "stream", &event)
            .unwrap();
    };
    let on_hub = |seq| {
        store
            .fleet_relay_checkpoint(GITHUB_SOURCE, "stream", seq)
            .unwrap()
    };
    let accept = |revision| {
        for edit in store.pending_fleet_watch_cursors(10).unwrap() {
            store
                .finish_fleet_watch_cursor(&edit, Some(revision))
                .unwrap();
        }
    };

    hello(1);
    deliver(1);
    hello(2);
    assert!(store.pending_fleet_watch_cursors(10).unwrap().is_empty());
    deliver(1);
    accept(7);
    assert!(on_hub(1), "the frame can be acknowledged");
    deliver(1);
    assert!(
        store.pending_fleet_watch_cursors(10).unwrap().is_empty(),
        "the hub has it already"
    );
    deliver(2);
    accept(8);
    assert!(on_hub(2));
}

/// The projects of the only watch, the label first.
fn projects(store: &PlexusStore) -> Vec<String> {
    let watches = store.repository_watches().unwrap();
    assert_eq!(watches.len(), 1);
    watches[0].projects().cloned().collect()
}

/// What an ownership pass does that found these projects.
fn give(store: &PlexusStore, projects: &[&str]) -> bool {
    let watch = store.repository_watches().unwrap().remove(0);
    let projects = projects.iter().map(|project| project.to_string()).collect();
    let projects = WatchProjects::with_label(watch.project_id.as_deref(), &projects);
    let source = projects.as_ref().map(|_| "entorhinal");
    store
        .reconcile_watch_projects(&watch, projects.as_ref(), source)
        .unwrap()
}

/// Two computers that both watch in turn agree after one write, and none of
/// them writes a watch again whose projects are the same.
#[test]
fn the_other_projects_of_a_watch_go_to_the_hub_and_come_back() {
    let first_db = Scratch::database("fleet-projects-first");
    let (first, id) = with_key(&first_db);
    accept_edits(&first, 1);
    assert!(give(&first, &["cedar"]));
    assert!(give(&first, &["birch", "cedar"]));
    let edit = first.pending_fleet_watch_edits(9).unwrap().pop().unwrap();
    assert_eq!(edit.revision, 1, "it replaces the record it was made from");
    let body: Value = serde_json::from_str(&edit.body).unwrap();
    assert_eq!(body["project_id"], "cedar");
    assert_eq!(body["other_projects"], json!(["birch"]));
    accept_edits(&first, 2);
    assert_eq!(projects(&first), ["cedar", "birch"]);
    assert!(!give(&first, &["birch", "cedar"]));
    assert!(queued(&first).is_empty());

    let second_db = Scratch::database("fleet-projects-second");
    let (second, _) = with_key(&second_db);
    second.sql_for_test(|conn| {
        conn.execute("UPDATE fleet_watch_sync SET applying=1", [])?;
        conn.execute("DELETE FROM trigger_subscriptions", [])?;
        conn.execute("DELETE FROM fleet_watch_edits", [])?;
        conn.execute("UPDATE fleet_watch_sync SET applying=0", [])
    });
    second
        .observe_fleet_watch(&format!("s.{id}"), 2, &edit.body)
        .unwrap();
    assert_eq!(projects(&second), ["cedar", "birch"]);
    assert!(!give(&second, &["birch", "cedar"]));
    assert!(queued(&second).is_empty(), "nothing to say to the hub");

    // An older version watches for a while and leaves the member out.
    let mut without: Value = body.clone();
    without.as_object_mut().unwrap().remove("other_projects");
    second
        .observe_fleet_watch(&format!("s.{id}"), 3, &without.to_string())
        .unwrap();
    assert_eq!(projects(&second), ["cedar"]);
    assert!(give(&second, &["birch", "cedar"]));
    assert_eq!(queued(&second), [format!("s.{id}")]);
}

/// Somebody else changed the watch after a pass had read it.
#[test]
fn a_pass_doesnt_overwrite_projects_that_changed_meanwhile() {
    let db = Scratch::database("fleet-projects-race");
    let (store, id) = with_key(&db);
    assert!(give(&store, &["birch", "cedar"]));
    let read = store.repository_watches().unwrap().remove(0);
    assert!(give(&store, &["birch", "elm"]));
    assert!(!store
        .reconcile_watch_projects(&read, Some(&"birch".into()), Some("entorhinal"))
        .unwrap());
    assert_eq!(projects(&store), ["birch", "elm"]);

    // A person's label takes the others away, also when an older version of
    // this program writes it.
    store.sql_for_test(|conn| {
        conn.execute(
            "UPDATE trigger_subscriptions SET project_id='alder', project_source='hand'
             WHERE subscription_id=?1",
            [&id],
        )
    });
    let others: i64 = store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM trigger_subscriptions WHERE other_projects IS NOT NULL",
            [],
            |row| row.get(0),
        )
    });
    assert_eq!(others, 0);
    assert_eq!(projects(&store), ["alder"]);
}

/// Watches and events from the version before have the one project they had.
#[test]
fn migration_121_starts_with_no_other_projects() {
    use crate::storage::MIGRATIONS;
    let scratch = Scratch::database("several-projects-migration");
    let descriptor = plexus_store_descriptor(scratch.to_str().unwrap());
    let index = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 121)
        .unwrap();
    let before = cortexkit_store::open_sqlite(&descriptor).unwrap();
    before.migrate("plexus", &MIGRATIONS[..index]).unwrap();
    before
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO github_app_repositories VALUES (7,'example/app',42);
                 INSERT INTO github_app_watches
                     VALUES (7,'example/app','cedar','github-app:7',1,NULL);",
            )
        })
        .unwrap();
    drop(before);
    let store = PlexusStore::open(&descriptor).unwrap();
    let watch = store.github_app_watches().unwrap().remove(0);
    assert_eq!(watch.project_id, "cedar");
    assert!(watch.other_projects.is_empty());
}
