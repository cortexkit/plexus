//! Events of a repository that several projects of the person have.

use super::tests::{commit, headers, input, store, subscription};
use super::*;
use crate::storage::hub_events::{HubConsumeOutcome, HubEvent};
use serde_json::json;

const SUB: &str = "watch";

fn key(number: i64) -> String {
    format!("{number:064x}")
}

fn labels(project: &str, others: &[&str]) -> EventHeaders {
    EventHeaders {
        other_projects: others.iter().map(|other| other.to_string()).collect(),
        ..headers(project)
    }
}

/// A computer that observed event 1 while only Cedar had the repository, and
/// event 2 after Birch had joined.
fn watcher() -> PlexusStore {
    let store = store();
    subscription(&store, SUB, "ordered_timestamp");
    for (number, others) in [(1, vec![]), (2, vec!["birch"])] {
        commit(
            &store,
            SUB,
            &[input(
                &json!({"number": number}),
                &key(number),
                &labels("cedar", &others),
            )],
        );
    }
    store
}

/// Whether a flow of a Fonso that works in `project` can read the event.
fn reads(store: &PlexusStore, number: i64, project: &str) -> bool {
    let projects = [project.to_owned()].into();
    let reader = EventReader::AgentFlow {
        agent_id: "fonso",
        flow_id: "flow",
        projects: Some(&projects),
    };
    matches!(
        store.event_by_key(&key(number), reader, 200).unwrap(),
        EventLookupOutcome::Found(_)
    )
}

fn event(store: &PlexusStore, number: i64) -> EventHeaders {
    store
        .canonical_event_by_key(&key(number))
        .unwrap()
        .unwrap()
        .headers
}

fn from_the_watcher(store: &PlexusStore, number: i64) -> HubEvent {
    store
        .pending_hub_events(10)
        .unwrap()
        .into_iter()
        .find(|event| event.event_key == key(number))
        .unwrap()
}

#[test]
fn a_second_project_reads_the_next_event_and_not_the_one_from_before() {
    let store = watcher();
    for (number, birch) in [(1, false), (2, true)] {
        assert!(reads(&store, number, "cedar"));
        assert_eq!(reads(&store, number, "birch"), birch, "event {number}");
        assert!(!reads(&store, number, "elm"));
    }
    // The first copy decides, also when the same change is found again.
    let payload = json!({"number": 1, "title": "found again"});
    commit(
        &store,
        SUB,
        &[input(&payload, &key(1), &labels("cedar", &["birch"]))],
    );
    assert_eq!(event(&store, 1), {
        let mut stored = labels("cedar", &[]);
        stored.repo = "owner/repo".into();
        stored
    });
}

#[test]
fn another_computer_learns_the_projects_from_the_hub() {
    let watcher = watcher();
    let other = store();
    for (number, member) in [(1, None), (2, Some(json!(["birch"])))] {
        let sent = serde_json::to_value(from_the_watcher(&watcher, number)).unwrap();
        assert_eq!(sent["headers"]["project"], "cedar");
        assert_eq!(
            sent["headers"].get("other_projects").cloned(),
            member,
            "an event of one project is sent as before"
        );
        let received: HubEvent = serde_json::from_value(sent).unwrap();
        assert_eq!(
            other.consume_hub_event(&received).unwrap(),
            HubConsumeOutcome::Committed
        );
    }
    assert!(reads(&other, 2, "cedar"));
    assert!(reads(&other, 2, "birch"));
    assert!(!reads(&other, 1, "birch"));

    // The notices know them on both computers.
    let notice = |store: &PlexusStore, number: i64| {
        let waiting = store.waiting_notices_after(10, 1, None).unwrap();
        waiting
            .into_iter()
            .map(|(notice, _)| notice)
            .find(|notice| notice.event_key == key(number))
            .map(|notice| notice.headers.projects().cloned().collect::<Vec<_>>())
    };
    assert_eq!(notice(&other, 1).unwrap(), ["cedar"]);
    assert_eq!(notice(&other, 2).unwrap(), ["cedar", "birch"]);
    assert_eq!(notice(&watcher, 2), None, "it waits for the hub");
    watcher
        .consume_hub_event(&from_the_watcher(&watcher, 2))
        .unwrap();
    assert_eq!(notice(&watcher, 2).unwrap(), ["cedar", "birch"]);
}

/// Both computers observed the event, but one of them hadn't seen Birch yet. An
/// event that is stored doesn't change, so each goes by what it stored.
#[test]
fn an_event_that_is_here_already_keeps_its_projects() {
    let watcher = watcher();
    let here = store();
    subscription(&here, SUB, "ordered_timestamp");
    commit(
        &here,
        SUB,
        &[input(&json!({"number": 2}), &key(2), &labels("cedar", &[]))],
    );
    here.consume_hub_event(&from_the_watcher(&watcher, 2))
        .unwrap();
    assert!(event(&here, 2).other_projects.is_empty());
    assert_eq!(event(&watcher, 2).other_projects, ["birch"]);
}
