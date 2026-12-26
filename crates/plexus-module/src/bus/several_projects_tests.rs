//! An event of a repository that several projects of the person have.

use super::tests::{
    insert_poll_event_at, insert_test_event, insert_test_event_at,
    seed_connection_and_subscription, test_store, MockPublisher,
};
use super::*;
use cortexkit_bus_trait::Message;
use plexus_core::{storage::hub_events::HubEvent, test_scratch::Scratch};
use serde_json::json;

const EVENT: &str = "github_issue_changed";

fn key() -> String {
    "a".repeat(64)
}

/// The columns of a notice that a reader sees.
fn seen(message: &Message) -> (String, String, String, BTreeMap<String, String>) {
    (
        message.subject.clone(),
        message.id.clone(),
        message.digest.to_string(),
        message.headers.clone(),
    )
}

/// A store with one event of the project `p1`, which `others` had as well.
fn one_event(name: &str, others: Option<&str>) -> (Scratch, Arc<PlexusStore>) {
    let (scratch, store) = test_store(name);
    let sub = seed_connection_and_subscription(&store, "conn-1");
    // The time is in the notice, so every store gets the same one.
    static OBSERVED: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    insert_test_event_at(
        &store,
        &sub,
        &key(),
        EVENT,
        "example/app",
        &json!({"number": 7}),
        *OBSERVED.get_or_init(plexus_core::now_ms),
    );
    set_others(&scratch, others);
    (scratch, store)
}

fn set_others(scratch: &Scratch, others: Option<&str>) {
    let db = rusqlite::Connection::open(scratch.path()).unwrap();
    let changed = db
        .execute("UPDATE event_outbox SET other_projects=?1", [others])
        .unwrap();
    assert_eq!(changed, 1);
}

/// Fails with `error` for every notice that `fails` names by its position and
/// its message id.
struct Fails<F> {
    inner: MockPublisher,
    error: &'static str,
    fails: F,
}

#[async_trait]
impl<F: Fn(usize, &str) -> bool + Send + Sync> EventPublisher for Fails<F> {
    async fn publish(
        &self,
        subject: &str,
        id: &str,
        digest: ContentDigest,
        headers: Headers,
    ) -> Result<PublishReceipt, String> {
        let position = self.inner.published.lock().unwrap().len();
        if (self.fails)(position, id) {
            return Err(self.error.into());
        }
        self.inner.publish(subject, id, digest, headers).await
    }
}

fn account() -> AccountNames {
    AccountNames::derive("box_test").unwrap()
}

fn published(publisher: &MockPublisher) -> Vec<(String, String, String, BTreeMap<String, String>)> {
    publisher
        .published
        .lock()
        .unwrap()
        .iter()
        .map(seen)
        .collect()
}

#[tokio::test]
async fn an_event_of_two_projects_is_announced_to_each() {
    let (_one, alone) = one_event("notices-of-one-project", None);
    let (_two, both) = one_event("notices-of-two-projects", Some(r#"["p2"]"#));
    let (first, second) = (MockPublisher::default(), MockPublisher::default());
    assert_eq!(drain_pass(&alone, &account(), &first, 10).await, Ok(2));
    assert_eq!(drain_pass(&both, &account(), &second, 10).await, Ok(2));

    let (as_before, now) = (published(&first), published(&second));
    let ids: Vec<&str> = now.iter().map(|notice| notice.1.as_str()).collect();
    let key = key();
    assert_eq!(
        ids,
        [
            key.clone(),
            format!("{key}.p2"),
            format!("{key}.v2"),
            format!("{key}.v2.p2")
        ]
    );
    assert_eq!(as_before.len(), 2);
    for (version, before) in as_before.iter().enumerate() {
        let (label, other) = (&now[version * 2], &now[version * 2 + 1]);
        assert_eq!(label, before, "the first project hears what it heard");
        assert_eq!((&other.0, &other.2), (&label.0, &label.2));
        let mut headers = label.3.clone();
        assert_eq!(headers["project"], "p1");
        headers.insert("project".into(), "p2".into());
        headers.insert("event_key".into(), key.clone());
        assert_eq!(other.3, headers);
    }
    assert!(!as_before[0].3.contains_key("event_key"));
    assert_eq!(drain_pass(&both, &account(), &second, 10).await, Ok(0));
}

/// The connection ends, or the program does, between the two notices of a
/// version. Both go out again under the same ids, and only then the event
/// counts as announced in that version.
#[tokio::test]
async fn a_stop_between_two_notices_sends_both_again() {
    let (_scratch, store) = one_event("notices-stopped", Some(r#"["p2"]"#));
    let key = key();
    for (sent, stamped) in [
        (1, (false, false)),
        // The first version is complete, the second one isn't.
        (3, (true, false)),
    ] {
        let publisher = Fails {
            inner: MockPublisher::default(),
            error: "nats_publish_failed",
            fails: move |position: usize, _: &str| position >= sent,
        };
        assert!(drain_pass(&store, &account(), &publisher, 10)
            .await
            .is_err());
        assert_eq!(published(&publisher.inner).len(), sent);
        let event = store.canonical_event_by_key(&key).unwrap().unwrap();
        assert_eq!(
            (
                event.published_at_ms.is_some(),
                event.published_v2_at_ms.is_some()
            ),
            stamped,
            "after {sent} notices"
        );
    }
    let publisher = MockPublisher::default();
    assert_eq!(drain_pass(&store, &account(), &publisher, 10).await, Ok(1));
    let ids: Vec<String> = published(&publisher)
        .into_iter()
        .map(|notice| notice.1)
        .collect();
    assert_eq!(ids, [format!("{key}.v2"), format!("{key}.v2.p2")]);
    assert!(!outbox_has_pending(&store).await.unwrap());
}

/// The bus refuses one project's notice. The event stays waiting, and later
/// events go out.
#[tokio::test]
async fn a_refused_notice_of_one_project_keeps_only_its_event_waiting() {
    let (scratch, store) = one_event("notices-refused", Some(r#"["p2"]"#));
    let sub = store.list_subscriptions("direct", None, None).unwrap()[0]
        .subscription_id
        .clone();
    let next = "b".repeat(64);
    insert_test_event(
        &store,
        &sub,
        &next,
        EVENT,
        "example/app",
        &json!({"number": 8}),
    );
    let publisher = Fails {
        inner: MockPublisher::default(),
        error: "nats_publish_refused",
        fails: |_: usize, id: &str| id.ends_with(".p2"),
    };
    let result = drain_pass(&store, &account(), &publisher, 10).await;
    assert_eq!(result, Err("nats_publish_refused".into()));
    let announced = |key: &str| {
        let event = store.canonical_event_by_key(key).unwrap().unwrap();
        (
            event.published_at_ms.is_some(),
            event.published_v2_at_ms.is_some(),
        )
    };
    assert_eq!(announced(&key()), (false, false));
    assert_eq!(announced(&next), (true, true));
    drop(scratch);
}

/// A computer that didn't observe the event announces it to its own Fonsos. The
/// sender can be an older version that doesn't name the other projects.
#[tokio::test]
async fn an_event_from_the_hub_is_announced_to_the_projects_it_names() {
    let (scratch, watcher) = test_store("notices-watcher");
    let sub = seed_connection_and_subscription(&watcher, "conn-1");
    insert_poll_event_at(
        &watcher,
        &sub,
        &key(),
        EVENT,
        "example/app",
        &json!({"number": 7}),
        now_ms(),
    );
    set_others(&scratch, Some(r#"["p2"]"#));
    let event = watcher.pending_hub_events(1).unwrap().remove(0);
    let sent = serde_json::to_value(&event).unwrap();
    let mut from_older = sent.clone();
    let member = from_older["headers"]
        .as_object_mut()
        .unwrap()
        .remove("other_projects");
    assert_eq!(member, Some(json!(["p2"])));
    for (name, sent, expected) in [
        ("notices-consumer", sent, vec!["p1", "p2", "p1", "p2"]),
        ("notices-of-older", from_older, vec!["p1", "p1"]),
    ] {
        let (_scratch, store) = test_store(name);
        let event: HubEvent = serde_json::from_value(sent).unwrap();
        store.consume_hub_event(&event).unwrap();
        let publisher = MockPublisher::default();
        assert_eq!(drain_pass(&store, &account(), &publisher, 10).await, Ok(2));
        let projects: Vec<String> = published(&publisher)
            .into_iter()
            .map(|notice| notice.3["project"].clone())
            .collect();
        assert_eq!(projects, expected, "{name}");
    }
}
