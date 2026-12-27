use super::*;
use plexus_core::consent_card::{Declared, ElicitationCallError, ElicitationRoute};
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(Clone, Copy)]
enum Reply {
    Recorded,
    Lost,
    Refused(&'static str),
}

struct Peer {
    declaration: Declared,
    reply: Reply,
    calls: Mutex<Vec<Value>>,
}

impl ElicitationRoute for Peer {
    fn declared_by(&self, module: &str) -> Declared {
        assert_eq!(module, "cingulate");
        self.declaration.clone()
    }

    fn call_scoped(
        &self,
        _: &plexus_core::scope::CallScope,
        _: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        panic!("a history report must not use a caller's scope")
    }

    fn call_unscoped(
        &self,
        method: &str,
        body: Value,
        _: Duration,
    ) -> Result<Value, ElicitationCallError> {
        assert_eq!(method, "permissions.report_removed");
        self.calls.lock().unwrap().push(body);
        match self.reply {
            Reply::Recorded => Ok(json!({"recorded":true})),
            Reply::Lost => Err(ElicitationCallError::OutcomeUnknown),
            Reply::Refused(code) => Err(ElicitationCallError::Refused {
                code: code.into(),
                message: "refused".into(),
            }),
        }
    }
}

fn peer(declaration: Declared, reply: Reply) -> Arc<Peer> {
    Arc::new(Peer {
        declaration,
        reply,
        calls: Mutex::default(),
    })
}

fn supports_history() -> Declared {
    Declared::Read(vec!["history-removals/v1".into()])
}

fn seed(store: &PlexusStore, body: &Value) {
    store.sql_for_test(|conn| {
        conn.execute(
            "INSERT INTO removal_reports (press_id, removed_at_ms, body, try_at_ms, tries)
         VALUES (?1, ?2, ?3, ?2, 0)",
            (
                body["id"].as_str().unwrap(),
                body["removed_at_ms"].as_i64().unwrap(),
                body.to_string(),
            ),
        )
    });
}

fn test_report(id: &str, now: i64, press: &str) -> Value {
    json!({"id":id,"removed_at_ms":now,"pressed":press,"rows":[{"id":"delivery-test-row"}]})
}

#[test]
fn removal_history_lost_answer_retries_the_identical_id_and_body_oldest_first() {
    let store = crate::test_support::open_memory_store("history retry");
    let now = plexus_core::storage::now_ms();
    let first = test_report("12345678901234567890123456789012", now, "plugin_off");
    let next = test_report(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        now + 1,
        "server_removed",
    );
    seed(&store, &first);
    seed(&store, &next);
    let restarting = peer(supports_history(), Reply::Lost);
    let cards = ConsentCards::new(restarting.clone());
    assert_eq!(
        pass(&store, Some(&cards), now).unwrap(),
        Some(Duration::from_secs(5))
    );
    let retry = store.first_removal_report(now).unwrap().unwrap().try_at_ms;
    assert!(retry >= now + 5000);
    let running = peer(supports_history(), Reply::Recorded);
    let cards = ConsentCards::new(running.clone());
    assert!(pass(&store, Some(&cards), retry - 1).unwrap().is_some());
    assert!(running.calls.lock().unwrap().is_empty());
    pass(&store, Some(&cards), retry).unwrap();
    pass(&store, Some(&cards), retry).unwrap();
    assert_eq!(
        restarting.calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&first),
    );
    assert_eq!(*running.calls.lock().unwrap(), [first, next]);
    assert!(store.first_removal_report(retry).unwrap().is_none());
}

#[test]
fn removal_history_restart_preserves_waiting_presses_but_missing_capability_discards_them() {
    let store = crate::test_support::open_memory_store("history capability");
    let now = plexus_core::storage::now_ms();
    for (n, id) in [
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
    ]
    .into_iter()
    .enumerate()
    {
        seed(&store, &test_report(id, now + n as i64, "plugin_off"));
    }
    let restarting = peer(Declared::Unread, Reply::Recorded);
    let cards = ConsentCards::new(restarting.clone());
    assert_eq!(
        pass(&store, Some(&cards), now).unwrap(),
        Some(Duration::from_secs(5))
    );
    assert!(restarting.calls.lock().unwrap().is_empty());
    let pending = store.first_removal_report(now).unwrap().unwrap();
    assert_eq!(pending.id, "11111111111111111111111111111111");
    let old = peer(
        Declared::Read(vec!["permissions/v1".into()]),
        Reply::Recorded,
    );
    let cards = ConsentCards::new(old.clone());
    assert!(pass(&store, Some(&cards), pending.try_at_ms)
        .unwrap()
        .is_none());
    assert!(old.calls.lock().unwrap().is_empty());
    assert!(store.first_removal_report(now).unwrap().is_none());
}

#[test]
fn removal_history_only_a_refusal_for_good_drops_a_report() {
    for (code, dropped) in [
        ("invalid_params", true),
        ("elicitation_requester_refused", true),
        ("elicitation_store_error", false),
    ] {
        let store = crate::test_support::open_memory_store("refused history");
        let now = plexus_core::storage::now_ms();
        let body = test_report("12345678901234567890123456789012", now, "plugin_off");
        seed(&store, &body);
        let refusing = peer(supports_history(), Reply::Refused(code));
        let cards = ConsentCards::new(refusing.clone());
        pass(&store, Some(&cards), now).unwrap();
        assert_eq!(*refusing.calls.lock().unwrap(), [body]);
        let waiting = store.first_removal_report(now).unwrap();
        assert_eq!(waiting.is_none(), dropped, "{code}");
    }
}
