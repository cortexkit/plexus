use super::*;
use plexus_core::consent_card::{Declared, ElicitationCallError, ElicitationRoute};
use plexus_core::storage::removal_reports::{report_body, PressPlace};
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(Clone, Copy)]
enum Reply {
    Recorded,
    Lost,
    Invalid,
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
            Reply::Invalid => Err(ElicitationCallError::Refused {
                code: "invalid_params".into(),
                message: "invalid".into(),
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

#[test]
fn removal_history_lost_answer_retries_the_identical_id_and_body_oldest_first() {
    let store = crate::test_support::open_memory_store("history retry");
    let now = plexus_core::storage::now_ms();
    let first = report_body(
        "12345678901234567890123456789012",
        now,
        "plugin_off",
        PressPlace::ThisComputer,
        false,
        vec![access_row()],
    );
    let next = report_body(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        now + 1,
        "server_removed",
        PressPlace::ThisComputer,
        false,
        vec![rule_row(false)],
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
        seed(
            &store,
            &report_body(
                id,
                now + n as i64,
                "plugin_off",
                PressPlace::ThisComputer,
                false,
                vec![access_row()],
            ),
        );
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
fn removal_history_invalid_params_is_not_retried() {
    let store = crate::test_support::open_memory_store("invalid history");
    let now = plexus_core::storage::now_ms();
    let body = report_body(
        "12345678901234567890123456789012",
        now,
        "plugin_off",
        PressPlace::ThisComputer,
        false,
        vec![access_row()],
    );
    seed(&store, &body);
    let invalid = peer(supports_history(), Reply::Invalid);
    let cards = ConsentCards::new(invalid.clone());
    pass(&store, Some(&cards), now).unwrap();
    assert_eq!(*invalid.calls.lock().unwrap(), [body]);
    assert!(store.first_removal_report(now).unwrap().is_none());
}

fn access_row() -> Value {
    json!({
        "id":"plx_a5a5a5a5a5a5a5a5a5a5a5a5", "holder":{"kind":"agent","agent_id":"cedar"},
        "agent_id":"cedar", "module":"plexus", "scope":"plugin_access", "scope_label":"Can use Docs.",
        "subject_label":"Docs", "granted_at_ms":1798355400000_i64,
    })
}

fn rule_row(deny: bool) -> Value {
    let mut row = json!({
        "id":"tr_sample", "holder":{"kind":"agent","agent_id":"cedar","label":"Cedar"},
        "agent_id":"cedar", "module":"plexus", "scope":"action_rule", "scope_label":if deny { "Cedar may not use Docs for Edit." } else { "Cedar may use Docs for Edit." },
        "subject_label":"Docs: Edit", "granted_at_ms":1798355400000_i64,
    });
    if deny {
        row["effect"] = json!("deny");
    }
    row
}

#[test]
fn removal_history_wire_samples() {
    let store = crate::test_support::open_memory_store("history samples");
    let at = 1798355417912_i64;
    let mut signed = access_row();
    signed["fleet"] = json!({
        "grant_id":"sample_grant", "record_digest":"b".repeat(64),
        "row_key":"sample_row", "computers":["home","studio"],
    });
    let many = (0..66)
        .map(|n| {
            let mut row = rule_row(false);
            row["id"] = json!(format!("tr_sample_{n:02}"));
            row
        })
        .collect();
    let cases = [
        (
            "plugin_off",
            PressPlace::ThisComputer,
            false,
            vec![access_row()],
        ),
        (
            "server_removed",
            PressPlace::PairedComputer,
            false,
            vec![access_row(), rule_row(true)],
        ),
        (
            "server_change_accepted",
            PressPlace::ThisComputer,
            false,
            vec![rule_row(false)],
        ),
        (
            "command_line",
            PressPlace::ThisComputer,
            false,
            vec![rule_row(false)],
        ),
        ("command_line", PressPlace::ThisComputer, false, many),
        ("plugin_off", PressPlace::ThisComputer, true, vec![signed]),
    ];
    for (index, (press, place, shared, rows)) in cases.into_iter().enumerate() {
        seed(
            &store,
            &report_body(
                &format!("{:032x}", index + 1),
                at + index as i64,
                press,
                place,
                shared,
                rows,
            ),
        );
    }
    let running = peer(supports_history(), Reply::Recorded);
    let cards = ConsentCards::new(running.clone());
    for _ in 0..6 {
        assert_eq!(
            pass(&store, Some(&cards), at + 10).unwrap(),
            Some(Duration::ZERO)
        );
    }
    let calls = running.calls.lock().unwrap();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[4]["rows"].as_array().unwrap().len(), 64);
    assert_eq!(calls[4]["more"], 2);
    let reports = calls
        .iter()
        .map(|body| {
            format!(
                "{}\n",
                json!({"method":"permissions.report_removed","params":body})
            )
        })
        .collect::<String>();
    let sums = format!(
        "{}  reports.jsonl\n",
        plexus_core::jcs::sha256_hex(reports.as_bytes())
    );
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/history-removals-v1");
    for (file, contents) in [("reports.jsonl", reports), ("SHA256SUMS", sums)] {
        let path = fixture.join(file);
        if std::env::var_os("PLEXUS_REGENERATE_HISTORY_REMOVALS").as_deref() == Some("1".as_ref()) {
            std::fs::write(path, contents).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), contents, "{file}");
        }
    }
}
