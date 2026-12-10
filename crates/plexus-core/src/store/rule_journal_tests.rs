use super::target_rules::{
    AddRuleOutcome, NewTargetRule, RevokeRuleOutcome, RuleEffect, RuleHolder, RuleOrigin,
    RuleTarget,
};
use super::{plexus_store_descriptor, PlexusStore};
use crate::test_scratch::Scratch;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const JOURNAL: &str = "rule-revocations.jsonl";
const OWNER: &str = "direct";
const CONNECTION: &str = "conn";

fn open(db: &Path) -> PlexusStore {
    PlexusStore::open(&plexus_store_descriptor(db.to_str().unwrap())).unwrap()
}

fn insert_connection(store: &PlexusStore) {
    store
        .insert_connection(OWNER, CONNECTION, "mock", "active", &json!({}))
        .unwrap();
}

fn add(store: &PlexusStore, effect: RuleEffect, agent: &str) -> String {
    let result = store
        .add_target_rule(
            OWNER,
            CONNECTION,
            &NewTargetRule {
                holder: RuleHolder::Agent(agent.into()),
                action: "*".into(),
                effect,
                target: RuleTarget::Action,
                made_by: RuleOrigin::App,
            },
        )
        .unwrap();
    let AddRuleOutcome::Applied(id) = result else {
        panic!("{result:?}")
    };
    id
}

fn generation(store: &PlexusStore) -> i64 {
    store
        .connection(OWNER, CONNECTION)
        .unwrap()
        .unwrap()
        .generation
}

fn revoked_at(conn: &Connection, rule_id: &str) -> Option<i64> {
    conn.query_row(
        "SELECT revoked_at_ms FROM target_rules WHERE rule_id=?1",
        [rule_id],
        |r| r.get(0),
    )
    .unwrap()
}

fn entry(rule_id: &str, revoked_at_ms: i64) -> Value {
    json!({"rule_id": rule_id, "revoked_at_ms": revoked_at_ms})
}

fn journal_entries(path: &Path) -> Vec<Value> {
    let contents = fs::read_to_string(path).unwrap();
    assert!(contents.is_empty() || contents.ends_with('\n'));
    contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn only_applied_allow_revocations_are_journaled() {
    let db = Scratch::database("rule-journal-write");
    let journal = db.with_file_name(JOURNAL);
    let store = open(&db);
    insert_connection(&store);
    let allow = add(&store, RuleEffect::Allow, "agent");
    let deny = add(&store, RuleEffect::Deny, "agent");
    assert_eq!(
        store.revoke_target_rule(OWNER, &deny).unwrap(),
        RevokeRuleOutcome::Applied
    );
    assert_eq!(
        store.revoke_target_rule("other-owner", &allow).unwrap(),
        RevokeRuleOutcome::NotFound
    );
    assert_eq!(
        store.revoke_target_rule(OWNER, &allow).unwrap(),
        RevokeRuleOutcome::Applied
    );
    assert_eq!(
        store.revoke_target_rule(OWNER, &allow).unwrap(),
        RevokeRuleOutcome::Unchanged
    );
    let conn = Connection::open(db.path()).unwrap();
    let when = revoked_at(&conn, &allow).unwrap();
    assert!(revoked_at(&conn, &deny).is_some());
    assert_eq!(journal_entries(&journal), [entry(&allow, when)]);
}

#[test]
fn an_append_error_rolls_back_the_revoke() {
    let db = Scratch::database("rule-journal-failed-append");
    let journal = db.with_file_name(JOURNAL);
    let store = open(&db);
    insert_connection(&store);
    let allow = add(&store, RuleEffect::Allow, "agent");
    let before = generation(&store);
    if journal.exists() {
        fs::remove_file(&journal).unwrap();
    }
    fs::create_dir(&journal).unwrap();

    assert!(store.revoke_target_rule(OWNER, &allow).is_err());
    let conn = Connection::open(db.path()).unwrap();
    assert_eq!(revoked_at(&conn, &allow), None);
    assert_eq!(generation(&store), before);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM audit_journal WHERE action='rule_revoke'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn a_malformed_terminated_record_refuses_open_before_any_database_write() {
    let db = Scratch::database("rule-journal-malformed");
    let journal = db.with_file_name(JOURNAL);
    let store = open(&db);
    insert_connection(&store);
    let allow = add(&store, RuleEffect::Allow, "agent");
    drop(store);
    let before = fs::read(db.path()).unwrap();
    fs::write(&journal, format!("{}\nnot json\n", entry(&allow, 42))).unwrap();

    let result = PlexusStore::open(&plexus_store_descriptor(db.to_str().unwrap()));
    assert!(
        matches!(result, Err(error) if error.to_string().contains("rule-revocations.jsonl line 2"))
    );
    assert_eq!(fs::read(db.path()).unwrap(), before);
    let conn = Connection::open(db.path()).unwrap();
    assert_eq!(revoked_at(&conn, &allow), None);
    drop(conn);

    fs::remove_file(db.path()).unwrap();
    assert!(PlexusStore::open(&plexus_store_descriptor(db.to_str().unwrap())).is_err());
    assert!(
        !db.exists(),
        "even opening a missing database would create it"
    );
}

#[test]
fn replay_and_append_handle_both_kinds_of_unterminated_tail() {
    for complete_tail in [false, true] {
        let db = Scratch::database("rule-journal-tail");
        let journal = db.with_file_name(JOURNAL);
        let store = open(&db);
        insert_connection(&store);
        let first = add(&store, RuleEffect::Allow, "first");
        let last = add(&store, RuleEffect::Allow, "last");
        let next = add(&store, RuleEffect::Allow, "next");
        drop(store);
        let first_record = entry(&first, 11);
        let last_record = entry(&last, 22);
        let last_line = last_record.to_string();
        let tail = if complete_tail {
            &last_line
        } else {
            "{\"rule_id\":"
        };
        fs::write(&journal, format!("{first_record}\n{tail}")).unwrap();

        let store = open(&db);
        let conn = Connection::open(db.path()).unwrap();
        assert_eq!(revoked_at(&conn, &first), Some(11));
        assert_eq!(revoked_at(&conn, &last), complete_tail.then_some(22));
        assert_eq!(
            store.revoke_target_rule(OWNER, &next).unwrap(),
            RevokeRuleOutcome::Applied
        );
        let mut expected = vec![first_record];
        if complete_tail {
            expected.push(last_record);
        }
        expected.push(entry(&next, revoked_at(&conn, &next).unwrap()));
        assert_eq!(journal_entries(&journal), expected);
    }
}

#[test]
fn replay_does_not_insert_a_missing_rule_or_touch_its_replacement() {
    let db = Scratch::database("rule-journal-deleted-rule");
    let journal = db.with_file_name(JOURNAL);
    let store = open(&db);
    insert_connection(&store);
    let old = add(&store, RuleEffect::Allow, "agent");
    assert_eq!(
        store.revoke_target_rule(OWNER, &old).unwrap(),
        RevokeRuleOutcome::Applied
    );
    store.delete_connection(OWNER, CONNECTION, true).unwrap();
    insert_connection(&store);
    let replacement = add(&store, RuleEffect::Allow, "agent");
    let deny = add(&store, RuleEffect::Deny, "agent");
    let before = generation(&store);
    drop(store);
    let conn = Connection::open(db.path()).unwrap();
    let row_count = || {
        conn.query_row("SELECT count(*) FROM target_rules", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(row_count(), 2);
    let mut records = journal_entries(&journal);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["rule_id"], old);
    // Even an otherwise valid journal record cannot remove a deny.
    records.push(entry(&deny, 31));
    fs::write(
        &journal,
        records
            .iter()
            .map(|record| format!("{record}\n"))
            .collect::<String>(),
    )
    .unwrap();

    let store = open(&db);
    assert_eq!(row_count(), 2);
    assert_eq!(revoked_at(&conn, &replacement), None);
    assert_eq!(revoked_at(&conn, &deny), None);
    assert_eq!(generation(&store), before);
    assert_eq!(journal_entries(&journal), records);
}

#[test]
fn import_revokes_restored_rules_and_carries_both_journals() {
    let source = Scratch::database("rule-journal-import-source");
    let snapshot = Scratch::database("rule-journal-import-snapshot");
    let destination = Scratch::database("rule-journal-import-destination");
    let source_journal = source.with_file_name(JOURNAL);
    let destination_journal = destination.with_file_name(JOURNAL);
    let store = open(&source);
    store.sql_for_test(|conn| conn.execute(
        "INSERT INTO app_manifests (principal,key,schema_version,content_hash,manifest_json,ingested_at_ms,status)
         VALUES ('system','mock',1,'mock-hash','{}',1,'retired')", [],
    ));
    insert_connection(&store);
    let source_rule = add(&store, RuleEffect::Allow, "source");
    let destination_rule = add(&store, RuleEffect::Allow, "destination");
    let before = generation(&store);
    Connection::open(source.path())
        .unwrap()
        .execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()])
        .unwrap();
    assert_eq!(
        store.revoke_target_rule(OWNER, &source_rule).unwrap(),
        RevokeRuleOutcome::Applied
    );
    drop(store);
    fs::copy(snapshot.path(), source.path()).unwrap();
    let destination_record = entry(&destination_rule, 99);
    fs::write(&destination_journal, format!("{destination_record}\n")).unwrap();

    crate::import_store::import_store(&source, &destination).unwrap();
    // Inspect the published database without running the store's open-time replay.
    let imported = Connection::open(destination.path()).unwrap();
    let source_when = revoked_at(&imported, &source_rule)
        .expect("import must apply the source revoke before publish");
    assert_eq!(revoked_at(&imported, &destination_rule), Some(99));
    drop(imported);
    assert_eq!(
        journal_entries(&destination_journal),
        [destination_record, entry(&source_rule, source_when)]
    );
    assert_eq!(
        journal_entries(&source_journal),
        [entry(&source_rule, source_when)]
    );
    assert_eq!(
        revoked_at(&Connection::open(source.path()).unwrap(), &source_rule),
        None
    );
    let store = open(&destination);
    assert_eq!(generation(&store), before + 2);
}
