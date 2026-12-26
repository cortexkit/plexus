use super::*;
use crate::federated_journal::{self, Deletion};

fn entries(scratch: &Scratch) -> Vec<Deletion> {
    let mut entries = Vec::new();
    federated_journal::scan(&scratch.join(federated_journal::NAME), |entry| {
        entries.push(entry);
        Ok(())
    })
    .unwrap();
    entries
}

fn snapshot(
    store: &PlexusStore,
    scratch: &Scratch,
    descriptor: &StorageDescriptor,
    rows: &[&str],
    pending: &[&str],
) -> StorageDescriptor {
    let path = scratch.join("snapshot.db");
    // VACUUM includes committed WAL pages. Assert the captured records before
    // replay so an empty database cannot make a restore test pass vacuously.
    store
        .inner
        .with_conn(|db| db.execute("VACUUM INTO ?1", [path.to_string_lossy().as_ref()]))
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    for id in rows {
        let found: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM federated_rows WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, 1, "snapshot must hold row {id}");
    }
    for id in pending {
        let state: String = db
            .query_row(
                "SELECT state FROM federated_card_records WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "pending", "snapshot must hold pending card {id}");
    }
    StorageDescriptor {
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
        ..descriptor.clone()
    }
}

#[test]
fn two_pending_answers_stay_processed_after_revoke_and_pending_snapshot_restore() {
    let (scratch, descriptor, store) = fixture();
    let caller = caller(None);
    let first = card(&store, &caller, "first");
    let second = card(&store, &caller, "second");
    let older = snapshot(&store, &scratch, &descriptor, &[], &[&first.id, &second.id]);
    let id = committed(
        commit(
            &store,
            Some(&live()),
            &caller,
            &first,
            Answer::AllowAlways,
            1,
        ),
        Effect::Allow,
    );
    assert_eq!(
        id,
        committed(
            commit(
                &store,
                Some(&live()),
                &caller,
                &second,
                Answer::AllowAlways,
                2
            ),
            Effect::Allow
        )
    );
    assert!(store.delete_federated_row(&id).unwrap());
    assert_eq!(processed(&store), ["el_first", "el_second"]);
    assert_eq!(
        commit(
            &store,
            Some(&live()),
            &caller,
            &second,
            Answer::AllowAlways,
            3
        )
        .unwrap(),
        CommitOutcome::Reask
    );
    assert_eq!(count(&store, "federated_rows"), 0);
    drop(store);
    let restored = PlexusStore::open(&older).unwrap();
    for r in [&first, &second] {
        assert_eq!(
            state(&restored, &r.id),
            State::Pending,
            "replay records refs, not old tracking ids"
        );
        assert_eq!(
            commit(&restored, Some(&live()), &caller, r, Answer::AllowAlways, 4).unwrap(),
            CommitOutcome::Reask
        );
        assert_eq!(state(&restored, &r.id), State::Retired);
        assert_eq!(count(&restored, "federated_rows"), 0);
    }
    let fresh = card(&restored, &caller, "fresh");
    let new_id = committed(
        commit(
            &restored,
            Some(&live()),
            &caller,
            &fresh,
            Answer::AllowAlways,
            5,
        ),
        Effect::Allow,
    );
    assert_ne!(id, new_id);
    assert_eq!(count(&restored, "federated_rows"), 1);
    assert_eq!(processed(&restored), ["el_first", "el_fresh", "el_second"]);
}

#[test]
fn deleted_connection_with_only_a_pending_card_cannot_mint_after_restore() {
    let (scratch, descriptor, store) = fixture();
    store
        .inner
        .with_conn_fenced(|db| {
            db.execute(
                "INSERT INTO connections
        (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
        VALUES ('direct','conn','mock','active',1,1)",
                [],
            )
        })
        .unwrap();
    let caller = caller(None);
    let pending = card(&store, &caller, "pending");
    let older = snapshot(&store, &scratch, &descriptor, &[], &[&pending.id]);
    store.delete_connection("direct", "conn", true).unwrap();
    assert_eq!(count(&store, "federated_card_records"), 0);
    let journal = entries(&scratch);
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].row_id, None);
    assert_eq!(journal[0].card_refs, ["el_pending"]);
    drop(store);
    let restored = PlexusStore::open(&older).unwrap();
    assert_eq!(processed(&restored), ["el_pending"]);
    assert_eq!(
        commit(
            &restored,
            Some(&live()),
            &caller,
            &pending,
            Answer::AllowAlways,
            1
        )
        .unwrap(),
        CommitOutcome::Reask
    );
    assert_eq!(state(&restored, &pending.id), State::Retired);
    assert_eq!(count(&restored, "federated_rows"), 0);
}

#[test]
fn flips_get_fresh_ids_and_journal_every_ref_except_the_flipping_card() {
    for (first_answer, flip_answer) in [
        (Answer::AllowAlways, Answer::DenyAlways),
        (Answer::DenyAlways, Answer::AllowAlways),
    ] {
        let (scratch, _descriptor, store) = fixture();
        let caller = caller(None);
        let first = card(&store, &caller, "first");
        let old = committed(
            commit(&store, Some(&live()), &caller, &first, first_answer, 1),
            first_answer.standing_effect().unwrap(),
        );
        let reaffirm = card(&store, &caller, "reaffirm");
        committed(
            commit(&store, Some(&live()), &caller, &reaffirm, first_answer, 2),
            first_answer.standing_effect().unwrap(),
        );
        let other = card(&store, &caller, "other");
        let flip = card(&store, &caller, "flip");
        let new = committed(
            commit(&store, Some(&live()), &caller, &flip, flip_answer, 3),
            flip_answer.standing_effect().unwrap(),
        );
        assert_ne!(old, new);
        assert!(new.starts_with("plxf_"));
        assert_eq!(count(&store, "federated_rows"), 1);
        assert_eq!(state(&store, &flip.id), State::Committed);
        assert_eq!(state(&store, &other.id), State::Retired);
        assert_eq!(row(&store, &new)["card_refs"], json!(["el_flip"]));
        let journal = entries(&scratch);
        assert_eq!(journal.len(), 1);
        assert_eq!(journal[0].row_id.as_deref(), Some(old.as_str()));
        assert_eq!(
            journal[0].card_refs,
            ["el_first", "el_other", "el_reaffirm"]
        );
        assert_eq!(
            processed(&store),
            ["el_first", "el_flip", "el_other", "el_reaffirm"]
        );
        assert_eq!(
            commit(&store, Some(&live()), &caller, &flip, flip_answer, 4).unwrap(),
            CommitOutcome::Reask
        );
    }
}

fn fail_commit_state(store: &PlexusStore) {
    store
        .inner
        .with_conn_fenced(|db| {
            db.execute_batch(
                "CREATE TRIGGER fail_commit
        BEFORE UPDATE OF state ON federated_card_records WHEN NEW.state='committed'
        BEGIN SELECT RAISE(ABORT,'injected commit failure'); END;",
            )
        })
        .unwrap();
}

#[test]
fn row_processed_ref_and_record_commit_are_one_transaction() {
    for same_effect in [false, true] {
        let (_scratch, _descriptor, store) = fixture();
        let caller = caller(None);
        let mut original = None;
        if same_effect {
            let first = card(&store, &caller, "first");
            let id = committed(
                commit(
                    &store,
                    Some(&live()),
                    &caller,
                    &first,
                    Answer::AllowAlways,
                    1,
                ),
                Effect::Allow,
            );
            original = Some((id.clone(), row(&store, &id)));
        }
        let pending = card(&store, &caller, "pending");
        fail_commit_state(&store);
        let error = commit(
            &store,
            Some(&live()),
            &caller,
            &pending,
            Answer::AllowAlways,
            2,
        )
        .unwrap_err();
        assert_eq!(error.denial.reason_code(), "store_failure");
        assert_eq!(state(&store, &pending.id), State::Pending);
        assert_eq!(
            processed(&store),
            if same_effect {
                vec!["el_first"]
            } else {
                vec![]
            }
        );
        assert_eq!(count(&store, "federated_rows"), i64::from(same_effect));
        if let Some((id, before)) = original {
            assert_eq!(row(&store, &id), before);
        }
    }
}

#[test]
fn a_flip_journal_survives_sql_rollback_without_processing_its_own_answer() {
    let (scratch, descriptor, store) = fixture();
    let caller = caller(None);
    let first = card(&store, &caller, "first");
    let old = committed(
        commit(
            &store,
            Some(&live()),
            &caller,
            &first,
            Answer::AllowAlways,
            1,
        ),
        Effect::Allow,
    );
    let other = card(&store, &caller, "other");
    let flip = card(&store, &caller, "flip");
    let older = snapshot(
        &store,
        &scratch,
        &descriptor,
        &[&old],
        &[&other.id, &flip.id],
    );
    fail_commit_state(&store);
    assert!(commit(&store, Some(&live()), &caller, &flip, Answer::DenyAlways, 2).is_err());
    assert_eq!(
        row(&store, &old)["effect"],
        "allow",
        "SQL transaction rolled back"
    );
    assert_eq!(state(&store, &flip.id), State::Pending);
    assert_eq!(state(&store, &other.id), State::Pending);
    assert_eq!(processed(&store), ["el_first"]);
    let journal = entries(&scratch);
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].row_id.as_deref(), Some(old.as_str()));
    assert_eq!(journal[0].card_refs, ["el_first", "el_other"]);
    drop(store);
    let restored = PlexusStore::open(&older).unwrap();
    assert_eq!(
        count(&restored, "federated_rows"),
        0,
        "replay removes old row even though flip never committed"
    );
    assert_eq!(processed(&restored), ["el_first", "el_other"]);
    let new = committed(
        commit(
            &restored,
            Some(&live()),
            &caller,
            &flip,
            Answer::DenyAlways,
            3,
        ),
        Effect::Deny,
    );
    assert_ne!(old, new);
    assert_eq!(row(&restored, &new)["card_ref"], "el_flip");
    assert_eq!(
        commit(
            &restored,
            Some(&live()),
            &caller,
            &other,
            Answer::AllowAlways,
            4
        )
        .unwrap(),
        CommitOutcome::Reask
    );
    assert_eq!(state(&restored, &other.id), State::Retired);
    drop(restored);
    let rebooted = PlexusStore::open(&older).unwrap();
    assert_eq!(
        row(&rebooted, &new)["effect"],
        "deny",
        "old journal id cannot delete replacement row"
    );
}

fn fonso(id: &str) -> FederatedCaller {
    caller(Some(json!({"kind":"agent","agent_id":id})))
}

fn read_call<'a>(caller: &'a FederatedCaller, subject: &'a str) -> Call<'a> {
    Call {
        peer_fingerprint: &caller.attributes.peer_fingerprint,
        pairing_id: &caller.attributes.pairing_id,
        peer_class: "computer",
        claim: caller.attributes.remote_claim.as_ref(),
        owner_principal: "direct",
        subject,
        scope: "read",
    }
}

/// Whether the setting for paired reads lets this Fonso read without a question.
fn reads_unasked(store: &PlexusStore, id: &str, connection: &str) -> bool {
    let caller = fonso(id);
    store
        .allows_federated_read_setting(&read_call(&caller, connection), 9)
        .unwrap()
}

fn refused(store: &PlexusStore, id: &str) -> Option<String> {
    let caller = fonso(id);
    store
        .matching_federated_row(&read_call(&caller, "conn"), 9)
        .unwrap()
        .filter(|row| row.effect == Effect::Deny)
        .map(|row| row.id)
}

fn connect(store: &PlexusStore) {
    store
        .inner
        .with_conn_fenced(|db| {
            db.execute(
                "INSERT INTO connections
                    (principal,connection_id,app_key,status,created_at_ms,updated_at_ms)
                 VALUES ('direct','conn','mock','active',1,1)",
                [],
            )
        })
        .unwrap();
}

fn refuse(store: &PlexusStore, caller: &FederatedCaller, record: &Record) -> String {
    committed(
        commit(store, Some(&live()), caller, record, Answer::DenyAlways, 1),
        Effect::Deny,
    )
}

/// The backup can be from before the question, or from while it was open.
#[test]
fn a_refusal_is_back_before_the_first_call_after_a_restore() {
    for question_was_open in [false, true] {
        let (scratch, descriptor, store) = fixture();
        connect(&store);
        let cedar = fonso("cedar");
        let before =
            (!question_was_open).then(|| snapshot(&store, &scratch, &descriptor, &[], &[]));
        let record = card(&store, &cedar, "no");
        let older =
            before.unwrap_or_else(|| snapshot(&store, &scratch, &descriptor, &[], &[&record.id]));
        let id = refuse(&store, &cedar, &record);
        drop(store);

        let restored = PlexusStore::open(&older).unwrap();
        assert_eq!(refused(&restored, "cedar"), Some(id.clone()));
        assert!(!reads_unasked(&restored, "cedar", "conn"));
        assert_eq!(row(&restored, &id)["card_refs"], json!(["el_no"]));
        // The answer to the old card can't be used a second time.
        assert_eq!(processed(&restored), ["el_no"]);
        // It says nothing about another Fonso, or about another connection.
        assert!(reads_unasked(&restored, "birch", "conn"));
        assert!(reads_unasked(&restored, "cedar", "other"));

        // It can be lifted like any other, also for the next restore.
        assert!(restored.delete_federated_row(&id).unwrap());
        assert!(!reads_unasked(&restored, "cedar", "conn"));
        assert!(reads_unasked(&restored, "birch", "conn"));
        drop(restored);
        let restored = PlexusStore::open(&older).unwrap();
        assert_eq!(count(&restored, "federated_rows"), 0);
    }
}

#[test]
fn a_refusal_doesnt_come_back_once_it_was_lifted_or_for_another_connection() {
    for ended in ["lifted", "allowed", "lifted_by_an_older_version", "another"] {
        let (scratch, descriptor, store) = fixture();
        connect(&store);
        let cedar = fonso("cedar");
        let before = snapshot(&store, &scratch, &descriptor, &[], &[]);
        let id = refuse(&store, &cedar, &card(&store, &cedar, "no"));
        match ended {
            "lifted" => assert!(store.delete_federated_row(&id).unwrap()),
            "allowed" => {
                let yes = card(&store, &cedar, "yes");
                let answer = Answer::AllowAlways;
                committed(
                    commit(&store, Some(&live()), &cedar, &yes, answer, 2),
                    Effect::Allow,
                );
            }
            // It knows the deletions, but not the file with the refusals.
            "lifted_by_an_older_version" => federated_journal::append(
                &scratch.join(federated_journal::NAME),
                &Deletion {
                    row_id: Some(id),
                    card_refs: vec!["el_no".into()],
                    deleted_at_ms: 2,
                },
            )
            .unwrap(),
            _ => {
                let db = rusqlite::Connection::open(scratch.join("snapshot.db")).unwrap();
                db.execute("UPDATE connections SET created_at_ms=2", [])
                    .unwrap();
            }
        }
        drop(store);
        let restored = PlexusStore::open(&before).unwrap();
        assert_eq!(refused(&restored, "cedar"), None, "{ended}");
        assert_eq!(count(&restored, "federated_rows"), 0, "{ended}");
    }
}

#[test]
fn a_refusal_from_before_the_journal_is_recorded_at_the_next_start() {
    let (scratch, descriptor, store) = fixture();
    let cedar = fonso("cedar");
    let id = refuse(&store, &cedar, &card(&store, &cedar, "no"));
    drop(store);
    let path = scratch.join(crate::paired_deny_journal::NAME);
    let recorded = std::fs::read(&path).unwrap();
    assert!(String::from_utf8(recorded).unwrap().contains(&id));
    std::fs::write(&path, b"").unwrap();
    drop(PlexusStore::open(&descriptor).unwrap());
    let caught_up = std::fs::read_to_string(&path).unwrap();
    assert!(caught_up.contains(&id), "{caught_up}");
    drop(PlexusStore::open(&descriptor).unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), caught_up);
}
