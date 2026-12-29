use super::*;
use crate::shared_removal_journal as journal;

fn granted() -> Rig {
    let rig = Rig::with_plugin();
    rig.deliver(&grant_for(1, A).sign());
    assert!(rig.has_access(A));
    rig
}

fn back_up(rig: &Rig) -> Scratch {
    let backup = Scratch::database("before-shared-removal");
    rusqlite::Connection::open(rig.path.as_ref())
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
        .unwrap();
    backup
}

fn restore(rig: &mut Rig, backup: &Path) {
    drop(rig.store.take());
    std::fs::copy(backup, &rig.path).unwrap();
    rig.store = Some(open(&rig.path));
    rig.book = None;
}

fn revoke(rig: &Rig) -> Revoke {
    assert_eq!(
        rig.revoke_everywhere("remove-everywhere", 1, A).0,
        DurableRevokeOutcome::Revoked
    );
    assert!(!rig.has_access(A));
    let [removal] = rig.removals().try_into().unwrap();
    removal
}

fn path(rig: &Rig) -> PathBuf {
    rig.path.with_file_name(journal::NAME)
}

fn lines(rig: &Rig) -> Vec<journal::Entry> {
    std::fs::read(path(rig))
        .unwrap()
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| journal::parse(line).unwrap())
        .collect()
}

#[test]
fn older_database_says_the_waiting_removal_again_before_access_can_return() {
    let mut rig = granted();
    let backup = back_up(&rig);
    let old = revoke(&rig);
    restore(&mut rig, &backup);

    let _ = rig.start();
    let [new]: [Revoke; 1] = rig
        .removals()
        .try_into()
        .expect("the first step must offer one replacement for signing");
    assert_ne!(new.id, old.id);
    assert_eq!(new.cancels, old.cancels);
    assert_eq!(new.computers, old.computers);
    let [first, repeated, ended]: [journal::Entry; 3] = lines(&rig).try_into().unwrap();
    assert_eq!(first.removal_id, old.id);
    assert_eq!(repeated.removal_id, new.id);
    assert!(repeated.record.is_some());
    assert_eq!((ended.removal_id, ended.record), (old.id, None));

    assert!(!rig.has_access(A));
    rig.take_book(&Book::new());
    assert!(!rig.caught_up().paused);
    assert!(
        !rig.has_access(A),
        "catching up alone must not bring the grant back"
    );
}

#[test]
fn restarting_with_the_same_database_does_not_repeat_a_waiting_removal() {
    let mut rig = granted();
    let old = revoke(&rig);
    let bytes = std::fs::read(path(&rig)).unwrap();
    rig.restart();
    assert_eq!(rig.removals(), [old]);
    assert_eq!(std::fs::read(path(&rig)).unwrap(), bytes);
}

#[test]
fn signing_ends_the_line_and_a_backup_before_the_removal_does_not_repeat_it() {
    let mut rig = granted();
    let backup = back_up(&rig);
    let old = revoke(&rig);
    rig.step(FleetCall::Signed { record_id: &old.id });
    let entries = lines(&rig);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].removal_id, old.id);
    assert!(entries[1].record.is_none());
    restore(&mut rig, &backup);
    rig.start();
    assert!(rig.removals().is_empty());
    assert_eq!(lines(&rig), entries);
}

#[test]
fn a_backup_with_the_unsigned_removal_offers_its_original_id() {
    let mut rig = granted();
    let old = revoke(&rig);
    let backup = back_up(&rig);
    rig.step(FleetCall::Signed { record_id: &old.id });
    restore(&mut rig, &backup);
    rig.start();
    assert_eq!(rig.removals().as_slice(), std::slice::from_ref(&old));
    let entries = lines(&rig);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[2].removal_id, old.id);
    assert!(entries[2].record.is_some());
    rig.step(FleetCall::Signed { record_id: &old.id });
    assert!(journal::read(&path(&rig)).unwrap().is_empty());
}

#[test]
fn the_next_fleet_save_ends_the_line_from_a_failed_sql_commit() {
    let rig = granted();
    rig.store().sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TABLE removal_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE removal_child
                 (id INTEGER REFERENCES removal_parent(id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER reject_removal_commit AFTER INSERT ON fleet_revoke_requests
                 BEGIN INSERT INTO removal_child VALUES (7); END;",
        )
    });
    let failure =
        rig.store()
            .apply_fleet_revoke("cannot-commit", &id(1), &row_key(A, PACKAGE), now_ms());
    assert!(failure.is_err());
    let [attempt]: [journal::Entry; 1] = lines(&rig).try_into().unwrap();
    assert!(
        attempt.record.is_some(),
        "the append preceded the failed commit"
    );
    assert!(rig.removals().is_empty());
    // A failed plugin write hides the projected grant until ordinary recovery finishes.
    rig.store().recover_catalog_plugin_grants().unwrap();
    rig.step(FleetCall::Recheck);
    let entries = lines(&rig);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].removal_id, attempt.removal_id);
    assert!(entries[1].record.is_none());
    assert!(rig.removals().is_empty());
    assert!(rig.has_access(A));
}

#[test]
fn a_waiting_removal_stays_in_its_group_until_this_computer_returns() {
    let mut rig = granted();
    let backup = back_up(&rig);
    let old = revoke(&rig);
    restore(&mut rig, &backup);

    let other = Book::new().in_fleet(Some("other-group"));
    rig.book = Some(other.read());
    rig.start();
    assert!(rig.removals().is_empty());
    let [waiting]: [journal::Entry; 1] = lines(&rig).try_into().unwrap();
    assert_eq!(waiting.removal_id, old.id);
    assert!(waiting.record.is_some());

    let returned = rig.take_book(&Book::new());
    assert!(returned.fleet_changed);
    assert!(returned.paused);
    assert!(returned.all_records_wanted);
    let [repeated]: [Revoke; 1] = rig.removals().try_into().unwrap();
    assert_ne!(repeated.id, old.id);
    assert_eq!(repeated.fleet_id, FLEET);
    assert_eq!(repeated.cancels, old.cancels);
    assert_eq!(lines(&rig)[2].removal_id, old.id);
    assert!(lines(&rig)[2].record.is_none());
}

#[test]
fn a_removal_for_a_different_computer_ends_without_being_repeated() {
    let mut rig = granted();
    let backup = back_up(&rig);
    rig.store()
        .fleet_write(|conn| {
            rig.store().remove_from_records_on_conn(
                conn,
                &BTreeSet::from([A.into()]),
                PACKAGE,
                Scope::ThisComputer,
                now_ms(),
            )
        })
        .unwrap();
    let [old]: [Revoke; 1] = rig.removals().try_into().unwrap();
    assert_eq!(old.computers, Computers::Listed(vec![HERE.into()]));
    restore(&mut rig, &backup);
    rig.step(FleetCall::Opened {
        machine_id: Some(ELSEWHERE),
    });
    assert!(rig.removals().is_empty());
    let [_, ended]: [journal::Entry; 2] = lines(&rig).try_into().unwrap();
    assert_eq!((ended.removal_id, ended.record), (old.id, None));
}

#[test]
fn a_damaged_shared_removal_journal_prevents_opening_the_store() {
    let mut rig = granted();
    drop(rig.store.take());
    // Missing `record` is damaged, not an instruction to forget the removal.
    std::fs::write(
        path(&rig),
        format!("{{\"removal_id\":\"{}\",\"at_ms\":1}}\n", id(1)),
    )
    .unwrap();
    let result =
        crate::test_scratch::open_store(&plexus_store_descriptor(rig.path.to_string_lossy()));
    assert!(matches!(result, Err(StoreError::Backend(message)) if message.contains(journal::NAME)));
}

#[test]
fn only_a_checked_delivery_can_end_the_same_removal_without_repeating_it() {
    for checked in [true, false] {
        let mut rig = granted();
        let backup = back_up(&rig);
        let old = revoke(&rig);
        let record = Record::Revoke(old.clone()).canonical_bytes().unwrap();
        let container = by_computer(&record);
        restore(&mut rig, &backup);

        // Put the delivery in the database without updating the journal, as if these files
        // came from different copies. The bytes are identical, but one copy had no keys.
        let book = Book::new().read();
        rig.store().sql_for_test(|conn| {
            let mut document = Document::read(conn)?;
            let moment = FleetMoment {
                book: checked.then_some(&book),
                ..FleetMoment::at(now_ms())
            };
            let step = Guard::new(AnyRow)
                .record_deliver(&document.state, &container, &document.env(moment))
                .unwrap();
            assert!(step.answers.iter().any(|answer| {
                answer.record_id == old.id && (answer.state == AnswerState::Applied) == checked
            }));
            document.state = step.state.unwrap();
            document.save(conn)
        });

        rig.start();
        let offered = rig.removals();
        if checked {
            assert!(offered.is_empty());
            assert_eq!(lines(&rig).len(), 2);
        } else {
            assert_eq!(offered.len(), 1);
            assert_ne!(offered[0].id, old.id);
            assert_eq!(offered[0].cancels, old.cancels);
            assert_eq!(lines(&rig).len(), 3);
        }
        assert!(lines(&rig).last().unwrap().record.is_none());
    }
}
