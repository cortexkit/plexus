use super::*;
use crate::storage::fleet_guard::FleetMove;

const DESTINATION: &str = "new-group";
const TOOL: &str = "save_issue";

fn join(rig: &Rig, fleet: &str, checked: bool) -> FleetStep {
    let book = Book::new().in_fleet(Some(fleet)).read();
    *rig.book.borrow_mut() = Some(book);
    rig.store
        .fleet_step_with_move(
            FleetCall::KeyBook {
                machine_id: Some(HERE),
            },
            FleetMoment {
                book: rig.book.borrow().as_ref(),
                ..FleetMoment::at(now_ms())
            },
            None,
            FleetMove {
                account_move_asked: checked,
                sign_ins: Some(&[]),
            },
        )
        .unwrap()
        .unwrap()
}

fn noted(rig: &Rig, kind: &str) -> i64 {
    rig.store.sql_for_test(|conn| {
        conn.query_row(
            "SELECT count(*) FROM fleet_left WHERE kind=?1",
            [kind],
            |row| row.get(0),
        )
    })
}

fn has_plugin(rig: &Rig) -> bool {
    rig.store.catalog_plugin_access_state(CEDAR, DESK).unwrap()
        == crate::storage::catalog_plugins::PluginAccessState::Granted
}

fn shared() -> Rig {
    let rig = Rig::new();
    assert_eq!(rig.sign(1, vec![rig.may_use(CEDAR)]), "applied");
    assert_eq!(rig.sign(2, vec![rig.tool(CEDAR, TOOL)]), "applied");
    assert!(has_plugin(&rig));
    assert!(rig.cedar_runs(TOOL));
    rig
}

fn restart(rig: Rig) -> Rig {
    let Rig {
        store, path, tap, ..
    } = rig;
    drop(store);
    let rig = Rig {
        store: open(&path),
        path,
        book: RefCell::default(),
        tap,
    };
    rig.step(FleetCall::Opened {
        machine_id: Some(HERE),
    });
    rig
}

#[test]
fn returning_to_the_same_group_uses_catch_up_not_the_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (1, 1));
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
    assert!(join(&rig, FLEET, true).paused);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (0, 0));
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
    rig.caught_up();
    assert!(has_plugin(&rig) && rig.cedar_runs(TOOL));
    assert_eq!(rig.listed().len(), 1);
}

#[test]
fn a_new_group_without_the_capability_discards_only_the_noted_allows() {
    let rig = shared();
    rig.join(None);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (1, 1));
    join(&rig, DESTINATION, false);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (0, 0));
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn a_new_group_with_the_capability_can_use_the_note_after_an_ordinary_restart() {
    let rig = shared();
    rig.join(None);
    let rig = restart(rig);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
    join(&rig, DESTINATION, true);
    assert!(has_plugin(&rig) && rig.cedar_runs(TOOL));
    assert!(rig.listed().is_empty(), "the allow became local");
    let rig = restart(rig);
    assert!(
        has_plugin(&rig) && rig.cedar_runs(TOOL),
        "old journal entries don't revoke the new grants or rule"
    );
}

#[test]
fn restoring_an_earlier_store_drops_the_allow_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "allow"), 1);
    std::fs::remove_file(rig.path.with_file_name(MARK_FILE)).unwrap();
    let rig = restart(rig);
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn a_tool_changed_while_there_was_no_group_is_not_allowed_again() {
    let rig = shared();
    rig.join(None);
    rig.list_tool(TOOL, "sha256:changed", false);
    join(&rig, DESTINATION, true);
    assert!(has_plugin(&rig));
    assert!(!rig.cedar_runs(TOOL));
}

#[test]
fn switching_off_the_plugin_while_there_is_no_group_erases_its_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "access"), 1);
    rig.store
        .revoke_catalog_plugin_access(CEDAR, DESK, OWNER)
        .unwrap();
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (0, 0));
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn uninstalling_then_reinstalling_the_plugin_does_not_restore_the_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "access"), 1);
    rig.store
        .apply_catalog_plugins("remove", &[], &BTreeSet::new())
        .unwrap();
    rig.install("2", json!(["to", "cc", "bcc", "subject", "body"]));
    rig.list_tool(TOOL, SCHEMA, false);
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn retiring_then_unretiring_a_fonso_does_not_restore_the_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "access"), 1);
    rig.store.set_fleet_agent_retired(CEDAR, true).unwrap();
    rig.store.set_fleet_agent_retired(CEDAR, false).unwrap();
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn remove_permissions_at_null_erases_only_the_named_note_row() {
    let rig = shared();
    let row = rig.listed().into_iter().next().unwrap();
    rig.join(None);
    assert_eq!(noted(&rig, "allow"), 1);
    assert!(rig
        .remove_everywhere(&row, 2, &row_key(CEDAR, DESK))
        .1
        .is_none());
    join(&rig, DESTINATION, true);
    assert!(has_plugin(&rig));
    assert!(!rig.cedar_runs(TOOL));
}

#[test]
fn a_failed_leave_rolls_back_both_the_note_and_the_live_permissions() {
    let rig = shared();
    rig.sql(
        "CREATE TRIGGER refuse_departure BEFORE INSERT ON fleet_left
        BEGIN SELECT RAISE(ABORT, 'could not save departure'); END;",
    );
    let book = Book::new().in_fleet(None).read();
    let failure = rig
        .store
        .fleet_step(
            FleetCall::KeyBook {
                machine_id: Some(HERE),
            },
            FleetMoment {
                book: Some(&book),
                ..FleetMoment::at(now_ms())
            },
        )
        .unwrap_err();
    assert!(failure.to_string().contains("could not save departure"));
    assert_eq!(
        rig.store.fleet_last_group().unwrap().as_deref(),
        Some(FLEET)
    );
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (0, 0));
    assert!(has_plugin(&rig) && rig.cedar_runs(TOOL));

    rig.sql("DROP TRIGGER refuse_departure;");
    rig.join(None);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (1, 1));
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
    join(&rig, DESTINATION, true);
    assert!(has_plugin(&rig) && rig.cedar_runs(TOOL));
}

#[test]
fn a_failed_arrival_does_not_consume_the_note() {
    let rig = shared();
    rig.join(None);
    rig.sql(
        "CREATE TRIGGER refuse_arrival BEFORE INSERT ON target_rules WHEN NEW.effect='allow'
        BEGIN SELECT RAISE(ABORT, 'could not save carried rule'); END;",
    );
    let book = Book::new().in_fleet(Some(DESTINATION)).read();
    let failure = rig
        .store
        .fleet_step_with_move(
            FleetCall::KeyBook {
                machine_id: Some(HERE),
            },
            FleetMoment {
                book: Some(&book),
                ..FleetMoment::at(now_ms())
            },
            None,
            FleetMove {
                account_move_asked: true,
                sign_ins: Some(&[]),
            },
        )
        .unwrap_err();
    assert!(failure.to_string().contains("could not save carried rule"));
    assert_eq!(rig.store.fleet_last_group().unwrap(), None);
    assert_eq!((noted(&rig, "access"), noted(&rig, "allow")), (1, 1));
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));

    rig.sql("DROP TRIGGER refuse_arrival;");
    join(&rig, DESTINATION, true);
    assert!(has_plugin(&rig) && rig.cedar_runs(TOOL));
}

#[test]
fn a_group_change_written_by_an_older_version_invalidates_the_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "access"), 1);
    rig.sql("UPDATE fleet_guard SET fleet_id='elsewhere'; UPDATE fleet_guard SET fleet_id=NULL;");
    assert_eq!(noted(&rig, "access"), 0);
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}

#[test]
fn a_guard_deleted_by_an_older_version_does_not_leave_a_note() {
    let rig = shared();
    rig.join(None);
    assert_eq!(noted(&rig, "access"), 1);
    rig.sql("DELETE FROM fleet_guard;");
    assert_eq!(noted(&rig, "access"), 0);
    join(&rig, DESTINATION, true);
    assert!(!has_plugin(&rig) && !rig.cedar_runs(TOOL));
}
