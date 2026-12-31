//! A permission on the list of "Keep these permissions?" that can't be found: whether it's gone
//! for good, or only until something else is done.

use super::*;
use crate::fleet_guard::PlaceForRecords;
use crate::storage::catalog_plugins::{PluginAccessState, PluginGrantOutcome};
use crate::storage::fleet_guard::{GrantRefused, KeepAnswer};

/// Cedar may use the plugin and one of its tools, both on this computer only, and a card asks
/// whether to keep that.
struct Asked {
    rig: Rig,
    card_no: i64,
    /// What came back signed for the plugin and for its tool, once the person said yes.
    signed: Vec<Vec<u8>>,
}

impl Asked {
    fn new() -> Self {
        let rig = Rig::new();
        // Access is given only to a plugin that has its words from the Catalog.
        rig.sql(
            "UPDATE catalog_plugin_installs
             SET capability_tag='plugin:desk/v1', capability_title='Desk'",
        );
        let granted = rig
            .store
            .grant_catalog_plugin_access(CEDAR, DESK, "manifest-1", "request");
        assert!(matches!(
            granted.unwrap(),
            PluginGrantOutcome::Applied { .. }
        ));
        rig.allow_here("save_issue");
        let place = PlaceForRecords {
            fleet_id: FLEET.into(),
            computers: [HERE.to_owned(), ELSEWHERE.to_owned()].into(),
        };
        let list = rig.store.keep_list(&place, now_ms()).unwrap().unwrap();
        let mut number = 0;
        let draft = rig
            .store
            .keep_draft_card(
                &place,
                &list.wanted(&BTreeMap::new(), 32),
                now_ms(),
                &mut || {
                    number += 1;
                    id(number)
                },
            )
            .unwrap()
            .unwrap();
        rig.store
            .keep_card_filed(draft.card_no, "el_1", now_ms())
            .unwrap();
        assert_eq!(draft.records.len(), 2);
        Self {
            signed: sign_list(&draft.records, &phone()),
            card_no: draft.card_no,
            rig,
        }
    }

    fn say_yes(&self) {
        let signed = self.signed.iter().enumerate();
        let answer = signed.map(|(at, container)| (id(at as u64 + 1), container.clone()));
        self.rig
            .store
            .keep_card_answered(
                self.card_no,
                &KeepAnswer::Approved(answer.collect()),
                now_ms(),
            )
            .unwrap();
    }

    fn take(&self) {
        for grant_id in self.rig.store.keep_to_take().unwrap() {
            let book = self.rig.book.borrow();
            let moment = FleetMoment {
                book: book.as_ref(),
                ..FleetMoment::at(now_ms())
            };
            self.rig
                .store
                .fleet_take_kept(&grant_id, moment)
                .unwrap()
                .unwrap();
        }
    }

    /// What became of the plugin and of its tool.
    fn states(&self) -> Vec<String> {
        let states = std::cell::RefCell::new(Vec::new());
        self.rig.store.sql_for_test(|conn| {
            let mut query = conn.prepare("SELECT state FROM fleet_keep ORDER BY keep_id")?;
            let rows = query.query_map([], |row| row.get(0))?;
            *states.borrow_mut() = rows.collect::<rusqlite::Result<_>>()?;
            Ok(())
        });
        states.into_inner()
    }

    fn may_use(&self) -> bool {
        let state = self.rig.store.catalog_plugin_access_state(CEDAR, DESK);
        state.unwrap() == PluginAccessState::Granted
    }

    fn removed(&self) -> usize {
        self.rig.removals().len()
    }

    fn backup(&self) -> Scratch {
        let backup = Scratch::database("keep-backup");
        rusqlite::Connection::open(self.rig.path.as_ref())
            .unwrap()
            .execute("VACUUM INTO ?1", [backup.to_string_lossy().as_ref()])
            .unwrap();
        backup
    }

    /// Only the database comes back. What lies beside it is from today: the journals, and the
    /// file by which the guard notices that a removal is missing in the store. Without that file
    /// everything from records pauses.
    fn restore(self, backup: Scratch, with_mark: bool) -> Self {
        let Self {
            rig:
                Rig {
                    store,
                    path,
                    book,
                    tap,
                },
            card_no,
            signed,
        } = self;
        drop(store);
        let mark = with_mark.then_some(MARK_FILE);
        let journals = [crate::grant_journal::NAME, crate::rule_journal::NAME];
        for name in journals.into_iter().chain(mark) {
            std::fs::copy(path.with_file_name(name), backup.with_file_name(name)).unwrap();
        }
        let rig = Rig {
            store: open(&backup),
            path: backup,
            book,
            tap,
        };
        let step = rig.step(FleetCall::Opened {
            machine_id: Some(HERE),
        });
        assert!(step.needs_records);
        assert_eq!(step.paused, !with_mark);
        Self {
            rig,
            card_no,
            signed,
        }
    }
}

/// Catches a restore that takes away on every computer what the person had said yes to: the
/// journals end the permissions of this computer in the old store, because they were shared.
#[test]
fn a_restored_store_waits_until_it_has_all_records() {
    for (yes_in_backup, with_mark) in [(false, true), (false, false), (true, true)] {
        let asked = Asked::new();
        let before = asked.backup();
        asked.say_yes();
        let backup = if yes_in_backup {
            asked.backup()
        } else {
            before
        };
        asked.take();
        assert_eq!(asked.states(), ["shared"; 2]);
        // An update that asks for the same gives the access new grants and ends the old ones.
        asked
            .rig
            .install("2", json!(["to", "cc", "bcc", "subject", "body"]));
        assert!(asked.may_use());

        let asked = asked.restore(backup, with_mark);
        assert!(!asked.may_use());
        assert!(!asked.rig.cedar_runs("save_issue"));
        let step = asked.rig.step(FleetCall::Recheck);
        assert!(step.needs_records, "every step says it, not only the first");
        for grant_id in asked.rig.store.keep_to_take().unwrap() {
            let moment = FleetMoment::at(now_ms());
            let taken = asked.rig.store.fleet_take_kept(&grant_id, moment).unwrap();
            assert!(matches!(taken, Err(GrantRefused::CatchingUp)));
        }
        assert_eq!(asked.states(), ["open"; 2]);
        for container in &asked.signed {
            asked.rig.step(FleetCall::Deliver { container });
        }
        asked.rig.caught_up();
        asked.take();
        assert_eq!(asked.states(), ["shared"; 2]);
        assert_eq!(asked.removed(), 0);
        assert!(!asked.rig.step(FleetCall::Recheck).needs_records);
        assert!(asked.may_use());
        assert!(asked.rig.cedar_runs("save_issue"));
    }
}

/// Catches a list that waits for good, and one that forgets what the person takes away while
/// the records are still on their way.
#[test]
fn after_a_restore_what_the_person_took_away_ends_all_the_same() {
    let asked = Asked::new();
    let backup = asked.backup();
    let rule = asked.rig.store.list_target_rules(OWNER, None).unwrap()[0]
        .rule_id
        .clone();
    asked.rig.store.revoke_target_rule(OWNER, &rule).unwrap();

    let asked = asked.restore(backup, true);
    assert_eq!(asked.states(), ["open"; 2]);
    assert!(asked.may_use());
    asked
        .rig
        .store
        .revoke_catalog_plugin_access(CEDAR, DESK, "direct")
        .unwrap();
    asked.rig.step(FleetCall::Recheck);
    assert_eq!(asked.states(), ["ended", "open"]);
    asked.rig.caught_up();
    assert_eq!(asked.states(), ["ended"; 2]);
    // The card was still open. A yes to it now gives nothing back, here or elsewhere.
    asked.say_yes();
    asked.take();
    assert_eq!(asked.removed(), 2);
    assert!(!asked.may_use());
    assert!(!asked.rig.cedar_runs("save_issue"));
}

/// Catches a version of Plexus that can't read a plugin's manifest and takes its access away
/// on every computer.
#[test]
fn a_manifest_that_cant_be_read_ends_nothing() {
    let asked = Asked::new();
    let manifest = |change: &str| {
        asked.rig.sql(&format!(
            "UPDATE app_manifests SET manifest_json=json_set(manifest_json,'$.tier','{change}')
             WHERE key='ck__desk'"
        ));
    };
    manifest("from a later version");
    let access = asked.rig.store.catalog_plugin_access_state(CEDAR, DESK);
    assert!(access.is_err());
    for container in &asked.signed {
        asked.rig.step(FleetCall::Deliver { container });
    }
    assert_eq!(asked.states()[0], "open");
    assert_eq!(asked.removed(), 0);
    manifest("S2");
    asked.rig.step(FleetCall::Recheck);
    assert!(asked.may_use());
    assert_eq!(asked.states(), ["shared"; 2]);
    assert_eq!(asked.removed(), 0);
}

/// While the grants of a plugin are being recovered, nothing may be judged. What the recovery
/// ends has ended for good: nothing brings it back on this computer.
#[test]
fn a_failed_write_decides_nothing_until_its_recovery_is_done() {
    let asked = Asked::new();
    asked.rig.sql(
        "CREATE TABLE test_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE test_child
             (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_removal AFTER DELETE ON catalog_plugin_installs
             BEGIN INSERT INTO test_child VALUES (7); END;",
    );
    let store = &asked.rig.store;
    assert!(store
        .apply_catalog_plugins("remove", &[], &BTreeSet::new())
        .is_err());
    assert!(store.catalog_plugin_awaiting_recovery(CONNECTION));
    asked.say_yes();
    assert!(store
        .fleet_step(FleetCall::Recheck, FleetMoment::at(now_ms()))
        .is_err());
    assert!(store
        .fleet_take_kept(&id(1), FleetMoment::at(now_ms()))
        .is_err());
    assert_eq!(asked.states(), ["open"; 2]);
    assert_eq!(asked.removed(), 0);

    assert_eq!(store.recover_catalog_plugin_grants().unwrap().len(), 1);
    asked.take();
    assert!(!asked.may_use());
    assert_eq!(asked.states(), ["ended", "shared"]);
    assert_eq!(asked.removed(), 1);
}

/// An update is one write, so no step sees the moment between the old grants and the new ones.
#[test]
fn an_update_and_a_start_leave_the_list_as_it_is() {
    let mut asked = Asked::new();
    asked
        .rig
        .install("2", json!(["to", "cc", "bcc", "subject", "body"]));
    asked.rig.step(FleetCall::Recheck);
    assert_eq!(asked.states(), ["open"; 2]);
    let Rig {
        store,
        path,
        book,
        tap,
    } = asked.rig;
    drop(store);
    asked.rig = Rig {
        store: open(&path),
        path,
        book,
        tap,
    };
    let step = asked.rig.step(FleetCall::Opened {
        machine_id: Some(HERE),
    });
    assert!(!step.paused);
    assert!(asked.may_use());
    assert_eq!(asked.states(), ["open"; 2]);
}
