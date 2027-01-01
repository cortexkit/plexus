use std::sync::atomic::Ordering;

use rusqlite::{Connection, OptionalExtension};

use super::*;
use crate::test_scratch::{open_store, Scratch};

struct Fixture {
    _scratch: Scratch,
    data: PathBuf,
    undo: PathBuf,
    storage: StorageDescriptor,
    files: Files,
    backup: Backup,
}

impl Fixture {
    fn new() -> Self {
        let scratch = Scratch::directory("restore");
        let data = scratch.path().join("data");
        let root = scratch.path().join("handoff");
        let undo = scratch.path().join("undo");
        fs::create_dir(&data).unwrap();
        fs::create_dir(&root).unwrap();
        fs::create_dir(&undo).unwrap();
        let root = root.canonicalize().unwrap();
        let entry = root.join("database-entry");
        fs::create_dir(&entry).unwrap();
        let files = Files::from_catalog("store.db", &restore_data::JOURNALS).unwrap();
        let storage = destination(&data, &files).unwrap();
        let source = destination(&entry, &files).unwrap();
        for (descriptor, label) in [(&storage, "existing"), (&source, "from-old-user")] {
            let store = open_store(descriptor).unwrap();
            store.sql_for_test(|conn| {
                conn.execute_batch("CREATE TABLE fixture (label TEXT NOT NULL)")?;
                conn.execute("INSERT INTO fixture VALUES (?1)", [label])
            });
        }
        let backup = Backup {
            root,
            run: "ab123456789012345678901234567890".into(),
            computer_name: "Old computer".into(),
            machine_id: "old-machine".into(),
            made_at_ms: 10,
            this_computer: false,
            undo: Some(undo.clone()),
            may_replace_unreadable: false,
            sources: files
                .backup
                .iter()
                .map(|name| (name.clone(), entry.join(name)))
                .collect(),
        };
        Self {
            _scratch: scratch,
            data,
            undo,
            storage,
            files,
            backup,
        }
    }

    fn live(&self) -> PathBuf {
        self.data.join(&self.files.database)
    }
    fn original(&self) -> &Path {
        &self.backup.sources[&self.files.database]
    }

    fn apply(&self, check: bool, cut: usize) -> Result<Outcome, Error> {
        apply(
            &self.storage,
            &self.files,
            &self.backup,
            check,
            work(cut),
            || Ok(()),
        )
    }

    fn undo(&self, cut: usize) -> Result<Outcome, Error> {
        undo(&self.storage, &self.files, &self.undo, work(cut))
    }

    fn live_files(&self) -> BTreeMap<String, Vec<u8>> {
        self.files
            .live
            .iter()
            .filter_map(|name| {
                fs::read(self.data.join(name))
                    .ok()
                    .map(|bytes| (name.clone(), bytes))
            })
            .collect()
    }

    /// Every file that can lie beside the database. With these contents SQLite can't read it,
    /// so replacing it needs the person's yes.
    fn old_sidecars(&mut self) {
        self.backup.may_replace_unreadable = true;
        for name in [
            "store.db-wal",
            "store.db-shm",
            "store.db-journal",
            "fleet-guard.mark",
        ] {
            fs::write(self.data.join(name), name).unwrap();
        }
        fs::write(self.data.join("engram-catalog.json"), "catalog").unwrap();
    }
}

fn work(cut: usize) -> Work {
    let work = Work::new(|| {});
    work.cut.store(cut, Ordering::SeqCst);
    work
}

fn label(path: &Path) -> String {
    let url = reqwest::Url::from_file_path(path).unwrap();
    Connection::open_with_flags(
        format!("{url}?immutable=1"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap()
    .query_row("SELECT label FROM fixture", [], |row| row.get(0))
    .unwrap()
}

#[test]
fn restore_check_and_place_do_not_change_the_handoff() {
    let f = Fixture::new();
    let original = fs::read(f.original()).unwrap();
    let here = f.live_files();
    assert!(matches!(f.apply(true, 0), Ok(Outcome::WouldPlace(_))));
    assert_eq!(f.live_files(), here);
    assert!(!f.data.join(READY).exists());
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    assert_eq!(label(&f.live()), "from-old-user");
    assert_eq!(fs::read(f.original()).unwrap(), original);
    assert!(!f.data.join(READY).exists());
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    assert!(matches!(f.undo(0), Ok(Outcome::Undone(_))));
    assert_eq!(f.live_files(), here);
    assert!(matches!(f.undo(0), Ok(Outcome::Nothing)));
}

#[test]
fn restore_cut_at_every_install_move_recovers_with_undo_or_by_hand() {
    for service in [false, true] {
        let mut initial = Fixture::new();
        initial.old_sidecars();
        let moves = initial.live_files().len() + initial.files.backup.len();
        for cut in 1..=moves {
            let mut f = Fixture::new();
            if !service {
                f.backup.undo = None;
            }
            f.old_sidecars();
            let here = f.live_files();
            assert!(matches!(f.apply(false, cut), Err(Error::Cut)), "cut {cut}");
            if service {
                let cut_state = f.live_files();
                assert!(
                    matches!(f.apply(false, 0), Err(Error::EarlierTry)),
                    "cut {cut}"
                );
                assert_eq!(f.live_files(), cut_state, "cut {cut}");
                assert!(matches!(f.undo(0), Ok(Outcome::Undone(_))), "cut {cut}");
                assert_eq!(f.live_files(), here, "cut {cut}");
                fs::remove_dir_all(&f.undo).unwrap();
                fs::create_dir(&f.undo).unwrap();
            }
            let Ok(Outcome::Placed(_, undo_folder)) = f.apply(false, 0) else {
                panic!("expected a new placement after cut {cut}");
            };
            if !service {
                let first = f.data.join(format!("before-restore-{}", f.backup.run));
                assert_ne!(undo_folder, first);
                assert!(first.join("taken-back").is_dir());
            }
            assert_eq!(label(&f.live()), "from-old-user", "cut {cut}");
            for name in [
                "store.db-wal",
                "store.db-shm",
                "store.db-journal",
                "fleet-guard.mark",
            ] {
                assert!(!f.data.join(name).exists(), "cut {cut}: {name}");
            }
            assert_eq!(
                fs::read(f.data.join("engram-catalog.json")).unwrap(),
                b"catalog"
            );
            assert!(matches!(
                undo(&f.storage, &f.files, &undo_folder, work(0)),
                Ok(Outcome::Undone(_))
            ));
            let mut here = here;
            let mark = here.remove(FLEET_MARK).unwrap();
            assert_eq!(fs::read(undo_folder.join(FLEET_MARK)).unwrap(), mark);
            assert_eq!(f.live_files(), here, "cut {cut}");
        }
    }
}

#[test]
fn restore_cut_at_every_undo_operation_puts_back_the_previous_files() {
    let mut initial = Fixture::new();
    initial.old_sidecars();
    let operations = initial.live_files().len() + initial.files.backup.len() - 1;
    for cut in 1..=operations {
        let mut f = Fixture::new();
        f.old_sidecars();
        let mut here = f.live_files();
        let mark = here.remove(FLEET_MARK).unwrap();
        assert!(matches!(f.undo(0), Ok(Outcome::Nothing)));
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        assert!(matches!(f.undo(cut), Err(Error::Cut)), "cut {cut}");
        assert!(matches!(f.undo(0), Ok(Outcome::Undone(_))), "cut {cut}");
        assert_eq!(f.live_files(), here, "cut {cut}");
        assert_eq!(
            fs::read(f.undo.join(FLEET_MARK)).unwrap(),
            mark,
            "cut {cut}"
        );
    }
}

fn legacy_undo_record(f: &Fixture) {
    let record = f.undo.join("undo.json");
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let state = state.as_object_mut().unwrap();
    for field in ["placed_lengths", "aside_done", "carried_journals"] {
        state.remove(field).unwrap();
    }
    fs::write(record, serde_json::to_vec(state).unwrap()).unwrap();
}

#[test]
fn restore_undo_keeps_last_word_from_journal() {
    let path = crate::restriction_journal::NAME;
    let line = |restriction: serde_json::Value, at_ms| {
        serde_json::json!({"kind":"policy", "subject":{
            "principal":"direct", "connection_id":"fixture", "connection_created_at_ms":null,
            "action_selector":"read"}, "restriction":restriction, "at_ms":at_ms})
        .to_string()
            + "\n"
    };
    let block = line(serde_json::json!({"effect":"block", "expires_at":null}), 1);
    let lift = line(serde_json::Value::Null, 2);
    for legacy in [false, true] {
        let f = Fixture::new();
        fs::write(f.data.join(path), &block).unwrap();
        fs::write(&f.backup.sources[path], &block).unwrap();
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        let placed = fs::read_to_string(f.data.join(path)).unwrap();
        assert_eq!(placed, block);
        fs::write(f.data.join(path), format!("{placed}{lift}{block}")).unwrap();
        if legacy {
            legacy_undo_record(&f);
        }
        assert!(matches!(
            f.undo(0),
            Ok(Outcome::Undone(Undo {
                carried_journals: true,
                ..
            }))
        ));
        assert_eq!(
            fs::read_to_string(f.data.join(path)).unwrap(),
            format!("{block}{lift}{block}"),
            "legacy: {legacy}"
        );
    }
}

#[test]
fn restore_undo_cut_repeats_journal_and_usage_carry_over() {
    const OLD: &[u8] = b"{\"principal\":\"direct\",\"grant_id\":\"old\",\"revoked_at_ms\":1}\n";
    const BACKUP: &[u8] =
        b"{\"principal\":\"direct\",\"grant_id\":\"backup\",\"revoked_at_ms\":2}\n";
    const NEW: &[u8] = b"{\"principal\":\"direct\",\"grant_id\":\"new\",\"revoked_at_ms\":3}\n";
    let name = "grant-revocations.jsonl";
    for legacy in [false, true] {
        // Use the files on disk to count every move in the first two parts of undo.
        // Carry over then replaces one journal and commits one outbox transaction.
        for cut in 1.. {
            let f = Fixture::new();
            fs::write(f.data.join(name), OLD).unwrap();
            fs::write(&f.backup.sources[name], BACKUP).unwrap();
            let old_count = f.live_files().len();
            assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
            let after = [BACKUP, OLD, b"{broken}\n", NEW].concat();
            fs::write(f.data.join(name), &after).unwrap();
            let live = Connection::open(f.live()).unwrap();
            live.execute(
                "INSERT INTO usage_outbox(producer_ref,params_json,next_attempt_at_ms,failures)
                 VALUES ('new-search','{}',123,2)",
                [],
            )
            .unwrap();
            drop(live);
            fs::write(f.data.join("fleet-guard.mark"), b"new marker").unwrap();
            let archived = f.live_files();
            if cut > old_count + archived.len() + 2 {
                break;
            }
            if legacy {
                legacy_undo_record(&f);
            }
            let case = format!("legacy {legacy}, cut {cut}");
            assert!(matches!(f.undo(cut), Err(Error::Cut)), "{case}");
            assert!(
                matches!(
                    f.undo(0),
                    Ok(Outcome::Undone(Undo {
                        carried_journals: true,
                        sent_unreadable: false
                    }))
                ),
                "{case}"
            );
            assert_eq!(label(&f.live()), "existing", "{case}");
            let expected = if legacy {
                [OLD, BACKUP, OLD, NEW].concat()
            } else {
                [OLD, OLD, NEW].concat()
            };
            assert_eq!(fs::read(f.data.join(name)).unwrap(), expected, "{case}");
            for (file, bytes) in archived {
                assert_eq!(
                    fs::read(f.undo.join("taken-back").join(&file)).unwrap(),
                    bytes,
                    "{case}: {file}"
                );
            }
            assert!(!f.data.join("fleet-guard.mark").exists(), "{case}");
            let reports = read_only(&f.live())
                .query_row(
                    "SELECT count(*), producer_ref, next_attempt_at_ms, failures FROM usage_outbox",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(reports, (1, "new-search".into(), 123, 2), "{case}");
            assert!(matches!(f.undo(0), Ok(Outcome::Nothing)), "{case}");
        }
    }
}

#[test]
fn restore_undo_returns_old_files_even_when_new_store_is_unreadable() {
    let f = Fixture::new();
    let here = f.live_files();
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    fs::write(f.live(), b"damaged store").unwrap();
    assert!(matches!(
        f.undo(0),
        Ok(Outcome::Undone(Undo {
            carried_journals: false,
            sent_unreadable: true
        }))
    ));
    assert_eq!(f.live_files(), here);
    assert_eq!(
        fs::read(f.undo.join("taken-back/store.db")).unwrap(),
        b"damaged store"
    );
}

/// A module may ask for the same GitHub write again. Without the receipt, the bot would write a
/// second comment.
#[test]
fn a_github_write_stays_known_through_a_restore_and_its_undo() {
    let f = Fixture::new();
    let write = |path: &Path, nonce: &str, state: &str, updated_at: i64| {
        Connection::open(path)
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO github_bot_receipt(agent_id,request_nonce,
                     request_fingerprint,state,effects,outcome,created_at,updated_at)
                 VALUES ('agent',?1,'fingerprint',?2,'[]','{\"id\":1}',1,?3)",
                rusqlite::params![nonce, state, updated_at],
            )
            .unwrap();
    };
    let known = |path: &Path| -> Vec<(String, String)> {
        read_only(path)
            .prepare("SELECT request_nonce, state FROM github_bot_receipt ORDER BY request_nonce")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let rows = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
        rows.iter()
            .map(|(a, b)| ((*a).into(), (*b).into()))
            .collect()
    };
    write(f.original(), "both", "pending", 1);
    write(f.original(), "older", "completed", 1);
    write(&f.live(), "both", "completed", 2);
    write(&f.live(), "after the backup", "outcome_unknown", 2);
    write(&f.live(), "asks a person", "pending_approval", 2);

    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    let restored = [
        ("after the backup", "outcome_unknown"),
        ("both", "completed"),
        ("older", "completed"),
    ];
    assert_eq!(known(&f.live()), rows(&restored));

    write(&f.live(), "after the restore", "completed", 3);
    assert!(matches!(
        f.undo(0),
        Ok(Outcome::Undone(Undo {
            sent_unreadable: false,
            ..
        }))
    ));
    assert_eq!(label(&f.live()), "existing");
    let mut all = rows(&restored);
    all.insert(1, ("after the restore".into(), "completed".into()));
    all.insert(2, ("asks a person".into(), "pending_approval".into()));
    assert_eq!(known(&f.live()), all);
}

#[test]
fn an_unreadable_store_is_only_replaced_when_the_person_agreed() {
    let mut f = Fixture::new();
    fs::write(f.live(), b"damaged store").unwrap();
    let here = f.live_files();
    assert!(matches!(f.apply(true, 0), Ok(Outcome::WouldPlace(_))));
    assert!(matches!(f.apply(false, 0), Err(Error::HereUnreadable)));
    assert_eq!(f.live_files(), here);
    f.backup.may_replace_unreadable = true;
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    assert_eq!(label(&f.live()), "from-old-user");
}

/// A database that is gone or empty isn't "nothing here" while its log still
/// holds data: the person is asked as for any other that can't be read.
#[test]
fn a_log_without_its_database_is_only_replaced_when_the_person_agreed() {
    for empty in [false, true] {
        let mut f = Fixture::new();
        fs::remove_file(f.live()).unwrap();
        if empty {
            fs::write(f.live(), b"").unwrap();
        }
        fs::write(f.data.join("store.db-wal"), b"the newest data").unwrap();
        let here = f.live_files();
        assert!(matches!(f.apply(false, 0), Err(Error::HereUnreadable)));
        assert_eq!(f.live_files(), here);
        f.backup.may_replace_unreadable = true;
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        assert_eq!(label(&f.live()), "from-old-user");
        assert!(!f.data.join("store.db-wal").exists());
    }
}

#[test]
fn restore_can_retry_if_power_went_out_before_the_first_undo_record() {
    let f = Fixture::new();
    let here = f.live_files();
    fs::write(f.undo.join(".restore-512-0.tmp"), b"{\"version\":").unwrap();
    assert!(matches!(f.undo(0), Ok(Outcome::Nothing)));
    assert_eq!(f.live_files(), here);
    assert!(matches!(f.apply(false, 0), Err(Error::EarlierTry)));
    fs::remove_file(f.undo.join(".restore-512-0.tmp")).unwrap();
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    assert!(matches!(f.undo(0), Ok(Outcome::Undone(_))));
    assert_eq!(f.live_files(), here);
}

#[test]
fn restore_service_requires_a_previous_try_to_be_taken_back_even_with_no_database_to_place() {
    let mut f = Fixture::new();
    assert!(matches!(f.apply(false, 1), Err(Error::Cut)));
    f.backup.sources.remove("store.db");
    assert!(matches!(f.apply(false, 0), Err(Error::EarlierTry)));
}

#[test]
fn restore_refuses_a_later_schema_and_a_cut_record_without_writing() {
    let f = Fixture::new();
    let here = f.live_files();
    let db = Connection::open(f.original()).unwrap();
    db.pragma_update(None, "user_version", 300).unwrap();
    drop(db);
    assert!(matches!(f.apply(false, 0), Err(Error::UpdateRequired)));
    assert_eq!(f.live_files(), here);
    let db = Connection::open(f.original()).unwrap();
    db.pragma_update(None, "user_version", 0).unwrap();
    drop(db);
    fs::write(
        &f.backup.sources["grant-revocations.jsonl"],
        b"{\"principal\":\n",
    )
    .unwrap();
    assert!(matches!(f.apply(false, 0), Err(Error::DamagedBackup)));
    assert_eq!(f.live_files(), here);
    assert!(!f.data.join(READY).exists());
}

#[test]
fn restore_same_computer_keeps_live_revocations_and_repairs_each_tail() {
    let first = br#"{"principal":"direct","grant_id":"grant_a","revoked_at_ms":1}"#;
    let second = br#"{"principal":"direct","grant_id":"grant_b","revoked_at_ms":2}"#;
    for (backup_torn, live_torn) in [(true, false), (false, true), (true, true), (false, false)] {
        let mut f = Fixture::new();
        f.backup.this_computer = true;
        let name = "grant-revocations.jsonl";
        let with_tail = |record: &[u8], torn| {
            if torn {
                [record, b"\n{\"principal\":"].concat()
            } else {
                record.to_vec()
            }
        };
        let backup = with_tail(first, backup_torn);
        let here = with_tail(second, live_torn);
        fs::write(&f.backup.sources[name], &backup).unwrap();
        fs::write(f.data.join(name), &here).unwrap();
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        assert_eq!(
            fs::read(f.data.join(name)).unwrap(),
            [first.as_slice(), b"\n", second, b"\n"].concat()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(f.data.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(fs::read(&f.backup.sources[name]).unwrap(), backup);
        assert!(matches!(f.undo(0), Ok(Outcome::Undone(_))));
        assert_eq!(fs::read(f.data.join(name)).unwrap(), here);
    }
}

#[test]
fn restore_does_not_change_a_held_store() {
    let f = Fixture::new();
    let _lease = acquire_store_lease(&f.storage).unwrap();
    assert!(matches!(f.apply(true, 0), Err(Error::InUse)));
    assert!(matches!(f.apply(false, 0), Err(Error::InUse)));
    assert!(matches!(f.undo(0), Err(Error::InUse)));
}

#[test]
fn restore_keeps_readable_live_revocations_after_a_damaged_line() {
    let mut f = Fixture::new();
    f.backup.this_computer = true;
    let source = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
    source
        .create_connection("direct", "fixture", "test")
        .unwrap();
    for grant_id in ["early", "later"] {
        source
            .insert_grant(&crate::storage::GrantInput {
                grant_id: grant_id.into(),
                principal: "direct".into(),
                connection_id: "fixture".into(),
                grantee_principal: "user".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["read".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
    }
    drop(source);
    let name = "grant-revocations.jsonl";
    let damage = concat!(
        "{\"principal\":\"direct\",\"grant_id\":\"early\",\"revoked_at_ms\":1}\n",
        "{\"principal\":\n",
        "{\"principal\":\"direct\",\"grant_id\":\"later\",\"revoked_at_ms\":3}\n",
    );
    fs::write(f.data.join(name), damage).unwrap();
    let Ok(Outcome::WouldPlace(check)) = f.apply(true, 0) else {
        panic!("expected a plan")
    };
    assert!(check.here_unreadable);
    assert_eq!(fs::read_to_string(f.data.join(name)).unwrap(), damage);
    let Ok(Outcome::Placed(placed, undo)) = f.apply(false, 0) else {
        panic!("expected restore")
    };
    assert!(placed.here_unreadable);
    let db = read_only(&f.live());
    let revocations: Vec<String> = db
        .prepare("SELECT grant_id FROM grant_revocations ORDER BY grant_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(revocations, ["early", "later"]);
    assert_eq!(fs::read_to_string(undo.join(name)).unwrap(), damage);
}

#[test]
fn restore_by_hand_uses_a_new_undo_folder_after_each_finished_placement() {
    let mut f = Fixture::new();
    f.backup.undo = None;
    let Ok(Outcome::Placed(_, first)) = f.apply(false, 0) else {
        panic!("expected first placement")
    };
    let db = Connection::open(f.live()).unwrap();
    db.execute("UPDATE fixture SET label='work done later'", [])
        .unwrap();
    drop(db);
    assert!(matches!(f.apply(true, 0), Ok(Outcome::WouldPlace(_))));
    assert_eq!(label(&f.live()), "work done later");
    let Ok(Outcome::Placed(_, second)) = f.apply(false, 0) else {
        panic!("expected second placement")
    };
    assert_eq!(
        second.file_name().unwrap().to_string_lossy(),
        format!("{}-2", first.file_name().unwrap().to_string_lossy())
    );
    assert_eq!(label(&f.live()), "from-old-user");
    assert_eq!(label(&first.join("store.db")), "existing");
    assert!(matches!(
        undo(&f.storage, &f.files, &second, work(0)),
        Ok(Outcome::Undone(_))
    ));
    assert_eq!(label(&f.live()), "work done later");
}

#[test]
fn restore_counts_bot_restrictions_but_not_automatic_allow_policies() {
    let f = Fixture::new();
    for db in [&f.live(), f.original()] {
        let store = open_store(&plexus_store_descriptor(db.to_str().unwrap())).unwrap();
        for id in ["bot", "normal"] {
            store
                .insert_connection("direct", id, "test", "active", &serde_json::json!({}))
                .unwrap();
            store
                .set_policy("direct", id, "read", "allow", None)
                .unwrap();
        }
        store
            .set_policy("direct", "bot", "post", "ask_first", None)
            .unwrap();
        store
            .set_policy("direct", "bot", "delete", "block", None)
            .unwrap();
        // Each of a bot's own rules stands there for its Fonso, too.
        store
            .set_policy("agent", "bot", "read", "allow", None)
            .unwrap();
        store.sql_for_test(|conn| conn.execute_batch(
            "INSERT INTO github_app_handle(app_handle_id,agent_id,app_id,credential_reference,status,connection_principal,connection_id)
             VALUES ('bot-handle','agent',1,'github_app:agent','enabled','direct','bot');"
        ));
    }
    let Ok(Outcome::WouldPlace(check)) = f.apply(true, 0) else {
        panic!("expected a plan")
    };
    let expected = Counts {
        connections: Some(1),
        permissions: Some(3),
    };
    assert_eq!(check.here_now, expected);
    assert_eq!(check.comes_back, expected);
    let Ok(Outcome::Placed(placed, _)) = f.apply(false, 0) else {
        panic!("expected a restore")
    };
    assert_eq!(placed.comes_back, expected);
}

fn read_only(path: &Path) -> Connection {
    let url = reqwest::Url::from_file_path(path).unwrap();
    Connection::open_with_flags(
        format!("{url}?immutable=1"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap()
}

#[test]
fn restore_undo_keeps_a_revocation_and_paid_search() {
    let f = Fixture::new();
    for db in [&f.live(), f.original()] {
        let store = open_store(&plexus_store_descriptor(db.to_str().unwrap())).unwrap();
        store
            .create_connection("direct", "fixture", "test")
            .unwrap();
        store
            .insert_grant(&crate::storage::GrantInput {
                grant_id: "same-grant".into(),
                principal: "direct".into(),
                connection_id: "fixture".into(),
                grantee_principal: "user".into(),
                risk_ceiling: "read".into(),
                action_selectors: vec!["read".into()],
                authority_kind: "invoke".into(),
                expires_at: None,
            })
            .unwrap();
    }
    let journal = f.data.join(crate::grant_journal::NAME);
    fs::remove_file(&journal).unwrap();
    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    let store = open_store(&f.storage).unwrap();
    assert!(store.revoke_grant("direct", "same-grant").unwrap());
    let report = crate::usage::Report::request("paid-search", "example", "web-search", 20, None);
    store.write_usage_and_audit(&report, |_| Ok(())).unwrap();
    drop(store);

    assert!(f.undo(0).is_ok());
    assert!(journal.is_file());
    assert_eq!(label(&f.live()), "existing");
    let store = open_store(&f.storage).unwrap();
    assert!(
        !store.revoke_grant("direct", "same-grant").unwrap(),
        "undo brought back a grant that was revoked"
    );
    let pending = store.pending_usage(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].producer_ref, "paid-search");
    assert_eq!(
        pending[0].params_json,
        serde_json::to_string(&report).unwrap()
    );
}

#[test]
fn restore_rests_requests_and_keeps_paid_searches_and_local_decisions() {
    for this_computer in [true, false] {
        let mut f = Fixture::new();
        f.backup.this_computer = this_computer;
        let source = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
        source
            .insert_connection(
                "direct",
                "fixture",
                "test",
                "active",
                &serde_json::json!({}),
            )
            .unwrap();
        source.observe_role_generation("fixture", 8).unwrap();
        let query = "INSERT INTO usage_outbox(producer_ref,params_json) VALUES ('old','{}'), ('both','{}');";
        source.sql_for_test(|conn| conn.execute_batch(query));
        source.sql_for_test(|conn| conn.execute_batch(
            "INSERT INTO action_requests(request_id,principal,connection_id,action,args_snapshot,schema_hash,
                                         requester,status,expires_at,created_at_ms)
               VALUES ('question','direct','fixture','read','{}','hash','agent','pending',100,1),
                      ('dispatch','direct','fixture','read','{}','hash','agent','approved',100,1),
                      ('denied','direct','fixture','read','{}','hash','agent','denied',100,1);
             INSERT INTO held_program_calls(carrier,call_key,principal,request_id,tool,scope_owner,scope_ref,
                                            scope_epoch,agent_id,scope_owner_authorized,run_id,held_at_ms)
               VALUES ('program','call','direct','dispatch','read','agent','run',1,'agent',1,'old-run',1);
             INSERT INTO cards_to_close(elicitation_id,scope_owner,scope_ref,scope_epoch,approved,ends_at_ms)
               VALUES ('old-card','agent','run',1,0,100);
             INSERT INTO web_search_card_wait VALUES ('spend-card','agent','{}','agent','spent',1,10,5,'in_flight');
             INSERT INTO access_requests(principal,connection_id,request_id,credential_id,resource,missing,challenged,card_id,created_at_ms)
               VALUES ('direct','fixture','more','key','','[]','[]','more-card',1);
             INSERT INTO access_request_askers VALUES ('more','agent','grant','read','[]','notice');
             INSERT INTO access_notices VALUES ('more','agent','plugin','grant',0,'[]',1);
             INSERT INTO access_asks_off VALUES ('direct','fixture');
             INSERT INTO removal_reports VALUES ('taken',1,'{\"id\":1,\"by\":{}}',1,0);
             INSERT INTO given_reports VALUES ('given',1,'{\"id\":1,\"by\":{}}',1,0);
             INSERT INTO access_declines VALUES ('direct','fixture','permission','scope',1);
             INSERT INTO federated_rows VALUES
               ('plxf_allow','peer','pair','fonso','selector-a','agent','identity','direct','fixture','read',NULL,'Peer','allow',1,'card-a','[]'),
               ('plxf_deny','peer','pair','fonso','selector-b','agent','identity','direct','fixture','read',NULL,'Peer','deny',1,'card-b','[]');
             INSERT INTO federated_card_records(standing_choices_offered,id,peer_fingerprint,pairing_id,peer_class,
                    claim_kind,canonical_claim_identity,owner_principal,subject,action,args_digest,selector,scope,filed_scope_json,state)
               VALUES (1,'pending','peer','pair','fonso','agent','identity','direct','fixture','read','args','selector','read','{}','pending');"
        ));
        drop(source);
        let current = open_store(&f.storage).unwrap();
        current.sql_for_test(|conn| conn.execute_batch(
            "INSERT INTO usage_outbox(producer_ref,params_json) VALUES ('current','{}'), ('both','{}');"
        ));
        drop(current);
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        let live = read_only(&f.live());
        for id in ["question", "dispatch"] {
            let actual: (String, String) = live
                .query_row(
                    "SELECT status,settled_outcome FROM action_requests WHERE request_id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(actual, ("expired".into(), "restored".into()));
        }
        for (table, expected) in [
            ("held_program_calls", 0),
            ("late_results", 0),
            ("cards_to_close", 0),
            ("web_search_card_wait", 0),
            ("access_requests", 0),
            ("access_request_askers", 0),
            ("access_card_closings", 0),
            ("access_notices", 0),
            ("access_asks_off", 1),
            ("access_declines", 1),
            ("federated_rows", if this_computer { 2 } else { 1 }),
            ("federated_card_records", i64::from(this_computer)),
            ("connector_home_generation", 0),
            ("usage_outbox", 3),
            ("fixture", 1),
        ] {
            let count: i64 = live
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, expected, "{table}, same computer: {this_computer}");
        }
        for table in ["removal_reports", "given_reports"] {
            let body: String = live
                .query_row(&format!("SELECT body FROM {table}"), [], |r| r.get(0))
                .unwrap();
            let kept = if this_computer {
                r#"{"id":1,"by":{}}"#
            } else {
                r#"{"id":1}"#
            };
            assert_eq!(body, kept, "{table} says where the person pressed");
        }
        let record: String = live
            .query_row(
                "SELECT args_redaction_summary FROM audit_journal WHERE action='store_restore'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let facts: serde_json::Value = serde_json::from_str(&record).unwrap();
        assert_eq!(facts["computer"], "Old computer");
        assert_eq!(facts["made_at_ms"], 10);
    }
}

#[test]
fn restore_drops_shared_email_without_a_verified_sign_in_only_when_changing_group() {
    for (this_computer, same_group) in [(true, true), (false, true), (false, false)] {
        let mut f = Fixture::new();
        f.backup.this_computer = this_computer;
        let source = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
        source.sql_for_test(|conn| conn.execute_batch(
            "INSERT INTO fleet_guard(state_json,fleet_id,machine_id,awaits_book,hold)
                 VALUES ('{}','old-group','old-machine',1,'old-hold');
             INSERT INTO fleet_allows VALUES ('package','agent','send','account','exact','someone','digest','record','digest','row');"
        ));
        drop(source);
        if same_group {
            let current = open_store(&f.storage).unwrap();
            current.sql_for_test(|conn| conn.execute_batch(
                "INSERT INTO fleet_guard(state_json,fleet_id,machine_id) VALUES ('{}','old-group','new-machine');"
            ));
        }
        let Ok(Outcome::WouldPlace(check)) = f.apply(true, 0) else {
            panic!("expected a plan")
        };
        assert_eq!(check.comes_back.permissions, Some(u64::from(same_group)));
        let Ok(Outcome::Placed(placed, _)) = f.apply(false, 0) else {
            panic!("expected a restore")
        };
        assert_eq!(placed.comes_back.permissions, check.comes_back.permissions);
        let live = read_only(&f.live());
        let fleet: Option<(Option<String>, bool, Option<String>)> = live
            .query_row(
                "SELECT machine_id, awaits_book, hold FROM fleet_guard",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .unwrap();
        let machine = this_computer.then(|| "old-machine".to_owned());
        assert_eq!(fleet, same_group.then_some((machine, false, None)));
        let email_dropped: i64 = live
            .query_row(
                "SELECT json_extract(args_redaction_summary,'$.shared_email_allows_dropped')
              FROM audit_journal WHERE action='store_restore'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(email_dropped, i64::from(!same_group));
    }
}

#[test]
fn restore_forgets_what_the_spending_tracker_said() {
    let remembered =
        r#"{"limits":{"word":"none","set_at":null},"catalog":"limits_known","position":2}"#;
    for this_computer in [false, true] {
        let mut f = Fixture::new();
        f.backup.this_computer = this_computer;
        let source = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
        source.save_web_search_spend_memory(remembered).unwrap();
        drop(source);
        assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
        let restored = open_store(&f.storage).unwrap();
        assert_eq!(restored.web_search_spend_memory().unwrap(), None);
    }
}

#[test]
fn restore_keeps_key_removals_under_the_vaults_new_incarnation_without_making_permissions() {
    check_restored_keys(false, "after", 1);
    check_restored_keys(true, "after", 1);
}

#[test]
fn restore_unchanged_incarnations_only_clear_the_restore_marks() {
    check_restored_keys(true, "before", 7);
}

fn check_restored_keys(this_computer: bool, incarnation: &str, version: u64) {
    use crate::storage::github_key_auto::{GithubKey, CREDENTIAL_ID};
    use crate::storage::web_search_auto::SearchKey;

    let mut f = Fixture::new();
    f.backup.this_computer = this_computer;
    let store = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
    for (provider, id) in [("exa", "removed-search"), ("brave", "standing-search")] {
        store
            .insert_connection("direct", id, "test", "active", &serde_json::json!({}))
            .unwrap();
        let key = SearchKey {
            provider: provider.into(),
            credential_id: format!("apikey:{provider}"),
            incarnation: "before".into(),
            record_version: 7,
        };
        store
            .remember_auto_search_connection("direct", &key, id)
            .unwrap();
        store
            .complete_auto_search_connection("direct", &key)
            .unwrap();
    }
    for source in [
        include_str!("../../../../catalog/github.jsonc"),
        include_str!("../../../../catalog/github_actions.jsonc"),
    ] {
        let manifest = crate::manifest::ingest_value(
            serde_json::from_str(&subc_jsonc::jsonc_to_json(source).unwrap()).unwrap(),
        )
        .unwrap();
        store
            .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
            .unwrap();
    }
    store
        .apply_github_key(&GithubKey {
            incarnation: "before".into(),
            record_version: 7,
        })
        .unwrap()
        .unwrap();
    store.revoke_connection("direct", "removed-search").unwrap();
    store
        .revoke_connection("direct", "conn-github-prs")
        .unwrap();
    drop(store);

    assert!(matches!(f.apply(false, 0), Ok(Outcome::Placed(_, _))));
    let store = crate::PlexusStore::open(&f.storage).unwrap();
    let grant_count = || {
        store.sql_for_test(|conn| {
            conn.query_row("SELECT count(*) FROM grants", [], |r| r.get::<_, i64>(0))
        })
    };
    let grants = grant_count();
    assert!(store.restored_key_pending(CREDENTIAL_ID).unwrap());
    assert!(store.restored_key_pending("apikey:exa").unwrap());
    assert!(store.restored_key_pending("apikey:brave").unwrap());
    let journal = f.data.join("label-narrowings.jsonl");
    let setup_rows = || {
        store.sql_for_test(|conn| {
            conn.query_row("SELECT count(*) FROM github_key_setups", [], |r| {
                r.get::<_, i64>(0)
            })
        })
    };
    let setups_before = setup_rows();
    for (provider, id, status) in [
        ("exa", "removed-search", "revoked"),
        ("brave", "standing-search", "active"),
    ] {
        let key = SearchKey {
            provider: provider.into(),
            credential_id: format!("apikey:{provider}"),
            incarnation: incarnation.into(),
            record_version: version,
        };
        store.reconcile_restored_search_key("direct", &key).unwrap();
        assert_eq!(
            store.auto_search_key_removed("direct", &key).unwrap(),
            status == "revoked"
        );
        let row = store
            .auto_search_connections("direct")
            .unwrap()
            .into_iter()
            .find(|r| r.connection_id == id)
            .unwrap();
        assert_eq!(row.key, key);
        assert!(!store.restored_key_pending(&key.credential_id).unwrap());
        assert_eq!(
            store.connection("direct", id).unwrap().unwrap().status,
            status
        );
    }
    let key = GithubKey {
        incarnation: incarnation.into(),
        record_version: version,
    };
    store.apply_github_key(&key).unwrap().unwrap();
    assert!(!store.restored_key_pending(CREDENTIAL_ID).unwrap());
    assert_eq!(
        store
            .connection("direct", "conn-github-prs")
            .unwrap()
            .unwrap()
            .status,
        "revoked"
    );
    assert_eq!(
        store
            .connection("direct", "conn-github")
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(grant_count(), grants);
    assert_eq!(
        setup_rows(),
        setups_before + i64::from(incarnation != "before")
    );
    let journal = fs::read_to_string(journal).unwrap();
    assert!(journal.contains(&format!("lg_search-key:exa:{incarnation}")));
    assert!(journal.contains(&format!("lg_github-key:{incarnation}:conn-github-prs")));
    drop(store);
    let store = crate::PlexusStore::open(&f.storage).unwrap();
    store.apply_github_key(&key).unwrap().unwrap();
    assert_eq!(
        store
            .connection("direct", "conn-github-prs")
            .unwrap()
            .unwrap()
            .status,
        "revoked"
    );
}

#[test]
fn restore_local_program_remains_reviewed_only_for_the_original_program() {
    use crate::mcp_route::parse_server_entry;
    use crate::storage::catalog_plugins::{
        AddLocalMcpOutcome, AddedLocalMcpManifest, InstallPicks, LocalEntryObservation,
    };
    use crate::storage::CatalogActionInput;
    use serde_json::json;

    let f = Fixture::new();
    let source = open_store(&plexus_store_descriptor(f.original().to_str().unwrap())).unwrap();
    let entry = |command: &str| {
        let entry = json!({"command": command, "args": []});
        let digest = crate::jcs::sha256_hex(&crate::jcs::canonicalize(&entry).unwrap());
        parse_server_entry(
            "files",
            &json!({"server":"files","entry":entry,"server_digest":digest}),
        )
        .unwrap()
    };
    let old = entry("/home/old-user/files");
    let new = entry("/home/new-user/files");
    let AddLocalMcpOutcome::Added(installed) = source
        .add_local_mcp(
            AddedLocalMcpManifest::new("Files", "files").unwrap(),
            &old,
            &old.entry().server_digest,
            InstallPicks {
                review_id: "old-review".into(),
                agent_ids: BTreeSet::new(),
            },
            |_| Some("files".into()),
        )
        .unwrap()
    else {
        panic!("expected a local server")
    };
    let id = &installed.changed_connections[0];
    let action = CatalogActionInput {
        connection_id: id.clone(),
        principal: "direct".into(),
        name: "read".into(),
        title: None,
        schema: json!({"type":"object"}),
        schema_hash: "schema".into(),
        risk: "read".into(),
        severity: "low".into(),
        ask_first: false,
        status: "active".into(),
        quarantine_reason: None,
        reconciliation: None,
    };
    source
        .reconcile_catalog_actions("direct", id, &[action])
        .unwrap();
    // The adapter's tool list stores annotation pins in addition to the generic catalog row.
    source.sql_for_test(|conn| {
        conn.execute(
            "UPDATE catalog_actions SET tool_annotations_hash='annotations',
           tool_pinned_annotations_hash='annotations', tool_pinned_schema_hash=schema_hash
         WHERE principal='direct' AND connection_id=?1 AND name='read'",
            [id],
        )
    });
    drop(source);

    let Ok(Outcome::Placed(summary, _)) = f.apply(false, 0) else {
        panic!("expected a restore")
    };
    assert_eq!(summary.local_servers, ["files"]);
    let store = crate::PlexusStore::open(&f.storage).unwrap();
    assert_eq!(
        store
            .observe_local_server_entry("direct", id, &old)
            .unwrap(),
        LocalEntryObservation::Unchanged
    );
    assert!(store
        .active_catalog_action("direct", id, "read")
        .unwrap()
        .is_some());
    assert_eq!(
        store
            .observe_local_server_entry("direct", id, &new)
            .unwrap(),
        LocalEntryObservation::Changed
    );
    assert!(store
        .active_catalog_action("direct", id, "read")
        .unwrap()
        .is_none());
    let page = serde_json::to_value(
        store
            .connections_overview(crate::storage::now_ms(), false)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        page["connections"][0]["change"]["reviewed"]["command"],
        "/home/old-user/files"
    );
    assert_eq!(
        page["connections"][0]["change"]["differs"],
        json!(["command"])
    );
    assert_eq!(
        store
            .observe_local_server_entry("direct", id, &old)
            .unwrap(),
        LocalEntryObservation::Restored
    );
    assert!(store
        .active_catalog_action("direct", id, "read")
        .unwrap()
        .is_some());
    store
        .observe_local_server_entry("direct", id, &new)
        .unwrap();
    assert_eq!(
        store
            .accept_local_server_change(
                "direct",
                id,
                &new.entry().server_digest,
                crate::storage::AuditActor {
                    kind: "operator",
                    principal: "direct"
                },
            )
            .unwrap(),
        crate::storage::catalog_plugins::AcceptLocalChange::Accepted
    );
}
