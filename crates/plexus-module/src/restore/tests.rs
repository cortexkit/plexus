use std::cell::Cell;
use std::fs;
use std::sync::{Arc, Mutex};

use cortexkit_restore::answer::ProgressLine;
use cortexkit_restore::run::RestoreRunReply;
use plexus_core::test_scratch::{open_store, Scratch};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::run::Runs;
use super::*;

struct NoService;
impl run::Runs for NoService {
    fn lookup(&self, _: &str) -> Option<RestoreRunReply> {
        panic!("a manual restore called the service")
    }
}

struct Stub(Value);
impl run::Runs for Stub {
    fn lookup(&self, _: &str) -> Option<RestoreRunReply> {
        RestoreRunReply::from_value(self.0.clone()).ok()
    }
}

struct Lookup<F>(F);
impl<F: Fn() -> Option<RestoreRunReply>> run::Runs for Lookup<F> {
    fn lookup(&self, _: &str) -> Option<RestoreRunReply> {
        (self.0)()
    }
}

#[derive(Clone, Default)]
struct Bytes(Arc<Mutex<Vec<u8>>>);

impl Write for Bytes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const RUN: &str = "465306ac7228465bb1d3cb7cba750cea";

fn document() -> Value {
    json!({
        "format":"engram-restore/v1", "module":"plexus", "run":RUN,
        "computer":{"name":"Study", "machine_id":"old-computer"}, "made_at_ms":1798286400000_i64,
        "this_computer":false,
        "entries":[{"id":"plexus/store", "path":"old_store", "read_at_ms":1798286390000_i64}]
    })
}

fn write_document(folder: &Path, doc: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec_pretty(doc).unwrap();
    fs::write(folder.join("restore.json"), &bytes).unwrap();
    bytes
}

pub(crate) struct Fixture {
    _scratch: Scratch,
    pub(crate) data: PathBuf,
    pub(crate) backup: PathBuf,
    undo: PathBuf,
    pub(crate) source: PathBuf,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let scratch = Scratch::directory("restore-wire");
        let data = scratch.path().join("data");
        let backup = scratch.path().join("backup");
        let undo = scratch.path().join("undo");
        let entry = backup.join("old_store");
        fs::create_dir_all(&entry).unwrap();
        fs::create_dir(&undo).unwrap();
        write_document(&backup, &document());
        let source = entry.join("store.db");
        let fixture = Self {
            _scratch: scratch,
            data,
            backup,
            undo,
            source,
        };
        fixture.seed_backup(|_| {});
        fixture
    }

    fn seed_backup(&self, seed: impl FnOnce(&plexus_core::PlexusStore)) {
        let scratch = Scratch::database("restore-seed");
        let store = open_store(&plexus_core::storage::plexus_store_descriptor(
            scratch.to_str().unwrap(),
        ))
        .unwrap();
        seed(&store);
        drop(store);
        fs::copy(scratch.path(), &self.source).unwrap();
    }

    /// Say that the backup is this computer's own.
    pub(crate) fn own_backup(&self) {
        let mut document = document();
        document["this_computer"] = json!(true);
        write_document(&self.backup, &document);
    }

    pub(crate) fn call(&self, args: &[&str], folder: &Path) -> Answer {
        let args = args
            .iter()
            .map(|arg| {
                if *arg == "<folder>" {
                    folder.as_os_str().to_owned()
                } else {
                    OsString::from(arg)
                }
            })
            .collect::<Vec<_>>();
        let command = Call::parse(args).unwrap();
        execute(
            &self.data,
            &command,
            &NoService,
            Work::new(|| {}),
            Instant::now,
        )
        .unwrap()
    }

    fn run_stub(&self, phase: &str, digest: &str) -> Stub {
        self.run_stub_for(phase, digest, false, Some("old-computer"))
    }

    fn run_stub_for(
        &self,
        phase: &str,
        digest: &str,
        this_computer: bool,
        source: Option<&str>,
    ) -> Stub {
        let files = catalog(&portable_entries()).unwrap();
        let lost = source.map(|id| json!({"name":"Study", "machine_id":id}));
        let plan: Plan = serde_json::from_value(json!({
            "schema":"cortexkit.restore-plan/v1", "this_computer":this_computer,
            "lost":lost, "here":{"machine_id":"new-computer"},
            "joined":false, "backup":{"account_id":"trial", "device":"old-computer", "manifest_id":"backup",
                "commit_hash":"a".repeat(64), "made_at_ms":1798286400000_u64},
            "modules":[{"module":"plexus", "version":"0.1.6", "how":"command"}],
        })).unwrap();
        Stub(
            json!({"op":"restore.run", "state":"running", "run":"rr_test",
                "plan_sha256":plan.canonical_digest().unwrap(), "plan":plan, "step":{
                "module":"plexus", "phase":phase, "folder":self.backup, "undo":self.undo,
                "document_sha256":digest, "storage":restore::destination(&self.data, &files).unwrap()
            }}),
        )
    }
}

#[test]
fn restore_engram_catalog_supports_every_portable_entry() {
    let entries = portable_entries();
    assert!(entries.iter().any(|entry| entry.entry_id == "plexus/store"));
    assert!(catalog(&entries).is_ok());
}

fn waiting_removal(number: u64) -> String {
    use cortexkit_fleet_guard::cortexkit_fleet_records::{Cancel, Computers, Record, Revoke};

    let id = format!("{number:032x}");
    let record = Record::Revoke(Revoke {
        id: id.clone(),
        fleet_id: "fleet-example".into(),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        cancels: vec![Cancel::Grant {
            grant_id: format!("{:032x}", 100),
            row_key: None,
            action_id: None,
        }],
        issued_at_ms: 10,
    });
    let record: Value = serde_json::from_slice(&record.canonical_bytes().unwrap()).unwrap();
    format!("{}\n", json!({"removal_id":id,"record":record,"at_ms":10}))
}

#[test]
fn restore_refuses_to_drop_waiting_shared_removals_and_undo_keeps_them() {
    let f = Fixture::new();
    fs::create_dir(&f.data).unwrap();
    let live = f.data.join("store.db");
    fs::copy(&f.source, &live).unwrap();
    let live_bytes = fs::read(&live).unwrap();
    let journal = f.data.join("shared-removals.jsonl");
    let before = waiting_removal(1);
    fs::write(&journal, &before).unwrap();

    let refuse = |reply: Answer| {
        assert_eq!(reply.result, AnswerResult::Refused);
        assert_eq!(reply.code, "undelivered");
        assert_eq!(reply.extra["values"], json!({"module":{"id":"callosum"}}));
        assert_eq!(reply.sentence, SHARED_REMOVALS_UNDELIVERED);
        assert_eq!(fs::read(&live).unwrap(), live_bytes);
        assert_eq!(fs::read_to_string(&journal).unwrap(), before);
        assert!(!f.data.join("restore-ready").exists());
        assert!(!f.data.join(format!("before-restore-{RUN}")).exists());
        assert!(fs::read_dir(&f.undo).unwrap().next().is_none());
    };
    refuse(f.call(&["<folder>", "--check"], &f.backup));
    refuse(f.call(&["<folder>", "--replace"], &f.backup));

    let here = Call::parse(["--here", "--run", "rr_test"]).unwrap();
    let here_for = |own| {
        let service = f.run_stub_for("here", &"0".repeat(64), own, Some("old-computer"));
        execute(&f.data, &here, &service, Work::new(|| {}), Instant::now).unwrap()
    };
    refuse(here_for(false));
    assert_eq!(here_for(true).code, "nothing");
    assert_eq!(f.call(&["--here"], &f.backup).code, "nothing");

    f.own_backup();
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).code,
        "would_place"
    );
    let placed = f.call(&["<folder>"], &f.backup);
    assert_eq!(placed.code, "placed");
    assert_eq!(fs::read_to_string(&journal).unwrap(), before);

    let after = before + &waiting_removal(2);
    fs::write(&journal, &after).unwrap();
    let undone = f.call(&["--undo", "<folder>"], &placed.undo.unwrap());
    assert_eq!(undone.code, "undone");
    assert_eq!(fs::read_to_string(&journal).unwrap(), after);
    assert_eq!(fs::read(&live).unwrap(), live_bytes);
}

#[test]
fn restore_reports_an_unreadable_shared_removal_journal_before_replacing_it() {
    let f = Fixture::new();
    fs::create_dir(&f.data).unwrap();
    let journal = f.data.join("shared-removals.jsonl");
    fs::write(&journal, b"{}\n").unwrap();
    for args in [&["--here"][..], &["<folder>", "--check"][..]] {
        let answer = f.call(args, &f.backup);
        assert_eq!(answer.here_now, [HereNow::unreadable_store()]);
    }
    assert_eq!(f.call(&["<folder>"], &f.backup).code, "here_unreadable");
    assert_eq!(fs::read(&journal).unwrap(), b"{}\n");
    let replaced = f.call(&["<folder>", "--replace"], &f.backup);
    assert_eq!(replaced.code, "placed");
    assert!(fs::read(&journal).unwrap().is_empty());
    assert_eq!(
        fs::read(replaced.undo.unwrap().join("shared-removals.jsonl")).unwrap(),
        b"{}\n"
    );
}

#[test]
fn restore_run_rejects_mismatched_phase_folder_and_document() {
    let f = Fixture::new();
    let doc = write_document(&f.backup, &document());
    let digest = format!("{:x}", Sha256::digest(doc));
    let mut command = Call::parse([
        f.backup.as_os_str().to_owned(),
        "--check".into(),
        "--run".into(),
        "rr_test".into(),
    ])
    .unwrap();
    let call = |command: &Call, service: Stub| {
        execute(&f.data, command, &service, Work::new(|| {}), Instant::now).unwrap()
    };
    assert_eq!(
        call(&command, f.run_stub("place", &digest)).code,
        "run_unknown"
    );
    for service in [
        Stub(Value::Null),
        {
            let mut service = f.run_stub("check", &digest);
            service.0["state"] = json!("stopped");
            service
        },
        {
            let mut service = f.run_stub("check", &digest);
            service.0["step"]["module"] = json!("other");
            service
        },
        {
            let mut service = f.run_stub("check", &digest);
            service.0["plan_sha256"] = json!("0".repeat(64));
            service
        },
    ] {
        assert_eq!(call(&command, service).code, "run_unknown");
    }
    assert_eq!(
        call(&command, f.run_stub("check", &"1".repeat(64))).code,
        "folder_unreadable"
    );
    command.kind = CallKind::Check {
        folder: f.undo.clone(),
    };
    assert_eq!(
        call(&command, f.run_stub("check", &digest)).code,
        "run_unknown"
    );
    assert!(!f.data.exists());
    command.kind = CallKind::Check {
        folder: f.backup.clone(),
    };
    let remote_data = f.data.with_file_name("from-service");
    let storage =
        restore::destination(&remote_data, &catalog(&portable_entries()).unwrap()).unwrap();
    let mut service = f.run_stub("check", &digest);
    service.0["step"]["storage"] = json!(storage);
    assert_eq!(call(&command, service).code, "would_place");
    assert!(remote_data.is_dir());
    assert!(!f.data.exists());
    let mut service = f.run_stub("here", &digest);
    service.0["step"].as_object_mut().unwrap().remove("folder");
    service.0["step"].as_object_mut().unwrap().remove("undo");
    let command = Call::parse(["--here", "--run", "rr_test"]).unwrap();
    assert_eq!(call(&command, service).code, "nothing");
    let mut service = f.run_stub("check", &digest);
    service.0["step"].as_object_mut().unwrap().remove("storage");
    let command = Call::parse([
        f.backup.as_os_str(),
        "--check".as_ref(),
        "--run".as_ref(),
        "rr_test".as_ref(),
    ])
    .unwrap();
    assert_eq!(call(&command, service).code, "would_place");
    assert!(f.data.is_dir());
}

/// An old backup doesn't say which computer it's from. It comes back all the same, but
/// a folder never stands in for another one than the person chose.
#[test]
fn restore_takes_only_the_folder_of_the_planned_source() {
    let here = Some("new-computer");
    let study = Some("old-computer");
    for (this_computer, planned, found, code) in [
        (false, study, study, "would_place"),
        (false, None, None, "would_place"),
        (false, study, None, "folder_unreadable"),
        (false, None, study, "folder_unreadable"),
        (false, study, Some("third-computer"), "folder_unreadable"),
        (true, None, here, "would_place"),
        (true, here, here, "would_place"),
    ] {
        let f = Fixture::new();
        let mut doc = document();
        doc["this_computer"] = json!(this_computer);
        doc["computer"] = match found {
            Some(id) => json!({"name":"Study", "machine_id":id}),
            None => json!({"name":"Study"}),
        };
        let digest = format!("{:x}", Sha256::digest(write_document(&f.backup, &doc)));
        let command = Call::parse([
            f.backup.as_os_str(),
            "--check".as_ref(),
            "--run".as_ref(),
            "rr_test".as_ref(),
        ])
        .unwrap();
        let service = f.run_stub_for("check", &digest, this_computer, planned);
        let answer = execute(&f.data, &command, &service, Work::new(|| {}), Instant::now);
        assert_eq!(answer.unwrap().code, code, "{planned:?} {found:?}");
    }
}

/// Catches an unreadable store that is replaced without the person's yes, or never, although they
/// gave it: in the confirmed plan, or by hand with `--replace`.
#[test]
fn restore_replaces_an_unreadable_store_only_when_the_person_agreed() {
    let refused_or_placed = |plan: Option<Value>, replace: bool| {
        let f = Fixture::new();
        fs::create_dir(&f.data).unwrap();
        fs::write(f.data.join("store.db"), b"damaged store").unwrap();
        let Some(rows) = plan else {
            let args: &[&str] = if replace {
                &["<folder>", "--replace"]
            } else {
                &["<folder>"]
            };
            return f.call(args, &f.backup).code;
        };
        let digest = format!(
            "{:x}",
            Sha256::digest(write_document(&f.backup, &document()))
        );
        let mut service = f.run_stub("place", &digest);
        service.0["plan"]["modules"][0]["lost_here"] = rows;
        let plan: Plan = serde_json::from_value(service.0["plan"].clone()).unwrap();
        service.0["plan_sha256"] = json!(plan.canonical_digest().unwrap());
        let request =
            Call::parse([f.backup.as_os_str(), "--run".as_ref(), "rr_test".as_ref()]).unwrap();
        execute(&f.data, &request, &service, Work::new(|| {}), Instant::now)
            .unwrap()
            .code
    };
    for (plan, replace, code) in [
        (None, false, "here_unreadable"),
        (None, true, "placed"),
        (Some(json!([])), false, "here_unreadable"),
        (Some(json!([{"what":"unreadable"}])), false, "placed"),
    ] {
        let case = format!("{plan:?}, by hand with --replace: {replace}");
        assert_eq!(refused_or_placed(plan, replace), code, "{case}");
    }
}

#[test]
fn restore_rechecks_a_slow_run_right_before_exchange() {
    for (slow, change) in [
        (false, "unchanged"),
        (true, "unchanged"),
        (true, "digest"),
        (true, "phase"),
        (true, "stopped"),
        (true, "offline"),
    ] {
        let f = Fixture::new();
        fs::create_dir(&f.data).unwrap();
        let old = f.data.join("store.db");
        fs::copy(&f.source, &old).unwrap();
        let old_bytes = fs::read(&old).unwrap();
        let digest = format!(
            "{:x}",
            Sha256::digest(write_document(&f.backup, &document()))
        );
        let request =
            Call::parse([f.backup.as_os_str(), "--run".as_ref(), "rr_test".as_ref()]).unwrap();
        let first = f.run_stub("place", &digest);
        let mut second = first.0.clone();
        match change {
            "digest" => second["step"]["document_sha256"] = json!("0".repeat(64)),
            "phase" => second["step"]["phase"] = json!("undo"),
            "stopped" => second["state"] = json!("stopped"),
            "offline" => second = Value::Null,
            _ => {}
        }
        let calls = Cell::new(0);
        let service = Lookup(|| {
            let n = calls.replace(calls.get() + 1);
            if n == 0 {
                assert!(!f.data.join("restore-ready").exists());
                first.lookup("rr_test")
            } else {
                assert_eq!(n, 1);
                assert!(f.data.join("restore-ready/store.db").is_file());
                assert_eq!(fs::read(&old).unwrap(), old_bytes);
                assert!(fs::read_dir(&f.undo).unwrap().next().is_none());
                Stub(second.clone()).lookup("rr_test")
            }
        });
        let start = Instant::now();
        let clock_reads = Cell::new(0);
        let now = || {
            if clock_reads.replace(clock_reads.get() + 1) == 0 || !slow {
                start
            } else {
                start + RECHECK_AFTER + Duration::from_secs(1)
            }
        };
        let reply = execute(&f.data, &request, &service, Work::new(|| {}), now).unwrap();
        assert_eq!(calls.get(), if slow { 2 } else { 1 }, "{change}");
        assert!(!f.data.join("restore-ready").exists(), "{change}");
        if change == "unchanged" {
            assert_eq!(reply.code, "placed");
        } else {
            assert_eq!(reply.code, "run_unknown", "{change}");
            assert_eq!(fs::read(&old).unwrap(), old_bytes, "{change}");
            assert!(fs::read_dir(&f.undo).unwrap().next().is_none(), "{change}");
        }
    }
}

#[test]
fn restore_reader_checks_duplicate_nested_and_nonportable_paths() {
    let f = Fixture::new();
    let first = document()["entries"][0].clone();
    for (id, path) in [
        ("plexus/store", "different"),
        ("other", "old_store"),
        ("other", "old_store/nested"),
        ("other", "old_store/../outside"),
        ("other", "a/./b"),
        ("other", "a\\b"),
        ("other", "C:ads"),
        ("other", "/absolute"),
    ] {
        let mut entry = first.clone();
        entry["id"] = json!(id);
        entry["path"] = json!(path);
        let mut doc = document();
        doc["entries"] = json!([first, entry]);
        write_document(&f.backup, &doc);
        assert_eq!(
            f.call(&["<folder>", "--check"], &f.backup).code,
            "folder_unreadable",
            "{id} {path}"
        );
    }
    let mut doc = document();
    doc["module"] = json!("other");
    write_document(&f.backup, &doc);
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).code,
        "other_module"
    );
    assert!(!f.data.exists());
}

#[cfg(unix)]
#[test]
fn restore_reader_will_not_open_a_link_out_of_the_handoff() {
    let f = Fixture::new();
    let path = f.backup.join("old_store");
    fs::rename(&path, f.undo.join("real")).unwrap();
    std::os::unix::fs::symlink(f.undo.join("real"), path).unwrap();
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).code,
        "folder_unreadable"
    );
    assert!(!f.data.exists());
}

#[test]
fn restore_reader_verifies_digest_of_sorted_relative_names() {
    let f = Fixture::new();
    let entry = f.backup.join("other-entry");
    fs::create_dir_all(entry.join("a")).unwrap();
    fs::write(entry.join("z.txt"), b"hello").unwrap();
    fs::write(entry.join("a/empty"), b"").unwrap();
    let digest = Sha256::digest(concat!(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a/empty\n",
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  z.txt\n"
    ));
    let mut doc = document();
    doc["entries"].as_array_mut().unwrap().push(json!({
        "id":"plexus/future-entry", "path":"other-entry", "read_at_ms":0, "digest":format!("{digest:x}")
    }));
    write_document(&f.backup, &doc);
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).code,
        "would_place"
    );
    fs::write(entry.join("z.txt"), b"changed").unwrap();
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).code,
        "folder_unreadable"
    );
}

#[test]
fn restore_uses_the_only_file_in_a_catalog_entry_regardless_of_its_name() {
    for to_is in [None, Some("file")] {
        let f = Fixture::new();
        let moved = f.source.with_file_name("from-study.db");
        fs::rename(&f.source, &moved).unwrap();
        let mut doc = document();
        if let Some(to_is) = to_is {
            doc["entries"][0]["to"] = json!("store.db");
            doc["entries"][0]["to_is"] = json!(to_is);
        }
        write_document(&f.backup, &doc);
        let check = || f.call(&["<folder>", "--check"], &f.backup).code;
        assert_eq!(check(), "would_place");
        fs::write(&f.source, b"extra file").unwrap();
        assert_eq!(check(), "folder_unreadable");
        fs::remove_file(&f.source).unwrap();
        fs::remove_file(&moved).unwrap();
        assert_eq!(check(), "folder_unreadable");
    }
}

#[test]
fn restore_progress_requires_work_and_throttles_additional_ticks() {
    let lines = Bytes::default();
    let work = progress(Progress::with_clock(lines.clone(), "files", || 0));
    assert!(lines.0.lock().unwrap().is_empty());
    work.tick();
    work.tick();
    let line: ProgressLine = serde_json::from_slice(&lines.0.lock().unwrap()).unwrap();
    assert_eq!(line.progress.done, 1);
    assert_eq!(line.progress.total, None);
}

#[test]
fn restore_here_returns_missing_counts_or_unreadable_without_leaving_sidecars() {
    let f = Fixture::new();
    let here = || f.call(&["--here"], &f.backup);
    assert!(here().here_now.is_empty());
    assert!(!f.data.exists());
    fs::create_dir(&f.data).unwrap();
    let db = f.data.join("store.db");
    fs::copy(&f.source, &db).unwrap();
    assert_eq!(here().here_now.len(), 2);
    assert_eq!(fs::read_dir(&f.data).unwrap().count(), 1);
    fs::write(&db, b"this used to be a database").unwrap();
    assert_eq!(
        serde_json::to_value(here().here_now).unwrap(),
        json!([{"what":"unreadable"}])
    );
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup).here_now[0]
            .what
            .as_str(),
        "unreadable"
    );
}

#[test]
fn restore_answers_use_the_common_wire_shapes() {
    let response: Answer = serde_json::from_str(concat!(
        r#"{"result":"would_place","code":"would_place","sentence":"Two chats would come back.","#,
        r#""comes_back":[{"what":"chats","count":2}],"here_now":[{"what":"chats","count":0}],"needs_bytes":4096}"#,
    )).unwrap();
    assert_eq!(response.result, AnswerResult::WouldPlace);
    assert_eq!(response.here_now[0].count, Some(0));
    let reply: ProgressLine =
        serde_json::from_str(r#"{"progress":{"done":1,"total":2,"what":"chats"}}"#).unwrap();
    assert_eq!(reply.progress.done, 1);
    assert_eq!(reply.progress.total, Some(2));
    let refused: Answer = serde_json::from_str(
        r#"{"result":"refused","code":"update_required","sentence":"Update CortexKit first."}"#,
    )
    .unwrap();
    assert_eq!(refused.exit_code(), 1);
    let no_room = serde_json::to_value(super::refused(Error::NoRoom {
        needs_bytes: Some(23),
        free_bytes: Some(3),
    }))
    .unwrap();
    assert_eq!(no_room["values"], json!({"needs_bytes":23,"free_bytes":3}));
    assert!(no_room.get("needs_bytes").is_none());
}

#[test]
fn restore_here_reads_the_running_stores_committed_wal_without_the_lease() {
    let f = Fixture::new();
    fs::create_dir(&f.data).unwrap();
    let storage = restore::destination(&f.data, &catalog(&portable_entries()).unwrap()).unwrap();
    let store = open_store(&storage).unwrap();
    store
        .insert_connection("direct", "new", "test", "active", &json!({}))
        .unwrap();
    assert!(f.data.join("store.db-wal").exists());
    let answer = f.call(&["--here"], &f.backup);
    assert_eq!(answer.here_now[0].count, Some(1));
    drop(store);
    assert!(!f.data.join("store.db-wal").exists());
    assert!(!f.data.join("store.db-shm").exists());
}

#[test]
fn restore_undo_usage_alone_does_not_claim_a_revocation() {
    for damaged in [false, true] {
        let f = Fixture::new();
        fs::create_dir(&f.data).unwrap();
        let live = f.data.join("store.db");
        fs::copy(&f.source, &live).unwrap();
        let placed = f.call(&["<folder>"], &f.backup);
        assert_eq!(placed.code, "placed");
        if damaged {
            fs::write(&live, b"broken database").unwrap();
        } else {
            rusqlite::Connection::open(&live).unwrap().execute(
                "INSERT INTO usage_outbox(producer_ref,params_json) VALUES ('new-paid-search','{}')", [],
            ).unwrap();
        }
        let answer = f.call(&["--undo", "<folder>"], &placed.undo.unwrap());
        assert_eq!(answer.code, "undone");
        assert!(!answer.sentence.contains("What you revoked"));
        assert_eq!(
            answer
                .sentence
                .contains("couldn't be read. The files are kept in the undo folder"),
            damaged
        );
    }
}

#[test]
fn restore_records_the_cli_examples() {
    let f = Fixture::new();
    // A program of the person's own: its connection comes back, its command doesn't.
    f.seed_backup(|store| {
        store
            .insert_connection("direct", "own-notes", "local_notes", "active", &json!({}))
            .unwrap();
    });
    rusqlite::Connection::open(&f.source)
        .unwrap()
        .execute_batch(
            r#"UPDATE connections SET transport_config='{"server":"notes"}';
               INSERT INTO catalog_plugin_installs
                 (package,version,manifest_sha256,archive_sha256,key,connection_id,generation_id)
               VALUES ('@local/plugin-notes','1.0.0','','','local_notes','own-notes','');"#,
        )
        .unwrap();
    let check = f.call(&["<folder>", "--check"], &f.backup);
    // SQLite file length depends on the platform and test build.
    assert!(check.needs_bytes.unwrap() > 0);
    let mut check = check;
    check.needs_bytes = Some(4096);
    let mut out = Vec::new();
    check.write_to(&mut out).unwrap();
    let lines = Bytes::default();
    let work = progress(Progress::with_clock(lines.clone(), "files", || 0));
    let command = Call::parse([f.backup.as_os_str(), "--json".as_ref()]).unwrap();
    let mut placed = execute(&f.data, &command, &NoService, work, Instant::now).unwrap();
    assert_eq!(placed.code, "placed");
    let undo = placed
        .undo
        .replace(PathBuf::from("/example/private/undo"))
        .unwrap();
    out.extend_from_slice(&lines.0.lock().unwrap());
    placed.write_to(&mut out).unwrap();
    f.call(&["--undo", "<folder>"], &undo)
        .write_to(&mut out)
        .unwrap();
    f.call(&["--undo", "<folder>"], &undo)
        .write_to(&mut out)
        .unwrap();
    let db = rusqlite::Connection::open(&f.source).unwrap();
    db.pragma_update(None, "user_version", 300).unwrap();
    drop(db);
    f.call(&["<folder>", "--check"], &f.backup)
        .write_to(&mut out)
        .unwrap();
    let storage = restore::destination(&f.data, &catalog(&portable_entries()).unwrap()).unwrap();
    let lease = cortexkit_store::acquire_store_lease(&storage).unwrap();
    f.call(&["<folder>", "--check"], &f.backup)
        .write_to(&mut out)
        .unwrap();
    drop(lease);
    fs::write(&f.source, b"broken database").unwrap();
    let damaged = f.call(&["<folder>", "--check"], &f.backup);
    assert_eq!(damaged.code, "damaged_backup");
    damaged.write_to(&mut out).unwrap();

    let mut handoff = serde_json::to_vec_pretty(&document()).unwrap();
    handoff.push(b'\n');
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/restore-v1");
    for (name, bytes) in [("answers.jsonl", out), ("restore.json", handoff)] {
        let file = folder.join(name);
        if std::env::var_os("PLEXUS_REGENERATE_RESTORE_FIXTURES").is_some() {
            fs::write(file, bytes).unwrap();
        } else {
            assert_eq!(
                String::from_utf8(bytes).unwrap(),
                fs::read_to_string(file).unwrap()
            );
        }
    }
}
