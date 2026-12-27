use std::fs;
use std::sync::{Arc, Mutex};

use plexus_core::test_scratch::{open_store, Scratch};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

struct NoService;
impl run::Runs for NoService {
    fn lookup(&self, _: &str) -> Option<run::RunReply> {
        panic!("a manual restore called the service")
    }
}

struct Stub(Value);
impl run::Runs for Stub {
    fn lookup(&self, _: &str) -> Option<run::RunReply> {
        serde_json::from_value(self.0.clone()).ok()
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

struct Fixture {
    _scratch: Scratch,
    data: PathBuf,
    backup: PathBuf,
    undo: PathBuf,
    source: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let scratch = Scratch::directory("restore-wire");
        let data = scratch.path().join("data");
        let backup = scratch.path().join("backup");
        let undo = scratch.path().join("undo");
        let entry = backup.join("old_store");
        fs::create_dir_all(&entry).unwrap();
        fs::create_dir(&undo).unwrap();
        write_document(&backup, &document());
        let source = entry.join("store.db");
        drop(
            open_store(&plexus_core::storage::plexus_store_descriptor(
                source.to_str().unwrap(),
            ))
            .unwrap(),
        );
        Self {
            _scratch: scratch,
            data,
            backup,
            undo,
            source,
        }
    }

    fn call(&self, args: &[&str], folder: &Path) -> Answer {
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
        let command = arguments(&args).unwrap();
        execute(&self.data, &command, &NoService, Work::new(|_, _, _| {})).unwrap()
    }

    fn run_stub(&self, phase: &str, digest: &str) -> Stub {
        let files = catalog(&portable_entries()).unwrap();
        Stub(
            json!({"op":"restore.run", "state":"running", "run":"rr_test", "step":{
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

#[test]
fn restore_run_rejects_mismatched_phase_folder_and_document() {
    let f = Fixture::new();
    let doc = write_document(&f.backup, &document());
    let digest = format!("{:x}", Sha256::digest(doc));
    let mut command = arguments(&[
        f.backup.as_os_str().to_owned(),
        "--check".into(),
        "--run".into(),
        "rr_test".into(),
    ])
    .unwrap();
    let call = |command: &Invocation, service: Stub| {
        execute(&f.data, command, &service, Work::new(|_, _, _| {})).unwrap()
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
    ] {
        assert_eq!(call(&command, service).code, "run_unknown");
    }
    assert_eq!(
        call(&command, f.run_stub("check", "wrong")).code,
        "folder_unreadable"
    );
    command.folder = f.undo.clone();
    assert_eq!(
        call(&command, f.run_stub("check", &digest)).code,
        "run_unknown"
    );
    assert!(!f.data.exists());
    command.folder = f.backup.clone();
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
    let command = arguments(&["--here".into(), "--run".into(), "rr_test".into()]).unwrap();
    assert_eq!(call(&command, service).code, "nothing");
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
fn restore_progress_requires_work_and_throttles_additional_ticks() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sent = lines.clone();
    let work = progress(true, move |line| sent.lock().unwrap().push(line));
    assert!(lines.lock().unwrap().is_empty());
    work.tick();
    work.tick();
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].progress.done, 0);
}

#[test]
fn restore_here_returns_missing_counts_or_unreadable_without_leaving_sidecars() {
    let f = Fixture::new();
    let here = || f.call(&["--here"], &f.backup);
    assert_eq!(here().here_now.unwrap(), vec![]);
    assert!(!f.data.exists());
    fs::create_dir(&f.data).unwrap();
    let db = f.data.join("store.db");
    fs::copy(&f.source, &db).unwrap();
    assert_eq!(here().here_now.unwrap().len(), 2);
    assert_eq!(fs::read_dir(&f.data).unwrap().count(), 1);
    fs::write(&db, b"this used to be a database").unwrap();
    assert_eq!(
        serde_json::to_value(here().here_now).unwrap(),
        json!([{"what":"unreadable"}])
    );
    assert_eq!(
        f.call(&["<folder>", "--check"], &f.backup)
            .here_now
            .unwrap()[0]
            .what,
        "unreadable"
    );
}

#[test]
fn restore_answers_use_the_common_wire_shapes() {
    let response: Answer = serde_json::from_str(concat!(
        r#"{"result":"would_place","code":"would_place","sentence":"Two chats would come back.","#,
        r#""comes_back":[{"what":"chats","count":2}],"here_now":[{"what":"chats","count":0}],"needs_bytes":4096}"#,
    )).unwrap();
    assert_eq!(response.result, ResultKind::WouldPlace);
    assert_eq!(response.here_now.unwrap()[0].count, Some(0));
    let reply: ProgressLine =
        serde_json::from_str(r#"{"progress":{"done":1,"total":2,"what":"chats"}}"#).unwrap();
    assert_eq!(reply.progress.done, 1);
    assert_eq!(reply.progress.total, Some(2));
    let refused: Answer = serde_json::from_str(
        r#"{"result":"refused","code":"update_required","sentence":"Update CortexKit first."}"#,
    )
    .unwrap();
    assert_eq!(refused.exit_code(), 1);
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
    assert_eq!(answer.here_now.unwrap()[0].count, Some(1));
    drop(store);
    assert!(!f.data.join("store.db-wal").exists());
    assert!(!f.data.join("store.db-shm").exists());
}

#[test]
fn restore_records_the_cli_examples() {
    let f = Fixture::new();
    // A program of the person's own: its connection comes back, its command doesn't.
    let store = open_store(&plexus_core::storage::plexus_store_descriptor(
        f.source.to_str().unwrap(),
    ))
    .unwrap();
    store
        .insert_connection("direct", "own-notes", "local_notes", "active", &json!({}))
        .unwrap();
    drop(store);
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
    check.write(&mut out, true).unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sent = lines.clone();
    let work = progress(true, move |line| {
        line.write(&mut *sent.lock().unwrap()).unwrap()
    });
    let command = arguments(&[f.backup.as_os_str().to_owned(), "--json".into()]).unwrap();
    let mut placed = execute(&f.data, &command, &NoService, work).unwrap();
    assert_eq!(placed.code, "placed");
    let undo = placed
        .undo
        .replace(PathBuf::from("/example/private/undo"))
        .unwrap();
    out.extend_from_slice(&lines.lock().unwrap());
    placed.write(&mut out, true).unwrap();
    f.call(&["--undo", "<folder>"], &undo)
        .write(&mut out, true)
        .unwrap();
    f.call(&["--undo", "<folder>"], &undo)
        .write(&mut out, true)
        .unwrap();
    let db = rusqlite::Connection::open(&f.source).unwrap();
    db.pragma_update(None, "user_version", 300).unwrap();
    drop(db);
    f.call(&["<folder>", "--check"], &f.backup)
        .write(&mut out, true)
        .unwrap();
    let storage = restore::destination(&f.data, &catalog(&portable_entries()).unwrap()).unwrap();
    let _lease = cortexkit_store::acquire_store_lease(&storage).unwrap();
    f.call(&["<folder>", "--check"], &f.backup)
        .write(&mut out, true)
        .unwrap();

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
