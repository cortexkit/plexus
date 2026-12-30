use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use cortexkit_doctor::runner::{self, Options};
use cortexkit_doctor::{CheckOutput, EvidenceValue, Finding, FixClass, FixResult, Mode, Severity};
use cortexkit_doctor_conformance::{Adapter, Outcome};
use cortexkit_test_support::ckdev_binary;
use plexus_core::storage::MIGRATIONS;
use plexus_core::test_scratch::Scratch;
use rusqlite::Connection;

/// Where a person finds the files of an installed Service Connections.
const DATA_FOLDER: &str = if cfg!(windows) {
    r"%LOCALAPPDATA%\cortexkit\plexus"
} else {
    "~/.local/share/cortexkit/plexus"
};

const VALID_CATALOG: &str = include_str!("../../../../catalog/github_rest.jsonc");

// Join each part: the conformance kit may hand out Windows verbatim roots, where
// `/` inside a path is not a separator.
fn data_dir(data: &Path) -> PathBuf {
    data.join("cortexkit").join("plexus")
}

fn settings_path(config: &Path) -> PathBuf {
    config.join("cortexkit").join("plexus.jsonc")
}

fn seed(data: &Path, config: &Path) -> std::io::Result<()> {
    let catalog = data_dir(data).join("catalog");
    fs::create_dir_all(&catalog)?;
    fs::write(catalog.join("github_rest.jsonc"), VALID_CATALOG)?;
    let settings = settings_path(config);
    fs::create_dir_all(settings.parent().unwrap())?;
    fs::write(settings, b"{}\n")
}

struct Homes {
    _scratch: Scratch,
    data: PathBuf,
    config: PathBuf,
}

impl Homes {
    fn new() -> Self {
        // Reserved URI characters must address the same file in SQLite and std::fs.
        let scratch = Scratch::directory("doctor");
        let data = scratch.path().join("data #%25");
        let config = scratch.path().join("config");
        seed(&data, &config).unwrap();
        Self {
            _scratch: scratch,
            data,
            config,
        }
    }

    fn options(&self) -> Options {
        Options::new()
            .with_data_home(&self.data)
            .with_config_home(&self.config)
    }

    fn check(&self, mode: Mode) -> CheckOutput {
        runner::check(
            ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus")),
            mode,
            &self.options(),
        )
        .expect("doctor emits a valid document within its deadline")
    }

    fn store(&self) -> PathBuf {
        data_dir(&self.data).join("store.db")
    }
}

fn expect_finding<'a>(output: &'a CheckOutput, id: &str) -> &'a Finding {
    let finding = output
        .findings()
        .iter()
        .find(|f| f.id().as_str() == id)
        .unwrap_or_else(|| panic!("missing {id} in {:?}", output.findings()));
    assert_eq!(finding.fix().class(), FixClass::None);
    finding
}

fn expect_path(finding: &Finding, name: &str, path: &Path) {
    // Compare as paths: on Windows the data folder can mix `/` and `\` separators.
    assert!(finding.evidence().iter().any(|entry| {
        entry.name() == name && matches!(entry.value(), EvidenceValue::Path { path: actual, .. } if Path::new(actual) == path)
    }), "missing {name} for {path:?} in {:?}", finding.evidence());
}

fn expect_count(finding: &Finding, name: &str, count: u64) {
    assert!(
        finding
            .evidence()
            .iter()
            .any(|entry| { entry.name() == name && *entry.value() == EvidenceValue::Count(count) }),
        "missing {name} = {count} in {:?}",
        finding.evidence()
    );
}

/// What a person reads below the summary: what to know first, and the commands.
fn expect_steps(finding: &Finding, words: &str) {
    let detail = finding.detail().unwrap_or_default();
    assert!(detail.contains(words), "{finding:?}");
    assert_eq!(
        finding.commands(),
        ["ck module stop plexus", "ck module start plexus"]
    );
}

#[test]
fn doctor_reports_a_newer_plexus_migration_ledger_without_migrating() {
    let homes = Homes::new();
    let store = homes.store();
    let latest = MIGRATIONS.last().unwrap().version;
    let sqlite = Connection::open(&store).unwrap();
    sqlite
        .execute_batch("CREATE TABLE cortexkit_schema_version (namespace TEXT, version INTEGER);")
        .unwrap();
    sqlite
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES ('plexus', ?1)",
            [latest + 1],
        )
        .unwrap();
    drop(sqlite);
    let before = fs::read(&store).unwrap();
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "store.newer_than_program");
    expect_count(finding, "store_version", u64::from(latest + 1));
    assert_eq!(fs::read(&store).unwrap(), before);
    assert!(!store.with_file_name("store.db-wal").exists());
    assert!(!store.with_file_name("store.db-shm").exists());
}

/// After an undone update the newer version's database is fine when it says so.
#[test]
fn doctor_asks_a_newer_database_whether_this_version_can_use_it() {
    let homes = Homes::new();
    let latest = MIGRATIONS.last().unwrap().version;
    let write = |statements: &str| {
        let sqlite = Connection::open(homes.store()).unwrap();
        sqlite.execute_batch(statements).unwrap();
    };
    write(&format!(
        "CREATE TABLE cortexkit_schema_version (namespace TEXT, version INTEGER);
         CREATE TABLE cortexkit_schema_needed (namespace TEXT PRIMARY KEY, version INTEGER);
         INSERT INTO cortexkit_schema_version VALUES ('plexus', {});
         INSERT INTO cortexkit_schema_needed VALUES ('plexus', {latest});",
        latest + 1
    ));
    let output = homes.check(Mode::Quick);
    assert!(output.findings().is_empty(), "{:?}", output.findings());
    write("UPDATE cortexkit_schema_needed SET version = version + 1");
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "store.newer_than_program");
    assert_eq!(finding.severity(), Severity::Error);
}

#[test]
fn doctor_reads_sqlite_header_user_version() {
    let homes = Homes::new();
    let sqlite = Connection::open(homes.store()).unwrap();
    let version = MIGRATIONS.last().unwrap().version + 10;
    sqlite.pragma_update(None, "user_version", version).unwrap();
    drop(sqlite);
    let output = homes.check(Mode::Quick);
    expect_count(
        expect_finding(&output, "store.newer_than_program"),
        "store_version",
        u64::from(version),
    );
}

#[test]
fn doctor_skips_a_live_wal_store_but_checks_the_catalog() {
    let homes = Homes::new();
    let store = homes.store();
    let sqlite = Connection::open(&store).unwrap();
    sqlite.pragma_update(None, "user_version", 10_000).unwrap();
    sqlite
        .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE example (name TEXT);")
        .unwrap();
    let wal = store.with_file_name("store.db-wal");
    let shm = store.with_file_name("store.db-shm");
    let before = [fs::read(&wal).unwrap(), fs::read(&shm).unwrap()];
    let bad = data_dir(&homes.data).join("catalog/bad.jsonc");
    fs::write(&bad, b"[broken").unwrap();
    for mode in [Mode::Quick, Mode::Full] {
        let output = homes.check(mode);
        let finding = expect_finding(&output, "store.in_use");
        assert_eq!(finding.severity(), Severity::Info);
        expect_path(finding, "store_file", &store);
        expect_path(
            expect_finding(&output, "catalog.unreadable"),
            "catalog_file_1",
            &bad,
        );
        assert_eq!(output.findings().len(), 2);
    }
    assert_eq!([fs::read(wal).unwrap(), fs::read(shm).unwrap()], before);
}

/// A program that ended leaves SQLite's `-wal` and `-shm` files behind. Its database gets
/// checked all the same, with the changes that are only in the `-wal` file.
#[test]
fn doctor_checks_the_store_that_an_ended_program_left_behind() {
    let homes = Homes::new();
    let store = homes.store();
    let running = Homes::new();
    let elsewhere = running.store();
    let sqlite = Connection::open(&elsewhere).unwrap();
    let version = MIGRATIONS.last().unwrap().version + 1;
    sqlite
        .execute_batch(
            "CREATE TABLE cortexkit_schema_version (namespace TEXT, version INTEGER);
             PRAGMA journal_mode = WAL;",
        )
        .unwrap();
    sqlite
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES ('plexus', ?1)",
            [version],
        )
        .unwrap();
    let names = ["store.db", "store.db-wal", "store.db-shm"];
    for name in names {
        fs::copy(elsewhere.with_file_name(name), store.with_file_name(name)).unwrap();
    }
    fs::write(store.with_file_name("plexus.lease"), b"1").unwrap();
    let left = names.map(|name| fs::read(store.with_file_name(name)).unwrap());
    for mode in [Mode::Quick, Mode::Full] {
        let output = homes.check(mode);
        let finding = expect_finding(&output, "store.newer_than_program");
        expect_count(finding, "store_version", u64::from(version));
        assert_eq!(output.findings().len(), 1);
    }
    let after = names.map(|name| fs::read(store.with_file_name(name)).unwrap());
    assert!(after == left, "the check changed the database's files");
}

#[test]
fn doctor_names_a_damaged_database_in_either_mode() {
    let homes = Homes::new();
    let store = homes.store();
    let sqlite = Connection::open(&store).unwrap();
    sqlite
        .execute_batch(
            "CREATE TABLE example (name TEXT); INSERT INTO example VALUES ('untouched');",
        )
        .unwrap();
    let root_page: u32 = sqlite
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'example'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let page_size: u32 = sqlite
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    drop(sqlite);
    let mut damaged = fs::read(&store).unwrap();
    damaged[((root_page - 1) * page_size) as usize] = 0xff;
    fs::write(&store, &damaged).unwrap();
    expect_finding(&homes.check(Mode::Quick), "store.corrupt");
    let output = homes.check(Mode::Full);
    let finding = expect_finding(&output, "store.corrupt");
    expect_path(finding, "store_file", &store);
    // A plain report prints only the summaries, so they must name the folder.
    assert!(finding.summary().contains(DATA_FOLDER), "{finding:?}");
    expect_steps(finding, "Set these again");
    assert!(finding.evidence().iter().any(|entry| {
        entry.name() == "first_problem"
            && matches!(entry.value(), EvidenceValue::Ref(detail) if !detail.is_empty())
    }));
    assert_eq!(fs::read(&store).unwrap(), damaged);
    assert!(!store.with_file_name("store.db-wal").exists());
    assert!(!store.with_file_name("store.db-shm").exists());

    // The damage that stops the module with the first page that it reads.
    fs::write(&store, [b'x'; 4096]).unwrap();
    expect_finding(&homes.check(Mode::Quick), "store.corrupt");
}

#[test]
fn doctor_uses_the_configured_catalog_and_bounds_file_evidence() {
    let homes = Homes::new();
    fs::write(
        settings_path(&homes.config),
        b"{ // Relative to the module data folder.\n\"catalog_dir\":\"alternate\",\n}\n",
    )
    .unwrap();
    let catalog = data_dir(&homes.data).join("alternate");
    fs::create_dir(&catalog).unwrap();
    let normalized = subc_jsonc::jsonc_to_json(VALID_CATALOG).unwrap();
    let mut invalid: serde_json::Value = serde_json::from_str(&normalized).unwrap();
    invalid["future_unknown_field"] = serde_json::json!(true);
    let invalid = serde_json::to_vec(&invalid).unwrap();
    for i in 1..=16 {
        fs::write(catalog.join(format!("bad-{i:02}.jsonc")), &invalid).unwrap();
    }
    fs::write(catalog.join("good.jsonc"), VALID_CATALOG).unwrap();
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "catalog.unreadable");
    expect_path(finding, "catalog_dir", &catalog);
    expect_count(finding, "refused_count", 16);
    assert_eq!(finding.evidence().len(), 16);
    for i in 1..=14 {
        expect_path(
            finding,
            &format!("catalog_file_{i}"),
            &catalog.join(format!("bad-{i:02}.jsonc")),
        );
    }
}

/// The module refuses to start on such a folder.
#[test]
fn doctor_reports_a_catalog_folder_without_manifests() {
    let homes = Homes::new();
    let catalog = data_dir(&homes.data).join("catalog");
    fs::rename(
        catalog.join("github_rest.jsonc"),
        catalog.join("github_rest.json"),
    )
    .unwrap();
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "catalog.unreadable");
    expect_path(finding, "catalog_dir", &catalog);
    expect_count(finding, "refused_count", 0);
    assert_eq!(finding.evidence().len(), 2);
}

#[test]
fn doctor_reports_malformed_journal_lines_without_replaying() {
    let homes = Homes::new();
    let dir = data_dir(&homes.data);
    let grant = dir.join("grant-revocations.jsonl");
    let rule = dir.join("rule-revocations.jsonl");
    let label = dir.join("label-narrowings.jsonl");
    let federated = dir.join("federated-deletions.jsonl");
    let restrictions = dir.join("restrictions.jsonl");
    let shared_denies = dir.join("shared-denies.jsonl");
    let paired_denies = dir.join("paired-denies.jsonl");
    let shared_removals = dir.join("shared-removals.jsonl");
    let grant_content = b"{\"principal\":\"example\",\"grant_id\":\"grant\",\"revoked_at_ms\":1}\n{\"principal\":\"\",\"grant_id\":\"grant\",\"revoked_at_ms\":1}\n";
    fs::write(&grant, grant_content).unwrap();
    fs::write(&rule, b"{\"rule_id\":\"\",\"revoked_at_ms\":1}\n").unwrap();
    fs::write(&federated, b"{}\n").unwrap();
    // A line without its restriction must not pass for a lifted one.
    fs::write(&restrictions, b"{\"kind\":\"tool_off\",\"subject\":{\"principal\":\"direct\",\"connection_id\":\"c\",\"connection_created_at_ms\":1,\"action\":\"send\"},\"at_ms\":1}\n").unwrap();
    fs::write(
        &shared_denies,
        b"{\"deny_id\":\"00000000000000000000000000000001\",\"at_ms\":1}\n",
    )
    .unwrap();
    fs::write(&paired_denies, b"{}\n").unwrap();
    fs::write(
        &shared_removals,
        b"{\"removal_id\":\"00000000000000000000000000000001\",\"at_ms\":1}\n",
    )
    .unwrap();
    // A torn final append is ignored by startup and must not be reported.
    fs::write(label, b"{incomplete").unwrap();
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "journal.unreadable");
    for (index, path, line) in [
        (1, grant.as_path(), 2),
        (2, &rule, 1),
        (3, &federated, 1),
        (4, &restrictions, 1),
        (5, &shared_denies, 1),
        (6, &paired_denies, 1),
        (7, &shared_removals, 1),
    ] {
        expect_path(finding, &format!("journal_file_{index}"), path);
        expect_count(finding, &format!("line_{index}"), line);
    }
    assert_eq!(finding.evidence().len(), 14);
    expect_steps(finding, "grant-revocations.jsonl, rule-revocations.jsonl");
    // With one damaged file, its name is in the text itself.
    for path in [
        &rule,
        &federated,
        &restrictions,
        &shared_denies,
        &paired_denies,
        &shared_removals,
    ] {
        fs::remove_file(path).unwrap();
    }
    let output = homes.check(Mode::Quick);
    let text = expect_finding(&output, "journal.unreadable").summary();
    assert!(
        text.contains("move grant-revocations.jsonl out of"),
        "{text}"
    );
    assert!(text.contains(DATA_FOLDER), "{text}");
    assert_eq!(fs::read(grant).unwrap(), grant_content);
    assert!(!homes.store().exists());
}

#[test]
fn doctor_does_not_guess_a_catalog_when_the_managed_settings_are_invalid() {
    let homes = Homes::new();
    let path = settings_path(&homes.config);
    let bytes = b"{\"catalog_dir\": 7}";
    fs::write(&path, bytes).unwrap();
    fs::write(
        data_dir(&homes.data).join("catalog/bad.jsonc"),
        b"not jsonc",
    )
    .unwrap();
    assert!(homes.check(Mode::Quick).findings().is_empty());
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn doctor_fix_refuses_a_finding_without_a_plan() {
    let homes = Homes::new();
    fs::write(
        data_dir(&homes.data).join("catalog/bad.jsonc"),
        b"not jsonc",
    )
    .unwrap();
    let output = homes.check(Mode::Quick);
    let finding = expect_finding(&output, "catalog.unreadable");
    let refusal = runner::fix(
        ckdev_binary(env!("CARGO_BIN_EXE_ck-plexus")),
        finding.id(),
        &format!("sha256:{}", "0".repeat(64)),
        1_000,
        Mode::Quick,
        &homes.options().with_force_setsid(true),
    )
    .unwrap();
    assert_eq!(refusal.result(), FixResult::Refused);
    assert_eq!(refusal.code(), Some("plan_changed"));
}

/// The list holds the target of every log call in the daemon crates, so this
/// also catches a misspelled target and a component nothing logs under.
#[test]
fn doctor_manifest_targets_are_exactly_the_known_log_components() {
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../doctor-manifest.json")).unwrap();
    let targets: BTreeSet<_> = manifest["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|template| template["target"].as_str().unwrap())
        .collect();
    let components: BTreeSet<_> = plexus_core::logging::COMPONENTS.iter().copied().collect();
    assert_eq!(targets, components);
}

#[test]
fn doctor_conformance() {
    struct Plexus(PathBuf);
    impl Adapter for Plexus {
        fn program(&self) -> &Path {
            &self.0
        }

        fn seed(&mut self, data: &Path, config: &Path) -> std::io::Result<()> {
            seed(data, config)?;
            let sqlite =
                Connection::open(data_dir(data).join("store.db")).map_err(std::io::Error::other)?;
            sqlite.execute_batch("CREATE TABLE retained (value TEXT); INSERT INTO retained VALUES ('unchanged');")
                .map_err(std::io::Error::other)?;
            Ok(())
        }
    }

    // There are no apply plans, so the adapter does not opt in to kit fixes
    // and never enables a test-only prompt path in the real binary.
    let rules = cortexkit_doctor_conformance::run(&mut Plexus(ckdev_binary(env!(
        "CARGO_BIN_EXE_ck-plexus"
    ))));
    for rule in &rules {
        eprintln!("{}: {:?}", rule.name, rule.outcome);
        assert!(
            !matches!(rule.outcome, Outcome::Failed { .. }),
            "{}: {:?}",
            rule.name,
            rule.outcome
        );
    }
    for name in [
        "output.valid",
        "check.read_only",
        "check.full",
        "manifest.valid",
        "manifest.digest",
    ] {
        assert!(
            rules
                .iter()
                .any(|rule| rule.name == name && matches!(rule.outcome, Outcome::Passed)),
            "{name} did not pass"
        );
    }
}
