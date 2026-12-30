//! Offline diagnostics. None of these checks opens the daemon's writer store.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use cortexkit_causes::Cause;
use cortexkit_doctor::module::{self, CheckError, FixOutcome, FixRefusal};
use cortexkit_doctor::{
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};
use plexus_core::causes::{Names, Why};

use crate::{catalog_loader, settings, DEFAULT_MODULE_ID};

mod store;

const MANIFEST: &str = include_str!("../doctor-manifest.json");
/// The folder that a person has to find. A plain report prints only the summary,
/// without the path in the evidence.
macro_rules! data_folder {
    () => {
        if cfg!(windows) {
            r"%LOCALAPPDATA%\cortexkit\plexus"
        } else {
            "~/.local/share/cortexkit/plexus"
        }
    };
}

// `ck upgrade` leaves the catalog alone while the version is current.
const CATALOG_UNREADABLE: &str = "Service Connections can't start because it can't read its catalog files. Run `ck setup plexus` to put them back.";
pub(crate) const DAMAGED_JOURNAL: &str =
    "A list of removed permissions is damaged, so Service Connections can't start.";
const JOURNAL_AFTER: &str = "Move them away only if you haven't put back an older store.db. Otherwise permissions that you removed since then count again.";
const STORE_IN_USE: &str = "Service Connections is running, so this check skipped its database. To check it, run `ck doctor --full`.";
const STORE_NEWER_THAN_PROGRAM: &str = "A newer version of Service Connections changed the database, so this version can't start. Run `ck upgrade` to install the newest version.";
const STORE_AFTER: &str = "With a new database, your plugins, stored keys and GitHub bots come back by themselves. Set these again: which Fonsos may use a plugin, what you always allow, limits, watches, the servers that you added, and blocks for services that you connect again.\nKeep the old files. Parts of them may still be readable.";

fn store_corrupt() -> String {
    format!("Service Connections' database is damaged. Run `ck module stop plexus`, move store.db and any store.db-* files out of {}, then run `ck module start plexus`.", data_folder!())
}

/// Several files can be damaged at once, and their names don't all fit into one line.
fn journal_unreadable(files: &[&str]) -> String {
    let files = match files {
        [file] => *file,
        _ => "the damaged files",
    };
    format!(
        "{DAMAGED_JOURNAL} Run `ck module stop plexus`, move {files} out of {}, then start it.",
        data_folder!()
    )
}

pub(crate) fn damaged_journal_reason<'a>(files: impl IntoIterator<Item = &'a str>) -> Why {
    Why::ListDamaged {
        files: Names::from_names(files),
        folder: data_folder!().into(),
    }
}

pub fn run(args: &[impl AsRef<OsStr>]) -> ExitCode {
    module::run(
        args,
        check,
        |_| Ok(()),
        // No finding has a plan, so the helper refuses before reaching this callback.
        |_| FixOutcome::refused(FixRefusal::PlanChanged),
        MANIFEST,
    )
}

fn check(mode: Mode) -> Result<Vec<Finding>, CheckError> {
    // Filesystem reads can stall, even without taking SQLite locks. Leave a
    // second for process startup and the helper to write its response.
    let budget = match mode {
        Mode::Quick => Duration::from_secs(9),
        Mode::Full => Duration::from_secs(30 * 60 - 1),
    };
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send(check_homes(mode));
        })
        .map_err(|_| CheckError)?;
    receive.recv_timeout(budget).map_err(|_| CheckError)?
}

fn check_homes(mode: Mode) -> Result<Vec<Finding>, CheckError> {
    let data_home = PathBuf::from(cortexkit_store_types::resolve_data_home());
    let config_home = PathBuf::from(cortexkit_store_types::resolve_config_home());
    if !data_home.is_absolute() || !config_home.is_absolute() {
        return Err(CheckError);
    }
    // Join each part as a path. The shared store path is a `/`-joined string, and
    // under a Windows verbatim root (`\\?\C:\...`) `/` is not a separator.
    let data_dir = &data_home.join("cortexkit").join(DEFAULT_MODULE_ID);
    let store_path = data_dir.join("store.db");
    let mut findings = Vec::new();
    if confined_data_dir(&data_home, data_dir)? {
        store::check(mode, &store_path, &mut findings)?;
        check_journals(data_dir, &mut findings)?;
    }
    check_settings_and_catalog(&config_home, data_dir, &mut findings)?;
    Ok(findings)
}

fn confined_data_dir(data_home: &Path, data_dir: &Path) -> Result<bool, CheckError> {
    let real_dir = match data_dir.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(CheckError),
    };
    let real_home = data_home.canonicalize().map_err(|_| CheckError)?;
    if !real_dir.starts_with(real_home) {
        return Err(CheckError);
    }
    Ok(true)
}

fn finding(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
    cause: Option<Cause>,
) -> Result<Finding, CheckError> {
    let finding = Finding::new(
        FindingId::new(id).map_err(|_| CheckError)?,
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
    .map_err(|_| CheckError)?;
    match cause {
        Some(cause) => finding.with_causes(vec![cause]).map_err(|_| CheckError),
        None => Ok(finding),
    }
}

/// Adds what a person should know before they follow the summary, and its commands.
fn with_steps(finding: Finding, detail: &str) -> Result<Finding, CheckError> {
    let commands = ["ck module stop plexus", "ck module start plexus"].map(str::to_owned);
    finding
        .with_detail(detail)
        .and_then(|finding| finding.with_commands(commands.into()))
        .map_err(|_| CheckError)
}

fn path_evidence(name: &str, category: PathCategory, path: &Path) -> Result<Evidence, CheckError> {
    Evidence::new(
        name,
        EvidenceValue::Path {
            category,
            path: path.to_string_lossy().into_owned(),
        },
    )
    .map_err(|_| CheckError)
}

fn count_evidence(name: &str, count: u64) -> Result<Evidence, CheckError> {
    Evidence::new(name, EvidenceValue::Count(count)).map_err(|_| CheckError)
}

fn detail_evidence(name: &str, text: &str) -> Result<Evidence, CheckError> {
    let mut end = text.len().min(256);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Evidence::new(name, EvidenceValue::Ref(text[..end].to_owned())).map_err(|_| CheckError)
}

fn check_journals(data_dir: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let issues = plexus_core::storage::check_revocation_journals(data_dir);
    if issues.is_empty() {
        return Ok(());
    }
    let files: Vec<_> = issues
        .iter()
        .filter_map(|issue| issue.path.file_name()?.to_str())
        .collect();
    let mut evidence = Vec::new();
    for (index, issue) in issues.iter().enumerate() {
        let index = index + 1;
        evidence.push(path_evidence(
            &format!("journal_file_{index}"),
            PathCategory::Data,
            &issue.path,
        )?);
        if let Some(line) = issue.malformed_line {
            evidence.push(count_evidence(&format!("line_{index}"), line as u64)?);
        }
    }
    let damaged = finding(
        "journal.unreadable",
        Severity::Error,
        &journal_unreadable(&files),
        evidence,
        damaged_journal_reason(files.iter().copied()).cause(),
    )?;
    let detail = format!("Damaged: {}.\n{JOURNAL_AFTER}", files.join(", "));
    findings.push(with_steps(damaged, &detail)?);
    Ok(())
}

fn check_settings_and_catalog(
    config_home: &Path,
    data_dir: &Path,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    let path = settings::managed_settings_path(config_home, DEFAULT_MODULE_ID);
    let Ok(boot) = settings::offline_boot_settings(&path, DEFAULT_MODULE_ID, data_dir) else {
        // The supervisor reports invalid settings layers. Do not guess which
        // catalog to inspect when there is no valid configured path.
        return Ok(());
    };
    let directory = &boot.catalog_dir;
    let files = catalog_loader::read_catalog(directory);
    let mut evidence = vec![path_evidence(
        "catalog_dir",
        if directory.starts_with(data_dir) {
            PathCategory::Data
        } else {
            PathCategory::Other
        },
        directory,
    )?];
    let mut refused = 0;
    // A folder that can't be read, or holds no manifest, stops the start as
    // well. The evidence names it, and `--check-catalog` says what is wrong.
    if let Ok(files) = files {
        for catalog_loader::CatalogFile { path, manifest } in files {
            if manifest.is_ok() {
                continue;
            }
            refused += 1;
            if refused <= 14 {
                evidence.push(path_evidence(
                    &format!("catalog_file_{refused}"),
                    if path.starts_with(data_dir) {
                        PathCategory::Data
                    } else {
                        PathCategory::Other
                    },
                    &path,
                )?);
            }
        }
        if refused == 0 {
            return Ok(());
        }
    }
    evidence.push(count_evidence("refused_count", refused)?);
    findings.push(finding(
        "catalog.unreadable",
        Severity::Error,
        CATALOG_UNREADABLE,
        evidence,
        Why::CatalogUnreadable.cause(),
    )?);
    Ok(())
}

#[cfg(test)]
pub(crate) use tests::{health_cause_cases, recorded_damaged_list};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_finding_summaries_fit_the_wire_limit() {
        for summary in [
            CATALOG_UNREADABLE,
            // The longest name of a journal.
            &journal_unreadable(&["federated-deletions.jsonl"]),
            &journal_unreadable(&["rule-revocations.jsonl", "restrictions.jsonl"]),
            STORE_IN_USE,
            STORE_NEWER_THAN_PROGRAM,
            &store_corrupt(),
        ] {
            assert!((1..=200).contains(&summary.chars().count()), "{summary}");
            assert!(
                finding("test", Severity::Info, summary, vec![], None).is_ok(),
                "{summary}"
            );
        }
    }

    #[test]
    fn doctor_damaged_list_sample_has_the_finding_and_cause() {
        use serde_json::json;

        let report = recorded_damaged_list();
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding["id"], "journal.unreadable");
        assert_eq!(
            finding["summary"],
            journal_unreadable(&["rule-revocations.jsonl"])
                .replace(data_folder!(), "~/.local/share/cortexkit/plexus")
        );
        assert_eq!(
            finding["causes"],
            json!([{
                "code":"list_damaged", "group":"disk",
                "values":{"files":{"names":["rule-revocations.jsonl"], "total":1}, "folder":"~/.local/share/cortexkit/plexus"}
            }])
        );
        let path = &finding["evidence"][0]["value"]["path"];
        assert_eq!(
            path,
            "/home/example/.local/share/cortexkit/plexus/rule-revocations.jsonl"
        );
    }

    fn damaged_list_at(data_dir: &Path) -> Vec<Finding> {
        std::fs::write(
            data_dir.join("rule-revocations.jsonl"),
            b"{\"rule_id\":\"\",\"revoked_at_ms\":1}\n",
        )
        .unwrap();
        let mut findings = Vec::new();
        check_journals(data_dir, &mut findings).unwrap();
        findings
    }

    pub(crate) fn recorded_damaged_list() -> serde_json::Value {
        let dir = plexus_core::test_scratch::Scratch::directory("doctor-damaged-list");
        let output = cortexkit_doctor::CheckOutput::new(damaged_list_at(dir.path())).unwrap();
        // The sample is the same on every system, so Windows says the other one's folder.
        let folder = |text: &str| {
            serde_json::to_string(text)
                .unwrap()
                .trim_matches('"')
                .to_owned()
        };
        let text = serde_json::to_string(&output)
            .unwrap()
            .replace(&folder(data_folder!()), "~/.local/share/cortexkit/plexus");
        let mut sample: serde_json::Value = serde_json::from_str(&text).unwrap();
        for evidence in sample["findings"][0]["evidence"].as_array_mut().unwrap() {
            if evidence["name"] == "journal_file_1" {
                evidence["value"]["path"] = serde_json::json!(
                    "/home/example/.local/share/cortexkit/plexus/rule-revocations.jsonl"
                );
            }
        }
        sample
    }

    pub(crate) fn health_cause_cases() -> Vec<(&'static str, Finding)> {
        use cortexkit_doctor::store::NotRead;
        use plexus_core::test_scratch::Scratch;

        let dir = Scratch::directory("doctor-cause-cases");
        let path = dir.path().join("store.db");
        let mut cases = Vec::new();
        for (state, code) in [
            (NotRead::InUse, "not_checked_in_use"),
            (NotRead::NetworkFileSystem, "not_checked_network_disk"),
            (NotRead::LogWithoutLease, "not_checked_maybe_in_use"),
            (NotRead::LogNeedsWrite, "not_checked_needs_start"),
            (NotRead::InterruptedWrite, "not_checked_needs_start"),
            (NotRead::LinkElsewhere, "not_checked_elsewhere"),
            (
                NotRead::CannotAsk(std::io::ErrorKind::PermissionDenied.into()),
                "not_checked_unreadable",
            ),
        ] {
            cases.push((code, store::unchecked(state, &path).unwrap()));
        }
        let setup = rusqlite::Connection::open(&path).unwrap();
        setup
            .execute_batch("PRAGMA user_version=9999; CREATE TABLE example (name TEXT);")
            .unwrap();
        drop(setup);
        let mut findings = Vec::new();
        store::check(Mode::Quick, &path, &mut findings).unwrap();
        assert_eq!(findings.len(), 1);
        cases.push(("database_newer", findings.pop().unwrap()));
        std::fs::write(&path, [b'x'; 1024]).unwrap();
        store::check(Mode::Full, &path, &mut findings).unwrap();
        assert_eq!(findings.len(), 1);
        cases.push(("database_damaged", findings.pop().unwrap()));
        let mut damaged = damaged_list_at(dir.path());
        assert_eq!(damaged.len(), 1);
        cases.push(("list_damaged", damaged.pop().unwrap()));
        check_settings_and_catalog(dir.path(), dir.path(), &mut findings).unwrap();
        assert_eq!(findings.len(), 1);
        cases.push(("catalog_unreadable", findings.pop().unwrap()));
        cases
    }
}
