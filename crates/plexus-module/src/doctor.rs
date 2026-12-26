//! Offline diagnostics. None of these checks opens the daemon's writer store.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use cortexkit_doctor::module::{self, CheckError, FixOutcome, FixRefusal};
use cortexkit_doctor::{
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};

use crate::{catalog_loader, settings, DEFAULT_MODULE_ID};

mod store;

const MANIFEST: &str = include_str!("../doctor-manifest.json");
const CATALOG_UNREADABLE: &str = "Service Connections won't start because it can't read some catalog files. Run ck-plexus --check-catalog on the folder shown, or restore Service Connections from Backup & Restore in Alfonso Desktop.";
const JOURNAL_UNREADABLE: &str = "A record of removed permissions is damaged, so Service Connections won't start. Restore Service Connections from Backup & Restore in Alfonso Desktop.";
// A running program and a crash both leave SQLite's extra files behind, and
// nothing here can tell which it was. Say both, with the way out.
const STORE_IN_USE: &str = "Service Connections' store is in use, or a crash or power cut left it open, so this check skipped it. If Service Connections won't start, restore it from Backup & Restore in Alfonso Desktop.";
const STORE_NEWER_THAN_PROGRAM: &str = "Service Connections' store was upgraded by a newer build. This build still runs on it but may ignore what the newer build added. Run `ck upgrade` to install the newest release.";
const STORE_CORRUPT: &str = "Service Connections' store failed its integrity check. Restore Service Connections from Backup & Restore in Alfonso Desktop.";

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
) -> Result<Finding, CheckError> {
    Finding::new(
        FindingId::new(id).map_err(|_| CheckError)?,
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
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
    findings.push(finding(
        "journal.unreadable",
        Severity::Error,
        JOURNAL_UNREADABLE,
        evidence,
    )?);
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
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_finding_summaries_fit_the_wire_limit() {
        for summary in [
            CATALOG_UNREADABLE,
            JOURNAL_UNREADABLE,
            STORE_IN_USE,
            STORE_NEWER_THAN_PROGRAM,
            STORE_CORRUPT,
        ] {
            assert!((1..=200).contains(&summary.chars().count()), "{summary}");
            assert!(
                finding("test", Severity::Info, summary, vec![]).is_ok(),
                "{summary}"
            );
        }
    }
}
