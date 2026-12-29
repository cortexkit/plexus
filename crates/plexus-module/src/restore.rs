//! Offline command entry point; no daemon configuration or clients are started.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cortexkit_restore::answer::{
    codes, Answer, AnswerResult, Clock, CountRow, HereNow, Progress, WaitsFor,
};
use cortexkit_restore::call::{Call, CallKind};
use cortexkit_restore::folder::{FolderError, Handoff};
use cortexkit_restore::plan::Plan;
use cortexkit_restore::run::{Phase, Step};
use cortexkit_restore::What;
use cortexkit_store::StorageDescriptor;
use plexus_core::causes::{Names, Why, SHARED_REMOVALS_UNDELIVERED};
use plexus_core::restore::{self, Backup, Counts, Error, Files, Outcome, Summary, Work};

use crate::engram_catalog::{portable_entries, PortableEntry};
use crate::DEFAULT_MODULE_ID;

mod run;
#[cfg(test)]
#[path = "restore/tests.rs"]
pub(crate) mod tests;
pub(crate) use cortexkit_restore::call::USAGE;

const RECHECK_AFTER: Duration = Duration::from_secs(3);

pub fn run(args: &[OsString]) -> ExitCode {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        cortexkit_cli_output::outln!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let command = Call::parse_or_exit(args.iter().cloned());
    let data = PathBuf::from(cortexkit_store_types::resolve_data_home());
    let work = if command.json {
        progress(Progress::new(io::stdout(), "files"))
    } else {
        Work::new(|| {})
    };
    let answer = match execute(
        &data.join("cortexkit").join(DEFAULT_MODULE_ID),
        &command,
        &run::Service,
        work,
        Instant::now,
    ) {
        Ok(answer) => answer,
        Err(reason) => {
            std::eprintln!("The files couldn't be brought back: {reason}.");
            return ExitCode::from(3);
        }
    };
    if command.json {
        answer
            .write_to(&mut io::stdout().lock())
            .map_or(ExitCode::FAILURE, |code| ExitCode::from(code as u8))
    } else {
        cortexkit_cli_output::outln!("{}", answer.sentence);
        ExitCode::from(answer.exit_code() as u8)
    }
}

fn progress<W: Write + Send + 'static, C: Clock + Send + 'static>(
    progress: Progress<W, C>,
) -> Work {
    let state = Mutex::new((progress, 0u64));
    Work::new(move || {
        if let Ok(mut state) = state.lock() {
            let (progress, done) = &mut *state;
            *done += 1;
            let _ = progress.worked(*done, None);
        }
    })
}

fn unknown_entry() -> Error {
    Error::Failed("the backup catalog has an entry that the restore doesn't know".into())
}

fn catalog(portable: &[PortableEntry]) -> Result<Files, Error> {
    let mut db = None;
    let mut journals = Vec::new();
    for entry in portable {
        match entry.mechanism.as_str() {
            "page-db" if db.is_none() => db = Some(entry.path.as_str()),
            "filetree" if entry.path.ends_with(".jsonl") => journals.push(entry.path.as_str()),
            _ => return Err(unknown_entry()),
        }
    }
    Files::from_catalog(db.ok_or_else(unknown_entry)?, &journals)
}

enum Refusal {
    Store(Error),
    Folder(FolderError),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

impl From<FolderError> for Refusal {
    fn from(error: FolderError) -> Self {
        Self::Folder(error)
    }
}

fn same_folder(left: &Path, right: &Path) -> bool {
    left == right
        || left
            .canonicalize()
            .ok()
            .zip(right.canonicalize().ok())
            .is_some_and(|(l, r)| l == r)
}

fn step_for_call(step: &Step, phase: Phase, folder: Option<&Path>) -> Result<(), Error> {
    let confirmed_folder = if phase == Phase::Undo {
        &step.undo
    } else {
        &step.folder
    };
    if step.phase != phase
        || folder.is_some_and(|folder| {
            !confirmed_folder
                .as_ref()
                .is_some_and(|path| path.is_absolute() && same_folder(folder, path))
        })
        || (matches!(phase, Phase::Check | Phase::Place)
            && (!step.undo.as_ref().is_some_and(|path| path.is_absolute())
                || step.document_sha256.is_none()))
    {
        return Err(Error::RunUnknown);
    }
    Ok(())
}

fn read_backup(
    folder: &Path,
    command: &Call,
    confirmed: Option<(&Plan, &Step)>,
    entries: &[PortableEntry],
    work: &Work,
) -> Result<Backup, Refusal> {
    let handoff = Handoff::open(folder, DEFAULT_MODULE_ID)?;
    if let Some((plan, step)) = confirmed {
        handoff.check_source(plan)?;
        if step.document_sha256.as_deref() != Some(&handoff.document_sha256()?) {
            return Err(Error::WrongFolder.into());
        }
        if handoff
            .restore_run
            .as_ref()
            .is_some_and(|id| Some(id) != command.run.as_ref())
            || handoff.undo.as_deref().map(Path::new).is_some_and(|undo| {
                !undo.is_absolute()
                    || !step
                        .undo
                        .as_ref()
                        .is_some_and(|path| same_folder(undo, path))
            })
        {
            return Err(Error::RunUnknown.into());
        }
    }
    handoff.verify_with(|_| work.tick())?;
    let root = handoff
        .root()
        .canonicalize()
        .map_err(|_| Error::WrongFolder)?;
    let mut sources = std::collections::BTreeMap::new();
    for entry in entries {
        if let Some(record) = handoff
            .entries
            .iter()
            .find(|record| record.id == entry.entry_id)
        {
            if !matches!(record.to_is.as_deref(), None | Some("file")) {
                return Err(Error::WrongFolder.into());
            }
            let directory = handoff.entry(&record.id)?;
            let path = (|| {
                let mut entries = fs::read_dir(directory).ok()?;
                let file = entries.next()?.ok()?;
                if entries.next().is_some() || !file.file_type().ok()?.is_file() {
                    return None;
                }
                file.path().canonicalize().ok()
            })()
            .ok_or(Error::WrongFolder)?;
            sources.insert(entry.path.clone(), path);
        }
    }
    let computer = handoff.computer.unwrap_or_default();
    Ok(Backup {
        root,
        run: handoff.run.unwrap_or_else(|| "backup".into()),
        computer_name: computer.name.unwrap_or_default(),
        machine_id: computer.machine_id.unwrap_or_default(),
        made_at_ms: i64::try_from(handoff.made_at_ms.unwrap_or_default()).unwrap_or(i64::MAX),
        this_computer: handoff.this_computer,
        undo: confirmed.and_then(|(_, step)| step.undo.clone()),
        may_replace_unreadable: match confirmed {
            Some((plan, _)) => plan
                .modules
                .iter()
                .filter(|module| module.module == DEFAULT_MODULE_ID)
                .flat_map(|module| &module.lost_here)
                .any(|row| row.what.as_str() == What::UNREADABLE),
            None => matches!(command.kind, CallKind::TakeOver { replace: true, .. }),
        },
        sources,
    })
}

fn restore_at(
    data: &Path,
    command: &Call,
    runs: &impl run::Runs,
    work: Work,
    now: impl Fn() -> Instant,
) -> Result<Outcome, Refusal> {
    let (phase, folder) = match &command.kind {
        CallKind::Here => (Phase::Here, None),
        CallKind::Undo { folder } => (Phase::Undo, Some(folder.as_path())),
        CallKind::Check { folder } => (Phase::Check, Some(folder.as_path())),
        CallKind::TakeOver { folder, .. } => (Phase::Place, Some(folder.as_path())),
    };
    let entries = portable_entries();
    let files = catalog(&entries)?;
    let run = command.run.as_deref();
    let reply = run
        .map(|id| runs.lookup(id).ok_or(Error::RunUnknown))
        .transpose()?;
    let (plan, step) = if let (Some(id), Some(reply)) = (run, reply.as_ref()) {
        let (plan, step) = reply
            .verify_step_for(id, DEFAULT_MODULE_ID)
            .map_err(|_| Error::RunUnknown)?;
        step_for_call(step, phase, folder)?;
        (Some(plan), Some(step))
    } else {
        (None, None)
    };
    let storage: StorageDescriptor = match step.and_then(|step| step.storage.clone()) {
        Some(storage) => serde_json::from_value(storage).map_err(|_| Error::RunUnknown)?,
        None => restore::destination(data, &files)?,
    };
    if storage.module_id != DEFAULT_MODULE_ID {
        return Err(Error::RunUnknown.into());
    }
    if phase == Phase::Here {
        return Ok(restore::here(
            &storage,
            &files,
            plan.map(|plan| plan.this_computer),
            work,
        )?);
    }
    if phase == Phase::Undo {
        let folder = step
            .and_then(|step| step.undo.as_deref())
            .or(folder)
            .ok_or(Error::WrongFolder)?;
        return Ok(restore::undo(&storage, &files, folder, work)?);
    }
    let folder = step
        .and_then(|step| step.folder.as_deref())
        .or(folder)
        .ok_or(Error::WrongFolder)?;
    let started = now();
    let backup = read_backup(folder, command, plan.zip(step), &entries, &work)?;
    Ok(restore::apply(
        &storage,
        &files,
        &backup,
        phase == Phase::Check,
        work,
        || {
            if let Some(id) = run {
                if now().duration_since(started) > RECHECK_AFTER {
                    let latest = runs.lookup(id).ok_or(Error::RunUnknown)?;
                    latest
                        .verify_step_for(id, DEFAULT_MODULE_ID)
                        .map_err(|_| Error::RunUnknown)?;
                    if Some(&latest) != reply.as_ref() {
                        return Err(Error::RunUnknown);
                    }
                }
            }
            Ok(())
        },
    )?)
}

fn execute(
    data: &Path,
    command: &Call,
    runs: &impl run::Runs,
    work: Work,
    now: impl Fn() -> Instant,
) -> Result<Answer, String> {
    Ok(match restore_at(data, command, runs, work, now) {
        Ok(Outcome::WouldPlace(summary)) => answered(summary, None),
        Ok(Outcome::Placed(summary, undo)) => answered(summary, Some(undo)),
        Ok(Outcome::Nothing) => {
            let mut answer = Answer::new(AnswerResult::Nothing, "There is nothing to bring back.");
            answer.needs_bytes = Some(0);
            answer
        }
        Ok(Outcome::Undone(undo)) => {
            let mut sentence = "Your previous files are back.".to_owned();
            if undo.carried_journals {
                sentence.push_str(" What you revoked since the restore stays revoked.");
            }
            if undo.sent_unreadable {
                sentence.push_str(" What was sent to GitHub and which searches were paid for since the restore couldn't be read. The files are kept in the undo folder.");
            }
            Answer::new(AnswerResult::Undone, sentence)
        }
        Ok(Outcome::Here(counts, unreadable)) => {
            let sentence = if unreadable {
                "What's here can't be read. It's kept for 30 days, and the backup takes its place."
                    .into()
            } else if counts == Counts::default() {
                "There are no counts to show.".into()
            } else {
                format!(
                    "{} {} here now.",
                    count_sentence(counts),
                    if singular(counts) { "is" } else { "are" }
                )
            };
            let mut answer = Answer::new(AnswerResult::Nothing, sentence);
            answer.here_now = here_counts(counts, unreadable);
            answer
        }
        Err(Refusal::Folder(error)) => Answer::refused(
            error.code(),
            if error.code() == codes::OTHER_MODULE {
                "This backup belongs to a different part of CortexKit."
            } else {
                "This backup folder can't be used."
            },
        ),
        Err(Refusal::Store(Error::Failed(reason))) => return Err(reason),
        Err(Refusal::Store(Error::UndoMissing)) => {
            return Err("the undo folder isn't whole, or it isn't one of ours".into())
        }
        Err(Refusal::Store(error)) => refused(error),
    })
}

fn counted(counts: Counts) -> Vec<CountRow> {
    [
        ("connections", counts.connections),
        ("permissions", counts.permissions),
    ]
    .into_iter()
    .filter_map(|(what, count)| count.map(|count| CountRow::new(what, count)))
    .collect()
}

fn here_counts(counts: Counts, unreadable: bool) -> Vec<HereNow> {
    if unreadable {
        vec![HereNow::unreadable_store()]
    } else {
        counted(counts)
            .into_iter()
            .map(|row| HereNow::counted(row.what, row.count))
            .collect()
    }
}

fn answered(summary: Summary, undo: Option<PathBuf>) -> Answer {
    let kind = if undo.is_some() {
        AnswerResult::Placed
    } else {
        AnswerResult::WouldPlace
    };
    let verb = if undo.is_some() {
        "come back"
    } else {
        "would come back"
    };
    let counts = count_sentence(summary.comes_back);
    let verb = if verb == "come back" && singular(summary.comes_back) {
        "comes back"
    } else {
        verb
    };
    let mut answer = Answer::new(kind, format!("{counts} {verb} from the backup."));
    answer.comes_back = counted(summary.comes_back);
    answer.here_now = here_counts(summary.here_now, summary.here_unreadable);
    answer.needs_bytes = Some(summary.needs_bytes);
    answer.undo = undo;
    if !summary.local_servers.is_empty() && answer.result == AnswerResult::Placed {
        let servers = Names {
            total: summary.local_servers.len() as u64,
            names: summary.local_servers,
        };
        if let Some(cause) = (Why::AddLocalServers { servers }).cause() {
            answer = answer
                .with_todo(cause)
                .expect("a placed answer can name programs to add");
        }
    }
    answer
}

fn singular(counts: Counts) -> bool {
    matches!(
        (counts.connections, counts.permissions),
        (Some(1), None) | (None, Some(1))
    )
}

fn count_sentence(counts: Counts) -> String {
    let name = |n, noun| {
        if n == 1 {
            format!("{n} {noun}")
        } else {
            format!("{n} {noun}s")
        }
    };
    match (counts.connections, counts.permissions) {
        (Some(c), Some(p)) => format!("{} and {}", name(c, "connection"), name(p, "permission")),
        (Some(c), None) => name(c, "connection"),
        (None, Some(p)) => name(p, "permission"),
        (None, None) => "Your files".into(),
    }
}

fn refused(error: Error) -> Answer {
    let (code, sentence) = match error {
        Error::WrongFolder => (
            codes::FOLDER_UNREADABLE,
            "This backup folder can't be used.",
        ),
        Error::EarlierTry => (
            codes::FOLDER_UNREADABLE,
            "Take back the earlier restore and empty its undo folder before trying again.",
        ),
        Error::FonsoNotMadeHere(ids) => {
            let cause = Why::FonsoNotMadeHere
                .cause()
                .expect("this refusal needs no cause values");
            let mut answer = Answer::refused(
                "fonso_not_made_here",
                "A Fonso that moved to this computer would lose newer data with this backup, so nothing was changed.",
            )
            .with_causes(&cause.into());
            answer.extra.insert("ids".into(), serde_json::json!(ids));
            return answer;
        }
        Error::NoDestination => (
            codes::NO_DESTINATION,
            "There's no place to bring these files back to.",
        ),
        Error::NoRoom {
            needs_bytes,
            free_bytes,
        } => {
            return Answer::no_room(
                "There isn't enough room to bring these files back.",
                needs_bytes,
                free_bytes,
            )
        }
        Error::UpdateRequired => (codes::UPDATE_REQUIRED, "Update CortexKit first."),
        Error::DamagedBackup => {
            let cause = Why::DamagedBackup
                .cause()
                .expect("damaged backup needs no cause values");
            return Answer::refused("damaged_backup", "The backup can't be read.")
                .with_causes(&cause.into());
        }
        Error::SharedRemovalsUndelivered => {
            return Answer::undelivered(
                SHARED_REMOVALS_UNDELIVERED,
                Some(WaitsFor::Module { id: "callosum".into() }),
            );
        }
        Error::InUse => (
            codes::IN_USE,
            "CortexKit is using these files. Stop it first.",
        ),
        Error::HereUnreadable => (
            codes::HERE_UNREADABLE,
            "What's here can't be read, so nothing was replaced. Agree to replace it, or repair it first.",
        ),
        Error::RunUnknown => (codes::RUN_UNKNOWN, "This restore run isn't available."),
        Error::Failed(_) | Error::UndoMissing => unreachable!("handled as command failures"),
    };
    Answer::refused(code, sentence)
}
