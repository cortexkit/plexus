//! Offline command entry point; no daemon configuration or clients are started.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use plexus_core::causes::{Names, Why};
use plexus_core::restore::{self, Backup, Counts, Error, Files, Outcome, Summary, Work};

use crate::engram_catalog::{portable_entries, PortableEntry};
use crate::DEFAULT_MODULE_ID;

mod run;
#[cfg(test)]
#[path = "restore/tests.rs"]
mod tests;
mod wire;
use wire::{Answer, Count, Progress, ProgressLine, ResultKind};

pub(crate) const USAGE: &str = "Bring back a backup while the module is stopped:\n  ck-plexus restore <folder> [--check] [--run <id>] [--json]\n  ck-plexus restore --undo <undo folder> [--run <id>] [--json]\n  ck-plexus restore --here [--run <id>] [--json]";

struct Invocation {
    folder: PathBuf,
    check: bool,
    undo: bool,
    here: bool,
    json: bool,
    run: Option<String>,
    replace: bool,
}

fn arguments(args: &[OsString]) -> Option<Invocation> {
    let mut args = args.iter();
    let first = args.next()?;
    let undo = first == "--undo";
    let here = first == "--here";
    let folder = if undo { args.next()? } else { first };
    if !here && (folder.is_empty() || folder.to_string_lossy().starts_with('-')) {
        return None;
    }
    let mut command = Invocation {
        folder: folder.into(),
        check: false,
        undo,
        here,
        json: false,
        run: None,
        replace: false,
    };
    while let Some(arg) = args.next() {
        if arg == "--check" && !undo && !here && !command.check {
            command.check = true;
        } else if arg == "--json" && !command.json {
            command.json = true;
        } else if arg == "--run" && command.run.is_none() {
            command.run = Some(
                args.next()?
                    .to_str()
                    .filter(|id| !id.is_empty() && !id.starts_with('-'))?
                    .into(),
            );
        } else if arg == "--replace" && !undo && !here && !command.replace {
            command.replace = true;
        } else {
            return None;
        }
    }
    (!(command.replace && (command.check || command.run.is_some()))).then_some(command)
}

pub fn run(args: &[OsString]) -> ExitCode {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(command) = arguments(args) else {
        std::eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let data = PathBuf::from(cortexkit_store_types::resolve_data_home());
    let work = progress(command.json, |line| {
        let _ = line.write(&mut std::io::stdout().lock());
    });
    let answer = match execute(
        &data.join("cortexkit").join(DEFAULT_MODULE_ID),
        &command,
        &run::Service,
        work,
    ) {
        Ok(answer) => answer,
        Err(reason) => {
            std::eprintln!("The files couldn't be brought back: {reason}.");
            return ExitCode::from(3);
        }
    };
    match answer.write(&mut std::io::stdout().lock(), command.json) {
        Ok(()) => ExitCode::from(answer.exit_code()),
        Err(_) => ExitCode::FAILURE,
    }
}

fn progress(json: bool, write: impl Fn(ProgressLine) + Send + Sync + 'static) -> Work {
    let last = Mutex::new(None);
    Work::new(move |done, total, what| {
        if !json {
            return;
        }
        let Ok(mut last) = last.lock() else {
            return;
        };
        let now = Instant::now();
        if last.is_none_or(|then| now.duration_since(then) >= Duration::from_secs(10)) {
            *last = Some(now);
            write(ProgressLine {
                progress: Progress {
                    done,
                    total: Some(total),
                    what: what.into(),
                },
            });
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
    RunUnknown,
    OtherModule,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Store(error)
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

fn execute(
    data: &Path,
    command: &Invocation,
    runs: &impl run::Runs,
    work: Work,
) -> Result<Answer, String> {
    let work = if command.check {
        work.one_step("Checking the backup")
    } else if command.here {
        work.one_step("Reading what is here")
    } else {
        work
    };
    fn restore_at(
        data: &Path,
        command: &Invocation,
        runs: &impl run::Runs,
        work: Work,
    ) -> Result<Outcome, Refusal> {
        let entries = portable_entries();
        let files = catalog(&entries)?;
        let step = if let Some(id) = &command.run {
            let reply = runs.lookup(id).ok_or(Refusal::RunUnknown)?;
            let step = reply.step.ok_or(Refusal::RunUnknown)?;
            let phase = if command.here {
                "here"
            } else if command.undo {
                "undo"
            } else if command.check {
                "check"
            } else {
                "place"
            };
            let folder = if command.undo {
                &step.undo
            } else {
                &step.folder
            };
            if reply.op != "restore.run"
                || reply.run != *id
                || reply.state != "running"
                || step.module != DEFAULT_MODULE_ID
                || step.phase != phase
                || step.storage.module_id != DEFAULT_MODULE_ID
                || (!command.here
                    && !folder.as_ref().is_some_and(|folder| {
                        folder.is_absolute() && same_folder(&command.folder, folder)
                    }))
                || (!command.here
                    && !command.undo
                    && !step.undo.as_ref().is_some_and(|undo| undo.is_absolute()))
            {
                return Err(Refusal::RunUnknown);
            }
            Some(step)
        } else {
            None
        };
        let destination;
        let storage = if let Some(step) = &step {
            &step.storage
        } else {
            destination = restore::destination(data, &files)?;
            &destination
        };
        if command.here {
            return Ok(restore::here(storage, &files, work)?);
        }
        if command.undo {
            let folder = step
                .as_ref()
                .and_then(|step| step.undo.as_ref())
                .unwrap_or(&command.folder);
            return Ok(restore::undo(storage, &files, folder, work)?);
        }
        let folder = step
            .as_ref()
            .and_then(|step| step.folder.as_ref())
            .unwrap_or(&command.folder);
        let expected = step
            .as_ref()
            .and_then(|step| step.document_sha256.as_deref());
        if step.is_some() && expected.is_none() {
            return Err(Refusal::RunUnknown);
        }
        let (root, handoff) = wire::read(folder, DEFAULT_MODULE_ID, expected, || work.tick())
            .map_err(|error| match error {
                wire::FolderError::OtherModule => Refusal::OtherModule,
                wire::FolderError::Unreadable => Refusal::Store(Error::WrongFolder),
            })?;
        if let Some(step) = &step {
            if handoff
                .restore_run
                .as_ref()
                .is_some_and(|id| Some(id) != command.run.as_ref())
                || handoff.undo.as_ref().is_some_and(|undo| {
                    !step
                        .undo
                        .as_ref()
                        .is_some_and(|path| same_folder(undo, path))
                })
            {
                return Err(Refusal::RunUnknown);
            }
        }
        let mut sources = std::collections::BTreeMap::new();
        for entry in &entries {
            if let Some(record) = handoff
                .entries
                .iter()
                .find(|record| record.id == entry.entry_id)
            {
                let directory =
                    wire::confined(&root, &record.path, true).map_err(|_| Error::WrongFolder)?;
                let path = wire::confined(&directory, Path::new(&entry.path), false)
                    .map_err(|_| Error::WrongFolder)?;
                sources.insert(entry.path.clone(), path);
            }
        }
        let backup = Backup {
            root,
            run: handoff.run,
            computer_name: handoff.computer.name,
            machine_id: handoff.computer.machine_id,
            made_at_ms: handoff.made_at_ms,
            this_computer: handoff.this_computer,
            undo: step.as_ref().and_then(|step| step.undo.clone()),
            sources,
        };
        Ok(restore::apply(
            storage,
            &files,
            &backup,
            command.check,
            work,
        )?)
    }
    Ok(match restore_at(data, command, runs, work) {
        Ok(Outcome::WouldPlace(summary)) => answered(summary, None),
        Ok(Outcome::Placed(summary, undo)) => answered(summary, Some(undo)),
        Ok(Outcome::Nothing) => {
            let mut answer = plain(
                ResultKind::Nothing,
                "nothing",
                "There is nothing to bring back.",
            );
            answer.comes_back = Some(Vec::new());
            answer.here_now = Some(Vec::new());
            answer.needs_bytes = Some(0);
            answer
        }
        Ok(Outcome::Undone(undo)) => {
            let mut sentence = "Your previous files are back.".to_owned();
            if undo.carried_journals {
                sentence.push_str(" What you revoked since the restore stays revoked.");
            }
            if undo.usage_unreadable {
                sentence.push_str(" Spending reports couldn't be read or carried over; the files are kept in the undo folder.");
            }
            plain(ResultKind::Undone, "undone", &sentence)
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
            let mut answer = plain(ResultKind::Nothing, "nothing", &sentence);
            answer.here_now = Some(here_counts(counts, unreadable));
            answer
        }
        Err(Refusal::OtherModule) => plain(
            ResultKind::Refused,
            "other_module",
            "This backup belongs to a different part of CortexKit.",
        ),
        Err(Refusal::RunUnknown) => plain(
            ResultKind::Refused,
            "run_unknown",
            "This restore run isn't available.",
        ),
        Err(Refusal::Store(Error::Failed(reason))) => return Err(reason),
        Err(Refusal::Store(Error::UndoMissing)) => {
            return Err("the undo folder isn't whole, or it isn't one of ours".into())
        }
        Err(Refusal::Store(error)) => refused(error),
    })
}

fn plain(result: ResultKind, code: &str, sentence: &str) -> Answer {
    Answer {
        result,
        code: code.into(),
        sentence: sentence.into(),
        comes_back: None,
        here_now: None,
        needs_bytes: None,
        undo: None,
        todo: Vec::new(),
    }
}

fn counted(counts: Counts) -> Vec<Count> {
    [
        ("connections", counts.connections),
        ("permissions", counts.permissions),
    ]
    .into_iter()
    .filter_map(|(what, count)| {
        Some(Count {
            what: what.into(),
            count: Some(count?),
        })
    })
    .collect()
}

fn here_counts(counts: Counts, unreadable: bool) -> Vec<Count> {
    if unreadable {
        vec![Count {
            what: "unreadable".into(),
            count: None,
        }]
    } else {
        counted(counts)
    }
}

fn answered(summary: Summary, undo: Option<PathBuf>) -> Answer {
    let kind = if undo.is_some() {
        ResultKind::Placed
    } else {
        ResultKind::WouldPlace
    };
    let code = if undo.is_some() {
        "placed"
    } else {
        "would_place"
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
    let mut answer = plain(kind, code, &format!("{counts} {verb} from the backup."));
    answer.comes_back = Some(counted(summary.comes_back));
    answer.here_now = Some(here_counts(summary.here_now, summary.here_unreadable));
    answer.needs_bytes = Some(summary.needs_bytes);
    answer.undo = undo;
    if !summary.local_servers.is_empty() && answer.result == ResultKind::Placed {
        let servers = Names {
            total: summary.local_servers.len() as u64,
            names: summary.local_servers.clone(),
        };
        answer.todo.extend(Why::AddLocalServers { servers }.cause());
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
        Error::WrongFolder => ("folder_unreadable", "This backup folder can't be used."),
        Error::EarlierTry => (
            "folder_unreadable",
            "Take back the earlier restore and empty its undo folder before trying again.",
        ),
        Error::NoDestination => (
            "no_destination",
            "There's no place to bring these files back to.",
        ),
        Error::NoRoom => (
            "no_room",
            "There isn't enough room to bring these files back.",
        ),
        Error::UpdateRequired => ("update_required", "Update CortexKit first."),
        Error::DamagedBackup => ("damaged_backup", "The backup can't be read."),
        Error::InUse => ("in_use", "CortexKit is using these files. Stop it first."),
        Error::UndoMissing => ("undo_missing", "The previous files can't be found."),
        _ => ("failed", "The files couldn't be brought back."),
    };
    plain(ResultKind::Refused, code, sentence)
}
