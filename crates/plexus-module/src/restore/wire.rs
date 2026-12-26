//! The file and JSON-lines contract for an offline restore command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_DOCUMENT: usize = 1024 * 1024;
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug)]
pub(super) enum FolderError {
    Unreadable,
    OtherModule,
}

impl From<io::Error> for FolderError {
    fn from(_: io::Error) -> Self {
        Self::Unreadable
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct Handoff {
    format: String,
    module: String,
    pub run: String,
    pub restore_run: Option<String>,
    pub computer: Computer,
    pub made_at_ms: i64,
    pub this_computer: bool,
    pub entries: Vec<Entry>,
    pub undo: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
pub(super) struct Computer {
    pub name: String,
    pub machine_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct Entry {
    pub id: String,
    pub path: PathBuf,
    digest: Option<String>,
    #[serde(rename = "read_at_ms")]
    _read_at_ms: i64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid restore folder")
}

fn relative(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        !text.contains([':', '\\', '\n', '\r'])
            && text.split('/').all(|part| !matches!(part, "" | "." | ".."))
            && path
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
    })
}

/// A path under the handoff, with no symlink or special file along the way.
/// Entries may already have been moved; absence is checked by the caller.
pub(super) fn confined(root: &Path, path: &Path, directory: bool) -> io::Result<PathBuf> {
    if !relative(path) {
        return Err(invalid());
    }
    let mut full = root.to_path_buf();
    let mut components = path.components().peekable();
    while let Some(part) = components.next() {
        full.push(part);
        let is_dir = directory || components.peek().is_some();
        match fs::symlink_metadata(&full) {
            Ok(meta) if (is_dir && meta.is_dir()) || (!is_dir && meta.is_file()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(invalid()),
        }
    }
    Ok(full)
}

pub(super) fn read(
    folder: &Path,
    module: &str,
    expected: Option<&str>,
    worked: impl Fn(),
) -> Result<(PathBuf, Handoff), FolderError> {
    let root = folder.canonicalize()?;
    let mut bytes = Vec::new();
    fs::File::open(confined(&root, Path::new("restore.json"), false)?)?
        .take((MAX_DOCUMENT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_DOCUMENT
        || expected.is_some_and(|sum| digest_hex(Sha256::digest(&bytes)) != sum)
    {
        return Err(FolderError::Unreadable);
    }
    let handoff: Handoff = serde_json::from_slice(&bytes).map_err(|_| FolderError::Unreadable)?;
    let run = Path::new(&handoff.run);
    if handoff.module != module {
        return Err(FolderError::OtherModule);
    }
    if handoff.format != "engram-restore/v1"
        || !relative(run)
        || run.components().count() != 1
        || !valid_run(&handoff.run)
        || handoff.entries.len() > 4096
        || handoff
            .undo
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
    {
        return Err(FolderError::Unreadable);
    }
    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut existing = BTreeSet::new();
    for entry in &handoff.entries {
        if !ids.insert(&entry.id)
            || paths.iter().any(|other: &&Path| {
                other.starts_with(&entry.path) || entry.path.starts_with(other)
            })
        {
            return Err(FolderError::Unreadable);
        }
        paths.insert(entry.path.as_path());
        let directory = confined(&root, &entry.path, true)?;
        if let Ok(actual) = directory.canonicalize() {
            if !actual.starts_with(&root)
                || existing
                    .iter()
                    .any(|other: &PathBuf| other.starts_with(&actual) || actual.starts_with(other))
            {
                return Err(FolderError::Unreadable);
            }
            existing.insert(actual);
        }
        if let Some(expected) = &entry.digest {
            if entry_digest(&directory, &worked)? != *expected {
                return Err(FolderError::Unreadable);
            }
        }
        worked();
    }
    Ok((root, handoff))
}

fn valid_run(run: &str) -> bool {
    match run.len() {
        32 => run
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        26 => run.bytes().all(|b| b.is_ascii_alphanumeric()),
        _ => false,
    }
}

fn digest_hex(digest: impl std::fmt::LowerHex) -> String {
    format!("{digest:x}")
}

fn entry_digest(root: &Path, worked: &impl Fn()) -> io::Result<String> {
    let mut files = BTreeMap::new();
    let mut dirs = vec![(String::new(), root.to_path_buf())];
    while let Some((parent, dir)) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .filter(|name| relative(Path::new(name)))
                .ok_or_else(invalid)?;
            let name = if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push((name, entry.path()));
            } else if kind.is_file() {
                files.insert(name, entry.path());
            } else {
                return Err(invalid());
            }
        }
    }
    let mut entry = Sha256::new();
    let mut buffer = vec![0; 128 * 1024];
    for (name, path) in files {
        let mut file = fs::File::open(path)?;
        let mut digest = Sha256::new();
        loop {
            let len = file.read(&mut buffer)?;
            if len == 0 {
                break;
            }
            digest.update(&buffer[..len]);
            worked();
        }
        entry.update(format!("{}  {name}\n", digest_hex(digest.finalize())));
    }
    Ok(digest_hex(entry.finalize()))
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultKind {
    Placed,
    WouldPlace,
    Undone,
    Nothing,
    Refused,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Count {
    pub what: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Todo {
    pub code: String,
    pub values: serde_json::Value,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Answer {
    pub result: ResultKind,
    pub code: String,
    pub sentence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comes_back: Option<Vec<Count>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub here_now: Option<Vec<Count>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub todo: Vec<Todo>,
}

impl Answer {
    pub(super) fn exit_code(&self) -> u8 {
        u8::from(self.result == ResultKind::Refused)
    }

    pub(super) fn write(&self, out: &mut impl Write, json: bool) -> io::Result<()> {
        if json {
            json_line(out, self)
        } else {
            writeln!(out, "{}", self.sentence)?;
            out.flush()
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Progress {
    pub done: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    pub what: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ProgressLine {
    pub progress: Progress,
}

impl ProgressLine {
    pub(super) fn write(&self, out: &mut impl Write) -> io::Result<()> {
        json_line(out, self)
    }
}

fn json_line(out: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let line = serde_json::to_vec(value)?;
    if line.len() >= MAX_LINE {
        return Err(invalid());
    }
    out.write_all(&line)?;
    writeln!(out)?;
    out.flush()
}
