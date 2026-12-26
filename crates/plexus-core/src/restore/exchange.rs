use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const RECORD: &str = "undo.json";
const TEMP_PREFIX: &str = ".restore-";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Phase {
    Placing,
    Placed,
    Undoing,
    Undone,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Exchange {
    version: u8,
    pub phase: Phase,
    data: PathBuf,
    pub backup: PathBuf,
    old: Vec<String>,
    prepared: Vec<String>,
    pub summary: Summary,
}

pub(super) fn atomic_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().expect("state file has a parent");
    let (temporary, mut file) = loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!("{TEMP_PREFIX}{}-{n}.tmp", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary) {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = (|| {
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub(super) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    if !file_exists(path)? {
        return Ok(None);
    }
    Ok(Some(serde_json::from_reader(fs::File::open(path)?)?))
}

pub(super) fn rename(from: &Path, to: &Path, work: &Work) -> Result<(), Error> {
    if file_exists(to)? {
        return Err(Error::Failed(format!("{} is in the way", to.display())));
    }
    fs::rename(from, to)?;
    let source = from.parent().expect("a moved file has a parent");
    let destination = to.parent().expect("a moved file has a parent");
    sync_directory(destination)?;
    if source != destination {
        sync_directory(source)?;
    }
    work.tick();
    #[cfg(test)]
    work.after_move()?;
    Ok(())
}

fn names_at(folder: &Path, allowed: &[String]) -> Result<Vec<String>, Error> {
    let mut names = Vec::new();
    for name in allowed {
        if file_exists(&folder.join(name))? {
            names.push(name.clone());
        }
    }
    Ok(names)
}

impl Exchange {
    pub(super) fn read(data: &Path, undo: &Path, files: &Files) -> Result<Option<Self>, Error> {
        let state: Option<Self> = read_json(&undo.join(RECORD)).map_err(|_| Error::UndoMissing)?;
        let Some(state) = state else {
            if undo.is_dir() {
                for entry in fs::read_dir(undo)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    if !entry.file_type()?.is_file()
                        || !name.to_str().is_some_and(|name| {
                            name.strip_prefix(TEMP_PREFIX)
                                .and_then(|name| name.strip_suffix(".tmp"))
                                .and_then(|name| name.split_once('-'))
                                .is_some_and(|(pid, seq)| {
                                    pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok()
                                })
                        })
                    {
                        return Err(Error::UndoMissing);
                    }
                    // The initial record has not committed; no files can have moved.
                }
            }
            return Ok(None);
        };
        if state.version != 1
            || state.data != data
            || !state.old.iter().all(|name| files.live.contains(name))
            || !state
                .prepared
                .iter()
                .all(|name| files.backup.contains(name))
            || !state.prepared.contains(&files.database)
        {
            return Err(Error::UndoMissing);
        }
        Ok(Some(state))
    }

    pub(super) fn place(
        data: &Path,
        undo: &Path,
        ready: &Path,
        backup: &Path,
        files: &Files,
        summary: Summary,
        work: &Work,
    ) -> Result<Self, Error> {
        let mut state = Self {
            version: 1,
            phase: Phase::Placing,
            data: data.to_owned(),
            backup: backup.to_owned(),
            old: names_at(data, &files.live)?,
            prepared: names_at(ready, &files.backup)?,
            summary,
        };
        state.save(undo)?;
        let result = (|| {
            for name in &state.old {
                rename(&data.join(name), &undo.join(name), work)?;
            }
            for name in &state.prepared {
                rename(&ready.join(name), &data.join(name), work)?;
            }
            remove_ready(ready)?;
            state.phase = Phase::Placed;
            state.save(undo)?;
            Ok(())
        })();
        if let Err(error) = result {
            #[cfg(test)]
            if error == Error::Cut {
                return Err(error);
            }
            state.phase = Phase::Placing;
            state.undo(undo, files, work)?;
            return Err(error);
        }
        Ok(state)
    }

    pub(super) fn undo(&mut self, undo: &Path, files: &Files, work: &Work) -> Result<bool, Error> {
        match self.phase {
            Phase::Undone => return Ok(false),
            Phase::Placed => {
                // Verify all original files before the first move of an explicit undo.
                if !self
                    .old
                    .iter()
                    .all(|name| matches!(file_exists(&undo.join(name)), Ok(true)))
                {
                    return Err(Error::UndoMissing);
                }
                self.phase = Phase::Undoing;
                self.save(undo)?;
            }
            Phase::Placing | Phase::Undoing => {}
        }

        let old_saved = names_at(undo, &self.old)?;
        let placing = self.phase == Phase::Placing;
        let names = if placing { &self.prepared } else { &files.live };
        for name in names.iter().rev() {
            let live = self.data.join(name);
            if self.old.contains(name) && !old_saved.contains(name) {
                // The old file was either never moved or has already come back.
                if !file_exists(&live)? {
                    return Err(Error::UndoMissing);
                }
                continue;
            }
            if !file_exists(&live)? {
                continue;
            }
            // Only the copied state is removed, never an old file that has
            // not moved yet or has already come back on a previous call.
            fs::remove_file(&live)?;
            sync_directory(&self.data)?;
            work.tick();
            #[cfg(test)]
            work.after_move()?;
        }
        for name in old_saved.iter().rev() {
            rename(&undo.join(name), &self.data.join(name), work)?;
        }
        remove_ready(&self.data.join(READY))?;
        self.phase = Phase::Undone;
        self.save(undo)?;
        Ok(true)
    }

    fn save(&self, undo: &Path) -> Result<(), Error> {
        atomic_json(&undo.join(RECORD), self).map_err(Into::into)
    }
}
