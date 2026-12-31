use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const RECORD: &str = "undo.json";
const TEMP_PREFIX: &str = ".restore-";
const TAKEN_BACK: &str = "taken-back";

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
    #[serde(default)]
    placed_lengths: Option<BTreeMap<String, u64>>,
    #[serde(default)]
    aside_done: bool,
    #[serde(default)]
    carried_journals: bool,
    pub summary: Summary,
}

pub(crate) fn atomic_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    atomic_write(path, |file| {
        serde_json::to_writer(&mut *file, value)?;
        file.write_all(b"\n")
    })
}

pub(super) fn atomic_write(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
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
        write(&mut file)?;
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
    work.after_change()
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
        let prepared = names_at(ready, &files.backup)?;
        let placed_lengths = prepared
            .iter()
            .filter(|name| **name != files.database)
            .map(|name| Ok((name.clone(), fs::metadata(ready.join(name))?.len())))
            .collect::<io::Result<_>>()?;
        let mut state = Self {
            version: 1,
            phase: Phase::Placing,
            data: data.to_owned(),
            backup: backup.to_owned(),
            old: names_at(data, &files.live)?,
            prepared,
            placed_lengths: Some(placed_lengths),
            aside_done: false,
            carried_journals: false,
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

    pub(super) fn undo(&mut self, undo: &Path, files: &Files, work: &Work) -> Result<Undo, Error> {
        match self.phase {
            Phase::Undone => return Ok(Undo::default()),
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

        let placing = self.phase == Phase::Placing;
        let taken_back = undo.join(TAKEN_BACK);
        ensure_dir(&taken_back)?;
        if !self.aside_done {
            let names = if placing { &self.prepared } else { &files.live };
            for name in names.iter().rev() {
                let live = self.data.join(name);
                let aside = taken_back.join(name);
                // An interrupted placement can leave old files in their original places.
                // A retry never moves an old file or replaces one already taken back.
                if file_exists(&aside)?
                    || (self.old.contains(name) && !file_exists(&undo.join(name))?)
                {
                    continue;
                }
                if file_exists(&live)? {
                    rename(&live, &aside, work)?;
                }
            }
            self.aside_done = true;
            self.save(undo)?;
        }
        for name in self.old.iter().rev() {
            let saved = undo.join(name);
            let live = self.data.join(name);
            if !placing && MARKS.contains(&name.as_str()) {
                // The old store hasn't seen changes from other computers made
                // since placement. Let Connected Devices deliver them again.
                if !file_exists(&saved)? && file_exists(&live)? {
                    rename(&live, &saved, work)?;
                }
                continue;
            }
            if file_exists(&saved)? {
                rename(&saved, &live, work)?;
            } else if !file_exists(&live)? {
                return Err(Error::UndoMissing);
            }
        }
        let mut sent_unreadable = false;
        // No module ran with a partial placement, so there is no new work to carry over.
        if !placing {
            sent_unreadable = self.carry_over(undo, files, &taken_back, work)?;
        }

        remove_ready(&self.data.join(READY))?;
        self.phase = Phase::Undone;
        self.save(undo)?;
        Ok(Undo {
            carried_journals: self.carried_journals,
            sent_unreadable,
        })
    }

    fn carry_over(
        &mut self,
        undo: &Path,
        files: &Files,
        taken_back: &Path,
        work: &Work,
    ) -> Result<bool, Error> {
        for name in files.backup.iter().filter(|name| **name != files.database) {
            let live = self.data.join(name);
            let offset = self
                .placed_lengths
                .as_ref()
                .map(|lengths| lengths.get(name).copied().unwrap_or(0));
            let Some(contents) = carry::journal(&taken_back.join(name), &live, name, offset, work)?
            else {
                continue;
            };
            self.mark_carried(undo)?;
            atomic_write(&live, |file| file.write_all(&contents))?;
            work.after_change()?;
        }
        let live = self.data.join(&files.database);
        restore_data::carry_back_sent(&taken_back.join(&files.database), &live, work)
    }

    fn mark_carried(&mut self, undo: &Path) -> Result<(), Error> {
        // Remember the change before writing it. A retry will finish the write or
        // find the same records already there, but should give the same answer.
        if !self.carried_journals {
            self.carried_journals = true;
            self.save(undo)?;
        }
        Ok(())
    }

    fn save(&self, undo: &Path) -> Result<(), Error> {
        atomic_json(&undo.join(RECORD), self).map_err(Into::into)
    }
}
