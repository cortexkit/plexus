//! Offline preparation and exchange of a backup under the live store's lease.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cortexkit_store::{acquire_store_lease, LeaseError, StorageDescriptor, StoreError, StoreLease};
use cortexkit_store_types::StorageBackend;
use serde::{Deserialize, Serialize};

use crate::storage::{plexus_store_descriptor, restore_data};

mod carry;
pub(crate) mod exchange;
mod prepare;
#[cfg(test)]
#[path = "restore/tests.rs"]
mod tests;
#[cfg(test)]
mod trial;

const READY: &str = "restore-ready";
const FLEET_MARK: &str = "fleet-guard.mark";
/// These say that this store has heard everything from the other computers.
/// That holds for no other store, not even for the previous one put back.
const MARKS: [&str; 2] = [FLEET_MARK, crate::storage::MAIL_LIMITS_READ_IN];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    WrongFolder,
    NoDestination,
    NoRoom {
        needs_bytes: Option<u64>,
        free_bytes: Option<u64>,
    },
    UpdateRequired,
    DamagedBackup,
    InUse,
    EarlierTry,
    /// These Fonsos came to this computer with their GitHub bots. The backup of
    /// another computer replaces the whole database, so it would take from them
    /// what the bots did here. Agents and Projects refuses such a restore, too.
    FonsoNotMadeHere(Vec<String>),
    SharedRemovalsUndelivered,
    RunUnknown,
    UndoMissing,
    /// The store here can't be read, and the person hasn't agreed to replace it.
    HereUnreadable,
    /// With the reason, for whoever has to find out why.
    Failed(String),
    #[cfg(test)]
    Cut,
}

impl Error {
    pub(crate) fn no_room() -> Self {
        Self::NoRoom {
            needs_bytes: None,
            free_bytes: None,
        }
    }

    fn with_space(self, data: &Path, needs_bytes: Option<u64>) -> Self {
        if matches!(self, Self::NoRoom { .. }) {
            Self::NoRoom {
                needs_bytes,
                free_bytes: subc_os::host::disk_space(data).map(|space| space.free_bytes),
            }
        } else {
            self
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::StorageFull {
            Self::no_room()
        } else {
            Self::Failed(error.to_string())
        }
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Lease(LeaseError::Held { .. }) => Self::InUse,
            StoreError::Damaged(_) | StoreError::OwnershipMismatch { .. } => Self::DamagedBackup,
            StoreError::StorageFull(_) => Self::no_room(),
            error => Self::Failed(error.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub connections: Option<u64>,
    pub permissions: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub comes_back: Counts,
    pub here_now: Counts,
    pub here_unreadable: bool,
    pub local_servers: Vec<String>,
    pub needs_bytes: u64,
}

pub enum Outcome {
    WouldPlace(Summary),
    Placed(Summary, PathBuf),
    Nothing,
    Undone(Undo),
    Here(Counts, bool),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Undo {
    pub carried_journals: bool,
    /// What the store that leaves had sent couldn't be read, so the one that
    /// came back doesn't know it.
    pub sent_unreadable: bool,
}

pub struct Backup {
    pub root: PathBuf,
    pub run: String,
    pub computer_name: String,
    pub machine_id: String,
    pub made_at_ms: i64,
    pub this_computer: bool,
    pub undo: Option<PathBuf>,
    /// The person knows that the store here can't be read, and agreed to replace it.
    pub may_replace_unreadable: bool,
    /// Validated source paths, keyed by their name beside the live database.
    pub sources: BTreeMap<String, PathBuf>,
}

pub struct Files {
    database: String,
    backup: Vec<String>,
    live: Vec<String>,
}

impl Files {
    /// Build the exchange list from the portable entries of the backup catalog.
    pub fn from_catalog(database: &str, journals: &[&str]) -> Result<Self, Error> {
        let valid = |name: &str| {
            !name.is_empty()
                && matches!(
                    Path::new(name).components().next(),
                    Some(Component::Normal(_))
                )
                && Path::new(name).file_name().is_some_and(|part| part == name)
        };
        let journal_set: BTreeSet<_> = journals.iter().copied().collect();
        if !valid(database)
            || journal_set.len() != journals.len()
            || journal_set != restore_data::JOURNALS.into_iter().collect()
        {
            return Err(Error::Failed(
                "the backup catalog names other files than the journals".into(),
            ));
        }
        let mut backup = vec![database.to_owned()];
        backup.extend(journals.iter().map(|name| (*name).to_owned()));
        let mut live = backup.clone();
        live.extend(["-wal", "-shm", "-journal"].map(|suffix| format!("{database}{suffix}")));
        live.extend(MARKS.map(String::from));
        Ok(Self {
            database: database.into(),
            backup,
            live,
        })
    }
}

#[derive(Clone)]
pub struct Work {
    report: Arc<dyn Fn() + Send + Sync>,
    #[cfg(test)]
    cut: Arc<std::sync::atomic::AtomicUsize>,
}

impl Work {
    pub fn new(report: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            report: Arc::new(report),
            #[cfg(test)]
            cut: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// A tick represents actual work, not elapsed time.
    pub fn tick(&self) {
        (self.report)();
    }

    pub(crate) fn sqlite(&self, conn: &mut rusqlite::Connection) -> rusqlite::Result<()> {
        let report = self.report.clone();
        conn.progress_handler(
            16_384,
            Some(move || {
                report();
                false
            }),
        )
    }

    pub(crate) fn after_change(&self) -> Result<(), Error> {
        self.tick();
        #[cfg(test)]
        self.cut_here()?;
        Ok(())
    }

    #[cfg(test)]
    fn cut_here(&self) -> Result<(), Error> {
        use std::sync::atomic::Ordering::Relaxed;
        match self.cut.load(Relaxed).checked_sub(1) {
            Some(remaining) => {
                self.cut.store(remaining, Relaxed);
                if remaining == 0 {
                    Err(Error::Cut)
                } else {
                    Ok(())
                }
            }
            None => Ok(()),
        }
    }
}

pub fn apply(
    descriptor: &StorageDescriptor,
    files: &Files,
    backup: &Backup,
    check: bool,
    work: Work,
    before_exchange: impl FnOnce() -> Result<(), Error>,
) -> Result<Outcome, Error> {
    let data = data_dir(descriptor, files)?;
    let undo = match &backup.undo {
        Some(path) => {
            if !dir_exists(path).map_err(|_| Error::WrongFolder)? {
                return Err(Error::WrongFolder);
            }
            path.canonicalize()?
        }
        None => data.join(format!("before-restore-{}", backup.run)),
    };
    let (data, lease) = lease(data, descriptor)?;
    if (check || backup.undo.is_none()) && !backup.sources.contains_key(&files.database) {
        return Ok(Outcome::Nothing);
    }
    let ready = data.join(READY);
    let manual_base = undo.file_name().map(std::ffi::OsStr::to_owned);
    let (mut undo, existing) = if backup.undo.is_none() {
        manual_undo_folder(
            &data,
            manual_base.as_deref().ok_or(Error::WrongFolder)?,
            files,
        )?
    } else {
        let state = exchange::Exchange::read(&data, &undo, files).map_err(|error| match error {
            Error::UndoMissing if !check => Error::EarlierTry,
            error => error,
        })?;
        (undo, state)
    };
    if data.starts_with(&undo)
        || backup.root.starts_with(&undo)
        || undo.starts_with(&backup.root)
        || undo.starts_with(&ready)
        || backup.root.starts_with(&ready)
        || data.starts_with(&backup.root)
    {
        return Err(Error::WrongFolder);
    }
    if let Some(mut state) = existing {
        if state.backup != backup.root
            && (state.phase == exchange::Phase::Placed || backup.undo.is_none())
        {
            return Err(Error::WrongFolder);
        }
        if state.phase == exchange::Phase::Placed {
            return Ok(if check {
                Outcome::WouldPlace(state.summary)
            } else {
                Outcome::Placed(state.summary, undo)
            });
        }
        if !check && backup.undo.is_none() {
            state.undo(&undo, files, &work)?;
            undo = manual_undo_folder(
                &data,
                manual_base.as_deref().ok_or(Error::WrongFolder)?,
                files,
            )?
            .0;
        }
    }
    if !check && backup.undo.is_some() && fs::read_dir(&undo)?.next().transpose()?.is_some() {
        return Err(Error::EarlierTry);
    }
    if !backup.sources.contains_key(&files.database) {
        return Ok(Outcome::Nothing);
    }
    let journal_unreadable = !backup.this_computer && shared_removals_unreadable(&data, true)?;
    let live_db = data.join(&files.database);
    let mut here = restore_data::inspect_existing(&live_db, !check, &work);
    here.unreadable |= journal_unreadable;
    if !backup.this_computer && !here.arrived.is_empty() {
        return Err(Error::FonsoNotMadeHere(here.arrived));
    }
    if !check && here.unreadable && !backup.may_replace_unreadable {
        return Err(Error::HereUnreadable);
    }
    let Some(summary) = prepare::check(files, backup, &data, &here, &work)? else {
        return Ok(Outcome::Nothing);
    };
    if check {
        return Ok(Outcome::WouldPlace(summary));
    }
    let needs_bytes = summary.needs_bytes;
    let place = || {
        let summary = prepare::prepare(files, backup, &ready, &data, &lease, &here, &work)?;
        if let Err(error) = before_exchange() {
            remove_ready(&ready)?;
            return Err(error);
        }
        ensure_dir(&undo)?;
        let state =
            exchange::Exchange::place(&data, &undo, &ready, &backup.root, files, summary, &work)?;
        Ok(Outcome::Placed(state.summary, undo))
    };
    place().map_err(|error| error.with_space(&data, Some(needs_bytes)))
}

fn manual_undo_folder(
    data: &Path,
    base: &std::ffi::OsStr,
    files: &Files,
) -> Result<(PathBuf, Option<exchange::Exchange>), Error> {
    for n in 1u64.. {
        let mut name = base.to_owned();
        if n > 1 {
            name.push(format!("-{n}"));
        }
        let folder = data.join(name);
        if !dir_exists(&folder)? {
            return Ok((folder, None));
        }
        let state = exchange::Exchange::read(data, &folder, files)?;
        match state {
            Some(ref state)
                if matches!(
                    state.phase,
                    exchange::Phase::Placed | exchange::Phase::Undone
                ) => {}
            None if fs::read_dir(&folder)?.next().transpose()?.is_some() => {}
            _ => return Ok((folder, state)),
        }
    }
    unreachable!("every undo folder suffix is in use")
}

/// Count the current state without creating a data folder or taking its lease.
/// By hand there is no plan, so unreadable data is reported but pending removals do not refuse.
pub fn here(
    storage: &StorageDescriptor,
    files: &Files,
    this_computer: Option<bool>,
    work: Work,
) -> Result<Outcome, Error> {
    let data = data_dir(storage, files)?;
    let inspected = restore_data::inspect_existing(&data.join(&files.database), false, &work);
    let journal_unreadable = this_computer != Some(true)
        && shared_removals_unreadable(data, this_computer == Some(false))?;
    Ok(Outcome::Here(
        inspected.counts,
        inspected.unreadable || journal_unreadable,
    ))
}

fn shared_removals_unreadable(data: &Path, refuse_pending: bool) -> Result<bool, Error> {
    use crate::shared_removal_journal as journal;
    let path = data.join(journal::NAME);
    match file_exists(&path) {
        Ok(false) => Ok(false),
        Err(_) => Ok(true),
        Ok(true) => match journal::read(&path) {
            Ok(waiting) if refuse_pending && !waiting.is_empty() => {
                Err(Error::SharedRemovalsUndelivered)
            }
            Ok(_) => Ok(false),
            Err(_) => Ok(true),
        },
    }
}

pub fn undo(
    descriptor: &StorageDescriptor,
    files: &Files,
    folder: &Path,
    work: Work,
) -> Result<Outcome, Error> {
    if !dir_exists(folder).map_err(|_| Error::UndoMissing)? {
        return Err(Error::UndoMissing);
    }
    let folder = folder.canonicalize().map_err(|_| Error::UndoMissing)?;
    let (data, _lease) = lease(data_dir(descriptor, files)?, descriptor)?;
    if data.starts_with(&folder) || folder.starts_with(data.join(READY)) {
        return Err(Error::UndoMissing);
    }
    match exchange::Exchange::read(&data, &folder, files)? {
        Some(mut state) if state.phase != exchange::Phase::Undone => state
            .undo(&folder, files, &work)
            .map(Outcome::Undone)
            .map_err(|error| error.with_space(&data, None)),
        _ => Ok(Outcome::Nothing),
    }
}

pub fn destination(data: &Path, files: &Files) -> Result<StorageDescriptor, Error> {
    let path = data.join(&files.database);
    Ok(plexus_store_descriptor(
        path.to_str().ok_or(Error::NoDestination)?,
    ))
}

fn data_dir<'a>(descriptor: &'a StorageDescriptor, files: &Files) -> Result<&'a Path, Error> {
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        return Err(Error::NoDestination);
    };
    let path = Path::new(path);
    if !path.is_absolute()
        || !path
            .file_name()
            .is_some_and(|name| name == files.database.as_str())
    {
        return Err(Error::NoDestination);
    }
    path.parent().ok_or(Error::NoDestination)
}

fn lease(data: &Path, descriptor: &StorageDescriptor) -> Result<(PathBuf, StoreLease), Error> {
    fs::create_dir_all(data)?;
    let data = data.canonicalize()?;
    let lease = acquire_store_lease(descriptor)?;
    Ok((data, lease))
}

fn remove_ready(path: &Path) -> io::Result<()> {
    if dir_exists(path)? {
        fs::remove_dir_all(path)?;
        sync_directory(path.parent().expect("restore directory has a parent"))?;
    }
    Ok(())
}

fn exists_as(path: &Path, kind: impl FnOnce(&fs::Metadata) -> bool) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if kind(&meta) => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected restore file type",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn file_exists(path: &Path) -> io::Result<bool> {
    exists_as(path, fs::Metadata::is_file)
}

fn dir_exists(path: &Path) -> io::Result<bool> {
    exists_as(path, fs::Metadata::is_dir)
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    if !dir_exists(path)? {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
        sync_directory(path.parent().expect("restore directory has a parent"))?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    return crate::sync_directory(path);
    #[cfg(not(windows))]
    fs::File::open(path)?.sync_all()
}
