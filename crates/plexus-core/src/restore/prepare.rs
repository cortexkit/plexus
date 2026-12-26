use std::io::{BufRead, BufReader, Read, Write};

use super::*;

fn source(backup: &Backup, name: &str) -> Result<Option<PathBuf>, Error> {
    if let Some(path) = backup.sources.get(name) {
        if !path.starts_with(&backup.root) {
            return Err(Error::WrongFolder);
        }
        if file_exists(path).map_err(|_| Error::WrongFolder)? {
            return Ok(Some(path.clone()));
        }
    }
    Ok(None)
}

pub(super) fn check(
    files: &Files,
    backup: &Backup,
    data: &Path,
    here: &restore_data::Inspected,
    work: &Work,
) -> Result<Option<Summary>, Error> {
    let Some(database) = source(backup, &files.database)? else {
        return Ok(None);
    };
    let mut needs_bytes = fs::metadata(&database)?.len();
    if needs_bytes < 100 {
        return Err(Error::DamagedBackup);
    }
    let comes_back = restore_data::inspect_backup(&database, backup, here.group.as_deref(), work)?;
    let mut here_unreadable = here.unreadable;
    for name in files.backup.iter().filter(|name| **name != files.database) {
        if let Some(path) = source(backup, name)? {
            check_journal(&path, name, work)?;
            needs_bytes = needs_bytes.saturating_add(fs::metadata(path)?.len());
        }
        let live = data.join(name);
        if backup.this_computer && file_exists(&live)? {
            here_unreadable |= salvage_journal(&live, name, io::sink(), work)?;
            needs_bytes = needs_bytes.saturating_add(fs::metadata(live)?.len().saturating_mul(2));
        }
    }
    Ok(Some(Summary {
        comes_back,
        here_now: here.counts,
        here_unreadable,
        local_servers: Vec::new(),
        needs_bytes,
    }))
}

fn check_journal(path: &Path, name: &str, work: &Work) -> Result<(), Error> {
    let parse = restore_data::journal_parser(name);
    crate::grant_journal::scan_records(path, parse, |_| {
        work.tick();
        Ok(())
    })
    .map_err(|_| Error::DamagedBackup)?;
    work.tick();
    Ok(())
}

/// Keep readable records from the current journal even when an earlier line
/// is damaged. An interrupted final append is still not an acknowledged record.
fn salvage_journal(path: &Path, name: &str, mut out: impl Write, work: &Work) -> io::Result<bool> {
    let Ok(file) = fs::File::open(path) else {
        return Ok(true);
    };
    let mut reader = BufReader::new(file);
    let parse = restore_data::journal_parser(name);
    let mut line = Vec::new();
    let mut damaged = false;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Err(_) => return Ok(true),
            Ok(_) => {}
        }
        let complete = line.last() == Some(&b'\n');
        if complete {
            line.pop();
        }
        if parse(&line).is_ok() {
            out.write_all(&line)?;
            out.write_all(b"\n")?;
        } else if complete {
            damaged = true;
        }
        work.tick();
    }
    Ok(damaged)
}

pub(super) fn prepare(
    files: &Files,
    backup: &Backup,
    ready: &Path,
    data: &Path,
    lease: &StoreLease,
    here: &restore_data::Inspected,
    work: &Work,
) -> Result<Summary, Error> {
    remove_ready(ready)?;
    ensure_dir(ready)?;
    for name in &files.backup {
        if let Some(src) = source(backup, name)? {
            copy_file(&src, &ready.join(name), work)?;
        }
    }
    let database = ready.join(&files.database);
    let mut here_unreadable = here.unreadable;
    for name in files.backup.iter().filter(|name| **name != files.database) {
        let raw = ready.join(name);
        let live = data.join(name);
        let has_raw = file_exists(&raw)?;
        let has_live = backup.this_computer && file_exists(&live)?;
        if !has_raw && !has_live {
            continue;
        }
        let parse = restore_data::journal_parser(name);
        if has_raw {
            crate::grant_journal::drop_torn_tail(&raw, |tail| parse(tail).is_ok())?;
        }
        if has_live {
            let today = ready.join(".today");
            let mut out = create_private(&today)?;
            here_unreadable |= salvage_journal(&live, name, &mut out, work)?;
            out.sync_all()?;
            drop(out);
            if !has_raw || starts_with(&today, &raw, work)? {
                fs::rename(&today, &raw)?;
            } else {
                let mut out = fs::OpenOptions::new().append(true).open(&raw)?;
                copy_bytes(&mut fs::File::open(&today)?, &mut out, work)?;
                out.sync_all()?;
                fs::remove_file(&today)?;
            }
        }
        work.tick();
    }
    sync_directory(ready)?;
    let (comes_back, local_servers) =
        restore_data::prepare_database(&database, lease, backup, here, work)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        if file_exists(&ready.join(format!("{}{suffix}", files.database)))? {
            return Err(Error::Failed(format!("{suffix} is still there")));
        }
    }
    // Windows flushes a file only through a handle that may write.
    fs::OpenOptions::new()
        .write(true)
        .open(database)?
        .sync_all()?;
    Ok(Summary {
        comes_back,
        here_now: here.counts,
        here_unreadable,
        local_servers,
        needs_bytes: 0,
    })
}

fn copy_file(from: &Path, to: &Path, work: &Work) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::copy(from, to)?;
        fs::set_permissions(to, fs::Permissions::from_mode(0o600))?;
        fs::OpenOptions::new().write(true).open(to)?.sync_all()?;
        work.tick();
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Let the runner see work even while a large database is being copied.
        let mut out = create_private(to)?;
        copy_bytes(&mut fs::File::open(from)?, &mut out, work)?;
        out.sync_all()?;
    }
    Ok(())
}

fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn copy_bytes(from: &mut impl Read, to: &mut impl Write, work: &Work) -> io::Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        to.write_all(&buffer[..read])?;
        work.tick();
    }
}

fn starts_with(haystack: &Path, prefix: &Path, work: &Work) -> io::Result<bool> {
    let mut haystack = BufReader::new(fs::File::open(haystack)?);
    let mut prefix = BufReader::new(fs::File::open(prefix)?);
    loop {
        let first = prefix.fill_buf()?;
        if first.is_empty() {
            return Ok(true);
        }
        let second = haystack.fill_buf()?;
        let len = first.len().min(second.len());
        if len == 0 || first[..len] != second[..len] {
            return Ok(false);
        }
        prefix.consume(len);
        haystack.consume(len);
        work.tick();
    }
}
