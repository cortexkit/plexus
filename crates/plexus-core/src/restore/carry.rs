use std::io::{BufRead, BufReader, Seek, SeekFrom};

use super::*;

pub(super) fn journal(
    taken: &Path,
    live: &Path,
    name: &str,
    offset: u64,
    work: &Work,
) -> io::Result<Option<Vec<u8>>> {
    if !file_exists(taken)? {
        return Ok(None);
    }
    let mut source = fs::File::open(taken)?;
    if source.metadata()?.len() <= offset {
        return Ok(None);
    }
    source.seek(SeekFrom::Start(offset))?;
    let mut old = if file_exists(live)? {
        fs::read(live)?
    } else {
        Vec::new()
    };
    let parse = restore_data::journal_parser(name);
    let mut seen: BTreeSet<_> = old
        .split(|&byte| byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    let mut extra = Vec::new();
    let mut source = BufReader::new(source);
    let mut line = Vec::new();
    while source.read_until(b'\n', &mut line)? != 0 {
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if parse(&line).is_ok() && seen.insert(line.clone()) {
            extra.extend_from_slice(&line);
            extra.push(b'\n');
        }
        work.tick();
        line.clear();
    }
    if extra.is_empty() {
        return Ok(None);
    }
    // Keep an interrupted old record at the end, where replay can ignore it.
    // Adding a newline after its broken bytes would make replay fail instead.
    let tail = old
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |i| i + 1);
    if tail != old.len() && parse(&old[tail..]).is_err() {
        old.splice(tail..tail, extra);
    } else {
        if !old.is_empty() && tail != old.len() {
            old.push(b'\n');
        }
        old.extend(extra);
    }
    Ok(Some(old))
}
