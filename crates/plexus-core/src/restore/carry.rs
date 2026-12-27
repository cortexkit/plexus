use std::io::{BufRead, BufReader, Seek, SeekFrom};

use super::*;

pub(super) fn journal(
    taken: &Path,
    live: &Path,
    name: &str,
    offset: Option<u64>,
    work: &Work,
) -> io::Result<Option<Vec<u8>>> {
    if !file_exists(taken)? {
        return Ok(None);
    }
    let mut source = fs::File::open(taken)?;
    if source.metadata()?.len() <= offset.unwrap_or(0) {
        return Ok(None);
    }
    source.seek(SeekFrom::Start(offset.unwrap_or(0)))?;
    let mut old = if file_exists(live)? {
        fs::read(live)?
    } else {
        Vec::new()
    };
    let parse = restore_data::journal_parser(name);
    // Keep an interrupted old record at the end, where replay can ignore it.
    // Adding a newline after its broken bytes would make replay fail instead.
    let tail = old
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |i| i + 1);
    let append_at = if tail != old.len() && parse(&old[tail..]).is_err() {
        tail
    } else {
        old.len()
    };
    let body = &old[..append_at];
    let old_lines = body
        .strip_suffix(b"\n")
        .unwrap_or(body)
        .split(|&byte| byte == b'\n');
    let mut lines = Vec::new();
    for line in BufReader::new(source).split(b'\n') {
        let line = line?;
        if parse(&line).is_ok() {
            lines.push(line);
        }
        work.tick();
    }
    let skip = if offset.is_none() {
        old_lines
            .clone()
            .zip(&lines)
            .take_while(|(l, r)| *l == r.as_slice())
            .count()
    } else {
        0
    };
    let added = &lines[skip..];
    // The last line for a subject wins. Do not remove individual duplicates:
    // a line repeated after a different one can change the result of replay.
    let suffix = old_lines
        .rev()
        .zip(added.iter().rev())
        .take_while(|(l, r)| *l == r.as_slice())
        .count();
    if suffix == added.len() {
        return Ok(None);
    }
    let mut extra = Vec::new();
    if !body.is_empty() && !body.ends_with(b"\n") {
        extra.push(b'\n');
    }
    for line in added {
        extra.extend_from_slice(line);
        extra.push(b'\n');
    }
    old.splice(append_at..append_at, extra);
    Ok(Some(old))
}
