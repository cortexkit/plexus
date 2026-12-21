use std::ops::Range;

// Match the catalog vectors' ustar layout: regular files, fixed metadata,
// ck.json first, and two zero blocks at the end. Retain the member ranges so
// the catalog peer returns the same bytes covered by the archive digest.
pub fn package_archive<'a>(
    members: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> (Vec<u8>, Vec<Range<usize>>) {
    const BLOCK: usize = 512;
    let mut archive = Vec::new();
    let ranges = members
        .into_iter()
        .map(|(path, bytes)| {
            let mut header = [0; BLOCK];
            let name = if path.len() <= 100 {
                path
            } else {
                let (prefix, name) = path
                    .match_indices('/')
                    .map(|(index, _)| (&path[..index], &path[index + 1..]))
                    .find(|(prefix, name)| prefix.len() <= 155 && name.len() <= 100)
                    .expect("member path must fit ustar");
                header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
                name
            };
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].fill(b' ');
            header[156] = b'0';
            header[257..265].copy_from_slice(b"ustar\x0000");
            let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            archive.extend_from_slice(&header);
            let start = archive.len();
            archive.extend_from_slice(bytes);
            let end = archive.len();
            archive.resize(end.next_multiple_of(BLOCK), 0);
            start..end
        })
        .collect();
    archive.resize(archive.len() + 2 * BLOCK, 0);
    (archive, ranges)
}
