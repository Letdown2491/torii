//! Just enough of the ZIP format to read a Haven backup (#103): the entries
//! named in the central directory, stored or deflated. No ZIP64, encryption
//! or multi-disk archives, which a backup of a few JSONL files never needs.

const EOCD: u32 = 0x0605_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Whether `b` starts like a ZIP archive.
pub fn is_zip(b: &[u8]) -> bool {
    u32_at(b, 0) == Some(LOCAL)
}

/// Hand `each` every file entry whose name `want` accepts, inflated, one at
/// a time so only one is in memory; each at most `max_size` bytes.
/// Directories are skipped.
pub fn for_each(
    b: &[u8],
    want: impl Fn(&str) -> bool,
    max_size: usize,
    mut each: impl FnMut(&str, &[u8]),
) -> Result<(), String> {
    let bad = |why: &str| Err(format!("not a ZIP archive this can read: {why}"));
    // The end record is in the last 64 KiB + 22 bytes (its comment's room).
    let from = b.len().saturating_sub(22 + 0xffff);
    let Some(eocd) = (from..b.len().saturating_sub(21))
        .rev()
        .find(|&i| u32_at(b, i) == Some(EOCD))
    else {
        return bad("no end of central directory");
    };
    let (Some(count), Some(dir_at)) = (u16_at(b, eocd + 10), u32_at(b, eocd + 16)) else {
        return bad("a short end record");
    };
    if dir_at == u32::MAX {
        return bad("ZIP64");
    }
    let mut at = dir_at as usize;
    for _ in 0..count {
        if u32_at(b, at) != Some(CENTRAL) {
            return bad("a broken central directory");
        }
        let field = |off| u16_at(b, at + off).ok_or("a short central directory entry");
        let flags = field(8)?;
        let method = field(10)?;
        let packed = u32_at(b, at + 20).ok_or("a short entry")? as usize;
        let size = u32_at(b, at + 24).ok_or("a short entry")? as usize;
        let (name_len, extra_len, comment_len) = (field(28)?, field(30)?, field(32)?);
        let local = u32_at(b, at + 42).ok_or("a short entry")? as usize;
        let name = b
            .get(at + 46..at + 46 + name_len)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .ok_or("a short entry name")?;
        at += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') || !want(&name) {
            continue;
        }
        if flags & 1 != 0 {
            return Err(format!("{name} is encrypted"));
        }
        if size > max_size || packed == u32::MAX as usize {
            return Err(format!("{name} is too large to import here"));
        }
        if u32_at(b, local) != Some(LOCAL) {
            return bad("an entry's header is missing");
        }
        let start = local
            + 30
            + u16_at(b, local + 26).ok_or("a short header")?
            + u16_at(b, local + 28).ok_or("a short header")?;
        let raw = b
            .get(start..start + packed)
            .ok_or_else(|| format!("{name} is cut short"))?;
        let data = match method {
            0 => raw.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, max_size)
                .map_err(|e| format!("{name} doesn't inflate: {e:?}"))?,
            m => {
                return Err(format!(
                    "{name} uses compression method {m}, which isn't supported"
                ));
            }
        };
        each(&name, &data);
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A minimal archive of `files`, each deflated, for tests.
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut dir) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let packed = miniz_oxide::deflate::compress_to_vec(data, 6);
            let at = out.len() as u32;
            let head = |sig: u32, central: bool| {
                let mut h = sig.to_le_bytes().to_vec();
                if central {
                    h.extend(20u16.to_le_bytes());
                }
                h.extend(20u16.to_le_bytes());
                h.extend(0u16.to_le_bytes()); // flags
                h.extend(8u16.to_le_bytes()); // deflate
                h.extend([0u8; 4]); // time, date
                h.extend(0u32.to_le_bytes()); // crc, unchecked here
                h.extend((packed.len() as u32).to_le_bytes());
                h.extend((data.len() as u32).to_le_bytes());
                h.extend((name.len() as u16).to_le_bytes());
                h.extend(0u16.to_le_bytes()); // extra
                if central {
                    h.extend([0u8; 6]); // comment length, disk, internal attributes
                    h.extend([0u8; 4]); // external attributes
                    h.extend(at.to_le_bytes());
                }
                h.extend(name.as_bytes());
                h
            };
            out.extend(head(LOCAL, false));
            out.extend(&packed);
            dir.extend(head(CENTRAL, true));
        }
        let dir_at = out.len() as u32;
        out.extend(&dir);
        out.extend(EOCD.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((dir.len() as u32).to_le_bytes());
        out.extend(dir_at.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_what_it_wrote_and_skips_unwanted_entries() {
        let a = b"{\"a\":1}\n".repeat(1000);
        let z = zip(&[("outbox.jsonl", &a), ("blossom.jsonl", b"x")]);
        assert!(is_zip(&z));
        let mut got = Vec::new();
        for_each(
            &z,
            |n| n != "blossom.jsonl",
            1 << 20,
            |n, d| got.push((n.to_string(), d.to_vec())),
        )
        .unwrap();
        assert_eq!(got, vec![("outbox.jsonl".to_string(), a.clone())]);
        assert!(
            for_each(&z, |_| true, 100, |_, _| {}).is_err(),
            "the size cap didn't hold"
        );
        // As Go's archive/zip (Haven) and any streaming writer make them:
        // sizes only in a data descriptor after each entry, and in the
        // central directory.
        let streamed = include_bytes!("testdata/streamed.zip");
        let mut names = Vec::new();
        for_each(
            streamed,
            |n| n != "blossom.jsonl",
            1 << 20,
            |n, d| names.push((n.to_string(), d.len())),
        )
        .unwrap();
        assert_eq!(
            names,
            vec![
                ("outbox.jsonl".to_string(), 5500),
                ("chat.jsonl".to_string(), 0)
            ]
        );
        assert!(for_each(b"PK\x03\x04 not really", |_| true, 100, |_, _| {}).is_err());
    }
}
