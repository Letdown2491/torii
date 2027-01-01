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

/// How much one archive may inflate to.
#[derive(Clone, Copy)]
pub struct Limits {
    /// One entry, inflated.
    pub entry: usize,
    /// Every entry read, inflated, together.
    pub total: usize,
}

/// Hand `each` every file entry whose name `want` accepts, inflated, one at
/// a time so only one is in memory, until `each` returns false.
/// Directories are skipped.
///
/// The central directory is the archive's own account of itself, so it is
/// checked against the data: a wanted name may appear once, no two entries
/// read may share bytes (one small deflate stream listed many times would
/// otherwise inflate many times), and an entry's data must be the size it
/// declares.
pub fn for_each(
    b: &[u8],
    want: impl Fn(&str) -> bool,
    limits: Limits,
    mut each: impl FnMut(&str, &[u8]) -> bool,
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
    let mut names = std::collections::HashSet::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut total = 0usize;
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
        if !names.insert(name.clone()) {
            return Err(format!("{name} is in the archive twice"));
        }
        if flags & 1 != 0 {
            return Err(format!("{name} is encrypted"));
        }
        let room = limits.entry.min(limits.total - total);
        if size > room || packed == u32::MAX as usize || (method == 0 && packed > room) {
            return Err(format!("{name} is too large to import here"));
        }
        if u32_at(b, local) != Some(LOCAL) {
            return bad("an entry's header is missing");
        }
        let start = local
            + 30
            + u16_at(b, local + 26).ok_or("a short header")?
            + u16_at(b, local + 28).ok_or("a short header")?;
        let end = start
            .checked_add(packed)
            .filter(|&e| e <= b.len())
            .ok_or_else(|| format!("{name} is cut short"))?;
        if spans.iter().any(|&(s, e)| local < e && s < end) {
            return bad("two entries share their data");
        }
        spans.push((local, end));
        let raw = &b[start..end];
        let data = match method {
            0 => raw.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(raw, room)
                .map_err(|e| format!("{name} doesn't inflate within its size: {e:?}"))?,
            m => {
                return Err(format!(
                    "{name} uses compression method {m}, which isn't supported"
                ));
            }
        };
        if data.len() != size {
            return Err(format!(
                "{name} holds {} bytes but the archive says {size}",
                data.len()
            ));
        }
        total += data.len();
        if !each(&name, &data) {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// One entry as an archive's headers describe it.
    struct Entry<'a> {
        name: &'a str,
        method: u16,
        packed: usize,
        size: usize,
    }

    fn header(sig: u32, e: &Entry, local_at: Option<u32>) -> Vec<u8> {
        let mut h = sig.to_le_bytes().to_vec();
        if local_at.is_some() {
            h.extend(20u16.to_le_bytes());
        }
        h.extend(20u16.to_le_bytes());
        h.extend(0u16.to_le_bytes()); // flags
        h.extend(e.method.to_le_bytes());
        h.extend([0u8; 4]); // time, date
        h.extend(0u32.to_le_bytes()); // crc, unchecked here
        h.extend((e.packed as u32).to_le_bytes());
        h.extend((e.size as u32).to_le_bytes());
        h.extend((e.name.len() as u16).to_le_bytes());
        h.extend(0u16.to_le_bytes()); // extra
        if let Some(at) = local_at {
            h.extend([0u8; 6]); // comment length, disk, internal attributes
            h.extend([0u8; 4]); // external attributes
            h.extend(at.to_le_bytes());
        }
        h.extend(e.name.as_bytes());
        h
    }

    /// An archive of `body` (local headers and data) with the central
    /// directory `dir`: each entry and the offset of the local header it
    /// points at. The directory can say what it likes about the body.
    fn archive(mut body: Vec<u8>, dir: &[(Entry, u32)]) -> Vec<u8> {
        let dir_at = body.len() as u32;
        let mut d = Vec::new();
        for (e, at) in dir {
            d.extend(header(CENTRAL, e, Some(*at)));
        }
        body.extend(&d);
        body.extend(EOCD.to_le_bytes());
        body.extend([0u8; 4]);
        body.extend((dir.len() as u16).to_le_bytes());
        body.extend((dir.len() as u16).to_le_bytes());
        body.extend((d.len() as u32).to_le_bytes());
        body.extend(dir_at.to_le_bytes());
        body.extend(0u16.to_le_bytes());
        body
    }

    /// A local header and its data.
    fn local(e: &Entry, data: &[u8]) -> Vec<u8> {
        let mut out = header(LOCAL, e, None);
        out.extend(data);
        out
    }

    /// A minimal archive of `files`, each deflated, for tests.
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut body, mut dir) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let packed = miniz_oxide::deflate::compress_to_vec(data, 6);
            let e = Entry {
                name,
                method: 8,
                packed: packed.len(),
                size: data.len(),
            };
            dir.push((
                Entry {
                    name,
                    method: 8,
                    packed: packed.len(),
                    size: data.len(),
                },
                body.len() as u32,
            ));
            body.extend(local(&e, &packed));
        }
        archive(body, &dir)
    }

    const ROOMY: Limits = Limits {
        entry: 1 << 20,
        total: 1 << 20,
    };

    fn names(z: &[u8], limits: Limits) -> Result<Vec<(String, usize)>, String> {
        let mut got = Vec::new();
        for_each(
            z,
            |_| true,
            limits,
            |n, d| {
                got.push((n.to_string(), d.len()));
                true
            },
        )?;
        Ok(got)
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
            ROOMY,
            |n, d| {
                got.push((n.to_string(), d.to_vec()));
                true
            },
        )
        .unwrap();
        assert_eq!(got, vec![("outbox.jsonl".to_string(), a.clone())]);
        let small = Limits {
            entry: 100,
            total: 1 << 20,
        };
        assert!(names(&z, small).is_err(), "the size cap didn't hold");
        // As Go's archive/zip (Haven) and any streaming writer make them:
        // sizes only in a data descriptor after each entry, and in the
        // central directory.
        let streamed = include_bytes!("testdata/streamed.zip");
        let mut names = Vec::new();
        for_each(
            streamed,
            |n| n != "blossom.jsonl",
            ROOMY,
            |n, d| {
                names.push((n.to_string(), d.len()));
                true
            },
        )
        .unwrap();
        assert_eq!(
            names,
            vec![
                ("outbox.jsonl".to_string(), 5500),
                ("chat.jsonl".to_string(), 0)
            ]
        );
        assert!(for_each(b"PK\x03\x04 not really", |_| true, ROOMY, |_, _| true).is_err());
    }

    /// One deflate stream listed many times, under one name or several:
    /// it would inflate once per listing.
    #[test]
    fn entries_that_share_data_are_refused() {
        let data = vec![b'x'; 10_000];
        let packed = miniz_oxide::deflate::compress_to_vec(&data, 6);
        let e = |name| Entry {
            name,
            method: 8,
            packed: packed.len(),
            size: data.len(),
        };
        let body = local(&e("outbox.jsonl"), &packed);
        let same = archive(
            body.clone(),
            &[(e("outbox.jsonl"), 0), (e("outbox.jsonl"), 0)],
        );
        let err = names(&same, ROOMY).unwrap_err();
        assert!(err.contains("twice"), "{err}");
        let renamed = archive(body, &[(e("outbox.jsonl"), 0), (e("inbox.jsonl"), 0)]);
        let err = names(&renamed, ROOMY).unwrap_err();
        assert!(err.contains("share"), "{err}");
    }

    #[test]
    fn the_total_inflated_is_bounded_not_only_each_entry() {
        let data = vec![b'y'; 60_000];
        let z = zip(&[
            ("outbox.jsonl", &data),
            ("private.jsonl", &data),
            ("inbox.jsonl", &data),
        ]);
        let limits = Limits {
            entry: 100_000,
            total: 150_000,
        };
        let mut seen = 0;
        let r = for_each(
            &z,
            |_| true,
            limits,
            |_, _| {
                seen += 1;
                true
            },
        );
        assert!(r.is_err(), "three entries inflated past the total");
        assert_eq!(seen, 2);
        assert_eq!(names(&z, ROOMY).unwrap().len(), 3);
    }

    #[test]
    fn a_stored_entry_must_be_the_size_it_says() {
        let data = vec![b'z'; 5_000];
        let stored = |size| Entry {
            name: "outbox.jsonl",
            method: 0,
            packed: data.len(),
            size,
        };
        let body = local(&stored(10), &data);
        // It claims 10 bytes, so the 100-byte cap would let it by.
        let z = archive(body, &[(stored(10), 0)]);
        let small = Limits {
            entry: 100,
            total: 100,
        };
        assert!(names(&z, small).is_err(), "a stored entry passed the cap");
        assert!(names(&z, ROOMY).is_err(), "its size wasn't checked");
        // Deflated, the same lie.
        let packed = miniz_oxide::deflate::compress_to_vec(&data, 6);
        let deflated = |size| Entry {
            name: "outbox.jsonl",
            method: 8,
            packed: packed.len(),
            size,
        };
        let z = archive(local(&deflated(10), &packed), &[(deflated(10), 0)]);
        assert!(names(&z, ROOMY).is_err(), "an understated deflated size");
        let z = archive(local(&deflated(5_000), &packed), &[(deflated(5_000), 0)]);
        assert_eq!(
            names(&z, ROOMY).unwrap(),
            vec![("outbox.jsonl".into(), 5_000)]
        );
    }

    #[test]
    fn it_stops_when_told() {
        let z = zip(&[("outbox.jsonl", b"a"), ("private.jsonl", b"b")]);
        let mut seen = Vec::new();
        for_each(
            &z,
            |_| true,
            ROOMY,
            |n, _| {
                seen.push(n.to_string());
                false
            },
        )
        .unwrap();
        assert_eq!(seen, vec!["outbox.jsonl".to_string()]);
    }
}
