//! Reading the event store torii 0.38 left behind, to move it into this one.
//!
//! 0.38 (Go) kept events in `data_dir/events`: an LMDB environment written by
//! fiatjaf.com/nostr's eventstore. Its `raw` database maps a 4-byte big-endian
//! serial to the event in that library's "betterbinary" encoding; the other
//! databases are its indexes, which this store doesn't need. The decoder below
//! follows the vendored copy 0.38 shipped
//! (third_party/nostr/eventstore/codec/betterbinary/codec.go at v0.38.0):
//!
//! ```text
//! 0        version (0)
//! 1..3     kind, u16 LE
//! 3..7     created_at, u32 LE
//! 7..39    id
//! 39..71   pubkey
//! 71..135  sig
//! 135..    tags: section length u16, tag count u16, one u16 offset per tag
//!          (from 135), then per tag: item count u8, items as u16 length + bytes
//! then     content: u16 length + bytes
//! ```
//!
//! Offsets are u16 and wrap on follow lists past 64 KiB of tags. Tags are
//! contiguous, so this decoder walks them from the first and uses the stored
//! offsets only as a check; the content starts where the last tag ends.

use std::ops::Bound;
use std::path::Path;

use heed::types::Bytes;
use heed::{CommitOrAbort, Database, EnvFlags, EnvOpenOptions, WithoutTls};

type Env = heed::Env<WithoutTls>;
use nostr::prelude::*;

use crate::Result;

const TAGS: usize = 135;

/// The 0.38 store, open read-only.
pub struct Legacy {
    env: Env,
    raw: Option<Database<'static, Bytes, Bytes>>,
}

/// One batch read from a [`Legacy`] store.
pub struct Batch {
    /// Events that decoded and whose id and signature check out.
    pub events: Vec<Event>,
    /// Records that didn't decode, or failed the check.
    pub unreadable: usize,
    /// The serial to read from next, or None at the end.
    pub next: Option<u32>,
}

impl Legacy {
    /// Open the 0.38 store in `dir` (normally `data_dir/events`) read-only.
    pub fn open(dir: &Path) -> Result<Legacy> {
        let size = Self::data_bytes(dir).max(1 << 20);
        // SAFETY: heed requires that the environment isn't opened twice in
        // this process, nor changed by another while open. Only the upgrade
        // opens it, once, and 0.38 is no longer running against it.
        let env = unsafe {
            let mut o = EnvOpenOptions::new().read_txn_without_tls();
            // Rounded up to whole MiB so it's a multiple of the page size.
            o.map_size(size.div_ceil(1 << 20) as usize * (1 << 20))
                .max_dbs(16);
            o.flags(EnvFlags::READ_ONLY | EnvFlags::NO_READ_AHEAD);
            o.open(dir)?
        };
        let r = env.read_txn()?;
        let raw = env
            .open_databases_and_commit(r, |o, r| -> Result<_> {
                let raw: Option<Database<Bytes, Bytes>> = o.open_database(r, Some("raw"))?;
                Ok(CommitOrAbort::<_, ()>::Commit(raw))
            })?
            .unwrap_commit();
        Ok(Legacy { env, raw })
    }

    /// The size of the 0.38 data file, or 0 if there is none.
    pub fn data_bytes(dir: &Path) -> u64 {
        std::fs::metadata(dir.join("data.mdb"))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// How many records the store holds.
    pub fn len(&self) -> Result<u64> {
        let Some(raw) = self.raw else { return Ok(0) };
        let r = self.env.read_txn()?;
        Ok(raw.len(&r)?)
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Read up to `n` records from serial `from` on.
    pub fn batch(&self, from: u32, n: usize) -> Result<Batch> {
        let mut out = Batch {
            events: Vec::new(),
            unreadable: 0,
            next: None,
        };
        let Some(raw) = self.raw else { return Ok(out) };
        let r = self.env.read_txn()?;
        let lo = from.to_be_bytes();
        let range = (Bound::Included(&lo[..]), Bound::Unbounded);
        let mut decoded = Vec::with_capacity(n);
        for (i, item) in raw.range(&r, &range)?.enumerate() {
            let (k, v) = item?;
            if i == n {
                out.next = k.try_into().ok().map(u32::from_be_bytes);
                break;
            }
            match decode(v) {
                Some(ev) => decoded.push(ev),
                None => out.unreadable += 1,
            }
        }
        drop(r);
        let ok = verify_all(&decoded);
        for (ev, ok) in decoded.into_iter().zip(ok) {
            if ok {
                out.events.push(ev);
            } else {
                out.unreadable += 1;
            }
        }
        Ok(out)
    }
}

/// Check every signature, spread over the machine's cores: on a large store
/// this is most of the move's work.
fn verify_all(evs: &[Event]) -> Vec<bool> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    if threads < 2 || evs.len() < 256 {
        return evs.iter().map(|e| e.verify().is_ok()).collect();
    }
    let chunk = evs.len().div_ceil(threads);
    std::thread::scope(|s| {
        let parts: Vec<_> = evs
            .chunks(chunk)
            .map(|c| {
                (
                    c.len(),
                    s.spawn(move || c.iter().map(|e| e.verify().is_ok()).collect::<Vec<_>>()),
                )
            })
            .collect();
        parts
            .into_iter()
            // A panicked check counts its events as unreadable, never as good.
            .flat_map(|(len, h)| h.join().unwrap_or_else(|_| vec![false; len]))
            .collect()
    })
}

fn u16_at(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn text(d: &[u8], at: usize) -> Option<(String, usize)> {
    let len = u16_at(d, at)?;
    let s = std::str::from_utf8(d.get(at + 2..at + 2 + len)?).ok()?;
    Some((s.to_string(), at + 2 + len))
}

/// Decode one 0.38 record. None if it is malformed. The id and signature are
/// not checked here.
pub fn decode(d: &[u8]) -> Option<Event> {
    let kind = u16_at(d, 1)? as u16;
    let created_at = u32::from_le_bytes(d.get(3..7)?.try_into().ok()?);
    let id = EventId::from_slice(d.get(7..39)?).ok()?;
    let pubkey = PublicKey::from_slice(d.get(39..71)?).ok()?;
    let sig = Signature::from_slice(d.get(71..TAGS)?).ok()?;

    let section = u16_at(d, TAGS)?;
    let ntags = u16_at(d, TAGS + 2)?;
    let mut tags = Vec::with_capacity(ntags.min(4096));
    // Tags are laid out one after another, so each starts where the last
    // ended. The stored offsets (and the section length) are u16s that
    // wrap, so they only confirm the position: counting their drops misses
    // a single tag past 64 KiB, or a last tag that crosses a boundary.
    let mut cur = TAGS + 4 + ntags * 2;
    for t in 0..ntags {
        let raw = u16_at(d, TAGS + 4 + t * 2)?;
        if (cur - TAGS) as u16 as usize != raw {
            return None;
        }
        let items = *d.get(cur)? as usize;
        cur += 1;
        let mut tag = Vec::with_capacity(items);
        for _ in 0..items {
            let (s, next) = text(d, cur)?;
            tag.push(s);
            cur = next;
        }
        // An empty tag has no nostr-rs form: the event can't be moved.
        tags.push(Tag::parse(tag).ok()?);
    }
    if (cur - TAGS) as u16 as usize != section {
        return None;
    }
    let (content, _) = text(d, cur)?;
    Some(Event::new(
        id,
        pubkey,
        Timestamp::from(created_at as u64),
        Kind::from(kind),
        tags,
        content,
        sig,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 0.38 encoder (betterbinary.Marshal), for building test records.
    fn encode(ev: &Event) -> Vec<u8> {
        let mut b = vec![0u8];
        b.extend((ev.kind.as_u16()).to_le_bytes());
        b.extend((ev.created_at.as_secs() as u32).to_le_bytes());
        b.extend(ev.id.as_bytes());
        b.extend(ev.pubkey.to_bytes());
        b.extend(ev.sig.as_bytes());
        let tags: Vec<Vec<String>> = ev.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        let mut body = Vec::new();
        let mut offsets = Vec::new();
        let mut off = 4 + tags.len() * 2;
        for t in &tags {
            offsets.push(off as u16); // wraps, as in Go
            body.push(t.len() as u8);
            let mut n = 1;
            for item in t {
                body.extend((item.len() as u16).to_le_bytes());
                body.extend(item.as_bytes());
                n += 2 + item.len();
            }
            off += n;
        }
        b.extend((off as u16).to_le_bytes());
        b.extend((tags.len() as u16).to_le_bytes());
        for o in offsets {
            b.extend(o.to_le_bytes());
        }
        b.extend(body);
        b.extend((ev.content.len() as u16).to_le_bytes());
        b.extend(ev.content.as_bytes());
        b
    }

    fn signed(kind: u16, content: &str, tags: Vec<Tag>) -> Event {
        EventBuilder::new(Kind::from(kind), content)
            .tags(tags)
            .finalize(&Keys::generate())
            .unwrap()
    }

    #[test]
    fn decodes_what_0_38_wrote() {
        let ev = signed(
            1,
            "héllo 🌸",
            vec![
                Tag::parse(["e", "abc", "", "root"]).unwrap(),
                Tag::parse(["t", ""]).unwrap(),
            ],
        );
        let back = decode(&encode(&ev)).expect("decodes");
        assert_eq!(back, ev);
        assert!(back.verify().is_ok());
    }

    #[test]
    fn decodes_tags_past_the_u16_wrap() {
        // 2000 follows of ~100 bytes each: offsets wrap past 65535 three times.
        let tags = (0..2000)
            .map(|i| {
                Tag::parse([
                    "p",
                    &format!("{:064x}", i),
                    "wss://relay.example.com/",
                    &format!("pet{i}"),
                ])
                .unwrap()
            })
            .collect();
        let ev = signed(3, "", tags);
        let bytes = encode(&ev);
        assert!(
            bytes.len() > 3 * 65536,
            "the test list must wrap three times"
        );
        assert_eq!(decode(&bytes).expect("decodes"), ev);
    }

    #[test]
    fn malformed_records_are_refused_without_panicking() {
        let ev = signed(1, "some content", vec![Tag::parse(["t", "x"]).unwrap()]);
        let good = encode(&ev);
        for cut in [0, 1, 50, 134, 136, good.len() - 1] {
            assert!(
                decode(&good[..cut]).is_none(),
                "a record cut at {cut} decoded"
            );
        }
        let mut bad = good.clone();
        bad[TAGS + 2] = 200; // claims 200 tags
        assert!(decode(&bad).is_none());
        // A flipped content byte still decodes, but no longer verifies.
        let mut flipped = good.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(decode(&flipped).is_some_and(|e| e.verify().is_err()));
    }

    fn round_trips(ev: &Event, what: &str) {
        let got = decode(&encode(ev)).unwrap_or_else(|| panic!("{what}: didn't decode"));
        assert!(got.verify().is_ok(), "{what}: decoded wrong");
        assert_eq!(
            got.content, ev.content,
            "{what}: content read from the wrong place"
        );
    }

    #[test]
    fn a_last_tag_crossing_64_kib_keeps_the_content() {
        // The first tag ends just short of 65536; the second starts before
        // it and ends past it, so only the section length wraps.
        let ev = signed(
            3,
            "the content",
            vec![
                Tag::parse(["x", &"a".repeat(65000)]).unwrap(),
                Tag::parse(["y", &"b".repeat(1000)]).unwrap(),
            ],
        );
        round_trips(&ev, "last tag across the boundary");
    }

    #[test]
    fn a_single_tag_past_64_kib_decodes() {
        // One tag of 80 KB: the next offset wraps without going below the
        // one before, so counting drops in the offsets misses it.
        let ev = signed(
            1,
            "after a huge tag",
            vec![
                Tag::parse(["x", &"a".repeat(40000), &"b".repeat(40000)]).unwrap(),
                Tag::parse(["t", "z"]).unwrap(),
            ],
        );
        round_trips(&ev, "a tag over 64 KiB");
    }

    #[test]
    fn an_empty_tag_is_refused_without_panicking() {
        // nostr-rs has no empty tag, so such an event can't verify here; it
        // must be refused (and counted as unreadable), never misread.
        let ev = signed(1, "x", vec![Tag::parse(["t", "z"]).unwrap()]);
        let mut rec = encode(&ev);
        // Make the one tag empty: item count 0.
        let off = u16_at(&rec, TAGS + 4).unwrap();
        rec[TAGS + off] = 0;
        assert!(decode(&rec).is_none_or(|e| e.verify().is_err()));
    }
}
