//! torii's event store: one LMDB environment (through heed) holding the events
//! and torii's own indexes.
//!
//! Every index key ends in `inverted created_at, id`, so a forward cursor walks
//! newest first, ties broken by the lowest id (the NIP-01 order). A query opens
//! one cursor per index prefix it needs (each author and kind pair of a feed,
//! say), merges them, and reads an event body only when the merge reaches it.
//! Index values carry what a cursor can check without the body: the kind in
//! the author and tag indexes, the author in the kind index.
//!
//! Single-letter tags are indexed by their first value, except on follow lists
//! (kind 3): a list of 800 follows would add 800 scattered keys, and no query
//! needs them. A tag query still finds follow lists by walking the kind index.
//!
//! Every read checks the full filter against the body before returning it, so
//! the indexes only decide which events are looked at, never which match.
//! Expired events (NIP-40) are never returned.
//!
//! The store keeps NIP-01 replacement (one current version of a replaceable or
//! addressable event) but no other policy: deletion requests, ephemeral kinds
//! and who may read what belong to the relay.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fmt;
use std::ops::Bound;
use std::path::Path;

use heed::types::Bytes;
use heed::{CompactionOption, Database, Env, EnvFlags, EnvOpenOptions, RoTxn, RwTxn};
use nostr::prelude::*;
use sha2::{Digest, Sha256};

/// The on-disk layout this code reads and writes.
pub const SCHEMA: u32 = 1;

/// Kinds whose tags are not indexed.
const UNINDEXED_TAGS: [u16; 1] = [3];

const ID: usize = 32;
const TS: usize = 8;

#[derive(Debug)]
pub enum Error {
    Db(heed::Error),
    Io(std::io::Error),
    /// A stored event failed to decode.
    Corrupt(String),
    /// The store was written by a different schema.
    Schema(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(e) => write!(f, "store: {e}"),
            Error::Io(e) => write!(f, "store: {e}"),
            Error::Corrupt(what) => write!(f, "store: corrupt event {what}"),
            Error::Schema(v) => write!(f, "store: schema {v} on disk, this build reads {SCHEMA}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<heed::Error> for Error {
    fn from(e: heed::Error) -> Self {
        Error::Db(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What [`Store::save`] did.
#[derive(Debug, PartialEq)]
pub enum Saved {
    /// Stored. `replaced` holds the older versions of a replaceable or
    /// addressable event that it removed.
    Stored { replaced: Vec<Event> },
    /// Already stored.
    Duplicate,
    /// A newer version of this replaceable or addressable event is stored.
    Superseded,
}

/// An event as the kind index sees it, without reading the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stub {
    pub id: EventId,
    pub pubkey: PublicKey,
    pub created_at: Timestamp,
}

#[derive(Clone, Copy)]
enum Ix {
    /// inv_ts id -> ()
    Created,
    /// kind inv_ts id -> pubkey
    Kinds,
    /// pubkey inv_ts id -> kind
    Authors,
    /// pubkey kind inv_ts id -> ()
    AuthorKinds,
    /// letter mark value inv_ts id -> kind
    Tags,
}

pub struct Store {
    env: Env,
    events: Database<Bytes, Bytes>,
    created: Database<Bytes, Bytes>,
    kinds: Database<Bytes, Bytes>,
    authors: Database<Bytes, Bytes>,
    author_kinds: Database<Bytes, Bytes>,
    tags: Database<Bytes, Bytes>,
}

impl Store {
    /// Open (creating if needed) the store in `dir`. `map_size` is the most the
    /// file may grow to; LMDB only uses what it needs.
    pub fn open(dir: &Path, map_size: usize) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        // SAFETY: torii opens each store directory once per process, and
        // NO_READ_AHEAD only changes how the OS pages the map in.
        let env = unsafe {
            let mut o = EnvOpenOptions::new();
            o.map_size(map_size).max_dbs(8).max_readers(1024);
            o.flags(EnvFlags::NO_READ_AHEAD);
            o.open(dir)?
        };
        let mut w = env.write_txn()?;
        let meta: Database<Bytes, Bytes> = env.create_database(&mut w, Some("meta"))?;
        match meta.get(&w, b"schema")? {
            None => meta.put(&mut w, b"schema", &SCHEMA.to_be_bytes())?,
            Some(v) => {
                let v = v.try_into().map(u32::from_be_bytes).unwrap_or(0);
                if v != SCHEMA {
                    return Err(Error::Schema(v));
                }
            }
        }
        let store = Store {
            events: env.create_database(&mut w, Some("events"))?,
            created: env.create_database(&mut w, Some("created"))?,
            kinds: env.create_database(&mut w, Some("kinds"))?,
            authors: env.create_database(&mut w, Some("authors"))?,
            author_kinds: env.create_database(&mut w, Some("author_kinds"))?,
            tags: env.create_database(&mut w, Some("tags"))?,
            env: env.clone(),
        };
        w.commit()?;
        Ok(store)
    }

    /// Close the environment and wait until heed has released it, so the
    /// directory can be swapped and reopened.
    pub fn close(self) {
        let Store { env, .. } = self;
        env.prepare_for_closing().wait();
    }

    fn db(&self, ix: Ix) -> &Database<Bytes, Bytes> {
        match ix {
            Ix::Created => &self.created,
            Ix::Kinds => &self.kinds,
            Ix::Authors => &self.authors,
            Ix::AuthorKinds => &self.author_kinds,
            Ix::Tags => &self.tags,
        }
    }

    /// Save one event, replacing older versions of a replaceable or
    /// addressable one. Callers decide what may be stored: ephemeral kinds and
    /// deletion requests are the relay's business.
    pub fn save(&self, ev: &Event) -> Result<Saved> {
        let mut w = self.env.write_txn()?;
        let saved = self.save_in(&mut w, ev)?;
        w.commit()?;
        Ok(saved)
    }

    /// Save many events in one transaction (one disk sync).
    pub fn save_many(&self, evs: &[Event]) -> Result<Vec<Saved>> {
        let mut w = self.env.write_txn()?;
        let mut out = Vec::with_capacity(evs.len());
        for ev in evs {
            out.push(self.save_in(&mut w, ev)?);
        }
        w.commit()?;
        Ok(out)
    }

    fn save_in(&self, w: &mut RwTxn, ev: &Event) -> Result<Saved> {
        let id = ev.id.as_bytes();
        if self.events.get(w, id)?.is_some() {
            return Ok(Saved::Duplicate);
        }
        let mut replaced = Vec::new();
        if ev.kind.is_replaceable() || ev.kind.is_addressable() {
            let mut prefix = ev.pubkey.to_bytes().to_vec();
            prefix.extend_from_slice(&ev.kind.as_u16().to_be_bytes());
            let mut ids = Vec::new();
            for item in self.author_kinds.prefix_iter(w, &prefix)? {
                let (key, _) = item?;
                ids.push(tail_id(key));
            }
            let d = d_tag(ev);
            for old_id in ids {
                let Some(old) = self.get_in(w, &old_id)? else {
                    continue;
                };
                if ev.kind.is_addressable() && d_tag(&old) != d {
                    continue;
                }
                if old.created_at > ev.created_at
                    || (old.created_at == ev.created_at && old.id < ev.id)
                {
                    return Ok(Saved::Superseded);
                }
                replaced.push(old);
            }
            for old in &replaced {
                self.remove_in(w, old)?;
            }
        }
        self.events.put(w, id, ev.as_json().as_bytes())?;
        for (ix, key, val) in entries(ev) {
            self.db(ix).put(w, &key, &val)?;
        }
        Ok(Saved::Stored { replaced })
    }

    /// Delete events by id in one transaction. Missing ids are skipped.
    /// Returns how many were removed.
    pub fn delete(&self, ids: &[EventId]) -> Result<usize> {
        let mut w = self.env.write_txn()?;
        let mut n = 0;
        for id in ids {
            if let Some(ev) = self.get_in(&w, id.as_bytes())? {
                self.remove_in(&mut w, &ev)?;
                n += 1;
            }
        }
        w.commit()?;
        Ok(n)
    }

    fn remove_in(&self, w: &mut RwTxn, ev: &Event) -> Result<()> {
        self.events.delete(w, ev.id.as_bytes())?;
        for (ix, key, _) in entries(ev) {
            self.db(ix).delete(w, &key)?;
        }
        Ok(())
    }

    /// One event by id, expired or not.
    pub fn get(&self, id: &EventId) -> Result<Option<Event>> {
        let r = self.env.read_txn()?;
        self.get_in(&r, id.as_bytes())
    }

    fn get_in(&self, txn: &RoTxn, id: &[u8]) -> Result<Option<Event>> {
        match self.events.get(txn, id)? {
            None => Ok(None),
            Some(raw) => Event::from_json(raw)
                .map(Some)
                .map_err(|_| Error::Corrupt(hex(id))),
        }
    }

    /// Up to `limit` events matching `filter` that `keep` accepts, newest
    /// first. `filter.limit` is ignored: the caller decides the limit.
    pub fn query(
        &self,
        filter: &Filter,
        limit: usize,
        mut keep: impl FnMut(&Event) -> bool,
    ) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        self.scan(filter, |ev| {
            if keep(&ev) {
                out.push(ev);
            }
            out.len() < limit
        })?;
        Ok(out)
    }

    /// How many events match `filter` and `keep`.
    pub fn count(&self, filter: &Filter, mut keep: impl FnMut(&Event) -> bool) -> Result<usize> {
        let mut n = 0;
        self.scan(filter, |ev| {
            if keep(&ev) {
                n += 1;
            }
            true
        })?;
        Ok(n)
    }

    /// Calls `visit` with each matching, unexpired event, newest first, until
    /// it returns false.
    fn scan(&self, f: &Filter, mut visit: impl FnMut(Event) -> bool) -> Result<()> {
        let r = self.env.read_txn()?;
        let now = Timestamp::now().as_secs();
        let matches = |ev: &Event| f.match_event(ev, MatchEventOptions::new()) && !expired(ev, now);

        if let Some(ids) = nonempty(&f.ids) {
            let mut evs = Vec::new();
            for id in ids {
                if let Some(ev) = self.get_in(&r, id.as_bytes())?
                    && matches(&ev)
                {
                    evs.push(ev);
                }
            }
            evs.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
            for ev in evs {
                if !visit(ev) {
                    break;
                }
            }
            return Ok(());
        }

        let since = f.since.map_or(0, |t| t.as_secs());
        let until = f.until.map_or(u64::MAX, |t| t.as_secs());
        if since > until {
            return Ok(());
        }
        let authors: Option<HashSet<[u8; 32]>> =
            nonempty(&f.authors).map(|a| a.iter().map(|p| p.to_bytes()).collect());
        let kinds: Option<HashSet<u16>> =
            nonempty(&f.kinds).map(|k| k.iter().map(|k| k.as_u16()).collect());

        let mut cursors = Vec::new();
        for (ix, prefix) in plan(f) {
            let mut lo = prefix.clone();
            lo.extend_from_slice(&inv(until));
            let mut hi = prefix;
            hi.extend_from_slice(&inv(since));
            hi.extend_from_slice(&[0xff; ID]);
            let range = self
                .db(ix)
                .range(&r, &(Bound::Included(&lo[..]), Bound::Included(&hi[..])))?;
            cursors.push((ix, range));
        }

        // Advance one cursor to its next entry that the index alone can't rule out.
        let advance = |ix: Ix,
                       cur: &mut heed::RoRange<'_, Bytes, Bytes>|
         -> Result<Option<([u8; TS], [u8; ID])>> {
            for item in cur {
                let (key, val) = item?;
                let ok = match ix {
                    Ix::Kinds => authors
                        .as_ref()
                        .is_none_or(|a| val.try_into().is_ok_and(|pk: [u8; 32]| a.contains(&pk))),
                    Ix::Authors | Ix::Tags => kinds.as_ref().is_none_or(|k| {
                        val.try_into()
                            .is_ok_and(|b: [u8; 2]| k.contains(&u16::from_be_bytes(b)))
                    }),
                    Ix::Created | Ix::AuthorKinds => true,
                };
                if ok {
                    return Ok(Some((tail_ts(key), tail_id(key))));
                }
            }
            Ok(None)
        };

        let mut heap = BinaryHeap::new();
        for (i, (ix, cur)) in cursors.iter_mut().enumerate() {
            if let Some((ts, id)) = advance(*ix, cur)? {
                heap.push(Reverse((ts, id, i)));
            }
        }
        let mut seen = HashSet::new();
        while let Some(Reverse((_, id, i))) = heap.pop() {
            let (ix, cur) = &mut cursors[i];
            if let Some((ts, next)) = advance(*ix, cur)? {
                heap.push(Reverse((ts, next, i)));
            }
            if !seen.insert(id) {
                continue;
            }
            let Some(ev) = self.get_in(&r, &id)? else {
                continue;
            };
            if matches(&ev) && !visit(ev) {
                break;
            }
        }
        Ok(())
    }

    /// Up to `limit` events of `kind` created at or before `until`, newest
    /// first, from the kind index alone. For retention paging.
    pub fn kind_page(&self, kind: Kind, until: Timestamp, limit: usize) -> Result<Vec<Stub>> {
        let r = self.env.read_txn()?;
        let k = kind.as_u16().to_be_bytes();
        let mut lo = k.to_vec();
        lo.extend_from_slice(&inv(until.as_secs()));
        let mut hi = k.to_vec();
        hi.extend_from_slice(&[0xff; TS + ID]);
        let mut out = Vec::new();
        for item in self
            .kinds
            .range(&r, &(Bound::Included(&lo[..]), Bound::Included(&hi[..])))?
            .take(limit)
        {
            let (key, val) = item?;
            let (Ok(id), Ok(pubkey)) = (
                EventId::from_slice(&tail_id(key)),
                PublicKey::from_slice(val),
            ) else {
                return Err(Error::Corrupt(hex(&tail_id(key))));
            };
            out.push(Stub {
                id,
                pubkey,
                created_at: Timestamp::from(u64::MAX - u64::from_be_bytes(tail_ts(key))),
            });
        }
        Ok(out)
    }

    /// Bytes of pages in use; the rest of the file is free pages LMDB will
    /// reuse but never return to the OS.
    pub fn used_bytes(&self) -> Result<u64> {
        Ok(self.env.non_free_pages_size()?)
    }

    /// Size of the data file on disk.
    pub fn file_bytes(&self) -> Result<u64> {
        Ok(self.env.real_disk_size()?)
    }

    /// Write a compacted copy of the live store into `dir` (created; must not
    /// hold a store already). Readers and writers carry on meanwhile; the copy
    /// is a consistent snapshot.
    pub fn copy_compact_to(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let file = self
            .env
            .copy_to_file(dir.join("data.mdb"), CompactionOption::Enabled)?;
        file.sync_all()?;
        Ok(())
    }
}

/// Which index prefixes to walk for a filter (ids are handled before this).
fn plan(f: &Filter) -> Vec<(Ix, Vec<u8>)> {
    // A tag with no values matches nothing.
    if f.generic_tags.values().any(|v| v.is_empty()) {
        return Vec::new();
    }
    let kinds = nonempty(&f.kinds);
    if let Some(authors) = nonempty(&f.authors) {
        let mut out = Vec::new();
        for a in authors {
            match kinds {
                Some(kinds) => {
                    for k in kinds {
                        out.push((
                            Ix::AuthorKinds,
                            cat(&[&a.to_bytes(), &k.as_u16().to_be_bytes()]),
                        ));
                    }
                }
                None => out.push((Ix::Authors, a.to_bytes().to_vec())),
            }
        }
        return out;
    }
    if let Some((letter, values)) = f.generic_tags.iter().min_by_key(|(_, v)| v.len()) {
        let mut out: Vec<(Ix, Vec<u8>)> = values
            .iter()
            .map(|v| (Ix::Tags, tag_key(*letter, v).to_vec()))
            .collect();
        // Follow lists' tags aren't indexed: walk them by kind instead.
        for k in UNINDEXED_TAGS {
            if kinds.is_none_or(|ks| ks.contains(&Kind::from(k))) {
                out.push((Ix::Kinds, k.to_be_bytes().to_vec()));
            }
        }
        return out;
    }
    if let Some(kinds) = kinds {
        return kinds
            .iter()
            .map(|k| (Ix::Kinds, k.as_u16().to_be_bytes().to_vec()))
            .collect();
    }
    vec![(Ix::Created, Vec::new())]
}

/// Every index entry for an event, for both insert and delete.
fn entries(ev: &Event) -> Vec<(Ix, Vec<u8>, Vec<u8>)> {
    let ts = inv(ev.created_at.as_secs());
    let id = ev.id.as_bytes();
    let k = ev.kind.as_u16().to_be_bytes();
    let pk = ev.pubkey.to_bytes();
    let mut out = vec![
        (Ix::Created, cat(&[&ts, id]), Vec::new()),
        (Ix::Kinds, cat(&[&k, &ts, id]), pk.to_vec()),
        (Ix::Authors, cat(&[&pk, &ts, id]), k.to_vec()),
        (Ix::AuthorKinds, cat(&[&pk, &k, &ts, id]), Vec::new()),
    ];
    if !UNINDEXED_TAGS.contains(&ev.kind.as_u16()) {
        let mut seen = HashSet::new();
        for t in ev.tags.iter() {
            if let (Some(letter), Some(value)) = (t.single_letter_tag(), t.content()) {
                let tk = tag_key(letter, value);
                if seen.insert(tk) {
                    out.push((Ix::Tags, cat(&[&tk, &ts, id]), k.to_vec()));
                }
            }
        }
    }
    out
}

/// letter, mark, 32 bytes: a lowercase 64-hex value (an id or a key) is
/// stored raw (mark 0), anything else as its SHA-256 (mark 1). A hash
/// collision can only add a candidate, which the filter check then drops.
fn tag_key(letter: SingleLetterTag, value: &str) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0] = letter.as_byte();
    match unhex32(value) {
        Some(raw) => key[2..].copy_from_slice(&raw),
        None => {
            key[1] = 1;
            key[2..].copy_from_slice(&Sha256::digest(value.as_bytes()));
        }
    }
    key
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = nib(pair[0])? << 4 | nib(pair[1])?;
    }
    Some(out)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn inv(ts: u64) -> [u8; TS] {
    (u64::MAX - ts).to_be_bytes()
}

fn tail_ts(key: &[u8]) -> [u8; TS] {
    key[key.len() - ID - TS..key.len() - ID].try_into().unwrap()
}

fn tail_id(key: &[u8]) -> [u8; ID] {
    key[key.len() - ID..].try_into().unwrap()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// An empty set in a filter means no constraint (as `Filter::match_event` has it).
fn nonempty<T>(
    set: &Option<std::collections::BTreeSet<T>>,
) -> Option<&std::collections::BTreeSet<T>> {
    set.as_ref().filter(|s| !s.is_empty())
}

fn tag_value<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags
        .iter()
        .find(|t| t.kind() == name)
        .and_then(|t| t.content())
}

fn d_tag(ev: &Event) -> &str {
    tag_value(ev, "d").unwrap_or("")
}

/// NIP-40: past its `expiration` tag.
pub fn expired(ev: &Event, now: u64) -> bool {
    tag_value(ev, "expiration")
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|exp| exp < now)
}
