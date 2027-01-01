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
//! Every read that returns events checks the full filter against the body,
//! so there the indexes only decide which events are looked at, never which
//! match. Counts and id lists (COUNT, negentropy) may instead settle an event
//! from its index entries, when they show everything the filter asks about;
//! see [`Store::count_within`]. Expired events (NIP-40) are never returned or
//! counted: an expiry index lets a count tell without the body.
//!
//! An address index (pubkey, kind, d tag) finds the current version of an
//! addressable event without reading the author's other addresses of that
//! kind.
//!
//! The store keeps NIP-01 replacement (one current version of a replaceable or
//! addressable event) but no other policy: deletion requests, ephemeral kinds
//! and who may read what belong to the relay.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fmt;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use heed::types::Bytes;
use heed::{
    CommitOrAbort, CompactionOption, Database, EnvFlags, EnvOpenOptions, RwTxn, WithoutTls,
};

/// Read transactions carry no thread-local state, so they may cross threads.
type Env = heed::Env<WithoutTls>;
/// A table. heed checks, on every use, that it belongs to the environment
/// of the transaction it's used with, so a handle kept across compaction's
/// swap can't read the wrong file.
type Db = Database<'static, Bytes, Bytes>;
type RoTxn<'e> = heed::RoTxn<'e, WithoutTls>;
use nostr::prelude::*;
use sha2::{Digest, Sha256};

pub mod legacy;
mod stats;

pub use stats::{Histogram, Snapshot, WriteStats};

/// The on-disk layout this code reads and writes. Schema 1 (0.39 to 0.41)
/// lacked the expiry and address indexes; opening one adds them.
pub const SCHEMA: u32 = 2;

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
    /// The store's own metadata can't be read: not a store torii wrote, or
    /// damaged.
    Meta(&'static str),
    /// A compaction swap failed and the store could not be reopened.
    Closed,
    /// Upgrading the store's layout needs more room than its map allows.
    UpgradeFull,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(e) => write!(f, "store: {e}"),
            Error::Io(e) => write!(f, "store: {e}"),
            Error::Corrupt(what) => write!(f, "store: corrupt event {what}"),
            Error::Closed => write!(f, "store: closed after a failed compaction swap"),
            Error::UpgradeFull => write!(
                f,
                "store: upgrading to schema {SCHEMA} needs more room than the store's map allows; raise map_size_gb in the config and start torii again (nothing was changed)"
            ),
            Error::Schema(v) => write!(f, "store: schema {v} on disk, this build reads {SCHEMA}"),
            Error::Meta(what) => write!(
                f,
                "store: its metadata is corrupt ({what}); restore a backup, or move the store aside to start empty"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// Is this LMDB's MDB_MAP_FULL: the store has reached `map_size`?
    pub fn is_full(&self) -> bool {
        matches!(self, Error::Db(heed::Error::Mdb(heed::MdbError::MapFull)))
    }
}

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
    /// addressable event that it removed; `deleted` counts the events a
    /// NIP-09 deletion removed.
    Stored {
        replaced: Vec<Event>,
        deleted: usize,
    },
    /// Already stored.
    Duplicate,
    /// A newer version of this replaceable or addressable event is stored.
    Superseded,
    /// Its author deleted it (NIP-09): a stored deletion names it.
    Deleted,
}

/// An event's (created_at, id), as negentropy takes them.
pub type IdAt = (u64, [u8; ID]);

/// An event as the kind index sees it, without reading the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stub {
    pub id: EventId,
    pub pubkey: PublicKey,
    pub created_at: Timestamp,
}

/// One way in to a query's matches: the events matching `filter`, walked
/// through `filter`'s indexes. `filter` is usually a restriction of the
/// query's, but may be broader when a broader one walks a smaller index. `authors` and `ids` narrow it further
/// without changing which index is walked: an entry whose index already
/// shows an author outside `authors`, or whose id isn't in `ids`, is passed
/// over without reading the event. (The kind index holds each event's
/// author; the time and tag indexes don't, so there `authors` decides
/// nothing.)
///
/// A query given parts walks them instead of its filter, so between them
/// they must cover every event the caller would keep. Each result is still
/// checked against the query's filter, so a part never adds what the filter
/// wouldn't match, however broad it is.
#[derive(Debug, Clone)]
pub struct Part {
    pub filter: Filter,
    pub authors: Option<Arc<HashSet<PublicKey>>>,
    pub ids: Option<Arc<HashSet<EventId>>>,
}

impl Part {
    pub fn new(filter: Filter) -> Part {
        Part {
            filter,
            authors: None,
            ids: None,
        }
    }
}

/// Caps on one walk of the indexes: the index entries its cursors may pass
/// (kept or not), and the event bodies it may read. A walk that reaches
/// either stops and says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub entries: usize,
    pub bodies: usize,
}

impl Limits {
    pub const NONE: Limits = Limits {
        entries: usize::MAX,
        bodies: usize::MAX,
    };

    /// At most `n` bodies, and any number of entries.
    pub const fn bodies(n: usize) -> Limits {
        Limits {
            entries: usize::MAX,
            bodies: n,
        }
    }
}

/// What an index entry shows of an event, for a caller that may be able to
/// decide on it without reading the body (see [`Store::count_within`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub id: EventId,
    pub created_at: Timestamp,
    /// None where the indexes walked don't hold it: the time index holds
    /// neither, and the tag index no author.
    pub kind: Option<u16>,
    pub author: Option<PublicKey>,
}

/// Decides on an event from its index entry, or None to read the body.
type Judge<'j> = dyn FnMut(&Entry) -> Option<bool> + 'j;

/// What a walk found: an event's time and id, and its body unless the
/// index alone settled it.
struct Found<'t> {
    at: u64,
    id: [u8; ID],
    body: Option<(Event, &'t [u8])>,
}

/// An index entry a walk reached, with what the indexes holding it show.
#[derive(Clone, Copy)]
struct Seen {
    ts: [u8; TS],
    id: [u8; ID],
    kind: Option<u16>,
    author: Option<[u8; 32]>,
    /// Found under a tag that meets the filter's tag condition.
    tags_met: bool,
}

impl Seen {
    /// Whether the event matches `f` (created at `at`), if the indexes
    /// show enough to say. Expiry is checked apart.
    fn settles(&self, f: &Filter, at: u64) -> Option<bool> {
        if let Some(kinds) = nonempty(&f.kinds)
            && !kinds.contains(&Kind::from(self.kind?))
        {
            return Some(false);
        }
        if let Some(authors) = nonempty(&f.authors)
            && !authors.contains(&PublicKey::from_byte_array(self.author?))
        {
            return Some(false);
        }
        if f.since.is_some_and(|t| at < t.as_secs()) || f.until.is_some_and(|t| at > t.as_secs()) {
            return Some(false);
        }
        if !f.generic_tags.is_empty() && !self.tags_met {
            return None;
        }
        Some(true)
    }
}

/// The kind and author an index entry shows, where its index holds them.
fn index_facts(ix: Ix, key: &[u8], val: &[u8]) -> (Option<u16>, Option<[u8; 32]>) {
    let kind = |b: &[u8]| b.try_into().ok().map(u16::from_be_bytes);
    let author = |b: &[u8]| b.try_into().ok();
    match ix {
        Ix::Kinds => (kind(&key[..2]), author(val)),
        Ix::Authors => (kind(val), author(&key[..32])),
        Ix::AuthorKinds => (kind(&key[32..34]), author(&key[..32])),
        Ix::Tags => (kind(val), None),
        Ix::Created | Ix::Expiry | Ix::Addr => (None, None),
    }
}

/// Where a [`Store::kind_page`] starts.
#[derive(Debug, Clone, Copy)]
pub enum Cursor {
    /// At `created_at <= until`.
    Until(Timestamp),
    /// Just after this stub (the last of the previous page).
    After(Stub),
}

/// Lookups inside a running query, on the query's own snapshot. Query
/// callbacks get one, so they never reopen the store (which could wait on a
/// compaction swap that is waiting on them).
pub struct Reader<'a> {
    inner: &'a Inner,
    txn: &'a RoTxn<'a>,
}

impl Reader<'_> {
    pub fn get(&self, id: &EventId) -> Result<Option<Event>> {
        self.inner.get_in(self.txn, id.as_bytes())
    }

    /// [`Store::query_json`] on this reader's snapshot, so the filters of
    /// one REQ share a read transaction.
    pub fn query_json(
        &self,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        budget: usize,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<String>, bool)> {
        self.inner
            .query_json(self.txn, filter, parts, limit, budget, keep)
    }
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
    /// id -> expiration (u64) kind (u16), for events with a NIP-40
    /// expiration tag. An expiration of 0 marks an event whose body was
    /// deleted without its index entries (it didn't decode): the index
    /// path treats it as expired, and the sweep leaves it alone.
    Expiry,
    /// pubkey kind sha256(d) inv_ts id -> (), for addressable events.
    Addr,
}

/// One open LMDB environment and its tables. [`Store`] swaps it during
/// compaction.
struct Inner {
    env: Env,
    events: Db,
    created: Db,
    kinds: Db,
    authors: Db,
    author_kinds: Db,
    tags: Db,
    expiry: Db,
    addr: Db,
}

/// Create a store's folder. On btrfs, also turn off copy-on-write for the
/// files that will be made in it: LMDB rewrites its pages in place and syncs
/// after every commit, and copy-on-write made each sync take 100 ms or more,
/// and now and then seconds. Files already in the folder keep copy-on-write,
/// so an older store moves over at its next compaction (the copy goes in a
/// new folder). On other filesystems the flag doesn't exist and nothing
/// changes.
fn create_store_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        /// `FS_NOCOW_FL` from linux/fs.h.
        const NOCOW: libc::c_int = 0x0080_0000;
        let f = std::fs::File::open(dir)?;
        let mut flags: libc::c_int = 0;
        // SAFETY: both ioctls read or write one int through a valid pointer,
        // on a descriptor this function owns. Failure (another filesystem,
        // or no permission) leaves the folder as it was.
        unsafe {
            if libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETFLAGS, &raw mut flags) == 0
                && flags & NOCOW == 0
            {
                flags |= NOCOW;
                libc::ioctl(f.as_raw_fd(), libc::FS_IOC_SETFLAGS, &raw const flags);
            }
        }
    }
    Ok(())
}

impl Inner {
    fn open(dir: &Path, map_size: usize) -> Result<Inner> {
        create_store_dir(dir)?;
        // SAFETY: torii opens each store directory once per process, and
        // NO_READ_AHEAD only changes how the OS pages the map in.
        let env = unsafe {
            let mut o = EnvOpenOptions::new().read_txn_without_tls();
            o.map_size(map_size).max_dbs(16).max_readers(1024);
            o.flags(EnvFlags::NO_READ_AHEAD);
            o.open(dir)?
        };
        let w = env.write_txn()?;
        // Set while a schema 1 store is being upgraded: the map running out
        // anywhere in this transaction (the new entries, or the commit that
        // writes them) is then the upgrade's doing.
        let mut upgrading = false;
        let tables = env
            .create_databases_and_commit(w, |o, w| -> Result<_> {
                let meta: Database<Bytes, Bytes> = o.create_database(w, Some("meta"))?;
                let on_disk = match meta.get(w, b"schema")? {
                    None => None,
                    Some(v) => Some(
                        v.try_into()
                            .map(u32::from_be_bytes)
                            .map_err(|_| Error::Meta("schema version"))?,
                    ),
                };
                // Schema 1 is schema 2 without two indexes, added below.
                // Anything else is a layout this build doesn't know.
                if let Some(v) = on_disk
                    && v != SCHEMA
                    && v != 1
                {
                    return Err(Error::Schema(v));
                }
                let t: [Database<Bytes, Bytes>; 8] = [
                    o.create_database(w, Some("events"))?,
                    o.create_database(w, Some("created"))?,
                    o.create_database(w, Some("kinds"))?,
                    o.create_database(w, Some("authors"))?,
                    o.create_database(w, Some("author_kinds"))?,
                    o.create_database(w, Some("tags"))?,
                    o.create_database(w, Some("expiry"))?,
                    o.create_database(w, Some("addr"))?,
                ];
                if on_disk == Some(1) {
                    upgrading = true;
                    upgrade_from_1(w, &t[0], &t[6], &t[7])?;
                }
                // Written only when it changes: a store already at SCHEMA
                // opens without dirtying a page, even with its map full.
                if on_disk != Some(SCHEMA) {
                    meta.put(w, b"schema", &SCHEMA.to_be_bytes())?;
                }
                Ok(CommitOrAbort::<_, ()>::Commit(t))
            })
            .map_err(|e| {
                if upgrading && e.is_full() {
                    Error::UpgradeFull
                } else {
                    e
                }
            })?
            .unwrap_commit();
        let [
            events,
            created,
            kinds,
            authors,
            author_kinds,
            tags,
            expiry,
            addr,
        ] = tables;
        Ok(Inner {
            events,
            created,
            kinds,
            authors,
            author_kinds,
            tags,
            expiry,
            addr,
            env,
        })
    }

    /// Close the environment and wait until heed has released it, so the
    /// directory can be swapped and reopened.
    fn close(self) {
        let Inner { env, .. } = self;
        env.prepare_for_closing().wait();
    }

    fn db(&self, ix: Ix) -> &Db {
        match ix {
            Ix::Created => &self.created,
            Ix::Kinds => &self.kinds,
            Ix::Authors => &self.authors,
            Ix::AuthorKinds => &self.author_kinds,
            Ix::Tags => &self.tags,
            Ix::Expiry => &self.expiry,
            Ix::Addr => &self.addr,
        }
    }

    /// Save one event, replacing older versions of a replaceable or
    /// addressable one, and applying NIP-09: a deletion removes what it names
    /// in the same transaction, and an event its author deleted is refused.
    /// Callers decide what else may be stored (ephemeral kinds, scoping).
    fn save(&self, ev: &Event) -> Result<Saved> {
        let mut w = self.env.write_txn()?;
        let saved = self.save_in(&mut w, ev)?;
        w.commit()?;
        Ok(saved)
    }

    /// Save many events in one transaction (one disk sync).
    fn save_many(&self, evs: &[&Event]) -> Result<Vec<Saved>> {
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
        // NIP-09 in the same transaction as the save, so a deletion can't
        // land between the check and the write, and a deletion's targets
        // can't go without its tombstone staying.
        if ev.kind == Kind::EventDeletion {
            let deleted = self.apply_deletion(w, ev)?;
            self.put(w, ev)?;
            return Ok(Saved::Stored {
                replaced: Vec::new(),
                deleted,
            });
        }
        if self.tombstoned(w, ev)? {
            return Ok(Saved::Deleted);
        }
        let mut replaced = Vec::new();
        if ev.kind.is_replaceable() || ev.kind.is_addressable() {
            let d = d_tag(ev);
            let ids = self.versions(w, &ev.pubkey, ev.kind.as_u16(), d)?;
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
        self.put(w, ev)?;
        Ok(Saved::Stored {
            replaced,
            deleted: 0,
        })
    }

    fn put(&self, w: &mut RwTxn, ev: &Event) -> Result<()> {
        self.events
            .put(w, ev.id.as_bytes(), ev.as_json().as_bytes())?;
        for (ix, key, val) in entries(ev) {
            self.db(ix).put(w, &key, &val)?;
        }
        Ok(())
    }

    /// The ids stored at the address (`pubkey`, `kind`, `d`) of a
    /// replaceable or addressable kind. `d` is ignored for a replaceable
    /// kind. Through the address index for an addressable kind, so an
    /// author's other addresses of that kind aren't read; the caller still
    /// checks the d tag of each, as two d tags could share a hash.
    fn versions(
        &self,
        txn: &RoTxn,
        pubkey: &PublicKey,
        kind: u16,
        d: &str,
    ) -> Result<Vec<[u8; ID]>> {
        let (db, prefix) = if Kind::from(kind).is_addressable() {
            (&self.addr, addr_prefix(pubkey, kind, d).to_vec())
        } else {
            (
                &self.author_kinds,
                cat(&[&pubkey.to_bytes(), &kind.to_be_bytes()]),
            )
        };
        let mut ids = Vec::new();
        for item in db.prefix_iter(txn, &prefix)? {
            ids.push(tail_id(item?.0));
        }
        Ok(ids)
    }

    /// The deletions (kind 5) whose `letter` tag is `value`, as stored.
    fn deletions_tagging(&self, txn: &RoTxn, letter: char, value: &str) -> Result<Vec<Event>> {
        let Ok(letter) = SingleLetterTag::from_char(letter) else {
            return Ok(Vec::new());
        };
        let prefix = tag_key(letter, value);
        let del = Kind::EventDeletion.as_u16().to_be_bytes();
        let mut ids = Vec::new();
        for item in self.tags.prefix_iter(txn, &prefix)? {
            let (key, kind) = item?;
            if kind == del {
                ids.push(tail_id(key));
            }
        }
        let mut out = Vec::new();
        for id in ids {
            if let Some(ev) = self.get_in(txn, &id)? {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// NIP-09: has the author deleted `ev`, by id, or by address at or
    /// after its time?
    fn tombstoned(&self, txn: &RoTxn, ev: &Event) -> Result<bool> {
        let mine = |d: &Event| d.pubkey == ev.pubkey && d.kind == Kind::EventDeletion;
        if self
            .deletions_tagging(txn, 'e', &ev.id.to_hex())?
            .iter()
            .any(mine)
        {
            return Ok(true);
        }
        if !(ev.kind.is_replaceable() || ev.kind.is_addressable()) {
            return Ok(false);
        }
        let base = format!("{}:{}", ev.kind.as_u16(), ev.pubkey.to_hex());
        let mut coords = vec![format!("{base}:{}", d_tag(ev))];
        if ev.kind.is_replaceable() {
            // A replaceable event's address has no d; clients write it with
            // or without the trailing colon.
            coords.push(base);
        }
        for coord in coords {
            if self
                .deletions_tagging(txn, 'a', &coord)?
                .iter()
                .any(|d| mine(d) && d.created_at >= ev.created_at)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// NIP-09: remove the author's own events that `del` names, by id (any
    /// kind but a deletion) or by address (versions up to its time). Returns
    /// how many it removed.
    fn apply_deletion(&self, w: &mut RwTxn, del: &Event) -> Result<usize> {
        let mut doomed: Vec<Event> = Vec::new();
        for tag in del.tags.iter() {
            let Some(value) = tag.content() else { continue };
            match tag.kind() {
                "e" => {
                    if let Some(raw) = unhex32(value)
                        && let Some(target) = self.get_in(w, &raw)?
                        && target.pubkey == del.pubkey
                        && target.kind != Kind::EventDeletion
                    {
                        doomed.push(target);
                    }
                }
                "a" => {
                    let mut parts = value.splitn(3, ':');
                    let (Some(k), Some(p), d) = (parts.next(), parts.next(), parts.next()) else {
                        continue;
                    };
                    let (Ok(k), Ok(p)) = (k.parse::<u16>(), PublicKey::from_hex(p)) else {
                        continue;
                    };
                    let kind = Kind::from(k);
                    if p != del.pubkey || !(kind.is_replaceable() || kind.is_addressable()) {
                        continue;
                    }
                    let d = d.unwrap_or("");
                    for id in self.versions(w, &p, k, d)? {
                        if let Some(old) = self.get_in(w, &id)?
                            && old.created_at <= del.created_at
                            && (kind.is_replaceable() || d_tag(&old) == d)
                        {
                            doomed.push(old);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut n = 0;
        let mut gone = HashSet::new();
        for ev in doomed {
            if gone.insert(ev.id) {
                self.remove_in(w, &ev)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Delete events by id in one transaction. Missing ids are skipped.
    /// Returns how many were removed.
    fn delete(&self, ids: &[EventId]) -> Result<usize> {
        let mut w = self.env.write_txn()?;
        let mut n = 0;
        for id in ids {
            if let Some(ev) = self.get_in(&w, id.as_bytes())? {
                self.remove_in(&mut w, &ev)?;
                n += 1;
            } else if self.events.delete(&mut w, id.as_bytes())? {
                // A body that doesn't decode: its index entries can't be
                // worked out, and stay. Reads that need the body pass them
                // over; the mark keeps counts from the index from counting
                // them.
                self.mark_gone(&mut w, id.as_bytes())?;
                n += 1;
            }
        }
        w.commit()?;
        Ok(n)
    }

    /// Mark `id` in the expiry index as an event without a body (see
    /// [`Ix::Expiry`]).
    fn mark_gone(&self, w: &mut RwTxn, id: &[u8]) -> Result<()> {
        self.expiry.put(w, id, &[0u8; 10])?;
        Ok(())
    }

    /// The ids of events whose NIP-40 expiration is before `now`, except
    /// deletion requests, in one walk of the expiry index (which holds only
    /// events that carry an expiration). A deletion stays, expired or not:
    /// it is what keeps the events it deleted from being stored again.
    fn expired_ids(&self, now: u64) -> Result<Vec<EventId>> {
        let r = self.env.read_txn()?;
        let del = Kind::EventDeletion.as_u16();
        let mut out = Vec::new();
        for item in self.expiry.iter(&r)? {
            let (id, val) = item?;
            let (Ok(id), Some(exp), Some(kind)) = (
                <[u8; ID]>::try_from(id),
                val.get(..8).and_then(|b| b.try_into().ok()),
                val.get(8..10).and_then(|b| b.try_into().ok()),
            ) else {
                continue;
            };
            let exp = u64::from_be_bytes(exp);
            if exp != 0 && exp < now && u16::from_be_bytes(kind) != del {
                out.push(EventId::from_byte_array(id));
            }
        }
        Ok(out)
    }

    fn remove_in(&self, w: &mut RwTxn, ev: &Event) -> Result<()> {
        self.events.delete(w, ev.id.as_bytes())?;
        for (ix, key, _) in entries(ev) {
            self.db(ix).delete(w, &key)?;
        }
        Ok(())
    }

    /// One event by id, expired or not.
    fn get(&self, id: &EventId) -> Result<Option<Event>> {
        let r = self.env.read_txn()?;
        self.get_in(&r, id.as_bytes())
    }

    /// Which of `ids` are stored, in one read transaction, without decoding.
    fn retain_stored(&self, ids: &mut Vec<EventId>) -> Result<()> {
        let r = self.env.read_txn()?;
        let mut err = None;
        ids.retain(|id| match self.events.get(&r, id.as_bytes()) {
            Ok(v) => v.is_some(),
            Err(e) => {
                err.get_or_insert(e);
                true
            }
        });
        match err {
            Some(e) => Err(e.into()),
            None => Ok(()),
        }
    }

    /// The event stored under `id`. A body that doesn't decode is treated as
    /// missing (and reported): one bad record mustn't fail every query whose
    /// scan reaches it, or stop retention for good.
    fn get_in(&self, txn: &RoTxn, id: &[u8]) -> Result<Option<Event>> {
        Ok(self.get_raw_in(txn, id)?.map(|(ev, _)| ev))
    }

    /// [`Self::get_in`], with the stored JSON as well.
    fn get_raw_in<'t>(&self, txn: &'t RoTxn, id: &[u8]) -> Result<Option<(Event, &'t [u8])>> {
        match self.events.get(txn, id)? {
            None => Ok(None),
            Some(raw) => match Event::from_json(raw) {
                Ok(ev) => Ok(Some((ev, raw))),
                Err(_) => {
                    corrupt(id);
                    Ok(None)
                }
            },
        }
    }

    /// Up to `limit` events matching `filter` that `keep` accepts, newest
    /// first. `filter.limit` is ignored: the caller decides the limit.
    fn query(
        &self,
        filter: &Filter,
        limit: usize,
        mut keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        let r = self.env.read_txn()?;
        self.scan(&r, filter, &[], Limits::NONE, None, |found, rd| {
            if let Some((ev, _)) = found.body
                && keep(&ev, rd)
            {
                out.push(ev);
            }
            out.len() < limit
        })?;
        Ok(out)
    }

    /// [`Self::query`], giving each event's JSON as it is stored, so it can
    /// be sent on without serializing it again.
    fn query_json(
        &self,
        r: &RoTxn,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        budget: usize,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<String>, bool)> {
        self.query_json_in(r, filter, parts, limit, Limits::bodies(budget), keep)
    }

    fn query_json_in(
        &self,
        r: &RoTxn,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        limits: Limits,
        mut keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<String>, bool)> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok((out, false));
        }
        let cut = self.scan(r, filter, parts, limits, None, |found, rd| {
            if let Some((ev, raw)) = found.body
                && keep(&ev, rd)
                && let Ok(json) = std::str::from_utf8(raw)
            {
                out.push(json.to_owned());
            }
            out.len() < limit
        })?;
        Ok((out, cut))
    }

    /// (created_at, id) of up to `limit` events matching `filter` that
    /// `judge` accepts from the index, or `keep` from the body. True with
    /// them if there may be more: past the limit, or out of `limits`.
    fn query_ids(
        &self,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        limits: Limits,
        judge: &mut Judge,
        mut keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<IdAt>, bool)> {
        let r = self.env.read_txn()?;
        let mut out: Vec<IdAt> = Vec::new();
        let mut full = false;
        let cut = self.scan(&r, filter, parts, limits, Some(judge), |found, rd| {
            if found.body.is_none_or(|(ev, _)| keep(&ev, rd)) {
                if out.len() == limit {
                    full = true;
                    return false;
                }
                out.push((found.at, found.id));
            }
            true
        })?;
        Ok((out, cut || full))
    }

    /// How many events match `filter` that `judge` accepts from the index,
    /// or `keep` from the body. True with the count if it ran out of
    /// `limits`, so it is a lower bound.
    fn count(
        &self,
        filter: &Filter,
        parts: &[Part],
        limits: Limits,
        judge: &mut Judge,
        mut keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(usize, bool)> {
        let r = self.env.read_txn()?;
        let mut n = 0;
        let cut = self.scan(&r, filter, parts, limits, Some(judge), |found, rd| {
            if found.body.is_none_or(|(ev, _)| keep(&ev, rd)) {
                n += 1;
            }
            true
        })?;
        Ok((n, cut))
    }

    /// Whether the event stored under `id` has expired (NIP-40), from the
    /// expiry index. `any` is false when the index is empty.
    fn expired_by_index(&self, r: &RoTxn, id: &[u8], any: bool, now: u64) -> Result<bool> {
        if !any {
            return Ok(false);
        }
        Ok(self
            .expiry
            .get(r, id)?
            .and_then(|v| v.get(..8)?.try_into().ok())
            .is_some_and(|b: [u8; 8]| u64::from_be_bytes(b) < now))
    }

    /// Hands `visit` each matching, unexpired event, newest first, until it
    /// returns false or the walk runs out of `limits`: true if it did, so
    /// there may be more. With `parts`, only their indexes are walked (see
    /// [`Part`]).
    ///
    /// Without `judge`, every match comes with its body. With it, a match
    /// the index alone can settle skips the body: when the index entry
    /// shows all the filter asks about (its kinds, authors and time, and a
    /// tag the entry was found under), the expiry index says it hasn't
    /// expired, and `judge` decides from the entry. It comes without a
    /// body if `judge` accepts it, and is passed over if `judge` refuses
    /// it; when `judge` can't say (None), the body is read as usual.
    fn scan<'t>(
        &'t self,
        r: &'t RoTxn<'t>,
        f: &Filter,
        parts: &[Part],
        limits: Limits,
        judge: Option<&mut Judge>,
        mut visit: impl FnMut(Found<'t>, &Reader<'t>) -> bool,
    ) -> Result<bool> {
        let reader = Reader {
            inner: self,
            txn: r,
        };
        let now = Timestamp::now().as_secs();
        let matches = |ev: &Event| matches(f, ev) && !expired(ev, now);
        let mut bodies = limits.bodies;

        if let Some(ids) = nonempty(&f.ids) {
            let mut evs = Vec::new();
            for id in ids {
                if bodies == 0 {
                    return Ok(true);
                }
                bodies -= 1;
                if let Some((ev, raw)) = self.get_raw_in(r, id.as_bytes())?
                    && matches(&ev)
                {
                    evs.push((ev, raw));
                }
            }
            evs.sort_by(|(a, _), (b, _)| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
            for (ev, raw) in evs {
                let found = Found {
                    at: ev.created_at.as_secs(),
                    id: ev.id.to_bytes(),
                    body: Some((ev, raw)),
                };
                if !visit(found, &reader) {
                    break;
                }
            }
            return Ok(false);
        }

        let since = f.since.map_or(0, |t| t.as_secs());
        let until = f.until.map_or(u64::MAX, |t| t.as_secs());
        if since > until {
            return Ok(false);
        }
        let whole = [Part::new(f.clone())];
        let parts = if parts.is_empty() { &whole[..] } else { parts };
        // A search needs the content: nothing is settled by the index.
        let mut judge = judge.filter(|_| f.search.is_none());
        let any_expiring = judge.is_some() && !self.expiry.is_empty(r)?;
        // The filter's one tag condition, which an entry of the tag index
        // can show it meets.
        let tag_rule = match f.generic_tags.len() {
            0 => None,
            1 => f.generic_tags.iter().next(),
            _ => None,
        };

        // What each part's cursors can check from the index alone.
        struct Sieve<'p> {
            authors: Option<HashSet<[u8; 32]>>,
            kinds: Option<HashSet<u16>>,
            ids: Option<&'p HashSet<EventId>>,
        }
        let sieves: Vec<Sieve> = parts
            .iter()
            .map(|p| Sieve {
                // A filter with authors plans by author, so the part's own
                // `authors` only matters when its filter has none.
                authors: nonempty(&p.filter.authors)
                    .map(|a| a.iter().map(|p| p.to_bytes()).collect())
                    .or_else(|| {
                        p.authors
                            .as_ref()
                            .map(|a| a.iter().map(|p| p.to_bytes()).collect())
                    }),
                kinds: nonempty(&p.filter.kinds).map(|k| k.iter().map(|k| k.as_u16()).collect()),
                ids: p.ids.as_deref(),
            })
            .collect();

        struct Walker<'c> {
            ix: Ix,
            part: usize,
            /// Every entry under this cursor's prefix has a tag meeting the
            /// filter's tag condition: a raw value (a hashed one could be a
            /// collision) of the filter's one tag letter, among its values.
            tags_met: bool,
            range: heed::RoRange<'c, Bytes, Bytes>,
        }
        let mut cursors = Vec::new();
        for (n, part) in parts.iter().enumerate() {
            for (ix, prefix) in plan(&part.filter) {
                let tags_met = matches!(ix, Ix::Tags)
                    && prefix[1] == 0
                    && tag_rule.is_some_and(|(letter, values)| {
                        prefix[0] == letter.as_byte() && values.contains(&hex(&prefix[2..]))
                    });
                let mut lo = prefix.clone();
                lo.extend_from_slice(&inv(until));
                let mut hi = prefix;
                hi.extend_from_slice(&inv(since));
                hi.extend_from_slice(&[0xff; ID]);
                let range = self
                    .db(ix)
                    .range(r, &(Bound::Included(&lo[..]), Bound::Included(&hi[..])))?;
                cursors.push(Walker {
                    ix,
                    part: n,
                    tags_met,
                    range,
                });
            }
        }

        // Index entries the cursors have passed, kept or not.
        let touched = std::cell::Cell::new(0usize);
        // Advance one cursor to its next entry that the index alone can't
        // rule out.
        let advance = |w: &mut Walker| -> Result<Option<Seen>> {
            let sieve = &sieves[w.part];
            for item in &mut w.range {
                touched.set(touched.get() + 1);
                // Over the cap: stop here, whatever the sieve would say, so
                // a cursor whose entries it all rejects can't walk on. The
                // caller sees the count and stops.
                if touched.get() > limits.entries {
                    return Ok(None);
                }
                let (key, val) = item?;
                let (kind, author) = index_facts(w.ix, key, val);
                let ok = match w.ix {
                    Ix::Kinds => sieve
                        .authors
                        .as_ref()
                        .is_none_or(|a| author.is_some_and(|pk| a.contains(&pk))),
                    Ix::Authors | Ix::Tags => sieve
                        .kinds
                        .as_ref()
                        .is_none_or(|k| kind.is_some_and(|k2| k.contains(&k2))),
                    _ => true,
                };
                let id = tail_id(key);
                if ok
                    && sieve
                        .ids
                        .is_none_or(|ids| ids.contains(&EventId::from_byte_array(id)))
                {
                    return Ok(Some(Seen {
                        ts: tail_ts(key),
                        id,
                        kind,
                        author,
                        tags_met: w.tags_met,
                    }));
                }
            }
            Ok(None)
        };

        let mut heads: Vec<Option<Seen>> = Vec::with_capacity(cursors.len());
        let mut heap = BinaryHeap::new();
        for (i, w) in cursors.iter_mut().enumerate() {
            let head = advance(w)?;
            if let Some(s) = &head {
                heap.push(Reverse((s.ts, s.id, i)));
            }
            heads.push(head);
        }
        if touched.get() > limits.entries {
            return Ok(true);
        }
        while let Some(Reverse((ts, id, i))) = heap.pop() {
            // Every cursor holding this event comes up now, one after
            // another (the heap orders by time, then id): take them all,
            // and what each index shows of it.
            let mut seen = heads[i].take().expect("a cursor in the heap has a head");
            let mut next = vec![i];
            while let Some(Reverse((t2, id2, j))) = heap.peek().copied()
                && (t2, id2) == (ts, id)
            {
                heap.pop();
                let other = heads[j].take().expect("a cursor in the heap has a head");
                seen.kind = seen.kind.or(other.kind);
                seen.author = seen.author.or(other.author);
                seen.tags_met |= other.tags_met;
                next.push(j);
            }
            for j in next {
                if let Some(s) = advance(&mut cursors[j])? {
                    heap.push(Reverse((s.ts, s.id, j)));
                    heads[j] = Some(s);
                }
            }
            if touched.get() > limits.entries {
                return Ok(true);
            }
            let at = u64::MAX - u64::from_be_bytes(ts);
            if let Some(judge) = judge.as_deref_mut() {
                let verdict = match seen.settles(f, at) {
                    Some(true) if self.expired_by_index(r, &id, any_expiring, now)? => Some(false),
                    Some(true) => judge(&Entry {
                        id: EventId::from_byte_array(id),
                        created_at: Timestamp::from(at),
                        kind: seen.kind,
                        author: seen.author.map(PublicKey::from_byte_array),
                    }),
                    other => other,
                };
                match verdict {
                    Some(true) => {
                        if !visit(Found { at, id, body: None }, &reader) {
                            break;
                        }
                        continue;
                    }
                    Some(false) => continue,
                    None => {}
                }
            }
            if bodies == 0 {
                return Ok(true);
            }
            bodies -= 1;
            let Some((ev, raw)) = self.get_raw_in(r, &id)? else {
                continue;
            };
            if matches(&ev)
                && !visit(
                    Found {
                        at,
                        id,
                        body: Some((ev, raw)),
                    },
                    &reader,
                )
            {
                break;
            }
        }
        Ok(false)
    }

    /// Up to `limit` events of `kind`, newest first, from the kind index
    /// alone: those created at or before `until`, or, given the last stub of
    /// the previous page, those after it. For retention paging.
    fn kind_page(&self, kind: Kind, from: Cursor, limit: usize) -> Result<Vec<Stub>> {
        let r = self.env.read_txn()?;
        let k = kind.as_u16().to_be_bytes();
        let mut lo = k.to_vec();
        let lo_bound = match from {
            Cursor::Until(until) => {
                lo.extend_from_slice(&inv(until.as_secs()));
                Bound::Included(&lo[..])
            }
            Cursor::After(last) => {
                lo.extend_from_slice(&inv(last.created_at.as_secs()));
                lo.extend_from_slice(last.id.as_bytes());
                Bound::Excluded(&lo[..])
            }
        };
        let mut hi = k.to_vec();
        hi.extend_from_slice(&[0xff; TS + ID]);
        let mut out = Vec::new();
        for item in self
            .kinds
            .range(&r, &(lo_bound, Bound::Included(&hi[..])))?
            .take(limit)
        {
            let (key, val) = item?;
            let (Ok(id), Ok(pubkey)) = (
                EventId::from_slice(&tail_id(key)),
                PublicKey::from_slice(val),
            ) else {
                corrupt(&tail_id(key));
                continue;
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
    /// reuse but never return to the OS. The tables' pages only: the meta
    /// table and LMDB's own catalogue are a page or two.
    fn used_bytes(&self) -> Result<u64> {
        let r = self.env.read_txn()?;
        let mut used = 0u64;
        for db in [
            &self.events,
            &self.created,
            &self.kinds,
            &self.authors,
            &self.author_kinds,
            &self.tags,
            &self.expiry,
            &self.addr,
        ] {
            let st = db.stat(&r)?;
            let pages = st.branch_pages + st.leaf_pages + st.overflow_pages;
            used += pages as u64 * u64::from(st.page_size);
        }
        Ok(used)
    }

    /// Size of the data file on disk.
    fn file_bytes(&self) -> Result<u64> {
        Ok(self.env.real_disk_size()?)
    }

    /// How many events the store holds.
    fn event_count(&self) -> Result<u64> {
        let r = self.env.read_txn()?;
        Ok(self.events.len(&r)?)
    }

    /// Write a compacted copy of the live store into `dir` (created; must not
    /// hold a store already). Readers and writers carry on meanwhile; the copy
    /// is a consistent snapshot.
    fn copy_compact_to(&self, dir: &Path) -> Result<()> {
        create_store_dir(dir)?;
        let file = self
            .env
            .copy_to_path(dir.join("data.mdb"), CompactionOption::Enabled)?;
        file.sync_all()?;
        Ok(())
    }
}

/// The event store. Every operation goes to the open LMDB environment under
/// a read lock; [`Store::compact`] swaps in a compacted copy under the write
/// lock, so callers never see the change.
pub struct Store {
    /// Where the store lives; [`Store::relocate`] moves it.
    dir: Mutex<PathBuf>,
    /// The LMDB map size; [`Store::resize`] changes it.
    map_size: std::sync::atomic::AtomicUsize,
    /// Held by compaction, resizing and relocating, one at a time.
    maintenance: Mutex<()>,
    /// None only inside a compaction swap, under the write lock.
    inner: RwLock<Option<Inner>>,
    /// Writers hold this, and record what they changed in `journal` while
    /// it holds a compaction's log. Always taken before `inner`.
    writes: Mutex<()>,
    /// Saves waiting for the next commit (see [`Store::save`]).
    queue: Mutex<Queue>,
    /// While compacting: the writes made since the copy began, replayed onto
    /// the copy before the swap (see [`Store::compact`]).
    journal: Mutex<Journal>,
    /// Commit times, batch sizes and save results, for metrics.
    stats: WriteStats,
}

/// Writes made during a compaction's copy.
#[derive(Default)]
struct Journal {
    /// Some while a compaction is copying.
    ops: Option<Vec<Op>>,
    /// More writes came in than the journal holds: this compaction is off.
    overflow: bool,
}

enum Op {
    Save(Event),
    Delete(Vec<EventId>),
}

/// The most writes a compaction replays; past it, it gives up and tries
/// again later.
const JOURNAL_MAX: usize = 200_000;

#[derive(Default)]
struct Queue {
    pending: Vec<Pending>,
    /// A save is committing; it hands the lead on when it's done.
    leading: bool,
}

/// A save waiting its turn: the event, and where its answer goes.
struct Pending {
    ev: Event,
    waiter: Waiter,
}

/// Who wants a save's answer: a thread waiting for it ([`Store::save`]), or
/// a callback that takes it without holding a thread ([`Store::save_then`]).
enum Waiter {
    Parked(Arc<Slot>),
    Then(Box<dyn FnOnce(Result<Saved>) + Send>),
}

/// What a waiting save is told: its result, or to commit the next batch.
enum Turn {
    Done(Result<Saved>),
    Lead,
}

#[derive(Default)]
struct Slot {
    turn: Mutex<Option<Turn>>,
    ready: Condvar,
}

impl Slot {
    fn set(&self, t: Turn) {
        *self.turn.lock().unwrap_or_else(PoisonError::into_inner) = Some(t);
        self.ready.notify_one();
    }

    fn wait(&self) -> Turn {
        let mut g = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(t) = g.take() {
                return t;
            }
            g = self.ready.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Store {
    /// Open (creating if needed) the store in `dir`. `map_size` is the most the
    /// file may grow to; LMDB only uses what it needs. Finishes or undoes a
    /// compaction swap that a crash interrupted.
    pub fn open(dir: &Path, map_size: usize) -> Result<Store> {
        recover_swap(dir)?;
        Ok(Store {
            dir: Mutex::new(dir.to_path_buf()),
            map_size: std::sync::atomic::AtomicUsize::new(map_size),
            maintenance: Mutex::new(()),
            inner: RwLock::new(Some(Inner::open(dir, map_size)?)),
            writes: Mutex::new(()),
            queue: Mutex::new(Queue::default()),
            journal: Mutex::new(Journal::default()),
            stats: WriteStats::default(),
        })
    }

    /// Record writes for a compaction in progress. Called with `writes` held.
    fn note(&self, ops: impl FnOnce() -> Vec<Op>) {
        let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(log) = j.ops.as_mut() else {
            return;
        };
        let ops = ops();
        if log.len() + ops.len() > JOURNAL_MAX {
            j.ops = None;
            j.overflow = true;
        } else {
            log.extend(ops);
        }
    }

    /// Record the events of a batch that were stored.
    fn note_saved<'a>(&self, saved: impl Iterator<Item = (&'a Event, bool)>) {
        self.note(|| {
            saved
                .filter(|(_, stored)| *stored)
                .map(|(ev, _)| Op::Save(ev.clone()))
                .collect()
        });
    }

    fn with<T>(&self, f: impl FnOnce(&Inner) -> Result<T>) -> Result<T> {
        let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        f(g.as_ref().ok_or(Error::Closed)?)
    }

    fn writing<T>(&self, f: impl FnOnce(&Inner) -> Result<T>) -> Result<T> {
        let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        self.with(f)
    }

    /// Close the environment and wait until heed has released it.
    pub fn close(self) {
        let inner = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(inner) = inner {
            inner.close();
        }
    }

    /// What the writers have done since the store opened.
    pub fn write_stats(&self) -> &WriteStats {
        &self.stats
    }

    /// Save one event, replacing older versions of a replaceable or
    /// addressable one, and applying NIP-09: a deletion removes what it names
    /// in the same transaction, and an event its author deleted is refused.
    /// Callers decide what else may be stored (ephemeral kinds, scoping).
    ///
    /// Saves from many threads share commits (group commit). Each queues its
    /// event; one at a time leads, saving everything queued in one
    /// transaction (one disk sync) and handing out the results, until the
    /// queue is empty. A lone save commits at once. If the shared transaction
    /// fails, each event is saved again on its own, so one bad event (or a
    /// full map) only fails its own caller.
    pub fn save(&self, ev: &Event) -> Result<Saved> {
        let slot = Arc::new(Slot::default());
        if !self.enqueue(ev, Waiter::Parked(slot.clone())) {
            match slot.wait() {
                Turn::Done(r) => return r,
                Turn::Lead => {}
            }
        }
        self.lead(Some(&slot))
            .expect("this save was in the batch it committed")
    }

    /// [`Self::save`] without waiting: `done` gets the answer once the event's
    /// commit is on disk, on the thread that committed it, so it should only
    /// hand the answer on. True if nobody is committing: the caller must then
    /// call [`Self::commit_queued`], on a thread that may block.
    ///
    /// A waiting save costs a thread in [`Self::save`]; here it costs nothing,
    /// so a relay with hundreds of saves in flight doesn't run hundreds of
    /// threads.
    pub fn save_then(&self, ev: &Event, done: impl FnOnce(Result<Saved>) + Send + 'static) -> bool {
        self.enqueue(ev, Waiter::Then(Box::new(done)))
    }

    /// Commit what is queued, until the queue is empty. Only after
    /// [`Self::save_then`] returned true.
    pub fn commit_queued(&self) {
        self.lead(None);
    }

    /// Queue a save. True if the caller is to lead.
    fn enqueue(&self, ev: &Event, waiter: Waiter) -> bool {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.pending.push(Pending {
            ev: ev.clone(),
            waiter,
        });
        !std::mem::replace(&mut q.leading, true)
    }

    /// Commit batches while saves are queued. A thread that leads for its own
    /// [`Self::save`] (`own`) returns once it has its answer and another
    /// parked save can take the lead; otherwise it carries on, as nobody else
    /// would commit what callbacks queued.
    fn lead(&self, own: Option<&Arc<Slot>>) -> Option<Result<Saved>> {
        let mut mine = None;
        loop {
            let batch = std::mem::take(
                &mut self
                    .queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pending,
            );
            let results: Vec<Result<Saved>> = {
                let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
                let evs: Vec<&Event> = batch.iter().map(|p| &p.ev).collect();
                let began = std::time::Instant::now();
                let results: Vec<Result<Saved>> = match self.with(|i| i.save_many(&evs)) {
                    Ok(saved) => saved.into_iter().map(Ok).collect(),
                    Err(_) => evs.iter().map(|ev| self.with(|i| i.save(ev))).collect(),
                };
                self.stats.commit.observe(began.elapsed());
                self.stats.batch.add(evs.len() as f64);
                results.iter().for_each(|r| self.stats.saved(r));
                self.note_saved(
                    evs.iter()
                        .zip(&results)
                        .map(|(ev, r)| (*ev, matches!(r, Ok(Saved::Stored { .. })))),
                );
                results
            };
            for (p, r) in batch.into_iter().zip(results) {
                match p.waiter {
                    Waiter::Parked(slot) if own.is_some_and(|o| Arc::ptr_eq(o, &slot)) => {
                        mine = Some(r)
                    }
                    Waiter::Parked(slot) => slot.set(Turn::Done(r)),
                    // A panicking callback must not take the leader with
                    // it: the queue would stay led by nobody.
                    Waiter::Then(done) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| done(r)));
                    }
                }
            }
            let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if q.pending.is_empty() {
                q.leading = false;
                return mine;
            }
            // A caller leading for its own save goes back to it as soon as
            // a parked save can lead in its place.
            if mine.is_some() {
                let parked = q.pending.iter().find_map(|p| match &p.waiter {
                    Waiter::Parked(slot) => Some(slot.clone()),
                    Waiter::Then(_) => None,
                });
                if let Some(next) = parked {
                    next.set(Turn::Lead);
                    return mine;
                }
            }
        }
    }

    /// Save many events in one transaction (one disk sync).
    pub fn save_many(&self, evs: &[Event]) -> Result<Vec<Saved>> {
        self.writing(|i| {
            let saved = i.save_many(&evs.iter().collect::<Vec<_>>())?;
            self.note_saved(
                evs.iter()
                    .zip(&saved)
                    .map(|(ev, s)| (ev, matches!(s, Saved::Stored { .. }))),
            );
            Ok(saved)
        })
    }

    /// The ids of stored events whose NIP-40 expiration is before `now`,
    /// except deletion requests (kind 5), which keep what they deleted from
    /// coming back. Reads only the expiry index, which holds just the
    /// events that carry an expiration.
    pub fn expired_ids(&self, now: u64) -> Result<Vec<EventId>> {
        self.with(|i| i.expired_ids(now))
    }

    /// Delete events by id in one transaction. Missing ids are skipped.
    /// Returns how many were removed.
    pub fn delete(&self, ids: &[EventId]) -> Result<usize> {
        self.writing(|i| {
            let n = i.delete(ids)?;
            if n > 0 {
                self.note(|| vec![Op::Delete(ids.to_vec())]);
            }
            Ok(n)
        })
    }

    /// One event by id, expired or not.
    pub fn get(&self, id: &EventId) -> Result<Option<Event>> {
        self.with(|i| i.get(id))
    }

    /// Keep only the ids that are stored.
    pub fn retain_stored(&self, ids: &mut Vec<EventId>) -> Result<()> {
        self.with(|i| i.retain_stored(ids))
    }

    /// Up to `limit` events matching `filter` that `keep` accepts, newest
    /// first. `filter.limit` is ignored: the caller decides the limit. `keep`
    /// gets a [`Reader`] for lookups on the same snapshot.
    pub fn query(
        &self,
        filter: &Filter,
        limit: usize,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<Vec<Event>> {
        self.with(|i| i.query(filter, limit, keep))
    }

    /// [`Self::query`], giving each event's JSON as it is stored, and
    /// reading at most `budget` event bodies. True with the events if the
    /// budget ran out before the limit was reached, so there may be more.
    pub fn query_json(
        &self,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        budget: usize,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<String>, bool)> {
        self.with(|i| {
            let r = i.env.read_txn()?;
            i.query_json(&r, filter, parts, limit, budget, keep)
        })
    }

    /// [`Self::query_json`] within `limits`: index entries passed as well
    /// as bodies read. True with the events if either ran out first.
    pub fn query_json_within(
        &self,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        limits: Limits,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<String>, bool)> {
        self.with(|i| {
            let r = i.env.read_txn()?;
            i.query_json_in(&r, filter, parts, limit, limits, keep)
        })
    }

    /// Run `f` on one snapshot of the store: its reads all see the same
    /// events, and share one read transaction.
    pub fn reading<T>(&self, f: impl FnOnce(&Reader) -> Result<T>) -> Result<T> {
        self.with(|i| {
            let r = i.env.read_txn()?;
            f(&Reader { inner: i, txn: &r })
        })
    }

    /// (created_at, id) of up to `limit` events matching `filter` that
    /// `judge` accepts from their index entries or, where it can't say,
    /// `keep` accepts from their bodies (see [`Self::count_within`]). True
    /// with them if there may be more: past `limit`, or out of `limits`.
    pub fn query_ids(
        &self,
        filter: &Filter,
        parts: &[Part],
        limit: usize,
        limits: Limits,
        mut judge: impl FnMut(&Entry) -> Option<bool>,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(Vec<IdAt>, bool)> {
        self.with(|i| i.query_ids(filter, parts, limit, limits, &mut judge, keep))
    }

    /// How many unexpired events match `filter`, from the indexes alone
    /// where they show enough (reading a body only for a tag condition they
    /// can't settle, or a search).
    pub fn count(&self, filter: &Filter) -> Result<usize> {
        self.with(|i| i.count(filter, &[], Limits::NONE, &mut |_| Some(true), |_, _| true))
            .map(|(n, _)| n)
    }

    /// How many events match `filter` that `judge` accepts from their
    /// index entries or, where it can't say, `keep` accepts from their
    /// bodies. True with the count if it ran out of `limits`, so it is a
    /// lower bound.
    ///
    /// An entry goes to `judge` only when the indexes show the filter
    /// matches it (they hold the kind and author the filter names, and the
    /// tag when it has one) and the expiry index shows it hasn't expired.
    /// `judge` answers None when it needs the body. An event whose body no
    /// longer decodes can be counted from its index entries, where a read
    /// would pass it over.
    pub fn count_within(
        &self,
        filter: &Filter,
        parts: &[Part],
        limits: Limits,
        mut judge: impl FnMut(&Entry) -> Option<bool>,
        keep: impl FnMut(&Event, &Reader) -> bool,
    ) -> Result<(usize, bool)> {
        self.with(|i| i.count(filter, parts, limits, &mut judge, keep))
    }

    /// Up to `limit` events of `kind`, newest first, from the kind index
    /// alone (no event bodies). For retention paging.
    pub fn kind_page(&self, kind: Kind, from: Cursor, limit: usize) -> Result<Vec<Stub>> {
        self.with(|i| i.kind_page(kind, from, limit))
    }

    /// Bytes of pages in use; the rest of the file is free pages LMDB will
    /// reuse but never return to the OS.
    pub fn used_bytes(&self) -> Result<u64> {
        self.with(|i| i.used_bytes())
    }

    /// The most the store may grow to: the LMDB map size it was opened with.
    pub fn map_bytes(&self) -> u64 {
        self.map() as u64
    }

    fn map(&self) -> usize {
        self.map_size.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Where the store lives now.
    pub fn dir(&self) -> PathBuf {
        self.dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Size of the data file on disk.
    pub fn file_bytes(&self) -> Result<u64> {
        self.with(|i| i.file_bytes())
    }

    /// Write a compacted copy of the live store into `dir` (created; must not
    /// hold a store already). Readers and writers carry on meanwhile; the copy
    /// is a consistent snapshot.
    pub fn copy_compact_to(&self, dir: &Path) -> Result<()> {
        self.with(|i| i.copy_compact_to(dir))
    }

    /// Compact in place if the file is at least `floor_bytes` and at least
    /// `min_free` of it is free pages. Writes wait during the copy; reads
    /// carry on, and only pause for the swap itself (close, two renames,
    /// reopen). Returns the file size before and after, if it compacted.
    ///
    /// If anything fails, the original store is put back. A crash midway is
    /// sorted out by the next [`Store::open`].
    pub fn compact(&self, floor_bytes: u64, min_free: f64) -> Result<Option<(u64, u64)>> {
        let _m = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (dir, map) = (self.dir(), self.map());
        let (tmp, old) = (sibling(&dir, "compact"), sibling(&dir, "old"));
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_dir_all(&old);

        // Start the journal, then copy with writes going on: everything
        // written from here is replayed onto the copy. A write that lands
        // before the copy's snapshot is in both; replaying it again changes
        // nothing.
        let worth = self.with(|i| {
            let file = i.file_bytes()?;
            let used = i.used_bytes()?;
            if file < floor_bytes
                || file == 0
                || ((file - used.min(file)) as f64 / file as f64) < min_free
            {
                return Ok(None);
            }
            // The copy (about the used size) sits beside the original until
            // the swap: on a nearly full disk it would fail partway, or fill
            // the disk for everything else. Wait for room, with a fifth to
            // spare; if the free space can't be read, go ahead.
            if let Some(avail) = available_bytes(&dir)
                && avail < used + used / 5
            {
                tracing::warn!("store: compaction deferred: not enough free disk for the copy");
                return Ok(None);
            }
            Ok(Some(file))
        })?;
        let Some(before) = worth else {
            return Ok(None);
        };
        {
            let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner) = Journal {
                ops: Some(Vec::new()),
                overflow: false,
            };
        }
        let stop_journal = || {
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner) = Journal::default();
        };
        if let Err(e) = self.with(|i| i.copy_compact_to(&tmp)) {
            stop_journal();
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }

        // Writes wait from here: replay the journal onto the copy, then swap.
        let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let journal =
            std::mem::take(&mut *self.journal.lock().unwrap_or_else(PoisonError::into_inner));
        let Some(ops) = journal.ops.filter(|_| !journal.overflow) else {
            let _ = std::fs::remove_dir_all(&tmp);
            tracing::info!(
                "store: compaction skipped: more than {JOURNAL_MAX} writes came in during the copy"
            );
            return Ok(None);
        };
        let replayed = Inner::open(&tmp, map).and_then(|copy| {
            let r = replay(&copy, &ops);
            copy.close();
            r
        });
        if let Err(e) = replayed {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }

        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut had = 0;
        if let Some(live) = g.take() {
            had = live.event_count()?;
            live.close();
        }
        let swapped = std::fs::rename(&dir, &old).and_then(|()| {
            std::fs::rename(&tmp, &dir).inspect_err(|_| {
                let _ = std::fs::rename(&old, &dir);
            })
        });
        if let Err(e) = swapped {
            let _ = std::fs::remove_dir_all(&tmp);
            // Reopen the original only if it's back in place: opening a
            // missing directory would create an empty store and serve it.
            // Otherwise stay closed; the next start puts `.old` back.
            if dir.join("data.mdb").exists() {
                *g = Some(Inner::open(&dir, map)?);
            } else {
                tracing::warn!(
                    "store: compaction swap failed and the original couldn't be put back; it is at {}, and the next start restores it",
                    old.display()
                );
            }
            return Err(e.into());
        }
        let opened = Inner::open(&dir, map).and_then(|copy| {
            if holds_events(&copy, had) {
                Ok(copy)
            } else {
                copy.close();
                Err(Error::Corrupt(format!(
                    "the compacted copy is empty, but the store held {had} events"
                )))
            }
        });
        match opened {
            Ok(inner) => *g = Some(inner),
            Err(e) => {
                // The copy won't open, or lost the events: put the
                // original back.
                let _ = std::fs::rename(&dir, &tmp);
                std::fs::rename(&old, &dir)?;
                let _ = std::fs::remove_dir_all(&tmp);
                *g = Some(Inner::open(&dir, map)?);
                return Err(e);
            }
        }
        let _ = std::fs::remove_dir_all(&old);
        let after = g.as_ref().ok_or(Error::Closed)?.file_bytes()?;
        Ok(Some((before, after)))
    }
}

impl Store {
    /// Change the map size while serving: reads and writes wait while the
    /// environment closes and reopens with it. A size below what the file
    /// already takes is refused.
    pub fn resize(&self, map_size: usize) -> Result<()> {
        let _m = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map_size == self.map() {
            return Ok(());
        }
        let file = self.file_bytes()?;
        if (map_size as u64) < file {
            return Err(Error::Io(std::io::Error::other(format!(
                "the store already takes {file} bytes, more than the {map_size} asked for"
            ))));
        }
        let dir = self.dir();
        let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(live) = g.take() {
            live.close();
        }
        match Inner::open(&dir, map_size) {
            Ok(inner) => {
                *g = Some(inner);
                self.map_size
                    .store(map_size, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                *g = Some(Inner::open(&dir, self.map())?);
                Err(e)
            }
        }
    }

    /// Move the store to `to` while serving, as a compacted copy: reads and
    /// writes carry on during the copy, writes made meanwhile are replayed
    /// onto it, and the switch itself is a close and an open. The old
    /// directory is left as it was, for the caller to remove. `to` must not
    /// hold a store already.
    pub fn relocate(&self, to: &Path) -> Result<()> {
        let _m = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (from, map) = (self.dir(), self.map());
        if to == from {
            return Ok(());
        }
        if to.join("data.mdb").exists() {
            return Err(Error::Io(std::io::Error::other(format!(
                "{} already holds a store",
                to.display()
            ))));
        }
        let used = self.with(|i| i.used_bytes())?;
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(avail) = available_bytes(to.parent().unwrap_or(to))
            && avail < used + used / 5
        {
            return Err(Error::Io(std::io::Error::other(format!(
                "not enough free disk at {} for the store",
                to.display()
            ))));
        }
        {
            let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner) = Journal {
                ops: Some(Vec::new()),
                overflow: false,
            };
        }
        let give_up = |e: Error| {
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner) = Journal::default();
            let _ = std::fs::remove_file(to.join("data.mdb"));
            let _ = std::fs::remove_file(to.join("lock.mdb"));
            e
        };
        if let Err(e) = self.with(|i| i.copy_compact_to(to)) {
            return Err(give_up(e));
        }
        // Writes wait from here: replay what came in during the copy, then
        // switch.
        let _w = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let journal =
            std::mem::take(&mut *self.journal.lock().unwrap_or_else(PoisonError::into_inner));
        let Some(ops) = journal.ops.filter(|_| !journal.overflow) else {
            return Err(give_up(Error::Io(std::io::Error::other(format!(
                "more than {JOURNAL_MAX} writes came in during the copy; try again when it's quieter"
            )))));
        };
        if let Err(e) = Inner::open(to, map).and_then(|copy| {
            let r = replay(&copy, &ops);
            copy.close();
            r
        }) {
            return Err(give_up(e));
        }
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut had = 0;
        if let Some(live) = g.take() {
            had = live.event_count()?;
            live.close();
        }
        let opened = Inner::open(to, map).and_then(|copy| {
            if holds_events(&copy, had) {
                Ok(copy)
            } else {
                copy.close();
                Err(Error::Corrupt(format!(
                    "the moved copy is empty, but the store held {had} events"
                )))
            }
        });
        match opened {
            Ok(inner) => {
                *g = Some(inner);
                *self.dir.lock().unwrap_or_else(PoisonError::into_inner) = to.to_path_buf();
                Ok(())
            }
            Err(e) => {
                *g = Some(Inner::open(&from, map)?);
                drop(g);
                Err(give_up(e))
            }
        }
    }
}

/// Apply a compaction's journal to the copy, in order.
fn replay(copy: &Inner, ops: &[Op]) -> Result<()> {
    let mut saves: Vec<&Event> = Vec::new();
    for op in ops {
        match op {
            Op::Save(ev) => saves.push(ev),
            Op::Delete(ids) => {
                if !saves.is_empty() {
                    copy.save_many(&std::mem::take(&mut saves))?;
                }
                copy.delete(ids)?;
            }
        }
    }
    if !saves.is_empty() {
        copy.save_many(&saves)?;
    }
    Ok(())
}

/// Report a record that doesn't decode, at most once a minute, with how
/// many were met since the last report.
fn corrupt(id: &[u8]) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEEN: AtomicU64 = AtomicU64::new(0);
    static LAST: AtomicU64 = AtomicU64::new(0);
    let seen = SEEN.fetch_add(1, Ordering::Relaxed) + 1;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        SEEN.fetch_sub(seen, Ordering::Relaxed);
        tracing::warn!(
            "store: skipped {seen} record(s) that don't decode (latest {}); they are left out of results",
            hex(id)
        );
    }
}

/// `<dir>.<suffix>`, beside the store directory.
fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    let mut s = dir.as_os_str().to_os_string();
    s.push(".");
    s.push(suffix);
    PathBuf::from(s)
}

/// After a crash during a compaction swap: if the live directory is gone but
/// the pre-swap original survives, put it back. Then clear leftovers.
fn recover_swap(dir: &Path) -> Result<()> {
    let (tmp, old) = (sibling(dir, "compact"), sibling(dir, "old"));
    let live = dir.join("data.mdb").exists();
    if old.join("data.mdb").exists() {
        if live {
            // Both: the swap got as far as putting the copy in place. Keep
            // the original until the copy is known to open with this
            // schema and hold events, rather than trusting that whatever is
            // at `dir` is the store.
            if !opens_with_events(dir, events_in(&old).unwrap_or(0)) {
                tracing::info!(
                    "store: {} doesn't open, or is empty, after an interrupted compaction; restoring the original",
                    dir.display()
                );
                let _ = std::fs::remove_dir_all(dir);
                std::fs::rename(&old, dir)?;
            }
        } else {
            let _ = std::fs::remove_dir_all(dir);
            std::fs::rename(&old, dir)?;
        }
    }
    let _ = std::fs::remove_dir_all(tmp);
    let _ = std::fs::remove_dir_all(old);
    Ok(())
}

/// Whether the store at `dir` opens with this build's schema, and holds
/// events if the store it replaces held `had`.
fn opens_with_events(dir: &Path, had: u64) -> bool {
    // A small map: opening only reads, and LMDB grows the map to the file.
    match Inner::open(dir, 1 << 20) {
        Ok(i) => {
            let ok = holds_events(&i, had);
            i.close();
            ok
        }
        Err(_) => false,
    }
}

/// How many events the store at `dir` holds, if it opens.
fn events_in(dir: &Path) -> Option<u64> {
    let i = Inner::open(dir, 1 << 20).ok()?;
    let n = i.event_count().ok();
    i.close();
    n
}

/// A copy of a store that held `had` events must hold some itself: an
/// empty one means the copy went wrong, not that everything was pruned.
fn holds_events(copy: &Inner, had: u64) -> bool {
    had == 0 || copy.event_count().is_ok_and(|n| n > 0)
}

/// Fill the indexes schema 2 added, in the transaction that opens the
/// store: it commits with the new schema number, or not at all, so a
/// crash midway leaves a schema 1 store to upgrade again.
fn upgrade_from_1(
    w: &mut RwTxn,
    events: &Database<Bytes, Bytes>,
    expiry: &Database<Bytes, Bytes>,
    addr: &Database<Bytes, Bytes>,
) -> Result<()> {
    let started = std::time::Instant::now();
    tracing::info!(
        "store: upgrading to schema {SCHEMA}: reading {} events once to add two indexes; torii starts when it's done",
        events.len(w)?
    );
    let mut add = Vec::new();
    let mut n = 0u64;
    for item in events.iter(w)? {
        let (id, raw) = item?;
        n += 1;
        let Ok(ev) = Event::from_json(raw) else {
            corrupt(id);
            // Its index entries lead to a body no read can use: marked,
            // counts from the index pass them over too.
            add.push((Ix::Expiry, id.to_vec(), vec![0u8; 10]));
            continue;
        };
        add.extend(
            entries(&ev)
                .into_iter()
                .filter(|(ix, ..)| matches!(ix, Ix::Expiry | Ix::Addr)),
        );
    }
    for (ix, key, val) in &add {
        let db = if matches!(ix, Ix::Expiry) {
            expiry
        } else {
            addr
        };
        db.put(w, key, val)?;
    }
    tracing::info!(
        "store: upgraded to schema {SCHEMA} in {:.1?}: {n} events read, {} index entries added",
        started.elapsed(),
        add.len()
    );
    Ok(())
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
    if let Some(exp) = expiration(ev) {
        out.push((Ix::Expiry, id.to_vec(), cat(&[&exp.to_be_bytes(), &k])));
    }
    if ev.kind.is_addressable() {
        let a = addr_prefix(&ev.pubkey, ev.kind.as_u16(), d_tag(ev));
        out.push((Ix::Addr, cat(&[&a, &ts, id]), Vec::new()));
    }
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

/// pubkey, kind, SHA-256 of the d tag: an addressable event's address.
fn addr_prefix(pubkey: &PublicKey, kind: u16, d: &str) -> [u8; 66] {
    let mut key = [0u8; 66];
    key[..32].copy_from_slice(&pubkey.to_bytes());
    key[32..34].copy_from_slice(&kind.to_be_bytes());
    key[34..].copy_from_slice(&Sha256::digest(d.as_bytes()));
    key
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

/// Whether `ev` matches `f`, as nostr's `Filter::match_event` decides it,
/// without its tag step's copy of every tag value into a fresh map: this runs
/// for every live event against every subscription.
pub fn matches(f: &Filter, ev: &Event) -> bool {
    let mut rest = MatchEventOptions::new();
    rest.tags = false;
    f.match_event(ev, rest)
        && f.generic_tags.iter().all(|(letter, values)| {
            ev.tags.iter().any(|t| {
                t.single_letter_tag() == Some(*letter)
                    && t.content().is_some_and(|c| values.contains(c))
            })
        })
}

/// NIP-40: past its `expiration` tag.
pub fn expired(ev: &Event, now: u64) -> bool {
    expiration(ev).is_some_and(|exp| exp < now)
}

/// The time in an event's first `expiration` tag, if it has one that reads.
fn expiration(ev: &Event) -> Option<u64> {
    tag_value(ev, "expiration").and_then(|v| v.parse::<u64>().ok())
}

/// Bytes free to an unprivileged process on the filesystem holding `dir`.
pub fn available_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a valid NUL-terminated string and `st` is written by
    // statvfs before it is read, only when the call succeeds.
    let st = unsafe {
        if libc::statvfs(path.as_ptr(), st.as_mut_ptr()) != 0 {
            return None;
        }
        st.assume_init()
    };
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

#[cfg(test)]
mod disk_tests {
    #[test]
    fn free_space_is_readable() {
        let dir = std::env::temp_dir();
        let free = super::available_bytes(&dir).expect("statvfs on the temp dir");
        assert!(free > 0);
        assert_eq!(super::available_bytes(&dir.join("no-such-dir-here")), None);
    }
}

#[cfg(test)]
mod corrupt_tests {
    use super::*;

    #[test]
    fn a_record_that_doesnt_decode_is_skipped_and_can_be_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 1 << 24).unwrap();
        let keys = Keys::generate();
        let evs: Vec<Event> = (0..3)
            .map(|i| {
                EventBuilder::new(Kind::TextNote, format!("note {i}"))
                    .custom_created_at(Timestamp::from(1_700_000_000 + i))
                    .finalize(&keys)
                    .unwrap()
            })
            .collect();
        store.save_many(&evs).unwrap();
        // Damage the middle one's body, leaving its index entries.
        store
            .with(|i| {
                let mut w = i.env.write_txn()?;
                i.events.put(&mut w, evs[1].id.as_bytes(), b"{not json")?;
                w.commit()?;
                Ok(())
            })
            .unwrap();
        let got = store
            .query(&Filter::new().kind(Kind::TextNote), 10, |_, _| true)
            .unwrap();
        let ids: Vec<EventId> = got.iter().map(|e| e.id).collect();
        assert_eq!(
            ids,
            vec![evs[2].id, evs[0].id],
            "the query failed or kept the bad record"
        );
        assert_eq!(store.get(&evs[1].id).unwrap(), None);
        assert_eq!(
            store.delete(&[evs[1].id]).unwrap(),
            1,
            "the bad record couldn't be deleted"
        );
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn notes(n: u64) -> (tempfile::TempDir, Store, Vec<Event>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 1 << 24).unwrap();
        let keys = Keys::generate();
        let evs: Vec<Event> = (0..n)
            .map(|i| {
                EventBuilder::new(Kind::TextNote, format!("note {i}"))
                    .custom_created_at(Timestamp::from(1_700_000_000 + i))
                    .finalize(&keys)
                    .unwrap()
            })
            .collect();
        store.save_many(&evs).unwrap();
        (dir, store, evs)
    }

    #[test]
    fn stored_json_is_served_as_is() {
        let (_d, store, evs) = notes(3);
        let (got, cut) = store
            .query_json(
                &Filter::new().kind(Kind::TextNote),
                &[],
                10,
                usize::MAX,
                |_, _| true,
            )
            .unwrap();
        assert!(!cut);
        let want: Vec<String> = evs.iter().rev().map(|e| e.as_json()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_scan_stops_at_its_budget_and_says_so() {
        let (_d, store, _) = notes(10);
        let f = Filter::new().kind(Kind::TextNote);
        // Keeping nothing, a scan reads every candidate: the budget stops it.
        let (got, cut) = store.query_json(&f, &[], 10, 4, |_, _| false).unwrap();
        assert!(
            got.is_empty() && cut,
            "a scan past its budget didn't say so"
        );
        let read = |_: &Entry| None;
        let (n, cut) = store
            .count_within(&f, &[], Limits::bodies(4), read, |_, _| true)
            .unwrap();
        assert_eq!((n, cut), (4, true), "a count past its budget");
        // Within budget, nothing is cut.
        let (n, cut) = store
            .count_within(&f, &[], Limits::bodies(10), read, |_, _| true)
            .unwrap();
        assert_eq!((n, cut), (10, false));
        // Settled from the index, a count reads no body...
        let (n, cut) = store
            .count_within(&f, &[], Limits::bodies(0), |_| Some(true), |_, _| false)
            .unwrap();
        assert_eq!((n, cut), (10, false), "an index-only count read bodies");
        // ...but passes no more entries than it may.
        let few = Limits {
            entries: 4,
            bodies: usize::MAX,
        };
        let (n, cut) = store
            .count_within(&f, &[], few, |_| Some(true), |_, _| true)
            .unwrap();
        assert!(cut && n <= 4, "a count past its entry cap: {n}, {cut}");
        // A cursor whose sieve rejects every entry stops at the cap too,
        // rather than walking the whole index in search of one it keeps.
        let stranger = Keys::generate().public_key();
        let part = Part {
            filter: f.clone(),
            authors: Some(Arc::new(HashSet::from([stranger]))),
            ids: None,
        };
        let (n, cut) = store
            .count_within(&f, &[part], few, |_| Some(true), |_, _| true)
            .unwrap();
        assert_eq!((n, cut), (0, true), "a sieve walked past the entry cap");
        // A JSON query passes no more entries than it may either.
        let (got, cut) = store
            .query_json_within(&f, &[], 10, few, |_, _| false)
            .unwrap();
        assert!(got.is_empty() && cut, "a query past its entry cap");
        let (got, cut) = store.query_json(&f, &[], 3, 3, |_, _| true).unwrap();
        assert_eq!(
            (got.len(), cut),
            (3, false),
            "reaching the limit isn't running out"
        );
        // By-id lookups spend it too.
        let ids: Vec<EventId> = store
            .query(&f, 10, |_, _| true)
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect();
        let (got, cut) = store
            .query_json(&Filter::new().ids(ids), &[], 10, 2, |_, _| true)
            .unwrap();
        assert!(got.len() <= 2 && cut);
    }

    #[test]
    fn id_queries_say_when_there_are_more() {
        let (_d, store, evs) = notes(5);
        let f = Filter::new().kind(Kind::TextNote);
        let (all, more) = store
            .query_ids(&f, &[], 5, Limits::NONE, |_| None, |_, _| true)
            .unwrap();
        assert!(!more, "exactly the limit isn't more");
        let mut want: Vec<(u64, [u8; ID])> = evs
            .iter()
            .map(|e| (e.created_at.as_secs(), e.id.to_bytes()))
            .collect();
        want.reverse();
        assert_eq!(all, want);
        let (some, more) = store
            .query_ids(&f, &[], 4, Limits::NONE, |_| Some(true), |_, _| true)
            .unwrap();
        assert_eq!(some.len(), 4);
        assert!(more, "one past the limit wasn't reported");
    }
}
