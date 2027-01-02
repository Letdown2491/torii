//! Per-member state the dashboard keeps beside the store: dismissed inbox
//! items, references decrypted from private lists, and where recent posts
//! were delivered. Each lives in a JSON file in the data dir, with the
//! file names and formats 0.38 used, so state carried over on the upgrade.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util::Locked as _;
use nostr::prelude::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const MAX_DISMISSED_PER_MEMBER: usize = 5000;
const MAX_PRIVATE_REFS_PER_MEMBER: usize = 20_000;
/// Recent posts whose delivery is kept per member.
const BLAST_HISTORY: usize = 50;

/// One post sent out to relays, for the Outbox tab.
#[derive(Serialize, Deserialize, Clone)]
pub struct BlastRecord {
    pub id: String,
    pub kind: u16,
    pub pubkey: String,
    pub at: u64,
    pub ok: usize,
    pub failed: usize,
    #[serde(default)]
    pub relays: Option<Vec<BlastRelay>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlastRelay {
    pub url: String,
    pub ok: bool,
    /// Why the relay didn't take it, the last time torii tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// Automatic retries made so far.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub tries: u8,
    /// When torii retries next (unix seconds). None once it has given up,
    /// or for a refusal that another try wouldn't change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<u64>,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// How one relay answered a send, as the delivery record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Ok,
    /// Failed in a way a later try might not: unreachable, timed out, or
    /// refused as `rate-limited:` or `error:`.
    Retry(String),
    /// Refused for good (`blocked:`, `invalid:`, `restricted:` and the
    /// rest): the same event would be refused again.
    Refused(String),
    /// Not tried: the relay is in the pool's penalty box for this many
    /// seconds yet. Tried again then, without spending one of the tries.
    Wait(String, u64),
}

/// When torii retries a failed delivery: this long after the first send,
/// then after each retry in turn, in seconds. After the last it gives up
/// and the failure stays on the Archive.
const RETRY_AFTER: [u64; 4] = [60, 600, 3600, 6 * 3600];
/// The same, in seconds rather than hours, for the black-box tests.
const RETRY_AFTER_TEST: [u64; 4] = [1, 2, 3, 4];
/// Deliveries waiting for a retry, per member and in all. Each is a few
/// fields on a record the history keeps anyway, so these bound the work a
/// member posting to a dead relay can queue, not memory.
const MAX_RETRIES_PER_MEMBER: usize = 200;
const MAX_RETRIES: usize = 5_000;
/// A relay's reason, as much as is kept.
const MAX_WHY: usize = 120;

/// Whether the black-box tests asked for the retry schedule in seconds
/// (`TORII_TEST_FAST_RETRIES`).
pub fn fast_retries() -> bool {
    static FAST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FAST.get_or_init(|| std::env::var_os("TORII_TEST_FAST_RETRIES").is_some())
}

/// The retry schedule in use.
pub fn retry_schedule() -> &'static [u64] {
    if fast_retries() {
        &RETRY_AFTER_TEST
    } else {
        &RETRY_AFTER
    }
}

/// Failed deliveries of one event that are due a retry.
#[derive(Debug, PartialEq, Eq)]
pub struct DueRetry {
    pub member: PublicKey,
    pub id: EventId,
    pub urls: Vec<String>,
}

fn short_why(why: &str) -> String {
    why.chars().take(MAX_WHY).collect()
}

/// Deliveries waiting for a retry: (this member's, everyone's).
fn pending(all: &HashMap<String, Vec<BlastRecord>>, member: &str) -> (usize, usize) {
    let count = |recs: &Vec<BlastRecord>| {
        recs.iter()
            .flat_map(|r| r.relays.iter().flatten())
            .filter(|r| r.retry_at.is_some())
            .count()
    };
    let mine = all.get(member).map_or(0, count);
    (mine, all.values().map(count).sum())
}

/// Apply one relay's answer to its entry. `retry` is whether this was an
/// automatic retry, which spends one of the schedule's tries; a manual one
/// leaves the schedule as it was. `room` is whether another retry may be
/// queued under the caps.
fn apply(r: &mut BlastRelay, d: &Delivery, retry: bool, now: u64, sched: &[u64], room: bool) {
    match d {
        Delivery::Wait(why, secs) => {
            r.ok = false;
            r.why = Some(short_why(why));
            // A manual retry keeps a pending time, and doesn't revive a
            // delivery torii gave up on, as for a failure.
            if retry || (r.retry_at.is_none() && r.tries == 0) {
                r.retry_at = room.then(|| now + (*secs).max(1));
            }
        }
        Delivery::Ok => {
            r.ok = true;
            r.why = None;
            r.retry_at = None;
        }
        Delivery::Refused(why) => {
            r.ok = false;
            r.why = Some(short_why(why));
            r.retry_at = None;
        }
        Delivery::Retry(why) => {
            r.ok = false;
            r.why = Some(short_why(why));
            if retry {
                r.tries = r.tries.saturating_add(1);
                r.retry_at = None;
            }
            // Pending already (a manual retry between automatic ones) keeps
            // its time; a new failure gets the next step, if any is left.
            if r.retry_at.is_none() && (retry || r.tries == 0) {
                r.retry_at = sched
                    .get(r.tries as usize)
                    .filter(|_| room)
                    .map(|after| now + after);
            }
        }
    }
}

fn recount(rec: &mut BlastRecord) {
    if let Some(rs) = &rec.relays {
        rec.ok = rs.iter().filter(|r| r.ok).count();
        rec.failed = rs.len() - rec.ok;
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct PrivateRefs {
    tags: Vec<Vec<String>>,
    /// Keys from the private part of the member's mute list (hex).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mutes: Vec<String>,
}

pub struct Personal {
    /// The data directory; a live `data_dir` change moves it.
    dir: Mutex<PathBuf>,
    /// Comments kept as long as the article they're on: coordinate ->
    /// comment id hex -> true (protectedcomments.json).
    comments: Mutex<HashMap<String, HashMap<String, bool>>>,
    comments_dirty: std::sync::atomic::AtomicBool,
    /// member hex -> event id hex -> true
    dismissed: Mutex<HashMap<String, HashMap<String, bool>>>,
    private: Mutex<HashMap<String, PrivateRefs>>,
    blasts: Mutex<HashMap<String, Vec<BlastRecord>>>,
    /// Deliveries are recorded for every post, so they're saved on a timer
    /// ([`Self::save_blasts`]), not each time.
    blasts_dirty: std::sync::atomic::AtomicBool,
}

const DISMISSED: &str = "dismissed.json";
const PRIVATE: &str = "privaterefs.json";
const BLASTS: &str = "blasts.json";
pub const TRUST: &str = "trustoverrides.json";
const COMMENTS: &str = "protectedcomments.json";
pub const THREADS: &str = "threads.json";
/// Articles whose comments are kept, in all.
const MAX_PROTECTED_COORDS: usize = 2000;
/// Comments kept per article. A sweep fetches at most 300 at a time, and
/// merges them in, so this bounds what years of sweeps can add up to.
const MAX_COMMENTS_PER_COORD: usize = 5000;

impl Personal {
    /// The data directory now.
    pub fn dir(&self) -> PathBuf {
        self.dir.locked().clone()
    }

    /// Point at a moved data directory, and write everything this holds
    /// there, so nothing saved to the old one meanwhile is lost. The files
    /// that couldn't be written, with why.
    pub fn relocate(&self, to: &Path) -> Vec<(&'static str, std::io::Error)> {
        *self.dir.locked() = to.to_path_buf();
        let mut failed = Vec::new();
        let mut snapshot = |v: serde_json::Result<Vec<u8>>, name: &'static str| {
            if let Err(e) = v
                .map_err(std::io::Error::other)
                .and_then(|b| save_atomic(&to.join(name), &b))
            {
                failed.push((name, e));
            }
        };
        snapshot(serde_json::to_vec(&*self.dismissed.locked()), DISMISSED);
        snapshot(serde_json::to_vec(&*self.private.locked()), PRIVATE);
        snapshot(serde_json::to_vec(&*self.comments.locked()), COMMENTS);
        snapshot(serde_json::to_vec(&*self.blasts.locked()), BLASTS);
        failed
    }

    pub fn load(dir: &Path) -> Self {
        Self {
            dir: Mutex::new(dir.to_path_buf()),
            comments: Mutex::new(load_json(&dir.join(COMMENTS))),
            comments_dirty: std::sync::atomic::AtomicBool::new(false),
            dismissed: Mutex::new(load_json(&dir.join(DISMISSED))),
            private: Mutex::new(load_json(&dir.join(PRIVATE))),
            blasts: Mutex::new(load_json(&dir.join(BLASTS))),
            blasts_dirty: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Where the trust overrides are kept (the WoT filter holds them).
    pub fn trust_path(&self) -> PathBuf {
        self.dir().join(TRUST)
    }

    /// Hide an inbox item from one member's inbox page. The event stays: it
    /// may be in someone else's view. Ignored past the cap.
    pub fn dismiss(&self, member: &PublicKey, id: &EventId) -> std::io::Result<()> {
        let snapshot = {
            let mut d = self.dismissed.locked();
            let mine = d.entry(member.to_hex()).or_default();
            let id = id.to_hex();
            if !mine.contains_key(&id) && mine.len() >= MAX_DISMISSED_PER_MEMBER {
                return Ok(());
            }
            mine.insert(id, true);
            serde_json::to_vec(&*d)?
        };
        save_atomic(&self.dir().join(DISMISSED), &snapshot)
    }

    /// The ids a member has dismissed.
    pub fn dismissed(&self, member: &PublicKey) -> HashSet<EventId> {
        self.dismissed
            .locked()
            .get(&member.to_hex())
            .into_iter()
            .flat_map(|m| m.keys())
            .filter_map(|h| EventId::from_hex(h).ok())
            .collect()
    }

    /// Replace a member's private-list references with the e and a tags the
    /// dashboard decrypted. Replacing, not merging, lets a removed bookmark
    /// lose its protection on the next sync.
    pub fn set_private_refs(
        &self,
        member: &PublicKey,
        tags: Vec<Vec<String>>,
        mutes: &[PublicKey],
    ) -> std::io::Result<()> {
        let mut seen = HashSet::new();
        let kept: Vec<Vec<String>> = tags
            .into_iter()
            .filter(|t| t.len() >= 2 && (t[0] == "e" || t[0] == "a"))
            .filter(|t| seen.insert(format!("{}{}", t[0], t[1])))
            .take(MAX_PRIVATE_REFS_PER_MEMBER)
            .collect();
        let snapshot = {
            let mut p = self.private.locked();
            p.insert(
                member.to_hex(),
                PrivateRefs {
                    tags: kept,
                    mutes: mutes.iter().map(|k| k.to_hex()).collect(),
                },
            );
            serde_json::to_vec(&*p)?
        };
        save_atomic(&self.dir().join(PRIVATE), &snapshot)
    }

    /// Keep `ids`, the current comments on the article at `coord`, from
    /// retention. Replaces the article's set, so removed comments drop out.
    pub fn protect_comments(&self, coord: &str, ids: &[EventId]) {
        let mut c = self.comments.locked();
        if !c.contains_key(coord) && c.len() >= MAX_PROTECTED_COORDS {
            tracing::info!(
                "comments: at the {MAX_PROTECTED_COORDS}-coordinate protection cap; {coord} not kept past pruning"
            );
            return;
        }
        // Merged, never replaced: a sweep that reaches no relay, or only
        // some, finds less than is kept, and that mustn't unprotect the rest.
        // Coordinates go only when their article does (`forget_articles`).
        if ids.is_empty() {
            return;
        }
        let kept = c.entry(coord.to_string()).or_default();
        let before = kept.len();
        for id in ids {
            if kept.len() >= MAX_COMMENTS_PER_COORD {
                break;
            }
            kept.insert(id.to_hex(), true);
        }
        if kept.len() == before {
            return;
        }
        self.comments_dirty
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop keeping comments on a member's articles that are gone.
    pub fn forget_articles(&self, member: &PublicKey, live: &HashSet<String>) {
        let hex = member.to_hex();
        let mut c = self.comments.locked();
        let before = c.len();
        c.retain(|coord, _| coord.split(':').nth(1) != Some(hex.as_str()) || live.contains(coord));
        if c.len() != before {
            self.comments_dirty
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Save the kept comments if they changed.
    pub fn flush_comments(&self) {
        if !self
            .comments_dirty
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let bytes = serde_json::to_vec(&*self.comments.locked());
        if let Ok(b) = bytes {
            let _ = save_atomic(&self.dir().join(COMMENTS), &b);
        }
    }

    pub fn threads_path(&self) -> PathBuf {
        self.dir().join(THREADS)
    }

    /// Every member's private mutes, to load at startup.
    pub fn all_private_mutes(&self) -> Vec<(PublicKey, Vec<PublicKey>)> {
        self.private
            .locked()
            .iter()
            .filter_map(|(m, r)| {
                let m = PublicKey::from_hex(m).ok()?;
                let keys = r
                    .mutes
                    .iter()
                    .filter_map(|h| PublicKey::from_hex(h).ok())
                    .collect();
                Some((m, keys))
            })
            .collect()
    }

    /// Every member's private-list references, to fetch at startup.
    pub fn all_private_refs(&self) -> Vec<Vec<String>> {
        self.private
            .locked()
            .values()
            .flat_map(|r| r.tags.iter().cloned())
            .collect()
    }

    /// Every event id retention must keep for members: those listed
    /// privately (addressable `a` references are never age-pruned, so only
    /// `e` ones count), and comments on members' articles.
    pub fn protected_ids(&self) -> HashSet<EventId> {
        let mut out: HashSet<EventId> = self
            .private
            .locked()
            .values()
            .flat_map(|r| r.tags.iter())
            .filter(|t| t[0] == "e")
            .filter_map(|t| EventId::from_hex(&t[1]).ok())
            .collect();
        out.extend(
            self.comments
                .locked()
                .values()
                .flat_map(|ids| ids.keys())
                .filter_map(|h| EventId::from_hex(h).ok()),
        );
        out
    }

    /// Remember where a member's post was delivered, and queue retries for
    /// the relays that might take it later. A post sent again replaces its
    /// record.
    pub fn record_blast(&self, ev: &Event, results: &[(String, Delivery)]) {
        self.record_blast_at(ev, results, Timestamp::now().as_secs(), retry_schedule());
    }

    fn record_blast_at(&self, ev: &Event, results: &[(String, Delivery)], now: u64, sched: &[u64]) {
        let member = ev.pubkey.to_hex();
        let mut b = self.blasts.locked();
        let (mut mine, mut all) = pending(&b, &member);
        let mut relays = Vec::with_capacity(results.len());
        for (url, d) in results {
            let room = mine < MAX_RETRIES_PER_MEMBER && all < MAX_RETRIES;
            let mut r = BlastRelay {
                url: url.clone(),
                ok: false,
                why: None,
                tries: 0,
                retry_at: None,
            };
            apply(&mut r, d, false, now, sched, room);
            if r.retry_at.is_some() {
                mine += 1;
                all += 1;
            }
            relays.push(r);
        }
        let mut rec = BlastRecord {
            id: ev.id.to_hex(),
            kind: ev.kind.as_u16(),
            pubkey: member.clone(),
            at: now,
            ok: 0,
            failed: 0,
            relays: (!relays.is_empty()).then_some(relays),
        };
        recount(&mut rec);
        let ring = b.entry(member).or_default();
        ring.retain(|r| r.id != rec.id);
        ring.push(rec);
        if ring.len() > BLAST_HISTORY {
            let extra = ring.len() - BLAST_HISTORY;
            ring.drain(..extra);
        }
        self.blasts_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Deliveries due a retry by `now`, at most `max` events, leaving out
    /// events `skip` names (already being retried).
    pub fn due_retries(
        &self,
        now: u64,
        max: usize,
        skip: impl Fn(&EventId) -> bool,
    ) -> Vec<DueRetry> {
        let b = self.blasts.locked();
        let mut out = Vec::new();
        for (member, recs) in b.iter() {
            let Ok(member) = PublicKey::from_hex(member) else {
                continue;
            };
            for rec in recs {
                let urls: Vec<String> = rec
                    .relays
                    .iter()
                    .flatten()
                    .filter(|r| r.retry_at.is_some_and(|t| t <= now))
                    .map(|r| r.url.clone())
                    .collect();
                let Ok(id) = EventId::from_hex(&rec.id) else {
                    continue;
                };
                if urls.is_empty() || skip(&id) {
                    continue;
                }
                out.push(DueRetry { member, id, urls });
                if out.len() >= max {
                    return out;
                }
            }
        }
        out
    }

    /// The relays a member's own event failed to reach, for a manual retry.
    /// None if torii has no record of sending it.
    pub fn failed_relays(&self, member: &PublicKey, id: &EventId) -> Option<Vec<String>> {
        let b = self.blasts.locked();
        let rec = b
            .get(&member.to_hex())?
            .iter()
            .find(|r| r.id == id.to_hex())?;
        Some(
            rec.relays
                .iter()
                .flatten()
                .filter(|r| !r.ok)
                .map(|r| r.url.clone())
                .collect(),
        )
    }

    /// Record how a retry went. `auto` is whether it was a scheduled one.
    /// The updated record, if it is still kept.
    pub fn record_retry(
        &self,
        member: &PublicKey,
        id: &EventId,
        results: &[(String, Delivery)],
        auto: bool,
    ) -> Option<BlastRecord> {
        self.record_retry_at(
            member,
            id,
            results,
            auto,
            Timestamp::now().as_secs(),
            retry_schedule(),
        )
    }

    fn record_retry_at(
        &self,
        member: &PublicKey,
        id: &EventId,
        results: &[(String, Delivery)],
        auto: bool,
        now: u64,
        sched: &[u64],
    ) -> Option<BlastRecord> {
        let member = member.to_hex();
        let mut b = self.blasts.locked();
        let (mine, all) = pending(&b, &member);
        let room = mine < MAX_RETRIES_PER_MEMBER && all < MAX_RETRIES;
        let rec = b
            .get_mut(&member)?
            .iter_mut()
            .find(|r| r.id == id.to_hex())?;
        for (url, d) in results {
            if let Some(r) = rec.relays.iter_mut().flatten().find(|r| &r.url == url) {
                // The entry's own pending retry is counted already.
                let room = room || r.retry_at.is_some();
                apply(r, d, auto, now, sched, room);
            }
        }
        recount(rec);
        let out = rec.clone();
        self.blasts_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Some(out)
    }

    /// Stop retrying an event: it's no longer held, or its author is no
    /// longer a member.
    pub fn cancel_retries(&self, member: &PublicKey, id: &EventId) {
        let mut b = self.blasts.locked();
        let Some(rec) = b
            .get_mut(&member.to_hex())
            .and_then(|recs| recs.iter_mut().find(|r| r.id == id.to_hex()))
        else {
            return;
        };
        for r in rec.relays.iter_mut().flatten() {
            r.retry_at = None;
        }
        self.blasts_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Save the delivery records if they changed since the last save.
    pub fn save_blasts(&self) {
        if !self
            .blasts_dirty
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let snapshot = serde_json::to_vec(&*self.blasts.locked());
        if let Ok(b) = snapshot
            && save_atomic(&self.dir().join(BLASTS), &b).is_err()
        {
            // Try again next time.
            self.blasts_dirty
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A member's recent deliveries, by event id.
    pub fn blasts(&self, member: &PublicKey) -> HashMap<String, BlastRecord> {
        self.blasts
            .locked()
            .get(&member.to_hex())
            .into_iter()
            .flatten()
            .map(|r| (r.id.clone(), r.clone()))
            .collect()
    }
}

/// Read a JSON state file. Missing is normal (empty state); a corrupt file
/// is reported and ignored, and the next save replaces it.
pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    let Ok(b) = std::fs::read(path) else {
        return T::default();
    };
    serde_json::from_slice(&b).unwrap_or_else(|e| {
        set_aside(path, &e.to_string());
        T::default()
    })
}

/// Move a state file that doesn't parse out of the way, so the next save
/// doesn't overwrite what might still be recovered by hand.
pub fn set_aside(path: &Path, why: &str) {
    let mut to = path.as_os_str().to_os_string();
    to.push(format!(
        ".corrupt-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    ));
    let to = PathBuf::from(to);
    match std::fs::rename(path, &to) {
        Ok(()) => tracing::warn!(
            "state: {} doesn't parse ({why}); moved it to {} and starting empty",
            path.display(),
            to.display()
        ),
        Err(e) => tracing::warn!(
            "state: {} doesn't parse ({why}) and couldn't be moved aside ({e}); the next save will overwrite it",
            path.display()
        ),
    }
}

/// Write a state file durably (see [`crate::util::write_atomic`]), logging
/// a failure.
pub fn save_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::util::write_atomic(path, bytes)
        .inspect_err(|e| tracing::warn!("state: cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod comment_tests {
    use super::*;

    #[test]
    fn a_sweep_that_finds_nothing_keeps_the_protection() {
        let dir = std::env::temp_dir().join(format!("torii-personal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Personal::load(&dir);
        let coord = "30023:aa:article";
        let (a, b) = (
            EventId::from_byte_array([0; 32]),
            EventId::from_byte_array([1; 32]),
        );
        p.protect_comments(coord, &[a]);
        // Relays down: nothing found.
        p.protect_comments(coord, &[]);
        // One relay only: part of what is kept.
        p.protect_comments(coord, &[b]);
        let kept = p.protected_ids();
        assert!(kept.contains(&a) && kept.contains(&b), "{kept:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod state_file_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("torii-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_corrupt_state_file_is_set_aside_not_overwritten() {
        let d = dir("corrupt");
        let p = d.join("state.json");
        std::fs::write(&p, b"{ not json").unwrap();
        let got: BTreeMap<String, u32> = load_json(&p);
        assert!(got.is_empty());
        assert!(
            !p.exists(),
            "the corrupt file was left where the next save would overwrite it"
        );
        let aside: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            aside.iter().any(|n| n.starts_with("state.json.corrupt-")),
            "{aside:?}"
        );
        let kept = std::fs::read(d.join(&aside[0])).unwrap();
        assert_eq!(kept, b"{ not json");
        // A missing file is normal, and leaves nothing behind.
        let none: BTreeMap<String, u32> = load_json(&d.join("missing.json"));
        assert!(none.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_save_is_an_error_and_leaves_no_temp_file() {
        let d = dir("unwritable");
        let p = d.join("no-such-dir").join("state.json");
        assert!(
            save_atomic(&p, b"{}").is_err(),
            "a save into a missing directory reported success"
        );
        let ok = d.join("state.json");
        save_atomic(&ok, b"{\"a\":1}").unwrap();
        assert_eq!(std::fs::read(&ok).unwrap(), b"{\"a\":1}");
        let left: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "temp files left behind: {left:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    const SCHED: [u64; 4] = [60, 600, 3600, 21_600];

    fn setup(name: &str) -> (Personal, PathBuf, Keys) {
        let d = std::env::temp_dir().join(format!("torii-retry-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        (Personal::load(&d), d, Keys::generate())
    }

    fn note(keys: &Keys, text: &str) -> Event {
        EventBuilder::new(Kind::TextNote, text)
            .finalize(keys)
            .unwrap()
    }

    fn down(why: &str) -> Delivery {
        Delivery::Retry(why.into())
    }

    fn relay(p: &Personal, keys: &Keys, ev: &Event, url: &str) -> BlastRelay {
        p.blasts(&keys.public_key())[&ev.id.to_hex()]
            .relays
            .clone()
            .unwrap()
            .into_iter()
            .find(|r| r.url == url)
            .unwrap()
    }

    #[test]
    fn a_failure_is_retried_on_the_schedule_then_given_up() {
        let (p, d, k) = setup("schedule");
        let ev = note(&k, "hi");
        let (a, b) = ("wss://a".to_string(), "wss://b".to_string());
        p.record_blast_at(
            &ev,
            &[(a.clone(), Delivery::Ok), (b.clone(), down("timed out"))],
            1000,
            &SCHED,
        );
        let rec = &p.blasts(&k.public_key())[&ev.id.to_hex()];
        assert_eq!((rec.ok, rec.failed), (1, 1));
        assert_eq!(relay(&p, &k, &ev, &b).retry_at, Some(1060));
        // Not due yet, then due: only the failed relay.
        assert!(p.due_retries(1059, 10, |_| false).is_empty());
        let due = p.due_retries(1060, 10, |_| false);
        assert_eq!(
            due,
            [DueRetry {
                member: k.public_key(),
                id: ev.id,
                urls: vec![b.clone()]
            }]
        );
        // Being retried already: left out.
        assert!(p.due_retries(1060, 10, |id| *id == ev.id).is_empty());
        // Each failed retry moves to the next step.
        let mut now = 1060;
        for after in [600, 3600, 21_600] {
            p.record_retry_at(
                &k.public_key(),
                &ev.id,
                &[(b.clone(), down("timed out"))],
                true,
                now,
                &SCHED,
            );
            assert_eq!(relay(&p, &k, &ev, &b).retry_at, Some(now + after));
            now += after;
        }
        // The fourth retry fails too: torii gives up, and the failure stays.
        p.record_retry_at(
            &k.public_key(),
            &ev.id,
            &[(b.clone(), down("timed out"))],
            true,
            now,
            &SCHED,
        );
        let r = relay(&p, &k, &ev, &b);
        assert_eq!((r.ok, r.tries, r.retry_at), (false, 4, None));
        assert_eq!(r.why.as_deref(), Some("timed out"));
        assert!(p.due_retries(u64::MAX, 10, |_| false).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_retry_that_gets_through_is_recorded_as_delivered() {
        let (p, d, k) = setup("through");
        let ev = note(&k, "hi");
        let b = "wss://b".to_string();
        p.record_blast_at(&ev, &[(b.clone(), down("error: busy"))], 1000, &SCHED);
        let rec = p
            .record_retry_at(
                &k.public_key(),
                &ev.id,
                &[(b.clone(), Delivery::Ok)],
                true,
                1060,
                &SCHED,
            )
            .unwrap();
        assert_eq!((rec.ok, rec.failed), (1, 0));
        let r = relay(&p, &k, &ev, &b);
        assert_eq!((r.ok, r.why, r.retry_at), (true, None, None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_definitive_refusal_is_not_retried_but_can_be_by_hand() {
        let (p, d, k) = setup("refused");
        let ev = note(&k, "hi");
        let b = "wss://b".to_string();
        p.record_blast_at(
            &ev,
            &[(b.clone(), Delivery::Refused("blocked: no".into()))],
            1000,
            &SCHED,
        );
        assert_eq!(relay(&p, &k, &ev, &b).retry_at, None);
        assert!(p.due_retries(u64::MAX, 10, |_| false).is_empty());
        assert_eq!(
            p.failed_relays(&k.public_key(), &ev.id),
            Some(vec![b.clone()])
        );
        // Another member has no record of it.
        assert_eq!(
            p.failed_relays(&Keys::generate().public_key(), &ev.id),
            None
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_relay_in_the_penalty_box_is_tried_when_it_ends_without_spending_a_try() {
        let (p, d, k) = setup("penalty");
        let ev = note(&k, "hi");
        let b = "wss://b".to_string();
        p.record_blast_at(&ev, &[(b.clone(), down("timed out"))], 1000, &SCHED);
        // The first retry finds it penalized for 41 s more.
        let wait = Delivery::Wait("in penalty box, 40s remaining".into(), 41);
        p.record_retry_at(
            &k.public_key(),
            &ev.id,
            &[(b.clone(), wait)],
            true,
            1060,
            &SCHED,
        );
        let r = relay(&p, &k, &ev, &b);
        assert_eq!((r.tries, r.retry_at), (0, Some(1101)));
        assert_eq!(r.why.as_deref(), Some("in penalty box, 40s remaining"));
        // Then it is dialled and fails: that is the first try.
        p.record_retry_at(
            &k.public_key(),
            &ev.id,
            &[(b.clone(), down("timed out"))],
            true,
            1101,
            &SCHED,
        );
        let r = relay(&p, &k, &ev, &b);
        assert_eq!((r.tries, r.retry_at), (1, Some(1101 + 600)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_manual_retry_keeps_the_schedule() {
        let (p, d, k) = setup("manual");
        let ev = note(&k, "hi");
        let b = "wss://b".to_string();
        p.record_blast_at(&ev, &[(b.clone(), down("timed out"))], 1000, &SCHED);
        p.record_retry_at(
            &k.public_key(),
            &ev.id,
            &[(b.clone(), down("timed out"))],
            false,
            1010,
            &SCHED,
        );
        let r = relay(&p, &k, &ev, &b);
        assert_eq!((r.tries, r.retry_at), (0, Some(1060)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pending_retries_are_capped_per_member() {
        let (p, d, k) = setup("cap");
        let urls: Vec<String> = (0..10).map(|i| format!("wss://r{i}")).collect();
        let mut last = None;
        // 30 posts to 10 dead relays each: 300 failures, 200 retried.
        for i in 0..30 {
            let ev = note(&k, &format!("post {i}"));
            let results: Vec<_> = urls
                .iter()
                .map(|u| (u.clone(), down("timed out")))
                .collect();
            p.record_blast_at(&ev, &results, 1000, &SCHED);
            last = Some(ev);
        }
        let b = p.blasts.locked();
        assert_eq!(
            pending(&b, &k.public_key().to_hex()).0,
            MAX_RETRIES_PER_MEMBER
        );
        drop(b);
        // Past the cap a failure is shown, just not retried.
        let ev = last.unwrap();
        let r = relay(&p, &k, &ev, "wss://r0");
        assert_eq!((r.ok, r.retry_at), (false, None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sending_a_post_again_replaces_its_record() {
        let (p, d, k) = setup("replace");
        let ev = note(&k, "hi");
        p.record_blast_at(&ev, &[("wss://b".into(), down("timed out"))], 1000, &SCHED);
        p.record_blast_at(&ev, &[("wss://b".into(), Delivery::Ok)], 1100, &SCHED);
        let b = p.blasts.locked();
        assert_eq!(b[&k.public_key().to_hex()].len(), 1);
        drop(b);
        assert!(p.due_retries(u64::MAX, 10, |_| false).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_schedule_survives_a_restart() {
        let (p, d, k) = setup("restart");
        let ev = note(&k, "hi");
        p.record_blast_at(&ev, &[("wss://b".into(), down("timed out"))], 1000, &SCHED);
        p.save_blasts();
        let again = Personal::load(&d);
        assert_eq!(again.due_retries(1060, 10, |_| false).len(), 1);
        // Records from before retries existed still load.
        std::fs::write(d.join(BLASTS), format!(r#"{{"{}":[{{"id":"{}","kind":1,"pubkey":"{}","at":1,"ok":0,"failed":1,"relays":[{{"url":"wss://b","ok":false}}]}}]}}"#, k.public_key().to_hex(), ev.id.to_hex(), k.public_key().to_hex())).unwrap();
        let old = Personal::load(&d);
        assert_eq!(
            old.failed_relays(&k.public_key(), &ev.id),
            Some(vec!["wss://b".to_string()])
        );
        assert!(old.due_retries(u64::MAX, 10, |_| false).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
