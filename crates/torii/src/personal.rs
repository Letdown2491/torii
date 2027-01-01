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

#[derive(Serialize, Deserialize, Clone)]
pub struct BlastRelay {
    pub url: String,
    pub ok: bool,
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

    /// Remember where a member's post was delivered.
    pub fn record_blast(&self, ev: &Event, ok: &[String], failed: &[String]) {
        let relays: Vec<BlastRelay> = ok
            .iter()
            .map(|u| BlastRelay {
                url: u.clone(),
                ok: true,
            })
            .chain(failed.iter().map(|u| BlastRelay {
                url: u.clone(),
                ok: false,
            }))
            .collect();
        let rec = BlastRecord {
            id: ev.id.to_hex(),
            kind: ev.kind.as_u16(),
            pubkey: ev.pubkey.to_hex(),
            at: Timestamp::now().as_secs(),
            ok: ok.len(),
            failed: failed.len(),
            relays: (!relays.is_empty()).then_some(relays),
        };
        let mut b = self.blasts.locked();
        let ring = b.entry(rec.pubkey.clone()).or_default();
        ring.push(rec);
        if ring.len() > BLAST_HISTORY {
            let extra = ring.len() - BLAST_HISTORY;
            ring.drain(..extra);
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
