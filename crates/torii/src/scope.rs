//! Per-member scoping over the store. Connection code reads only through
//! [`View`], and every `View` read takes a [`Member`], which only
//! [`Access::admit`] can create. The store itself is private to this module,
//! so an unscoped read from a connection is a compile error: REQ, live
//! delivery, COUNT and negentropy all go through `entitled`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use nostr::prelude::*;
use torii_store::{Cursor, Reader, Store, Stub};

/// Kinds where a p-tag means "addressed to you" (the inbox), as in Go torii.
const INBOX_KINDS: [u16; 6] = [1, 1111, 6, 16, 7, 9735];
const GIFT_WRAP: u16 = 1059;
/// NIP-59's ephemeral gift wrap: a DM for whoever is connected, never stored.
const EPHEMERAL_GIFT_WRAP: u16 = 21059;
/// Kinds that are private to their author (NIP-78 app data, NIP-37 drafts,
/// their checkpoints and the private-relay list): served to no one else.
const AUTHOR_ONLY: [u16; 5] = [78, 1234, 10013, 30078, 31234];
/// How far ahead of the clock an event from another relay may be dated.
const MAX_FUTURE_SECS: u64 = 15 * 60;

/// NIP-04's encrypted direct message. Deprecated, but clients still send
/// it, and its tags name who talks to whom.
const NIP04_DM: u16 = 4;

fn is_gift_wrap(k: u16) -> bool {
    k == GIFT_WRAP || k == EPHEMERAL_GIFT_WRAP
}

/// Kinds served to their author alone. The outbox never republishes them.
pub fn is_author_only(k: u16) -> bool {
    AUTHOR_ONLY.contains(&k)
}

/// Kinds only their author or their recipient may read, whoever else holds
/// the id.
fn is_private(k: u16) -> bool {
    is_gift_wrap(k) || k == NIP04_DM || AUTHOR_ONLY.contains(&k)
}

/// NIP-01: an empty list in a filter (`"authors": []`) can't be satisfied,
/// so the filter matches nothing. The store reads an empty list as no
/// condition, so these never reach it.
pub fn matches_nothing(f: &Filter) -> bool {
    f.ids.as_ref().is_some_and(|v| v.is_empty())
        || f.authors.as_ref().is_some_and(|v| v.is_empty())
        || f.kinds.as_ref().is_some_and(|v| v.is_empty())
        || f.generic_tags.values().any(|v| v.is_empty())
}

/// Proof that a connection authenticated as a current member. The field is
/// private: the only constructor is [`Access::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member(PublicKey);

impl Member {
    pub fn pubkey(&self) -> PublicKey {
        self.0
    }
}

/// The live member allowlist.
#[derive(Default)]
pub struct Access {
    members: RwLock<HashSet<PublicKey>>,
}

impl Access {
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        Self {
            members: RwLock::new(keys.into_iter().collect()),
        }
    }

    pub fn set(&self, keys: impl IntoIterator<Item = PublicKey>) {
        *self.members.write().unwrap() = keys.into_iter().collect();
    }

    pub fn list(&self) -> Vec<PublicKey> {
        self.members.read().unwrap().iter().copied().collect()
    }

    /// Re-checked on every message, so a ban applies to open connections too.
    pub fn admit(&self, pk: PublicKey) -> Option<Member> {
        self.members
            .read()
            .unwrap()
            .contains(&pk)
            .then_some(Member(pk))
    }
}

/// What [`View::ingest_outcome`] did with an event.
pub enum Ingested {
    New,
    /// Already here, superseded, or not kept (ephemeral, expired, unwanted).
    Skipped,
    /// The store refused it.
    Failed(String),
}

/// What saving an event did.
pub enum Saved {
    /// Newly stored (or, for ephemeral kinds, accepted): broadcast it.
    New,
    /// Accepted but nothing changed (a duplicate, or an older replaceable).
    Duplicate(&'static str),
    Rejected(String),
    /// The store failed.
    Failed(torii_store::Error),
}

pub type Result<T> = std::result::Result<T, torii_store::Error>;

/// The value of the first tag named `name`.
fn tag_value<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags
        .iter()
        .find(|t| t.kind() == name)
        .and_then(|t| t.content())
}

fn tag_filter(mut f: Filter, letter: char, value: String) -> Filter {
    let letter = SingleLetterTag::from_char(letter).expect("a letter");
    f.generic_tags.insert(letter, BTreeSet::from([value]));
    f
}

/// A note or comment whose e-tags name one of `me`'s notes or comments.
fn replies_to_own_note(
    me: PublicKey,
    ev: &Event,
    lookup: impl Fn(&EventId) -> Option<Event>,
) -> bool {
    if !matches!(ev.kind.as_u16(), 1 | 1111) {
        return false;
    }
    ev.tags
        .iter()
        .filter(|t| t.kind() == "e")
        .filter_map(|t| t.content().and_then(|v| EventId::from_hex(v).ok()))
        .any(|id| {
            lookup(&id).is_some_and(|parent| {
                parent.pubkey == me && matches!(parent.kind.as_u16(), 1 | 1111)
            })
        })
}

/// What the WoT inbox filter does with an inbox event.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InboxVerdict {
    /// From inside the web of trust, a follow, allowed, or the filter is off.
    Shown,
    /// From outside, but a direct reply to one of the member's notes.
    Reply,
    /// Held back by the web of trust, and not yet decided.
    Hidden,
    /// Held back because the member blocked the author.
    Blocked,
}

/// See [`View::graph`]. Links run from the member to each inner node, and
/// from an inner node to each node it follows (its key in that node's `via`).
pub struct CircleGraph {
    /// How many accounts the member follows.
    pub follows: usize,
    /// How many accounts qualify for the outer ring, before the cap.
    pub extended: usize,
    pub nodes: Vec<GraphNode>,
}

pub struct GraphNode {
    pub pubkey: PublicKey,
    /// 1 for a follow, 2 for the extended circle.
    pub ring: u8,
    /// How many of the member's follows follow this account.
    pub score: usize,
    pub via: Vec<PublicKey>,
}

pub struct MemberStats {
    pub following: usize,
    pub notes: usize,
    pub inbox: usize,
    pub inbox_total: usize,
}

/// The only read surface connection code gets.
pub struct View {
    store: Store,
    /// Who each member follows, from their newest kind:3.
    follows: RwLock<HashMap<PublicKey, (Timestamp, HashSet<PublicKey>)>>,
    access: Access,
    max_limit: usize,
    /// `[ingest] wot_inbox`: hide inbox events from outside a member's web of
    /// trust.
    wot_inbox: AtomicBool,
    /// Each member's web of trust (follows and follows of follows), as the
    /// first 8 bytes of each key: compact, and a false match is vanishingly
    /// unlikely. Absent or empty means not loaded yet, which hides nothing.
    wot: RwLock<HashMap<PublicKey, HashSet<u64>>>,
    /// What each member's last accepted load covered.
    wot_cover: std::sync::Mutex<HashMap<PublicKey, WotCover>>,
    /// Each member's own allow and block lists, refining the filter.
    trust: RwLock<HashMap<PublicKey, Trust>>,
    /// Per member, replies and comments torii fetched for conversations the
    /// member is in: readable by that member though not entitled. Replaced,
    /// never changed in place, so a read takes one snapshot.
    threads: RwLock<HashMap<PublicKey, std::sync::Arc<HashSet<EventId>>>>,
    threads_dirty: std::sync::atomic::AtomicBool,
    /// Set while the store is past [`FETCH_STOP`] of its map: fetched events
    /// are dropped, so members' saves and retention's deletes (writes too,
    /// in LMDB) keep the last of the room.
    nearly_full: AtomicBool,
}

/// The share of the map past which fetched events are no longer stored.
/// Retention starts pruning at 90%, before this.
pub const FETCH_STOP: f64 = 0.95;

/// A web-of-trust load's coverage: the member's follows, and how many of
/// them had a follow list.
#[derive(Clone, Copy, Debug, Default)]
pub struct WotCover {
    pub follows: usize,
    pub found: usize,
}

/// Thread-context ids kept per member, as in Go torii.
const MAX_THREAD_IDS_PER_MEMBER: usize = 50_000;

/// A member's manual overrides of the WoT inbox filter: an allowed key is
/// always shown, a blocked one always hidden. They apply while the filter is
/// on.
#[derive(Default, Clone)]
struct Trust {
    allow: HashSet<PublicKey>,
    block: HashSet<PublicKey>,
}

/// Go torii's trustoverrides.json, keyed by member hex.
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct TrustJson {
    #[serde(default)]
    allow: Option<Vec<String>>,
    #[serde(default)]
    block: Option<Vec<String>>,
}

const MAX_TRUST_PER_MEMBER: usize = 5000;
const MAX_FILTERED_SCAN: usize = 100_000;
/// Follows sampled for suggestions, p-tags read per follow list, and the
/// vouches an account needs: as in Go torii.
const MAX_SUGGEST_SCAN: usize = 300;
const MAX_FOLLOW_TAGS: usize = 5000;
const MIN_SUGGEST_VOUCH: usize = 2;
const MAX_SUGGEST_KEEP: usize = 40;
/// The map's size, after Satori's: enough to read, few enough to draw at once.
const GRAPH_INNER: usize = 15;
const GRAPH_OUTER: usize = 64;

/// Accounts whose inbox events the filter is holding back from a member.
pub struct Sender {
    pub pubkey: PublicKey,
    pub count: usize,
    pub last: u64,
    pub kind: u16,
    pub sample: String,
}

/// The key prefix the web-of-trust sets hold.
pub fn wot_key(pk: &PublicKey) -> u64 {
    u64::from_be_bytes(pk.to_bytes()[..8].try_into().unwrap())
}

impl View {
    pub fn new(store: Store, access: Access, max_limit: usize, wot_inbox: bool) -> Self {
        Self {
            store,
            follows: RwLock::default(),
            access,
            max_limit,
            wot_inbox: AtomicBool::new(wot_inbox),
            wot: RwLock::default(),
            wot_cover: std::sync::Mutex::default(),
            trust: RwLock::default(),
            threads: RwLock::default(),
            threads_dirty: std::sync::atomic::AtomicBool::new(false),
            nearly_full: AtomicBool::new(false),
        }
    }

    /// Measure the store against its map, and stop or resume storing
    /// fetched events. Returns the bytes in use. Cheap: an env stat and a
    /// walk of the few named databases.
    pub fn check_size(&self) -> Result<u64> {
        let used = self.store.used_bytes()?;
        let stop = (self.store.map_bytes() as f64 * FETCH_STOP) as u64;
        let was = self.nearly_full.swap(used > stop, Ordering::Relaxed);
        if was != (used > stop) {
            if used > stop {
                eprintln!(
                    "store: WARNING {} MB used of a {} MB map; not storing fetched events until retention frees room. Raise map_size_gb or lower global_max_gb.",
                    used >> 20,
                    self.store.map_bytes() >> 20
                );
            } else {
                eprintln!("store: back under the map's limit; storing fetched events again");
            }
        }
        Ok(used)
    }

    /// Load the overrides saved in Go torii's format.
    /// False if the file doesn't parse.
    pub fn load_trust(&self, json: &[u8]) -> bool {
        let Ok(raw) = serde_json::from_slice::<HashMap<String, TrustJson>>(json) else {
            return false;
        };
        let keys = |v: Option<Vec<String>>| -> HashSet<PublicKey> {
            v.unwrap_or_default()
                .iter()
                .filter_map(|h| PublicKey::from_hex(h).ok())
                .collect()
        };
        let mut t = self.trust.write().unwrap();
        for (member, tj) in raw {
            if let Ok(m) = PublicKey::from_hex(&member) {
                t.insert(
                    m,
                    Trust {
                        allow: keys(tj.allow),
                        block: keys(tj.block),
                    },
                );
            }
        }
        true
    }

    /// Load Go torii's threads.json: member hex -> event id hex -> true.
    /// False if the file doesn't parse.
    pub fn load_threads(&self, json: &[u8]) -> bool {
        let Ok(raw) = serde_json::from_slice::<HashMap<String, HashMap<String, bool>>>(json) else {
            return false;
        };
        let mut t = self.threads.write().unwrap();
        for (member, ids) in raw {
            if let Ok(m) = PublicKey::from_hex(&member) {
                let set: HashSet<EventId> = ids
                    .keys()
                    .filter_map(|h| EventId::from_hex(h).ok())
                    .collect();
                t.insert(m, std::sync::Arc::new(set));
            }
        }
        true
    }

    /// The thread context to save, if it changed since the last call.
    pub fn threads_json_if_changed(&self) -> Option<Vec<u8>> {
        if !self
            .threads_dirty
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        let raw: HashMap<String, HashMap<String, bool>> = self
            .threads
            .read()
            .unwrap()
            .iter()
            .map(|(m, ids)| (m.to_hex(), ids.iter().map(|i| (i.to_hex(), true)).collect()))
            .collect();
        serde_json::to_vec(&raw).ok()
    }

    /// Make `ids` readable to `member` as context of a conversation they're
    /// in. Past the per-member cap, the rest stay unreadable.
    pub fn allow_thread(&self, member: PublicKey, ids: &[EventId]) {
        if ids.is_empty() {
            return;
        }
        let mut all = self.threads.write().unwrap();
        // Copied only if a reader still holds the old snapshot.
        let set = std::sync::Arc::make_mut(all.entry(member).or_default());
        let before = set.len();
        let mut capped = false;
        for id in ids {
            if set.len() >= MAX_THREAD_IDS_PER_MEMBER && !set.contains(id) {
                capped = true;
                break;
            }
            set.insert(*id);
        }
        if set.len() != before {
            self.threads_dirty
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if capped {
            eprintln!(
                "thread: member {} at thread-context cap ({MAX_THREAD_IDS_PER_MEMBER}); older threads stay inbox-only",
                &member.to_hex()[..8]
            );
        }
    }

    /// Drop thread-context ids whose events are gone (pruned or deleted), so
    /// the per-member cap holds live conversations, not history. Returns how
    /// many went.
    pub fn prune_threads(&self) -> usize {
        let snapshot: Vec<(PublicKey, Vec<EventId>)> = self
            .threads
            .read()
            .unwrap()
            .iter()
            .map(|(pk, s)| (*pk, s.iter().copied().collect()))
            .collect();
        let mut dropped = 0;
        for (pk, mut ids) in snapshot {
            let had = ids.len();
            if self.store.retain_stored(&mut ids).is_err() || ids.len() == had {
                continue;
            }
            let keep: HashSet<EventId> = ids.into_iter().collect();
            let mut all = self.threads.write().unwrap();
            if let Some(s) = all.get_mut(&pk) {
                // Ids granted meanwhile are kept: only those checked and gone
                // are dropped.
                let set = std::sync::Arc::make_mut(s);
                let n = set.len();
                set.retain(|id| keep.contains(id) || self.store.get(id).ok().flatten().is_some());
                dropped += n - set.len();
            }
        }
        if dropped > 0 {
            self.threads_dirty
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        dropped
    }

    fn in_thread(&self, m: &Member, id: &EventId) -> bool {
        self.threads
            .read()
            .unwrap()
            .get(&m.pubkey())
            .is_some_and(|s| s.contains(id))
    }

    /// The overrides in Go torii's format, to save.
    pub fn trust_json(&self) -> Vec<u8> {
        let hexes = |s: &HashSet<PublicKey>| {
            (!s.is_empty()).then(|| s.iter().map(|k| k.to_hex()).collect())
        };
        let raw: HashMap<String, TrustJson> = self
            .trust
            .read()
            .unwrap()
            .iter()
            .map(|(m, t)| {
                (
                    m.to_hex(),
                    TrustJson {
                        allow: hexes(&t.allow),
                        block: hexes(&t.block),
                    },
                )
            })
            .collect();
        serde_json::to_vec(&raw).unwrap_or_default()
    }

    /// A member's (allowed, blocked) keys.
    pub fn trust_overrides(&self, member: &PublicKey) -> (Vec<PublicKey>, Vec<PublicKey>) {
        let t = self.trust.read().unwrap();
        let Some(t) = t.get(member) else {
            return (Vec::new(), Vec::new());
        };
        let mut allow: Vec<PublicKey> = t.allow.iter().copied().collect();
        let mut block: Vec<PublicKey> = t.block.iter().copied().collect();
        allow.sort();
        block.sort();
        (allow, block)
    }

    /// Allow, block or clear `target` for `member`. False, changing nothing,
    /// when the list is full or the mode is unknown.
    pub fn set_trust(&self, member: PublicKey, target: PublicKey, mode: &str) -> bool {
        let mut all = self.trust.write().unwrap();
        let t = all.entry(member).or_default();
        let (add, other) = match mode {
            "allow" => (&mut t.allow, &mut t.block),
            "block" => (&mut t.block, &mut t.allow),
            "clear" => {
                t.allow.remove(&target);
                t.block.remove(&target);
                return true;
            }
            _ => return false,
        };
        if !add.contains(&target) && add.len() >= MAX_TRUST_PER_MEMBER {
            return false;
        }
        other.remove(&target);
        add.insert(target);
        true
    }

    fn blocked(&self, member: &PublicKey, author: &PublicKey) -> bool {
        self.trust
            .read()
            .unwrap()
            .get(member)
            .is_some_and(|t| t.block.contains(author))
    }

    /// The accounts whose inbox events the filter is holding back from a
    /// member (not decided either way yet), busiest first. None with the
    /// filter off.
    pub fn filtered_senders(
        &self,
        m: &Member,
        dismissed: &HashSet<EventId>,
    ) -> Option<Vec<Sender>> {
        if !self.wot_inbox() {
            return None;
        }
        let me = m.pubkey();
        let f = Filter::new()
            .pubkey(me)
            .kinds(INBOX_KINDS.iter().map(|k| Kind::from(*k)));
        let mut by: HashMap<PublicKey, Sender> = HashMap::new();
        let mut scanned = 0;
        // Tally inside the walk; keeping one event past the cap ends it.
        let _ = self.store.query(&f, 1, |ev, r| {
            scanned += 1;
            if scanned > MAX_FILTERED_SCAN {
                return true;
            }
            if dismissed.contains(&ev.id)
                || !self.wot_filtered(me, ev.pubkey)
                || replies_to_own_note(me, ev, |id| r.get(id).ok().flatten())
            {
                return false;
            }
            let s = by.entry(ev.pubkey).or_insert(Sender {
                pubkey: ev.pubkey,
                count: 0,
                last: 0,
                kind: 0,
                sample: String::new(),
            });
            s.count += 1;
            if ev.created_at.as_secs() > s.last {
                s.last = ev.created_at.as_secs();
                s.kind = ev.kind.as_u16();
                s.sample = ev.content.chars().take(140).collect();
            }
            false
        });
        let mut out: Vec<Sender> = by.into_values().collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
        Some(out)
    }

    /// "Your circle also follows": accounts followed by at least two of the
    /// member's follows but not by the member, with how many vouch for each,
    /// from stored follow lists. None when the member follows nobody.
    pub fn circle(&self, m: &Member) -> Option<Vec<(PublicKey, usize)>> {
        let me = m.pubkey();
        let mut deg1: Vec<PublicKey> = self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .map(|(_, f)| f.iter().copied().filter(|p| *p != me).collect())
            .unwrap_or_default();
        if deg1.is_empty() {
            return None;
        }
        deg1.sort_by_key(|p| p.to_hex());
        deg1.truncate(MAX_SUGGEST_SCAN);
        let is_d1: HashSet<PublicKey> = deg1.iter().copied().collect();
        let f = Filter::new().authors(deg1.clone()).kind(Kind::ContactList);
        let lists = self
            .store
            .query(&f, deg1.len() * 2, |_, _| true)
            .unwrap_or_default();
        let mut seen = HashSet::new();
        let mut vouch: HashMap<PublicKey, usize> = HashMap::new();
        for ev in lists.iter().filter(|e| seen.insert(e.pubkey)) {
            for t in ev.tags.iter().take(MAX_FOLLOW_TAGS) {
                let s = t.as_slice();
                if s.len() < 2 || s[0] != "p" {
                    continue;
                }
                if let Ok(pk) = PublicKey::from_hex(&s[1])
                    && pk != me
                    && !is_d1.contains(&pk)
                {
                    *vouch.entry(pk).or_default() += 1;
                }
            }
        }
        let mut out: Vec<(PublicKey, usize)> = vouch
            .into_iter()
            .filter(|(pk, v)| *v >= MIN_SUGGEST_VOUCH && !self.blocked(&me, pk))
            .collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_hex().cmp(&b.0.to_hex())));
        out.truncate(MAX_SUGGEST_KEEP);
        Some(out)
    }

    /// The "Your Circle" map: the member's best-connected follows and the
    /// accounts most of their follows follow, from stored follow lists. A
    /// node's score is how many of the member's follows follow it; `via`
    /// lists those follows. None when the member follows nobody.
    pub fn graph(&self, m: &Member) -> Option<CircleGraph> {
        let me = m.pubkey();
        let mut deg1: Vec<PublicKey> = self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .map(|(_, f)| f.iter().copied().filter(|p| *p != me).collect())
            .unwrap_or_default();
        if deg1.is_empty() {
            return None;
        }
        deg1.sort_by_key(|p| p.to_hex());
        let follows = deg1.len();
        deg1.truncate(MAX_SUGGEST_SCAN);
        let is_d1: HashSet<PublicKey> = deg1.iter().copied().collect();
        let f = Filter::new().authors(deg1.clone()).kind(Kind::ContactList);
        let lists = self
            .store
            .query(&f, deg1.len() * 2, |_, _| true)
            .unwrap_or_default();
        // Who among the member's follows follows each account.
        let mut via: HashMap<PublicKey, Vec<PublicKey>> = HashMap::new();
        let mut seen = HashSet::new();
        for ev in lists.iter().filter(|e| seen.insert(e.pubkey)) {
            let mut mine = HashSet::new();
            for t in ev.tags.iter().take(MAX_FOLLOW_TAGS) {
                let s = t.as_slice();
                if s.len() < 2 || s[0] != "p" {
                    continue;
                }
                if let Ok(pk) = PublicKey::from_hex(&s[1])
                    && pk != me
                    && pk != ev.pubkey
                    && mine.insert(pk)
                {
                    via.entry(pk).or_default().push(ev.pubkey);
                }
            }
        }
        let score = |pk: &PublicKey| via.get(pk).map_or(0, Vec::len);
        let rank = |a: &PublicKey, b: &PublicKey| {
            score(b)
                .cmp(&score(a))
                .then_with(|| a.to_hex().cmp(&b.to_hex()))
        };
        let mut inner = deg1.clone();
        inner.sort_by(rank);
        inner.truncate(GRAPH_INNER);
        let mut outer: Vec<PublicKey> = via
            .keys()
            .filter(|pk| {
                !is_d1.contains(pk) && score(pk) >= MIN_SUGGEST_VOUCH && !self.blocked(&me, pk)
            })
            .copied()
            .collect();
        let extended = outer.len();
        outer.sort_by(rank);
        outer.truncate(GRAPH_OUTER);
        let on_inner: HashSet<PublicKey> = inner.iter().copied().collect();
        let node = |pk: PublicKey, ring: u8| {
            let mut v = via.get(&pk).cloned().unwrap_or_default();
            // The follows on the map first, then the rest, each by key.
            v.sort_by_key(|p| (!on_inner.contains(p), p.to_hex()));
            GraphNode {
                pubkey: pk,
                ring,
                score: v.len(),
                via: v,
            }
        };
        let mut nodes: Vec<GraphNode> = inner.iter().map(|pk| node(*pk, 1)).collect();
        nodes.extend(outer.iter().map(|pk| node(*pk, 2)));
        Some(CircleGraph {
            follows,
            extended,
            nodes,
        })
    }

    /// How many of the member's follows the load found a follow list for.
    /// A load that found lists for under half the share the last one did
    /// most likely lost them (a store error, lists not fetched yet), and is
    /// refused: hiding someone real is worse than letting a stranger through
    /// for an hour. The set's size alone can't tell: unfollowing someone
    /// with a huge list rightly shrinks it, and a size guard would keep the
    /// old set until a restart.
    pub fn set_wot(&self, member: PublicKey, set: HashSet<u64>, cover: WotCover) -> bool {
        let mut wot = self.wot.write().unwrap();
        let mut covers = self.wot_cover.lock().unwrap();
        if cover.follows > 0 && cover.found == 0 {
            return false;
        }
        if let Some(prev) = covers.get(&member)
            && cover.follows > 0
            && prev.follows > 0
            // found/follows < (prev.found/prev.follows) / 2, without division
            && (cover.found as u128) * (prev.follows as u128) * 2
                < (prev.found as u128) * (cover.follows as u128)
        {
            return false;
        }
        covers.insert(member, cover);
        wot.insert(member, set);
        true
    }

    /// Drop the sets of people who are no longer members.
    pub fn retain_wot(&self, members: &[PublicKey]) {
        self.wot.write().unwrap().retain(|m, _| members.contains(m));
        self.wot_cover
            .lock()
            .unwrap()
            .retain(|m, _| members.contains(m));
    }

    /// Entitled and not an inbox event the web-of-trust filter hides, or
    /// fetched as context of a conversation the member is in. Every read
    /// path uses this, so REQ, live, COUNT and negentropy agree.
    fn visible(&self, m: &Member, ev: &Event, lookup: impl Fn(&EventId) -> Option<Event>) -> bool {
        if self.entitled(m, ev) {
            return !self.suppressed(m, ev, lookup);
        }
        // Context of a conversation the member is in. They asked for this
        // thread, so the WoT filter doesn't apply to it; their blocks do.
        !is_private(ev.kind.as_u16())
            && self.in_thread(m, &ev.id)
            && !(self.wot_inbox() && self.blocked(&m.pubkey(), &ev.pubkey))
    }

    /// Whether any of a connection's members may see `ev`.
    fn visible_any(
        &self,
        ms: &[Member],
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> bool {
        ms.iter().any(|m| self.visible(m, ev, &lookup))
    }

    /// An inbox event from outside the member's web of trust, as in Go torii:
    /// not from the member, a follow, or a follow of a follow, unless it is a
    /// direct reply to one of the member's own notes.
    fn suppressed(
        &self,
        m: &Member,
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> bool {
        let me = m.pubkey();
        if !self.wot_inbox() || !INBOX_KINDS.contains(&ev.kind.as_u16()) {
            return false;
        }
        // A block is the member's own decision: not even a reply gets past it.
        if ev.pubkey != me && self.blocked(&me, &ev.pubkey) {
            return true;
        }
        self.wot_filtered(me, ev.pubkey) && !replies_to_own_note(me, ev, lookup)
    }

    /// Whether the web-of-trust graph hides `author` from `me` and the
    /// member hasn't decided either way: not the member, not allowed or
    /// blocked, not a follow, and outside a loaded web of trust (Go's
    /// wotFiltered). The caller checks that the filter is on.
    fn wot_filtered(&self, me: PublicKey, author: PublicKey) -> bool {
        if author == me {
            return false;
        }
        if self
            .trust
            .read()
            .unwrap()
            .get(&me)
            .is_some_and(|t| t.allow.contains(&author) || t.block.contains(&author))
        {
            return false;
        }
        if self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .is_some_and(|(_, f)| f.contains(&author))
        {
            return false;
        }
        match self.wot.read().unwrap().get(&me) {
            None => false,
            Some(set) => !set.is_empty() && !set.contains(&wot_key(&author)),
        }
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    pub fn wot_inbox(&self) -> bool {
        self.wot_inbox.load(Ordering::Relaxed)
    }

    /// Turn the WoT inbox filter on or off (a settings change).
    pub fn set_wot_inbox(&self, on: bool) {
        self.wot_inbox.store(on, Ordering::Relaxed);
    }

    /// How many accounts are in `pk`'s web of trust (0 until it loads).
    pub fn wot_size(&self, pk: &PublicKey) -> usize {
        self.wot.read().unwrap().get(pk).map_or(0, HashSet::len)
    }

    /// A member's own numbers for the dashboard: follows, events they wrote,
    /// and their inbox as their view shows it and before the WoT filter.
    pub fn member_stats(&self, m: &Member) -> MemberStats {
        let me = m.pubkey();
        let following = self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .map_or(0, |(_, f)| f.iter().filter(|p| **p != me).count());
        let notes = self
            .store
            .count(&Filter::new().author(me), |_, _| true)
            .unwrap_or(0);
        let inbox = Filter::new()
            .kinds(INBOX_KINDS.iter().map(|k| Kind::from(*k)))
            .pubkey(me);
        let inbox_total = self.store.count(&inbox, |_, _| true).unwrap_or(0);
        let shown = if self.wot_inbox() {
            self.count(std::slice::from_ref(m), &inbox).unwrap_or(0)
        } else {
            inbox_total
        };
        MemberStats {
            following,
            notes,
            inbox: shown,
            inbox_total,
        }
    }

    /// How many events of `kind` the store holds (the owner's dashboard).
    pub fn count_kind(&self, kind: u16) -> usize {
        self.store
            .count(&Filter::new().kind(Kind::from(kind)), |_, _| true)
            .unwrap_or(0)
    }

    pub fn file_bytes(&self) -> u64 {
        self.store.file_bytes().unwrap_or(0)
    }

    /// The entitlement rule, as in Go torii's isolation.go: your own events,
    /// your follows' events, and inbox kinds (or gift wraps) that p-tag you.
    /// A NIP-04 DM is its author's and its recipients' alone: following its
    /// author doesn't show it to you, since even its ciphertext says who is
    /// writing to whom.
    pub fn entitled(&self, m: &Member, ev: &Event) -> bool {
        let me = m.pubkey();
        let k = ev.kind.as_u16();
        if AUTHOR_ONLY.contains(&k) {
            return ev.pubkey == me;
        }
        if ev.pubkey == me {
            return true;
        }
        // A wrap's author is a throwaway key: only the recipient counts.
        if is_gift_wrap(k) || k == NIP04_DM {
            return ev.tags.public_keys().any(|p| p == me);
        }
        if self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .is_some_and(|(_, f)| f.contains(&ev.pubkey))
        {
            return true;
        }
        if !INBOX_KINDS.contains(&k) {
            return false;
        }
        ev.tags.public_keys().any(|p| p == me)
    }

    /// Live delivery check: the same rules, plus NIP-40. `ms` are the members
    /// a connection authenticated as (NIP-42 allows several).
    pub fn can_serve(&self, ms: &[Member], ev: &Event) -> bool {
        !torii_store::expired(ev, Timestamp::now().as_secs())
            && self.visible_any(ms, ev, |id| self.store.get(id).ok().flatten())
    }

    /// The page size a REQ gets: the filter's limit, capped by torii's.
    pub fn page_limit(&self, filter: &Filter) -> usize {
        filter.limit.unwrap_or(self.max_limit).min(self.max_limit)
    }

    /// REQ. A by-id lookup of a public event passes through: the caller
    /// already holds the id (a thread parent, a quoted note). Private kinds
    /// (DMs, author-only data) never do.
    pub fn read(&self, ms: &[Member], filter: &Filter) -> Result<Vec<Event>> {
        if matches_nothing(filter) {
            return Ok(Vec::new());
        }
        let limit = self.page_limit(filter);
        let by_id = filter.ids.is_some();
        self.store.query(filter, limit, |e, r| {
            (by_id && !is_private(e.kind.as_u16()))
                || self.visible_any(ms, e, |id| r.get(id).ok().flatten())
        })
    }

    /// COUNT: exactly how many events a REQ would let these members see, so
    /// it can never reveal anything a REQ wouldn't.
    pub fn count(&self, ms: &[Member], filter: &Filter) -> Result<usize> {
        if matches_nothing(filter) {
            return Ok(0);
        }
        self.store.count(filter, |e, r| {
            self.visible_any(ms, e, |id| r.get(id).ok().flatten())
        })
    }

    /// NIP-77 items: the members' scoped view, unlimited.
    pub fn negentropy_items(&self, ms: &[Member], filter: &Filter) -> Result<Vec<(u64, [u8; 32])>> {
        if matches_nothing(filter) {
            return Ok(Vec::new());
        }
        Ok(self
            .store
            .query(filter, usize::MAX, |e, r| {
                self.visible_any(ms, e, |id| r.get(id).ok().flatten())
            })?
            .into_iter()
            .map(|e| (e.created_at.as_secs(), e.id.to_bytes()))
            .collect())
    }

    /// Whether an event is stored. For fetching only what's missing; never
    /// served from here.
    pub fn has(&self, id: &EventId) -> bool {
        self.store.get(id).ok().flatten().is_some()
    }

    /// Whether anything matches `filter`. Same use.
    pub fn query_any(&self, filter: &Filter) -> bool {
        self.store
            .query(filter, 1, |_, _| true)
            .is_ok_and(|v| !v.is_empty())
    }

    /// A member's own newest events of `kinds`, for re-reading their lists.
    pub fn own_events(&self, member: PublicKey, kinds: &[u16], limit: usize) -> Vec<Event> {
        let f = Filter::new()
            .author(member)
            .kinds(kinds.iter().map(|k| Kind::from(*k)));
        self.store.query(&f, limit, |_, _| true).unwrap_or_default()
    }

    /// (created_at, id) of up to `cap` stored events matching `filter`,
    /// unscoped: what torii already holds, for reconciling with a relay.
    pub fn local_ids(&self, filter: &Filter, cap: usize) -> Vec<(u64, [u8; 32])> {
        self.store
            .query(filter, cap, |_, _| true)
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.created_at.as_secs(), e.id.to_bytes()))
            .collect()
    }

    /// Save an event a member published (the gate has already checked who).
    pub fn save(&self, _by: &Member, ev: &Event) -> Saved {
        if torii_store::expired(ev, Timestamp::now().as_secs()) {
            return Saved::Rejected("invalid: event has expired".into());
        }
        if ev.kind.is_ephemeral() {
            return Saved::New;
        }
        match self.store_event(ev) {
            Ok(s) => s,
            Err(e) => Saved::Failed(e),
        }
    }

    /// Save an event fetched from another relay (already verified). True if
    /// it is new here, so live subscribers should get it.
    pub fn ingest(&self, ev: &Event) -> bool {
        matches!(self.ingest_outcome(ev), Ingested::New)
    }

    /// [`ingest`](Self::ingest), telling a store failure apart from an
    /// event that was already here or isn't kept.
    pub fn ingest_outcome(&self, ev: &Event) -> Ingested {
        if self.nearly_full.load(Ordering::Relaxed) {
            return Ingested::Failed("the store is nearly full".into());
        }
        if ev.kind.is_ephemeral()
            || torii_store::expired(ev, Timestamp::now().as_secs())
            || !self.worth_keeping(ev)
        {
            return Ingested::Skipped;
        }
        match self.store_event(ev) {
            Ok(Saved::New) => Ingested::New,
            Ok(_) => Ingested::Skipped,
            Err(e) if e.is_full() => {
                self.nearly_full.store(true, Ordering::Relaxed);
                Ingested::Failed(e.to_string())
            }
            Err(e) => {
                eprintln!("store: saving {}: {e}", ev.id);
                Ingested::Failed(e.to_string())
            }
        }
    }

    /// What another relay may make torii store. Upstream data is a
    /// stranger's: no bigger than a client may send, not dated in the
    /// future (it would sit at the top of every feed, and retention measures
    /// age from it), no gift wrap that no member can open, and no author-only
    /// kind of someone who isn't a member.
    fn worth_keeping(&self, ev: &Event) -> bool {
        let k = ev.kind.as_u16();
        let now = Timestamp::now().as_secs();
        if ev.created_at.as_secs() > now + MAX_FUTURE_SECS
            || ev.as_json().len() > crate::net::MAX_EVENT_BYTES
        {
            return false;
        }
        if is_gift_wrap(k) {
            return ev
                .tags
                .public_keys()
                .any(|pk| self.access.admit(pk).is_some());
        }
        // A DM no member wrote or receives is of no use to anyone here.
        if k == NIP04_DM {
            return self.access.admit(ev.pubkey).is_some()
                || ev
                    .tags
                    .public_keys()
                    .any(|pk| self.access.admit(pk).is_some());
        }
        !AUTHOR_ONLY.contains(&k) || self.access.admit(ev.pubkey).is_some()
    }

    /// Whether some member would see this event: the inbox's web-of-trust
    /// filter and blocks applied. Only those are worth fetching more for
    /// (what they point at, their conversation), so a stranger can't make
    /// torii fetch and store on their say-so.
    pub fn seen_by_a_member(&self, ev: &Event) -> bool {
        let ms: Vec<Member> = self
            .access
            .list()
            .into_iter()
            .filter_map(|pk| self.access.admit(pk))
            .collect();
        self.visible_any(&ms, ev, |id| self.store.get(id).ok().flatten())
    }

    /// Up to `limit` inbox events `author` sent `member`, newest first. When a
    /// member allows someone the WoT filter was hiding, these are what the
    /// filter kept torii from fetching more for.
    pub fn held_mentions(&self, member: PublicKey, author: PublicKey, limit: usize) -> Vec<Event> {
        let f = Filter::new()
            .author(author)
            .kinds(INBOX_KINDS.map(Kind::from))
            .pubkey(member);
        self.store.query(&f, limit, |_, _| true).unwrap_or_default()
    }

    fn store_event(&self, ev: &Event) -> Result<Saved> {
        if self.deleted(ev)? {
            return Ok(Saved::Rejected("blocked: deleted by its author".into()));
        }
        if ev.kind == Kind::EventDeletion {
            self.apply_deletion(ev)?;
        }
        self.save_checked(ev)
    }

    fn save_checked(&self, ev: &Event) -> Result<Saved> {
        Ok(match self.store.save(ev)? {
            torii_store::Saved::Stored { .. } => {
                self.note_follows(ev);
                Saved::New
            }
            torii_store::Saved::Duplicate => Saved::Duplicate("duplicate: already have this event"),
            torii_store::Saved::Superseded => {
                Saved::Duplicate("duplicate: a newer version is stored")
            }
        })
    }

    /// NIP-09: has the author asked to delete this event (by id, or by
    /// address at or after its time)?
    fn deleted(&self, ev: &Event) -> Result<bool> {
        if ev.kind == Kind::EventDeletion {
            return Ok(false);
        }
        let mine = Filter::new().author(ev.pubkey).kind(Kind::EventDeletion);
        if self
            .store
            .count(&tag_filter(mine.clone(), 'e', ev.id.to_hex()), |_, _| true)?
            > 0
        {
            return Ok(true);
        }
        if ev.kind.is_replaceable() || ev.kind.is_addressable() {
            let coord = format!(
                "{}:{}:{}",
                ev.kind.as_u16(),
                ev.pubkey.to_hex(),
                tag_value(ev, "d").unwrap_or("")
            );
            let f = tag_filter(mine, 'a', coord).since(ev.created_at);
            return Ok(self.store.count(&f, |_, _| true)? > 0);
        }
        Ok(false)
    }

    /// NIP-09: remove the author's own events named by `e` and `a` tags.
    /// Returns how many e-tagged events it removed.
    fn apply_deletion(&self, del: &Event) -> Result<usize> {
        let mut doomed = Vec::new();
        let mut by_id = 0;
        for tag in del.tags.iter() {
            let Some(value) = tag.content() else { continue };
            match tag.kind() {
                "e" => {
                    if let Ok(id) = EventId::from_hex(value)
                        && let Some(target) = self.store.get(&id)?
                        && target.pubkey == del.pubkey
                        && target.kind != Kind::EventDeletion
                    {
                        doomed.push(id);
                        by_id += 1;
                    }
                }
                "a" => {
                    let mut parts = value.splitn(3, ':');
                    let (Some(k), Some(p), d) =
                        (parts.next(), parts.next(), parts.next().unwrap_or(""))
                    else {
                        continue;
                    };
                    let (Ok(k), Ok(p)) = (k.parse::<u16>(), PublicKey::from_hex(p)) else {
                        continue;
                    };
                    if p != del.pubkey {
                        continue;
                    }
                    let f = tag_filter(
                        Filter::new().author(p).kind(Kind::from(k)),
                        'd',
                        d.to_string(),
                    )
                    .until(del.created_at);
                    doomed.extend(
                        self.store
                            .query(&f, usize::MAX, |_, _| true)?
                            .iter()
                            .map(|e| e.id),
                    );
                }
                _ => {}
            }
        }
        if !doomed.is_empty() {
            self.store.delete(&doomed)?;
        }
        Ok(by_id)
    }

    /// A member's own NIP-09 deletion from the dashboard: keep the tombstone
    /// and remove what it names that the member wrote. Returns how many
    /// e-tagged events went.
    pub fn delete_own(&self, del: &Event) -> Result<usize> {
        let n = self.apply_deletion(del)?;
        self.save_checked(del)?;
        Ok(n)
    }

    /// A member's own replaceable list (kind:3, 10002, 10050) signed in the
    /// dashboard: store it as if they had published it.
    pub fn save_own(&self, ev: &Event) -> Result<Saved> {
        self.store_event(ev)
    }

    /// One newest-first page of a member's inbox (events tagging them) or
    /// outbox (events they wrote), before `until`, as the dashboard lists
    /// them. Returns the events to show and the cursor for the next page (0
    /// when the store had no more). `hide` drops events from the page without
    /// moving the cursor back.
    pub fn event_page(
        &self,
        m: &Member,
        inbox: bool,
        until: Option<Timestamp>,
        limit: usize,
        hide: impl Fn(&Event, &dyn Fn(&Event) -> InboxVerdict) -> bool,
    ) -> Result<(Vec<Event>, u64)> {
        let me = m.pubkey();
        let mut f = if inbox {
            Filter::new()
                .pubkey(me)
                .kinds(INBOX_KINDS.iter().map(|k| Kind::from(*k)))
        } else {
            Filter::new().author(me)
        };
        if let Some(u) = until {
            f = f.until(u);
        }
        let page = self.store.query(&f, limit, |_, _| true)?;
        let next = match page.last() {
            Some(last) if page.len() == limit && last.created_at.as_secs() > 0 => {
                last.created_at.as_secs() - 1
            }
            _ => 0,
        };
        let verdict = |ev: &Event| self.inbox_verdict(m, ev);
        let shown = page.into_iter().filter(|ev| !hide(ev, &verdict)).collect();
        Ok((shown, next))
    }

    /// What the WoT filter makes of an inbox event for this member.
    pub fn inbox_verdict(&self, m: &Member, ev: &Event) -> InboxVerdict {
        if !self.wot_inbox() {
            return InboxVerdict::Shown;
        }
        let me = m.pubkey();
        if ev.pubkey != me && self.blocked(&me, &ev.pubkey) {
            InboxVerdict::Blocked
        } else if self.suppressed(m, ev, |id| self.store.get(id).ok().flatten()) {
            InboxVerdict::Hidden
        } else if self.wot_filtered(me, ev.pubkey) {
            // Outside the web of trust, but a reply to one of the member's notes.
            InboxVerdict::Reply
        } else {
            InboxVerdict::Shown
        }
    }

    /// A member's own bookmark, pin and curation lists, raw, so the dashboard
    /// can decrypt their private entries.
    pub fn member_lists(&self, m: &Member, kinds: &[u16]) -> Result<Vec<Event>> {
        let f = Filter::new()
            .author(m.pubkey())
            .kinds(kinds.iter().map(|k| Kind::from(*k)));
        self.store.query(&f, 256, |_, _| true)
    }

    /// Every event a member may export, newest first, page by page: their
    /// own (`full` false) or everything they can read (`full` true), with
    /// gift wraps addressed to them only when `dms`. `sink` returns false to
    /// stop.
    pub fn export(
        &self,
        m: &Member,
        full: bool,
        dms: bool,
        mut sink: impl FnMut(&Event) -> bool,
    ) -> Result<()> {
        const PAGE: usize = 2000;
        let me = m.pubkey();
        let mut walk = |base: Filter, keep: &dyn Fn(&Event, &Reader) -> bool| -> Result<bool> {
            let mut until: Option<Timestamp> = None;
            let mut edge: HashSet<EventId> = HashSet::new();
            loop {
                let mut f = base.clone();
                if let Some(u) = until {
                    f = f.until(u);
                }
                let page = self.store.query(&f, PAGE, |e, r| keep(e, r))?;
                let Some(oldest) = page.last().map(|e| e.created_at) else {
                    return Ok(true);
                };
                let mut next_edge = HashSet::new();
                for ev in &page {
                    if ev.created_at == oldest {
                        next_edge.insert(ev.id);
                    }
                    if edge.contains(&ev.id) {
                        continue;
                    }
                    if !sink(ev) {
                        return Ok(false);
                    }
                }
                if page.len() < PAGE {
                    return Ok(true);
                }
                if until == Some(oldest) {
                    // A whole page in one second: step past it.
                    if oldest.as_secs() <= 1 {
                        return Ok(true);
                    }
                    until = Some(Timestamp::from(oldest.as_secs() - 1));
                    edge.clear();
                } else {
                    until = Some(oldest);
                    edge = next_edge;
                }
            }
        };
        if full {
            walk(Filter::new(), &|e, r| {
                (dms || e.kind.as_u16() != GIFT_WRAP)
                    && self.visible(m, e, |id| r.get(id).ok().flatten())
            })?;
            return Ok(());
        }
        if !walk(Filter::new().author(me), &|e, _| {
            e.kind.as_u16() != GIFT_WRAP
        })? {
            return Ok(());
        }
        if dms {
            walk(
                Filter::new().kind(Kind::from(GIFT_WRAP)).pubkey(me),
                &|_, _| true,
            )?;
        }
        Ok(())
    }

    /// Display names and pictures from the newest stored kind:0 of each key.
    /// Store only: unknown keys are left out.
    pub fn profile_cards(&self, pks: &[PublicKey]) -> HashMap<PublicKey, Metadata> {
        let mut out = HashMap::new();
        if pks.is_empty() {
            return out;
        }
        let f = Filter::new().authors(pks.to_vec()).kind(Kind::Metadata);
        for ev in self
            .store
            .query(&f, pks.len() * 4, |_, _| true)
            .unwrap_or_default()
        {
            out.entry(ev.pubkey)
                .or_insert_with(|| Metadata::from_json(&ev.content).unwrap_or_default());
        }
        out
    }

    /// The newest replaceable event of `kind` by `pk`, whoever they are. For
    /// relay lists and DM relay lists, which are public routing data; never
    /// served to a connection from here.
    pub fn latest(&self, pk: PublicKey, kind: Kind) -> Option<Event> {
        let f = Filter::new().author(pk).kind(kind);
        match self.store.query(&f, 1, |_, _| true) {
            Ok(mut evs) => evs.pop(),
            Err(e) => {
                eprintln!("store: reading kind {} of {pk}: {e}", kind.as_u16());
                None
            }
        }
    }

    // Retention. These return ids, authors and times, never events, so they
    // can't serve anything to a connection.

    /// A page of `kind` for the prune walk, from the kind index alone.
    pub fn retention_page(&self, kind: Kind, from: Cursor, limit: usize) -> Result<Vec<Stub>> {
        self.store.kind_page(kind, from, limit)
    }

    pub fn delete_ids(&self, ids: &[EventId]) -> Result<usize> {
        self.store.delete(ids)
    }

    /// The event ids members' bookmark, pin and curation lists point at, kept
    /// past their window. At most `cap` lists are read.
    pub fn listed_ids(
        &self,
        members: &[PublicKey],
        kinds: &[u16],
        cap: usize,
    ) -> Result<(HashSet<EventId>, bool)> {
        if members.is_empty() {
            return Ok((HashSet::new(), false));
        }
        let f = Filter::new()
            .authors(members.to_vec())
            .kinds(kinds.iter().map(|k| Kind::from(*k)));
        let lists = self.store.query(&f, cap, |_, _| true)?;
        let ids = lists
            .iter()
            .flat_map(|l| l.tags.iter())
            .filter(|t| t.kind() == "e")
            .filter_map(|t| t.content().and_then(|v| EventId::from_hex(v).ok()))
            .collect();
        Ok((ids, lists.len() >= cap))
    }

    pub fn used_bytes(&self) -> Result<u64> {
        self.store.used_bytes()
    }

    /// The LMDB map size: saves fail once the used pages reach it.
    pub fn map_bytes(&self) -> u64 {
        self.store.map_bytes()
    }

    pub fn compact(&self, floor_bytes: u64, min_free: f64) -> Result<Option<(u64, u64)>> {
        self.store.compact(floor_bytes, min_free)
    }

    /// Load members' follow lists from the store (at startup).
    /// Change who the members are. Their follow lists come from the store
    /// at once: a new member's kind 3 is usually stored already (torii keeps
    /// the follow lists of everyone members follow), so waiting for a new one
    /// to arrive would leave them without a feed. A removed member's list is
    /// dropped, so a re-added one starts fresh.
    pub fn set_members(&self, keys: Vec<PublicKey>) {
        self.access.set(keys.iter().copied());
        let keep: HashSet<PublicKey> = keys.into_iter().collect();
        self.follows
            .write()
            .unwrap()
            .retain(|pk, _| keep.contains(pk));
        self.load_follows();
    }

    pub fn load_follows(&self) {
        let members = self.access.list();
        if members.is_empty() {
            return;
        }
        let f = Filter::new().authors(members).kind(Kind::ContactList);
        match self.store.query(&f, usize::MAX, |_, _| true) {
            Ok(lists) => lists.iter().for_each(|ev| self.note_follows(ev)),
            Err(e) => eprintln!("store: loading follow lists: {e}"),
        }
    }

    /// Record a kind:3 if it's a member's and newer than what we have.
    fn note_follows(&self, ev: &Event) {
        if ev.kind != Kind::ContactList || self.access.admit(ev.pubkey).is_none() {
            return;
        }
        let mut f = self.follows.write().unwrap();
        if f.get(&ev.pubkey)
            .is_some_and(|(ts, _)| *ts >= ev.created_at)
        {
            return;
        }
        let set: HashSet<PublicKey> = ev.tags.public_keys().collect();
        f.insert(ev.pubkey, (ev.created_at, set));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> (View, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "torii-scope-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let store = Store::open(&dir, 1 << 24).unwrap();
        (View::new(store, Access::default(), 500, true), dir)
    }

    #[test]
    fn a_failed_wot_load_keeps_the_last_good_one() {
        let (v, dir) = view();
        let m = Keys::generate().public_key();
        let set = |n: u64| (0..n).collect::<HashSet<u64>>();
        let cover = |follows, found| WotCover { follows, found };
        assert!(
            !v.set_wot(m, set(0), cover(10, 0)),
            "a load that found no follow list at all should be refused"
        );
        assert!(v.set_wot(m, set(100_000), cover(10, 10)));
        assert!(
            !v.set_wot(m, set(40_000), cover(10, 4)),
            "a load that lost most follow lists was accepted"
        );
        // Unfollowing someone with a huge list: everything found, the set
        // much smaller. Accepted.
        assert!(v.set_wot(m, set(1_000), cover(9, 9)));
        assert_eq!(v.wot.read().unwrap()[&m].len(), 1_000);
        // Following nobody hides nothing.
        assert!(v.set_wot(m, set(0), cover(0, 0)));
        v.retain_wot(&[]);
        assert!(v.wot.read().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
