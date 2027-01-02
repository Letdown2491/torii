//! Per-member scoping over the store. Connection code reads only through
//! [`View`], and every `View` read takes a [`Member`], which only
//! [`Access::admit`] can create. The store itself is private to this module,
//! so an unscoped read from a connection is a compile error: REQ, live
//! delivery, COUNT and negentropy all go through `entitled`.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use nostr::prelude::*;

mod archive;
mod bans;
mod mutes;
mod public;
mod threads;
mod vanish;
mod wot;

pub use bans::MAX_REASON;
pub use public::{Inbound, PUBLIC_LIMIT};
pub use wot::TrustMode;

use crate::kinds;
use crate::util::Shared as _;
use torii_store::{Cursor, Entry, Limits, Part, Reader, Store, Stub};
pub use vanish::VanishSetup;

/// Event bodies one REQ or COUNT may read. A filter that matches a large
/// part of the store but little a member may see would otherwise hold a
/// reader for the whole store; past this, a REQ ends with a plain EOSE (no
/// NIP-67 "finish") and a COUNT is marked approximate.
pub const SCAN_BUDGET: usize = 100_000;

/// Index entries one COUNT may pass. Most of a count is settled from the
/// indexes, which cost far less than a body, but a filter that matches
/// much of the store still walks it all. Past this, the count is marked
/// approximate.
pub const COUNT_ENTRIES: usize = 2_000_000;

/// Events one negentropy session may cover, event bodies it may read to
/// find them, and index entries it may pass. A bigger sync goes in parts
/// (by time range, say).
pub const NEG_MAX: usize = 500_000;
pub const NEG_BUDGET: usize = 2_000_000;
pub const NEG_ENTRIES: usize = 8_000_000;

/// How far ahead of the clock an event from another relay may be dated.
const MAX_FUTURE_SECS: u64 = 15 * 60;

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
        *self.members.writing() = keys.into_iter().collect();
    }

    pub fn list(&self) -> Vec<PublicKey> {
        self.members.reading().iter().copied().collect()
    }

    /// Re-checked on every message, so a ban applies to open connections too.
    pub fn admit(&self, pk: PublicKey) -> Option<Member> {
        self.members.reading().contains(&pk).then_some(Member(pk))
    }
}

/// The duplicate reason for a replaceable event older than the stored one.
pub const SUPERSEDED: &str = "duplicate: a newer version is stored";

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

/// A store error where the caller can only go on with nothing: an event that
/// can't be read counts as absent (so it is never shown), and a count as 0.
/// Logged, at most once a second, so a failing store is visible without
/// flooding the log.
fn or_log<T: Default>(what: &str, r: Result<T>) -> T {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    r.unwrap_or_else(|e| {
        let now = Timestamp::now().as_secs();
        if LAST.swap(now, Ordering::Relaxed) != now {
            tracing::warn!("store: {what} failed: {e}");
        }
        T::default()
    })
}

/// What the visibility rule reads of an event. A body shows all of it; an
/// index entry shows its id, and its kind and author where the index walked
/// holds them, but no tags. Each answers None where it can't say.
trait Facts {
    fn id(&self) -> EventId;
    fn created_at(&self) -> Timestamp;
    fn kind(&self) -> Option<u16>;
    fn author(&self) -> Option<PublicKey>;
    /// The keys its p-tags name.
    fn tagged(&self) -> Option<Vec<PublicKey>>;
    /// Whether a p-tag names `pk`.
    fn tags_name(&self, pk: &PublicKey) -> Option<bool>;
    /// Whether it replies to one of `me`'s notes or comments.
    fn replies_to_own_note(&self, me: PublicKey) -> Option<bool>;
}

/// An event's body, and a lookup for the events it refers to.
struct Body<'a, L> {
    ev: &'a Event,
    lookup: L,
}

impl<'a> Body<'a, fn(&EventId) -> Option<Event>> {
    /// A body whose references are never looked up.
    fn of(ev: &'a Event) -> Self {
        Body {
            ev,
            lookup: |_| None,
        }
    }
}

impl<L: Fn(&EventId) -> Option<Event>> Facts for Body<'_, L> {
    fn id(&self) -> EventId {
        self.ev.id
    }
    fn created_at(&self) -> Timestamp {
        self.ev.created_at
    }
    fn tagged(&self) -> Option<Vec<PublicKey>> {
        Some(self.ev.tags.public_keys().collect())
    }
    fn kind(&self) -> Option<u16> {
        Some(self.ev.kind.as_u16())
    }
    fn author(&self) -> Option<PublicKey> {
        Some(self.ev.pubkey)
    }
    fn tags_name(&self, pk: &PublicKey) -> Option<bool> {
        Some(self.ev.tags.public_keys().any(|p| p == *pk))
    }
    fn replies_to_own_note(&self, me: PublicKey) -> Option<bool> {
        Some(replies_to_own_note(me, self.ev, &self.lookup))
    }
}

/// The p-tags and e-tags the rule may ask about are in the body only. A
/// p-tag the entry was found under would do for most events, but not for
/// one whose p-tag doesn't parse as a key, so the body decides.
impl Facts for Entry<'_> {
    fn id(&self) -> EventId {
        Entry::id(self)
    }
    fn created_at(&self) -> Timestamp {
        self.created_at
    }
    fn tagged(&self) -> Option<Vec<PublicKey>> {
        None
    }
    fn kind(&self) -> Option<u16> {
        self.kind
    }
    fn author(&self) -> Option<PublicKey> {
        self.author
    }
    fn tags_name(&self, _: &PublicKey) -> Option<bool> {
        None
    }
    fn replies_to_own_note(&self, _: PublicKey) -> Option<bool> {
        // Only notes and comments reply, so for any other kind the kind
        // alone says no.
        match self.kind {
            Some(k) if !kinds::is_threadable(k) => Some(false),
            _ => None,
        }
    }
}

/// A note or comment whose e-tags name one of `me`'s notes or comments.
fn replies_to_own_note(
    me: PublicKey,
    ev: &Event,
    lookup: impl Fn(&EventId) -> Option<Event>,
) -> bool {
    if !kinds::is_threadable(ev.kind.as_u16()) {
        return false;
    }
    let mut parents: Vec<EventId> = Vec::new();
    for id in ev
        .tags
        .iter()
        .filter(|t| t.kind() == "e")
        .filter_map(|t| t.content().and_then(|v| EventId::from_hex(v).ok()))
    {
        if parents.len() == MAX_PARENTS {
            break;
        }
        if !parents.contains(&id) {
            parents.push(id);
        }
    }
    parents.iter().any(|id| {
        lookup(id)
            .is_some_and(|parent| parent.pubkey == me && kinds::is_threadable(parent.kind.as_u16()))
    })
}

/// The e-tags [`replies_to_own_note`] looks up, at most: a NIP-10 reply
/// needs two (its root and its parent), and each is a store read.
const MAX_PARENTS: usize = 16;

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

#[derive(Clone, Copy)]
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
    /// `max_query_limit`, set live by a settings change.
    max_limit: std::sync::atomic::AtomicUsize,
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
    /// With public mode on, the members who opted in (see public.rs).
    public: RwLock<Option<std::sync::Arc<HashSet<PublicKey>>>>,
    /// Each member's mute list (see mutes.rs).
    mutes: RwLock<HashMap<PublicKey, mutes::Mutes>>,
    /// Requests to vanish (see vanish.rs).
    vanish_setup: vanish::Setup,
    vanished: RwLock<vanish::Vanished>,
    /// The owner's ban lists (see bans.rs), and where they're saved.
    bans: RwLock<bans::Bans>,
    bans_file: bans::File,
    /// Per member, replies and comments torii fetched for conversations the
    /// member is in: readable by that member though not entitled. Replaced,
    /// never changed in place, so a read takes one snapshot.
    threads: RwLock<HashMap<PublicKey, std::sync::Arc<HashSet<EventId>>>>,
    threads_dirty: std::sync::atomic::AtomicBool,
    /// Set while the store is past [`FETCH_STOP`] of its map: fetched events
    /// are dropped, so members' saves and retention's deletes (writes too,
    /// in LMDB) keep the last of the room.
    nearly_full: AtomicBool,
    /// Each member's last [`View::member_stats`], and when it was taken.
    stats: std::sync::Mutex<HashMap<PublicKey, (std::time::Instant, MemberStats)>>,
}

/// A client's answer for an event a request to vanish decided.
fn vanish_answer(g: vanish::Gate) -> Saved {
    match g {
        // Acted on, and sent on to the member's relays like any post.
        vanish::Gate::Vanished => Saved::New,
        vanish::Gate::Invalid(why) | vanish::Gate::Unsaved(why) => Saved::Rejected(why),
        vanish::Gate::Refused => {
            Saved::Rejected("blocked: its author asked this relay to erase them".into())
        }
    }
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

/// Thread-context ids kept per member.
const MAX_THREAD_IDS_PER_MEMBER: usize = 50_000;
/// The most index cursors [`Scope::parts`] opens for a member's follows
/// (one per author) when a filter names no kinds. Past it, walking the
/// filter's own index is cheaper than opening them all.
const MAX_PART_CURSORS: usize = 5_000;
/// Up to this many author and kind cursors, [`Scope::parts`] reads each
/// author's own index rather than a kind's whole index, or the member's
/// tags.
const FEW_CURSORS: usize = 64;

/// A member's manual overrides of the WoT inbox filter: an allowed key is
/// always shown, a blocked one always hidden. They apply while the filter is
/// on.
#[derive(Default, Clone)]
struct Trust {
    allow: HashSet<PublicKey>,
    block: HashSet<PublicKey>,
}

/// trustoverrides.json (0.38's format), keyed by member hex.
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
/// vouches an account needs.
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
            max_limit: std::sync::atomic::AtomicUsize::new(max_limit),
            wot_inbox: AtomicBool::new(wot_inbox),
            wot: RwLock::default(),
            wot_cover: std::sync::Mutex::default(),
            trust: RwLock::default(),
            mutes: RwLock::default(),
            vanish_setup: std::sync::OnceLock::new(),
            vanished: RwLock::default(),
            bans: RwLock::default(),
            bans_file: std::sync::Mutex::default(),
            public: RwLock::default(),
            threads: RwLock::default(),
            threads_dirty: std::sync::atomic::AtomicBool::new(false),
            nearly_full: AtomicBool::new(false),
            stats: std::sync::Mutex::default(),
        }
    }

    /// The most events one REQ filter gets (`max_query_limit`).
    pub fn max_limit(&self) -> usize {
        self.max_limit.load(Ordering::Relaxed)
    }

    /// Take a new `max_query_limit`, for the next query on.
    pub fn set_max_limit(&self, n: usize) {
        self.max_limit.store(n, Ordering::Relaxed);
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
                tracing::warn!(
                    "store: {} MB used of a {} MB map; not storing fetched events until retention frees room. Raise map_size_gb or lower global_max_gb.",
                    used >> 20,
                    self.store.map_bytes() >> 20
                );
            } else {
                tracing::info!("store: back under the map's limit; storing fetched events again");
            }
        }
        Ok(used)
    }

    /// Entitled and not an inbox event the web-of-trust filter hides, or
    /// fetched as context of a conversation the member is in; never from an
    /// account the member muted. Every read
    /// path uses this, so REQ, live, COUNT and negentropy agree.
    fn visible(&self, m: &Member, ev: &Event, lookup: impl Fn(&EventId) -> Option<Event>) -> bool {
        self.visible_by(m, &Body { ev, lookup }).unwrap_or(false)
    }

    /// [`Self::visible`] from what `ev` shows: None if that isn't enough.
    /// The one rule for bodies and index entries alike.
    fn visible_by(&self, m: &Member, ev: &impl Facts) -> Option<bool> {
        let me = m.pubkey();
        // What an unfinished erase will remove is already gone.
        if self.vanishing(ev)? {
            return Some(false);
        }
        let (k, author) = (ev.kind()?, ev.author()?);
        // A mute is the member's own decision, filter on or off.
        if self.mute_hides(&me, &author, k) {
            return Some(false);
        }
        if self.entitled_by(m, ev, k, author)? {
            return self.suppressed_by(m, ev, k, author).map(|s| !s);
        }
        // Context of a conversation the member is in. They asked for this
        // thread, so the WoT filter doesn't apply to it; their blocks do.
        Some(
            !kinds::is_private(k)
                && self.in_thread(m, &ev.id())
                && !(self.wot_inbox() && self.blocked(&me, &author)),
        )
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

    /// [`Self::visible_any`] from an index entry: None if some member's
    /// answer needs the body (and none sees it from the entry alone).
    fn visible_any_by(&self, ms: &[Member], e: &Entry) -> Option<bool> {
        let mut unsure = false;
        for m in ms {
            match self.visible_by(m, e) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => unsure = true,
            }
        }
        (!unsure).then_some(false)
    }

    /// An inbox event from outside the member's web of trust:
    /// not from the member, a follow, or a follow of a follow, unless it is a
    /// direct reply to one of the member's own notes.
    fn suppressed(
        &self,
        m: &Member,
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> bool {
        let (k, author) = (ev.kind.as_u16(), ev.pubkey);
        self.suppressed_by(m, &Body { ev, lookup }, k, author)
            .unwrap_or(false)
    }

    fn suppressed_by(
        &self,
        m: &Member,
        ev: &impl Facts,
        k: u16,
        author: PublicKey,
    ) -> Option<bool> {
        let me = m.pubkey();
        if !self.wot_inbox() || !kinds::is_inbox(k) {
            return Some(false);
        }
        // A block is the member's own decision: not even a reply gets past it.
        if author != me && self.blocked(&me, &author) {
            return Some(true);
        }
        if !self.wot_filtered(me, author) {
            return Some(false);
        }
        ev.replies_to_own_note(me).map(|r| !r)
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    /// How many events of `kind` the store holds (the owner's dashboard).
    pub fn count_kind(&self, kind: u16) -> usize {
        or_log(
            "count",
            self.store.count(&Filter::new().kind(Kind::from(kind))),
        )
    }

    pub fn file_bytes(&self) -> u64 {
        or_log("file_bytes", self.store.file_bytes())
    }

    /// The entitlement rule: your own events,
    /// your follows' events, and inbox kinds (or gift wraps) that p-tag you.
    /// A NIP-04 DM is its author's and its recipients' alone: following its
    /// author doesn't show it to you, since even its ciphertext says who is
    /// writing to whom.
    pub fn entitled(&self, m: &Member, ev: &Event) -> bool {
        let body = Body {
            ev,
            lookup: |_: &EventId| None,
        };
        self.entitled_by(m, &body, ev.kind.as_u16(), ev.pubkey)
            .unwrap_or(false)
    }

    /// [`Self::entitled`] from what `ev` shows (its kind is `k` and its
    /// author `author`): None where it takes the tags.
    fn entitled_by(&self, m: &Member, ev: &impl Facts, k: u16, author: PublicKey) -> Option<bool> {
        let me = m.pubkey();
        if kinds::is_author_only(k) {
            return Some(author == me);
        }
        if author == me {
            return Some(true);
        }
        // A wrap's author is a throwaway key: only the recipient counts.
        if kinds::is_dm(k) {
            return ev.tags_name(&me);
        }
        if self
            .follows
            .reading()
            .get(&me)
            .is_some_and(|(_, f)| f.contains(&author))
        {
            return Some(true);
        }
        if !kinds::is_inbox(k) {
            return Some(false);
        }
        ev.tags_name(&me)
    }

    /// Live delivery check: the same rules, plus NIP-40. `ms` are the members
    /// a connection authenticated as (NIP-42 allows several).
    pub fn can_serve(&self, ms: &[Member], ev: &Event) -> bool {
        !torii_store::expired(ev, Timestamp::now().as_secs())
            && self.visible_any(ms, ev, |id| or_log("get", self.store.get(id)))
    }

    /// The page size a REQ gets: the filter's limit, capped by torii's.
    pub fn page_limit(&self, filter: &Filter) -> usize {
        let max = self.max_limit();
        filter.limit.unwrap_or(max).min(max)
    }

    /// The parts of the store a member's matches can be in, for a filter
    /// that names no ids or tags: `{"kinds":[1]}`, or a feed of authors.
    /// The store would otherwise read every event the filter's index finds
    /// and the scope throw away those the member may not see, which for a
    /// member who follows few of the authors is nearly all of them. A
    /// member sees their own and their follows' events, inbox kinds and DMs
    /// that tag them, and the threads they opened: each is one part,
    /// through its own index. Empty (the filter itself) for any other
    /// filter, or when the follows would open more cursors than walking
    /// the filter's index costs.
    fn parts(&self, ms: &[Member], f: &Filter) -> Vec<Part> {
        if f.ids.is_some() || !f.generic_tags.is_empty() {
            return Vec::new();
        }
        let mut mine: HashSet<PublicKey> = ms.iter().map(Member::pubkey).collect();
        {
            let follows = self.follows.reading();
            for m in ms {
                if let Some((_, f)) = follows.get(&m.pubkey()) {
                    mine.extend(f.iter().copied());
                }
            }
        }
        let cursors = |n: usize| n * f.kinds.as_ref().map_or(1, |k| k.len());
        let mut out = Vec::new();
        // Whom the other parts must still cover: everyone, or the named
        // authors the member doesn't follow.
        let strangers: Option<Vec<PublicKey>> = match &f.authors {
            Some(named) => {
                let (followed, others): (Vec<PublicKey>, Vec<PublicKey>) =
                    named.iter().partition(|p| mine.contains(p));
                if !followed.is_empty() {
                    let mut own = f.clone();
                    own.authors = Some(followed.into_iter().collect());
                    out.push(Part::new(own));
                }
                if others.is_empty() {
                    return out;
                }
                Some(others)
            }
            None => {
                if cursors(mine.len()) <= FEW_CURSORS
                    || (f.kinds.is_none() && mine.len() <= MAX_PART_CURSORS)
                {
                    // A cursor on each author's own index. Cheaper than
                    // the kinds' whole index for a member who follows
                    // few, and the only way for any kind: the time index
                    // doesn't hold authors.
                    let mut own = f.clone();
                    own.authors = Some(mine.into_iter().collect());
                    out.push(Part::new(own));
                } else if f.kinds.is_some() {
                    // Walk the kinds' index as the filter would, passing
                    // over strangers' events by the author it holds.
                    out.push(Part {
                        filter: f.clone(),
                        authors: Some(std::sync::Arc::new(mine)),
                        ids: None,
                    });
                } else {
                    return Vec::new();
                }
                None
            }
        };
        // The filter the remaining parts narrow: the original, or only its
        // authors the member doesn't follow.
        let rest = {
            let mut g = f.clone();
            if let Some(s) = strangers {
                g.authors = Some(s.into_iter().collect());
            }
            g
        };

        // Addressed to them: inbox kinds and DMs that p-tag a member.
        let addressed = kinds::INBOX
            .into_iter()
            .chain([kinds::NIP04_DM, kinds::GIFT_WRAP])
            .map(Kind::from)
            .filter(|k| f.kinds.as_ref().is_none_or(|ks| ks.contains(k)));
        let mut tagged = rest.clone();
        tagged.kinds = Some(addressed.collect());
        // Many named authors would make the store walk each one's notes:
        // walk what tags the member instead, which the filter then narrows
        // to those authors.
        if tagged
            .authors
            .as_ref()
            .is_some_and(|a| a.len() > FEW_CURSORS)
        {
            tagged.authors = None;
        }
        if tagged.kinds.as_ref().is_some_and(|k| !k.is_empty()) {
            // The filter has no tags of its own, so this sets #p.
            out.push(Part::new(tagged.pubkeys(ms.iter().map(Member::pubkey))));
        }

        // Threads they opened, checked by id from the filter's own index.
        let threads = self.threads.reading();
        let mut sets = ms
            .iter()
            .filter_map(|m| threads.get(&m.pubkey()))
            .filter(|s| !s.is_empty());
        let ids = match (sets.next(), sets.next()) {
            (None, _) => None,
            (Some(one), None) => Some(one.clone()),
            (Some(one), Some(two)) => {
                let mut all: HashSet<EventId> = one.iter().chain(two.iter()).copied().collect();
                for s in sets {
                    all.extend(s.iter().copied());
                }
                Some(std::sync::Arc::new(all))
            }
        };
        if let Some(ids) = ids {
            out.push(Part {
                filter: rest,
                authors: None,
                ids: Some(ids),
            });
        }
        out
    }

    /// REQ. A by-id lookup of a public event passes through: the caller
    /// already holds the id (a thread parent, a quoted note). Private kinds
    /// (DMs, author-only data) never do.
    /// Each event comes as the JSON it is stored as, ready to send. True
    /// with them if the scan stopped at [`SCAN_BUDGET`], so there may be
    /// more.
    ///
    /// One answer per filter, all from one snapshot of the store (one read
    /// transaction).
    pub fn read_all<'f>(
        &self,
        ms: &[Member],
        filters: impl IntoIterator<Item = &'f Filter>,
    ) -> Result<Vec<(Vec<String>, bool)>> {
        self.store.reading(|r| {
            filters
                .into_iter()
                .map(|f| self.read_in(r, ms, f))
                .collect()
        })
    }

    fn read_in(&self, r: &Reader, ms: &[Member], filter: &Filter) -> Result<(Vec<String>, bool)> {
        if matches_nothing(filter) {
            return Ok((Vec::new(), false));
        }
        let limit = self.page_limit(filter);
        let by_id = filter.ids.is_some();
        let parts = self.parts(ms, filter);
        r.query_json(filter, &parts, limit, SCAN_BUDGET, |e, r| {
            (by_id
                && !kinds::is_private(e.kind.as_u16())
                && self.vanishing(&Body::of(e)) != Some(true))
                || self.visible_any(ms, e, |id| or_log("get", r.get(id)))
        })
    }

    /// COUNT: exactly how many events a REQ would let these members see, so
    /// it can never reveal anything a REQ wouldn't.
    /// True with the count if the scan stopped at [`SCAN_BUDGET`], so it is
    /// a lower bound.
    ///
    /// Counted from the indexes where they show enough: the kind and author
    /// of most entries settle the rule, so only events whose answer takes
    /// the tags (DMs, and inbox kinds from accounts the member doesn't
    /// follow), or that were found through the tag or time index, which
    /// don't hold the author, are read.
    pub fn count(&self, ms: &[Member], filter: &Filter) -> Result<(usize, bool)> {
        if matches_nothing(filter) {
            return Ok((0, false));
        }
        let parts = self.parts(ms, filter);
        let limits = Limits {
            entries: COUNT_ENTRIES,
            bodies: SCAN_BUDGET,
        };
        self.store.count_within(
            filter,
            &parts,
            limits,
            |e| self.visible_any_by(ms, e),
            |e, r| self.visible_any(ms, e, |id| or_log("get", r.get(id))),
        )
    }

    /// NIP-77 items: the members' scoped view, settled from the indexes
    /// where they can be, as [`Self::count`] is.
    /// None if there are more than [`NEG_MAX`], or finding them would read
    /// more than [`NEG_BUDGET`] bodies or pass more than [`NEG_ENTRIES`]
    /// index entries: the client should sync in parts.
    pub fn negentropy_items(
        &self,
        ms: &[Member],
        filter: &Filter,
    ) -> Result<Option<Vec<torii_store::IdAt>>> {
        if matches_nothing(filter) {
            return Ok(Some(Vec::new()));
        }
        let parts = self.parts(ms, filter);
        let limits = Limits {
            entries: NEG_ENTRIES,
            bodies: NEG_BUDGET,
        };
        let (items, cut) = self.store.query_ids(
            filter,
            &parts,
            NEG_MAX,
            limits,
            |e| self.visible_any_by(ms, e),
            |e, r| self.visible_any(ms, e, |id| or_log("get", r.get(id))),
        )?;
        Ok((!cut).then_some(items))
    }

    /// Whether an event is stored. For fetching only what's missing; never
    /// served from here.
    pub fn has(&self, id: &EventId) -> bool {
        or_log("get", self.store.get(id)).is_some()
    }

    /// One of a member's own events, by id, to send on again. Never served
    /// to a connection from here.
    pub fn own_event(&self, member: PublicKey, id: &EventId) -> Option<Event> {
        or_log("get", self.store.get(id)).filter(|ev| ev.pubkey == member)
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
        or_log("query", self.store.query(&f, limit, |_, _| true))
    }

    /// (created_at, id) of up to `cap` stored events matching `filter`,
    /// unscoped: what torii already holds, for reconciling with a relay.
    /// Taken from the indexes, reading a body only where they can't show
    /// the filter matches.
    pub fn local_ids(&self, filter: &Filter, cap: usize) -> Vec<(u64, [u8; 32])> {
        or_log(
            "query",
            self.store
                .query_ids(filter, &[], cap, Limits::NONE, |_| Some(true), |_, _| true),
        )
        .0
    }

    /// Save an event a member published (the gate has already checked who).
    pub fn save(&self, _by: &Member, ev: &Event) -> Saved {
        if torii_store::expired(ev, Timestamp::now().as_secs()) {
            return Saved::Rejected("invalid: event has expired".into());
        }
        if let Some(g) = self.vanish_gate(ev) {
            return vanish_answer(g);
        }
        if let Some(why) = self.ban_refuses(ev) {
            return Saved::Rejected(why.into());
        }
        if ev.kind.is_ephemeral() {
            return Saved::New;
        }
        match self.store_event(ev) {
            Ok(s) => s,
            Err(e) => Saved::Failed(e),
        }
    }

    /// [`Self::save`] without holding a thread while the commit waits: `done`
    /// gets the answer, on the thread that committed it. True if the caller
    /// must then run [`Self::commit_queued`] on a thread that may block.
    pub fn save_then(
        self: &std::sync::Arc<Self>,
        _by: &Member,
        ev: &Event,
        done: impl FnOnce(Saved) + Send + 'static,
    ) -> bool {
        if torii_store::expired(ev, Timestamp::now().as_secs()) {
            done(Saved::Rejected("invalid: event has expired".into()));
            return false;
        }
        if let Some(g) = self.vanish_gate(ev) {
            done(vanish_answer(g));
            return false;
        }
        if let Some(why) = self.ban_refuses(ev) {
            done(Saved::Rejected(why.into()));
            return false;
        }
        if ev.kind.is_ephemeral() {
            done(Saved::New);
            return false;
        }
        let (view, stored) = (self.clone(), ev.clone());
        self.store.save_then(ev, move |r| {
            done(match r {
                Ok(s) => view.saved(&stored, s),
                Err(e) => Saved::Failed(e),
            })
        })
    }

    /// Commit the saves [`Self::save_then`] queued.
    pub fn commit_queued(&self) {
        self.store.commit_queued();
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
            || self.vanish_gate(ev).is_some()
            || self.event_banned(&ev.id)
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
                tracing::warn!("store: saving {}: {e}", ev.id);
                Ingested::Failed(e.to_string())
            }
        }
    }

    /// What another relay may make torii store. Upstream data is a
    /// stranger's: no bigger than a client may send, not dated in the
    /// future (it would sit at the top of every feed, and retention measures
    /// age from it), no gift wrap that no member can open, no author-only
    /// kind of someone who isn't a member, and no repost embedding a
    /// protected event (NIP-70).
    fn worth_keeping(&self, ev: &Event) -> bool {
        let k = ev.kind.as_u16();
        let now = Timestamp::now().as_secs();
        if ev.created_at.as_secs() > now + MAX_FUTURE_SECS
            || ev.as_json().len() > crate::net::MAX_EVENT_BYTES
            || kinds::embeds_protected(k, &ev.content)
        {
            return false;
        }
        if kinds::is_gift_wrap(k) {
            return ev
                .tags
                .public_keys()
                .any(|pk| self.access.admit(pk).is_some());
        }
        // A DM no member wrote or receives is of no use to anyone here.
        if k == kinds::NIP04_DM {
            return self.access.admit(ev.pubkey).is_some()
                || ev
                    .tags
                    .public_keys()
                    .any(|pk| self.access.admit(pk).is_some());
        }
        !kinds::is_author_only(k) || self.access.admit(ev.pubkey).is_some()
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
        self.visible_any(&ms, ev, |id| or_log("get", self.store.get(id)))
    }

    fn store_event(&self, ev: &Event) -> Result<Saved> {
        Ok(self.saved(ev, self.store.save(ev)?))
    }

    /// What the store's answer means here, once `ev` is saved.
    fn saved(&self, ev: &Event, s: torii_store::Saved) -> Saved {
        match s {
            torii_store::Saved::Stored { .. } => {
                self.note_follows(ev);
                self.note_mutes(ev);
                Saved::New
            }
            torii_store::Saved::Duplicate => Saved::Duplicate("duplicate: already have this event"),
            torii_store::Saved::Superseded => Saved::Duplicate(SUPERSEDED),
            torii_store::Saved::Deleted => Saved::Rejected("blocked: deleted by its author".into()),
        }
    }

    /// A member's own NIP-09 deletion from the dashboard: keep the tombstone
    /// and remove what it names that the member wrote (the store does both in
    /// one write). Returns how many events went.
    pub fn delete_own(&self, del: &Event) -> Result<usize> {
        Ok(match self.store.save(del)? {
            torii_store::Saved::Stored { deleted, .. } => deleted,
            _ => 0,
        })
    }

    /// A member's own replaceable list (kind:3, 10002, 10050) signed in the
    /// dashboard: store it as if they had published it.
    pub fn save_own(&self, ev: &Event) -> Result<Saved> {
        self.store_event(ev)
    }

    /// A page of `kind` for the prune walk, from the kind index alone.
    pub fn retention_page(&self, kind: Kind, from: Cursor, limit: usize) -> Result<Vec<Stub>> {
        self.store.kind_page(kind, from, limit)
    }

    pub fn delete_ids(&self, ids: &[EventId]) -> Result<usize> {
        self.store.delete(ids)
    }

    /// Delete events whose NIP-40 expiration is before `now`: they are
    /// never served, so they only take up room. Deletion requests stay
    /// (see [`Store::expired_ids`]). A thousand per transaction. Returns
    /// how many went.
    pub fn sweep_expired(&self, now: u64) -> Result<usize> {
        let mut gone = 0;
        for ids in self.store.expired_ids(now)?.chunks(1000) {
            gone += self.store.delete(ids)?;
        }
        Ok(gone)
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
    /// Change the store's map size while serving (`map_size_gb`).
    pub fn resize_store(&self, bytes: usize) -> Result<()> {
        self.store.resize(bytes)?;
        // Measure against the new map at once.
        let _ = self.check_size();
        Ok(())
    }

    /// Move the store to `dir` while serving (`data_dir`).
    pub fn relocate_store(&self, dir: &std::path::Path) -> Result<()> {
        self.store.relocate(dir)
    }

    /// Where the store lives now.
    pub fn store_dir(&self) -> std::path::PathBuf {
        self.store.dir()
    }

    pub fn map_bytes(&self) -> u64 {
        self.store.map_bytes()
    }

    pub fn write_stats(&self) -> &torii_store::WriteStats {
        self.store.write_stats()
    }

    pub fn compact(&self, floor_bytes: u64, min_free: f64) -> Result<Option<(u64, u64)>> {
        self.store.compact(floor_bytes, min_free)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn view() -> (View, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "torii-scope-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let store = Store::open(&dir, 1 << 24).unwrap();
        (View::new(store, Access::default(), 500, true), dir)
    }

    #[test]
    fn a_reply_check_reads_a_bounded_number_of_parents() {
        let me = Keys::generate().public_key();
        let id = |n: u8| EventId::from_byte_array([n; 32]);
        let mut b = EventBuilder::new(Kind::TextNote, "");
        // The same id many times, then many others.
        for _ in 0..1000 {
            b = b.tag(Tag::event(id(0)));
        }
        for n in 1..=200 {
            b = b.tag(Tag::event(id(n)));
        }
        let ev = b.finalize(&Keys::generate()).unwrap();
        let reads = std::cell::Cell::new(0);
        assert!(!replies_to_own_note(me, &ev, |_| {
            reads.set(reads.get() + 1);
            None
        }));
        assert_eq!(
            reads.get(),
            MAX_PARENTS,
            "one event made the check read {} parents",
            reads.get()
        );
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
        assert_eq!(v.wot.reading()[&m].len(), 1_000);
        // Following nobody hides nothing.
        assert!(v.set_wot(m, set(0), cover(0, 0)));
        v.retain_wot(&[]);
        assert!(v.wot.reading().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// COUNT and negentropy settle most events from the indexes, and read
    /// the rest. Either way they must agree exactly with what a REQ shows,
    /// through follows, mutes, blocks, the web of trust, threads and DMs.
    #[test]
    fn count_and_negentropy_agree_with_req() {
        use rand::rngs::StdRng;
        use rand::seq::IndexedRandom;
        use rand::{RngExt, SeedableRng};

        let mut rng = StdRng::seed_from_u64(5);
        let (v, dir) = view();
        v.set_max_limit(usize::MAX);
        let keys: Vec<Keys> = (0..8).map(|_| Keys::generate()).collect();
        let pk = |i: usize| keys[i].public_key();
        let (m0, m1) = (pk(0), pk(1));
        let base = 1_700_000_000u64;
        let kinds_pool = [0u16, 1, 4, 6, 7, 1059, 1111, 30023, 30078, 78, 9735, 9802];

        let mut evs: Vec<Event> = Vec::new();
        let note = |author: &Keys, kind: u16, tags: Vec<Tag>, ts: u64| {
            let ev = EventBuilder::new(Kind::from(kind), "x")
                .tags(tags)
                .custom_created_at(Timestamp::from(ts))
                .finalize(author)
                .unwrap();
            v.store.save(&ev).unwrap();
            ev
        };
        // m0 follows 2 and 3 and mutes 4; m1 follows 5.
        note(
            &keys[0],
            3,
            vec![Tag::public_key(pk(2)), Tag::public_key(pk(3))],
            base,
        );
        note(&keys[1], 3, vec![Tag::public_key(pk(5))], base);
        note(&keys[0], 10000, vec![Tag::public_key(pk(4))], base);
        for i in 0..600 {
            let author = keys.choose(&mut rng).unwrap();
            let kind = *kinds_pool.choose(&mut rng).unwrap();
            let mut tags = Vec::new();
            if rng.random_bool(0.5) {
                tags.push(Tag::public_key(pk(rng.random_range(0..keys.len()))));
            }
            if rng.random_bool(0.3) && !evs.is_empty() {
                tags.push(Tag::event(evs.choose(&mut rng).unwrap().id));
            }
            if kind >= 30000 {
                tags.push(Tag::identifier(format!("{}", i % 7)));
            }
            if rng.random_bool(0.05) {
                tags.push(Tag::expiration(Timestamp::from(base)));
            }
            let ts = base + 1 + rng.random_range(0..200);
            evs.push(note(author, kind, tags, ts));
        }
        v.set_members(vec![m0, m1]);
        assert!(v.follows.reading()[&m0].1.contains(&pk(2)));
        assert!(v.muted(&m0, &pk(4)));
        v.set_trust(m0, pk(6), TrustMode::Block);
        v.set_trust(m1, pk(7), TrustMode::Allow);
        // m0's web of trust holds 2, 3 and 5; m1's only 5.
        let wot = |ks: &[usize]| ks.iter().map(|i| wot_key(&pk(*i))).collect();
        assert!(v.set_wot(
            m0,
            wot(&[2, 3, 5]),
            WotCover {
                follows: 2,
                found: 2
            }
        ));
        assert!(v.set_wot(
            m1,
            wot(&[5]),
            WotCover {
                follows: 1,
                found: 1
            }
        ));
        let picked: Vec<EventId> = evs.sample(&mut rng, 40).map(|e| e.id).collect();
        v.allow_thread(m0, &picked[..20]);
        v.allow_thread(m1, &picked[20..]);

        let (a, b) = (Member(m0), Member(m1));
        let who: [&[Member]; 3] = [&[a], &[b], &[a, b]];
        for round in 0..400 {
            v.set_wot_inbox(round % 2 == 0);
            let mut f = Filter::new();
            if rng.random_bool(0.4) {
                let n = rng.random_range(1..4);
                f = f.authors((0..n).map(|_| pk(rng.random_range(0..keys.len()))));
            }
            if rng.random_bool(0.6) {
                let n = rng.random_range(1..4);
                f = f.kinds((0..n).map(|_| Kind::from(*kinds_pool.choose(&mut rng).unwrap())));
            }
            if rng.random_bool(0.2) {
                f = f.pubkey(pk(rng.random_range(0..keys.len())));
            }
            if rng.random_bool(0.3) {
                f = f.since(Timestamp::from(base + rng.random_range(0..200)));
            }
            if rng.random_bool(0.3) {
                f = f.until(Timestamp::from(base + rng.random_range(0..200)));
            }
            for ms in who {
                let (json, cut) = v.read_all(ms, [&f]).unwrap().remove(0);
                assert!(!cut);
                let mut want: Vec<[u8; 32]> = json
                    .iter()
                    .map(|j| Event::from_json(j).unwrap().id.to_bytes())
                    .collect();
                let (n, cut) = v.count(ms, &f).unwrap();
                assert_eq!((n, cut), (want.len(), false), "count {}", f.as_json());
                let mut got: Vec<[u8; 32]> = v
                    .negentropy_items(ms, &f)
                    .unwrap()
                    .unwrap()
                    .into_iter()
                    .map(|(_, id)| id)
                    .collect();
                got.sort();
                want.sort();
                assert_eq!(got, want, "negentropy {}", f.as_json());
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
