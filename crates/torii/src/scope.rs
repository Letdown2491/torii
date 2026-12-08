//! Per-member scoping over the store. Connection code reads only through
//! [`View`], and every `View` read takes a [`Member`], which only
//! [`Access::admit`] can create. The store itself is private to this module,
//! so an unscoped read from a connection is a compile error: REQ, live
//! delivery, COUNT and negentropy all go through `entitled`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use nostr::prelude::*;
use torii_store::{Cursor, Store, Stub};

/// Kinds where a p-tag means "addressed to you" (the inbox), as in Go torii.
const INBOX_KINDS: [u16; 6] = [1, 1111, 6, 16, 7, 9735];
const GIFT_WRAP: u16 = 1059;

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
        }
    }

    /// Install a member's freshly loaded web of trust, unless it looks like a
    /// failed load: empty, or under half the size of the one it would replace
    /// (most likely follow lists that timed out, not real unfollowing). Hiding
    /// someone real is worse than letting a stranger through for an hour.
    pub fn set_wot(&self, member: PublicKey, set: HashSet<u64>) -> bool {
        let mut wot = self.wot.write().unwrap();
        let old = wot.get(&member).map_or(0, HashSet::len);
        if set.is_empty() || set.len() < old / 2 {
            return false;
        }
        wot.insert(member, set);
        true
    }

    /// Drop the sets of people who are no longer members.
    pub fn retain_wot(&self, members: &[PublicKey]) {
        self.wot.write().unwrap().retain(|m, _| members.contains(m));
    }

    /// Entitled, and not an inbox event the web-of-trust filter hides. Every
    /// read path uses this, so REQ, live, COUNT and negentropy agree.
    fn visible(&self, m: &Member, ev: &Event, lookup: impl Fn(&EventId) -> Option<Event>) -> bool {
        self.entitled(m, ev) && !self.suppressed(m, ev, lookup)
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
        if !self.wot_inbox() || !INBOX_KINDS.contains(&ev.kind.as_u16()) || ev.pubkey == me {
            return false;
        }
        if self
            .follows
            .read()
            .unwrap()
            .get(&me)
            .is_some_and(|(_, f)| f.contains(&ev.pubkey))
        {
            return false;
        }
        let trusted = match self.wot.read().unwrap().get(&me) {
            None => return false,
            Some(set) => set.is_empty() || set.contains(&wot_key(&ev.pubkey)),
        };
        !trusted && !replies_to_own_note(me, ev, lookup)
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
            self.count(m, &inbox).unwrap_or(0)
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
    pub fn entitled(&self, m: &Member, ev: &Event) -> bool {
        let me = m.pubkey();
        if ev.pubkey == me {
            return true;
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
        let k = ev.kind.as_u16();
        if !INBOX_KINDS.contains(&k) && k != GIFT_WRAP {
            return false;
        }
        ev.tags.public_keys().any(|p| p == me)
    }

    /// Live delivery check: the same rules, plus NIP-40.
    pub fn can_serve(&self, m: &Member, ev: &Event) -> bool {
        !torii_store::expired(ev, Timestamp::now().as_secs())
            && self.visible(m, ev, |id| self.store.get(id).ok().flatten())
    }

    /// REQ. A pure by-id lookup passes through: the caller already holds the
    /// id (a thread parent, a quoted note) and the content is public.
    pub fn read(&self, m: &Member, filter: &Filter) -> Result<Vec<Event>> {
        let limit = filter.limit.unwrap_or(self.max_limit).min(self.max_limit);
        let by_id = filter.ids.as_ref().is_some_and(|ids| !ids.is_empty());
        self.store.query(filter, limit, |e, r| {
            by_id || self.visible(m, e, |id| r.get(id).ok().flatten())
        })
    }

    /// COUNT: exactly how many events a REQ would let this member see, so it
    /// can never reveal anything a REQ wouldn't.
    pub fn count(&self, m: &Member, filter: &Filter) -> Result<usize> {
        self.store.count(filter, |e, r| {
            self.visible(m, e, |id| r.get(id).ok().flatten())
        })
    }

    /// NIP-77 items: the member's scoped view, unlimited.
    pub fn negentropy_items(&self, m: &Member, filter: &Filter) -> Result<Vec<(u64, [u8; 32])>> {
        Ok(self
            .store
            .query(filter, usize::MAX, |e, r| {
                self.visible(m, e, |id| r.get(id).ok().flatten())
            })?
            .into_iter()
            .map(|e| (e.created_at.as_secs(), e.id.to_bytes()))
            .collect())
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
        if ev.kind.is_ephemeral() || torii_store::expired(ev, Timestamp::now().as_secs()) {
            return false;
        }
        match self.store_event(ev) {
            Ok(Saved::New) => true,
            Ok(_) => false,
            Err(e) => {
                eprintln!("store: saving {}: {e}", ev.id);
                false
            }
        }
    }

    fn store_event(&self, ev: &Event) -> Result<Saved> {
        if self.deleted(ev)? {
            return Ok(Saved::Rejected("blocked: deleted by its author".into()));
        }
        if ev.kind == Kind::EventDeletion {
            self.apply_deletion(ev)?;
        }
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
    fn apply_deletion(&self, del: &Event) -> Result<()> {
        let mut doomed = Vec::new();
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
        Ok(())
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

    pub fn compact(&self, floor_bytes: u64, min_free: f64) -> Result<Option<(u64, u64)>> {
        self.store.compact(floor_bytes, min_free)
    }

    /// Load members' follow lists from the store (at startup).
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
        assert!(
            !v.set_wot(m, set(0)),
            "an empty load replaced nothing and should be refused"
        );
        assert!(v.set_wot(m, set(100)));
        assert!(
            !v.set_wot(m, set(49)),
            "a load under half the old size is refused"
        );
        assert!(v.set_wot(m, set(50)));
        assert_eq!(v.wot.read().unwrap()[&m].len(), 50);
        v.retain_wot(&[]);
        assert!(v.wot.read().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
