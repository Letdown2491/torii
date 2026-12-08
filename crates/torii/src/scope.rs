//! Per-member scoping over the store. Connection code reads only through
//! [`View`], and every `View` read takes a [`Member`], which only
//! [`Access::admit`] can create. The store itself is private to this module,
//! so an unscoped read from a connection is a compile error: REQ, live
//! delivery, COUNT and negentropy all go through `entitled`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::RwLock;

use nostr::prelude::*;
use torii_store::Store;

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

/// The only read surface connection code gets.
pub struct View {
    store: Store,
    /// Who each member follows, from their newest kind:3.
    follows: RwLock<HashMap<PublicKey, (Timestamp, HashSet<PublicKey>)>>,
    access: Access,
    max_limit: usize,
}

impl View {
    pub fn new(store: Store, access: Access, max_limit: usize) -> Self {
        Self {
            store,
            follows: RwLock::default(),
            access,
            max_limit,
        }
    }

    pub fn access(&self) -> &Access {
        &self.access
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

    /// Live delivery check: the same rule, plus NIP-40.
    pub fn can_serve(&self, m: &Member, ev: &Event) -> bool {
        !torii_store::expired(ev, Timestamp::now().as_secs()) && self.entitled(m, ev)
    }

    /// REQ. A pure by-id lookup passes through: the caller already holds the
    /// id (a thread parent, a quoted note) and the content is public.
    pub fn read(&self, m: &Member, filter: &Filter) -> Result<Vec<Event>> {
        let limit = filter.limit.unwrap_or(self.max_limit).min(self.max_limit);
        let by_id = filter.ids.as_ref().is_some_and(|ids| !ids.is_empty());
        self.store
            .query(filter, limit, |e| by_id || self.entitled(m, e))
    }

    /// COUNT: exactly how many events a REQ would let this member see, so it
    /// can never reveal anything a REQ wouldn't.
    pub fn count(&self, m: &Member, filter: &Filter) -> Result<usize> {
        self.store.count(filter, |e| self.entitled(m, e))
    }

    /// NIP-77 items: the member's scoped view, unlimited.
    pub fn negentropy_items(&self, m: &Member, filter: &Filter) -> Result<Vec<(u64, [u8; 32])>> {
        Ok(self
            .store
            .query(filter, usize::MAX, |e| self.entitled(m, e))?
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
            .count(&tag_filter(mine.clone(), 'e', ev.id.to_hex()), |_| true)?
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
            return Ok(self.store.count(&f, |_| true)? > 0);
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
                            .query(&f, usize::MAX, |_| true)?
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
        match self.store.query(&f, 1, |_| true) {
            Ok(mut evs) => evs.pop(),
            Err(e) => {
                eprintln!("store: reading kind {} of {pk}: {e}", kind.as_u16());
                None
            }
        }
    }

    /// Load members' follow lists from the store (at startup).
    pub fn load_follows(&self) {
        let members = self.access.list();
        if members.is_empty() {
            return;
        }
        let f = Filter::new().authors(members).kind(Kind::ContactList);
        match self.store.query(&f, usize::MAX, |_| true) {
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
