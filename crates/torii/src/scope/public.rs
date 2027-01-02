//! Public mode (#20): what torii serves and accepts from anyone, signed in
//! or not, once the operator turns it on (`[public] enabled`) and a member
//! opts in (`public = true` under their `[[members]]` entry). It makes torii
//! a proper NIP-65 relay for those members, as Haven's outbox and inbox are:
//!
//! - **Reads (the outbox):** the events an opted-in member wrote, and the
//!   replies, mentions, reactions, reposts and zaps addressed to them that
//!   pass their web of trust, mutes and blocks. Never a DM, a gift wrap, an
//!   author-only kind, or anything ingested from other people.
//! - **Writes (the inbox):** replies and the other notifying kinds that tag
//!   an opted-in member, from someone in their web of trust (a direct reply
//!   to their note always); gift wraps for them from a connection signed in
//!   as someone in it; and members' own events, re-sent. Nothing inbound is
//!   sent on by the outbox.
//!
//! Members signed in see exactly what they always did: this is a second,
//! narrower reader beside [`Member`], with its own rule, so the public view
//! can't reach the member view by mistake.

use std::sync::Arc;

use super::*;
use crate::util::Shared as _;

/// The most events one public REQ filter gets.
pub const PUBLIC_LIMIT: usize = 100;
/// What one public REQ filter may walk: index entries, and event bodies
/// read. A filter whose matches are mostly outside the public view (a tag
/// nothing public carries, over every stored follow list) stops here,
/// rather than reading the store.
const PUBLIC_WALK: Limits = Limits {
    entries: 50_000,
    bodies: 5_000,
};
/// The most distinct p-tags an inbound event may carry: past that it's a
/// broadcast at members, not a reply to one.
pub const MAX_INBOUND_P: usize = 16;

/// Which rule let an inbound event in.
#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    /// A reply, mention, reaction, repost, highlight or zap for a member.
    Addressed,
    /// A gift wrap for a member.
    Wrap,
    /// A member's own event, re-sent by someone else.
    Rebroadcast,
    /// A request to vanish that names this relay (NIP-62), from anyone.
    Vanish,
    /// Refused because a member muted or blocked its sender, which is
    /// answered as if it were taken and not kept, so the mute or block
    /// stays private.
    Dropped,
}

/// What a member's filters make of someone's event.
enum Verdict {
    Let,
    /// Muted or blocked.
    Silenced,
    /// Not from their web of trust, nor a reply to them.
    Outside,
}

impl View {
    /// Turn public mode on with the members who opted in, or off (None).
    pub fn set_public(&self, opted: Option<Vec<PublicKey>>) {
        *self.public.writing() = opted.map(|v| Arc::new(v.into_iter().collect()));
    }

    /// Whether public mode is on.
    pub fn public_mode(&self) -> bool {
        self.public.reading().is_some()
    }

    /// The members who opted in; empty with public mode off.
    fn public_set(&self) -> Arc<HashSet<PublicKey>> {
        self.public.reading().clone().unwrap_or_default()
    }

    /// Whether `ev` is in the public view: written by an opted-in member,
    /// or addressed to one and let through by their filters.
    fn public_visible(
        &self,
        set: &HashSet<PublicKey>,
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> bool {
        let k = ev.kind.as_u16();
        if kinds::is_private(k) || ev.kind.is_ephemeral() {
            return false;
        }
        // Not until an erase that would remove it has finished.
        if self.vanishing(&Body::of(ev)) != Some(false) {
            return false;
        }
        // torii's private addresses are never published, here included.
        if self
            .vanish_setup
            .get()
            .is_some_and(|r| r.own().names_private_address(ev))
        {
            return false;
        }
        // A banned key's events stay stored for members who follow them,
        // but the relay no longer publishes them.
        if self.pubkey_banned(&ev.pubkey) {
            return false;
        }
        if set.contains(&ev.pubkey) {
            return true;
        }
        kinds::is_inbox(k)
            && ev
                .tags
                .public_keys()
                .filter(|p| set.contains(p))
                .any(|m| self.lets_through(m, ev.pubkey, ev, &lookup))
    }

    /// Whether member `m` would want `author`'s event `ev` seen and kept:
    /// not blocked or muted, and from their web of trust, or a direct reply
    /// to one of their notes. Their web of trust counts whether or not the
    /// inbox filter is on for their own reading, and before it loads only
    /// their follows count.
    fn lets_through(
        &self,
        m: PublicKey,
        author: PublicKey,
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> bool {
        matches!(self.verdict(m, author, ev, lookup), Verdict::Let)
    }

    /// [`Self::lets_through`], saying why not.
    fn verdict(
        &self,
        m: PublicKey,
        author: PublicKey,
        ev: &Event,
        lookup: impl Fn(&EventId) -> Option<Event>,
    ) -> Verdict {
        if author == m {
            return Verdict::Let;
        }
        if self.blocked(&m, &author) || self.muted(&m, &author) {
            return Verdict::Silenced;
        }
        if self.trusts(m, author) || replies_to_own_note(m, ev, lookup) {
            Verdict::Let
        } else {
            Verdict::Outside
        }
    }

    /// Whether `author` is in member `m`'s web of trust: allowed by hand, a
    /// follow, or in the loaded follows-of-follows.
    fn trusts(&self, m: PublicKey, author: PublicKey) -> bool {
        if self
            .trust
            .reading()
            .get(&m)
            .is_some_and(|t| t.allow.contains(&author))
        {
            return true;
        }
        if self
            .follows
            .reading()
            .get(&m)
            .is_some_and(|(_, f)| f.contains(&author))
        {
            return true;
        }
        self.wot
            .reading()
            .get(&m)
            .is_some_and(|set| set.contains(&wot_key(&author)))
    }

    /// A public REQ filter's stored events, as JSON, and whether the scan
    /// was cut short.
    pub fn read_public(&self, filter: &Filter) -> Result<(Vec<String>, bool)> {
        let set = self.public_set();
        if set.is_empty() || matches_nothing(filter) {
            return Ok((Vec::new(), false));
        }
        let limit = self.page_limit(filter).min(PUBLIC_LIMIT);
        let Some(parts) = public_parts(&set, filter) else {
            return Ok((Vec::new(), false));
        };
        self.store
            .query_json_within(filter, &parts, limit, PUBLIC_WALK, |e, r| {
                self.public_visible(&set, e, |id| or_log("get", r.get(id)))
            })
    }

    /// Live delivery to a reader who isn't a member.
    pub fn can_serve_public(&self, ev: &Event) -> bool {
        let set = self.public_set();
        !set.is_empty()
            && !torii_store::expired(ev, Timestamp::now().as_secs())
            && self.public_visible(&set, ev, |id| or_log("get", self.store.get(id)))
    }

    /// Whether anyone may publish `ev` here: what it is and whom it's for.
    /// `signed_in` are the keys the connection signed in as, members or
    /// not. The answer is a client's `OK` reason. Its signature is checked
    /// first, by the caller: this may read the store.
    pub fn inbound(
        &self,
        ev: &Event,
        signed_in: &[PublicKey],
    ) -> std::result::Result<Inbound, String> {
        let set = self.public_set();
        let refuse =
            || "restricted: this relay only takes replies and mentions for its members".to_string();
        if set.is_empty() {
            return Err(refuse());
        }
        let k = ev.kind.as_u16();
        // Nothing ephemeral: it would only reach whoever is connected now.
        if ev.kind.is_ephemeral() {
            return Err(refuse());
        }
        // What upstream data is held to: not dated in the future, and no
        // bigger than a client may send.
        if ev.created_at.as_secs() > Timestamp::now().as_secs() + MAX_FUTURE_SECS {
            return Err("invalid: created_at is too far in the future".into());
        }
        if ev.as_json().len() > crate::net::MAX_EVENT_BYTES {
            return Err("invalid: event too large".into());
        }
        // NIP-70: only its author may publish a protected event.
        if ev.is_protected() && !signed_in.contains(&ev.pubkey) {
            return Err(
                "auth-required: this event is protected; only its author may publish it".into(),
            );
        }
        // Anyone whose replies were taken here may ask to be erased.
        if self.names_torii(ev) {
            return Ok(Inbound::Vanish);
        }
        if let Some(why) = self.ban_refuses(ev) {
            return Err(why.into());
        }
        let tagged: HashSet<PublicKey> = ev.tags.public_keys().collect();
        let too_many = || format!("blocked: at most {MAX_INBOUND_P} people tagged in one event");
        if k == kinds::GIFT_WRAP {
            if tagged.len() > MAX_INBOUND_P {
                return Err(too_many());
            }
            // A wrap's author is a throwaway key: who sent it is who the
            // connection signed in as.
            let mut silenced = false;
            for m in tagged.iter().filter(|p| set.contains(p)) {
                // A banned key can't send anyone a message here.
                for s in signed_in.iter().filter(|s| !self.pubkey_banned(s)) {
                    if self.blocked(m, s) || self.muted(m, s) {
                        silenced = true;
                    } else if self.trusts(*m, *s) {
                        return Ok(Inbound::Wrap);
                    }
                }
            }
            return if silenced {
                Ok(Inbound::Dropped)
            } else if signed_in.is_empty() {
                Err("auth-required: sign in to send a direct message here".into())
            } else {
                Err(
                    "restricted: only people its recipient trusts may send them messages here"
                        .into(),
                )
            };
        }
        if self.access.admit(ev.pubkey).is_some() {
            return if kinds::is_private(k) {
                Err(refuse())
            } else {
                Ok(Inbound::Rebroadcast)
            };
        }
        let notifies = kinds::is_notify(k) || kinds::is_zap(k);
        if !notifies || !tagged.iter().any(|p| set.contains(p)) {
            return Err(refuse());
        }
        if tagged.len() > MAX_INBOUND_P {
            return Err(too_many());
        }
        // A zap receipt counts as its signer's: the wallet service's. The
        // zap request inside names the zapper, but anyone can wrap a
        // request someone trusted once signed in a receipt of their own,
        // and which wallet serves a member can't be known without asking
        // it. A member who wants zaps in allows their wallet's key.
        let sender = ev.pubkey;
        // Each parent is read once, however many members it's checked for.
        let parents = std::cell::RefCell::new(HashMap::<EventId, Option<Event>>::new());
        let lookup = |id: &EventId| {
            parents
                .borrow_mut()
                .entry(*id)
                .or_insert_with(|| or_log("get", self.store.get(id)))
                .clone()
        };
        let mut silenced = false;
        for m in tagged.iter().filter(|p| set.contains(p)) {
            match self.verdict(*m, sender, ev, lookup) {
                Verdict::Let => return Ok(Inbound::Addressed),
                Verdict::Silenced => silenced = true,
                Verdict::Outside => {}
            }
        }
        if silenced {
            Ok(Inbound::Dropped)
        } else {
            Err("blocked: only people the members here trust may reply to them".into())
        }
    }

    /// Store an inbound event that [`Self::inbound`] let in, its signature
    /// checked. True if it's new here, so live subscribers should get it.
    pub fn save_inbound(&self, ev: &Event) -> std::result::Result<bool, String> {
        match self.vanish_gate(ev) {
            Some(super::vanish::Gate::Vanished) => return Ok(false),
            Some(super::vanish::Gate::Invalid(why) | super::vanish::Gate::Unsaved(why)) => {
                return Err(why);
            }
            Some(super::vanish::Gate::Refused) => {
                return Err("blocked: its author asked this relay to erase them".into());
            }
            None => {}
        }
        match self.ingest_outcome(ev) {
            Ingested::New => Ok(true),
            Ingested::Skipped => Ok(false),
            Ingested::Failed(e) => Err(format!("error: {e}")),
        }
    }
}

/// The index walks for a public filter: what the opted-in members wrote, and
/// the inbox kinds that tag them. None if nothing in the public view can
/// match. An empty list walks the filter's own index.
fn public_parts(set: &HashSet<PublicKey>, f: &Filter) -> Option<Vec<Part>> {
    if f.ids.is_some() || !f.generic_tags.is_empty() {
        // By id, or by tag: the filter's own index is narrow already.
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let authors: Vec<PublicKey> = match &f.authors {
        Some(named) => named.iter().filter(|p| set.contains(p)).copied().collect(),
        None => set.iter().copied().collect(),
    };
    if !authors.is_empty() {
        let mut own = f.clone();
        own.authors = Some(authors.into_iter().collect());
        out.push(Part::new(own));
    }
    let inbox: Vec<Kind> = kinds::INBOX
        .into_iter()
        .map(Kind::from)
        .filter(|k| f.kinds.as_ref().is_none_or(|ks| ks.contains(k)))
        .collect();
    if !inbox.is_empty() {
        let mut tagged = f.clone();
        tagged.kinds = Some(inbox.into_iter().collect());
        if tagged
            .authors
            .as_ref()
            .is_some_and(|a| a.len() > FEW_CURSORS)
        {
            tagged.authors = None;
        }
        out.push(Part::new(tagged.pubkeys(set.iter().copied())));
    }
    (!out.is_empty()).then_some(out)
}
