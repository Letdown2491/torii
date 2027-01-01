//! The web of trust: each member's follows and follows-of-follows, their
//! allow and block lists, the inbox filter built on them, and the circle
//! the dashboard draws.

use super::*;
use crate::util::{Locked as _, Shared as _};

/// What a member sets for one account: let its mentions through, hold them
/// back, or leave it to the filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustMode {
    Allow,
    Block,
    Clear,
}

/// A member's follows (sorted, at most [`MAX_SUGGEST_SCAN`] of them) and
/// whom each follows.
struct Around {
    follows: Vec<PublicKey>,
    /// How many the member follows in all.
    all: usize,
    /// Each follow with a stored follow list, and the distinct accounts on
    /// it, the member and the follow itself left out.
    lists: Vec<(PublicKey, Vec<PublicKey>)>,
}

impl View {
    /// Load trustoverrides.json (0.38's format).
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
        let mut t = self.trust.writing();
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

    /// The overrides as trustoverrides.json, to save.
    pub fn trust_json(&self) -> Vec<u8> {
        let hexes = |s: &HashSet<PublicKey>| {
            (!s.is_empty()).then(|| s.iter().map(|k| k.to_hex()).collect())
        };
        let raw: HashMap<String, TrustJson> = self
            .trust
            .reading()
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
        let t = self.trust.reading();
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
    /// when the list is full.
    pub fn set_trust(&self, member: PublicKey, target: PublicKey, mode: TrustMode) -> bool {
        let done = self.change_trust(member, target, mode);
        self.forget_stats(Some(&member));
        done
    }

    fn change_trust(&self, member: PublicKey, target: PublicKey, mode: TrustMode) -> bool {
        let mut all = self.trust.writing();
        let t = all.entry(member).or_default();
        let (add, other) = match mode {
            TrustMode::Allow => (&mut t.allow, &mut t.block),
            TrustMode::Block => (&mut t.block, &mut t.allow),
            TrustMode::Clear => {
                t.allow.remove(&target);
                t.block.remove(&target);
                return true;
            }
        };
        if !add.contains(&target) && add.len() >= MAX_TRUST_PER_MEMBER {
            return false;
        }
        other.remove(&target);
        add.insert(target);
        true
    }

    pub(super) fn blocked(&self, member: &PublicKey, author: &PublicKey) -> bool {
        self.trust
            .reading()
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
            .kinds(kinds::INBOX.iter().map(|k| Kind::from(*k)));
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
                || replies_to_own_note(me, ev, |id| or_log("get", r.get(id)))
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

    /// The member's follows and whom each follows, from stored follow lists:
    /// what the circle and its map are drawn from. None when the member
    /// follows nobody.
    fn around(&self, me: PublicKey) -> Option<Around> {
        let mut follows: Vec<PublicKey> = self
            .follows
            .reading()
            .get(&me)
            .map(|(_, f)| f.iter().copied().filter(|p| *p != me).collect())
            .unwrap_or_default();
        if follows.is_empty() {
            return None;
        }
        follows.sort_by_key(|p| p.to_hex());
        let all = follows.len();
        follows.truncate(MAX_SUGGEST_SCAN);
        let f = Filter::new()
            .authors(follows.clone())
            .kind(Kind::ContactList);
        let stored = or_log(
            "query",
            self.store.query(&f, follows.len() * 2, |_, _| true),
        );
        let mut seen = HashSet::new();
        let lists = stored
            .iter()
            .filter(|e| seen.insert(e.pubkey))
            .map(|ev| {
                let mut theirs = Vec::new();
                let mut once = HashSet::new();
                for t in ev.tags.iter().take(MAX_FOLLOW_TAGS) {
                    let s = t.as_slice();
                    if s.len() < 2 || s[0] != "p" {
                        continue;
                    }
                    if let Ok(pk) = PublicKey::from_hex(&s[1])
                        && pk != me
                        && pk != ev.pubkey
                        && once.insert(pk)
                    {
                        theirs.push(pk);
                    }
                }
                (ev.pubkey, theirs)
            })
            .collect();
        Some(Around {
            follows,
            all,
            lists,
        })
    }

    /// "Your circle also follows": accounts followed by at least two of the
    /// member's follows but not by the member, with how many vouch for each,
    /// from stored follow lists. None when the member follows nobody.
    pub fn circle(&self, m: &Member) -> Option<Vec<(PublicKey, usize)>> {
        let me = m.pubkey();
        let around = self.around(me)?;
        let is_d1: HashSet<PublicKey> = around.follows.iter().copied().collect();
        let mut vouch: HashMap<PublicKey, usize> = HashMap::new();
        for (_, theirs) in &around.lists {
            for pk in theirs.iter().filter(|pk| !is_d1.contains(pk)) {
                *vouch.entry(*pk).or_default() += 1;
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
        let Around {
            follows: deg1,
            all: follows,
            lists,
        } = self.around(me)?;
        let is_d1: HashSet<PublicKey> = deg1.iter().copied().collect();
        // Who among the member's follows follows each account.
        let mut via: HashMap<PublicKey, Vec<PublicKey>> = HashMap::new();
        for (author, theirs) in lists {
            for pk in theirs {
                via.entry(pk).or_default().push(author);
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
        let mut wot = self.wot.writing();
        let mut covers = self.wot_cover.locked();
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
        drop((wot, covers));
        self.forget_stats(Some(&member));
        true
    }

    /// Drop the sets of people who are no longer members.
    pub fn retain_wot(&self, members: &[PublicKey]) {
        self.wot.writing().retain(|m, _| members.contains(m));
        self.wot_cover.locked().retain(|m, _| members.contains(m));
    }

    /// Whether the web-of-trust graph hides `author` from `me` and the
    /// member hasn't decided either way: not the member, not allowed or
    /// blocked, not a follow, and outside a loaded web of trust. The caller checks that the filter is on.
    pub(super) fn wot_filtered(&self, me: PublicKey, author: PublicKey) -> bool {
        if author == me {
            return false;
        }
        if self
            .trust
            .reading()
            .get(&me)
            .is_some_and(|t| t.allow.contains(&author) || t.block.contains(&author))
        {
            return false;
        }
        if self
            .follows
            .reading()
            .get(&me)
            .is_some_and(|(_, f)| f.contains(&author))
        {
            return false;
        }
        match self.wot.reading().get(&me) {
            None => false,
            Some(set) => !set.is_empty() && !set.contains(&wot_key(&author)),
        }
    }

    pub fn wot_inbox(&self) -> bool {
        self.wot_inbox.load(Ordering::Relaxed)
    }

    /// Turn the WoT inbox filter on or off (a settings change).
    pub fn set_wot_inbox(&self, on: bool) {
        self.wot_inbox.store(on, Ordering::Relaxed);
        self.forget_stats(None);
    }

    /// How many accounts are in `pk`'s web of trust (0 until it loads).
    pub fn wot_size(&self, pk: &PublicKey) -> usize {
        self.wot.reading().get(pk).map_or(0, HashSet::len)
    }

    /// Up to `limit` inbox events `author` sent `member`, newest first. When a
    /// member allows someone the WoT filter was hiding, these are what the
    /// filter kept torii from fetching more for.
    pub fn held_mentions(&self, member: PublicKey, author: PublicKey, limit: usize) -> Vec<Event> {
        let f = Filter::new()
            .author(author)
            .kinds(kinds::INBOX.map(Kind::from))
            .pubkey(member);
        or_log("query", self.store.query(&f, limit, |_, _| true))
    }

    /// What the WoT filter makes of an inbox event for this member.
    pub fn inbox_verdict(&self, m: &Member, ev: &Event) -> InboxVerdict {
        if !self.wot_inbox() {
            return InboxVerdict::Shown;
        }
        let me = m.pubkey();
        if ev.pubkey != me && self.blocked(&me, &ev.pubkey) {
            InboxVerdict::Blocked
        } else if self.suppressed(m, ev, |id| or_log("get", self.store.get(id))) {
            InboxVerdict::Hidden
        } else if self.wot_filtered(me, ev.pubkey) {
            // Outside the web of trust, but a reply to one of the member's notes.
            InboxVerdict::Reply
        } else {
            InboxVerdict::Shown
        }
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
        self.follows.writing().retain(|pk, _| keep.contains(pk));
        self.keep_mutes_of(&keep);
        self.load_follows();
        self.load_mutes();
    }

    pub fn load_follows(&self) {
        let members = self.access.list();
        if members.is_empty() {
            return;
        }
        let f = Filter::new().authors(members).kind(Kind::ContactList);
        match self.store.query(&f, usize::MAX, |_, _| true) {
            Ok(lists) => lists.iter().for_each(|ev| self.note_follows(ev)),
            Err(e) => tracing::warn!("store: loading follow lists: {e}"),
        }
    }

    /// Record a kind:3 if it's a member's and newer than what we have.
    pub(super) fn note_follows(&self, ev: &Event) {
        if ev.kind != Kind::ContactList || self.access.admit(ev.pubkey).is_none() {
            return;
        }
        let mut f = self.follows.writing();
        if f.get(&ev.pubkey)
            .is_some_and(|(ts, _)| *ts >= ev.created_at)
        {
            return;
        }
        let set: HashSet<PublicKey> = ev.tags.public_keys().collect();
        f.insert(ev.pubkey, (ev.created_at, set));
        drop(f);
        self.forget_stats(Some(&ev.pubkey));
    }
}
