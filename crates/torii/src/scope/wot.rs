//! The web of trust: each member's follows and follows-of-follows, their
//! allow and block lists, the inbox filter built on them, and the circle
//! the dashboard draws.

use super::*;

impl View {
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

    pub(super) fn blocked(&self, member: &PublicKey, author: &PublicKey) -> bool {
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

    /// Whether the web-of-trust graph hides `author` from `me` and the
    /// member hasn't decided either way: not the member, not allowed or
    /// blocked, not a follow, and outside a loaded web of trust (Go's
    /// wotFiltered). The caller checks that the filter is on.
    pub(super) fn wot_filtered(&self, me: PublicKey, author: PublicKey) -> bool {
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

    /// Up to `limit` inbox events `author` sent `member`, newest first. When a
    /// member allows someone the WoT filter was hiding, these are what the
    /// filter kept torii from fetching more for.
    pub fn held_mentions(&self, member: PublicKey, author: PublicKey, limit: usize) -> Vec<Event> {
        let f = Filter::new()
            .author(author)
            .kinds(kinds::INBOX.map(Kind::from))
            .pubkey(member);
        self.store.query(&f, limit, |_, _| true).unwrap_or_default()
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
    pub(super) fn note_follows(&self, ev: &Event) {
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
