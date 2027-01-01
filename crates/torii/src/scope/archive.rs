//! What the dashboard pages through: a member's stats, events, lists,
//! export, and profile cards.

use super::*;
use crate::util::{Locked as _, Shared as _};

/// How long a member's dashboard numbers are reused. The page asks every
/// few seconds, and the filtered inbox count reads each inbox event's body.
const STATS_TTL: std::time::Duration = std::time::Duration::from_secs(30);

impl View {
    /// A member's own numbers for the dashboard: follows, events they wrote,
    /// and their inbox as their view shows it and before the WoT filter.
    /// Reused for [`STATS_TTL`], or until the member's filter changes.
    pub fn member_stats(&self, m: &Member) -> MemberStats {
        let me = m.pubkey();
        if let Some((at, s)) = self.stats.locked().get(&me)
            && at.elapsed() < STATS_TTL
        {
            return *s;
        }
        let s = self.count_member_stats(m);
        let mut all = self.stats.locked();
        all.retain(|_, (at, _)| at.elapsed() < STATS_TTL);
        all.insert(me, (std::time::Instant::now(), s));
        s
    }

    /// Forget cached dashboard numbers, when what they count changed.
    pub(super) fn forget_stats(&self, member: Option<&PublicKey>) {
        let mut all = self.stats.locked();
        match member {
            Some(pk) => {
                all.remove(pk);
            }
            None => all.clear(),
        }
    }

    fn count_member_stats(&self, m: &Member) -> MemberStats {
        let me = m.pubkey();
        let following = self
            .follows
            .reading()
            .get(&me)
            .map_or(0, |(_, f)| f.iter().filter(|p| **p != me).count());
        let notes = or_log("count", self.store.count(&Filter::new().author(me)));
        let inbox = Filter::new()
            .kinds(kinds::INBOX.iter().map(|k| Kind::from(*k)))
            .pubkey(me);
        let inbox_total = or_log("count", self.store.count(&inbox));
        let shown = if self.wot_inbox() {
            or_log("count", self.count(std::slice::from_ref(m), &inbox)).0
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

    /// One newest-first page of a member's inbox (events tagging them) or
    /// outbox (events they wrote), before `until`, as the dashboard lists
    /// them. Returns the events to show and the cursor for the next page (0
    /// when the store had no more). `only` narrows the inbox to those kinds
    /// (empty: all of them). `hide` drops events from the page without
    /// moving the cursor back.
    pub fn event_page(
        &self,
        m: &Member,
        inbox: bool,
        only: &[u16],
        until: Option<Timestamp>,
        limit: usize,
        hide: impl Fn(&Event, &dyn Fn(&Event) -> InboxVerdict) -> bool,
    ) -> Result<(Vec<Event>, u64)> {
        let me = m.pubkey();
        let mut f = if inbox {
            let ks: &[u16] = if only.is_empty() { &kinds::INBOX } else { only };
            Filter::new()
                .pubkey(me)
                .kinds(ks.iter().map(|k| Kind::from(*k)))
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

    /// Zaps of any kind addressed to a member, as their inbox shows them:
    /// newer than `since`, or on the events `on`, without what the WoT
    /// filter holds back. At most `cap`, newest first.
    pub fn member_zaps(
        &self,
        m: &Member,
        since: Option<Timestamp>,
        on: &[EventId],
        cap: usize,
    ) -> Result<Vec<Event>> {
        let mut f = Filter::new()
            .pubkey(m.pubkey())
            .kinds([kinds::ZAP_RECEIPT, kinds::NUTZAP, kinds::SCRUPLE_ZAP].map(Kind::from));
        if let Some(s) = since {
            f = f.since(s);
        }
        if !on.is_empty() {
            f = f.events(on.iter().copied());
        }
        let zaps = self.store.query(&f, cap, |_, _| true)?;
        Ok(zaps
            .into_iter()
            .filter(|ev| {
                matches!(
                    self.inbox_verdict(m, ev),
                    InboxVerdict::Shown | InboxVerdict::Reply
                )
            })
            .collect())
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
                (dms || e.kind.as_u16() != kinds::GIFT_WRAP)
                    && self.visible(m, e, |id| or_log("get", r.get(id)))
            })?;
            return Ok(());
        }
        if !walk(Filter::new().author(me), &|e, _| {
            e.kind.as_u16() != kinds::GIFT_WRAP
        })? {
            return Ok(());
        }
        if dms {
            walk(
                Filter::new().kind(Kind::from(kinds::GIFT_WRAP)).pubkey(me),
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
        for ev in or_log("query", self.store.query(&f, pks.len() * 4, |_, _| true)) {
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
                tracing::warn!("store: reading kind {} of {pk}: {e}", kind.as_u16());
                None
            }
        }
    }

    // Retention. These return ids, authors and times, never events, so they
    // can't serve anything to a connection.
}
