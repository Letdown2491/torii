//! The outbox: torii as a keyless write proxy. When a member publishes a
//! signed event, torii sends that same event on to the member's NIP-65 write
//! relays, and for replies, mentions, reactions, reposts and highlights to
//! each tagged person's read relays (see [`kinds::is_notify`]). Gift wraps (NIP-17) go only to their recipients'
//! kind:10050 DM relays, and a wrap for a non-member is routed but not kept.
//! torii never signs anything.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nostr::prelude::*;
use tokio::sync::Semaphore;

use crate::kinds;
use crate::scope::View;
use crate::util::Throttled;
use crate::util::{Locked as _, Shared as _};
use crate::{net, pool};

const BLAST_RATE_MAX: usize = 60; // events a member may fan out per window
const BLAST_QUEUE_MAX: usize = 1_000; // blasts a member may have waiting
const DM_RATE_MAX: usize = 120; // gift wraps a member may send per window

/// What [`Outbox::forward_dm`] decided.
#[derive(Debug, PartialEq, Eq)]
pub enum DmSend {
    Sending,
    Duplicate,
    RateLimited,
}
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_BLASTS: usize = 16;
const MAX_RECIPIENTS: usize = 8; // tagged people notified per event
const MAX_WRITE_RELAYS: usize = 10; // a bloated kind:10002 can't amplify every post
const MAX_INBOX_RELAYS: usize = 4; // per tagged person
const MAX_DM_RELAYS: usize = 8;
const MAX_DM_SEEN: usize = 4096;
const NEGATIVE_TTL: Duration = Duration::from_secs(1800); // "has no list", remembered
const LIST_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_DELAY: Duration = Duration::from_secs(5);

/// A stored gift wrap, which the outbox routes to its recipient's DM relays.
/// An ephemeral one (21059) is for whoever is connected now, and isn't sent on.
fn is_gift_wrap(ev: &Event) -> bool {
    ev.kind.as_u16() == kinds::GIFT_WRAP
}

fn tagged(ev: &Event) -> Vec<PublicKey> {
    let mut seen = HashSet::new();
    ev.tags
        .iter()
        .filter(|t| t.kind() == "p")
        .filter_map(|t| t.content().and_then(|v| PublicKey::from_hex(v).ok()))
        .filter(|pk| seen.insert(*pk))
        .collect()
}

/// (read, write) relays from a kind:10002. An `r` tag without a marker is both.
pub fn parse_relay_list(ev: &Event) -> (Vec<String>, Vec<String>) {
    let (mut read, mut write) = (Vec::new(), Vec::new());
    for t in ev.tags.iter().filter(|t| t.kind() == "r") {
        let s = t.as_slice();
        let Some(url) = s.get(1) else { continue };
        match s.get(2).map(String::as_str) {
            Some("read") => read.push(url.clone()),
            Some("write") => write.push(url.clone()),
            _ => {
                read.push(url.clone());
                write.push(url.clone());
            }
        }
    }
    (read, write)
}

/// A sliding-window count per member.
#[derive(Default)]
struct Rate(HashMap<PublicKey, VecDeque<Instant>>);

impl Rate {
    fn allow(&mut self, who: PublicKey, max: usize) -> bool {
        let now = Instant::now();
        let q = self.0.entry(who).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) > RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[derive(Default)]
struct State {
    blast_rate: Rate,
    /// Blasts over a member's rate, waiting their turn, and whether a task
    /// is draining that member's queue.
    queued: HashMap<PublicKey, (VecDeque<Event>, bool)>,
    dm_rate: Rate,
    /// Gift wraps already routed: a wrap for a non-member isn't stored, so
    /// the store can't catch a replay.
    dm_seen: HashSet<EventId>,
    /// Who has no kind:10002 or kind:10050 that torii could find, and when it
    /// last looked.
    no_list: HashMap<(PublicKey, u16), Instant>,
}

pub struct Outbox {
    view: Arc<View>,
    personal: Arc<crate::personal::Personal>,
    /// The discovery relays; a settings save changes them live.
    discovery: std::sync::RwLock<Vec<String>>,
    /// torii's own addresses, never a target.
    own: Arc<crate::own::OwnHosts>,
    sem: Semaphore,
    state: Mutex<State>,
}

/// Normalized, deduplicated relay URLs that pass the quick SSRF check and
/// aren't torii itself.
struct UrlSet<'a> {
    own: &'a crate::own::OwnHosts,
    out: Vec<String>,
}

impl UrlSet<'_> {
    fn add(&mut self, urls: impl IntoIterator<Item = String>) {
        for n in net::relay_targets(self.own, urls) {
            if !self.out.contains(&n) {
                self.out.push(n);
            }
        }
    }
}

impl Outbox {
    pub fn new(
        view: Arc<View>,
        personal: Arc<crate::personal::Personal>,
        discovery: Vec<String>,
        own: Arc<crate::own::OwnHosts>,
    ) -> Self {
        Self {
            view,
            personal,
            discovery: std::sync::RwLock::new(discovery),
            own,
            sem: Semaphore::new(MAX_CONCURRENT_BLASTS),
            state: Mutex::default(),
        }
    }

    /// A gift wrap that p-tags no member: route it, don't keep it. No member
    /// could ever read it.
    pub fn route_only(&self, ev: &Event) -> bool {
        is_gift_wrap(ev)
            && !tagged(ev)
                .into_iter()
                .any(|pk| self.view.access().admit(pk).is_some())
    }

    /// Send a gift wrap member `who` published to its recipients' DM
    /// relays, in the background. Decided now, so a client can be told: a
    /// wrap already sent goes once, and past the member's DM rate it isn't
    /// sent at all.
    pub fn forward_dm(self: &Arc<Self>, who: PublicKey, ev: Event) -> DmSend {
        // The wrap's author is a throwaway key: the gate is the member's
        // connection, so rate-limit by who sent it.
        let verdict = {
            let mut s = self.state.locked();
            if s.dm_seen.contains(&ev.id) {
                DmSend::Duplicate
            } else if !s.dm_rate.allow(who, DM_RATE_MAX) {
                DmSend::RateLimited
            } else {
                if s.dm_seen.len() >= MAX_DM_SEEN {
                    s.dm_seen.clear();
                }
                s.dm_seen.insert(ev.id);
                DmSend::Sending
            }
        };
        if verdict == DmSend::Sending {
            let this = self.clone();
            tokio::spawn(async move { this.blast_dm(ev).await });
        }
        verdict
    }

    /// An event member `who` published was accepted (stored, or already
    /// held). Send it on, in the background.
    pub fn on_member_publish(self: &Arc<Self>, who: PublicKey, ev: Event) {
        let this = self.clone();
        if is_gift_wrap(&ev) {
            let _ = self.forward_dm(who, ev);
            return;
        }
        if !self.blastable(&ev) {
            return;
        }
        // The budget is the publishing member's, whoever wrote the event:
        // one member re-sending another's posts spends their own.
        let mut guard = self.state.locked();
        let st = &mut *guard;
        let (queue, draining) = st.queued.entry(who).or_default();
        if queue.is_empty() && st.blast_rate.allow(who, BLAST_RATE_MAX) {
            tokio::spawn(async move { this.blast(ev).await });
            return;
        }
        // Over the rate: wait, in order, rather than drop.
        if queue.len() >= BLAST_QUEUE_MAX {
            drop(guard);
            static FULL: Throttled = Throttled::new(60);
            FULL.log(|| {
                format!(
                    "outbox: {} has {BLAST_QUEUE_MAX} posts waiting to be sent on; not sending {}",
                    &who.to_hex()[..8],
                    &ev.id.to_hex()[..8]
                )
            });
            self.personal.record_blast(&ev, &[], &[]);
            return;
        }
        queue.push_back(ev);
        if !*draining {
            *draining = true;
            tokio::spawn(async move { this.drain(who).await });
        }
    }

    /// Send a member's queued blasts as their rate allows.
    async fn drain(self: Arc<Self>, who: PublicKey) {
        let step = RATE_WINDOW / BLAST_RATE_MAX as u32;
        loop {
            tokio::time::sleep(step).await;
            let next = {
                let mut st = self.state.locked();
                let st = &mut *st;
                let Some((queue, draining)) = st.queued.get_mut(&who) else {
                    return;
                };
                if queue.is_empty() {
                    *draining = false;
                    st.queued.remove(&who);
                    return;
                }
                if !st.blast_rate.allow(who, BLAST_RATE_MAX) {
                    continue;
                }
                queue.pop_front()
            };
            if let Some(ev) = next {
                let this = self.clone();
                tokio::spawn(async move { this.blast(ev).await });
            }
        }
    }

    /// Only events a member wrote, and not ephemeral, DM or author-only
    /// kinds (app data, drafts, the private-relay list), NIP-70 protected
    /// events (only their author may publish those elsewhere), or a relay
    /// list naming one of torii's private addresses.
    fn blastable(&self, ev: &Event) -> bool {
        let k = ev.kind.as_u16();
        self.view.access().admit(ev.pubkey).is_some()
            && !ev.kind.is_ephemeral()
            && !kinds::is_dm(k)
            && !kinds::is_author_only(k)
            && !ev.is_protected()
            && !self.names_private_address(ev)
    }

    /// An event that names one of torii's addresses other than its public
    /// `service_url` in a relay tag: a relay list (NIP-65, NIP-17 DM relays),
    /// a request to vanish (NIP-62) sent only to torii, or anything else.
    /// torii stores it, but sending it on would publish a private address.
    pub fn names_private_address(&self, ev: &Event) -> bool {
        ev.tags.iter().any(|t| {
            matches!(t.kind(), "r" | "relay")
                && t.content().is_some_and(|u| self.own.is_private_url(u))
        })
    }

    async fn blast(&self, ev: Event) {
        let Ok(_permit) = self.sem.acquire().await else {
            return;
        };
        let targets = self.blast_targets(&ev).await;
        let short = &ev.id.to_hex()[..8];
        if targets.is_empty() {
            static NONE: Throttled = Throttled::new(60);
            NONE.log(|| format!("outbox: no relays for {short} (kind {})", ev.kind.as_u16()));
            return;
        }
        let (mut ok, mut failed) = pool::publish_many(&targets, &ev).await;
        if !failed.is_empty() {
            // One retry for the flaky ones.
            tokio::time::sleep(RETRY_DELAY).await;
            let (ok2, failed2) = pool::publish_many(&failed, &ev).await;
            ok.extend(ok2);
            failed = failed2;
        }
        self.personal.record_blast(&ev, &ok, &failed);
        tracing::warn!(
            "outbox: blasted {short} (kind {}) to {}/{} relays",
            ev.kind.as_u16(),
            ok.len(),
            ok.len() + failed.len()
        );
    }

    /// The author's write relays, plus each tagged person's read relays for
    /// kinds that notify.
    async fn blast_targets(&self, ev: &Event) -> Vec<String> {
        let mut set = UrlSet {
            own: &self.own,
            out: Vec::new(),
        };
        let (_, write) = self.relay_list(ev.pubkey).await;
        set.add(write.into_iter().take(MAX_WRITE_RELAYS));
        if kinds::is_notify(ev.kind.as_u16()) {
            for pk in tagged(ev)
                .into_iter()
                .filter(|pk| *pk != ev.pubkey)
                .take(MAX_RECIPIENTS)
            {
                let (read, _) = self.relay_list(pk).await;
                set.add(read.into_iter().take(MAX_INBOX_RELAYS));
            }
        }
        set.out
    }

    async fn blast_dm(&self, ev: Event) {
        let Ok(_permit) = self.sem.acquire().await else {
            return;
        };
        let mut set = UrlSet {
            own: &self.own,
            out: Vec::new(),
        };
        // NIP-59: a wrap has one recipient. One with more is routed to none,
        // since each would multiply what one DM costs.
        let to = tagged(&ev);
        if to.len() != 1 {
            tracing::warn!(
                "dm: gift wrap {} names {} recipients, not routed",
                &ev.id.to_hex()[..8],
                to.len()
            );
            return;
        }
        for pk in to {
            let relays = self.dm_relays(pk).await;
            set.add(relays.into_iter().take(MAX_DM_RELAYS));
        }
        let short = &ev.id.to_hex()[..8];
        if set.out.is_empty() {
            tracing::warn!("dm: no DM relays for gift wrap {short}, not routed");
            return;
        }
        // Unlike a blast, nothing is saved about where it went: the
        // dashboard's delivery record would be a trail of who gets DMs. The
        // log line says only how many relays took it.
        let (ok, failed) = pool::publish_many(&set.out, &ev).await;
        tracing::warn!(
            "dm: routed a gift wrap to {}/{} DM relays",
            ok.len(),
            ok.len() + failed.len()
        );
    }

    /// Use these discovery relays from now on.
    pub fn set_discovery(&self, relays: Vec<String>) {
        *self.discovery.writing() = relays;
    }

    fn discovery(&self) -> Vec<String> {
        self.discovery.reading().clone()
    }

    /// (read, write) relays from someone's kind:10002: torii's copy, else one
    /// fetched from the discovery relays (and kept).
    async fn relay_list(&self, pk: PublicKey) -> (Vec<String>, Vec<String>) {
        let ev = self.list(pk, Kind::RelayList, &self.discovery()).await;
        ev.map(|ev| parse_relay_list(&ev)).unwrap_or_default()
    }

    /// Someone's read relays (at most ten), from their kind:10002 as for
    /// [`Self::write_relays`].
    pub async fn read_relays(&self, pk: PublicKey) -> Vec<String> {
        let (read, _) = self.relay_list(pk).await;
        read.into_iter().take(MAX_WRITE_RELAYS).collect()
    }

    /// A member's write relays (at most ten): their kind:10002, torii's copy
    /// or one fetched from the discovery relays.
    pub async fn write_relays(&self, pk: PublicKey) -> Vec<String> {
        let (_, write) = self.relay_list(pk).await;
        write.into_iter().take(MAX_WRITE_RELAYS).collect()
    }

    /// Send a member's own event, signed in the dashboard, to `relays` and
    /// the discovery relays (`announce`), or to `relays` alone. torii's own
    /// host and implausible URLs are left out. Returns (accepted, failed).
    pub async fn publish_to(
        &self,
        ev: &Event,
        relays: Vec<String>,
        announce: bool,
    ) -> (Vec<String>, Vec<String>) {
        if self.names_private_address(ev) {
            tracing::info!(
                "outbox: not publishing kind {} {}: it names one of torii's private addresses",
                ev.kind.as_u16(),
                &ev.id.to_hex()[..8]
            );
            return (Vec::new(), Vec::new());
        }
        let mut set = UrlSet {
            own: &self.own,
            out: Vec::new(),
        };
        set.add(relays);
        if announce {
            set.add(self.discovery());
        }
        let wait = Duration::from_secs(45);
        match tokio::time::timeout(wait, pool::publish_many(&set.out, ev)).await {
            Ok(r) => r,
            Err(_) => (Vec::new(), set.out),
        }
    }

    /// Someone's kind:10050 DM relays. Empty if they haven't opted in.
    pub async fn dm_relays(&self, pk: PublicKey) -> Vec<String> {
        let Some(ev) = self.list(pk, Kind::from(10050), &self.discovery()).await else {
            return Vec::new();
        };
        ev.tags
            .iter()
            .filter(|t| t.kind() == "relay")
            .filter_map(|t| t.content().map(str::to_string))
            .collect()
    }

    /// The newest replaceable list of `kind` by `pk`: torii's copy, else
    /// fetched from `from` and kept. A miss is remembered for a while.
    async fn list(&self, pk: PublicKey, kind: Kind, from: &[String]) -> Option<Event> {
        let lookup = || tokio::task::block_in_place(|| self.view.latest(pk, kind));
        if let Some(ev) = lookup() {
            return Some(ev);
        }
        let key = (pk, kind.as_u16());
        if self
            .state
            .locked()
            .no_list
            .get(&key)
            .is_some_and(|t| t.elapsed() < NEGATIVE_TTL)
        {
            return None;
        }
        let from: Vec<String> = from.iter().filter(|u| net::plausible(u)).cloned().collect();
        let filter = Filter::new().author(pk).kind(kind).limit(1);
        let fetched = pool::fetch_many(&from, &filter, LIST_FETCH_TIMEOUT).await;
        if let Some(newest) = fetched.into_iter().max_by_key(|e| e.created_at) {
            tokio::task::block_in_place(|| self.view.ingest(&newest));
        }
        let found = lookup();
        if found.is_none() {
            let mut s = self.state.locked();
            if s.no_list.len() > 10_000 {
                s.no_list.clear();
            }
            s.no_list.insert(key, Instant::now());
        }
        found
    }
}
