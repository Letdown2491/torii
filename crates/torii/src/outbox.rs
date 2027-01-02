//! The outbox: torii as a keyless write proxy. When a member publishes a
//! signed event, torii sends that same event on to the member's NIP-65 write
//! relays, and for replies, mentions, reactions, reposts and highlights to
//! each tagged person's read relays (see [`kinds::is_notify`]). Gift wraps (NIP-17) go only to their recipients'
//! kind:10050 DM relays, and a wrap for a non-member is routed but not kept.
//! torii never signs anything.
//!
//! A relay that didn't take a member's event is tried again later, on the
//! schedule in [`crate::personal`] (a minute, ten minutes, an hour, six
//! hours), unless its refusal was one another try wouldn't change. The
//! schedule lives in the delivery records, so it survives a restart, and
//! the Archive can retry an event's failed relays by hand.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nostr::prelude::*;
use tokio::sync::Semaphore;

use crate::kinds;
use crate::personal::{BlastRecord, Delivery};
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
/// How often due retries are looked for.
const RETRY_TICK: Duration = Duration::from_secs(15);
const RETRY_TICK_TEST: Duration = Duration::from_millis(250);
/// Events retried per tick at most; the rest wait for the next one.
const RETRIES_PER_TICK: usize = 32;
/// How long a manual retry waits for the relays before answering.
const MANUAL_RETRY_WAIT: Duration = Duration::from_secs(45);

/// What a relay's answer means for retrying. An OK false is final unless
/// the relay says it is busy or broken (`rate-limited:`, `error:`): a
/// `blocked:`, `invalid:`, `restricted:`, `pow:` or `auth-required:` relay
/// would refuse the same event again, and torii can't sign in as the member.
pub fn delivery(r: &Result<(), pool::Refusal>) -> Delivery {
    match r {
        Ok(()) => Delivery::Ok,
        Err(pool::Refusal::Unreachable(e)) => Delivery::Retry(e.clone()),
        Err(e @ pool::Refusal::Penalized(left)) => {
            // The next check after the penalty ends.
            Delivery::Wait(e.to_string(), left.as_secs() + 1)
        }
        Err(pool::Refusal::Refused(why)) => {
            let transient = ["rate-limited:", "error:"]
                .iter()
                .any(|p| why.trim_start().starts_with(p));
            if transient {
                Delivery::Retry(why.clone())
            } else {
                Delivery::Refused(why.clone())
            }
        }
    }
}

/// Why a manual retry didn't run.
#[derive(Debug, PartialEq, Eq)]
pub enum RetryRefused {
    /// torii has no record of sending it, or no longer holds it.
    Unknown,
    /// Every relay already took it.
    NothingFailed,
    /// A retry of it is running now.
    Busy,
    /// Over the member's blast rate.
    RateLimited,
    /// The relays didn't answer in time.
    TimedOut,
}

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
    /// Events being retried now, so a tick and a manual retry don't send
    /// the same one twice.
    retrying: HashSet<EventId>,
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
            self.personal.record_blast(&ev, &[]);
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
            && !self.own.names_private_address(ev)
    }

    /// See [`OwnHosts::names_private_address`](crate::own::OwnHosts::names_private_address).
    pub fn names_private_address(&self, ev: &Event) -> bool {
        self.own.names_private_address(ev)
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
        // No quick second try here: the relays that failed in a way that
        // might pass are retried on the schedule, without holding a permit
        // while they wait.
        let results: Vec<(String, Delivery)> = pool::publish_each(&targets, &ev)
            .await
            .into_iter()
            .map(|(u, r)| (u, delivery(&r)))
            .collect();
        self.personal.record_blast(&ev, &results);
        let ok = results.iter().filter(|(_, d)| *d == Delivery::Ok).count();
        tracing::warn!(
            "outbox: blasted {short} (kind {}) to {ok}/{} relays",
            ev.kind.as_u16(),
            results.len()
        );
    }

    /// Look for due retries for as long as torii runs.
    pub async fn retry_loop(self: Arc<Self>) {
        let tick = if crate::personal::fast_retries() {
            RETRY_TICK_TEST
        } else {
            RETRY_TICK
        };
        loop {
            tokio::time::sleep(tick).await;
            self.retry_due();
        }
    }

    /// Start the retries that are due, as far as each member's blast rate
    /// allows: a retry spends the rate as a post does, and one over it
    /// waits for a later tick.
    fn retry_due(self: &Arc<Self>) {
        let now = Timestamp::now().as_secs();
        // Copied out, so the two locks are never held together.
        let busy = self.state.locked().retrying.clone();
        let due = self
            .personal
            .due_retries(now, RETRIES_PER_TICK, |id| busy.contains(id));
        for r in due {
            {
                let mut st = self.state.locked();
                if !st.blast_rate.allow(r.member, BLAST_RATE_MAX) {
                    continue;
                }
                st.retrying.insert(r.id);
            }
            let this = self.clone();
            tokio::spawn(async move {
                let _ = this.retry(r.member, r.id, r.urls, true).await;
            });
        }
    }

    /// Send a member's event again to `urls`, and record how it went. The
    /// caller has marked it as being retried; this unmarks it.
    async fn retry(
        &self,
        member: PublicKey,
        id: EventId,
        urls: Vec<String>,
        auto: bool,
    ) -> Option<BlastRecord> {
        let out = self.retry_inner(member, id, urls, auto).await;
        self.state.locked().retrying.remove(&id);
        out
    }

    async fn retry_inner(
        &self,
        member: PublicKey,
        id: EventId,
        urls: Vec<String>,
        auto: bool,
    ) -> Option<BlastRecord> {
        let held = tokio::task::block_in_place(|| self.view.own_event(member, &id));
        let Some(ev) = held.filter(|ev| self.blastable(ev)) else {
            // Deleted, or its author is no longer a member: nothing to send.
            self.personal.cancel_retries(&member, &id);
            return None;
        };
        // The targets are checked again: torii's own addresses may have
        // changed since the first send, and a relay that is now one of them
        // is given up on.
        let (send, dropped): (Vec<String>, Vec<String>) = urls
            .into_iter()
            .partition(|u| net::relay_targets(&self.own, [u.clone()]).as_slice() == [u.clone()]);
        let Ok(_permit) = self.sem.acquire().await else {
            return None;
        };
        let mut results: Vec<(String, Delivery)> = pool::publish_each(&send, &ev)
            .await
            .into_iter()
            .map(|(u, r)| (u, delivery(&r)))
            .collect();
        results.extend(
            dropped
                .into_iter()
                .map(|u| (u, Delivery::Refused("not a relay torii sends to".into()))),
        );
        let ok = results.iter().filter(|(_, d)| *d == Delivery::Ok).count();
        tracing::info!(
            "outbox: retried {} to {ok}/{} relays that hadn't taken it",
            &id.to_hex()[..8],
            results.len()
        );
        self.personal.record_retry(&member, &id, &results, auto)
    }

    /// Retry the relays a member's own event failed to reach, now, and
    /// return its delivery record as it then stands.
    pub async fn retry_now(
        &self,
        member: PublicKey,
        id: EventId,
    ) -> Result<BlastRecord, RetryRefused> {
        let urls = self
            .personal
            .failed_relays(&member, &id)
            .ok_or(RetryRefused::Unknown)?;
        if urls.is_empty() {
            return Err(RetryRefused::NothingFailed);
        }
        {
            let mut st = self.state.locked();
            if st.retrying.contains(&id) {
                return Err(RetryRefused::Busy);
            }
            if !st.blast_rate.allow(member, BLAST_RATE_MAX) {
                return Err(RetryRefused::RateLimited);
            }
            st.retrying.insert(id);
        }
        let run = self.retry(member, id, urls, false);
        match tokio::time::timeout(MANUAL_RETRY_WAIT, run).await {
            Ok(Some(rec)) => Ok(rec),
            Ok(None) => Err(RetryRefused::Unknown),
            Err(_) => {
                // The relays didn't all answer in time. The send was
                // dropped with the wait; unmark it so it can be tried again.
                self.state.locked().retrying.remove(&id);
                Err(RetryRefused::TimedOut)
            }
        }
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
        if self.own.names_private_address(ev) {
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

#[cfg(test)]
mod delivery_tests {
    use super::*;
    use pool::Refusal::{Refused, Unreachable};

    #[test]
    fn only_transient_failures_are_retried() {
        let retried = |r: Result<(), pool::Refusal>| matches!(delivery(&r), Delivery::Retry(_));
        assert_eq!(delivery(&Ok(())), Delivery::Ok);
        assert!(retried(Err(Unreachable("timed out".into()))));
        assert_eq!(
            delivery(&Err(pool::Refusal::Penalized(Duration::from_secs(40)))),
            Delivery::Wait("in penalty box, 40s remaining".into(), 41)
        );
        assert!(retried(Err(Refused("rate-limited: slow down".into()))));
        assert!(retried(Err(Refused("error: database busy".into()))));
        for why in [
            "blocked: not on the whitelist",
            "invalid: bad signature",
            "restricted: members only",
            "pow: difficulty 30 required",
            "auth-required: sign in",
            "rejected",
            "",
        ] {
            assert_eq!(
                delivery(&Err(Refused(why.into()))),
                Delivery::Refused(why.into())
            );
        }
    }
}
