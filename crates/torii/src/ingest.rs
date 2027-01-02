//! Ingest: pull members' follows' events in from wherever those follows
//! publish (their NIP-65 write relays), and members' mentions and DMs from the
//! members' own read and kind:10050 relays. Everything lands in the store;
//! anything new also goes to live subscribers, who see it if scoping lets them.
//!
//! One resolve builds a generation: the author set (ingesting members plus
//! their follows), relay lists for all of them, a routing table (relay to
//! authors), and one subscription per relay and chunk of authors. A refresh
//! re-resolves and replaces the generation if the author set changed.
//!
//! Feed relays are profiled (see profile.rs): routing skips relays that have
//! proven to deliver nothing while `avoid_dead_relays` is on, and an author
//! whose relays are all dead weight is also asked about on the discovery
//! relays.
//!
//! With `negentropy_sync` on, a reconcile pass (every `reconcile_hours`, and
//! on demand from the dashboard) asks each feed relay over NIP-77 which of
//! its authors' events torii lacks, per retention tier, and fetches just
//! those. A relay that can't is left alone for a day.
//!
//! What ingested events point at is fetched by hydrate.rs, and the
//! conversations members are in by thread.rs.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nostr::prelude::*;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::AppState;
use crate::config::Config;
use crate::util::Locked as _;
use crate::{coverage, kinds, net, pool, scope};

/// The SOCKS username that keeps a member's subscriptions on a Tor circuit
/// of their own. It only goes to the local proxy.
fn isolation(member: &PublicKey) -> String {
    format!("torii-member-{}", &member.to_hex()[..16])
}
/// Gift wraps' created_at is randomized up to two days back (NIP-59), so the
/// live window for them must reach further.
const DM_LOOKBACK: Duration = Duration::from_secs(72 * 3600);

pub const MAX_FOLLOWS_PER_MEMBER: usize = 100_000;
const MAX_CONCURRENT_DIALS: usize = 24;
const MAX_READ_RELAYS: usize = 10;
const MAX_DM_RELAYS: usize = 8;
/// Authors per relay-list prefetch query.
const PREFETCH_CHUNK: usize = 500;
const PREFETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest the first pass's history may keep the dashboard's warm-up
/// note up: a relay that never answers shouldn't.
const WARMUP_MAX: Duration = Duration::from_secs(180);
const BACKFILL_PAGE_TIMEOUT: Duration = Duration::from_secs(90);
const BACKFILL_CONCURRENCY: usize = 8;
const WOT_REFRESH: Duration = Duration::from_secs(3600);
/// A reconcile's first pass waits this long after startup, for the feed's
/// connections to come up.
const RECONCILE_WARMUP: Duration = Duration::from_secs(45);
/// How long a relay that can't do NIP-77 is left alone.
const NEG_RECHECK: Duration = Duration::from_secs(24 * 3600);
const NEG_TIMEOUT: Duration = Duration::from_secs(90);
const NEG_CONCURRENCY: usize = 6;
/// Local ids enumerated per reconcile filter; past it, the excess is
/// fetched again, which costs time but not correctness.
const NEG_LOCAL_CAP: usize = 100_000;
/// Missing events asked for per REQ after a reconcile.
const NEG_FETCH_CHUNK: usize = 500;
/// How often relays' deliveries are sampled into their reputation.
const REPUTATION_SAMPLE: Duration = Duration::from_secs(180);
/// Follows per follow-list query when loading a web of trust.
const WOT_FETCH_CHUNK: usize = 200;

pub struct Ingest {
    state: Arc<AppState>,
    /// The running generation's tasks; replacing it aborts them.
    generation: Mutex<JoinSet<()>>,
    current: Mutex<BTreeSet<PublicKey>>,
    /// The current feed routing, for reconcile passes.
    routing: Mutex<Routing>,
    /// The feed's relays the monitors were last asked about, and those of
    /// them routing may skip (all but members' own).
    candidates: Mutex<(Vec<String>, Vec<String>)>,
    reconciling: AtomicBool,
}

/// relay URL -> who to ask it about
type Routing = HashMap<String, Vec<PublicKey>>;

/// Which part of ingest a subscription serves.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    /// Follows' write relays: profiled, and hydrated.
    Feed,
    /// Members' read relays: hydrated.
    Inbox,
    /// Members' DM relays.
    Dms,
}

impl Ingest {
    pub fn new(state: Arc<AppState>) -> Arc<Self> {
        Arc::new(Self {
            state,
            generation: Mutex::new(JoinSet::new()),
            current: Mutex::default(),
            routing: Mutex::default(),
            candidates: Mutex::default(),
            reconciling: AtomicBool::new(false),
        })
    }

    /// The config as it is on disk now: NIP-86 changes members there.
    fn conf(&self) -> Arc<Config> {
        self.state.config()
    }

    pub async fn run(self: Arc<Self>) {
        if let Some(proxy) = crate::net::tor_proxy() {
            tracing::info!("tor: waiting for a circuit before resolving the follow graph...");
            let probe = self.conf().discovery_relays();
            if crate::net::wait_for_tor(&proxy, &probe, Duration::from_secs(120)).await {
                tracing::info!("tor: circuit ready");
            } else {
                tracing::warn!("tor: no circuit after 120s, resolution may be degraded");
            }
        }
        tokio::spawn(sample_reputation(self.state.clone()));
        tokio::spawn(self.clone().reconcile_loop());
        tokio::spawn(self.clone().monitor_loop());
        // Whether subscriptions are running, so a pause stops them once and
        // a resume restarts them.
        let (mut first, mut running, mut wot) = (true, false, false);
        let mut forced = false;
        loop {
            if self.state.paused() {
                if running {
                    self.stop();
                    running = false;
                }
            } else {
                if first {
                    let cfg = self.conf();
                    self.state
                        .warmup
                        .begin(&cfg.data_dir, cfg.member_keys().len());
                }
                let authors = self.resolve_authors().await;
                if first {
                    self.state.warmup.relay_lists(authors.len());
                    self.clone().start(authors, false).await;
                    tokio::spawn(self.clone().watch_warmup());
                    (first, running) = (false, true);
                } else if authors.is_empty() {
                    tracing::info!("ingest: no authors resolved yet (follow lists not found)");
                } else if forced || !running || *self.current.locked() != authors {
                    // After a pause, backfill covers what the pause missed,
                    // and the webs of trust catch up on follow lists.
                    if !running {
                        self.state.wake.wot.notify_one();
                    }
                    self.clone().start(authors, true).await;
                    running = true;
                }
            }
            // The webs of trust read the follow lists the first pass
            // stored, so they start after it (or at once, if paused).
            if !wot {
                tokio::spawn(self.clone().wot_loop());
                wot = true;
            }
            let every = Duration::from_secs(self.conf().ingest.refresh_minutes * 60);
            forced = tokio::select! {
                _ = tokio::time::sleep(every) => false,
                _ = self.state.wake.resolve.notified() => true,
            };
        }
    }

    /// Follow the first pass's relays until each has sent what it had
    /// (or proved dead weight), then end the warm-up. A relay that never
    /// answers doesn't hold it up past `WARMUP_MAX`.
    async fn watch_warmup(self: Arc<Self>) {
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let t = self.state.profiler.totals();
            self.state.warmup.answered(t.answered);
            if t.answered >= t.relays || started.elapsed() > WARMUP_MAX {
                self.state.warmup.finish(&self.conf().data_dir);
                return;
            }
        }
    }

    /// End every subscription and backfill, for a pause.
    fn stop(&self) {
        *self.generation.locked() = JoinSet::new();
        self.current.locked().clear();
        tracing::info!("ingest: paused; not fetching from other relays until it's turned back on");
    }

    /// Members' follow lists (from the discovery relays and the store), and
    /// the union of ingesting members and their follows.
    async fn resolve_authors(&self) -> BTreeSet<PublicKey> {
        let cfg = self.conf();
        let members = cfg.member_keys();
        if members.is_empty() {
            return BTreeSet::new();
        }
        let disc = cfg.discovery_relays();
        // The outbox looks up relay and DM-relay lists on the same relays.
        self.state.outbox.set_discovery(disc.clone());
        let filter = Filter::new()
            .authors(members.clone())
            .kind(Kind::ContactList);
        for ev in pool::fetch_many(&plausible(&disc), &filter, PREFETCH_TIMEOUT).await {
            self.keep(&ev);
        }
        let ingesting: HashSet<PublicKey> = cfg.ingest_keys().into_iter().collect();
        let mut union = BTreeSet::new();
        for m in members {
            if !ingesting.contains(&m) {
                continue;
            }
            union.insert(m);
            if let Some(list) =
                tokio::task::block_in_place(|| self.state.view.latest(m, Kind::ContactList))
            {
                let follows: Vec<PublicKey> = list.tags.public_keys().collect();
                if follows.len() > MAX_FOLLOWS_PER_MEMBER {
                    tracing::info!(
                        "ingest: member {} follows {} accounts; ingesting the first {MAX_FOLLOWS_PER_MEMBER}",
                        &m.to_hex()[..8],
                        follows.len()
                    );
                }
                union.extend(follows.into_iter().take(MAX_FOLLOWS_PER_MEMBER));
            }
        }
        union
    }

    /// Load members' webs of trust now, then hourly: they change slowly.
    async fn wot_loop(self: Arc<Self>) {
        loop {
            if self.conf().ingest.wot_inbox != Some(false) && !self.state.paused() {
                self.load_wot().await;
            }
            tokio::select! {
                _ = tokio::time::sleep(WOT_REFRESH) => {}
                _ = self.state.wake.wot.notified() => {}
            }
        }
    }

    /// Each member's follows and their follows' follows. Follow lists come
    /// from the store, topped up from the discovery relays.
    async fn load_wot(&self) {
        let cfg = self.conf();
        let disc = plausible(&cfg.discovery_relays());
        let members = cfg.member_keys();
        for m in &members {
            let follows: Vec<PublicKey> =
                tokio::task::block_in_place(|| self.state.view.latest(*m, Kind::ContactList))
                    .map(|l| l.tags.public_keys().take(MAX_FOLLOWS_PER_MEMBER).collect())
                    .unwrap_or_default();
            for chunk in follows.chunks(WOT_FETCH_CHUNK) {
                let f = Filter::new()
                    .authors(chunk.to_vec())
                    .kind(Kind::ContactList);
                for ev in pool::fetch_many(&disc, &f, PREFETCH_TIMEOUT).await {
                    self.keep_quietly(&ev);
                }
            }
            // Not the member: they're never filtered, and someone who follows
            // nobody gets an empty set, which hides nothing (as in Go).
            let mut set: HashSet<u64> = HashSet::new();
            let mut cover = scope::WotCover {
                follows: follows.len(),
                found: 0,
            };
            for f in &follows {
                set.insert(scope::wot_key(f));
                if let Some(list) =
                    tokio::task::block_in_place(|| self.state.view.latest(*f, Kind::ContactList))
                {
                    cover.found += 1;
                    set.extend(
                        list.tags
                            .public_keys()
                            .take(MAX_FOLLOWS_PER_MEMBER)
                            .map(|p| scope::wot_key(&p)),
                    );
                }
            }
            if !self.state.view.set_wot(*m, set, cover) {
                tracing::info!(
                    "wot: kept the previous web of trust for {}: this load found follow lists for only {} of {} follows",
                    &m.to_hex()[..8],
                    cover.found,
                    cover.follows
                );
            }
        }
        self.state.view.retain_wot(&members);
        tracing::info!(
            "wot: refreshed web-of-trust filters for {} member(s)",
            members.len()
        );
    }

    /// Store an ingested event; send it live if it's new.
    fn keep(&self, ev: &Event) -> bool {
        let new = self.keep_quietly(ev);
        if new {
            let _ = self
                .state
                .live
                .send(Arc::new(crate::LiveEvent::new(ev.clone())));
        }
        new
    }

    /// Store only: history shouldn't look like it just happened.
    fn keep_quietly(&self, ev: &Event) -> bool {
        let new = tokio::task::block_in_place(|| self.state.view.ingest(ev));
        if new {
            self.state.ingest_stats.record();
        }
        new
    }

    /// Start a new generation for `authors`, replacing the running one.
    async fn start(self: Arc<Self>, authors: BTreeSet<PublicKey>, backfill: bool) {
        let cfg = self.conf();
        let disc = cfg.discovery_relays();
        let members = cfg.member_keys();

        // Relay lists and profiles in a few batched queries, so routing can
        // use everyone's declared write relays.
        let wanted: Vec<PublicKey> = authors
            .iter()
            .chain(members.iter())
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let (mut fetched, mut checked, mut lists) = (0, 0, 0);
        for chunk in wanted.chunks(PREFETCH_CHUNK) {
            let f = Filter::new()
                .authors(chunk.to_vec())
                .kinds([Kind::RelayList, Kind::Metadata]);
            for ev in pool::fetch_many(&plausible(&disc), &f, PREFETCH_TIMEOUT).await {
                self.keep(&ev);
                fetched += 1;
                lists += usize::from(ev.kind == Kind::RelayList);
            }
            checked += chunk.len();
            self.state.warmup.checked(checked, lists);
        }
        tracing::info!("ingest: prefetched {fetched} relay-list and profile events");

        let mut dm_lists = HashMap::new();
        for m in &members {
            dm_lists.insert(*m, self.state.outbox.dm_relays(*m).await);
        }
        // Each author's usable write relays, read once for the monitors'
        // candidates and for routing.
        let writes: Vec<(PublicKey, Vec<String>)> = authors
            .iter()
            .map(|a| (*a, self.usable(self.relay_list(*a).1)))
            .collect();
        self.consult_monitors(&cfg, &members, &dm_lists, &writes)
            .await;
        let feed = self.feed_routing(writes, &disc);
        let inbox = self.member_routing(&members, |pk| {
            let (read, _) = self.relay_list(pk);
            read.into_iter().take(MAX_READ_RELAYS).collect()
        });
        let dms = self.member_routing(&members, |pk| {
            dm_lists
                .get(&pk)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .take(MAX_DM_RELAYS)
                .collect()
        });

        let now = Timestamp::now().as_secs();
        let since = Timestamp::from(now.saturating_sub(cfg.ingest.initial_lookback_hours * 3600));
        let dm_since = Timestamp::from(now.saturating_sub(DM_LOOKBACK.as_secs()));
        let mut kinds: Vec<Kind> = cfg.ingest.kinds.iter().map(|k| Kind::from(*k)).collect();
        // Requests to vanish are honoured whatever kinds are gathered.
        if !kinds.contains(&Kind::from(kinds::VANISH)) {
            kinds.push(Kind::from(kinds::VANISH));
        }
        let gate: pool::DialGate = Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS));

        let mut tasks = JoinSet::new();
        let mut subs = 0;
        let prof = &self.state.profiler;
        prof.start_generation();
        for (url, batch) in &feed {
            prof.on_subscribe(url, batch.len());
            for chunk in batch.chunks(cfg.ingest.max_authors_per_req) {
                let f = Filter::new()
                    .authors(chunk.to_vec())
                    .kinds(kinds.clone())
                    .since(since);
                self.spawn_sub(&mut tasks, url, f, &gate, Source::Feed, None);
                subs += 1;
            }
        }
        // Inbox and DM relays are the members' own, not the source fleet, so
        // they aren't profiled.
        // One REQ per member, never one naming several: a relay would learn
        // that they share this relay, and who gets DMs. Under Tor each
        // member also gets their own connection and circuit.
        for (url, mems) in &inbox {
            for m in mems {
                let f = Filter::new()
                    .pubkey(*m)
                    .kinds(kinds::INBOX.map(Kind::from))
                    .since(since);
                self.spawn_sub(&mut tasks, url, f, &gate, Source::Inbox, Some(isolation(m)));
            }
        }
        for (url, mems) in &dms {
            for m in mems {
                let f = Filter::new()
                    .pubkey(*m)
                    .kind(Kind::from(kinds::GIFT_WRAP))
                    .since(dm_since);
                self.spawn_sub(&mut tasks, url, f, &gate, Source::Dms, Some(isolation(m)));
            }
        }
        if backfill {
            let this = self.clone();
            let (feed, inbox) = (feed.clone(), inbox.clone());
            tasks.spawn(async move { this.backfill(feed, inbox, since).await });
        }
        tracing::info!(
            "ingest: live feed for {} authors across {} relays ({subs} subscriptions), inbox across {}, DMs across {}",
            authors.len(),
            feed.len(),
            inbox.len(),
            dms.len()
        );
        self.state.ingest_stats.set_authors(authors.len());
        self.state
            .warmup
            .history(feed.len(), cfg.ingest.initial_lookback_hours);
        *self.current.locked() = authors;
        *self.routing.locked() = feed;
        // Dropping the old set aborts the old generation's subscriptions.
        *self.generation.locked() = tasks;
    }

    fn spawn_sub(
        self: &Arc<Self>,
        tasks: &mut JoinSet<()>,
        url: &str,
        f: Filter,
        gate: &pool::DialGate,
        source: Source,
        isolation: Option<String>,
    ) {
        let this = self.clone();
        let (url, started) = (url.to_string(), std::time::Instant::now());
        let profiled = source == Source::Feed;
        let members: HashSet<PublicKey> = this.conf().member_keys().into_iter().collect();
        tasks.spawn(pool::subscribe(
            url.clone(),
            f,
            gate.clone(),
            isolation,
            move |got| match got {
                pool::Got::Event(ev) => {
                    this.keep(&ev);
                    if profiled {
                        this.state.profiler.on_event(&url);
                    }
                    // Fetch what feed and inbox events point at, and the
                    // conversations members are in. (Gift wraps are opaque.)
                    let state = &this.state;
                    match source {
                        Source::Feed => {
                            state.hydrator.enqueue(&ev);
                            if members.contains(&ev.pubkey) {
                                state.threads.enqueue(state, ev.pubkey, &ev, true);
                            }
                        }
                        // Only what a member will see: a stranger the WoT
                        // filter hides can't make torii fetch on their say.
                        Source::Inbox => {
                            if tokio::task::block_in_place(|| state.view.seen_by_a_member(&ev)) {
                                state.hydrator.enqueue(&ev);
                                state.threads.enqueue_from(state, &ev, &members);
                            }
                        }
                        Source::Dms => {}
                    }
                }
                pool::Got::Eose if profiled => {
                    this.state.profiler.on_eose(&url, started.elapsed());
                }
                pool::Got::Eose => {}
                pool::Got::Closed if profiled => this.state.profiler.on_closed(&url),
                pool::Got::Closed => {}
            },
        ));
    }

    /// (read, write) relays from someone's stored kind:10002.
    fn relay_list(&self, pk: PublicKey) -> (Vec<String>, Vec<String>) {
        let Some(ev) = tokio::task::block_in_place(|| self.state.view.latest(pk, Kind::RelayList))
        else {
            return (Vec::new(), Vec::new());
        };
        crate::outbox::parse_relay_list(&ev)
    }

    /// Ask the trusted relay monitors (NIP-66) about the source relays this
    /// routing could use, when due, and settle which of them it skips.
    /// Members' own relays (write, read and DM) and the discovery relays are
    /// never candidates: monitors only steer the fleet of follows' relays.
    async fn consult_monitors(
        &self,
        cfg: &Config,
        members: &[PublicKey],
        dm_lists: &HashMap<PublicKey, Vec<String>>,
        writes: &[(PublicKey, Vec<String>)],
    ) {
        let disc = cfg.discovery_relays();
        let mut own: HashSet<String> = self.usable(disc.clone()).into_iter().collect();
        for m in members {
            let (read, write) = self.relay_list(*m);
            let dm = dm_lists.get(m).cloned().unwrap_or_default();
            own.extend(self.usable(read.into_iter().chain(write).chain(dm).collect()));
        }
        // Members' write relays are asked about too, for the Sources tab,
        // but never skipped. The relays most authors use come first, so a
        // capped refresh covers them.
        let mut uses: HashMap<&String, usize> = HashMap::new();
        for u in writes.iter().flat_map(|(_, urls)| urls) {
            *uses.entry(u).or_default() += 1;
        }
        let mut asked: Vec<String> = uses.keys().map(|u| (*u).clone()).collect();
        asked.sort_by(|a, b| uses[b].cmp(&uses[a]).then_with(|| a.cmp(b)));
        let candidates: Vec<String> = asked
            .iter()
            .filter(|u| !own.contains(*u))
            .cloned()
            .collect();
        let monitors = &self.state.monitors;
        monitors
            .refresh(&cfg.monitors_used(), &plausible(&disc), &asked, false)
            .await;
        let (routed, set_aside) = monitors.decide(&candidates);
        if set_aside {
            tracing::warn!(
                "monitors: the trusted monitors say most of the {} source relays are offline; ignoring them this round",
                candidates.len()
            );
        } else if !routed.skipped.is_empty() {
            tracing::info!(
                "monitors: skipping {} source relay(s) the trusted monitors report offline",
                routed.skipped.len()
            );
        }
        monitors.set_routed(routed);
        *self.candidates.locked() = (asked, candidates);
    }

    /// Refresh the monitors' reports hourly, and route again when what they
    /// say changes which relays are skipped.
    async fn monitor_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(crate::monitors::REFRESH).await;
            let cfg = self.conf();
            let keys = cfg.monitors_used();
            if keys.is_empty() || cfg.ingest.paused {
                continue;
            }
            let (asked, candidates) = self.candidates.locked().clone();
            let monitors = &self.state.monitors;
            let disc = plausible(&cfg.discovery_relays());
            monitors.refresh(&keys, &disc, &asked, true).await;
            if monitors.decide(&candidates).0.skipped != monitors.routed().skipped {
                tracing::info!("monitors: the monitors' verdicts changed; routing again");
                self.state.wake.resolve.notify_one();
            }
        }
    }

    /// Each author's declared write relays (two usable ones, skipping dead
    /// weight and relays the monitors report offline, fast ones first), or
    /// the discovery relays for authors with no usable kind:10002 relay. An
    /// author whose relays are all dead weight keeps them, so they're still
    /// sampled and can recover, and is asked about on the discovery relays
    /// too, where copies of their notes may turn up.
    fn feed_routing(&self, writes: Vec<(PublicKey, Vec<String>)>, disc: &[String]) -> Routing {
        let rep = &self.state.reputation;
        let pick = coverage::Pick {
            avoid: self.conf().ingest.avoid_dead_relays,
            dead: |u: &str| rep.is_empty(u),
            monitors: self.state.monitors.routed(),
        };
        let mut routing: Routing = HashMap::new();
        let mut uncovered = 0;
        for (a, write) in writes {
            let mut usable = pick.reachable(write);
            if usable.is_empty() {
                usable = self.usable(disc.to_vec());
            }
            let all_dead =
                pick.avoid && !usable.is_empty() && usable.iter().all(|u| rep.is_empty(u));
            let mut picked = pick.feed_relays(usable);
            if all_dead {
                uncovered += 1;
                picked.extend(pick.feed_relays(self.usable(disc.to_vec())));
            }
            for url in picked {
                let authors = routing.entry(url).or_default();
                if !authors.contains(&a) {
                    authors.push(a);
                }
            }
        }
        if uncovered > 0 {
            tracing::info!(
                "coverage: {uncovered} follow(s) whose relays all look dead from here; also routing them via the discovery relays"
            );
        }
        routing
    }

    /// relay -> members, from each member's relays per `relays_of`.
    fn member_routing(
        &self,
        members: &[PublicKey],
        relays_of: impl Fn(PublicKey) -> Vec<String>,
    ) -> Routing {
        let mut routing: Routing = HashMap::new();
        for m in members {
            for url in self.usable(relays_of(*m)) {
                routing.entry(url).or_default().push(*m);
            }
        }
        routing
    }

    /// Normalized, deduplicated, dialable, and not torii itself.
    fn usable(&self, urls: Vec<String>) -> Vec<String> {
        net::relay_targets(&self.state.own, urls)
    }

    /// Reconcile after a warm-up, then every `reconcile_hours`, or when the
    /// dashboard asks.
    async fn reconcile_loop(self: Arc<Self>) {
        tokio::select! {
            _ = tokio::time::sleep(RECONCILE_WARMUP) => {}
            _ = self.state.wake.reconcile.notified() => {}
        }
        loop {
            // A pass can take many minutes; run it aside so a trigger meanwhile
            // finds it already running instead of queueing a second one.
            tokio::spawn(self.clone().reconcile_all());
            let every = Duration::from_secs(self.conf().ingest.reconcile_hours * 3600);
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = self.state.wake.reconcile.notified() => {}
            }
        }
    }

    /// One NIP-77 pass over the feed relays, per retention tier so nothing
    /// lands older than its kind is kept. Single-flight.
    async fn reconcile_all(self: Arc<Self>) {
        let cfg = self.conf();
        if !cfg.ingest.negentropy_sync
            || cfg.ingest.paused
            || self.reconciling.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let _reconciling = crate::ClearOnDrop(&self.reconciling);
        let routing = self.routing.locked().clone();
        let tiers = kind_tiers(&cfg, &cfg.ingest.kinds);
        let now = Timestamp::now().as_secs();
        let (gained, capable, skipped) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let sem = Arc::new(Semaphore::new(NEG_CONCURRENCY));
        let mut set = JoinSet::new();
        for (url, authors) in &routing {
            if self.state.profiler.neg_skip(url, NEG_RECHECK) {
                skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let (this, sem, tiers) = (self.clone(), sem.clone(), tiers.clone());
            let (url, authors) = (url.clone(), authors.clone());
            let (gained, capable) = (gained.clone(), capable.clone());
            set.spawn(async move {
                let Ok(_permit) = sem.acquire().await else {
                    return;
                };
                let (mut ok, mut n) = (false, 0);
                for (days, kinds) in tiers {
                    let since = Timestamp::from(now.saturating_sub(days * 86_400));
                    let f = Filter::new()
                        .authors(authors.clone())
                        .kinds(kinds)
                        .since(since);
                    match this.reconcile_one(&url, &f).await {
                        Ok(got) => {
                            ok = true;
                            n += got;
                        }
                        // Failing at first contact means it likely can't do
                        // NIP-77 at all: don't wait out a timeout per tier.
                        Err(_) if !ok => break,
                        Err(_) => {}
                    }
                }
                this.state.profiler.on_negentropy(&url, ok, n);
                if ok {
                    capable.fetch_add(1, Ordering::Relaxed);
                    gained.fetch_add(n, Ordering::Relaxed);
                }
            });
        }
        while set.join_next().await.is_some() {}
        let skipped = skipped.load(Ordering::Relaxed);
        tracing::info!(
            "ingest: negentropy reconcile done: {}/{} relays NIP-77 capable, {skipped} skipped (known incapable), +{} events gap-filled",
            capable.load(Ordering::Relaxed),
            routing.len() - skipped,
            gained.load(Ordering::Relaxed)
        );
    }

    /// Reconcile one filter with one relay and fetch what's missing. Returns
    /// how many events were new here.
    async fn reconcile_one(&self, url: &str, f: &Filter) -> Result<u64, String> {
        let view = self.state.view.clone();
        let local = tokio::task::block_in_place(|| view.local_ids(f, NEG_LOCAL_CAP));
        let need = pool::negentropy_need(url, f, local, NEG_TIMEOUT).await?;
        let mut added = 0;
        for chunk in need.chunks(NEG_FETCH_CHUNK) {
            // The ids, and still the reconciled filter: a relay can't slip in
            // events the filter wouldn't match.
            let q = f.clone().ids(chunk.to_vec());
            for ev in pool::fetch(url, &q, NEG_TIMEOUT).await {
                if self.keep_quietly(&ev) {
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Walk history behind the live window, each kind only as deep as it is
    /// kept, so pruning doesn't immediately throw it away again.
    async fn backfill(self: Arc<Self>, feed: Routing, inbox: Routing, from: Timestamp) {
        let cfg = self.conf();
        let mut by_depth: HashMap<u64, Vec<Kind>> = HashMap::new();
        for k in &cfg.ingest.kinds {
            let days = cfg
                .retention_days(*k)
                .unwrap_or_else(|| cfg.max_retention_days());
            by_depth.entry(days).or_default().push(Kind::from(*k));
        }
        let mut inbox_depth: HashMap<u64, Vec<Kind>> = HashMap::new();
        for k in kinds::INBOX {
            let days = cfg
                .retention_days(k)
                .unwrap_or_else(|| cfg.max_retention_days());
            inbox_depth.entry(days).or_default().push(Kind::from(k));
        }
        // (relay, filter, horizon, whether its deliveries count in its profile)
        let mut jobs: Vec<(String, Filter, Timestamp, bool)> = Vec::new();
        let horizon =
            |days: u64| Timestamp::from(Timestamp::now().as_secs().saturating_sub(days * 86_400));
        for (days, kinds) in &by_depth {
            for (url, batch) in &feed {
                for chunk in batch.chunks(cfg.ingest.max_authors_per_req) {
                    jobs.push((
                        url.clone(),
                        Filter::new().authors(chunk.to_vec()).kinds(kinds.clone()),
                        horizon(*days),
                        true,
                    ));
                }
            }
        }
        for (days, kinds) in &inbox_depth {
            for (url, mems) in &inbox {
                jobs.push((
                    url.clone(),
                    Filter::new().pubkeys(mems.clone()).kinds(kinds.clone()),
                    horizon(*days),
                    false,
                ));
            }
        }
        let sem = Arc::new(Semaphore::new(BACKFILL_CONCURRENCY));
        let mut set = JoinSet::new();
        for (url, base, h, profiled) in jobs {
            if from <= h {
                continue;
            }
            let (this, sem) = (self.clone(), sem.clone());
            let (pages, size) = (cfg.ingest.backfill_max_pages, cfg.ingest.backfill_page_size);
            set.spawn(async move {
                let Ok(_permit) = sem.acquire().await else {
                    return 0;
                };
                this.backfill_pages(&url, base, from, h, (pages, size), profiled)
                    .await
            });
        }
        let mut total = 0;
        while let Some(n) = set.join_next().await {
            total += n.unwrap_or(0);
        }
        if total > 0 {
            tracing::info!("ingest: backfill added {total} historical events");
        }
    }

    /// Page one relay backward from `from` to `horizon`. Returns how many
    /// events were new.
    async fn backfill_pages(
        &self,
        url: &str,
        base: Filter,
        from: Timestamp,
        horizon: Timestamp,
        (pages, size): (usize, usize),
        profiled: bool,
    ) -> usize {
        let mut until = from;
        let mut added = 0;
        for _ in 0..pages {
            if until <= horizon {
                break;
            }
            let f = base.clone().until(until).limit(size);
            let evs = pool::fetch(url, &f, BACKFILL_PAGE_TIMEOUT).await;
            let Some(oldest) = evs.iter().map(|e| e.created_at).min() else {
                break;
            };
            for ev in &evs {
                if self.keep_quietly(ev) {
                    added += 1;
                }
                if profiled {
                    self.state.profiler.on_event(url);
                }
            }
            if oldest >= until {
                break;
            }
            until = Timestamp::from(oldest.as_secs().saturating_sub(1));
        }
        added
    }
}

/// Every few minutes, turn each feed relay's deliveries into a reputation
/// sample, and save.
async fn sample_reputation(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(REPUTATION_SAMPLE);
    tick.tick().await;
    loop {
        tick.tick().await;
        for st in state.profiler.snapshot() {
            state.reputation.sample(&st.url, st.events);
        }
        tokio::task::block_in_place(|| state.reputation.save());
    }
}

/// `kinds` grouped by how many days each is kept, deepest window first.
fn kind_tiers(cfg: &Config, kinds: &[u16]) -> Vec<(u64, Vec<Kind>)> {
    let mut by: HashMap<u64, Vec<Kind>> = HashMap::new();
    for k in kinds {
        let days = cfg
            .retention_days(*k)
            .unwrap_or_else(|| cfg.max_retention_days());
        by.entry(days).or_default().push(Kind::from(*k));
    }
    let mut out: Vec<(u64, Vec<Kind>)> = by.into_iter().collect();
    out.sort_by_key(|(d, _)| std::cmp::Reverse(*d));
    out
}

fn plausible(urls: &[String]) -> Vec<String> {
    urls.iter().filter(|u| net::plausible(u)).cloned().collect()
}
