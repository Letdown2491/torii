//! One websocket connection: NIP-42 auth, the member gate, and REQ / EVENT /
//! COUNT / NEG-* handling. All reads go through [`View`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::outbox::DmSend;
use crate::scope::{Member, Saved, View, matches_nothing};
use crate::serve::Ticket;
use crate::util::Locked as _;
use crate::{AppState, LiveEvent};

const AUTH_WINDOW_SECS: u64 = 600;
/// How many keys one connection may authenticate as (NIP-42 allows several).
const MAX_AUTHED: usize = 16;
/// How many AUTH messages one connection may send, signed in or not. Each
/// may cost a signature check, so a stranger can't spend torii's CPU on an
/// endless stream of them; with the per-address connection cap, that
/// bounds what one address can ask for.
const MAX_AUTH_TRIES: u32 = 2 * MAX_AUTHED as u32;
/// Keepalive: a ping every 30 s, the connection dropped after 60 s with
/// nothing from the client (a pong counts), and 10 s to write each reply.
const PING_EVERY: Duration = Duration::from_secs(30);
const SILENCE: Duration = Duration::from_secs(60);
const WRITE_WAIT: Duration = Duration::from_secs(10);

/// How long a connection may stay without signing in as a member. Clients
/// answer the challenge at once; a socket that never does only holds a
/// descriptor.
fn sign_in_deadline() -> Duration {
    if std::env::var_os("TORII_TEST_SHORT_TIMEOUTS").is_some() {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(120)
    }
}
/// How many EVENTs one connection may have saving at once. Saves from all
/// connections share disk commits, so a client that publishes without
/// waiting for each OK gets its events stored in a few commits, not one each.
/// A waiting save holds only its event (512 KB at most), not a thread, and a
/// connection gets about this many events stored per commit: at 32, a client
/// sending 500 a second fell behind whenever a disk sync took over 60 ms.
const MAX_SAVING: usize = 128;

/// What one connection may ask for, set well above what any client needs so
/// that only a buggy or hostile one hits them. Published in NIP-11.
pub mod limits {
    /// Live subscriptions open at once.
    pub const SUBSCRIPTIONS: usize = 128;
    /// Filters in one REQ.
    pub const FILTERS: usize = 64;
    /// Values in one filter: ids, authors, kinds and tag values together.
    /// Each is an index range to walk.
    pub const FILTER_VALUES: usize = 5_000;
    /// A subscription id's length, as NIP-01 sets it.
    pub const SUBID_LENGTH: usize = 64;
    /// Negentropy sessions open at once.
    pub const NEGENTROPY: usize = 8;
}

/// What a reader who isn't a member may ask for in public mode, per client
/// address (IPv6 by /64), in each minute.
pub mod public_limits {
    /// REQs a minute.
    pub const REQS: usize = 120;
    /// EVENTs a minute.
    pub const EVENTS: usize = 30;
    /// Requests to vanish a minute (they count as EVENTs too).
    pub const VANISH: usize = 2;
    /// Filters in one REQ.
    pub const FILTERS: usize = 4;
    /// Live subscriptions one connection may hold.
    pub const SUBSCRIPTIONS: usize = 16;
    /// Every Tor circuit comes from a different address, and a client can
    /// open a new one at will, so the onion listener's readers share one
    /// allowance, this many times an address's.
    pub const ONION_SHARE: usize = 8;
    /// Addresses counted at once. Past this, a new address is refused
    /// until the minute turns.
    pub const ADDRESSES: usize = 100_000;
}

/// What a reader who isn't a member is asking for, each with its own rate.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ask {
    Req,
    Event,
    Vanish,
}

impl Ask {
    fn per_minute(self) -> usize {
        match self {
            Ask::Req => public_limits::REQS,
            Ask::Event => public_limits::EVENTS,
            Ask::Vanish => public_limits::VANISH,
        }
    }
}

/// Per-address rates for readers and writers who aren't members (public
/// mode), counted in fixed one-minute windows: each minute starts a fresh
/// count, and the last minute's is dropped whole, so no call walks the map.
/// Members are never counted.
#[derive(Default)]
pub struct PublicRate {
    window: std::sync::Mutex<RateWindow>,
}

#[derive(Default)]
struct RateWindow {
    started: Option<Instant>,
    counts: HashMap<(std::net::IpAddr, Ask), usize>,
}

impl PublicRate {
    /// Whether `client` may make one more request of this kind this minute.
    pub fn allow(&self, client: std::net::IpAddr, ask: Ask) -> bool {
        self.allow_at(client, ask, Instant::now())
    }

    fn allow_at(&self, client: std::net::IpAddr, ask: Ask, now: Instant) -> bool {
        const WINDOW: Duration = Duration::from_secs(60);
        let (key, share) = if crate::serve::is_tor_circuit(client) {
            (crate::serve::TOR_SHARED, public_limits::ONION_SHARE)
        } else {
            (crate::serve::bucket(client), 1)
        };
        let max = ask.per_minute() * share;
        let mut w = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.started.is_none_or(|t| now.duration_since(t) >= WINDOW) {
            w.started = Some(now);
            w.counts = HashMap::new();
        }
        let full = w.counts.len() >= public_limits::ADDRESSES;
        match w.counts.get_mut(&(key, ask)) {
            Some(n) if *n >= max => false,
            Some(n) => {
                *n += 1;
                true
            }
            None if full => false,
            None => {
                w.counts.insert((key, ask), 1);
                true
            }
        }
    }
}

/// Why a subscription id or filter is refused, if it is.
fn check_query(sub: &str, filters: &[&Filter]) -> Result<(), String> {
    use limits::*;
    if sub.is_empty() || sub.chars().count() > SUBID_LENGTH {
        return Err(format!(
            "invalid: a subscription id is 1 to {SUBID_LENGTH} characters"
        ));
    }
    if filters.len() > FILTERS {
        return Err(format!("invalid: at most {FILTERS} filters per REQ"));
    }
    for f in filters {
        let values = f.ids.as_ref().map_or(0, |v| v.len())
            + f.authors.as_ref().map_or(0, |v| v.len())
            + f.kinds.as_ref().map_or(0, |v| v.len())
            + f.generic_tags.values().map(|v| v.len()).sum::<usize>();
        if values > FILTER_VALUES {
            return Err(format!(
                "invalid: at most {FILTER_VALUES} ids, authors, kinds and tag values per filter"
            ));
        }
    }
    Ok(())
}

/// The last few clients each member signed in from, kept in memory for
/// their Overview (#7): "I added torii and see nothing" is nearly always a
/// client that never signed in.
#[derive(Default)]
pub struct RecentClients(
    std::sync::Mutex<HashMap<PublicKey, std::collections::VecDeque<RecentClient>>>,
);

#[derive(Clone, serde::Serialize)]
pub struct RecentClient {
    /// When it signed in, in seconds.
    pub at: u64,
    /// Its User-Agent, as it sent it; empty if it sent none.
    pub agent: String,
}

impl RecentClients {
    const KEEP: usize = 5;

    /// A member signed in from `agent`. The same client again moves to the
    /// front rather than filling the list.
    fn note(&self, pk: PublicKey, agent: &str) {
        let mut m = self.0.locked();
        let list = m.entry(pk).or_default();
        list.retain(|c| c.agent != agent);
        list.push_front(RecentClient {
            at: Timestamp::now().as_secs(),
            agent: agent.to_string(),
        });
        list.truncate(Self::KEEP);
    }

    /// `pk`'s, newest first.
    pub fn of(&self, pk: &PublicKey) -> Vec<RecentClient> {
        self.0
            .locked()
            .get(pk)
            .map(|l| l.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// A client's User-Agent, made safe to keep and show: printable, and short.
pub fn agent_of(headers: &axum::http::HeaderMap) -> String {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

struct Session {
    /// The client's address, for public mode's rates.
    client: std::net::IpAddr,
    /// Its User-Agent, for the member's recent clients.
    agent: String,
    challenge: String,
    /// Every key this connection authenticated as, in order.
    authed: Vec<PublicKey>,
    /// AUTH messages so far, up to [`MAX_AUTH_TRIES`].
    auth_tries: u32,
    subs: HashMap<String, Vec<Filter>>,
    neg: HashMap<String, Negentropy<'static, NegentropyStorageVector>>,
}

/// Why a gated action was refused.
enum Gate {
    AuthRequired,
    Restricted,
}

impl Session {
    /// The members this connection is authenticated as, re-checked against
    /// the live allowlist so a ban applies to connections already open.
    fn members(&self, view: &View) -> Result<Vec<Member>, Gate> {
        if self.authed.is_empty() {
            return Err(Gate::AuthRequired);
        }
        let ms: Vec<Member> = self
            .authed
            .iter()
            .filter_map(|pk| view.access().admit(*pk))
            .collect();
        if ms.is_empty() {
            Err(Gate::Restricted)
        } else {
            Ok(ms)
        }
    }
}

fn gate_reason(g: &Gate, verb: &str) -> String {
    match g {
        Gate::AuthRequired => format!("auth-required: authenticate to {verb} this private relay"),
        Gate::Restricted => "restricted: your key is not authorized on this relay".into(),
    }
}

pub async fn serve(
    ws: WebSocket,
    state: Arc<AppState>,
    ticket: Option<Arc<Ticket>>,
    client: std::net::IpAddr,
    agent: String,
) {
    let mut challenge = [0u8; 16];
    getrandom(&mut challenge);
    let mut s = Session {
        client,
        agent,
        challenge: hex::encode(challenge),
        authed: Vec::new(),
        auth_tries: 0,
        subs: HashMap::new(),
        neg: HashMap::new(),
    };
    let (mut tx, mut rx) = ws.split();
    let mut live = state.live.subscribe();
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
    let mut heard = Instant::now();
    // NIP-42: a relay that advertises auth_required challenges at once.
    let hello = json!(["AUTH", s.challenge]).to_string();
    if !matches!(
        tokio::time::timeout(WRITE_WAIT, tx.send(Message::text(hello))).await,
        Ok(Ok(()))
    ) {
        return;
    }
    // EVENTs being saved off this task, and where their replies come back.
    let (saved_tx, mut saved_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<String>>();
    let mut saving = 0usize;
    let deadline = tokio::time::sleep(sign_in_deadline());
    tokio::pin!(deadline);
    let mut member = false;
    let evicted = async {
        match &ticket {
            Some(t) => t.evicted().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(evicted);
    let mut subs = crate::metrics::SubGauge::default();
    loop {
        subs.set(s.subs.len());
        if !member && s.members(&state.view).is_ok() {
            member = true;
            if let Some(t) = &ticket {
                t.signed_in();
            }
        }
        let out: Vec<Message> = tokio::select! {
            // In public mode, readers who never sign in are welcome; the
            // per-address cap still bounds how many sockets they hold.
            _ = &mut deadline, if !member && !state.view.public_mode() => {
                let _ = tokio::time::timeout(WRITE_WAIT, tx.send(Message::Close(None))).await;
                return;
            },
            _ = &mut evicted => return,
            msg = rx.next() => {
                heard = Instant::now();
                let t = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => continue,
                };
                let mut out = Vec::new();
                // Anything but an EVENT sees this connection's earlier EVENTs
                // stored (a REQ right after publishing finds the note), and
                // EVENTs wait their turn past the in-flight cap.
                let event = is_event(t.as_str());
                let wait_for = if event {
                    saving.saturating_sub(MAX_SAVING - 1)
                } else {
                    saving
                };
                for _ in 0..wait_for {
                    let r = saved_rx.recv().await.unwrap_or_default();
                    crate::metrics::count_oks(&r);
                    out.extend(r);
                    saving -= 1;
                }
                // Store reads block briefly.
                match tokio::task::block_in_place(|| handle(&mut s, &state, t.as_str())) {
                    Handled::Reply(r) => {
                        if event {
                            crate::metrics::count_oks(&r);
                        }
                        out.extend(r)
                    }
                    // A deletion waits for this connection's earlier EVENTs,
                    // and the next message waits for it.
                    Handled::Publish(m, ev) if ev.kind == Kind::EventDeletion => {
                        for _ in 0..saving {
                            let r = saved_rx.recv().await.unwrap_or_default();
                            crate::metrics::count_oks(&r);
                            out.extend(r);
                        }
                        saving = 0;
                        let r = tokio::task::block_in_place(|| publish(&state, m, ev));
                        crate::metrics::count_oks(&r);
                        out.extend(r);
                    }
                    Handled::Publish(m, ev) => {
                        saving += 1;
                        // The save that finds nobody committing wakes the
                        // committer thread.
                        if publish_queued(&state, m, ev, saved_tx.clone()) {
                            let _ = state.commit.send(());
                        }
                    }
                }
                out.into_iter().map(Message::text).collect()
            },
            Some(r) = saved_rx.recv(), if saving > 0 => {
                saving -= 1;
                crate::metrics::count_oks(&r);
                r.into_iter().map(Message::text).collect()
            },
            ev = live.recv() => match ev {
                Ok(ev) => deliver(&s, &state.view, &ev)
                    .into_iter()
                    .map(Message::text)
                    .collect(),
                // Fell so far behind that live events were dropped: say so
                // on every live subscription, so clients re-request with
                // `since` rather than believe their feed is complete.
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    // A connection with no subscriptions missed nothing: it
                    // was busy sending, not following a feed.
                    if !s.subs.is_empty() {
                        lagged(n);
                    }
                    std::mem::take(&mut s.subs)
                        .into_keys()
                        .map(|sub| {
                            Message::text(
                                json!(["CLOSED", sub, "error: this connection fell behind and missed live events; resubscribe"]).to_string(),
                            )
                        })
                        .collect()
                }
                Err(_) => return,
            },
            _ = ping.tick() => {
                if heard.elapsed() >= SILENCE {
                    return;
                }
                vec![Message::Ping(Default::default())]
            },
        };
        // One flush for the whole reply: a REQ's events and its EOSE leave
        // in as few writes as the socket takes, not one each.
        if out.is_empty() {
            continue;
        }
        let send = async {
            for m in out {
                tx.feed(m).await?;
            }
            tx.flush().await
        };
        match tokio::time::timeout(WRITE_WAIT, send).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
}

/// Log dropped live events, at most once a minute across all connections.
fn lagged(n: u64) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static MISSED: AtomicU64 = AtomicU64::new(0);
    static LAST: AtomicU64 = AtomicU64::new(0);
    crate::metrics::LAGGED.fetch_add(n, Ordering::Relaxed);
    let missed = MISSED.fetch_add(n, Ordering::Relaxed) + n;
    let now = Timestamp::now().as_secs();
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        MISSED.fetch_sub(missed, Ordering::Relaxed);
        tracing::info!(
            "live: slow connections missed {missed} live events; their subscriptions were closed so they resubscribe"
        );
    }
}

/// Live delivery: matching subscriptions, filtered by entitlement.
/// Filters first, since most connections want most events not at all, and
/// entitlement (which takes locks) only for an event some filter wants.
fn deliver(s: &Session, view: &View, live: &LiveEvent) -> Vec<String> {
    let ev = &live.ev;
    let wanted: Vec<&String> = s
        .subs
        .iter()
        .filter(|(_, fs)| fs.iter().any(|f| torii_store::matches(f, ev)))
        .map(|(id, _)| id)
        .collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    let served = match s.members(view) {
        Ok(ms) => view.can_serve(&ms, ev),
        Err(_) => view.can_serve_public(ev),
    };
    if !served {
        return Vec::new();
    }
    wanted
        .into_iter()
        .map(|id| event_frame(id, &live.json))
        .collect()
}

/// `["EVENT", sub, event]`, with the event's JSON spliced in as it is.
fn event_frame(sub: &str, event_json: &str) -> String {
    let sub = Value::from(sub).to_string();
    let mut f = String::with_capacity(12 + sub.len() + event_json.len());
    f.push_str("[\"EVENT\",");
    f.push_str(&sub);
    f.push(',');
    f.push_str(event_json);
    f.push(']');
    f
}

fn handle(s: &mut Session, state: &AppState, text: &str) -> Handled {
    let msg = match ClientMessage::from_json(text) {
        Ok(m) => m,
        Err(e) => {
            return Handled::Reply(vec![
                json!(["NOTICE", format!("error: could not parse message: {e}")]).to_string(),
            ]);
        }
    };
    match msg {
        ClientMessage::Event(ev) => {
            if s.members(&state.view).is_err() && state.view.public_mode() {
                return Handled::Reply(inbound(s, state, &ev));
            }
            event(s, &state.view, &ev)
        }
        msg => Handled::Reply(reply(s, state, msg)),
    }
}

/// Every message but EVENT.
fn reply(s: &mut Session, state: &AppState, msg: ClientMessage) -> Vec<String> {
    match msg {
        ClientMessage::Auth(ev) => auth(s, state, &ev),
        // Taken by `handle` above.
        ClientMessage::Event(_) => Vec::new(),
        ClientMessage::Req {
            subscription_id,
            filters,
        } => crate::metrics::timed(&crate::metrics::REQ, || {
            req(s, state, subscription_id.to_string(), filters)
        }),
        ClientMessage::Close(id) => {
            s.subs.remove(&id.to_string());
            Vec::new()
        }
        ClientMessage::Count {
            subscription_id,
            filter,
        } => crate::metrics::timed(&crate::metrics::COUNT, || {
            count(s, &state.view, subscription_id.to_string(), &filter)
        }),
        ClientMessage::NegOpen {
            subscription_id,
            filter,
            initial_message,
        } => crate::metrics::timed(&crate::metrics::NEG, || {
            neg_open_msg(
                s,
                &state.view,
                subscription_id.to_string(),
                &filter,
                &initial_message,
            )
        }),
        ClientMessage::NegMsg {
            subscription_id,
            message,
        } => crate::metrics::timed(&crate::metrics::NEG, || {
            neg_msg(s, &state.view, subscription_id.to_string(), &message)
        }),
        ClientMessage::NegClose { subscription_id } => {
            s.neg.remove(&subscription_id.to_string());
            Vec::new()
        }
    }
}

/// NIP-42 AUTH: one more key on this connection, up to [`MAX_AUTHED`].
fn auth(s: &mut Session, state: &AppState, ev: &Event) -> Vec<String> {
    s.auth_tries = s.auth_tries.saturating_add(1);
    if s.auth_tries > MAX_AUTH_TRIES {
        return vec![
            json!([
                "OK",
                ev.id,
                false,
                "rate-limited: too many AUTH attempts on this connection"
            ])
            .to_string(),
        ];
    }
    let ok = check_auth(s, &state.own, ev).and_then(|()| {
        if !s.authed.contains(&ev.pubkey) && s.authed.len() >= MAX_AUTHED {
            return Err(format!(
                "restricted: at most {MAX_AUTHED} keys per connection"
            ));
        }
        Ok(())
    });
    match &ok {
        Ok(()) => tracing::debug!(
            "conn: {} signed in as {}",
            s.client,
            &ev.pubkey.to_hex()[..8]
        ),
        Err(e) => tracing::debug!("conn: sign-in from {} refused: {e}", s.client),
    }
    if ok.is_ok() && !s.authed.contains(&ev.pubkey) {
        s.authed.push(ev.pubkey);
        if state.view.access().admit(ev.pubkey).is_some() {
            state.clients.note(ev.pubkey, &s.agent);
        }
    }
    vec![json!(["OK", ev.id, ok.is_ok(), ok.err().unwrap_or_default()]).to_string()]
}

/// REQ: the stored events each filter matches, EOSE, and a live
/// subscription for the filters that can still match something new.
fn req(
    s: &mut Session,
    state: &AppState,
    sub: String,
    filters: Vec<Cow<'_, Filter>>,
) -> Vec<String> {
    let view = &state.view;
    // NIP-01: a REQ replaces any subscription with the same id, whatever
    // becomes of the new one.
    s.subs.remove(&sub);
    let refs: Vec<&Filter> = filters.iter().map(|f| f.as_ref()).collect();
    if let Err(e) = check_query(&sub, &refs) {
        return vec![json!(["CLOSED", sub, e]).to_string()];
    }
    match s.members(view) {
        Ok(ms) => member_req(s, view, sub, &ms, filters),
        Err(_) if view.public_mode() => public_req(s, state, sub, filters),
        Err(g) => closed(s, &sub, &g, "read from"),
    }
}

/// A member's REQ, past the checks: what the members may see, then a live
/// subscription.
fn member_req(
    s: &mut Session,
    view: &View,
    sub: String,
    ms: &[Member],
    filters: Vec<Cow<'_, Filter>>,
) -> Vec<String> {
    let mut out = Vec::new();
    // NIP-67: "finish" when every filter came back short of its page, so
    // nothing that matched was left out.
    let mut finished = true;
    let pages = match view.read_all(ms, filters.iter().map(|f| f.as_ref())) {
        Ok(p) => p,
        Err(e) => return vec![json!(["CLOSED", sub, format!("error: {e}")]).to_string()],
    };
    for (f, (evs, cut)) in filters.iter().zip(pages) {
        finished &= !cut && (matches_nothing(f) || evs.len() < view.page_limit(f));
        out.extend(evs.iter().map(|ev| event_frame(&sub, ev)));
    }
    out.push(if finished {
        json!(["EOSE", sub, ["finish"]]).to_string()
    } else {
        json!(["EOSE", sub]).to_string()
    });
    // A by-id REQ needs no live listener, and nor does a filter that can
    // match nothing.
    let live: Vec<Filter> = filters
        .into_iter()
        .map(|f| f.into_owned())
        .filter(|f| f.ids.is_none() && !matches_nothing(f))
        .collect();
    if !live.is_empty() {
        if s.subs.len() >= limits::SUBSCRIPTIONS {
            // The stored events went out; there's no room to keep listening.
            out.push(
                json!([
                    "CLOSED",
                    sub,
                    format!(
                        "blocked: at most {} open subscriptions per connection; close one first",
                        limits::SUBSCRIPTIONS
                    )
                ])
                .to_string(),
            );
        } else {
            s.subs.insert(sub, live);
        }
    }
    out
}

/// A REQ from a reader who isn't a member, in public mode: the public view
/// (see scope/public.rs), under tighter limits.
fn public_req(
    s: &mut Session,
    state: &AppState,
    sub: String,
    filters: Vec<Cow<'_, Filter>>,
) -> Vec<String> {
    if !state.public_rate.allow(s.client, Ask::Req) {
        return vec![
            json!([
                "CLOSED",
                sub,
                "rate-limited: too many requests from your address; sign in as a member, or slow down"
            ])
            .to_string(),
        ];
    }
    if filters.len() > public_limits::FILTERS {
        return vec![
            json!([
                "CLOSED",
                sub,
                format!(
                    "blocked: at most {} filters per REQ without signing in",
                    public_limits::FILTERS
                )
            ])
            .to_string(),
        ];
    }
    let view = &state.view;
    let mut out = Vec::new();
    let mut finished = true;
    for f in &filters {
        match view.read_public(f) {
            Ok((evs, cut)) => {
                let page = view.page_limit(f).min(crate::scope::PUBLIC_LIMIT);
                finished &= !cut && (matches_nothing(f) || evs.len() < page);
                out.extend(evs.iter().map(|ev| event_frame(&sub, ev)));
            }
            Err(e) => return vec![json!(["CLOSED", sub, format!("error: {e}")]).to_string()],
        }
    }
    out.push(if finished {
        json!(["EOSE", sub, ["finish"]]).to_string()
    } else {
        json!(["EOSE", sub]).to_string()
    });
    let live: Vec<Filter> = filters
        .into_iter()
        .map(|f| f.into_owned())
        .filter(|f| f.ids.is_none() && !matches_nothing(f))
        .collect();
    if !live.is_empty() {
        if s.subs.len() >= public_limits::SUBSCRIPTIONS {
            out.push(
                json!([
                    "CLOSED",
                    sub,
                    format!(
                        "blocked: at most {} open subscriptions without signing in; close one first",
                        public_limits::SUBSCRIPTIONS
                    )
                ])
                .to_string(),
            );
        } else {
            s.subs.insert(sub, live);
        }
    }
    out
}

/// An EVENT from someone who isn't signed in as a member, in public mode:
/// its signature first, so nothing below is spent on a forgery, then what
/// it is and whom it's for, then the store. Nothing accepted here is sent
/// on by the outbox.
fn inbound(s: &Session, state: &AppState, ev: &Event) -> Vec<String> {
    let no = |why: String| vec![json!(["OK", ev.id, false, why]).to_string()];
    if !state.public_rate.allow(s.client, Ask::Event) {
        return no("rate-limited: too many events from your address; slow down".into());
    }
    if let Err(e) = ev.verify() {
        return no(format!("invalid: {e}"));
    }
    let taken = match state.view.inbound(ev, &s.authed) {
        Ok(t) => t,
        Err(why) => {
            let mut out = no(why.clone());
            if why.starts_with("auth-required:") {
                out.insert(0, json!(["AUTH", s.challenge]).to_string());
            }
            return out;
        }
    };
    let accepted = |why: &str| vec![json!(["OK", ev.id, true, why]).to_string()];
    match taken {
        // Muted or blocked: answered as if taken, so a stranger can't tell
        // a private mute or block from an acceptance.
        crate::scope::Inbound::Dropped => return accepted(""),
        crate::scope::Inbound::Vanish if !state.public_rate.allow(s.client, Ask::Vanish) => {
            return no(
                "rate-limited: too many requests to vanish from your address; slow down".into(),
            );
        }
        _ => {}
    }
    match state.view.save_inbound(ev) {
        Ok(new) => {
            if new {
                let _ = state.live.send(Arc::new(LiveEvent::new(ev.clone())));
            }
            accepted(if new {
                ""
            } else {
                "duplicate: already have this event"
            })
        }
        Err(e) => no(e),
    }
}

/// NIP-45 COUNT.
fn count(s: &Session, view: &View, sub: String, filter: &Filter) -> Vec<String> {
    if let Err(e) = check_query(&sub, &[filter]) {
        return vec![json!(["CLOSED", sub, e]).to_string()];
    }
    match s.members(view) {
        Ok(ms) => match view.count(&ms, filter) {
            // NIP-45: a count cut short is a lower bound, and says so.
            Ok((n, false)) => vec![json!(["COUNT", sub, {"count": n}]).to_string()],
            Ok((n, true)) => {
                vec![json!(["COUNT", sub, {"count": n, "approximate": true}]).to_string()]
            }
            Err(e) => vec![json!(["CLOSED", sub, format!("error: {e}")]).to_string()],
        },
        Err(g) => closed(s, &sub, &g, "count on"),
    }
}

/// NIP-77 NEG-OPEN: a negentropy session over what this connection may read.
fn neg_open_msg(
    s: &mut Session,
    view: &View,
    sub: String,
    filter: &Filter,
    init_hex: &str,
) -> Vec<String> {
    // A NEG-OPEN replaces a session with the same id.
    s.neg.remove(&sub);
    if let Err(e) = check_query(&sub, &[filter]) {
        return vec![json!(["NEG-ERR", sub, e]).to_string()];
    }
    if s.neg.len() >= limits::NEGENTROPY {
        return vec![
            json!([
                "NEG-ERR",
                sub,
                format!(
                    "blocked: at most {} negentropy sessions per connection; close one first",
                    limits::NEGENTROPY
                )
            ])
            .to_string(),
        ];
    }
    let ms = match s.members(view) {
        Ok(ms) => ms,
        Err(g) => return closed(s, &sub, &g, "sync with"),
    };
    match neg_open(view, &ms, filter, init_hex) {
        Ok((neg, reply)) => {
            s.neg.insert(sub.clone(), neg);
            vec![json!(["NEG-MSG", sub, reply]).to_string()]
        }
        Err(e) => vec![json!(["NEG-ERR", sub, e]).to_string()],
    }
}

/// NIP-77 NEG-MSG: the next round of an open session.
fn neg_msg(s: &mut Session, view: &View, sub: String, message: &str) -> Vec<String> {
    // The session was opened by a member; re-check in case of a ban.
    if let Err(g) = s.members(view) {
        s.neg.remove(&sub);
        return closed(s, &sub, &g, "sync with");
    }
    let Some(neg) = s.neg.get_mut(&sub) else {
        return vec![json!(["NEG-ERR", sub, "closed: no such negentropy session"]).to_string()];
    };
    match hex::decode(message)
        .map_err(|e| e.to_string())
        .and_then(|b| neg.reconcile(&b).map_err(|e| format!("{e:?}")))
    {
        Ok(reply) => vec![json!(["NEG-MSG", sub, hex::encode(reply)]).to_string()],
        Err(e) => vec![json!(["NEG-ERR", sub, format!("error: {e}")]).to_string()],
    }
}

/// What [`handle`] made of a message.
enum Handled {
    Reply(Vec<String>),
    /// An EVENT that passed the gate, for [`publish`].
    Publish(Member, Event),
}

/// An EVENT up to the point of saving it: member gate, signature and NIP-70.
fn event(s: &Session, view: &View, ev: &Event) -> Handled {
    let auth_msg = |s: &Session| json!(["AUTH", s.challenge]).to_string();
    // The member gate first: a stranger's EVENT costs no signature check.
    let ms = match s.members(view) {
        Ok(ms) => ms,
        Err(g) => {
            let mut out =
                vec![json!(["OK", ev.id, false, gate_reason(&g, "write to")]).to_string()];
            if matches!(g, Gate::AuthRequired) {
                out.insert(0, auth_msg(s));
            }
            return Handled::Reply(out);
        }
    };
    if let Err(e) = ev.verify() {
        return Handled::Reply(vec![
            json!(["OK", ev.id, false, format!("invalid: {e}")]).to_string(),
        ]);
    }
    // Written as its author when the connection is authenticated as
    // them, otherwise as the first member.
    let m = *ms
        .iter()
        .find(|m| m.pubkey() == ev.pubkey)
        .unwrap_or(&ms[0]);
    if ev.is_protected() && m.pubkey() != ev.pubkey {
        return Handled::Reply(vec![
            json!([
                "OK",
                ev.id,
                false,
                "blocked: must be published by the event author"
            ])
            .to_string(),
        ]);
    }
    if crate::kinds::embeds_protected(ev.kind.as_u16(), &ev.content) {
        return Handled::Reply(vec![
            json!([
                "OK",
                ev.id,
                false,
                "blocked: reposts of protected events can't embed them"
            ])
            .to_string(),
        ]);
    }
    Handled::Publish(m, ev.clone())
}

/// Store a member's event, then send it live and on to their other relays,
/// waiting for the commit. For deletions, which must wait their turn.
fn publish(state: &AppState, m: Member, ev: Event) -> Vec<String> {
    match route(state, &m, ev) {
        Ok(ev) => {
            let saved = state.view.save(&m, &ev);
            published(state, m, ev, saved)
        }
        Err(reply) => reply,
    }
}

/// [`publish`] without holding a thread while the commit waits: the replies
/// go to `done` once the event is on disk. Several EVENTs of one connection
/// can be saving at once, and their commits are shared. True if the caller
/// must commit the queue (see [`View::commit_queued`]).
fn publish_queued(
    state: &Arc<AppState>,
    m: Member,
    ev: Event,
    done: tokio::sync::mpsc::UnboundedSender<Vec<String>>,
) -> bool {
    let ev = match route(state, &m, ev) {
        Ok(ev) => ev,
        Err(reply) => {
            let _ = done.send(reply);
            return false;
        }
    };
    let st = state.clone();
    let stored = ev.clone();
    state.view.save_then(&m, &ev, move |saved| {
        let _ = done.send(published(&st, m, stored, saved));
    })
}

/// What happens to an EVENT before it is stored. A gift wrap for a non-member
/// is routed, not kept: the replies for it are the Err.
fn route(state: &AppState, m: &Member, ev: Event) -> Result<Event, Vec<String>> {
    if state.outbox.route_only(&ev) {
        let id = ev.id;
        // Passed on, not stored, but a banned event goes nowhere from here.
        if state.view.event_banned(&id) {
            return Err(vec![
                json!([
                    "OK",
                    id,
                    false,
                    "blocked: this event is banned from this relay"
                ])
                .to_string(),
            ]);
        }
        return Err(match state.outbox.forward_dm(m.pubkey(), ev) {
            DmSend::Sending => vec![json!(["OK", id, true, ""]).to_string()],
            DmSend::Duplicate => {
                vec![json!(["OK", id, true, "duplicate: already sent"]).to_string()]
            }
            DmSend::RateLimited => vec![
                json!([
                    "OK",
                    id,
                    false,
                    "rate-limited: too many DMs sent; try again in a few minutes"
                ])
                .to_string(),
            ],
        });
    }
    // Fetch the notes a bookmark or pin list points at.
    if crate::hydrate::is_content_list(ev.kind) {
        state.hydrator.enqueue(&ev);
    }
    Ok(ev)
}

/// After a member's event is saved: send it live and on to their other
/// relays, and answer the EVENT.
fn published(state: &AppState, m: Member, ev: Event, saved: Saved) -> Vec<String> {
    match saved {
        Saved::New => {
            let _ = state.live.send(Arc::new(LiveEvent::new(ev.clone())));
            let id = ev.id;
            state.outbox.on_member_publish(m.pubkey(), ev);
            vec![json!(["OK", id, true, ""]).to_string()]
        }
        // Already held here doesn't mean it reached the member's
        // other relays: send it on again. Only the author's own re-send,
        // and never a version that has since been replaced.
        Saved::Duplicate(why) => {
            let id = ev.id;
            if ev.pubkey == m.pubkey() && why != crate::scope::SUPERSEDED {
                state.outbox.on_member_publish(m.pubkey(), ev);
            }
            vec![json!(["OK", id, true, why]).to_string()]
        }
        Saved::Rejected(why) => vec![json!(["OK", ev.id, false, why]).to_string()],
        Saved::Failed(e) if e.is_full() => {
            vec![json!(["OK", ev.id, false, "error: the relay's storage is full"]).to_string()]
        }
        Saved::Failed(e) => vec![json!(["OK", ev.id, false, format!("error: {e}")]).to_string()],
    }
}

/// Is this message an EVENT? A cheap look at its start, before parsing.
fn is_event(text: &str) -> bool {
    text.trim_start()
        .strip_prefix('[')
        .is_some_and(|r| r.trim_start().starts_with("\"EVENT\""))
}

fn closed(s: &Session, sub: &str, g: &Gate, verb: &str) -> Vec<String> {
    let mut out = Vec::new();
    if matches!(g, Gate::AuthRequired) {
        out.push(json!(["AUTH", s.challenge]).to_string());
    }
    out.push(json!(["CLOSED", sub, gate_reason(g, verb)]).to_string());
    out
}

fn neg_open(
    view: &View,
    ms: &[Member],
    filter: &Filter,
    init_hex: &str,
) -> Result<(Negentropy<'static, NegentropyStorageVector>, String), String> {
    let mut storage = NegentropyStorageVector::new();
    let items = view
        .negentropy_items(ms, filter)
        .map_err(|e| format!("error: {e}"))?
        .ok_or_else(|| {
            format!(
                "blocked: too many events to sync at once (at most {}); sync in parts, by time range for instance",
                crate::scope::NEG_MAX
            )
        })?;
    for (ts, id) in items {
        storage
            .insert(ts, Id::from_byte_array(id))
            .map_err(|e| format!("error: {e:?}"))?;
    }
    storage.seal().map_err(|e| format!("error: {e:?}"))?;
    let mut neg = Negentropy::owned(storage, 60_000).map_err(|e| format!("error: {e:?}"))?;
    let init = hex::decode(init_hex).map_err(|e| format!("error: {e}"))?;
    let reply = neg.reconcile(&init).map_err(|e| format!("error: {e:?}"))?;
    Ok((neg, hex::encode(reply)))
}

/// NIP-42: kind 22242, fresh, signed, our challenge, our URL.
fn check_auth(s: &Session, own: &crate::own::OwnHosts, ev: &Event) -> Result<(), String> {
    // Everything cheap first; the signature last.
    if ev.kind != Kind::Authentication {
        return Err("invalid: not an AUTH event".into());
    }
    let now = Timestamp::now().as_secs();
    if ev.created_at.as_secs().abs_diff(now) > AUTH_WINDOW_SECS {
        return Err("invalid: AUTH event is too old or too far in the future".into());
    }
    let tag = |name: &str| crate::util::tag_value(ev, name).map(str::to_string);
    if tag("challenge").as_deref() != Some(s.challenge.as_str()) {
        return Err("invalid: challenge mismatch".into());
    }
    // Never the Host header: whoever connects chooses that. The refusal
    // doesn't list the addresses torii does answer to.
    let relay = tag("relay").unwrap_or_default();
    if !own.is_own_url(&relay) {
        return Err(format!(
            "invalid: this relay doesn't answer to {relay:?} (its operator can add the host to private_hosts)"
        ));
    }
    ev.verify().map_err(|e| format!("invalid: {e}"))
}

fn getrandom(buf: &mut [u8]) {
    rand::fill(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tor_circuit_shares_one_allowance() {
        let rate = PublicRate::default();
        let now = Instant::now();
        let circuit = |n: u16| std::net::IpAddr::from([0xfc00, 0xdead, 0xbeef, 0x4dad, 0, 0, 0, n]);
        let share = public_limits::EVENTS * public_limits::ONION_SHARE;
        for n in 0..share {
            assert!(rate.allow_at(circuit(n as u16), Ask::Event, now));
        }
        assert!(
            !rate.allow_at(circuit(60_000), Ask::Event, now),
            "a fresh circuit got a fresh allowance"
        );
        // An ordinary address has its own.
        let home = std::net::IpAddr::from([192, 0, 2, 1]);
        assert!(rate.allow_at(home, Ask::Event, now));
        // A new minute starts a new count.
        assert!(rate.allow_at(circuit(1), Ask::Event, now + Duration::from_secs(61)));
    }

    #[test]
    fn each_ask_has_its_own_rate_and_the_map_is_bounded() {
        let rate = PublicRate::default();
        let now = Instant::now();
        let home = std::net::IpAddr::from([192, 0, 2, 1]);
        for _ in 0..public_limits::VANISH {
            assert!(rate.allow_at(home, Ask::Vanish, now));
        }
        assert!(!rate.allow_at(home, Ask::Vanish, now));
        assert!(rate.allow_at(home, Ask::Req, now));
        // Fill the map: a new address is refused until the minute turns,
        // and the ones counted keep their allowance.
        for n in 0..public_limits::ADDRESSES as u32 {
            let ip = std::net::IpAddr::from((0x0a00_0000 + n).to_be_bytes());
            rate.allow_at(ip, Ask::Req, now);
        }
        let late = std::net::IpAddr::from([198, 51, 100, 7]);
        assert!(!rate.allow_at(late, Ask::Req, now));
        assert!(rate.allow_at(home, Ask::Req, now));
        assert!(rate.allow_at(late, Ask::Req, now + Duration::from_secs(60)));
    }
}

/// The fuzz targets' way in (see fuzz.rs): a connection signed in as a
/// member, fed one client message at a time as [`serve`] would, but with the
/// [`View`] alone instead of the whole [`AppState`]. An EVENT stops where it
/// would be saved, and an AUTH after its checks.
#[cfg(fuzzing)]
pub(crate) struct FuzzConn {
    s: Session,
    own: crate::own::OwnHosts,
}

#[cfg(fuzzing)]
impl FuzzConn {
    pub(crate) fn new(member: PublicKey, own: crate::own::OwnHosts) -> Self {
        let s = Session {
            client: std::net::Ipv4Addr::LOCALHOST.into(),
            agent: String::new(),
            challenge: "fuzz".into(),
            authed: vec![member],
            auth_tries: 0,
            subs: HashMap::new(),
            neg: HashMap::new(),
        };
        Self { s, own }
    }

    pub(crate) fn message(&mut self, view: &View, text: &str) -> Vec<String> {
        let s = &mut self.s;
        let _ = is_event(text);
        let msg = match ClientMessage::from_json(text) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        match msg {
            ClientMessage::Event(ev) => match event(s, view, &ev) {
                Handled::Reply(r) => r,
                Handled::Publish(..) => Vec::new(),
            },
            ClientMessage::Auth(ev) => {
                let _ = check_auth(s, &self.own, &ev);
                Vec::new()
            }
            ClientMessage::Req {
                subscription_id,
                filters,
            } => {
                let sub = subscription_id.to_string();
                s.subs.remove(&sub);
                let refs: Vec<&Filter> = filters.iter().map(|f| f.as_ref()).collect();
                if let Err(e) = check_query(&sub, &refs) {
                    return vec![e];
                }
                let ms = s.members(view).unwrap_or_default();
                member_req(s, view, sub, &ms, filters)
            }
            ClientMessage::Close(id) => {
                s.subs.remove(&id.to_string());
                Vec::new()
            }
            ClientMessage::Count {
                subscription_id,
                filter,
            } => count(s, view, subscription_id.to_string(), &filter),
            ClientMessage::NegOpen {
                subscription_id,
                filter,
                initial_message,
            } => neg_open_msg(
                s,
                view,
                subscription_id.to_string(),
                &filter,
                &initial_message,
            ),
            ClientMessage::NegMsg {
                subscription_id,
                message,
            } => neg_msg(s, view, subscription_id.to_string(), &message),
            ClientMessage::NegClose { subscription_id } => {
                s.neg.remove(&subscription_id.to_string());
                Vec::new()
            }
        }
    }
}
