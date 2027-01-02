//! Talking to other relays: publish an event, fetch by filter, keep a
//! subscription open.
//!
//! Each relay gets one connection, shared by every request to it and kept
//! open while it's in use. A relay that refuses a
//! connection goes in the penalty box: no dial is tried for 30 s × 1.5 per
//! failure in a row, up to 10 minutes, so a dead relay in someone's list
//! isn't redialed for every event.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::net;
use crate::util::Locked as _;

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(20);
/// A connection that has been quiet this long is pinged if something is
/// using it, and closed if nothing is.
const IDLE: Duration = Duration::from_secs(120);
const PENALTY_BASE: f64 = 30.0;
const PENALTY_MAX: f64 = 600.0;

static POOL: LazyLock<Pool> = LazyLock::new(Pool::default);

/// The most relay connections open at once. Relay lists and hints come from
/// strangers, so without a cap they could have torii hold sockets to
/// thousands of hosts; past it a dial fails, as an unreachable relay's does,
/// until one closes. The inbound budget leaves these descriptors free.
pub const MAX_OUTBOUND: usize = 1024;
/// Relay connections open now.
static OPEN: AtomicUsize = AtomicUsize::new(0);

/// Connections to other relays open now.
pub fn open_count() -> usize {
    OPEN.load(Ordering::Relaxed)
}

/// Counts one open relay connection while it lives.
struct Open;

impl Open {
    fn take() -> Option<Self> {
        if OPEN.fetch_add(1, Ordering::AcqRel) >= MAX_OUTBOUND {
            OPEN.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Open)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct Pool {
    /// One slot per relay; its lock makes concurrent callers share one dial.
    conns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<Conn>>>>>,
    /// Failures in a row, and when the next dial may be tried.
    penalty: Mutex<HashMap<String, (u32, Instant)>>,
    next_sub: AtomicU64,
}

/// A handle on a live connection's task.
#[derive(Clone)]
struct Conn {
    tx: mpsc::UnboundedSender<Cmd>,
    /// The Tor proxy it was dialled through, if any. A connection is only
    /// handed out while routing is still the same.
    via: Option<String>,
}

enum Cmd {
    Req {
        id: String,
        msg: String,
        out: mpsc::Sender<Msg>,
    },
    /// End a REQ (`CLOSE`) or a negentropy session (`NEG-CLOSE`).
    Close { id: String, verb: &'static str },
    /// A follow-up message on an open subscription.
    Send(String),
    /// Close the connection: its subscriptions end and redial.
    Shutdown,
    Publish {
        id: String,
        msg: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

/// What a subscription receives.
enum Msg {
    Event(Value),
    Eose,
    Closed,
    /// A NEG-MSG payload (hex).
    Neg(String),
    /// NEG-ERR: the relay won't or can't reconcile.
    NegErr(String),
}

/// The shared connection to `url`, dialing it if there is none.
async fn conn(url: &str) -> Result<Conn, String> {
    conn_as(url, None).await
}

/// [`conn`], under Tor on a connection and circuit of `isolation`'s own.
/// Without Tor every connection leaves from the same address, so sharing
/// one costs nothing more and `isolation` is ignored.
async fn conn_as(url: &str, isolation: Option<&str>) -> Result<Conn, String> {
    let isolation = isolation.filter(|_| net::tor_proxy().is_some());
    let mut key = net::normalize(url).unwrap_or_else(|| url.to_string());
    if let Some(iso) = isolation {
        key = format!("{key}#{iso}");
    }
    // A host that won't answer is the same host whatever the path.
    let host = host_key(url).unwrap_or_else(|| key.clone());
    let slot = {
        let mut conns = POOL.conns.locked();
        if conns.len() >= SWEEP_AT && !conns.contains_key(&key) {
            sweep(&mut conns);
        }
        conns.entry(key.clone()).or_default().clone()
    };
    let mut slot = slot.lock().await;
    let via = net::tor_proxy();
    if let Some(c) = slot.as_ref()
        && !c.tx.is_closed()
    {
        if c.via == via {
            return Ok(c.clone());
        }
        let _ = c.tx.send(Cmd::Shutdown);
    }
    if let Some((_, until)) = POOL.penalty.locked().get(&host)
        && *until > Instant::now()
    {
        let left = until.duration_since(Instant::now()).as_secs();
        return Err(format!("in penalty box, {left}s remaining"));
    }
    let Some(open) = Open::take() else {
        static LOGGED: Mutex<Option<Instant>> = Mutex::new(None);
        let mut last = LOGGED.locked();
        if last.is_none_or(|t| t.elapsed().as_secs() >= 60) {
            *last = Some(Instant::now());
            tracing::info!(
                "pool: {MAX_OUTBOUND} relay connections open; not dialling more until one closes"
            );
        }
        return Err(format!("{MAX_OUTBOUND} relay connections already open"));
    };
    match net::connect(url, isolation).await {
        Ok(ws) => {
            tracing::debug!("pool: connected to {url}");
            POOL.penalty.locked().remove(&host);
            let c = run_conn(ws, via, open);
            *slot = Some(c.clone());
            Ok(c)
        }
        Err(e) => {
            let mut p = POOL.penalty.locked();
            if p.len() >= SWEEP_AT {
                // A penalty long over has nothing left to say.
                let stale = Instant::now() - Duration::from_secs_f64(PENALTY_MAX * 2.0);
                p.retain(|_, (_, until)| *until > stale);
            }
            tracing::debug!("pool: can't connect to {url}: {e}");
            let entry = p.entry(host).or_insert((0, Instant::now()));
            entry.0 += 1;
            let secs = (PENALTY_BASE * 1.5f64.powi(entry.0 as i32)).min(PENALTY_MAX);
            entry.1 = Instant::now() + Duration::from_secs_f64(secs);
            Err(e)
        }
    }
}

/// Whether torii's last dial to `url`'s host failed, within the longest
/// penalty: a relay it can't reach now. Sends nothing.
pub fn failing(url: &str) -> bool {
    let Some(host) = host_key(url) else {
        return false;
    };
    let grace = Duration::from_secs_f64(PENALTY_MAX);
    POOL.penalty
        .locked()
        .get(&host)
        .is_some_and(|(n, until)| *n > 0 && *until + grace > Instant::now())
}

/// Past this many slots (or penalties), unused ones are swept before
/// another is added, so hint URLs with made-up paths can't grow the pool
/// without end.
const SWEEP_AT: usize = 512;
/// A relay that doesn't take a message within this long is dropped.
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

/// `host:port` of a relay URL.
fn host_key(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    Some(format!(
        "{}:{}",
        u.host_str()?.to_ascii_lowercase(),
        u.port_or_known_default()?
    ))
}

/// Drop slots with no live connection that nobody is dialling.
fn sweep(conns: &mut HashMap<String, Arc<tokio::sync::Mutex<Option<Conn>>>>) {
    conns.retain(|_, slot| match slot.try_lock() {
        Ok(g) => g.as_ref().is_some_and(|c| !c.tx.is_closed()),
        // Being dialled or used right now.
        Err(_) => true,
    });
}

/// Messages a subscription may have waiting before its connection waits.
const SUB_BUFFER: usize = 256;
/// The most events one [`fetch`] keeps.
const FETCH_MAX: usize = 5_000;
/// The most ids a negentropy round may say torii lacks before it gives up.
const NEG_NEED_MAX: usize = 50_000;

/// Run one connection: send what callers ask, and route what the relay says
/// back to them by subscription id or event id. Ends when the relay hangs up
/// or nothing has used it for [`IDLE`]; every waiting caller then sees its
/// channel close.
/// Forget which relays failed to answer: after a change of route, how they
/// failed the old way says nothing about the new.
pub fn forget_penalties() {
    POOL.penalty.locked().clear();
}

/// Close every connection that went the old way, now that Tor routing has
/// changed: the direct ones once Tor is on, and those through the proxy
/// once it is off or moved. Their subscriptions end, and redial the new way.
pub async fn close_rerouted() {
    let slots: Vec<_> = POOL.conns.locked().values().cloned().collect();
    let mut n = 0;
    for slot in slots {
        // Waits for a dial in progress, so it can't slip through.
        let mut g = slot.lock().await;
        let proxy = net::tor_proxy();
        if g.as_ref().is_some_and(|c| c.via != proxy) {
            if let Some(c) = g.take() {
                let _ = c.tx.send(Cmd::Shutdown);
            }
            n += 1;
        }
    }
    if n > 0 {
        let how = if net::tor_proxy().is_some() {
            "through Tor"
        } else {
            "directly"
        };
        tracing::info!("tor: closed {n} relay connections; they reconnect {how}");
    }
}

fn run_conn(ws: net::Ws, via: Option<String>, open: Open) -> Conn {
    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    tokio::spawn(async move {
        let _open = open;
        let (mut sink, mut stream) = ws.split();
        let mut subs: HashMap<String, mpsc::Sender<Msg>> = HashMap::new();
        let mut oks: HashMap<String, Vec<oneshot::Sender<Result<(), String>>>> = HashMap::new();
        // A ping is out and nothing has come back since.
        let mut pinged = false;
        // A relay that stops reading would otherwise wedge this task, and
        // every subscription on it, for good.
        macro_rules! send {
            ($m:expr) => {
                match tokio::time::timeout(SEND_TIMEOUT, sink.send($m)).await {
                    Ok(r) => r.map_err(|e| e.to_string()),
                    Err(_) => Err("send timed out".to_string()),
                }
            };
        }
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    let sent = match cmd {
                        None | Some(Cmd::Shutdown) => break,
                        Some(Cmd::Req { id, msg, out }) => {
                            subs.insert(id, out);
                            send!(Message::text(msg))
                        }
                        Some(Cmd::Close { id, verb }) => {
                            if subs.remove(&id).is_none() {
                                continue;
                            }
                            send!(Message::text(json!([verb, id]).to_string()))
                        }
                        Some(Cmd::Send(msg)) => send!(Message::text(msg)),
                        Some(Cmd::Publish { id, msg, reply }) => {
                            oks.entry(id).or_default().push(reply);
                            send!(Message::text(msg))
                        }
                    };
                    if sent.is_err() {
                        break;
                    }
                }
                next = tokio::time::timeout(IDLE, stream.next()) => {
                    let t = match next {
                        Err(_) => {
                            // A whole idle period after a ping with no
                            // answer: the relay is gone.
                            if pinged {
                                break;
                            }
                            subs.retain(|_, out| !out.is_closed());
                            // Publishes whose callers gave up waiting.
                            oks.retain(|_, waiting| {
                                waiting.retain(|r| !r.is_closed());
                                !waiting.is_empty()
                            });
                            if subs.is_empty() && oks.is_empty() {
                                break;
                            }
                            if send!(Message::Ping(Vec::new().into())).is_err() {
                                break;
                            }
                            pinged = true;
                            continue;
                        }
                        Ok(Some(Ok(Message::Text(t)))) => {
                            pinged = false;
                            t
                        }
                        Ok(Some(Ok(_))) => {
                            pinged = false;
                            continue;
                        }
                        Ok(_) => break,
                    };
                    let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                        continue;
                    };
                    let id = v[1].as_str().unwrap_or_default();
                    match v[0].as_str() {
                        Some("EVENT") => {
                            // Waiting here holds the relay back (TCP does the
                            // rest) instead of queueing without limit.
                            if let Some(out) = subs.get(id) {
                                let _ = out.send(Msg::Event(v[2].clone())).await;
                            }
                        }
                        Some("EOSE") => {
                            if let Some(out) = subs.get(id) {
                                let _ = out.send(Msg::Eose).await;
                            }
                        }
                        Some("CLOSED") => {
                            if let Some(out) = subs.remove(id) {
                                let _ = out.send(Msg::Closed).await;
                            }
                        }
                        Some("NEG-MSG") => {
                            if let Some(out) = subs.get(id) {
                                let _ = out.send(Msg::Neg(v[2].as_str().unwrap_or_default().to_string())).await;
                            }
                        }
                        Some("NEG-ERR") => {
                            if let Some(out) = subs.remove(id) {
                                let _ = out.send(Msg::NegErr(v[2].as_str().unwrap_or("error").to_string())).await;
                            }
                        }
                        Some("OK") => {
                            let res = if v[2] == true {
                                Ok(())
                            } else {
                                Err(v[3].as_str().unwrap_or("rejected").to_string())
                            };
                            for reply in oks.remove(id).into_iter().flatten() {
                                let _ = reply.send(res.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = sink.close().await;
    });
    Conn { tx, via }
}

/// An open REQ or negentropy session. Dropping it closes it.
struct Sub {
    conn: Conn,
    id: String,
    rx: mpsc::Receiver<Msg>,
    close: &'static str,
}

impl Drop for Sub {
    fn drop(&mut self) {
        let _ = self.conn.tx.send(Cmd::Close {
            id: self.id.clone(),
            verb: self.close,
        });
    }
}

/// Open a REQ for `filter` on the shared connection to `url`.
async fn open_sub(url: &str, filter: &Filter, isolation: Option<&str>) -> Result<Sub, String> {
    open_as(url, isolation, "CLOSE", |id| {
        json!(["REQ", id, filter]).to_string()
    })
    .await
}

/// Open a subscription whose first message `first` builds from its id. A
/// connection that closed just as it was handed out is redialed once.
async fn open(
    url: &str,
    close: &'static str,
    first: impl Fn(&str) -> String,
) -> Result<Sub, String> {
    open_as(url, None, close, first).await
}

async fn open_as(
    url: &str,
    isolation: Option<&str>,
    close: &'static str,
    first: impl Fn(&str) -> String,
) -> Result<Sub, String> {
    for _ in 0..2 {
        let conn = conn_as(url, isolation).await?;
        let id = format!("torii-{}", POOL.next_sub.fetch_add(1, Ordering::Relaxed));
        let (out, rx) = mpsc::channel(SUB_BUFFER);
        let msg = first(&id);
        if conn
            .tx
            .send(Cmd::Req {
                id: id.clone(),
                msg,
                out,
            })
            .is_ok()
        {
            return Ok(Sub {
                conn,
                id,
                rx,
                close,
            });
        }
    }
    Err("connection closed".into())
}

/// NIP-77: reconcile `local` (created_at, id) against what `url` holds for
/// `filter`, and return the ids the relay has that we don't. An error means
/// the relay refused, broke off, or didn't answer in time.
pub async fn negentropy_need(
    url: &str,
    filter: &Filter,
    local: Vec<(u64, [u8; 32])>,
    timeout: Duration,
) -> Result<Vec<EventId>, String> {
    use negentropy::{Id, Negentropy, NegentropyStorageVector};
    let dbg = |e: negentropy::Error| format!("{e:?}");
    let mut storage = NegentropyStorageVector::new();
    for (at, id) in local {
        storage.insert(at, Id::from_byte_array(id)).map_err(dbg)?;
    }
    storage.seal().map_err(dbg)?;
    let mut neg = Negentropy::owned(storage, 60_000).map_err(dbg)?;
    let init = hex::encode(neg.initiate().map_err(dbg)?);
    let run = async {
        let mut sub = open(url, "NEG-CLOSE", |id| {
            json!(["NEG-OPEN", id, filter, init]).to_string()
        })
        .await?;
        let mut need: Vec<Id> = Vec::new();
        loop {
            match sub.rx.recv().await {
                Some(Msg::Neg(h)) => {
                    let msg = hex::decode(h).map_err(|e| e.to_string())?;
                    let mut have = Vec::new();
                    match neg
                        .reconcile_with_ids(&msg, &mut have, &mut need)
                        .map_err(dbg)?
                    {
                        Some(next) => {
                            let m = json!(["NEG-MSG", sub.id, hex::encode(next)]).to_string();
                            sub.conn
                                .tx
                                .send(Cmd::Send(m))
                                .map_err(|_| "connection closed".to_string())?;
                        }
                        None => break,
                    }
                    if need.len() > NEG_NEED_MAX {
                        return Err(format!("more than {NEG_NEED_MAX} events to fetch"));
                    }
                }
                Some(Msg::NegErr(e)) => return Err(e),
                Some(Msg::Event(_)) | Some(Msg::Eose) => {}
                Some(Msg::Closed) | None => return Err("connection closed".into()),
            }
        }
        Ok(need
            .into_iter()
            .map(|id| EventId::from_byte_array(id.to_bytes()))
            .collect())
    };
    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| "timed out".to_string())?
}

/// Why a relay didn't take an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It answered OK false, with this reason (NIP-01's `blocked:`,
    /// `rate-limited:` and so on).
    Refused(String),
    /// It couldn't be reached, broke off, or didn't answer in time.
    Unreachable(String),
    /// It wasn't tried: it is in the penalty box for this long yet.
    Penalized(Duration),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Refused(r) | Refusal::Unreachable(r) => f.write_str(r),
            Refusal::Penalized(d) => write!(f, "in penalty box, {}s remaining", d.as_secs()),
        }
    }
}

/// Publish `ev` to one relay and wait for its OK.
pub async fn publish(url: &str, ev: &Event) -> Result<(), Refusal> {
    let gone = |e: String| Refusal::Unreachable(e);
    // Said apart from a failed dial, so a retry that never dialled isn't
    // counted as one that did. A penalty only stands while no connection
    // has succeeded since, so there is none to use.
    if let Some(left) = penalty_left(url) {
        return Err(Refusal::Penalized(left));
    }
    let run = async {
        let msg = json!(["EVENT", ev]).to_string();
        for _ in 0..2 {
            let conn = conn(url).await.map_err(gone)?;
            let (reply, rx) = oneshot::channel();
            let cmd = Cmd::Publish {
                id: ev.id.to_hex(),
                msg: msg.clone(),
                reply,
            };
            if conn.tx.send(cmd).is_ok() {
                return rx
                    .await
                    .map_err(|_| gone("closed before OK".into()))?
                    .map_err(Refusal::Refused);
            }
        }
        Err(gone("connection closed".into()))
    };
    tokio::time::timeout(PUBLISH_TIMEOUT, run)
        .await
        .map_err(|_| gone("timed out".into()))?
}

/// A relay's EVENT payload as an event, if it verifies and matches `filter`.
pub(crate) fn checked(v: Value, filter: &Filter) -> Option<Event> {
    serde_json::from_value::<Event>(v)
        .ok()
        .filter(|ev| torii_store::matches(filter, ev) && verified(ev))
}

/// Signatures checked lately, by (id, signature). The same event usually
/// arrives from several relays within seconds; its id is checked every time
/// (a cheap hash, so the body is the one that was signed), and the signature,
/// fifty times dearer, only once.
static VERIFIED: LazyLock<Mutex<RecentSigs>> = LazyLock::new(|| Mutex::new(RecentSigs::default()));
const RECENT_SIGS: usize = 1 << 14;

#[derive(Default)]
struct RecentSigs {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

fn verified(ev: &Event) -> bool {
    if !ev.verify_id() {
        return false;
    }
    use sha2::{Digest, Sha256};
    let key: [u8; 32] = Sha256::new()
        .chain_update(ev.id.as_bytes())
        .chain_update(ev.sig.as_bytes())
        .finalize()
        .into();
    if VERIFIED.locked().set.contains(&key) {
        return true;
    }
    if !ev.verify_signature() {
        return false;
    }
    let mut r = VERIFIED.locked();
    if r.set.insert(key) {
        r.order.push_back(key);
        if r.order.len() > RECENT_SIGS
            && let Some(old) = r.order.pop_front()
        {
            r.set.remove(&old);
        }
    }
    true
}

/// How long `url`'s host stays in the penalty box, if it is in it.
fn penalty_left(url: &str) -> Option<Duration> {
    let host = host_key(url)?;
    let until = POOL.penalty.locked().get(&host)?.1;
    let now = Instant::now();
    (until > now).then(|| until.duration_since(now))
}

/// Publish to every relay at once. Returns (accepted, failed) URLs.
pub async fn publish_many(urls: &[String], ev: &Event) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for (u, r) in publish_each(urls, ev).await {
        match r {
            Ok(()) => ok.push(u),
            Err(_) => failed.push(u),
        }
    }
    (ok, failed)
}

/// Publish to every relay at once, with each relay's answer.
pub async fn publish_each(urls: &[String], ev: &Event) -> Vec<(String, Result<(), Refusal>)> {
    let results = join_all(
        urls.iter()
            .map(|u| async move { (u.clone(), publish(u, ev).await) }),
    )
    .await;
    for (u, r) in &results {
        if let Err(e) = r {
            tracing::debug!("pool: {u} didn't take {}: {e}", &ev.id.to_hex()[..8]);
        }
    }
    results
}

/// Events matching `filter` from one relay, up to its EOSE. Signatures are
/// checked; bad events are dropped.
pub async fn fetch(url: &str, filter: &Filter, timeout: Duration) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // A relay may resend events or ignore the limit; neither grows this.
    let cap = filter.limit.unwrap_or(FETCH_MAX).min(FETCH_MAX);
    let run = async {
        let Ok(mut sub) = open_sub(url, filter, None).await else {
            return;
        };
        while let Some(m) = sub.rx.recv().await {
            match m {
                Msg::Event(v) => {
                    if let Some(ev) = checked(v, filter)
                        && seen.insert(ev.id)
                    {
                        out.push(ev);
                    }
                    if out.len() >= cap {
                        break;
                    }
                }
                Msg::Eose | Msg::Closed | Msg::NegErr(_) => break,
                Msg::Neg(_) => {}
            }
        }
    };
    let _ = tokio::time::timeout(timeout, run).await;
    out
}

/// [`fetch`] from several relays at once, merged and deduplicated.
pub async fn fetch_many(urls: &[String], filter: &Filter, timeout: Duration) -> Vec<Event> {
    let all = join_all(urls.iter().map(|u| fetch(u, filter, timeout))).await;
    let mut seen = std::collections::HashSet::new();
    all.into_iter()
        .flatten()
        .filter(|e| seen.insert(e.id))
        .collect()
}

/// What a [`subscribe`] callback hears about.
pub enum Got {
    Event(Event),
    /// The relay has sent everything it had stored (on each connection).
    Eose,
    /// The relay ended the subscription with CLOSED: it refuses it, for
    /// want of auth, payment or anything else. It is asked again later.
    Closed,
}

/// Bounds how many subscriptions connect at once. A subscription holds a
/// slot until its first EOSE, or [`DIAL_HOLD`] at most.
pub type DialGate = std::sync::Arc<tokio::sync::Semaphore>;

pub const DIAL_HOLD: Duration = Duration::from_secs(10);
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// Keep a subscription open on one relay until the task is dropped: stored
/// events first, then live ones. Reconnects with back-off, asking only for
/// what it may have missed. Events must verify and match `filter`; anything
/// else a relay sends is dropped.
/// `isolation` keeps it on a connection of its own under Tor, as for
/// [`conn_as`].
pub async fn subscribe(
    url: String,
    mut filter: Filter,
    gate: DialGate,
    isolation: Option<String>,
    mut on: impl FnMut(Got),
) {
    let mut wait = RETRY_MIN;
    loop {
        let started = Timestamp::now();
        let mut slot = tokio::time::timeout(DIAL_HOLD, gate.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok);
        let mut got_any = false;
        if let Ok(mut sub) = open_sub(&url, &filter, isolation.as_deref()).await {
            let held = tokio::time::Instant::now();
            loop {
                let next = tokio::time::timeout(DIAL_HOLD, sub.rx.recv()).await;
                if slot.is_some() && held.elapsed() > DIAL_HOLD {
                    slot = None;
                }
                match next {
                    Err(_) => continue,
                    Ok(None) | Ok(Some(Msg::NegErr(_))) => break,
                    Ok(Some(Msg::Closed)) => {
                        on(Got::Closed);
                        break;
                    }
                    Ok(Some(Msg::Neg(_))) => {}
                    Ok(Some(Msg::Eose)) => {
                        slot = None;
                        on(Got::Eose);
                    }
                    Ok(Some(Msg::Event(v))) => {
                        if let Some(ev) = checked(v, &filter) {
                            got_any = true;
                            on(Got::Event(ev));
                        }
                    }
                }
            }
        }
        drop(slot);
        // A connection that delivered resets the back-off.
        if got_any {
            wait = RETRY_MIN;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
        // Only ask for what may have been missed since this connection began.
        let resume = Timestamp::from(started.as_secs().saturating_sub(60));
        if filter.since.is_none_or(|s| s < resume) {
            filter.since = Some(resume);
        }
    }
}

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    #[test]
    fn penalties_are_kept_per_host_and_port() {
        assert_eq!(
            host_key("wss://Relay.Example/a/b").as_deref(),
            Some("relay.example:443")
        );
        assert_eq!(
            host_key("wss://relay.example/other").as_deref(),
            Some("relay.example:443")
        );
        assert_eq!(
            host_key("ws://relay.example:7000").as_deref(),
            Some("relay.example:7000")
        );
    }

    #[tokio::test]
    async fn sweeping_keeps_live_and_busy_slots_only() {
        let mut conns: HashMap<String, Arc<tokio::sync::Mutex<Option<Conn>>>> = HashMap::new();
        let (live_tx, _live_rx) = mpsc::unbounded_channel();
        let (dead_tx, dead_rx) = mpsc::unbounded_channel::<Cmd>();
        drop(dead_rx);
        conns.insert("empty".into(), Arc::default());
        conns.insert(
            "dead".into(),
            Arc::new(tokio::sync::Mutex::new(Some(Conn {
                tx: dead_tx,
                via: None,
            }))),
        );
        conns.insert(
            "live".into(),
            Arc::new(tokio::sync::Mutex::new(Some(Conn {
                tx: live_tx,
                via: None,
            }))),
        );
        let busy: Arc<tokio::sync::Mutex<Option<Conn>>> = Arc::default();
        conns.insert("busy".into(), busy.clone());
        let _dialling = busy.lock().await;
        sweep(&mut conns);
        let mut left: Vec<&String> = conns.keys().collect();
        left.sort();
        assert_eq!(left, ["busy", "live"]);
    }
}
