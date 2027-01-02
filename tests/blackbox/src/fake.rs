//! An in-memory upstream relay for torii to route to and ingest from.
//!
//! It binds a loopback IP other than 127.0.0.1 (127.0.0.2), because nostr
//! libraries commonly treat `localhost` and `127.0.0.1` relay URLs as virtual and
//! drop them from outbox calculations. torii only dials loopback at all when
//! `TORII_TEST_ALLOW_LOOPBACK_RELAYS=1`, which [`crate::Torii`] sets.
//!
//! It speaks just enough NIP-01 for torii: EVENT (stores, records, answers OK),
//! REQ (stored matches newest-first up to `limit`, EOSE, then live matches) and
//! CLOSE. NIP-77 is refused with NEG-ERR, so torii falls back to REQ backfill,
//! unless the relay is started with [`FakeRelay::start_negentropy`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::prelude::Event;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
struct State {
    /// Everything the relay holds (seeded, pushed or published to it).
    events: Vec<Value>,
    /// Events that a client (torii) published to this relay.
    received: Vec<Value>,
    /// Every REQ filter a client sent.
    reqs: Vec<Value>,
    /// Websocket connections accepted.
    connections: usize,
    /// Websocket connections open now.
    open: usize,
    /// Whether NEG-OPEN is answered (NIP-77) or refused.
    negentropy: bool,
    /// NEG-OPEN requests received.
    neg_opens: usize,
    /// Send stored matches but never EOSE, like a relay that hangs.
    no_eose: bool,
    /// Answer every EVENT with OK false and this reason, storing nothing.
    refuse: Option<String>,
    /// The id of every EVENT a client sent, taken or refused.
    offered: Vec<String>,
    /// Answer every REQ with CLOSED, like a relay that wants auth or payment.
    refuse_reqs: bool,
    /// Keep only this many of the newest events, received events and REQs,
    /// so a long run (the soak test) doesn't grow the relay without end.
    cap: Option<usize>,
}

impl State {
    fn trim(&mut self) {
        if let Some(cap) = self.cap {
            for v in [&mut self.events, &mut self.received, &mut self.reqs] {
                if v.len() > cap {
                    v.drain(..v.len() - cap);
                }
            }
            if self.offered.len() > cap {
                let extra = self.offered.len() - cap;
                self.offered.drain(..extra);
            }
        }
    }
}

pub struct FakeRelay {
    pub url: String,
    state: Arc<Mutex<State>>,
    live: broadcast::Sender<Value>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeRelay {
    pub async fn start() -> Self {
        Self::start_with(false, "127.0.0.2").await
    }

    /// A relay that speaks NIP-77 negentropy.
    pub async fn start_negentropy() -> Self {
        Self::start_with(true, "127.0.0.2").await
    }

    /// A relay on another loopback address, for telling hosts apart (say, one
    /// that torii is told is its own).
    pub async fn start_at(ip: &str) -> Self {
        Self::start_with(false, ip).await
    }

    async fn start_with(negentropy: bool, ip: &str) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.unwrap_or_else(|e| panic!("bind {ip}: {e}"));
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State { negentropy, ..State::default() }));
        let (live, _) = broadcast::channel(1024);
        let task = {
            let state = state.clone();
            let live = live.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let state = state.clone();
                    let live = live.clone();
                    tokio::spawn(async move {
                        if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                            {
                                let mut s = state.lock().unwrap();
                                s.connections += 1;
                                s.open += 1;
                            }
                            serve(ws, state.clone(), live).await;
                            state.lock().unwrap().open -= 1;
                        }
                    });
                }
            })
        };
        Self { url, state, live, task }
    }

    /// Refuse every event published from now on with OK false and `why`
    /// (such as `"error: down for maintenance"`), or take them again (None).
    pub fn refuse(&self, why: Option<&str>) {
        self.state.lock().unwrap().refuse = why.map(str::to_string);
    }

    /// How many times a client sent this event, taken or refused.
    pub fn offered(&self, id: &str) -> usize {
        self.state.lock().unwrap().offered.iter().filter(|o| *o == id).count()
    }

    /// Store an event without it counting as published to this relay.
    pub fn seed(&self, ev: &Event) {
        let v = serde_json::to_value(ev).unwrap();
        self.state.lock().unwrap().events.push(v);
    }

    /// Store an event and deliver it to matching live subscriptions, as if some
    /// other client had just published it here.
    pub fn push(&self, ev: &Event) {
        self.push_raw(serde_json::to_value(ev).unwrap());
    }

    /// [`Self::push`] for any JSON, valid event or not.
    pub fn push_raw(&self, v: Value) {
        {
            let mut st = self.state.lock().unwrap();
            st.events.push(v.clone());
            st.trim();
        }
        let _ = self.live.send(v);
    }

    /// Keep at most `n` events, received events and REQs (see `State::cap`).
    pub fn keep_at_most(&self, n: usize) {
        let mut st = self.state.lock().unwrap();
        st.cap = Some(n);
        st.trim();
    }

    /// Events torii (or any client) published to this relay.
    pub fn received(&self) -> Vec<Value> {
        self.state.lock().unwrap().received.clone()
    }

    /// Whether a client published the event with `id` here.
    pub fn got(&self, id: &str) -> bool {
        self.state.lock().unwrap().received.iter().any(|e| e["id"] == id)
    }

    /// REQ filters clients have sent.
    /// How many websocket connections torii has opened to this relay.
    pub fn connections(&self) -> usize {
        self.state.lock().unwrap().connections
    }

    /// How many websocket connections are open now.
    pub fn open_connections(&self) -> usize {
        self.state.lock().unwrap().open
    }

    /// How many negentropy syncs torii has opened here.
    pub fn neg_opens(&self) -> usize {
        self.state.lock().unwrap().neg_opens
    }

    /// Stop (or resume) sending EOSE: matches still arrive, but the relay
    /// never says it's done, so a client waits out its timeout.
    pub fn withhold_eose(&self, on: bool) {
        self.state.lock().unwrap().no_eose = on;
    }

    /// Refuse (or stop refusing) every REQ with `CLOSED auth-required:`.
    pub fn refuse_reqs(&self, on: bool) {
        self.state.lock().unwrap().refuse_reqs = on;
    }

    pub fn reqs(&self) -> Vec<Value> {
        self.state.lock().unwrap().reqs.clone()
    }
}

async fn serve<S>(ws: tokio_tungstenite::WebSocketStream<S>, state: Arc<Mutex<State>>, live: broadcast::Sender<Value>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut tx, mut rx) = ws.split();
    let mut feed = live.subscribe();
    let mut subs: HashMap<String, Vec<Value>> = HashMap::new();
    let mut negs: HashMap<String, Negentropy<'static, NegentropyStorageVector>> = HashMap::new();
    loop {
        tokio::select! {
            msg = rx.next() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t.to_string(),
                    Some(Ok(Message::Ping(p))) => { let _ = tx.send(Message::Pong(p)).await; continue }
                    Some(Ok(_)) => continue,
                    _ => return,
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
                let mut out: Vec<Value> = Vec::new();
                match v[0].as_str() {
                    Some("EVENT") => {
                        let ev = v[1].clone();
                        let id = ev["id"].clone();
                        let refuse = {
                            let mut st = state.lock().unwrap();
                            st.offered.push(id.as_str().unwrap_or_default().to_string());
                            st.trim();
                            st.refuse.clone()
                        };
                        if let Some(why) = refuse {
                            out.push(json!(["OK", id, false, why]));
                        } else {
                            {
                                let mut st = state.lock().unwrap();
                                st.received.push(ev.clone());
                                if !st.events.iter().any(|e| e["id"] == id) {
                                    st.events.push(ev.clone());
                                }
                                st.trim();
                            }
                            let _ = live.send(ev);
                            out.push(json!(["OK", id, true, ""]));
                        }
                    }
                    Some("REQ") => {
                        let sub = v[1].as_str().unwrap_or("").to_string();
                        let filters: Vec<Value> = v.as_array().map(|a| a[2..].to_vec()).unwrap_or_default();
                        let (st, no_eose, refuse) = {
                            let mut st = state.lock().unwrap();
                            st.reqs.extend(filters.iter().cloned());
                            st.trim();
                            (st.events.clone(), st.no_eose, st.refuse_reqs)
                        };
                        if refuse {
                            out.push(json!(["CLOSED", sub, "auth-required: members only"]));
                            for m in out {
                                if tx.send(Message::text(m.to_string())).await.is_err() {
                                    return;
                                }
                            }
                            continue;
                        }
                        for f in &filters {
                            let mut hits: Vec<&Value> = st.iter().filter(|e| matches(f, e)).collect();
                            hits.sort_by_key(|e| std::cmp::Reverse(e["created_at"].as_u64().unwrap_or(0)));
                            if let Some(l) = f["limit"].as_u64() {
                                hits.truncate(l as usize);
                            }
                            for e in hits {
                                out.push(json!(["EVENT", sub, e]));
                            }
                        }
                        if !no_eose {
                            out.push(json!(["EOSE", sub]));
                        }
                        subs.insert(sub, filters);
                    }
                    Some("CLOSE") => {
                        subs.remove(v[1].as_str().unwrap_or(""));
                    }
                    Some("NEG-OPEN") => {
                        let (on, events) = {
                            let mut st = state.lock().unwrap();
                            st.neg_opens += 1;
                            (st.negentropy, st.events.clone())
                        };
                        let sub = v[1].as_str().unwrap_or("").to_string();
                        if !on {
                            out.push(json!(["NEG-ERR", sub, "error: negentropy not supported"]));
                        } else {
                            match neg_open(&events, &v[2], v[3].as_str().unwrap_or("")) {
                                Ok((neg, reply)) => {
                                    negs.insert(sub.clone(), neg);
                                    out.push(json!(["NEG-MSG", sub, reply]));
                                }
                                Err(e) => out.push(json!(["NEG-ERR", sub, format!("error: {e}")])),
                            }
                        }
                    }
                    Some("NEG-MSG") => {
                        let sub = v[1].as_str().unwrap_or("").to_string();
                        let reply = negs.get_mut(&sub).map(|n| {
                            hex::decode(v[2].as_str().unwrap_or(""))
                                .map_err(|e| e.to_string())
                                .and_then(|q| n.reconcile(&q).map_err(|e| format!("{e:?}")))
                        });
                        match reply {
                            Some(Ok(r)) => out.push(json!(["NEG-MSG", sub, hex::encode(r)])),
                            Some(Err(e)) => out.push(json!(["NEG-ERR", sub, format!("error: {e}")])),
                            None => out.push(json!(["NEG-ERR", sub, "closed: no such session"])),
                        }
                    }
                    Some("NEG-CLOSE") => {
                        negs.remove(v[1].as_str().unwrap_or(""));
                    }
                    Some("COUNT") => {
                        out.push(json!(["CLOSED", v[1], "error: count not supported"]));
                    }
                    _ => {}
                }
                for m in out {
                    if tx.send(Message::text(m.to_string())).await.is_err() {
                        return;
                    }
                }
            }
            ev = feed.recv() => {
                let Ok(ev) = ev else { continue };
                for (sub, filters) in &subs {
                    if filters.iter().any(|f| matches(f, &ev))
                        && tx.send(Message::text(json!(["EVENT", sub, ev]).to_string())).await.is_err() {
                            return;
                        }
                }
            }
        }
    }
}

/// NIP-01 filter matching.
pub fn matches(f: &Value, e: &Value) -> bool {
    let in_list = |key: &str, val: &Value| match f[key].as_array() {
        None => true,
        Some(list) => list.contains(val),
    };
    if !in_list("ids", &e["id"]) || !in_list("authors", &e["pubkey"]) || !in_list("kinds", &e["kind"]) {
        return false;
    }
    let ts = e["created_at"].as_u64().unwrap_or(0);
    if f["since"].as_u64().is_some_and(|s| ts < s) || f["until"].as_u64().is_some_and(|u| ts > u) {
        return false;
    }
    if let Some(obj) = f.as_object() {
        for (k, want) in obj {
            let Some(name) = k.strip_prefix('#') else { continue };
            let Some(want) = want.as_array() else { continue };
            let tags = e["tags"].as_array().cloned().unwrap_or_default();
            let hit = tags.iter().any(|t| t[0] == name && want.contains(&t[1]));
            if !hit {
                return false;
            }
        }
    }
    true
}

/// A relay that is down: it takes the TCP connection and hangs up before the
/// websocket handshake, counting each attempt.
pub struct DeadRelay {
    pub url: String,
    attempts: Arc<Mutex<usize>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DeadRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl DeadRelay {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.2:0").await.expect("bind 127.0.0.2");
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let attempts = Arc::new(Mutex::new(0));
        let task = {
            let attempts = attempts.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    *attempts.lock().unwrap() += 1;
                    drop(stream);
                }
            })
        };
        Self { url, attempts, task }
    }

    /// How many times torii has tried to connect.
    pub fn attempts(&self) -> usize {
        *self.attempts.lock().unwrap()
    }
}

/// Start a negentropy session over the stored events matching `filter`.
fn neg_open(
    events: &[Value],
    filter: &Value,
    init_hex: &str,
) -> Result<(Negentropy<'static, NegentropyStorageVector>, String), String> {
    let mut storage = NegentropyStorageVector::new();
    for e in events.iter().filter(|e| matches(filter, e)) {
        let id: [u8; 32] = hex::decode(e["id"].as_str().unwrap_or("")).ok().and_then(|b| b.try_into().ok()).ok_or("bad id")?;
        storage.insert(e["created_at"].as_u64().unwrap_or(0), Id::from_byte_array(id)).map_err(|e| format!("{e:?}"))?;
    }
    storage.seal().map_err(|e| format!("{e:?}"))?;
    let mut neg = Negentropy::owned(storage, 0).map_err(|e| format!("{e:?}"))?;
    let init = hex::decode(init_hex).map_err(|e| e.to_string())?;
    let reply = neg.reconcile(&init).map_err(|e| format!("{e:?}"))?;
    Ok((neg, hex::encode(reply)))
}
