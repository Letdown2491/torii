//! An in-memory upstream relay for torii to route to and ingest from.
//!
//! It binds a loopback IP other than 127.0.0.1 (127.0.0.2), because nostr
//! libraries commonly treat `localhost` and `127.0.0.1` relay URLs as virtual and
//! drop them from outbox calculations. torii only dials loopback at all when
//! `TORII_TEST_ALLOW_LOOPBACK_RELAYS=1`, which [`crate::Torii`] sets.
//!
//! It speaks just enough NIP-01 for torii: EVENT (stores, records, answers OK),
//! REQ (stored matches newest-first up to `limit`, EOSE, then live matches) and
//! CLOSE. NIP-77 is refused with NEG-ERR, so torii falls back to REQ backfill.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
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
        let listener = TcpListener::bind("127.0.0.2:0").await.expect("bind 127.0.0.2");
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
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
                            state.lock().unwrap().connections += 1;
                            serve(ws, state, live).await;
                        }
                    });
                }
            })
        };
        Self { url, state, live, task }
    }

    /// Store an event without it counting as published to this relay.
    pub fn seed(&self, ev: &Event) {
        let v = serde_json::to_value(ev).unwrap();
        self.state.lock().unwrap().events.push(v);
    }

    /// Store an event and deliver it to matching live subscriptions, as if some
    /// other client had just published it here.
    pub fn push(&self, ev: &Event) {
        let v = serde_json::to_value(ev).unwrap();
        self.state.lock().unwrap().events.push(v.clone());
        let _ = self.live.send(v);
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
                        {
                            let mut st = state.lock().unwrap();
                            st.received.push(ev.clone());
                            if !st.events.iter().any(|e| e["id"] == id) {
                                st.events.push(ev.clone());
                            }
                        }
                        let _ = live.send(ev);
                        out.push(json!(["OK", id, true, ""]));
                    }
                    Some("REQ") => {
                        let sub = v[1].as_str().unwrap_or("").to_string();
                        let filters: Vec<Value> = v.as_array().map(|a| a[2..].to_vec()).unwrap_or_default();
                        let st = {
                            let mut st = state.lock().unwrap();
                            st.reqs.extend(filters.iter().cloned());
                            st.events.clone()
                        };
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
                        out.push(json!(["EOSE", sub]));
                        subs.insert(sub, filters);
                    }
                    Some("CLOSE") => {
                        subs.remove(v[1].as_str().unwrap_or(""));
                    }
                    Some("NEG-OPEN") => {
                        out.push(json!(["NEG-ERR", v[1], "error: negentropy not supported"]));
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
                    if filters.iter().any(|f| matches(f, &ev)) {
                        if tx.send(Message::text(json!(["EVENT", sub, ev]).to_string())).await.is_err() {
                            return;
                        }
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
