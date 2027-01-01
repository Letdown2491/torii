//! A minimal nostr client speaking the raw wire protocol.
//!
//! It deliberately avoids a full client library: the point is to see exactly
//! what torii sends back (OK reasons, CLOSED prefixes, AUTH challenges), not a
//! library's interpretation of it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};

use crate::util::{event, QUICK};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

static SUB_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_sub(prefix: &str) -> String {
    format!("{prefix}-{}", SUB_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// The outcome of a REQ: the stored events up to EOSE, or a CLOSED with its reason.
#[derive(Debug)]
pub enum Query {
    Events(Vec<Value>),
    Closed(String),
}

/// The outcome of a NIP-45 COUNT.
#[derive(Debug, PartialEq)]
pub enum CountResult {
    Count(u64),
    Closed(String),
}

/// The relay's reply to a NIP-77 negentropy message.
#[derive(Debug)]
pub enum NegReply {
    Msg(String),
    Err(String),
    Closed(String),
}

pub struct Client {
    ws: Ws,
    url: String,
    challenge: Option<String>,
    backlog: VecDeque<Value>,
}

impl Client {
    /// Open a websocket to `url` (ws://host:port). Nagle's algorithm is off,
    /// as in real clients: with it, a CLOSE and the next REQ sent back to
    /// back wait out the relay's delayed ACK, 40 ms on every query.
    pub async fn connect(url: &str) -> Result<Self> {
        let (ws, _) = connect_async_with_config(url, None, true).await.with_context(|| format!("connect {url}"))?;
        Ok(Self { ws, url: url.to_string(), challenge: None, backlog: VecDeque::new() })
    }

    /// Connect with extra HTTP headers on the upgrade request, as a reverse
    /// proxy would add. A refused upgrade comes back as an error.
    pub async fn connect_with(url: &str, headers: &[(&str, &str)]) -> Result<Self> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut req = url.into_client_request()?;
        for (k, v) in headers {
            req.headers_mut().insert(tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(k.as_bytes())?, v.parse()?);
        }
        let (ws, _) = connect_async_with_config(req, None, true).await.with_context(|| format!("connect {url}"))?;
        Ok(Self { ws, url: url.to_string(), challenge: None, backlog: VecDeque::new() })
    }

    /// Connect to `addr` as Tor's hidden service does with
    /// `HiddenServiceExportCircuitID haproxy`: a PROXY header naming the
    /// circuit's address `client` first, then the websocket for `url`.
    pub async fn connect_proxied(addr: &str, url: &str, client: &str) -> Result<Self> {
        use tokio::io::AsyncWriteExt;
        let mut tcp = TcpStream::connect(addr).await.with_context(|| format!("connect {addr}"))?;
        tcp.write_all(format!("PROXY TCP6 {client} ::1 1 80\r\n").as_bytes()).await?;
        let (ws, _) =
            tokio_tungstenite::client_async(url, MaybeTlsStream::Plain(tcp)).await.context("websocket over the PROXY header")?;
        Ok(Self { ws, url: url.to_string(), challenge: None, backlog: VecDeque::new() })
    }

    /// The URL this client connected to (what a NIP-42 `relay` tag should carry).
    pub fn url(&self) -> &str {
        &self.url
    }

    pub async fn send(&mut self, msg: Value) -> Result<()> {
        self.ws.send(Message::text(msg.to_string())).await?;
        Ok(())
    }

    /// Read the next JSON message from the socket, noting AUTH challenges.
    async fn read(&mut self, timeout: Duration) -> Result<Option<Value>> {
        loop {
            let next = match tokio::time::timeout(timeout, self.ws.next()).await {
                Err(_) => return Ok(None),
                Ok(None) => bail!("connection closed by relay"),
                Ok(Some(m)) => m?,
            };
            let text = match next {
                Message::Text(t) => t.to_string(),
                Message::Close(_) => bail!("connection closed by relay"),
                _ => continue,
            };
            let v: Value = serde_json::from_str(&text).with_context(|| format!("bad json: {text}"))?;
            if v[0] == "AUTH" {
                if let Some(c) = v[1].as_str() {
                    self.challenge = Some(c.to_string());
                }
            }
            return Ok(Some(v));
        }
    }

    /// Wait for a message matching `pred`, keeping everything else in the backlog
    /// so later waits can still see it.
    /// Errors with [`TIMED_OUT`] when nothing matched in time; any other
    /// error is the connection failing.
    pub async fn wait_for<F>(&mut self, timeout: Duration, pred: F) -> Result<Value>
    where
        F: Fn(&Value) -> bool,
    {
        if let Some(i) = self.backlog.iter().position(&pred) {
            return Ok(self.backlog.remove(i).unwrap());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                bail!(TIMED_OUT);
            }
            match self.read(left).await? {
                None => bail!(TIMED_OUT),
                Some(v) if pred(&v) => return Ok(v),
                Some(v) => self.backlog.push_back(v),
            }
        }
    }

    /// The relay's NIP-42 challenge. If the relay hasn't sent one yet, provoke it
    /// with a REQ, since a private relay challenges on the first gated action.
    pub async fn challenge(&mut self) -> Result<String> {
        if self.challenge.is_none() {
            // A relay may challenge on connect; give it a moment before provoking one.
            if let Some(v) = self.read(Duration::from_millis(300)).await? {
                self.backlog.push_back(v);
            }
        }
        if self.challenge.is_none() {
            let sub = next_sub("authprobe");
            self.send(json!(["REQ", sub, {"kinds": [1], "limit": 1}])).await?;
            self.wait_for(QUICK, |v| v[0] == "AUTH").await.context("relay never sent an AUTH challenge")?;
        }
        self.challenge.clone().ok_or_else(|| anyhow!("no challenge"))
    }

    /// Authenticate as `keys` (NIP-42). Returns the OK flag and reason.
    pub async fn auth(&mut self, keys: &Keys) -> Result<(bool, String)> {
        let challenge = self.challenge().await?;
        let url = self.url.clone();
        self.auth_with(keys, &url, &challenge).await
    }

    /// Send an AUTH event with explicit `relay` and `challenge` tags, for testing
    /// that the relay rejects mismatched ones.
    pub async fn auth_with(&mut self, keys: &Keys, relay: &str, challenge: &str) -> Result<(bool, String)> {
        let ev = event(keys, 22242, "", &[&["relay", relay], &["challenge", challenge]]);
        self.send(json!(["AUTH", ev])).await?;
        let id = ev.id.to_hex();
        let ok = self.wait_for(QUICK, |v| v[0] == "OK" && v[1] == id.as_str()).await?;
        Ok((ok[2].as_bool().unwrap_or(false), ok[3].as_str().unwrap_or("").to_string()))
    }

    /// Publish an event. Returns the OK flag and reason.
    pub async fn publish(&mut self, ev: &Event) -> Result<(bool, String)> {
        self.publish_raw(serde_json::to_value(ev)?).await
    }

    /// Publish an arbitrary JSON event (for malformed-event tests).
    pub async fn publish_raw(&mut self, ev: Value) -> Result<(bool, String)> {
        let id = ev["id"].as_str().unwrap_or_default().to_string();
        self.send(json!(["EVENT", ev])).await?;
        let ok = self.wait_for(QUICK, |v| v[0] == "OK" && v[1] == id.as_str()).await?;
        Ok((ok[2].as_bool().unwrap_or(false), ok[3].as_str().unwrap_or("").to_string()))
    }

    /// Publish and require acceptance.
    pub async fn publish_ok(&mut self, ev: &Event) {
        let (ok, msg) = self.publish(ev).await.expect("publish");
        assert!(ok, "publish of kind {} rejected: {msg}", ev.kind.as_u16());
    }

    /// Run a REQ to EOSE (or CLOSED), then CLOSE it.
    pub async fn req(&mut self, filters: Vec<Value>) -> Result<Query> {
        let sub = next_sub("q");
        let mut msg = vec![json!("REQ"), json!(sub)];
        msg.extend(filters);
        self.send(Value::Array(msg)).await?;
        let mut events = Vec::new();
        loop {
            let v =
                self.wait_for(QUICK, |v| (v[0] == "EVENT" || v[0] == "EOSE" || v[0] == "CLOSED") && v[1] == sub.as_str()).await?;
            match v[0].as_str() {
                Some("EVENT") => events.push(v[2].clone()),
                Some("EOSE") => {
                    self.send(json!(["CLOSE", sub])).await?;
                    return Ok(Query::Events(events));
                }
                _ => return Ok(Query::Closed(v[2].as_str().unwrap_or("").to_string())),
            }
        }
    }

    /// Run a single-filter REQ and return its events, panicking if it is CLOSED.
    pub async fn query(&mut self, filter: Value) -> Vec<Value> {
        match self.req(vec![filter.clone()]).await.expect("req") {
            Query::Events(e) => e,
            Query::Closed(m) => panic!("REQ {filter} was CLOSED: {m}"),
        }
    }

    /// Re-run a REQ until `pred` holds for its events, or panic after `timeout`.
    /// For state that torii reaches in the background (ingest, routing, WoT).
    pub async fn query_until<F>(&mut self, filter: Value, timeout: Duration, what: &str, pred: F) -> Vec<Value>
    where
        F: Fn(&[Value]) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let got = self.query(filter.clone()).await;
            if pred(&got) {
                return got;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out after {timeout:?} waiting for: {what}\nlast result: {got:?}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Open a live subscription; returns its id and the stored events up to EOSE.
    pub async fn subscribe(&mut self, filter: Value) -> Result<(String, Vec<Value>)> {
        let sub = next_sub("live");
        self.send(json!(["REQ", sub, filter])).await?;
        let mut events = Vec::new();
        loop {
            let v =
                self.wait_for(QUICK, |v| (v[0] == "EVENT" || v[0] == "EOSE" || v[0] == "CLOSED") && v[1] == sub.as_str()).await?;
            match v[0].as_str() {
                Some("EVENT") => events.push(v[2].clone()),
                Some("EOSE") => return Ok((sub, events)),
                _ => bail!("subscription CLOSED: {}", v[2]),
            }
        }
    }

    /// Wait for the next live event on `sub`, or None after `timeout`.
    /// None only on a timeout: a dropped connection panics, so it can't pass
    /// for "nothing arrived".
    pub async fn next_live(&mut self, sub: &str, timeout: Duration) -> Option<Value> {
        timed_out(self.wait_for(timeout, |v| v[0] == "EVENT" && v[1] == sub).await).map(|v| v[2].clone())
    }

    /// Wait for the live event with `id` on `sub`.
    /// False only on a timeout, as for [`Self::next_live`].
    pub async fn live_has(&mut self, sub: &str, id: &str, timeout: Duration) -> bool {
        timed_out(self.wait_for(timeout, |v| v[0] == "EVENT" && v[1] == sub && v[2]["id"] == id).await).is_some()
    }

    /// NIP-45 COUNT.
    pub async fn count(&mut self, filter: Value) -> Result<CountResult> {
        let sub = next_sub("c");
        self.send(json!(["COUNT", sub, filter])).await?;
        let v = self.wait_for(QUICK, |v| (v[0] == "COUNT" || v[0] == "CLOSED") && v[1] == sub.as_str()).await?;
        if v[0] == "COUNT" {
            Ok(CountResult::Count(v[2]["count"].as_u64().unwrap_or(0)))
        } else {
            Ok(CountResult::Closed(v[2].as_str().unwrap_or("").to_string()))
        }
    }

    /// Send a NIP-77 NEG-OPEN and return the relay's first reply.
    pub async fn neg_open(&mut self, sub: &str, filter: Value, msg_hex: &str) -> Result<NegReply> {
        self.send(json!(["NEG-OPEN", sub, filter, msg_hex])).await?;
        self.neg_reply(sub).await
    }

    /// Send a NIP-77 NEG-MSG and return the relay's reply.
    pub async fn neg_msg(&mut self, sub: &str, msg_hex: &str) -> Result<NegReply> {
        self.send(json!(["NEG-MSG", sub, msg_hex])).await?;
        self.neg_reply(sub).await
    }

    async fn neg_reply(&mut self, sub: &str) -> Result<NegReply> {
        let v = self.wait_for(QUICK, |v| (v[0] == "NEG-MSG" || v[0] == "NEG-ERR" || v[0] == "CLOSED") && v[1] == sub).await?;
        let s = v[2].as_str().unwrap_or("").to_string();
        Ok(match v[0].as_str() {
            Some("NEG-MSG") => NegReply::Msg(s),
            Some("NEG-ERR") => NegReply::Err(s),
            _ => NegReply::Closed(s),
        })
    }

    /// Run a full negentropy reconciliation for `filter` against the local set
    /// `local` of (created_at, id-hex). Returns (ids we have that the relay lacks,
    /// ids the relay has that we lack), or the relay's error/closed reason.
    pub async fn negentropy(
        &mut self,
        filter: Value,
        local: &[(u64, String)],
    ) -> Result<std::result::Result<(Vec<String>, Vec<String>), String>> {
        use negentropy::{Id, Negentropy, NegentropyStorageVector};
        let mut storage = NegentropyStorageVector::new();
        for (ts, id) in local {
            let bytes: [u8; 32] = hex::decode(id)?.try_into().map_err(|_| anyhow!("bad id"))?;
            storage.insert(*ts, Id::from_byte_array(bytes)).map_err(|e| anyhow!("{e:?}"))?;
        }
        storage.seal().map_err(|e| anyhow!("{e:?}"))?;
        let mut neg = Negentropy::owned(storage, 0).map_err(|e| anyhow!("{e:?}"))?;
        let init = neg.initiate().map_err(|e| anyhow!("{e:?}"))?;
        let sub = next_sub("neg");
        let mut reply = self.neg_open(&sub, filter, &hex::encode(init)).await?;
        let (mut have, mut need) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            let msg = match reply {
                NegReply::Msg(m) => m,
                NegReply::Err(e) | NegReply::Closed(e) => return Ok(Err(e)),
            };
            let next = neg.reconcile_with_ids(&hex::decode(msg)?, &mut have, &mut need).map_err(|e| anyhow!("{e:?}"))?;
            match next {
                None => {
                    self.send(json!(["NEG-CLOSE", sub])).await?;
                    let hexes = |ids: Vec<Id>| ids.iter().map(|i| hex::encode(i.as_bytes())).collect();
                    return Ok(Ok((hexes(have), hexes(need))));
                }
                Some(m) => reply = self.neg_msg(&sub, &hex::encode(m)).await?,
            }
        }
        bail!("negentropy did not converge")
    }
}

/// What [`Client::wait_for`] says when nothing matched in time.
pub const TIMED_OUT: &str = "timed out waiting for a matching message";

/// The value, None on a timeout, and a panic on any other error.
fn timed_out(r: Result<Value>) -> Option<Value> {
    match r {
        Ok(v) => Some(v),
        Err(e) if e.to_string() == TIMED_OUT => None,
        Err(e) => panic!("the connection failed while waiting for a live event: {e:#}"),
    }
}
