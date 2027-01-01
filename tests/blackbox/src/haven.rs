//! A fake Haven: its four relays at one address, the outbox at the root and
//! /private, /chat and /inbox, as Haven routes them. The private and chat
//! relays challenge on connect and serve only its owner once signed in
//! (NIP-42), as Haven does. Replies are paged: `limit` (at most PAGE) and
//! `until`, newest first.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use crate::fake::matches;

/// The most events one REQ gets, whatever its limit: smaller than the
/// page's own, so paging is exercised.
pub const PAGE: usize = 200;

pub struct FakeHaven {
    pub url: String,
    events: Arc<Mutex<HashMap<String, Vec<Value>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHaven {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeHaven {
    pub async fn start(owner: PublicKey) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let events: Arc<Mutex<HashMap<String, Vec<Value>>>> = Arc::default();
        let task = {
            let (events, url) = (events.clone(), url.clone());
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (events, url) = (events.clone(), url.clone());
                    tokio::spawn(async move {
                        let path = Arc::new(Mutex::new(String::new()));
                        let seen = path.clone();
                        let cb = move |req: &Request, resp: Response| {
                            *seen.lock().unwrap() = req.uri().path().trim_end_matches('/').to_string();
                            Ok(resp)
                        };
                        let Ok(ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else { return };
                        let path = path.lock().unwrap().clone();
                        let relay = match path.as_str() {
                            "/private" => "private",
                            "/chat" => "chat",
                            "/inbox" => "inbox",
                            _ => "outbox",
                        };
                        serve(ws, events, relay, format!("{url}{path}"), owner).await;
                    });
                }
            })
        };
        Self { url, events, task }
    }

    /// Put `ev` in one of the four relays.
    pub fn seed(&self, relay: &str, ev: &Event) {
        self.events.lock().unwrap().entry(relay.to_string()).or_default().push(serde_json::to_value(ev).unwrap());
    }
}

async fn serve(
    ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    events: Arc<Mutex<HashMap<String, Vec<Value>>>>,
    relay: &str,
    url: String,
    owner: PublicKey,
) {
    let (mut tx, mut rx) = ws.split();
    let gated = matches!(relay, "private" | "chat");
    let challenge = hex::encode(Keys::generate().public_key().to_bytes());
    let mut authed = !gated;
    if gated {
        let _ = tx.send(Message::text(json!(["AUTH", challenge]).to_string())).await;
    }
    while let Some(Ok(msg)) = rx.next().await {
        let Ok(text) = msg.to_text() else { continue };
        let Ok(v) = serde_json::from_str::<Value>(text) else { continue };
        let reply: Vec<Value> = match v[0].as_str() {
            Some("AUTH") => {
                let ev = Event::from_json(v[1].to_string());
                let ok = ev.as_ref().is_ok_and(|ev| {
                    let tag = |n: &str| ev.tags.iter().find(|t| t.kind() == n).and_then(|t| t.content()).map(str::to_string);
                    ev.kind == Kind::Authentication
                        && ev.verify().is_ok()
                        && ev.pubkey == owner
                        && tag("challenge").as_deref() == Some(challenge.as_str())
                        && tag("relay").as_deref() == Some(url.as_str())
                });
                authed |= ok;
                let id = ev.map(|e| e.id.to_hex()).unwrap_or_default();
                vec![json!(["OK", id, ok, if ok { "" } else { "restricted: not the owner" }])]
            }
            Some("REQ") if !authed => vec![json!(["CLOSED", v[1], "auth-required: sign in first"])],
            Some("REQ") => {
                let sub = v[1].clone();
                let f = &v[2];
                let limit = f["limit"].as_u64().map_or(PAGE, |l| (l as usize).min(PAGE));
                let mut got: Vec<Value> =
                    events.lock().unwrap().get(relay).into_iter().flatten().filter(|e| matches(f, e)).cloned().collect();
                got.sort_by_key(|e| std::cmp::Reverse(e["created_at"].as_u64()));
                got.truncate(limit);
                let mut out: Vec<Value> = got.into_iter().map(|e| json!(["EVENT", sub, e])).collect();
                out.push(json!(["EOSE", sub]));
                out
            }
            _ => Vec::new(),
        };
        for r in reply {
            if tx.send(Message::text(r.to_string())).await.is_err() {
                return;
            }
        }
    }
}
