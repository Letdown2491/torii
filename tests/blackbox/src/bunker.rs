//! A NIP-46 remote signer ("bunker") holding a member's key, for testing the
//! dashboard's sign-in through one. It talks over a [`FakeRelay`] like a real
//! bunker: kind 24133 requests to its own key, NIP-44 encrypted, answered
//! the same way. It handles connect, get_public_key, sign_event and
//! nip44_decrypt, and records every method it was asked for.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use nostr::nips::nip44;
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::fake::FakeRelay;

pub struct FakeBunker {
    /// The account it signs for.
    pub user: Keys,
    /// Its own key, which clients address; not the user's.
    pub signer: Keys,
    pub secret: String,
    relay: String,
    methods: Arc<Mutex<Vec<String>>>,
    out: tokio::sync::mpsc::UnboundedSender<String>,
}

impl FakeBunker {
    pub async fn start(relay: &FakeRelay, user: Keys) -> Self {
        let signer = Keys::generate();
        let secret = hex::encode(rand_bytes());
        let (ws, _) = connect_async(relay.url.as_str()).await.expect("bunker connects to its relay");
        let (mut tx, mut rx) = ws.split();
        let sub = json!(["REQ", "bunker", {"kinds": [24133], "#p": [signer.public_key().to_hex()]}]);
        tx.send(Message::text(sub.to_string())).await.expect("subscribe");
        let (out, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let methods = Arc::new(Mutex::new(Vec::new()));
        let (u, s, sec, m, reply) = (user.clone(), signer.clone(), secret.clone(), methods.clone(), out.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = rx.next() => {
                        let Some(Ok(Message::Text(t))) = msg else {
                            if msg.is_none() { return } else { continue }
                        };
                        let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                        if v[0] != "EVENT" { continue }
                        let Ok(ev) = serde_json::from_value::<Event>(v[2].clone()) else { continue };
                        if let Some(answer) = answer(&u, &s, &sec, &m, &ev) {
                            let _ = reply.send(answer);
                        }
                    }
                    Some(text) = out_rx.recv() => {
                        if tx.send(Message::text(text)).await.is_err() { return }
                    }
                }
            }
        });
        Self { user, signer, secret, relay: relay.url.clone(), methods, out }
    }

    /// The bunker:// URI a user pastes into the sign-in page.
    pub fn uri(&self) -> String {
        format!("bunker://{}?relay={}&secret={}", self.signer.public_key().to_hex(), self.relay, self.secret)
    }

    /// Answer a nostrconnect:// URI, as a phone signer does once the user
    /// scans it and approves: send its secret back to the client key.
    pub fn accept(&self, uri: &str) {
        self.answer_with(uri, None);
    }

    /// Answer a nostrconnect:// URI with the wrong secret, as an impostor
    /// watching the relay would.
    pub fn accept_wrongly(&self, uri: &str) {
        self.answer_with(uri, Some("0123456789abcdef0123456789abcdef"));
    }

    fn answer_with(&self, uri: &str, secret: Option<&str>) {
        let rest = uri.strip_prefix("nostrconnect://").expect("a nostrconnect:// URI");
        let (client, query) = rest.split_once('?').expect("a query");
        let secret = secret.unwrap_or_else(|| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix("secret="))
                .expect("a secret")
        });
        let client = PublicKey::from_hex(client).expect("client pubkey");
        let body = json!({"id": hex::encode(rand_bytes()), "result": secret}).to_string();
        let _ = self.out.send(reply_event(&self.signer, &client, &body));
    }

    /// The methods clients asked for, in order.
    pub fn methods(&self) -> Vec<String> {
        self.methods.lock().unwrap().clone()
    }
}

fn rand_bytes() -> [u8; 16] {
    let k = Keys::generate();
    let mut b = [0u8; 16];
    b.copy_from_slice(&k.secret_key().to_secret_bytes()[..16]);
    b
}

fn reply_event(signer: &Keys, to: &PublicKey, body: &str) -> String {
    let content = nip44::encrypt(signer.secret_key(), to, body, nip44::Version::V2).expect("encrypt");
    let ev = EventBuilder::new(Kind::from(24133u16), content)
        .tag(Tag::public_key(*to))
        .finalize(signer)
        .expect("sign");
    json!(["EVENT", ev]).to_string()
}

/// One request in, one reply out (or none, for what isn't for us).
fn answer(user: &Keys, signer: &Keys, secret: &str, methods: &Mutex<Vec<String>>, ev: &Event) -> Option<String> {
    if ev.kind.as_u16() != 24133 || ev.verify().is_err() {
        return None;
    }
    let plain = nip44::decrypt(signer.secret_key(), &ev.pubkey, &ev.content).ok()?;
    let req: Value = serde_json::from_str(&plain).ok()?;
    let id = req["id"].as_str()?.to_string();
    let method = req["method"].as_str()?.to_string();
    methods.lock().unwrap().push(method.clone());
    let p = &req["params"];
    let result: Result<String, String> = match method.as_str() {
        "connect" if p[1] == secret => Ok("ack".into()),
        "connect" => Err("wrong secret".into()),
        "get_public_key" => Ok(user.public_key().to_hex()),
        "sign_event" => (|| {
            let t: Value = serde_json::from_str(p[0].as_str()?).ok()?;
            let tags: Vec<Tag> = t["tags"]
                .as_array()?
                .iter()
                .filter_map(|tag| Tag::parse(tag.as_array()?.iter().filter_map(|s| s.as_str())).ok())
                .collect();
            let ev = EventBuilder::new(Kind::from(t["kind"].as_u64()? as u16), t["content"].as_str()?)
                .tags(tags)
                .custom_created_at(Timestamp::from(t["created_at"].as_u64()?))
                .finalize(user)
                .ok()?;
            Some(serde_json::to_string(&ev).ok()?)
        })()
        .ok_or_else(|| "bad event".to_string()),
        "nip44_decrypt" => (|| {
            let other = PublicKey::from_hex(p[0].as_str()?).ok()?;
            nip44::decrypt(user.secret_key(), &other, p[1].as_str()?).ok()
        })()
        .ok_or_else(|| "can't decrypt".to_string()),
        other => Err(format!("{other} not supported")),
    };
    let body = match result {
        Ok(r) => json!({"id": id, "result": r}),
        Err(e) => json!({"id": id, "result": "", "error": e}),
    };
    Some(reply_event(signer, &ev.pubkey, &body.to_string()))
}
