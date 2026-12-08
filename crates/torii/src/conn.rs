//! One websocket connection: NIP-42 auth, the member gate, and REQ / EVENT /
//! COUNT / NEG-* handling. All reads go through [`View`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::AppState;
use crate::scope::{Member, Saved, View, matches_nothing};

const AUTH_WINDOW_SECS: u64 = 600;
/// How many keys one connection may authenticate as (NIP-42 allows several).
const MAX_AUTHED: usize = 16;
/// Keepalive as Go torii's relay framework: a ping every 30 s, the
/// connection dropped after 60 s with nothing from the client (a pong
/// counts), and 10 s for each write.
const PING_EVERY: Duration = Duration::from_secs(30);
const SILENCE: Duration = Duration::from_secs(60);
const WRITE_WAIT: Duration = Duration::from_secs(10);

struct Session {
    challenge: String,
    /// The URL this connection must sign NIP-42 AUTH for.
    relay_url: String,
    /// Every key this connection authenticated as, in order.
    authed: Vec<PublicKey>,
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

fn strip_scheme(u: &str) -> &str {
    u.split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(u)
        .trim_end_matches('/')
}

pub async fn serve(ws: WebSocket, state: Arc<AppState>, relay_url: String) {
    let mut challenge = [0u8; 16];
    getrandom(&mut challenge);
    let mut s = Session {
        challenge: hex::encode(challenge),
        relay_url,
        authed: Vec::new(),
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
    loop {
        let out: Vec<Message> = tokio::select! {
            msg = rx.next() => {
                heard = Instant::now();
                match msg {
                    // Store reads and writes block briefly (a write syncs to disk).
                    Some(Ok(Message::Text(t))) => tokio::task::block_in_place(|| handle(&mut s, &state, t.as_str()))
                        .into_iter()
                        .map(|m| Message::text(m.to_string()))
                        .collect(),
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => continue,
                }
            },
            ev = live.recv() => match ev {
                Ok(ev) => deliver(&s, &state.view, &ev)
                    .into_iter()
                    .map(|m| Message::text(m.to_string()))
                    .collect(),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return,
            },
            _ = ping.tick() => {
                if heard.elapsed() >= SILENCE {
                    return;
                }
                vec![Message::Ping(Default::default())]
            },
        };
        for m in out {
            match tokio::time::timeout(WRITE_WAIT, tx.send(m)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
    }
}

/// Live delivery: matching subscriptions, filtered by entitlement.
fn deliver(s: &Session, view: &View, ev: &Event) -> Vec<Value> {
    let Ok(ms) = s.members(view) else {
        return Vec::new();
    };
    if !view.can_serve(&ms, ev) {
        return Vec::new();
    }
    s.subs
        .iter()
        .filter(|(_, fs)| {
            fs.iter()
                .any(|f| f.match_event(ev, MatchEventOptions::new()))
        })
        .map(|(id, _)| json!(["EVENT", id, ev]))
        .collect()
}

fn handle(s: &mut Session, state: &AppState, text: &str) -> Vec<Value> {
    let view = &state.view;
    let msg = match ClientMessage::from_json(text) {
        Ok(m) => m,
        Err(e) => {
            return vec![json!([
                "NOTICE",
                format!("error: could not parse message: {e}")
            ])];
        }
    };
    let auth_msg = |s: &Session| json!(["AUTH", s.challenge]);
    match msg {
        ClientMessage::Auth(ev) => {
            let ok = check_auth(s, &ev);
            let ok = ok.and_then(|()| {
                if !s.authed.contains(&ev.pubkey) && s.authed.len() >= MAX_AUTHED {
                    return Err(format!(
                        "restricted: at most {MAX_AUTHED} keys per connection"
                    ));
                }
                Ok(())
            });
            if ok.is_ok() && !s.authed.contains(&ev.pubkey) {
                s.authed.push(ev.pubkey);
            }
            vec![json!([
                "OK",
                ev.id,
                ok.is_ok(),
                ok.err().unwrap_or_default()
            ])]
        }
        ClientMessage::Event(ev) => {
            if let Err(e) = ev.verify() {
                return vec![json!(["OK", ev.id, false, format!("invalid: {e}")])];
            }
            let ms = match s.members(view) {
                Ok(ms) => ms,
                Err(g) => {
                    let mut out = vec![json!(["OK", ev.id, false, gate_reason(&g, "write to")])];
                    if matches!(g, Gate::AuthRequired) {
                        out.insert(0, auth_msg(s));
                    }
                    return out;
                }
            };
            // Written as its author when the connection is authenticated as
            // them, otherwise as the first member.
            let m = *ms
                .iter()
                .find(|m| m.pubkey() == ev.pubkey)
                .unwrap_or(&ms[0]);
            if ev.is_protected() && m.pubkey() != ev.pubkey {
                return vec![json!([
                    "OK",
                    ev.id,
                    false,
                    "blocked: must be published by the event author"
                ])];
            }
            let ev = ev.as_ref().clone();
            // A gift wrap for a non-member: route it, don't keep it.
            if state.outbox.route_only(&ev) {
                let id = ev.id;
                state.outbox.on_member_publish(m.pubkey(), ev);
                return vec![json!(["OK", id, true, ""])];
            }
            // Fetch the notes a bookmark or pin list points at.
            if crate::hydrate::is_content_list(ev.kind) {
                state.hydrator.enqueue(&ev);
            }
            match view.save(&m, &ev) {
                Saved::New => {
                    let _ = state.live.send(Arc::new(ev.clone()));
                    let id = ev.id;
                    state.outbox.on_member_publish(m.pubkey(), ev);
                    vec![json!(["OK", id, true, ""])]
                }
                // Already held here doesn't mean it reached the member's
                // other relays: send it on again.
                Saved::Duplicate(why) => {
                    let id = ev.id;
                    state.outbox.on_member_publish(m.pubkey(), ev);
                    vec![json!(["OK", id, true, why])]
                }
                Saved::Rejected(why) => vec![json!(["OK", ev.id, false, why])],
                Saved::Failed(e) => vec![json!(["OK", ev.id, false, format!("error: {e}")])],
            }
        }
        ClientMessage::Req {
            subscription_id,
            filters,
        } => {
            let sub = subscription_id.to_string();
            let ms = match s.members(view) {
                Ok(ms) => ms,
                Err(g) => return closed(s, &sub, &g, "read from"),
            };
            let mut out = Vec::new();
            // NIP-67: "finish" when every filter came back short of its page,
            // so nothing that matched was left out.
            let mut finished = true;
            for f in &filters {
                match view.read(&ms, f) {
                    Ok(evs) => {
                        finished &= matches_nothing(f) || evs.len() < view.page_limit(f);
                        out.extend(evs.into_iter().map(|ev| json!(["EVENT", sub, ev])));
                    }
                    Err(e) => return vec![json!(["CLOSED", sub, format!("error: {e}")])],
                }
            }
            out.push(if finished {
                json!(["EOSE", sub, ["finish"]])
            } else {
                json!(["EOSE", sub])
            });
            // A by-id REQ needs no live listener, and nor does a filter that
            // can match nothing.
            let live: Vec<Filter> = filters
                .into_iter()
                .map(|f| f.into_owned())
                .filter(|f| f.ids.is_none() && !matches_nothing(f))
                .collect();
            if !live.is_empty() {
                s.subs.insert(sub, live);
            }
            out
        }
        ClientMessage::Close(id) => {
            s.subs.remove(&id.to_string());
            Vec::new()
        }
        ClientMessage::Count {
            subscription_id,
            filter,
        } => {
            let sub = subscription_id.to_string();
            match s.members(view) {
                Ok(ms) => match view.count(&ms, &filter) {
                    Ok(n) => vec![json!(["COUNT", sub, {"count": n}])],
                    Err(e) => vec![json!(["CLOSED", sub, format!("error: {e}")])],
                },
                Err(g) => closed(s, &sub, &g, "count on"),
            }
        }
        ClientMessage::NegOpen {
            subscription_id,
            filter,
            initial_message,
        } => {
            let sub = subscription_id.to_string();
            let ms = match s.members(view) {
                Ok(ms) => ms,
                Err(g) => return closed(s, &sub, &g, "sync with"),
            };
            match neg_open(view, &ms, &filter, &initial_message) {
                Ok((neg, reply)) => {
                    s.neg.insert(sub.clone(), neg);
                    vec![json!(["NEG-MSG", sub, reply])]
                }
                Err(e) => vec![json!(["NEG-ERR", sub, format!("error: {e}")])],
            }
        }
        ClientMessage::NegMsg {
            subscription_id,
            message,
        } => {
            let sub = subscription_id.to_string();
            // The session was opened by a member; re-check in case of a ban.
            if let Err(g) = s.members(view) {
                s.neg.remove(&sub);
                return closed(s, &sub, &g, "sync with");
            }
            let Some(neg) = s.neg.get_mut(&sub) else {
                return vec![json!([
                    "NEG-ERR",
                    sub,
                    "closed: no such negentropy session"
                ])];
            };
            match hex::decode(message.as_ref())
                .map_err(|e| e.to_string())
                .and_then(|b| neg.reconcile(&b).map_err(|e| format!("{e:?}")))
            {
                Ok(reply) => vec![json!(["NEG-MSG", sub, hex::encode(reply)])],
                Err(e) => vec![json!(["NEG-ERR", sub, format!("error: {e}")])],
            }
        }
        ClientMessage::NegClose { subscription_id } => {
            s.neg.remove(&subscription_id.to_string());
            Vec::new()
        }
    }
}

fn closed(s: &Session, sub: &str, g: &Gate, verb: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if matches!(g, Gate::AuthRequired) {
        out.push(json!(["AUTH", s.challenge]));
    }
    out.push(json!(["CLOSED", sub, gate_reason(g, verb)]));
    out
}

fn neg_open(
    view: &View,
    ms: &[Member],
    filter: &Filter,
    init_hex: &str,
) -> Result<(Negentropy<'static, NegentropyStorageVector>, String), String> {
    let mut storage = NegentropyStorageVector::new();
    for (ts, id) in view
        .negentropy_items(ms, filter)
        .map_err(|e| e.to_string())?
    {
        storage
            .insert(ts, Id::from_byte_array(id))
            .map_err(|e| format!("{e:?}"))?;
    }
    storage.seal().map_err(|e| format!("{e:?}"))?;
    let mut neg = Negentropy::owned(storage, 60_000).map_err(|e| format!("{e:?}"))?;
    let init = hex::decode(init_hex).map_err(|e| e.to_string())?;
    let reply = neg.reconcile(&init).map_err(|e| format!("{e:?}"))?;
    Ok((neg, hex::encode(reply)))
}

/// NIP-42: kind 22242, fresh, signed, our challenge, our URL.
fn check_auth(s: &Session, ev: &Event) -> Result<(), String> {
    ev.verify().map_err(|e| format!("invalid: {e}"))?;
    if ev.kind != Kind::Authentication {
        return Err("invalid: not an AUTH event".into());
    }
    let now = Timestamp::now().as_secs();
    if ev.created_at.as_secs().abs_diff(now) > AUTH_WINDOW_SECS {
        return Err("invalid: AUTH event is too old or too far in the future".into());
    }
    let tag = |name: &str| {
        ev.tags
            .iter()
            .find(|t| t.as_slice().first().map(String::as_str) == Some(name))
            .and_then(|t| t.content().map(str::to_string))
    };
    if tag("challenge").as_deref() != Some(s.challenge.as_str()) {
        return Err("invalid: challenge mismatch".into());
    }
    let relay = tag("relay").unwrap_or_default();
    if strip_scheme(&relay).to_lowercase() != strip_scheme(&s.relay_url).to_lowercase() {
        return Err(format!(
            "invalid: AUTH is for {relay}, this relay is {}",
            s.relay_url
        ));
    }
    Ok(())
}

fn getrandom(buf: &mut [u8]) {
    // A fresh keypair's secret is 32 bytes of OS randomness.
    let k = Keys::generate();
    let b = k.secret_key().to_secret_bytes();
    buf.copy_from_slice(&b[..buf.len()]);
}
