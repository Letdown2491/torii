//! Talking to other relays: publish an event, fetch by filter. One connection
//! per call for now.
//!
//! TODO(port): keep connections open and back off from relays that keep
//! failing, as Go's pool and penalty box do, once ingest needs it.

use std::time::Duration;

use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::net;

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(20);

/// Publish `ev` to one relay and wait for its OK.
pub async fn publish(url: &str, ev: &Event) -> Result<(), String> {
    let id = ev.id.to_hex();
    let run = async {
        let mut ws = net::connect(url).await?;
        let msg = json!(["EVENT", ev]).to_string();
        ws.send(Message::text(msg))
            .await
            .map_err(|e| e.to_string())?;
        while let Some(msg) = ws.next().await {
            let Message::Text(t) = msg.map_err(|e| e.to_string())? else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                continue;
            };
            if v[0] == "OK" && v[1] == id.as_str() {
                let _ = ws.close(None).await;
                return if v[2] == true {
                    Ok(())
                } else {
                    Err(v[3].as_str().unwrap_or("rejected").to_string())
                };
            }
        }
        Err("closed before OK".to_string())
    };
    tokio::time::timeout(PUBLISH_TIMEOUT, run)
        .await
        .map_err(|_| "timed out".to_string())?
}

/// Publish to every relay at once. Returns (accepted, failed) URLs.
pub async fn publish_many(urls: &[String], ev: &Event) -> (Vec<String>, Vec<String>) {
    let results = join_all(
        urls.iter()
            .map(|u| async move { (u.clone(), publish(u, ev).await) }),
    )
    .await;
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for (u, r) in results {
        match r {
            Ok(()) => ok.push(u),
            Err(_) => failed.push(u),
        }
    }
    (ok, failed)
}

/// Events matching `filter` from one relay, up to its EOSE. Signatures are
/// checked; bad events are dropped.
pub async fn fetch(url: &str, filter: &Filter, timeout: Duration) -> Vec<Event> {
    let mut out = Vec::new();
    let run = async {
        let Ok(mut ws) = net::connect(url).await else {
            return;
        };
        let req = json!(["REQ", "torii", filter]).to_string();
        if ws.send(Message::text(req)).await.is_err() {
            return;
        }
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(t) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                continue;
            };
            match v[0].as_str() {
                Some("EVENT") => {
                    if let Ok(ev) = serde_json::from_value::<Event>(v[2].clone())
                        && ev.verify().is_ok()
                        && filter.match_event(&ev, MatchEventOptions::new())
                    {
                        out.push(ev);
                    }
                }
                Some("EOSE") | Some("CLOSED") => break,
                _ => {}
            }
        }
        let _ = ws.close(None).await;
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

/// Bounds how many subscriptions connect at once. A subscription holds a
/// slot until its first EOSE, or [`DIAL_HOLD`] at most.
pub type DialGate = std::sync::Arc<tokio::sync::Semaphore>;

pub const DIAL_HOLD: Duration = Duration::from_secs(10);
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);
/// A connection that has been quiet this long is checked with a ping.
const IDLE: Duration = Duration::from_secs(120);

/// Keep a subscription open on one relay until the task is dropped: stored
/// events first, then live ones. Reconnects with back-off, asking only for
/// what it may have missed. Events must verify and match `filter`; anything
/// else a relay sends is dropped.
pub async fn subscribe(
    url: String,
    mut filter: Filter,
    gate: DialGate,
    mut on_event: impl FnMut(Event),
) {
    let mut wait = RETRY_MIN;
    loop {
        let started = Timestamp::now();
        let mut slot = tokio::time::timeout(DIAL_HOLD, gate.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok);
        let mut got_any = false;
        if let Ok(mut ws) = net::connect(&url).await {
            let req = json!(["REQ", "torii", filter]).to_string();
            if ws.send(Message::text(req)).await.is_ok() {
                let held = tokio::time::Instant::now();
                loop {
                    let next = tokio::time::timeout(IDLE, ws.next()).await;
                    if slot.is_some() && held.elapsed() > DIAL_HOLD {
                        slot = None;
                    }
                    let msg = match next {
                        Err(_) => {
                            // Quiet: make sure the connection is still there.
                            if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        Ok(Some(Ok(m))) => m,
                        Ok(_) => break,
                    };
                    let Message::Text(t) = msg else { continue };
                    let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                        continue;
                    };
                    match v[0].as_str() {
                        Some("EVENT") => {
                            if let Ok(ev) = serde_json::from_value::<Event>(v[2].clone())
                                && filter.match_event(&ev, MatchEventOptions::new())
                                && ev.verify().is_ok()
                            {
                                got_any = true;
                                on_event(ev);
                            }
                        }
                        Some("EOSE") => slot = None,
                        Some("CLOSED") => break,
                        _ => {}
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
