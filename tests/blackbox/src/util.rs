//! Event construction and polling helpers shared by the tests.

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nostr::prelude::*;
use serde_json::Value;

/// Current unix time in seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Unix time `days` days ago.
pub fn days_ago(days: u64) -> u64 {
    now() - days * 86_400
}

/// Hex public key of `keys`.
pub fn pk(keys: &Keys) -> String {
    keys.public_key().to_hex()
}

/// Sign an event created now.
pub fn event(keys: &Keys, kind: u16, content: &str, tags: &[&[&str]]) -> Event {
    event_at(keys, kind, content, tags, now())
}

/// Sign an event with an explicit `created_at`.
pub fn event_at(keys: &Keys, kind: u16, content: &str, tags: &[&[&str]], created_at: u64) -> Event {
    let tags: Vec<Tag> = tags
        .iter()
        .map(|t| Tag::parse(t.iter().copied()).expect("valid tag"))
        .collect();
    EventBuilder::new(Kind::from(kind), content)
        .tags(tags)
        .custom_created_at(Timestamp::from(created_at))
        .finalize(keys)
        .expect("sign event")
}

/// A kind:3 follow list for `keys` following `follows`.
pub fn follow_list(keys: &Keys, follows: &[&Keys]) -> Event {
    let hexes: Vec<String> = follows.iter().map(|k| pk(k)).collect();
    let tags: Vec<Vec<&str>> = hexes.iter().map(|h| vec!["p", h.as_str()]).collect();
    let refs: Vec<&[&str]> = tags.iter().map(|t| t.as_slice()).collect();
    event(keys, 3, "", &refs)
}

/// A kind:10002 relay list. `write` and `read` relays get their NIP-65 markers;
/// a relay in both lists is written once with no marker.
pub fn relay_list(keys: &Keys, write: &[&str], read: &[&str]) -> Event {
    let mut tags: Vec<Vec<String>> = Vec::new();
    for w in write {
        if read.contains(w) {
            tags.push(vec!["r".into(), w.to_string()]);
        } else {
            tags.push(vec!["r".into(), w.to_string(), "write".into()]);
        }
    }
    for r in read {
        if !write.contains(r) {
            tags.push(vec!["r".into(), r.to_string(), "read".into()]);
        }
    }
    let refs: Vec<Vec<&str>> = tags.iter().map(|t| t.iter().map(|s| s.as_str()).collect()).collect();
    let refs: Vec<&[&str]> = refs.iter().map(|t| t.as_slice()).collect();
    event(keys, 10002, "", &refs)
}

/// A kind:10050 NIP-17 DM relay list.
pub fn dm_relay_list(keys: &Keys, relays: &[&str]) -> Event {
    let tags: Vec<Vec<&str>> = relays.iter().map(|r| vec!["relay", *r]).collect();
    let refs: Vec<&[&str]> = tags.iter().map(|t| t.as_slice()).collect();
    event(keys, 10050, "", &refs)
}

/// An opaque kind:1059 gift wrap addressed to `recipient`, signed by a throwaway
/// key as NIP-59 requires. torii never decrypts wraps, so the content is filler.
pub fn gift_wrap(recipient: &Keys) -> Event {
    let ephemeral = Keys::generate();
    let to = pk(recipient);
    event(&ephemeral, 1059, "opaque-ciphertext", &[&["p", &to]])
}

/// The hex id of a wire event.
pub fn id_of(ev: &Value) -> &str {
    ev["id"].as_str().unwrap_or_default()
}

/// Whether `events` contains the event with `id`.
pub fn has_id(events: &[Value], id: &str) -> bool {
    events.iter().any(|e| id_of(e) == id)
}

/// Poll `f` every 250 ms until it returns `Some`, or panic after `timeout`.
pub async fn eventually<T, F, Fut>(timeout: Duration, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Assert that `f` stays false for the whole of `dur`, polling every 250 ms.
/// Used for "this must never arrive" checks, after a positive control has shown
/// the path under test is working.
pub async fn never<F, Fut>(dur: Duration, what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + dur;
    while tokio::time::Instant::now() < deadline {
        if f().await {
            panic!("unexpectedly happened: {what}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Common timeouts. Ingest and routing go through torii's background workers,
/// so they get more room than a direct request.
pub const QUICK: Duration = Duration::from_secs(5);
pub const ROUTE: Duration = Duration::from_secs(30);
pub const SETTLE: Duration = Duration::from_secs(3);
