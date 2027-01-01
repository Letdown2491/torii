//! Storage semantics a client relies on: NIP-01 replaceable and addressable
//! events, NIP-09 deletion, NIP-40 expiration, NIP-70 protected events,
//! ephemeral kinds, duplicates, invalid events and query limits.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::*;

async fn one_member() -> (Torii, Keys) {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    (t, a)
}

#[tokio::test]
async fn replaceable_keeps_the_newest() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let old = event_at(&a, 0, r#"{"name":"old"}"#, &[], now() - 100);
    let new = event_at(&a, 0, r#"{"name":"new"}"#, &[], now() - 50);
    c.publish_ok(&new).await;
    // An older version arriving later must not replace the newer one.
    let _ = c.publish(&old).await.unwrap();
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [0]})).await;
    assert_eq!(got.len(), 1, "replaceable kind kept {} versions", got.len());
    assert_eq!(id_of(&got[0]), new.id.to_hex());

    let newer = event_at(&a, 0, r#"{"name":"newer"}"#, &[], now());
    c.publish_ok(&newer).await;
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [0]})).await;
    assert_eq!(got.len(), 1);
    assert_eq!(id_of(&got[0]), newer.id.to_hex());
}

#[tokio::test]
async fn addressable_is_keyed_by_d_tag() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let one_v1 = event_at(&a, 30023, "one v1", &[&["d", "one"]], now() - 10);
    let one_v2 = event_at(&a, 30023, "one v2", &[&["d", "one"]], now());
    let two = event(&a, 30023, "two", &[&["d", "two"]]);
    for e in [&one_v1, &one_v2, &two] {
        c.publish_ok(e).await;
    }
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [30023]})).await;
    let ids: Vec<&str> = got.iter().map(id_of).collect();
    assert_eq!(got.len(), 2, "expected one event per d-tag, got {ids:?}");
    assert!(has_id(&got, &one_v2.id.to_hex()) && has_id(&got, &two.id.to_hex()));
}

#[tokio::test]
async fn author_can_delete_their_event() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "regret", &[]);
    c.publish_ok(&note).await;
    let nid = note.id.to_hex();
    c.publish_ok(&event(&a, 5, "", &[&["e", &nid]])).await;
    let got = c.query(json!({"ids": [nid]})).await;
    assert!(got.is_empty(), "deleted note is still served");
}

/// NIP-09: once deleted, an event stays deleted. Go torii 0.38 accepted the
/// same event again and served it, so ingest could bring a deleted note back
/// from relays that ignored the deletion.
#[tokio::test]
async fn deleted_events_stay_deleted() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "regret", &[]);
    c.publish_ok(&note).await;
    let nid = note.id.to_hex();
    c.publish_ok(&event(&a, 5, "", &[&["e", &nid]])).await;
    let _ = c.publish(&note).await.unwrap();
    let got = c.query(json!({"ids": [nid]})).await;
    assert!(got.is_empty(), "the deleted note came back");
}

/// NIP-09 by address works for replaceable kinds too, whose address has no
/// d tag: the stored version goes, and an older copy can't come back.
#[tokio::test]
async fn a_replaceable_event_can_be_deleted_by_address() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let older = event_at(&a, 10002, "", &[&["r", "wss://one.example"]], now() - 100);
    let list = event_at(&a, 10002, "", &[&["r", "wss://two.example"]], now() - 10);
    c.publish_ok(&list).await;
    let coord = format!("10002:{}:", pk(&a));
    c.publish_ok(&event(&a, 5, "", &[&["a", &coord]])).await;
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [10002]})).await;
    assert!(got.is_empty(), "the deleted relay list is still served");
    let _ = c.publish(&older).await.unwrap();
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [10002]})).await;
    assert!(got.is_empty(), "an older relay list came back after the deletion");
    // A newer version, signed after the deletion, is a fresh start.
    let fresh = event_at(&a, 10002, "", &[&["r", "wss://three.example"]], now() + 1);
    c.publish_ok(&fresh).await;
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [10002]})).await;
    assert!(has_id(&got, &fresh.id.to_hex()), "a list newer than the deletion was refused");
}

#[tokio::test]
async fn nobody_else_can_delete_an_event() {
    let a = Keys::generate();
    let b = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mut ca = t.authed(&a).await;
    let note = event(&a, 1, "keep me", &[]);
    ca.publish_ok(&note).await;
    let nid = note.id.to_hex();
    let mut cb = t.authed(&b).await;
    // B's deletion request may be accepted or refused, but must not delete A's note.
    let _ = cb.publish(&event(&b, 5, "", &[&["e", &nid]])).await.unwrap();
    let got = ca.query(json!({"ids": [nid]})).await;
    assert!(has_id(&got, &nid), "B deleted A's note");
}

#[tokio::test]
async fn expired_events_are_not_served() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let past = (now() - 60).to_string();
    let expired = event(&a, 1, "gone", &[&["expiration", &past]]);
    // Accepting or refusing it are both fine; serving it is not.
    let _ = c.publish(&expired).await.unwrap();
    let got = c.query(json!({"authors": [pk(&a)]})).await;
    assert!(!has_id(&got, &expired.id.to_hex()), "an expired event was served");

    let future = (now() + 3600).to_string();
    let live = event(&a, 1, "still here", &[&["expiration", &future]]);
    c.publish_ok(&live).await;
    let got = c.query(json!({"authors": [pk(&a)]})).await;
    assert!(has_id(&got, &live.id.to_hex()), "an unexpired event was hidden");
}

#[tokio::test]
async fn protected_events_need_their_author() {
    let a = Keys::generate();
    let b = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mine = event(&a, 1, "protected", &[&["-"]]);
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&mine).await;

    // B may not republish A's protected event, even as a member.
    let theirs = event(&a, 1, "also protected", &[&["-"]]);
    let mut cb = t.authed(&b).await;
    let (ok, msg) = cb.publish(&theirs).await.unwrap();
    assert!(!ok, "a protected event was accepted from someone other than its author");
    assert!(msg.starts_with("blocked:") || msg.starts_with("restricted:"), "reason: {msg}");
}

#[tokio::test]
async fn reposts_cannot_embed_protected_events() {
    let (t, a) = one_member().await;
    let b = Keys::generate();
    let mut c = t.authed(&a).await;
    let original = event(&b, 1, "protected elsewhere", &[&["-"]]);
    let id = original.id.to_hex();
    let author = pk(&b);

    // NIP-70: a repost of a protected event must not embed it.
    for kind in [6, 16] {
        let embedded = event(&a, kind, &original.as_json(), &[&["e", &id], &["p", &author]]);
        let (ok, msg) = c.publish(&embedded).await.unwrap();
        assert!(!ok, "a kind {kind} repost embedding a protected event was accepted");
        assert!(msg.starts_with("blocked:"), "reason: {msg}");
    }

    // Without the embedded event, the repost is fine.
    let bare = event(&a, 6, "", &[&["e", &id], &["p", &author]]);
    c.publish_ok(&bare).await;
    // And so is a repost embedding an unprotected note.
    let open = event(&b, 1, "open", &[]);
    let embedded = event(&a, 6, &open.as_json(), &[&["e", &open.id.to_hex()]]);
    c.publish_ok(&embedded).await;
}

#[tokio::test]
async fn ephemeral_events_are_not_stored() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let eph = event(&a, 20001, "now or never", &[]);
    let _ = c.publish(&eph).await.unwrap();
    let got = c.query(json!({"ids": [eph.id.to_hex()]})).await;
    assert!(got.is_empty(), "an ephemeral event was stored");
}

#[tokio::test]
async fn duplicates_are_acknowledged() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "twice", &[]);
    c.publish_ok(&note).await;
    let (ok, msg) = c.publish(&note).await.unwrap();
    assert!(ok, "re-publishing a stored event should still be OK (reason: {msg})");
    let got = c.query(json!({"authors": [pk(&a)]})).await;
    assert_eq!(got.len(), 1, "a duplicate was stored twice");
}

#[tokio::test]
async fn invalid_events_are_rejected() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;

    let mut bad_sig = serde_json::to_value(event(&a, 1, "tampered", &[])).unwrap();
    bad_sig["content"] = json!("tampered after signing");
    let (ok, msg) = c.publish_raw(bad_sig).await.unwrap();
    assert!(!ok, "an event whose id doesn't match its content was accepted");
    assert!(msg.starts_with("invalid:"), "reason: {msg}");

    let mut forged = serde_json::to_value(event(&a, 1, "forged", &[])).unwrap();
    let other = serde_json::to_value(event(&a, 1, "other", &[])).unwrap();
    forged["sig"] = other["sig"].clone();
    let (ok, msg) = c.publish_raw(forged).await.unwrap();
    assert!(!ok, "an event with someone else's signature was accepted");
    assert!(msg.starts_with("invalid:"), "reason: {msg}");
}

#[tokio::test]
async fn query_limit_and_order() {
    let a = Keys::generate();
    let mut cfg = ToriiConfig::members(&[&a]);
    cfg.max_query_limit = 5;
    let t = Torii::start(cfg).await;
    let mut c = t.authed(&a).await;
    let base = now() - 1000;
    let notes: Vec<_> = (0..8).map(|i| event_at(&a, 1, &format!("n{i}"), &[], base + i * 10)).collect();
    for n in &notes {
        c.publish_ok(n).await;
    }
    let got = c.query(json!({"authors": [pk(&a)], "limit": 3})).await;
    let ids: Vec<&str> = got.iter().map(id_of).collect();
    let want: Vec<String> = notes.iter().rev().take(3).map(|n| n.id.to_hex()).collect();
    assert_eq!(ids, want, "limit 3 should return the 3 newest, newest first");

    let got = c.query(json!({"authors": [pk(&a)], "limit": 100})).await;
    let ids: Vec<&str> = got.iter().map(id_of).collect();
    let want: Vec<String> = notes.iter().rev().take(5).map(|n| n.id.to_hex()).collect();
    assert_eq!(ids, want, "limit 100 under max_query_limit 5 should return the 5 newest");

    let got = c.query(json!({"authors": [pk(&a)], "since": base + 30, "until": base + 50})).await;
    assert_eq!(got.len(), 3, "since/until should bound inclusively");
}

/// A client message over half a megabyte (khatru's limit, which Go torii
/// keeps) ends the connection before torii reads it, AUTH or not, so no one
/// can make torii buffer tens of megabytes per socket.
#[tokio::test]
async fn an_oversized_message_closes_the_connection() {
    let (t, a) = one_member().await;
    let mut c = t.connect().await;
    let huge = "x".repeat(600_000);
    // torii may hang up while the message is still being sent: a broken
    // pipe then, or a close frame or a reset on the next read.
    let err = match c.send(json!(["REQ", "big", {"kinds": [1], "#t": [huge]}])).await {
        Err(e) => e,
        Ok(()) => c.wait_for(Duration::from_secs(5), |_| false).await.expect_err("no answer expected"),
    };
    let msg = err.to_string();
    let ended = ["closed", "reset", "Broken pipe"].iter().any(|s| msg.contains(s));
    assert!(ended, "an oversized message left the connection open: {msg}");

    // Ordinary traffic still works.
    let mut c = t.authed(&a).await;
    c.publish_ok(&event(&a, 1, "small enough", &[])).await;
}

/// NIP-01: a REQ with an id already in use replaces that subscription, even
/// when the new one has nothing live (a by-id lookup).
#[tokio::test]
async fn a_reused_subscription_id_replaces_the_old_filters() {
    let (t, a) = one_member().await;
    let mut c = t.authed(&a).await;
    c.send(json!(["REQ", "s1", {"kinds": [1]}])).await.unwrap();
    c.wait_for(Duration::from_secs(5), |v| v[0] == "EOSE" && v[1] == "s1").await.unwrap();
    let held = event(&a, 1, "held", &[]);
    c.publish_ok(&held).await;
    assert!(c.live_has("s1", &held.id.to_hex(), Duration::from_secs(5)).await, "the first REQ wasn't live");

    c.send(json!(["REQ", "s1", {"ids": [held.id.to_hex()]}])).await.unwrap();
    c.wait_for(Duration::from_secs(5), |v| v[0] == "EOSE" && v[1] == "s1").await.unwrap();
    let later = event(&a, 1, "later", &[]);
    c.publish_ok(&later).await;
    assert!(
        !c.live_has("s1", &later.id.to_hex(), Duration::from_secs(1)).await,
        "the replaced subscription's kind-1 filter still delivered"
    );
}
