//! Spec points the December 2026 NIP audit found torii missing: AUTH on
//! connect and several keys per connection (NIP-42), author-only kinds
//! (NIP-78, NIP-37), empty filter lists and `limit: 0` (NIP-01), the EOSE
//! completeness hint (NIP-67), ephemeral gift wraps (NIP-59), CORS and unset
//! fields (NIP-11), and a 401 without auth (NIP-86).

use std::time::Duration;

use serde_json::{json, Value};
use torii_blackbox::http::nip11;
use torii_blackbox::*;

const SOON: Duration = Duration::from_secs(5);

/// A REQ's EOSE message itself, for its NIP-67 hints.
async fn eose_of(c: &mut Client, sub: &str, filter: Value) -> Value {
    c.send(json!(["REQ", sub, filter])).await.unwrap();
    let eose = c.wait_for(SOON, |v| v[0] == "EOSE" && v[1] == sub).await.expect("EOSE");
    c.send(json!(["CLOSE", sub])).await.unwrap();
    eose
}

#[tokio::test]
async fn the_auth_challenge_arrives_on_connect() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    // Nothing sent: a relay advertising auth_required challenges first.
    let first = c.wait_for(SOON, |_| true).await.expect("a message on connect");
    assert_eq!(first[0], "AUTH", "first message: {first}");
    assert!(first[1].as_str().is_some_and(|s| !s.is_empty()), "challenge: {first}");
}

#[tokio::test]
async fn one_connection_can_authenticate_as_several_members() {
    let (a, b, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let (wa, wb) = (gift_wrap(&a), gift_wrap(&b));
    {
        let mut c = t.authed(&a).await;
        c.publish_ok(&wa).await;
        c.publish_ok(&wb).await;
    }
    let mut c = t.authed(&a).await;
    let only_a = c.query(json!({"kinds": [1059]})).await;
    assert!(has_id(&only_a, &wa.id.to_hex()) && !has_id(&only_a, &wb.id.to_hex()), "A alone: {only_a:?}");

    let (ok, why) = c.auth(&b).await.unwrap();
    assert!(ok, "a second AUTH was refused: {why}");
    let both = c.query(json!({"kinds": [1059]})).await;
    assert!(has_id(&both, &wa.id.to_hex()) && has_id(&both, &wb.id.to_hex()), "A and B: {both:?}");
    assert_eq!(c.count(json!({"kinds": [1059]})).await.unwrap(), CountResult::Count(2));

    // Protected events: either authenticated key may publish its own, and no
    // one else's.
    c.publish_ok(&event(&b, 1, "B, protected", &[&["-"]])).await;
    c.publish_ok(&event(&a, 1, "A, protected", &[&["-"]])).await;
    let (ok, _) = c.publish(&event(&stranger, 1, "stranger, protected", &[&["-"]])).await.unwrap();
    assert!(!ok, "a protected event from a key this connection isn't was accepted");
}

#[tokio::test]
async fn author_only_kinds_stay_with_their_author() {
    // B follows A, so B normally sees what A publishes.
    let (a, b) = (Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&b, &[&a]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let note = event(&a, 1, "A's note", &[]);
    let private: Vec<Event> = vec![
        event(&a, 30078, "settings", &[&["d", "com.example.app"]]),
        event(&a, 78, "app data", &[]),
        event(&a, 31234, "draft", &[&["d", "draft-1"], &["k", "1"]]),
        event(&a, 1234, "checkpoint", &[&["a", "31234:x:draft-1"]]),
        event(&a, 10013, "private relays", &[]),
    ];
    let wrap = gift_wrap(&a);
    {
        let mut ca = t.authed(&a).await;
        ca.publish_ok(&note).await;
        for e in &private {
            ca.publish_ok(e).await;
        }
        ca.publish_ok(&wrap).await;
        let mine = ca.query(json!({"authors": [pk(&a)]})).await;
        for e in &private {
            assert!(has_id(&mine, &e.id.to_hex()), "A can't read their own kind {}", e.kind.as_u16());
        }
    }
    let mut cb = t.authed(&b).await;
    cb.publish_ok(&follow_list(&b, &[&a])).await;
    let got = cb
        .query_until(json!({"authors": [pk(&a)]}), Duration::from_secs(60), "B sees A's note", |got| {
            has_id(got, &note.id.to_hex())
        })
        .await;
    for e in &private {
        assert!(!has_id(&got, &e.id.to_hex()), "B read A's kind {}", e.kind.as_u16());
        let by_id = cb.query(json!({"ids": [e.id.to_hex()]})).await;
        assert!(by_id.is_empty(), "B read A's kind {} by id", e.kind.as_u16());
    }
    assert!(cb.query(json!({"ids": [wrap.id.to_hex()]})).await.is_empty(), "B read A's DM by id");
    assert_eq!(cb.count(json!({"kinds": [30078]})).await.unwrap(), CountResult::Count(0));
}

#[tokio::test]
async fn empty_filter_lists_match_nothing() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "something to match", &[&["e", &"0".repeat(64)]]);
    c.publish_ok(&note).await;
    assert_eq!(c.query(json!({"authors": [pk(&a)]})).await.len(), 1, "the note is readable");
    for f in [
        json!({"authors": []}),
        json!({"kinds": []}),
        json!({"ids": []}),
        json!({"#e": []}),
        json!({"authors": [pk(&a)], "kinds": []}),
    ] {
        assert!(c.query(f.clone()).await.is_empty(), "{f} matched something");
        assert_eq!(c.count(f.clone()).await.unwrap(), CountResult::Count(0), "{f} counted something");
    }
    // Nor does one match live.
    let (sub, _) = c.subscribe(json!({"authors": []})).await.unwrap();
    c.publish_ok(&event(&a, 1, "a new note", &[])).await;
    assert!(c.next_live(&sub, Duration::from_secs(1)).await.is_none(), "an empty-list filter matched live");
}

#[tokio::test]
async fn limit_zero_skips_stored_events_but_stays_live() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    c.publish_ok(&event(&a, 1, "stored", &[])).await;
    let (sub, stored) = c.subscribe(json!({"authors": [pk(&a)], "limit": 0})).await.unwrap();
    assert!(stored.is_empty(), "limit 0 returned stored events: {stored:?}");
    let next = event(&a, 1, "live", &[]);
    c.publish_ok(&next).await;
    assert!(c.live_has(&sub, &next.id.to_hex(), SOON).await, "limit 0 didn't stay live");
}

#[tokio::test]
async fn eose_says_finish_when_nothing_was_left_out() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    for i in 0..3 {
        c.publish_ok(&event(&a, 1, &format!("note {i}"), &[])).await;
    }
    let all = eose_of(&mut c, "all", json!({"authors": [pk(&a)], "limit": 10})).await;
    assert_eq!(all[2], json!(["finish"]), "every match sent: {all}");
    let page = eose_of(&mut c, "page", json!({"authors": [pk(&a)], "limit": 2})).await;
    assert!(page.get(2).is_none(), "a full page can't promise the end: {page}");
    let none = eose_of(&mut c, "none", json!({"authors": [pk(&Keys::generate())]})).await;
    assert_eq!(none[2], json!(["finish"]), "nothing matched, so nothing was left out: {none}");
}

#[tokio::test]
async fn ephemeral_gift_wraps_reach_their_recipient_live() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mut ca = t.authed(&a).await;
    let (sub, _) = ca.subscribe(json!({"kinds": [21059], "#p": [pk(&a)]})).await.unwrap();
    let wrap = event(&Keys::generate(), 21059, "opaque", &[&["p", &pk(&a)]]);
    let mut cb = t.authed(&b).await;
    let (bsub, _) = cb.subscribe(json!({"kinds": [21059]})).await.unwrap();
    cb.publish_ok(&wrap).await;
    assert!(ca.live_has(&sub, &wrap.id.to_hex(), SOON).await, "A never got the ephemeral wrap");
    assert!(cb.next_live(&bsub, Duration::from_secs(1)).await.is_none(), "B saw a wrap for A");
    assert!(ca.query(json!({"kinds": [21059]})).await.is_empty(), "an ephemeral wrap was stored");
}

#[tokio::test]
async fn nip11_sends_cors_headers_and_leaves_unset_fields_out() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let info = nip11(&t).await;
    assert!(info.get("icon").is_none() && info.get("contact").is_none(), "unset fields sent: {info}");
    assert!(info["supported_nips"].as_array().unwrap().contains(&json!(67)), "{info}");

    let http = reqwest::Client::new();
    let got = http.get(t.http_url()).header("Accept", "application/nostr+json").send().await.unwrap();
    for h in ["access-control-allow-origin", "access-control-allow-headers", "access-control-allow-methods"] {
        assert!(got.headers().contains_key(h), "NIP-11 response lacks {h}");
    }
    let pre = http
        .request(reqwest::Method::OPTIONS, t.http_url())
        .header("Origin", "https://client.example")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert!(pre.status().is_success(), "preflight: {}", pre.status());
    assert_eq!(pre.headers()["access-control-allow-origin"], "*");
}

#[tokio::test]
async fn nip86_without_auth_is_401() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a]).owner(&a)).await;
    let r = reqwest::Client::new()
        .post(t.http_url())
        .header("Content-Type", "application/nostr+json+rpc")
        .body(r#"{"method":"supportedmethods","params":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
}
