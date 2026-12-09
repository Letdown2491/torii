//! What one connection may ask for (#79): open subscriptions, filters per
//! REQ, values per filter, subscription id length and negentropy sessions.
//! Each limit is published in NIP-11, refused with a reason when hit, and
//! checked against a request just inside it, so a broken path can't pass as
//! a refusal.

use serde_json::{json, Value};
use torii_blackbox::client::{NegReply, Query};
use torii_blackbox::http::nip11;
use torii_blackbox::*;

const SUBSCRIPTIONS: usize = 128;
const FILTERS: usize = 64;
const FILTER_VALUES: usize = 5_000;
const SUBID_LENGTH: usize = 64;
const NEGENTROPY: usize = 8;

/// The first answer to a REQ under `sub`: ("EOSE", "") or ("CLOSED", reason).
async fn req_answer(c: &mut Client, sub: &str, filters: Vec<Value>) -> (String, String) {
    let mut msg = vec![json!("REQ"), json!(sub)];
    msg.extend(filters);
    c.send(Value::Array(msg)).await.unwrap();
    let v = c.wait_for(QUICK, |v| (v[0] == "EOSE" || v[0] == "CLOSED") && v[1] == sub).await.unwrap();
    (v[0].as_str().unwrap().to_string(), v[2].as_str().unwrap_or("").to_string())
}

/// A negentropy opening message for an empty set.
fn neg_init() -> String {
    use negentropy::{Negentropy, NegentropyStorageVector};
    let mut storage = NegentropyStorageVector::new();
    storage.seal().unwrap();
    let mut neg = Negentropy::owned(storage, 0).unwrap();
    hex::encode(neg.initiate().unwrap())
}

#[tokio::test]
async fn the_limits_are_published() {
    let t = Torii::start(ToriiConfig::members(&[&Keys::generate()])).await;
    let l = &nip11(&t).await["limitation"];
    assert_eq!(l["max_subscriptions"], SUBSCRIPTIONS);
    assert_eq!(l["max_filters"], FILTERS);
    assert_eq!(l["max_subid_length"], SUBID_LENGTH);
    assert!(l["max_limit"].as_u64().is_some_and(|n| n > 0), "{l}");
    assert_eq!(l["default_limit"], l["max_limit"]);
}

#[tokio::test]
async fn open_subscriptions_are_capped_per_connection() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let note = event(&a, 1, "stored", &[]);
    let mut c = t.authed(&a).await;
    c.publish_ok(&note).await;
    for i in 0..SUBSCRIPTIONS {
        let (kind, why) = req_answer(&mut c, &format!("s{i}"), vec![json!({"kinds": [1]})]).await;
        assert_eq!(kind, "EOSE", "subscription {i} was refused: {why}");
    }
    // One more still gets the stored events, then is told it can't stay open.
    c.send(json!(["REQ", "over", {"kinds": [1]}])).await.unwrap();
    let got = c.wait_for(QUICK, |v| v[0] == "EVENT" && v[1] == "over").await.unwrap();
    assert_eq!(got[2]["id"], note.id.to_hex());
    let closed = c.wait_for(QUICK, |v| v[0] == "CLOSED" && v[1] == "over").await.unwrap();
    let why = closed[2].as_str().unwrap_or("");
    assert!(why.starts_with("blocked:") && why.contains("128"), "reason: {why}");
    // Closing one makes room, and replacing an open one never needs room.
    let (kind, why) = req_answer(&mut c, "s0", vec![json!({"kinds": [7]})]).await;
    assert_eq!(kind, "EOSE", "replacing an open subscription was refused: {why}");
    c.send(json!(["CLOSE", "s1"])).await.unwrap();
    let (kind, why) = req_answer(&mut c, "fits", vec![json!({"kinds": [1]})]).await;
    assert_eq!(kind, "EOSE", "a subscription after a CLOSE was refused: {why}");
    // A by-id REQ stays nothing open, so it's never refused for room.
    let (kind, why) = req_answer(&mut c, "byid", vec![json!({"ids": [note.id.to_hex()]})]).await;
    assert_eq!(kind, "EOSE", "a by-id REQ was refused at the cap: {why}");
}

#[tokio::test]
async fn filters_per_req_and_values_per_filter_are_capped() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;

    let filters = |n: usize| (0..n).map(|k| json!({"kinds": [k]})).collect::<Vec<_>>();
    assert!(matches!(c.req(filters(FILTERS)).await.unwrap(), Query::Events(_)), "{FILTERS} filters refused");
    match c.req(filters(FILTERS + 1)).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("invalid:") && m.contains("filters"), "reason: {m}"),
        Query::Events(_) => panic!("a REQ with {} filters was answered", FILTERS + 1),
    }

    let authors = |n: usize| (0..n).map(|_| Keys::generate().public_key().to_hex()).collect::<Vec<_>>();
    let wide = json!({"authors": authors(FILTER_VALUES - 1), "kinds": [1]});
    assert!(matches!(c.req(vec![wide]).await.unwrap(), Query::Events(_)), "{FILTER_VALUES} values refused");
    let wider = json!({"authors": authors(FILTER_VALUES), "kinds": [1]});
    match c.req(vec![wider.clone()]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("invalid:") && m.contains("per filter"), "reason: {m}"),
        Query::Events(_) => panic!("a filter with {} values was answered", FILTER_VALUES + 1),
    }
    // COUNT is held to the same filter.
    c.send(json!(["COUNT", "cw", wider])).await.unwrap();
    let v = c.wait_for(QUICK, |v| v[1] == "cw").await.unwrap();
    assert_eq!(v[0], "CLOSED", "a COUNT over the cap was answered: {v}");
}

#[tokio::test]
async fn subscription_ids_are_at_most_64_characters() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    let (kind, why) = req_answer(&mut c, &"x".repeat(SUBID_LENGTH), vec![json!({"kinds": [1]})]).await;
    assert_eq!(kind, "EOSE", "a {SUBID_LENGTH}-character id was refused: {why}");
    let (kind, why) = req_answer(&mut c, &"x".repeat(SUBID_LENGTH + 1), vec![json!({"kinds": [1]})]).await;
    assert_eq!(kind, "CLOSED");
    assert!(why.starts_with("invalid:"), "reason: {why}");
}

#[tokio::test]
async fn negentropy_sessions_are_capped_per_connection() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    for i in 0..NEGENTROPY {
        let r = c.neg_open(&format!("n{i}"), json!({"kinds": [1]}), &neg_init()).await.unwrap();
        assert!(matches!(r, NegReply::Msg(_)), "session {i} was refused: {r:?}");
    }
    match c.neg_open("over", json!({"kinds": [1]}), &neg_init()).await.unwrap() {
        NegReply::Err(m) => assert!(m.starts_with("blocked:"), "reason: {m}"),
        r => panic!("a NEG-OPEN past the cap was answered: {r:?}"),
    }
    // Reopening an id replaces its session, and a NEG-CLOSE makes room.
    let r = c.neg_open("n0", json!({"kinds": [7]}), &neg_init()).await.unwrap();
    assert!(matches!(r, NegReply::Msg(_)), "reopening a session was refused: {r:?}");
    c.send(json!(["NEG-CLOSE", "n1"])).await.unwrap();
    let r = c.neg_open("fits", json!({"kinds": [1]}), &neg_init()).await.unwrap();
    assert!(matches!(r, NegReply::Msg(_)), "a session after NEG-CLOSE was refused: {r:?}");
}
