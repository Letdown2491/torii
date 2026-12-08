//! Promises SECURITY.md makes that nothing else here tests: who may sync with
//! negentropy, what a ban does to a connection that is already open, what an
//! AUTH must look like, author-only kinds on live delivery, and torii never
//! treating its own addresses as relays. Each negative has a positive control,
//! so a broken path can't pass as a refusal.

use serde_json::json;
use std::time::Duration;
use torii_blackbox::http::{is_error, nip86};
use torii_blackbox::client::NegReply;
use torii_blackbox::*;

/// A negentropy opening message for an empty set.
fn neg_init() -> String {
    use negentropy::{Negentropy, NegentropyStorageVector};
    let mut storage = NegentropyStorageVector::new();
    storage.seal().unwrap();
    let mut neg = Negentropy::owned(storage, 0).unwrap();
    hex::encode(neg.initiate().unwrap())
}

#[tokio::test]
async fn negentropy_needs_a_member() {
    let (a, stranger) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a])).await;

    let mut anon = t.connect().await;
    match anon.neg_open("n1", json!({"kinds": [1]}), &neg_init()).await.unwrap() {
        NegReply::Closed(m) => assert!(m.starts_with("auth-required:"), "reason: {m}"),
        r => panic!("NEG-OPEN without AUTH was answered: {r:?}"),
    }
    let mut outsider = t.authed(&stranger).await;
    match outsider.neg_open("n2", json!({"kinds": [1]}), &neg_init()).await.unwrap() {
        NegReply::Closed(m) => assert!(m.starts_with("restricted:"), "reason: {m}"),
        r => panic!("NEG-OPEN by a non-member was answered: {r:?}"),
    }
    let mut member = t.authed(&a).await;
    let r = member.neg_open("n3", json!({"kinds": [1]}), &neg_init()).await.unwrap();
    assert!(matches!(r, NegReply::Msg(_)), "a member's NEG-OPEN failed: {r:?}");
}

/// A ban applies to connections that are already open and signed in: their
/// next REQ, their live subscriptions and their negentropy sessions.
#[tokio::test]
async fn a_ban_reaches_open_connections() {
    let (owner, b) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &b]).owner(&owner)).await;
    let b_hex = pk(&b);
    let mut cb = t.authed(&b).await;
    let (sub, _) = cb.subscribe(json!({"#p": [b_hex], "kinds": [1]})).await.unwrap();
    let neg = cb.neg_open("neg", json!({"kinds": [1]}), &neg_init()).await.unwrap();
    assert!(matches!(neg, NegReply::Msg(_)), "{neg:?}");

    // Before the ban, a mention of B arrives live.
    let mut co = t.authed(&owner).await;
    let before = event(&owner, 1, "hi B", &[&["p", &b_hex]]);
    co.publish_ok(&before).await;
    assert!(cb.live_has(&sub, &before.id.to_hex(), ROUTE).await, "the mention didn't arrive live before the ban");

    let r = nip86(&t, Some(&owner), "banpubkey", json!([b_hex])).await;
    assert!(!is_error(&r), "{r}");

    let after = event(&owner, 1, "are you still there, B?", &[&["p", &b_hex]]);
    co.publish_ok(&after).await;
    assert!(!cb.live_has(&sub, &after.id.to_hex(), SETTLE).await, "a banned member still got live events");
    match cb.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("restricted:"), "reason: {m}"),
        Query::Events(e) => panic!("a banned member's REQ was served: {e:?}"),
    }
    match cb.neg_msg("neg", &neg_init()).await.unwrap() {
        NegReply::Closed(m) => assert!(m.starts_with("restricted:"), "reason: {m}"),
        r => panic!("a banned member's negentropy session went on: {r:?}"),
    }
}

/// NIP-42: an AUTH must be kind 22242 and recent. A connection holds at most
/// 16 keys.
#[tokio::test]
async fn auth_must_be_fresh_and_the_right_kind() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    let challenge = c.challenge().await.unwrap();
    let url = c.url().to_string();
    let tags: &[&[&str]] = &[&["relay", &url], &["challenge", &challenge]];

    for (what, ev) in [
        ("an AUTH from 15 minutes ago", event_at(&a, 22242, "", tags, now() - 900)),
        ("an AUTH 15 minutes ahead", event_at(&a, 22242, "", tags, now() + 900)),
        ("an AUTH of the wrong kind", event(&a, 1, "", tags)),
    ] {
        c.send(json!(["AUTH", ev])).await.unwrap();
        let id = ev.id.to_hex();
        let ok = c.wait_for(QUICK, |v| v[0] == "OK" && v[1] == id.as_str()).await.unwrap();
        assert_eq!(ok[2], false, "{what} was accepted: {ok}");
    }
    match c.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "reason: {m}"),
        Query::Events(_) => panic!("REQ served after only bad AUTHs"),
    }
    // The same connection, with a good AUTH, works.
    let (ok, msg) = c.auth_with(&a, &url, &challenge).await.unwrap();
    assert!(ok, "a good AUTH was refused: {msg}");

    // 15 more keys fit (16 in all); the 17th doesn't.
    for _ in 0..15 {
        let (ok, msg) = c.auth_with(&Keys::generate(), &url, &challenge).await.unwrap();
        assert!(ok, "{msg}");
    }
    let (ok, msg) = c.auth_with(&Keys::generate(), &url, &challenge).await.unwrap();
    assert!(!ok, "a 17th key was accepted on one connection");
    assert!(msg.contains("at most 16"), "reason: {msg}");
    // A key already on the connection can sign in again.
    let (ok, msg) = c.auth_with(&a, &url, &challenge).await.unwrap();
    assert!(ok, "re-AUTH of a held key was refused: {msg}");
}

/// Author-only kinds (app data, drafts, DMs) never reach a follower live,
/// though the follower's live subscription carries the author's notes.
#[tokio::test]
async fn author_only_kinds_stay_with_their_author_live() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&b, &[&a]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let probe = event(&a, 1, "probe", &[]);
    ca.publish_ok(&probe).await;
    let mut cb = t.authed(&b).await;
    let pid = probe.id.to_hex();
    cb.query_until(json!({"authors": [pk(&a)]}), Duration::from_secs(60), "B's follow of A", |got| has_id(got, &pid)).await;

    let (sub, _) = cb.subscribe(json!({"authors": [pk(&a)]})).await.unwrap();
    let private = [
        event(&a, 30078, "settings", &[&["d", "com.example.app"]]),
        event(&a, 31234, "draft", &[&["d", "draft-2"], &["k", "1"]]),
        event(&a, 10013, "private relays", &[]),
    ];
    for e in &private {
        ca.publish_ok(e).await;
    }
    let note = event(&a, 1, "a public note", &[]);
    ca.publish_ok(&note).await;
    assert!(cb.live_has(&sub, &note.id.to_hex(), ROUTE).await, "A's note didn't reach B live");
    for e in &private {
        assert!(!cb.live_has(&sub, &e.id.to_hex(), Duration::from_millis(200)).await, "B got A's kind {} live", e.kind.as_u16());
    }
}

/// torii never treats one of its own addresses as a relay: not as a blast
/// target, not as a member's relay to read from. Here 127.0.0.3 is listed in
/// private_hosts, while 127.0.0.2 is an ordinary relay.
#[tokio::test]
async fn torii_never_targets_its_own_addresses() {
    let a = Keys::generate();
    let disc = FakeRelay::start().await;
    let (out, inbox) = (FakeRelay::start().await, FakeRelay::start().await);
    let (own_out, own_in) = (FakeRelay::start_at("127.0.0.3").await, FakeRelay::start_at("127.0.0.3").await);
    disc.seed(&relay_list(&a, &[&out.url, &own_out.url], &[&inbox.url, &own_in.url]));
    let a_hex = pk(&a);
    let mention = event(&Keys::generate(), 1, "hi A", &[&["p", &a_hex]]);
    inbox.seed(&mention);
    own_in.seed(&event(&Keys::generate(), 1, "hi A, again", &[&["p", &a_hex]]));
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url]).setting(r#"private_hosts = ["127.0.0.3"]"#)).await;
    let mut ca = t.authed(&a).await;
    let note = event(&a, 1, "out it goes", &[]);
    ca.publish_ok(&note).await;
    let id = note.id.to_hex();
    eventually(ROUTE, "A's note on A's write relay", || async { out.got(&id).then_some(()) }).await;
    let mid = mention.id.to_hex();
    ca.query_until(json!({"#p": [a_hex]}), ROUTE, "the mention from A's ordinary read relay", |got| has_id(got, &mid)).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(own_out.connections(), 0, "torii dialled one of its own addresses to blast");
    assert_eq!(own_in.connections(), 0, "torii dialled one of its own addresses to read a member's inbox");
}

/// A member may send 120 DMs a minute to people outside torii; past that they
/// are refused, not silently dropped. Another member's budget is untouched.
#[tokio::test]
async fn dms_out_are_rate_limited_per_member() {
    let (a, b, x) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mut ca = t.authed(&a).await;
    for i in 0..120 {
        let (ok, msg) = ca.publish(&gift_wrap(&x)).await.unwrap();
        assert!(ok, "DM {i} was refused: {msg}");
    }
    let (ok, msg) = ca.publish(&gift_wrap(&x)).await.unwrap();
    assert!(!ok, "the 121st DM in a minute was accepted");
    assert!(msg.starts_with("rate-limited:"), "reason: {msg}");
    let mut cb = t.authed(&b).await;
    let (ok, msg) = cb.publish(&gift_wrap(&x)).await.unwrap();
    assert!(ok, "A's DMs used up B's budget: {msg}");
}

/// A live subscriber that falls so far behind that events are dropped is
/// told so with CLOSED, instead of believing its feed is complete (#29).
#[tokio::test]
async fn a_subscriber_that_falls_behind_is_told() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&b, &[&a]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let probe = event(&a, 1, "probe", &[]);
    ca.publish_ok(&probe).await;
    let mut cb = t.authed(&b).await;
    let pid = probe.id.to_hex();
    cb.query_until(json!({"authors": [pk(&a)]}), Duration::from_secs(60), "B's follow of A", |got| has_id(got, &pid)).await;
    let (sub, _) = cb.subscribe(json!({"authors": [pk(&a)], "kinds": [1]})).await.unwrap();

    // B stops reading while A publishes more than the live queue holds
    // (4096), sent without waiting for each OK.
    let filler = "x".repeat(4 * 1024);
    let base = now() - 3600;
    let mut last = String::new();
    for i in 0..6500u64 {
        let ev = event_at(&a, 1, &format!("{i} {filler}"), &[], base + i % 3000);
        last = ev.id.to_hex();
        ca.send(json!(["EVENT", ev])).await.unwrap();
    }
    ca.wait_for(Duration::from_secs(60), |v| v[0] == "OK" && v[1] == last.as_str()).await.expect("A's last OK");

    // Told with CLOSED; or, if torii's 10-second write wait ran out first
    // (a slow machine), by losing the connection. Either way not silently.
    match cb.wait_for(Duration::from_secs(30), |v| v[0] == "CLOSED" && v[1] == sub.as_str()).await {
        Ok(closed) => assert!(closed[2].as_str().is_some_and(|m| m.contains("fell behind")), "{closed}"),
        Err(e) if e.to_string() != torii_blackbox::client::TIMED_OUT => {
            eprintln!("note: torii dropped the stalled connection before the live queue overflowed ({e})");
        }
        Err(_) => panic!("B fell behind and was never told"),
    }
}
