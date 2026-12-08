//! NIP-42 gating: every read, count and write needs an authenticated member.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::*;

#[tokio::test]
async fn unauthenticated_req_is_closed_with_auth_required() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    match c.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "reason: {m}"),
        Query::Events(e) => panic!("unauthenticated REQ was served {} events", e.len()),
    }
    // The refusal must come with a challenge so the client can authenticate.
    c.challenge().await.expect("an AUTH challenge after the refusal");
}

#[tokio::test]
async fn unauthenticated_event_is_rejected() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    let (ok, msg) = c.publish(&event(&a, 1, "hi", &[])).await.unwrap();
    assert!(!ok);
    assert!(msg.starts_with("auth-required:"), "reason: {msg}");
}

/// A refused COUNT must not reveal the real number. NIP-45 lets a relay answer
/// with CLOSED; khatru (the Go build) answers `count: 0` plus a NOTICE instead.
/// Both keep the number secret, so both pass; a real count fails.
fn assert_count_refused(r: CountResult, prefix: &str) {
    match r {
        CountResult::Closed(m) => assert!(m.starts_with(prefix), "reason: {m}"),
        CountResult::Count(n) => assert_eq!(n, 0, "a refused COUNT leaked the real count"),
    }
}

/// Publish three notes as member `a`, so a leaked count would be non-zero.
async fn seed_three(t: &Torii, a: &Keys) {
    let mut c = t.authed(a).await;
    for i in 0..3 {
        c.publish_ok(&event(a, 1, &format!("note {i}"), &[])).await;
    }
    assert_eq!(c.count(json!({"authors": [pk(a)]})).await.unwrap(), CountResult::Count(3));
}

#[tokio::test]
async fn unauthenticated_count_is_refused() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    seed_three(&t, &a).await;
    let mut c = t.connect().await;
    assert_count_refused(c.count(json!({"authors": [pk(&a)]})).await.unwrap(), "auth-required:");
}

#[tokio::test]
async fn non_member_is_restricted() {
    let a = Keys::generate();
    let stranger = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    seed_three(&t, &a).await;
    // A stranger can complete AUTH (it proves who they are) ...
    let mut c = t.authed(&stranger).await;
    // ... but gets nothing for it.
    match c.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("restricted:"), "reason: {m}"),
        Query::Events(e) => panic!("non-member REQ was served {} events", e.len()),
    }
    let (ok, msg) = c.publish(&event(&stranger, 1, "let me in", &[])).await.unwrap();
    assert!(!ok);
    assert!(msg.starts_with("restricted:"), "reason: {msg}");
    assert_count_refused(c.count(json!({"authors": [pk(&a)]})).await.unwrap(), "restricted:");
}

#[tokio::test]
async fn member_reads_and_writes_after_auth() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "hello torii", &[]);
    c.publish_ok(&note).await;
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [1]})).await;
    assert!(has_id(&got, &note.id.to_hex()), "member can't read back their own note");
}

#[tokio::test]
async fn auth_with_wrong_challenge_is_rejected() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    let _ = c.challenge().await.unwrap();
    let url = c.url().to_string();
    let (ok, _) = c.auth_with(&a, &url, "not-the-challenge").await.unwrap();
    assert!(!ok, "AUTH with a forged challenge was accepted");
    match c.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "reason: {m}"),
        Query::Events(_) => panic!("REQ served after a failed AUTH"),
    }
}

#[tokio::test]
async fn auth_for_another_relay_is_rejected() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    let challenge = c.challenge().await.unwrap();
    let (ok, _) = c.auth_with(&a, "wss://some-other-relay.example", &challenge).await.unwrap();
    assert!(!ok, "AUTH signed for a different relay URL was accepted");
}

#[tokio::test]
async fn auth_is_per_connection() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let _authed = t.authed(&a).await;
    let mut other = t.connect().await;
    match other.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "reason: {m}"),
        Query::Events(_) => panic!("a second connection inherited another connection's AUTH"),
    }
}

/// On a public instance behind a proxy, one client address may hold only
/// `max_conns_per_ip` sockets: more are refused before the upgrade. Closing
/// one frees its slot, and other addresses aren't affected.
#[tokio::test]
async fn connections_per_address_are_capped() {
    let a = Keys::generate();
    let cfg = ToriiConfig::members(&[&a]).setting("max_conns_per_ip = 2").setting(r#"trusted_proxies = ["127.0.0.1"]"#);
    let t = Torii::start(cfg).await;
    let url = t.ws_url();
    let from = |ip: &'static str| [("X-Forwarded-For", ip)];
    let one = Client::connect_with(&url, &from("203.0.113.5")).await.expect("first connection");
    let _two = Client::connect_with(&url, &from("203.0.113.5")).await.expect("second connection");
    let err = Client::connect_with(&url, &from("203.0.113.5")).await.err().expect("a third connection was let in");
    assert!(format!("{err:#}").contains("429"), "refused without 429: {err:#}");
    Client::connect_with(&url, &from("203.0.113.6")).await.expect("another address was refused");

    drop(one);
    eventually(Duration::from_secs(5), "a closed connection to free its slot", || async {
        Client::connect_with(&url, &from("203.0.113.5")).await.ok()
    })
    .await;
    // Loopback without a forwarded address is never capped.
    let mut local = Vec::new();
    for _ in 0..4 {
        local.push(t.connect().await);
    }
}

/// A client that stops answering (a phone that changed networks) is dropped
/// after about a minute of silence, so it doesn't hold its slot for good.
/// This one never reads, so it never answers torii's pings.
#[tokio::test]
async fn a_silent_connection_is_dropped() {
    let a = Keys::generate();
    let cfg = ToriiConfig::members(&[&a]).setting("max_conns_per_ip = 1").setting(r#"trusted_proxies = ["127.0.0.1"]"#);
    let t = Torii::start(cfg).await;
    let url = t.ws_url();
    let from = [("X-Forwarded-For", "203.0.113.7")];
    let _silent = Client::connect_with(&url, &from).await.expect("first connection");
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(Client::connect_with(&url, &from).await.is_err(), "the cap let a second connection in");
    eventually(Duration::from_secs(120), "the silent connection to be dropped", || async {
        Client::connect_with(&url, &from).await.ok()
    })
    .await;
}

/// Whoever connects chooses the Host header, so torii must never take its own
/// address from it: AUTH signed for the claimed host is refused, and the
/// refusal doesn't name the addresses torii does answer to.
#[tokio::test]
async fn auth_for_the_host_the_connection_claims_is_rejected() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = Client::connect_with(&t.ws_url(), &[("Host", "evil.example")]).await.unwrap();
    let challenge = c.challenge().await.unwrap();
    let (ok, why) = c.auth_with(&a, "wss://evil.example", &challenge).await.unwrap();
    assert!(!ok, "AUTH signed for the Host header's relay was accepted");
    assert!(!why.contains("127.0.0.1"), "the refusal names torii's address: {why}");
}

#[tokio::test]
async fn auth_for_a_private_host_is_accepted() {
    let a = Keys::generate();
    let mut cfg = ToriiConfig::members(&[&a]);
    cfg.settings.push(r#"private_hosts = ["torii.lan"]"#.into());
    let t = Torii::start(cfg).await;
    let mut c = t.connect().await;
    let challenge = c.challenge().await.unwrap();
    let (ok, why) = c.auth_with(&a, "ws://torii.lan:3334", &challenge).await.unwrap();
    assert!(ok, "AUTH for a private_hosts name was refused: {why}");
}
