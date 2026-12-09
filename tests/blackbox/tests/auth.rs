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
/// `max_conns_per_ip` connections that haven't signed in. One more closes the
/// oldest of them instead of being refused, so someone holding sockets open
/// can't lock others out; a member's signed-in connection is never closed,
/// and other addresses aren't affected.
#[tokio::test]
async fn connections_per_address_are_capped() {
    let a = Keys::generate();
    let cfg = ToriiConfig::members(&[&a]).setting("max_conns_per_ip = 2").setting(r#"trusted_proxies = ["127.0.0.1"]"#);
    let t = Torii::start(cfg).await;
    let url = t.ws_url();
    let from = |ip: &'static str| [("X-Forwarded-For", ip)];
    let alive = |q: anyhow::Result<Query>| matches!(q, Ok(Query::Closed(m)) if m.starts_with("auth-required:"));
    let ask = || vec![json!({"kinds": [1]})];

    let mut member = Client::connect_with(&url, &from("203.0.113.5")).await.expect("first connection");
    let (ok, why) = member.auth(&a).await.unwrap();
    assert!(ok, "{why}");
    let mut one = Client::connect_with(&url, &from("203.0.113.5")).await.expect("second connection");
    let mut two = Client::connect_with(&url, &from("203.0.113.5")).await.expect("third connection");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(alive(one.req(ask()).await), "a member's connection counted against the cap");
    let mut three = Client::connect_with(&url, &from("203.0.113.5")).await.expect("a connection past the cap was refused");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!alive(one.req(ask()).await), "the oldest stranger wasn't closed");
    assert!(alive(two.req(ask()).await) && alive(three.req(ask()).await), "a newer connection was closed");
    assert!(member.query(json!({"kinds": [1]})).await.is_empty(), "the member's connection stopped working");

    let mut other = Client::connect_with(&url, &from("203.0.113.6")).await.expect("another address was refused");
    assert!(alive(other.req(ask()).await));
    // Loopback without a forwarded address is never capped.
    let mut local = Vec::new();
    for _ in 0..4 {
        local.push(t.connect().await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(alive(local[0].req(ask()).await), "a loopback connection was closed");
}

/// A client that stops answering (a phone that changed networks) is dropped
/// after about a minute of silence, so it doesn't hold its place for good.
/// This one is a bare socket: it upgrades, then never reads a frame or
/// answers a ping.
#[tokio::test]
async fn a_silent_connection_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let addr = t.ws_url().trim_start_matches("ws://").trim_end_matches('/').to_string();
    let mut tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    tcp.write_all(
        b"GET / HTTP/1.1\r\nHost: torii\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let start = std::time::Instant::now();
    let mut buf = [0u8; 4096];
    let mut got = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(150), async {
        loop {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "a silent connection was still open after 150 s");
    assert!(got.starts_with(b"HTTP/1.1 101"), "the upgrade failed: {}", String::from_utf8_lossy(&got));
    let after = start.elapsed();
    assert!(after >= Duration::from_secs(50), "dropped after only {after:?}");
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

/// Each AUTH may cost torii a signature check, so one connection gets 32
/// tries, then even a good AUTH is refused.
#[tokio::test]
async fn auth_attempts_per_connection_are_limited() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.connect().await;
    let challenge = c.challenge().await.unwrap();
    let url = c.url().to_string();
    for _ in 0..32 {
        let (ok, _) = c.auth_with(&a, &url, "not-the-challenge").await.unwrap();
        assert!(!ok, "AUTH with a forged challenge was accepted");
    }
    let (ok, why) = c.auth_with(&a, &url, &challenge).await.unwrap();
    assert!(!ok, "a 33rd AUTH was accepted");
    assert!(why.starts_with("rate-limited:"), "reason: {why}");
    // A new connection starts afresh.
    let mut c = t.connect().await;
    let challenge = c.challenge().await.unwrap();
    let (ok, why) = c.auth_with(&a, &url, &challenge).await.unwrap();
    assert!(ok, "a fresh connection's AUTH was refused: {why}");
}

/// Every onion visitor connects from Tor's address. On the onion listener Tor
/// names each circuit in a PROXY header, and each circuit is counted on its
/// own: one visitor opening sockets evicts only its own, never another's.
#[tokio::test]
async fn each_onion_circuit_is_counted_on_its_own() {
    let a = Keys::generate();
    let onion = format!("127.0.0.1:{}", torii_blackbox::torii::free_port());
    let mut cfg = ToriiConfig::members(&[&a]).setting("max_conns_per_ip = 1");
    cfg.env = vec![("TORII_ONION_LISTEN".into(), onion.clone())];
    let t = Torii::start(cfg).await;
    let url = t.ws_url();
    let (one, two) = ("fc00:dead:beef:4dad::1", "fc00:dead:beef:4dad::2");
    let alive = |q: anyhow::Result<Query>| matches!(q, Ok(Query::Closed(m)) if m.starts_with("auth-required:"));

    let mut first = Client::connect_proxied(&onion, &url, one).await.expect("first circuit");
    let mut other = Client::connect_proxied(&onion, &url, two).await.expect("second circuit");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(alive(first.req(vec![json!({"kinds": [1]})]).await), "another circuit evicted the first");

    let mut again = Client::connect_proxied(&onion, &url, one).await.expect("the first circuit again");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!alive(first.req(vec![json!({"kinds": [1]})]).await), "the circuit's cap of 1 let two in");
    assert!(alive(other.req(vec![json!({"kinds": [1]})]).await), "the other circuit was evicted");

    // A member signs in over the onion as anywhere else.
    let (ok, why) = again.auth(&a).await.unwrap();
    assert!(ok, "AUTH over the onion listener was refused: {why}");
}
