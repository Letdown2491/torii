//! Tor: with `[tor] enabled`, torii reaches every relay through the SOCKS
//! proxy and lets the proxy resolve names. The relays here have `.onion`
//! names only the fake proxy can resolve, so a torii that looked a name up
//! itself, or dialed directly, would never reach them.

use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::socks::{onion_style, FakeSocks};
use torii_blackbox::*;

#[tokio::test]
async fn every_relay_is_reached_through_the_proxy() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let socks = FakeSocks::start().await;
    let (disc, f_write, a_write) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    let (disc_u, feed_u, out_u) =
        (onion_style(&disc.url, "disc"), onion_style(&f_write.url, "feed"), onion_style(&a_write.url, "out"));
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&feed_u], &[]));
    // A cleartext relay on a clearnet name: never dialled over Tor.
    disc.seed(&relay_list(&a, &[&out_u, "ws://plain.example:7000"], &[]));
    let note = event(&f, 1, "hello through tor", &[]);
    f_write.seed(&note);

    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc_u]).tor(&socks.addr)).await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note, ingested over the proxy", |got| has_id(got, &nid)).await;

    let mine = event(&a, 1, "posted over tor", &[]);
    ca.publish_ok(&mine).await;
    let mid = mine.id.to_hex();
    eventually(ROUTE, "A's note at A's write relay, over the proxy", || async { a_write.got(&mid).then_some(()) }).await;

    let asked = socks.asked();
    assert!(!asked.iter().any(|h| h.starts_with("plain.example")), "a ws:// clearnet relay was dialled over Tor: {asked:?}");
    for u in [&disc_u, &feed_u, &out_u] {
        let host = u.trim_start_matches("ws://");
        assert!(asked.iter().any(|h| h == host), "never asked the proxy for {host}: {asked:?}");
    }
}

/// Switching Tor on in Settings closes the direct connections torii already
/// has, instead of going on talking to relays from its own address.
#[tokio::test]
async fn turning_tor_on_closes_direct_connections() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let socks = FakeSocks::start().await;
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    let note = event(&f, 1, "direct for now", &[]);
    f_write.seed(&note);
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note, ingested directly", |got| has_id(got, &nid)).await;
    assert!(f_write.open_connections() > 0, "no feed connection to begin with");

    let o = Dash::signed_in(&t, &a).await;
    let mut c = o.get("/api/config").await.json();
    c["tor"] = json!({"enabled": true, "socks5": socks.addr});
    assert_eq!(o.post("/api/config", &c).await.status, 200);
    eventually(ROUTE, "the direct feed connection closed", || async { (f_write.open_connections() == 0).then_some(()) }).await;
    // Over Tor these loopback relays are refused, so nothing may reconnect.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(f_write.open_connections(), 0, "torii reconnected directly");
    assert_eq!(disc.open_connections(), 0, "the discovery relay is still connected directly");
}

/// Two members who read from the same relay get one REQ each, never one
/// naming both, and under Tor each on a circuit of their own: the relay
/// can't learn that they share a torii, or who gets DMs.
#[tokio::test]
async fn members_sharing_an_inbox_relay_arent_linked() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let socks = FakeSocks::start().await;
    let (disc, inbox) = (FakeRelay::start().await, FakeRelay::start().await);
    let (disc_u, inbox_u) = (onion_style(&disc.url, "disc"), onion_style(&inbox.url, "inbox"));
    disc.seed(&relay_list(&a, &[], &[&inbox_u]));
    disc.seed(&relay_list(&b, &[], &[&inbox_u]));
    disc.seed(&dm_relay_list(&a, &[&inbox_u]));
    disc.seed(&dm_relay_list(&b, &[&inbox_u]));
    let _t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc_u]).tor(&socks.addr)).await;
    let (pa, pb) = (pk(&a), pk(&b));
    let names = |f: &serde_json::Value| -> Vec<String> {
        f["#p"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    };
    eventually(ROUTE, "inbox REQs for both members", || async {
        let reqs = inbox.reqs();
        let mine = |p: &str| reqs.iter().any(|f| names(f).iter().any(|n| n == p));
        (mine(&pa) && mine(&pb)).then_some(())
    })
    .await;
    for f in inbox.reqs() {
        assert!(names(&f).len() <= 1, "one REQ named several members: {f}");
    }
    let host = inbox_u.trim_start_matches("ws://");
    let mut users: Vec<String> = socks.users().into_iter().filter(|(_, h)| h == host).map(|(u, _)| u).collect();
    users.sort();
    users.dedup();
    assert!(users.len() >= 2, "both members' subscriptions shared one circuit: {users:?}");
}

/// Switching Tor off applies live: relays torii couldn't reach through the
/// proxy (loopback ones are refused there) are dialled directly at once.
#[tokio::test]
async fn turning_tor_off_applies_live() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let socks = FakeSocks::start().await;
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    let note = event(&f, 1, "only reachable directly", &[]);
    f_write.seed(&note);
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url]).tor(&socks.addr)).await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(!has_id(&ca.query(json!({"authors": [pk(&f)]})).await, &nid), "a loopback relay was reached under Tor");

    let o = Dash::signed_in(&t, &a).await;
    let r = o.post("/api/quick", &json!({"key": "tor", "on": false})).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert!(!r.text.contains("restart"), "switching Tor off still asks for a restart: {}", r.text);
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note, fetched directly once Tor is off", |got| has_id(got, &nid))
        .await;
}

/// Relay lists come from strangers, so torii never dials an address that
/// isn't on the public internet: private ranges, carrier-grade NAT (every
/// Tailscale node), and IPv6 forms that carry such an address (NAT64, 6to4).
/// The fake proxy records every host torii asks for; none of these may be
/// among them, while the public-looking relay beside them is.
#[tokio::test]
async fn relays_on_non_public_addresses_are_never_dialled() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let socks = FakeSocks::start().await;
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    let (disc_u, feed_u) = (onion_style(&disc.url, "disc"), onion_style(&f_write.url, "feed"));
    let private = [
        "ws://100.64.0.1:7000",
        "ws://100.127.255.254:7000",
        "ws://10.0.0.1:7000",
        "ws://192.168.1.10:7000",
        "ws://169.254.169.254:7000",
        "wss://[fd00::1]:7000",
        "wss://[64:ff9b::a00:1]:7000",
        "wss://[2002:c0a8:101::1]:7000",
        "wss://[::ffff:100.64.0.1]:7000",
    ];
    let mut lists: Vec<&str> = private.to_vec();
    lists.push(&feed_u);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &lists, &[]));
    let note = event(&f, 1, "from a public relay", &[]);
    f_write.seed(&note);

    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc_u]).tor(&socks.addr)).await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note from the public relay", |got| has_id(got, &nid)).await;
    let asked = socks.asked();
    for p in private {
        let host = p.split("://").nth(1).unwrap().rsplit_once(':').unwrap().0.trim_matches(['[', ']']);
        assert!(!asked.iter().any(|h| h.contains(host)), "torii asked the proxy for {p}: {asked:?}");
    }
}

/// What the onion listener answers to `GET /healthz` after `header`; empty
/// when it closes the connection instead.
async fn onion_health(port: u16, header: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("{header}\r\nGET /healthz HTTP/1.1\r\nHost: torii.onion\r\nConnection: close\r\n\r\n");
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// Only Tor may say which circuit an onion visitor is on. A PROXY header
/// naming any other address, loopback to skip the per-address cap, or a real
/// address to get it banned through the sign-in log, is refused.
#[tokio::test]
async fn the_onion_listener_takes_only_tor_circuits() {
    let port = torii_blackbox::torii::free_port();
    let cfg = ToriiConfig { env: vec![("TORII_ONION_LISTEN".into(), format!("127.0.0.1:{port}"))], ..Default::default() };
    let _t = Torii::start(cfg).await;
    let tor = onion_health(port, "PROXY TCP6 fc00:dead:beef:4dad::0:7 ::1 7 80").await;
    assert!(tor.starts_with("HTTP/1.1 200"), "a Tor circuit was refused: {tor:?}");
    for forged in [
        "PROXY TCP4 127.0.0.1 127.0.0.1 5000 80",
        "PROXY TCP4 203.0.113.9 10.0.0.2 5000 80",
        "PROXY TCP6 2001:db8::1 ::1 5000 80",
    ] {
        let got = onion_health(port, forged).await;
        assert!(got.is_empty(), "{forged} was served: {got:?}");
    }
}
