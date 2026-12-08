//! Tor: with `[tor] enabled`, torii reaches every relay through the SOCKS
//! proxy and lets the proxy resolve names. The relays here have `.test`
//! names only the fake proxy can resolve, so a torii that looked a name up
//! itself, or dialed directly, would never reach them.

use serde_json::json;
use torii_blackbox::socks::{FakeSocks, onion_style};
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
    disc.seed(&relay_list(&a, &[&out_u], &[]));
    let note = event(&f, 1, "hello through tor", &[]);
    f_write.seed(&note);

    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc_u]).tor(&socks.addr)).await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note, ingested over the proxy", |got| has_id(got, &nid))
        .await;

    let mine = event(&a, 1, "posted over tor", &[]);
    ca.publish_ok(&mine).await;
    let mid = mine.id.to_hex();
    eventually(ROUTE, "A's note at A's write relay, over the proxy", || async { a_write.got(&mid).then_some(()) }).await;

    let asked = socks.asked();
    for u in [&disc_u, &feed_u, &out_u] {
        let host = u.trim_start_matches("ws://");
        assert!(asked.iter().any(|h| h == host), "never asked the proxy for {host}: {asked:?}");
    }
}
