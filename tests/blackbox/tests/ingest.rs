//! Feed in and inbox: torii pulls follows' notes from their NIP-65 write relays,
//! and a member's mentions and DMs from the member's own read and DM relays.

use serde_json::json;
use torii_blackbox::*;

#[tokio::test]
async fn follows_are_ingested_from_their_write_relays() {
    let (a, b, f) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    // Already on F's relay before torii starts: picked up by the initial window.
    let old = event_at(&f, 1, "from before torii started", &[], now() - 600);
    f_write.seed(&old);

    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let feed = json!({"authors": [pk(&f)], "kinds": [1]});
    let oid = old.id.to_hex();
    ca.query_until(feed.clone(), ROUTE, "F's earlier note in A's feed", |got| has_id(got, &oid)).await;

    // Published to F's relay while torii is running: arrives live.
    let (sub, _) = ca.subscribe(feed.clone()).await.unwrap();
    let fresh = event(&f, 1, "just now", &[]);
    f_write.push(&fresh);
    assert!(ca.live_has(&sub, &fresh.id.to_hex(), ROUTE).await, "F's new note never reached A live");

    // B doesn't follow F, so ingesting F for A doesn't put F in B's feed.
    let mut cb = t.authed(&b).await;
    assert!(cb.query(feed).await.is_empty(), "B sees F's notes without following F");
}

#[tokio::test]
async fn only_write_relays_are_used_for_a_follows_feed() {
    // F lists one write relay and one read relay. Their notes come from the
    // write relay; torii shouldn't treat their inbox as their outbox.
    let (a, f) = (Keys::generate(), Keys::generate());
    let (disc, f_write, f_read) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[&f_read.url]));
    let on_write = event(&f, 1, "on write", &[]);
    f_write.seed(&on_write);
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let wid = on_write.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note from F's write relay", |got| has_id(got, &wid)).await;
    let f_hex = pk(&f);
    let asked_read_for_feed = f_read.reqs().iter().any(|r| r["authors"].as_array().is_some_and(|a| a.contains(&json!(f_hex))));
    assert!(!asked_read_for_feed, "torii asked F's read relay for F's feed");
}

#[tokio::test]
async fn mentions_are_collected_from_the_members_read_relays() {
    let (a, b, s) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, a_read) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&relay_list(&a, &[], &[&a_read.url]));
    let a_hex = pk(&a);
    let earlier = event_at(&s, 1, "hey A (earlier)", &[&["p", &a_hex]], now() - 600);
    a_read.seed(&earlier);

    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let inbox = json!({"#p": [a_hex], "kinds": [1]});
    let eid = earlier.id.to_hex();
    ca.query_until(inbox.clone(), ROUTE, "the earlier mention in A's inbox", |got| has_id(got, &eid)).await;

    let (sub, _) = ca.subscribe(inbox.clone()).await.unwrap();
    let fresh = event(&s, 1, "hey A (now)", &[&["p", &a_hex]]);
    a_read.push(&fresh);
    assert!(ca.live_has(&sub, &fresh.id.to_hex(), ROUTE).await, "a new mention never reached A live");

    let mut cb = t.authed(&b).await;
    let b_view = cb.query(json!({"kinds": [1]})).await;
    assert!(!has_id(&b_view, &eid), "B sees A's inbox");
}

#[tokio::test]
async fn dms_are_collected_from_the_members_dm_relays() {
    let a = Keys::generate();
    let a_dm = FakeRelay::start().await;
    let wrap = gift_wrap(&a);
    a_dm.seed(&wrap);

    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    {
        // torii reads a member's kind:10050 from its own store. Publish it, then
        // restart so the next resolve opens the DM inbox subscription.
        let mut ca = t.authed(&a).await;
        ca.publish_ok(&dm_relay_list(&a, &[&a_dm.url])).await;
    }
    let mut t = t;
    t.restart().await;

    let mut ca = t.authed(&a).await;
    let wid = wrap.id.to_hex();
    ca.query_until(json!({"kinds": [1059], "#p": [pk(&a)]}), ROUTE, "A's gift wrap from A's DM relay", |got| has_id(got, &wid))
        .await;
}

#[tokio::test]
async fn pausing_stops_fetching_and_resuming_catches_up() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    let t = Torii::start(ToriiConfig::members(&[&a]).owner(&a).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let feed = json!({"authors": [pk(&f)], "kinds": [1]});

    // Running: a note on F's relay arrives.
    let first = event(&f, 1, "before the pause", &[]);
    f_write.push(&first);
    let fid = first.id.to_hex();
    ca.query_until(feed.clone(), ROUTE, "F's note while running", |got| has_id(got, &fid)).await;

    // Paused: the subscriptions close, so the next one doesn't.
    let o = torii_blackbox::dashboard::Dash::signed_in(&t, &a).await;
    assert_eq!(o.post("/api/quick", &json!({"key": "pause", "on": true})).await.status, 200);
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let second = event(&f, 1, "during the pause", &[]);
    f_write.push(&second);
    let sid = second.id.to_hex();
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    assert!(!has_id(&ca.query(feed.clone()).await, &sid), "torii fetched while paused");

    // Resumed: it catches up on what the pause missed.
    assert_eq!(o.post("/api/quick", &json!({"key": "pause", "on": false})).await.status, 200);
    ca.query_until(feed, ROUTE, "F's note from the pause, after resuming", |got| has_id(got, &sid)).await;
}
