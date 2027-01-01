//! Requests to vanish (NIP-62): a kind 62 naming torii, or ALL_RELAYS, erases
//! its author's events up to its time, and torii refuses them from then on,
//! across restarts. A request naming only other relays changes nothing here.

use serde_json::json;
use torii_blackbox::*;

#[tokio::test]
async fn a_request_to_vanish_erases_and_refuses() {
    let (a, s, x) = (Keys::generate(), Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&a]).wot_inbox(false)).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&follow_list(&a, &[&s, &x])).await;
    let s_hex = pk(&s);
    let note = event_at(&s, 1, "soon gone", &[], now() - 60);
    ca.publish_ok(&note).await;
    let feed = json!({"authors": [s_hex.clone()]});
    assert!(has_id(&ca.query(feed.clone()).await, &note.id.to_hex()));

    // X asks other relays only: nothing of X's goes.
    let x_note = event_at(&x, 1, "staying", &[], now() - 60);
    ca.publish_ok(&x_note).await;
    let elsewhere = event(&x, 62, "", &[&["relay", "wss://elsewhere.example"]]);
    ca.publish_ok(&elsewhere).await;

    let req = event(&s, 62, "please forget me", &[&["relay", "ALL_RELAYS"]]);
    ca.publish_ok(&req).await;
    let nid = note.id.to_hex();
    ca.query_until(feed.clone(), ROUTE, "S's note erased", |got| !has_id(got, &nid)).await;
    let got = ca.query(json!({"authors": [pk(&x)]})).await;
    assert!(has_id(&got, &x_note.id.to_hex()), "a request naming another relay erased events here");

    // What S wrote before asking is refused, even re-sent by a member; what S
    // writes afterwards is S's to publish.
    let (ok, msg) = ca.publish(&note).await.unwrap();
    assert!(!ok && msg.starts_with("blocked:"), "an erased event was taken back: {ok} {msg}");
    let later = event_at(&s, 1, "back again", &[], now() + 5);
    ca.publish_ok(&later).await;

    // The refusal survives a restart.
    t.restart().await;
    let mut ca = t.authed(&a).await;
    let (ok, _) = ca.publish(&note).await.unwrap();
    assert!(!ok, "an erased event was accepted after a restart");
}

#[tokio::test]
async fn a_request_fetched_from_a_follows_relay_is_honoured() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    let old = event_at(&f, 1, "from before", &[], now() - 600);
    f_write.seed(&old);

    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let feed = json!({"authors": [pk(&f)], "kinds": [1]});
    let oid = old.id.to_hex();
    ca.query_until(feed.clone(), ROUTE, "F's note ingested", |got| has_id(got, &oid)).await;

    f_write.push(&event(&f, 62, "", &[&["relay", "ALL_RELAYS"]]));
    ca.query_until(feed, ROUTE, "F's note erased after F's request to vanish", |got| !has_id(got, &oid)).await;
}

#[tokio::test]
async fn an_erase_cut_short_is_finished_at_the_next_start() {
    let (a, s) = (Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&a]).wot_inbox(false)).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&follow_list(&a, &[&s])).await;
    let note = event_at(&s, 1, "should go", &[], now() - 60);
    ca.publish_ok(&note).await;
    // A request saved, as if torii stopped before its erase reached the note.
    let req = event(&s, 62, "", &[&["relay", "ALL_RELAYS"]]);
    std::fs::write(t.dir().join("data").join("vanished.json"), serde_json::to_vec(&vec![&req]).unwrap()).unwrap();
    t.restart().await;
    let mut ca = t.authed(&a).await;
    let nid = note.id.to_hex();
    ca.query_until(json!({"authors": [pk(&s)]}), ROUTE, "the saved request's erase to finish", |got| !has_id(got, &nid)).await;
    // Gone from the store, not only hidden.
    assert!(t.wait_log("vanish: erased 1 events", 1).await.contains("vanish: erased 1 events"), "the note wasn't erased");
}
