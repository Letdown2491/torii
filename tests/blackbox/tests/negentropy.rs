//! Negentropy (NIP-77) reconcile: torii asks each feed relay which events it
//! is missing and fetches just those, filling gaps the live feed left. A
//! relay that can't do NIP-77 is noted and left alone for a day.

use std::time::Duration;

use serde_json::{Value, json};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

fn row<'a>(stats: &'a Value, url: &str) -> Option<&'a Value> {
    stats["relayRows"].as_array()?.iter().find(|r| r["url"].as_str().map(|u| u.trim_end_matches('/')) == Some(url))
}

#[tokio::test]
async fn reconcile_fills_gaps_and_skips_relays_that_cannot() {
    // A follows F, whose relay speaks NIP-77, and G, whose relay doesn't.
    let (a, f, g) = (Keys::generate(), Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    let (fw, gw) = (FakeRelay::start_negentropy().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f, &g]));
    disc.seed(&relay_list(&f, &[&fw.url], &[]));
    disc.seed(&relay_list(&g, &[&gw.url], &[]));
    let seen = event(&f, 1, "seen live", &[]);
    fw.seed(&seen);
    let t = Torii::start(ToriiConfig::members(&[&a]).owner(&a).discovery(&[&disc.url]).negentropy_sync(true)).await;
    let mut ca = t.authed(&a).await;
    let seen_id = seen.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's note over the live feed", |got| has_id(got, &seen_id)).await;

    // A note F wrote two days ago turns up on F's relay without being sent
    // live: too old for the live feed's window, so only a reconcile finds it.
    let missed = event_at(&f, 1, "missed", &[], days_ago(2));
    fw.seed(&missed);
    let d = Dash::signed_in(&t, &a).await;
    assert_eq!(d.post("/api/control?action=reconcile", &json!({})).await.status, 200);
    let missed_id = missed.id.to_hex();
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "the missed note, by reconcile", |got| has_id(got, &missed_id))
        .await;

    let s = eventually(ROUTE, "both relays' NIP-77 verdicts", || async {
        let s = d.get("/api/stats").await.json();
        let done = row(&s, &fw.url).is_some_and(|r| r["neg"] == "yes") && row(&s, &gw.url).is_some_and(|r| r["neg"] == "no");
        done.then_some(s)
    })
    .await;
    assert_eq!(row(&s, &fw.url).unwrap()["negGained"], 1, "{s}");
    assert_eq!(row(&s, &gw.url).unwrap()["negGained"], 0, "{s}");
    // Every feed relay is checked: F's, G's, and the discovery relay A's own
    // notes are routed to.
    assert_eq!((s["negCapable"].as_u64(), s["negGained"].as_u64()), (Some(1), Some(1)), "{s}");
    assert_eq!(s["negChecked"], s["relays"], "{s}");

    // A second pass asks F's relay again, but not G's: it said no.
    let (f_before, g_before) = (fw.neg_opens(), gw.neg_opens());
    // Refused at first contact, G's relay isn't asked again for each
    // retention tier.
    assert_eq!(g_before, 1, "G's relay was asked {g_before} times in one pass");
    assert_eq!(d.post("/api/control?action=reconcile", &json!({})).await.status, 200);
    eventually(ROUTE, "a second pass on F's relay", || async { (fw.neg_opens() > f_before).then_some(()) }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(gw.neg_opens(), g_before, "a relay that can't do NIP-77 was asked again within a day");
}
