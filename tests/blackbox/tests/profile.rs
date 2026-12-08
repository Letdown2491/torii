//! The source-relay profile: the owner's dashboard shows how each feed relay
//! is doing, and routing steers around relays a saved reputation has shown
//! to deliver nothing (`avoid_dead_relays`: on by default, off in the suite
//! except here).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

fn row<'a>(stats: &'a Value, url: &str) -> Option<&'a Value> {
    stats["relayRows"].as_array()?.iter().find(|r| r["url"].as_str().map(|u| u.trim_end_matches('/')) == Some(url))
}

#[tokio::test]
async fn the_owner_sees_how_each_relay_feeds() {
    // A follows F, who writes to a relay with a note on it, and G, whose
    // relay has nothing.
    let (a, f, g) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, fw, gw) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f, &g]));
    disc.seed(&relay_list(&f, &[&fw.url], &[]));
    disc.seed(&relay_list(&g, &[&gw.url], &[]));
    fw.seed(&event(&f, 1, "something to deliver", &[]));
    let t = Torii::start(ToriiConfig::members(&[&a]).owner(&a).discovery(&[&disc.url])).await;
    let d = Dash::signed_in(&t, &a).await;

    // Go marks a silent relay dead weight 20 s after subscribing.
    let s = eventually(Duration::from_secs(60), "rows for both relays, G's marked dead", || async {
        let s = d.get("/api/stats").await.json();
        let ok = row(&s, &fw.url).is_some_and(|r| r["events"].as_u64() >= Some(1))
            && row(&s, &gw.url).is_some_and(|r| r["dead"] == true);
        ok.then_some(s)
    })
    .await;
    let (fr, gr) = (row(&s, &fw.url).unwrap(), row(&s, &gw.url).unwrap());
    assert_eq!((fr["authors"].as_u64(), fr["dead"].as_bool()), (Some(1), Some(false)), "{fr}");
    assert_ne!(fr["lastEventAgo"], "-", "{fr}");
    assert_eq!(
        (gr["authors"].as_u64(), gr["events"].as_u64(), gr["lastEventAgo"].as_str()),
        (Some(1), Some(0), Some("-")),
        "{gr}"
    );
    assert!(s["relays"].as_u64() >= Some(2), "{s}");
    assert!(s["productive"].as_u64() >= Some(1), "{s}");
    assert!(s["dead"].as_u64() >= Some(1), "{s}");
    assert!(s["delivered"].as_u64() >= Some(1), "{s}");
}

#[tokio::test]
async fn routing_steers_around_dead_relays() {
    // A follows F, who writes to `dead` and `live`, and G, who writes only
    // to `g_dead`. The saved reputation says both dead relays deliver
    // nothing.
    let (a, f, g) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, dead, live, g_dead) =
        (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f, &g]));
    disc.seed(&relay_list(&f, &[&dead.url, &live.url], &[]));
    disc.seed(&relay_list(&g, &[&g_dead.url], &[]));
    let f_note = event(&f, 1, "from F", &[]);
    let g_note = event(&g, 1, "from G", &[]);
    live.seed(&f_note);
    dead.seed(&f_note);
    g_dead.seed(&g_note);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let rep = json!({
        dead.url.clone(): {"ev": 0.0, "n": 10, "at": now},
        g_dead.url.clone(): {"ev": 0.0, "n": 10, "at": now},
    });
    let cfg = ToriiConfig::members(&[&a])
        .discovery(&[&disc.url])
        .avoid_dead_relays(true)
        .data_file("relay-reputation.json", rep.to_string().as_bytes());
    let t = Torii::start(cfg).await;
    let mut ca = t.authed(&a).await;

    let (fid, gid) = (f_note.id.to_hex(), g_note.id.to_hex());
    ca.query_until(json!({"kinds": [1]}), ROUTE, "F's note from the live relay, G's from G's only relay", |got| {
        has_id(got, &fid) && has_id(got, &gid)
    })
    .await;
    // A feed request asks for the author's notes. (Go's SDK also asks an
    // author's own relays for their relay list, which isn't routing.)
    let asks_for = |r: &FakeRelay, who: &Keys| {
        r.reqs().iter().any(|q| {
            q["authors"].as_array().is_some_and(|a| a.contains(&json!(pk(who))))
                && q["kinds"].as_array().is_some_and(|k| k.contains(&json!(1)))
        })
    };
    assert!(!asks_for(&dead, &f), "F was routed to a relay known to deliver nothing");
    assert!(asks_for(&live, &f), "F wasn't routed to the live relay");
    // With all of G's relays dead, G keeps them, so G isn't silently
    // dropped and the relays can recover. (Both builds also look elsewhere
    // for G, in different places: Go asks its seen-on hints, this build the
    // discovery relays.)
    assert!(asks_for(&g_dead, &g), "G's only relay was dropped, so G is never fetched");
}
