//! Feed coverage (#2): each member sees which of their own follows torii
//! can read, and why not for the rest, built from what torii already knows.

use std::time::Duration;

use serde_json::Value;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

fn reason_of(c: &Value, who: &Keys) -> Option<String> {
    c["named"].as_array()?.iter().find(|u| u["pubkey"] == pk(who)).map(|u| u["reason"].as_str().unwrap_or_default().to_string())
}

#[tokio::test]
async fn members_see_which_of_their_follows_torii_cannot_read() {
    // A follows four people: one on a working relay, one with no relay list,
    // one whose only relay is down, and one whose only relay refuses torii.
    // B follows someone else, with no relay list.
    let (a, b) = (Keys::generate(), Keys::generate());
    let (fine, nolist, down, refused, other) =
        (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, good, refuser) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    let dead = DeadRelay::start().await;
    refuser.refuse_reqs(true);
    disc.seed(&follow_list(&a, &[&fine, &nolist, &down, &refused]));
    disc.seed(&follow_list(&b, &[&other]));
    disc.seed(&relay_list(&fine, &[&good.url], &[]));
    disc.seed(&relay_list(&down, &[&dead.url], &[]));
    disc.seed(&relay_list(&refused, &[&refuser.url], &[]));
    disc.seed(&event(&down, 0, r#"{"name":"Dana Down"}"#, &[]));
    good.seed(&event(&fine, 1, "a note torii can read", &[]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).owner(&a).discovery(&[&disc.url])).await;
    let (da, db) = (Dash::signed_in(&t, &a).await, Dash::signed_in(&t, &b).await);

    let c = eventually(Duration::from_secs(60), "A's coverage with every reason", || async {
        let c = da.get("/api/coverage").await.json();
        let done = c["follows"] == 4
            && reason_of(&c, &down).as_deref() == Some("offline")
            && reason_of(&c, &refused).as_deref() == Some("refusing");
        done.then_some(c)
    })
    .await;
    assert_eq!((c["covered"].as_u64(), c["partly"].as_u64(), c["unreachable"].as_u64()), (Some(1), Some(0), Some(3)), "{c}");
    assert_eq!(reason_of(&c, &nolist).as_deref(), Some("no_relay_list"), "{c}");
    assert_eq!(reason_of(&c, &fine), None, "a covered follow is listed as unreachable: {c}");
    assert_eq!(c["reasons"]["offline"], 1, "{c}");
    let named = c["named"].as_array().unwrap();
    let dana = named.iter().find(|u| u["pubkey"] == pk(&down)).unwrap();
    assert_eq!(dana["name"], "Dana Down", "the stored profile name isn't used: {dana}");
    assert!(dana["npub"].as_str().unwrap().starts_with("npub1"), "{dana}");
    assert_eq!(c["ingesting"], true, "{c}");

    // The Overview's count is the same, for the owner too: their own follows.
    let s = da.get("/api/stats").await.json();
    assert_eq!(s["unreachable"], 3, "{s}");

    // B sees only B's follows, never A's.
    let cb = db.get("/api/coverage").await.json();
    assert_eq!((cb["follows"].as_u64(), cb["unreachable"].as_u64()), (Some(1), Some(1)), "{cb}");
    assert_eq!(reason_of(&cb, &other).as_deref(), Some("no_relay_list"), "{cb}");
    let text = cb.to_string();
    for k in [&fine, &nolist, &down, &refused] {
        assert!(!text.contains(&pk(k)), "B's coverage names one of A's follows: {cb}");
    }
    let sb = db.get("/api/stats").await.json();
    assert_eq!(sb["unreachable"], 1, "{sb}");

    // Nobody signed in gets nothing.
    let anon = Dash::new(&t).get("/api/coverage").await;
    assert_eq!(anon.status, 401);
}
