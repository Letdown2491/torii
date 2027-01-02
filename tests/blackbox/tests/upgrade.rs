//! Upgrading from 0.38: on its first start, torii moves the events 0.38 kept
//! in `data_dir/events` into its own store, out of sight. The fixture in
//! fixtures/v0.38 was written by 0.38's own store code (legacygen.go, run in
//! a v0.38.0 checkout), with a manifest of what went in.

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/fixtures/v0.38/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture")
}

fn manifest() -> Value {
    serde_json::from_slice(&fixture("manifest.json")).unwrap()
}

fn key(m: &Value, who: &str) -> Keys {
    Keys::parse(m["keys"][who].as_str().unwrap()).unwrap()
}

/// Members A (the owner) and B, on a data dir holding 0.38's store. The
/// fixture's events are from May 2026, so retention is set to keep them.
fn upgraded(m: &Value) -> ToriiConfig {
    let (a, b) = (key(m, "a"), key(m, "b"));
    let mut cfg = ToriiConfig::members(&[&a, &b]).owner(&a).data_file("events/data.mdb", &fixture("events/data.mdb"));
    cfg.retention_default_days = Some(36500);
    cfg.retention_tiers = Some(vec![(36500, vec![1])]);
    cfg
}

fn same(got: &Value, want: &Value) -> bool {
    ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"].iter().all(|f| got[f] == want[f])
}

#[tokio::test]
async fn the_first_start_moves_0_38s_events_over() {
    let m = manifest();
    let (a, b) = (key(&m, "a"), key(&m, "b"));
    let mut t = Torii::start(upgraded(&m)).await;
    let log = t.wait_log("upgrade: done", 1).await;
    assert!(log.contains("upgrade: done"), "{log}");

    let (mut ca, mut cb) = (t.authed(&a).await, t.authed(&b).await);
    for (label, want) in m["events"].as_object().unwrap() {
        let c = if want["pubkey"] == pk(&b).as_str() { &mut cb } else { &mut ca };
        let got = c.query(json!({"ids": [want["id"]]})).await;
        if label == "expired" {
            assert!(got.is_empty(), "an expired event moved over");
            continue;
        }
        assert_eq!(got.len(), 1, "{label} didn't move over");
        assert!(same(&got[0], want), "{label} changed on the way:\n got {}\nwant {want}", got[0]);
    }
    // A's follow list (1201 follows, past the old format's 64 KiB offset wrap) is whole.
    let follows = ca.query(json!({"kinds": [3], "authors": [pk(&a)]})).await;
    assert_eq!(follows[0]["tags"].as_array().unwrap().len(), 1201);
    // Only the newest profile: 0.38 had already replaced the older one.
    assert_eq!(ca.query(json!({"kinds": [0], "authors": [pk(&a)]})).await.len(), 1);
    // The follow's feed, in full (several batches).
    let c = key(&m, "c");
    assert_eq!(ca.count(json!({"kinds": [1], "authors": [pk(&c)]})).await.unwrap(), CountResult::Count(1500));
    // Private events stay private.
    for label in ["dm", "app_data"] {
        assert!(cb.query(json!({"ids": [m["events"][label]["id"]]})).await.is_empty(), "B read A's {label}");
    }
    // The deletion request came too, so the deleted note can't come back.
    let (ok, why) = ca.publish_raw(m["deleted"].clone()).await.unwrap();
    assert!(!ok && why.contains("deleted"), "a note deleted under 0.38 was accepted again: {why}");

    // The owner sees what happened, and can delete the old store from the dashboard.
    let o = Dash::signed_in(&t, &a).await;
    let up = o.get("/api/stats").await.json()["upgrade"].clone();
    assert_eq!(up["done"], true, "{up}");
    assert_eq!(up["moved"], 1514, "{up}"); // 14 events besides the expired one, and the feed
    assert_eq!(up["expired"], 1, "{up}");
    assert_eq!(up["unreadable"], 0, "{up}");
    let member = Dash::signed_in(&t, &b).await;
    assert!(member.get("/api/stats").await.json().get("upgrade").is_none(), "a member saw the upgrade note");
    let r = o.post("/api/control?action=delete-old-store", &json!({})).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert!(o.get("/api/stats").await.json().get("upgrade").is_none());

    // Once is enough: a restart doesn't move anything again, and keeps it all.
    t.restart().await;
    let log = t.log_tail(200);
    assert_eq!(log.matches("upgrade: moving").count(), 1, "{log}");
    let mut ca = t.authed(&a).await;
    assert_eq!(ca.count(json!({"kinds": [1], "authors": [pk(&c)]})).await.unwrap(), CountResult::Count(1500));
}

/// A start that stopped partway (torii killed mid-move) carries on from the
/// last batch it saved, rather than starting over.
#[tokio::test]
async fn an_interrupted_move_carries_on_where_it_stopped() {
    let m = manifest();
    let a = key(&m, "a");
    let progress = json!({"next": 1000, "done": false, "moved": 999, "expired": 0, "unreadable": 0});
    let t = Torii::start(upgraded(&m).data_file("upgrade-0.38.json", progress.to_string().as_bytes())).await;
    let mut ca = t.authed(&a).await;
    // Records before serial 1000 (A's own events and the first feed notes)
    // count as moved already; only the rest of the feed is read.
    assert!(ca.query(json!({"ids": [m["events"]["note"]["id"]]})).await.is_empty(), "the move started over");
    let o = Dash::signed_in(&t, &a).await;
    let up = o.get("/api/stats").await.json()["upgrade"].clone();
    assert_eq!(up["done"], true, "{up}");
    let read = up["moved"].as_u64().unwrap() - 999;
    assert!((500..=520).contains(&read), "{read} events moved on this start, expected those from serial 1000 on: {up}");
}

/// Without a 0.38 store, nothing happens and nothing is shown.
#[tokio::test]
async fn a_fresh_install_has_nothing_to_move() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a]).owner(&a)).await;
    assert!(!t.log_tail(40).contains("upgrade:"));
    let o = Dash::signed_in(&t, &a).await;
    assert!(o.get("/api/stats").await.json().get("upgrade").is_none());
    let r = o.post("/api/control?action=delete-old-store", &json!({})).await;
    assert_eq!(r.status, 409, "deleting a store that never moved: {}", r.text);
}

/// The store 0.43.1 wrote (schema 2), which the store's own tests upgrade
/// too: see crates/torii-store/tests/fixtures/schema2.
fn store_fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../crates/torii-store/tests/fixtures/schema2/{name}", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture")
}

/// Upgrading from 0.42 or 0.43: the first start rewrites the store in
/// schema 3, and everything is served as before, in the same order.
#[tokio::test]
async fn a_0_43_store_is_rewritten_and_serves_the_same_events() {
    let key = |n: u8| Keys::parse(&format!("{n}{n}").repeat(32)).unwrap();
    let (a, b) = (key(1), key(2));
    let mut cfg = ToriiConfig::members(&[&a, &b]).owner(&a).data_file("store/data.mdb", &store_fixture("data.mdb"));
    cfg.retention_default_days = Some(36500);
    cfg.retention_tiers = Some(vec![(36500, vec![1])]);
    let mut t = Torii::start(cfg).await;
    let log = t.wait_log("store: upgraded to schema 3", 1).await;
    assert!(log.contains("store: upgrading from schema 2 to 3"), "{log}");

    let stored: Vec<Value> =
        String::from_utf8(store_fixture("events.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    // A follows B and C: every note, newest first, ties by id, as before.
    let notes: Vec<&Value> = stored.iter().filter(|e| e["kind"] == 1).collect();
    let mut ca = t.authed(&a).await;
    let got = ca.query(json!({"kinds": [1]})).await;
    assert_eq!(got.len(), notes.len());
    for (g, w) in got.iter().zip(&notes) {
        assert!(same(g, w), "the order or an event changed:\n got {g}\nwant {w}");
    }
    assert_eq!(ca.count(json!({"kinds": [1]})).await.unwrap(), CountResult::Count(notes.len() as u64));
    // B's article and the DM A sent B.
    let mut cb = t.authed(&b).await;
    assert_eq!(cb.query(json!({"kinds": [30023], "authors": [pk(&b)]})).await.len(), 1);
    assert_eq!(cb.query(json!({"kinds": [4], "#p": [pk(&b)]})).await.len(), 1);
    // Everything an author posted, without naming kinds.
    let by_a = stored.iter().filter(|e| e["pubkey"] == pk(&a).as_str()).count();
    assert_eq!(ca.query(json!({"authors": [pk(&a)]})).await.len(), by_a);

    // Once is enough.
    t.restart().await;
    let log = t.log_tail(200);
    assert_eq!(log.matches("store: upgrading from").count(), 1, "{log}");
    let mut ca = t.authed(&a).await;
    assert_eq!(ca.query(json!({"kinds": [1]})).await.len(), notes.len());
}
