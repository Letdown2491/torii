//! The dashboard's per-member routes: each member reads and changes only their
//! own lists, inbox, outbox and archive. Lists and deletions arrive signed by
//! the member's browser; torii checks them, stores them and sends them on.

use std::time::Duration;

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

fn ids(v: &Value) -> Vec<String> {
    v.as_array().unwrap_or(&vec![]).iter().filter_map(|e| e["id"].as_str().map(str::to_string)).collect()
}

async fn inbox_ids(d: &Dash) -> Vec<String> {
    ids(&d.get("/api/events?view=inbox").await.json()["items"])
}

fn signed(ev: &Event) -> Value {
    serde_json::to_value(ev).unwrap()
}

#[tokio::test]
async fn relay_lists_read_back_as_rows() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let d = Dash::signed_in(&t, &a).await;
    assert_eq!(d.get("/api/relays").await.json(), json!([]));
    assert_eq!(d.get("/api/dmrelays").await.json(), json!([]));

    let mut c = t.authed(&a).await;
    let list = event(
        &a,
        10002,
        "",
        &[&["r", "wss://both.example"], &["r", "wss://out.example", "write"], &["r", "wss://in.example", "read"]],
    );
    c.publish_ok(&list).await;
    c.publish_ok(&dm_relay_list(&a, &["wss://dm.example"])).await;
    assert_eq!(
        d.get("/api/relays").await.json(),
        json!([
            {"url": "wss://both.example", "read": true, "write": true},
            {"url": "wss://out.example", "read": false, "write": true},
            {"url": "wss://in.example", "read": true, "write": false},
        ])
    );
    assert_eq!(d.get("/api/dmrelays").await.json(), json!(["wss://dm.example"]));
}

#[tokio::test]
async fn follows_and_deletions_must_be_signed_by_the_member() {
    let (a, b, f) = (Keys::generate(), Keys::generate(), Keys::generate());
    let w = FakeRelay::start().await;
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&relay_list(&a, &[&w.url], &[])).await;
    let d = Dash::signed_in(&t, &a).await;

    assert_eq!(d.get("/api/follows").await.json(), json!({"tags": [], "content": ""}));
    let mut tampered = signed(&follow_list(&a, &[&f]));
    tampered["content"] = json!("tampered");
    for (what, body, status) in [
        ("someone else's list", signed(&follow_list(&b, &[&f])), 403),
        ("the wrong kind", signed(&event(&a, 1, "hi", &[])), 400),
        ("a tampered list", tampered, 400),
    ] {
        let r = d.post("/api/follows", &body).await;
        assert_eq!(r.status, status, "{what}: {}", r.text);
    }
    let follows = follow_list(&a, &[&f]);
    let r = d.post("/api/follows", &signed(&follows)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json()["published"], 1, "{}", r.text);
    assert!(w.got(&follows.id.to_hex()), "the follow list didn't reach the member's write relay");
    assert_eq!(d.get("/api/follows").await.json()["tags"], json!([["p", pk(&f)]]));

    // A deletion removes only what the member wrote.
    let mine = event(&a, 1, "regret", &[]);
    let theirs = event(&b, 1, "B's note", &[]);
    ca.publish_ok(&mine).await;
    t.authed(&b).await.publish_ok(&theirs).await;
    let (mid, tid) = (mine.id.to_hex(), theirs.id.to_hex());
    let del = event(&a, 5, "", &[&["e", &mid], &["e", &tid]]);
    let r = d.post("/api/delete", &signed(&del)).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json()["deleted"], 1, "{}", r.text);
    assert!(w.got(&del.id.to_hex()), "the deletion didn't reach the member's write relay");
    let got = ca.query(json!({"ids": [mid, tid]})).await;
    assert!(!has_id(&got, &mine.id.to_hex()), "the member's note survived their deletion");
    assert!(has_id(&got, &theirs.id.to_hex()), "a member deleted someone else's note");
    let r = d.post("/api/delete", &signed(&event(&b, 5, "", &[&["e", &tid]]))).await;
    assert_eq!(r.status, 403, "a member sent someone else's deletion");
}

#[tokio::test]
async fn lists_are_the_members_own() {
    let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b, &c])).await;
    let note = event(&b, 1, "worth keeping", &[]);
    let nid = note.id.to_hex();
    let bookmarks = event(&a, 10003, "", &[&["e", &nid]]);
    let set = event(&a, 30003, "", &[&["d", "reading"], &["e", &nid]]);
    let theirs = event(&b, 10003, "", &[&["e", &nid]]);
    let mut ca = t.authed(&a).await;
    for e in [&bookmarks, &set] {
        ca.publish_ok(e).await;
    }
    t.authed(&b).await.publish_ok(&theirs).await;

    let got = Dash::signed_in(&t, &a).await.get("/api/lists").await.json();
    let mut got_ids = ids(&got);
    got_ids.sort();
    let mut want = vec![bookmarks.id.to_hex(), set.id.to_hex()];
    want.sort();
    assert_eq!(got_ids, want, "lists: {got}");
    let none = Dash::signed_in(&t, &c).await.get("/api/lists").await.json();
    assert!(ids(&none).is_empty(), "a member without lists got some: {none}");
}

#[tokio::test]
async fn inbox_and_outbox_pages() {
    let (a, s) = (Keys::generate(), Keys::generate());
    let w = FakeRelay::start().await;
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    let a_hex = pk(&a);
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&relay_list(&a, &[&w.url], &[])).await;
    let notes: Vec<Event> = (0..3).map(|i| event_at(&a, 1, &format!("note {i}"), &[], now() - 100 + i)).collect();
    let mentions: Vec<Event> = (0..3).map(|i| event_at(&s, 1, &format!("hi A {i}"), &[&["p", &a_hex]], now() - 50 + i)).collect();
    for e in notes.iter().chain(&mentions) {
        ca.publish_ok(e).await;
    }
    ca.publish_ok(&event(&a, 5, "", &[&["e", &notes[0].id.to_hex()]])).await;
    let d = Dash::signed_in(&t, &a).await;

    // The outbox pages newest first and leaves out the deletion itself.
    let p1 = d.get("/api/events?view=outbox&limit=2").await.json();
    let next = p1["nextBefore"].as_u64().unwrap();
    assert!(next > 0, "no cursor after a full page: {p1}");
    let p2 = d.get(&format!("/api/events?view=outbox&limit=2&before={next}")).await.json();
    let outbox: Vec<String> = ids(&p1["items"]).into_iter().chain(ids(&p2["items"])).collect();
    let kinds: Vec<u64> =
        [&p1, &p2].iter().flat_map(|p| p["items"].as_array().unwrap().iter().map(|e| e["kind"].as_u64().unwrap())).collect();
    assert!(!kinds.contains(&5), "the outbox listed a deletion: {p1} {p2}");
    assert!(outbox.contains(&notes[2].id.to_hex()) && outbox.contains(&notes[1].id.to_hex()), "{outbox:?}");
    assert!(!outbox.contains(&notes[0].id.to_hex()), "a deleted note is in the outbox");

    // A post sent to a write relay shows where it went.
    let n2 = notes[2].id.to_hex();
    eventually(ROUTE, "the outbox to show the post's delivery", || async {
        let p = d.get("/api/events?view=outbox").await.json();
        let card = p["items"].as_array().unwrap().iter().find(|e| e["id"] == n2.as_str()).cloned();
        card.filter(|c| c["delivered"] == "1/1" && c["delivery"][0]["url"] == w.url.as_str()).map(|_| ())
    })
    .await;

    // The inbox holds the mentions; a dismissed one leaves the page and stays gone.
    let got = inbox_ids(&d).await;
    assert!(mentions.iter().all(|m| got.contains(&m.id.to_hex())), "inbox: {got:?}");
    let gone = mentions[1].id.to_hex();
    let r = d.post("/api/inbox/dismiss", &json!({"id": gone})).await;
    assert_eq!(r.json(), json!({"ok": true}));
    assert!(!inbox_ids(&d).await.contains(&gone), "a dismissed item is still in the inbox");
    assert_eq!(d.post("/api/inbox/dismiss", &json!({"id": "nope"})).await.status, 400);
    t.restart().await;
    let d = Dash::signed_in(&t, &a).await;
    let got = inbox_ids(&d).await;
    assert!(!got.contains(&gone), "a dismissed item came back after a restart");
    assert!(got.contains(&mentions[0].id.to_hex()), "inbox after restart: {got:?}");
    // Dismissing hides it from the page only: clients still get it.
    let mut ca = t.authed(&a).await;
    assert!(has_id(&ca.query(json!({"ids": [gone.clone()]})).await, &gone), "dismissing deleted the event");
}

#[tokio::test]
async fn export_and_import_round_trip() {
    let (a, b, s) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let a_hex = pk(&a);
    let mine: Vec<Event> = (0..2).map(|i| event(&a, 1, &format!("mine {i}"), &[])).collect();
    let mention = event(&s, 1, "hi A", &[&["p", &a_hex]]);
    let unrelated = event(&s, 1, "nothing to do with A", &[]);
    let wrap = gift_wrap(&a);
    let mut ca = t.authed(&a).await;
    for e in mine.iter().chain([&mention, &unrelated, &wrap]) {
        ca.publish_ok(e).await;
    }
    t.authed(&b).await.publish_ok(&event(&b, 1, "B's", &[])).await;
    let d = Dash::signed_in(&t, &a).await;

    let lines = |text: &str| -> Vec<String> {
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["id"].as_str().unwrap().to_string()).collect()
    };
    let own = d.get("/api/export").await;
    assert_eq!(own.status, 200);
    assert!(own.header("content-disposition").contains("attachment"), "{}", own.header("content-disposition"));
    let mut got = lines(&own.text);
    got.sort();
    let mut want: Vec<String> = mine.iter().map(|e| e.id.to_hex()).collect();
    want.sort();
    assert_eq!(got, want, "own export");
    let with_dms = lines(&d.get("/api/export?dms=1").await.text);
    assert!(with_dms.contains(&wrap.id.to_hex()) && with_dms.len() == 3, "{with_dms:?}");
    let full = lines(&d.get("/api/export?scope=full").await.text);
    assert!(full.contains(&mention.id.to_hex()), "the full export lacks a mention of A");
    assert!(!full.contains(&unrelated.id.to_hex()), "the full export leaked an event A can't read");
    assert!(!full.contains(&wrap.id.to_hex()), "the full export included DMs without dms=1");

    // Into a fresh torii: everything verifies, a tampered line doesn't.
    let t2 = Torii::start(ToriiConfig::members(&[&a])).await;
    let d2 = Dash::signed_in(&t2, &a).await;
    let export = d.get("/api/export?dms=1").await.text;
    let mut bad = signed(&event(&a, 1, "original", &[]));
    bad["content"] = json!("tampered");
    let upload = format!("{}{}\n", export, bad);
    let r = d2.post_raw("/api/import/file", upload.clone()).await;
    assert_eq!(r.json(), json!({"imported": 3, "duplicate": 0, "invalid": 1, "failed": 0, "truncated": false}), "{}", r.text);
    let r = d2.post_raw("/api/import/file", export).await;
    assert_eq!(r.json(), json!({"imported": 0, "duplicate": 3, "invalid": 0, "failed": 0, "truncated": false}), "{}", r.text);
    // A line that isn't JSON costs only itself: the events after it load.
    let after = signed(&event(&a, 1, "after the broken line", &[]));
    let broken = format!(
        "{}
{{\"id\": \"cut off
{}
",
        signed(&event(&a, 1, "before", &[])),
        after
    );
    let r = d2.post_raw("/api/import/file", broken).await;
    assert_eq!(r.json(), json!({"imported": 2, "duplicate": 0, "invalid": 1, "failed": 0, "truncated": false}), "{}", r.text);
    let mut c2 = t2.authed(&a).await;
    let got = c2.query(json!({"authors": [a_hex]})).await;
    assert!(mine.iter().all(|e| has_id(&got, &e.id.to_hex())), "imported notes aren't readable");
}

#[tokio::test]
async fn private_lists_keep_what_they_name() {
    let (a, f) = (Keys::generate(), Keys::generate());
    let mut cfg = ToriiConfig::members(&[&a]);
    cfg.retention_tiers = Some(vec![(30, vec![1])]);
    let t = Torii::start(cfg).await;
    let kept = event_at(&f, 1, "privately bookmarked", &[], days_ago(40));
    let pruned = event_at(&f, 1, "not bookmarked", &[], days_ago(40));
    let mut ca = t.authed(&a).await;
    for e in [&kept, &pruned] {
        ca.publish_ok(e).await;
    }
    let d = Dash::signed_in(&t, &a).await;
    assert_eq!(d.get("/api/privatelists").await.status, 405);
    let r = d.post("/api/privatelists", &json!({"tags": [["e", kept.id.to_hex()], ["t", "ignored"]]})).await;
    assert_eq!(r.status, 204, "{}", r.text);
    // Go skips what lies below its last pass's cutoff, which only moves in
    // whole seconds, so a prune in the same second as the startup pass walks
    // nothing. Ask again until one runs.
    let (kid, pid) = (kept.id.to_hex(), pruned.id.to_hex());
    let got = eventually(Duration::from_secs(30), "a prune to remove the unlisted note", || async {
        assert_eq!(d.post("/api/control?action=prune", &json!({})).await.status, 200);
        let got = t.authed(&a).await.query(json!({"ids": [kid.clone(), pid.clone()]})).await;
        (!has_id(&got, &pid)).then_some(got)
    })
    .await;
    assert!(has_id(&got, &kid), "a privately bookmarked note was pruned");
}

/// A follows F, F follows G; S and T are strangers. With the WoT filter on,
/// the Trust tab's allow and block lists override it for what clients get.
#[tokio::test]
async fn trust_overrides_change_what_clients_get() {
    let (a, f, g, s, x) = (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, a_read) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&follow_list(&f, &[&g]));
    disc.seed(&relay_list(&a, &[], &[&a_read.url]));
    let a_hex = pk(&a);
    let from_f = event(&f, 1, "hi A, from F", &[&["p", &a_hex]]);
    let from_s = event(&s, 1, "hi A, from S", &[&["p", &a_hex]]);
    let from_x = event(&x, 1, "hi A, from X", &[&["p", &a_hex]]);
    for e in [&from_f, &from_s, &from_x] {
        a_read.seed(e);
    }
    let mut t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url]).wot_inbox(true)).await;
    let (fid, sid, xid) = (from_f.id.to_hex(), from_s.id.to_hex(), from_x.id.to_hex());
    let inbox = json!({"#p": [a_hex.clone()], "kinds": [1]});
    let mut ca = t.authed(&a).await;
    ca.query_until(inbox.clone(), Duration::from_secs(90), "the follow's mention", |got| has_id(got, &fid)).await;
    // Both strangers' mentions are in and held back: "hidden" can't mean
    // "not ingested yet".
    let d = Dash::signed_in(&t, &a).await;
    let (s_hex, x_hex) = (pk(&s), pk(&x));
    eventually(Duration::from_secs(90), "both strangers held back", || async {
        let tr = d.get("/api/trust").await.json();
        let held =
            tr["senders"].as_array()?.iter().filter(|e| e["pubkey"] == s_hex.as_str() || e["pubkey"] == x_hex.as_str()).count();
        (held == 2).then_some(())
    })
    .await;
    let got = ca.query(inbox.clone()).await;
    assert!(!has_id(&got, &sid) && !has_id(&got, &xid), "a stranger's mention got through the filter");
    for (body, status) in [
        (json!({"pubkey": pk(&s), "mode": "maybe"}), 400),
        (json!({"pubkey": "nope", "mode": "allow"}), 400),
        (json!({"pubkey": pk(&s), "mode": "allow"}), 204),
        (json!({"pubkey": pk(&f), "mode": "block"}), 204),
    ] {
        let r = d.post("/api/trust", &body).await;
        assert_eq!(r.status, status, "{body}: {}", r.text);
    }
    let got = ca.query(inbox.clone()).await;
    assert!(has_id(&got, &sid), "an allowed stranger's mention is still hidden");
    assert!(!has_id(&got, &fid), "a blocked follow's mention still gets through");
    assert!(!has_id(&got, &xid), "allowing one stranger let another through");

    let tr = d.get("/api/trust").await.json();
    let keys = |v: &Value| v.as_array().unwrap().iter().map(|e| e["pubkey"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(keys(&tr["allow"]), vec![pk(&s)], "{tr}");
    assert_eq!(keys(&tr["block"]), vec![pk(&f)], "{tr}");
    let senders = tr["senders"].as_array().unwrap();
    assert_eq!(senders.len(), 1, "held-back senders: {tr}");
    assert_eq!((senders[0]["pubkey"].as_str(), senders[0]["count"].as_u64()), (Some(pk(&x).as_str()), Some(1)));

    // The lists survive a restart, and clearing undoes an override. Overrides
    // don't need the web of trust, so this doesn't wait for it to reload.
    t.restart().await;
    let mut ca = t.authed(&a).await;
    ca.query_until(inbox.clone(), ROUTE, "the overrides after a restart", |got| has_id(got, &sid) && !has_id(got, &fid)).await;
    let d = Dash::signed_in(&t, &a).await;
    assert_eq!(d.post("/api/trust", &json!({"pubkey": pk(&f), "mode": "clear"})).await.status, 204);
    assert!(has_id(&ca.query(inbox).await, &fid), "a cleared block still hides the follow");
}

#[tokio::test]
async fn suggestions_come_from_the_circle() {
    // A follows F1 and F2. Both follow C and D; only F2 follows E.
    let (a, f1, f2) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (c, dd, e) = (Keys::generate(), Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&a, &[&f1, &f2]));
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    for ev in [
        follow_list(&a, &[&f1, &f2]),
        follow_list(&f1, &[&c, &dd, &a]),
        follow_list(&f2, &[&c, &dd, &e, &f1]),
        event(&c, 0, r#"{"name":"carol"}"#, &[]),
    ] {
        ca.publish_ok(&ev).await;
    }
    let d = Dash::signed_in(&t, &a).await;
    // A blocked account is never suggested.
    assert_eq!(d.post("/api/trust", &json!({"pubkey": pk(&dd), "mode": "block"})).await.status, 204);
    // Go caches an answer for 30 s, an empty one too if it came before A's
    // follows were resolved, so this waits past that.
    let got = eventually(Duration::from_secs(90), "suggestions from A's follows", || async {
        let s = d.get("/api/wot/suggest").await.json();
        s.as_array().filter(|a| !a.is_empty()).cloned()
    })
    .await;
    assert_eq!(got, vec![json!({"pubkey": pk(&c), "name": "carol", "vouchers": 2})], "suggestions");
}

#[tokio::test]
async fn the_circle_map_links_you_to_your_follows_and_theirs() {
    // A follows F1 and F2, who follow each other. Both follow C and D; only
    // F2 follows E, so E isn't in A's extended circle. D is blocked.
    let (a, f1, f2) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (c, dd, e) = (Keys::generate(), Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&a, &[&f1, &f2]));
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    for ev in [
        follow_list(&a, &[&f1, &f2]),
        follow_list(&f1, &[&c, &dd, &a, &f2]),
        follow_list(&f2, &[&c, &dd, &e, &f1]),
        event(&c, 0, r#"{"name":"carol"}"#, &[]),
    ] {
        ca.publish_ok(&ev).await;
    }
    let d = Dash::signed_in(&t, &a).await;
    assert_eq!(d.post("/api/trust", &json!({"pubkey": pk(&dd), "mode": "block"})).await.status, 204);
    let g = eventually(Duration::from_secs(90), "A's circle map", || async {
        let g = d.get("/api/wot/graph").await.json();
        (g["nodes"].as_array().map_or(0, Vec::len) == 4).then_some(g)
    })
    .await;
    assert_eq!((g["follows"].as_u64(), g["extended"].as_u64()), (Some(2), Some(1)), "counts: {g}");
    let nodes = g["nodes"].as_array().unwrap();
    let at = |k: &Keys| nodes.iter().position(|n| n["pubkey"] == pk(k)).unwrap_or_else(|| panic!("{} missing: {g}", pk(k)));
    let (ia, i1, i2, ic) = (at(&a), at(&f1), at(&f2), at(&c));
    assert_eq!(ia, 0, "the member comes first");
    let ring = |i: usize| nodes[i]["ring"].as_u64().unwrap();
    assert_eq!((ring(ia), ring(i1), ring(i2), ring(ic)), (0, 1, 1, 2), "rings: {g}");
    assert_eq!(nodes[ic]["name"], "carol");
    assert_eq!(nodes[ic]["score"], 2);
    assert!(nodes[ic]["npub"].as_str().unwrap().starts_with("npub1"), "npub: {g}");
    let mut via: Vec<&str> = nodes[ic]["via"].as_array().unwrap().iter().map(|v| v["pubkey"].as_str().unwrap()).collect();
    via.sort();
    let mut want = vec![pk(&f1), pk(&f2)];
    want.sort();
    assert_eq!(via, want, "who connects A to C");
    // F1 and F2 each count the other.
    assert_eq!((nodes[i1]["score"].as_u64(), nodes[i2]["score"].as_u64()), (Some(1), Some(1)));
    let mut links: Vec<(u64, u64)> =
        g["links"].as_array().unwrap().iter().map(|l| (l[0].as_u64().unwrap(), l[1].as_u64().unwrap())).collect();
    links.sort();
    let mut want = vec![(0, i1 as u64), (0, i2 as u64), (i1 as u64, ic as u64), (i2 as u64, ic as u64)];
    want.sort();
    assert_eq!(links, want, "links: {g}");
}

#[tokio::test]
async fn history_import_pulls_a_members_past() {
    let a = Keys::generate();
    let (w, dm) = (FakeRelay::start().await, FakeRelay::start().await);
    let a_hex = pk(&a);
    let old: Vec<Event> = (0..5).map(|i| event_at(&a, 1, &format!("old {i}"), &[], days_ago(200) + i)).collect();
    for e in &old {
        w.seed(e);
    }
    let wrap = event_at(&Keys::generate(), 1059, "opaque", &[&["p", &a_hex]], days_ago(100));
    dm.seed(&wrap);
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&relay_list(&a, &[&w.url], &[])).await;
    ca.publish_ok(&dm_relay_list(&a, &[&dm.url])).await;
    let d = Dash::signed_in(&t, &a).await;
    let before = d.get("/api/import").await.json();
    assert_eq!((before["running"].as_bool(), before["percent"].as_i64()), (Some(false), Some(-1)), "{before}");

    // Settings that don't parse are refused, not read as "everything".
    for bad in ["{not json", r#"{"since": "yesterday"}"#, r#"{"relays": "wss://x"}"#] {
        let r = d.post_raw("/api/import", bad.to_string()).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.text);
    }
    let idle = d.get("/api/import").await.json();
    assert_eq!(idle["percent"], -1, "a refused import started a job: {idle}");
    let started = d.post("/api/import", &json!({"since": 0})).await;
    assert_eq!(started.status, 200, "{}", started.text);
    let done = eventually(ROUTE, "the import to finish", || async {
        let p = d.get("/api/import").await.json();
        (p["finished"] == true).then_some(p)
    })
    .await;
    assert_eq!(done["relays"], 2, "{done}");
    assert_eq!(done["done"], 2, "{done}");
    assert!(done["pulled"].as_u64() >= Some(6), "{done}");
    let got = ca.query(json!({"authors": [a_hex.clone()], "kinds": [1]})).await;
    assert!(old.iter().all(|e| has_id(&got, &e.id.to_hex())), "imported notes aren't readable");
    let dms = ca.query(json!({"kinds": [1059], "#p": [a_hex]})).await;
    assert!(has_id(&dms, &wrap.id.to_hex()), "the imported gift wrap isn't readable");
}

#[tokio::test]
async fn zaps_show_what_they_brought_and_add_up_per_unit() {
    let (a, s, wallet) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let a_hex = pk(&a);
    let mut ca = t.authed(&a).await;
    let note = event_at(&a, 1, "zap me", &[], now() - 300);
    ca.publish_ok(&note).await;
    let on = note.id.to_hex();
    // A Lightning zap receipt for 21 sats, a 100-sat nutzap and a Scruple
    // zap of 0.0015 XSL, all on the note, and an old Scruple zap.
    let receipt = event_at(&wallet, 9735, "", &[&["p", &a_hex], &["e", &on], &["bolt11", "lnbc210n1pjqxyz"]], now() - 200);
    let proof = |n: u64| format!(r#"{{"amount":{n},"id":"00","secret":"s","C":"02"}}"#);
    let (p64, p36) = (proof(64), proof(36));
    let nutzap =
        event_at(&s, 9321, "", &[&["p", &a_hex], &["e", &on], &["proof", &p64], &["proof", &p36], &["unit", "sat"]], now() - 150);
    let scruple = event_at(&s, 9322, "thanks", &[&["p", &a_hex], &["e", &on], &["amount", "150000"]], now() - 100);
    let old = event_at(&s, 9322, "", &[&["p", &a_hex], &["amount", "5"]], now() - 8 * 86_400);
    for e in [&receipt, &nutzap, &scruple, &old] {
        ca.publish_ok(e).await;
    }
    let d = Dash::signed_in(&t, &a).await;

    // Each zap in the inbox carries its amount, in its own unit.
    let inbox = d.get("/api/events?view=inbox").await.json();
    let amount = |id: &str| {
        inbox["items"].as_array().unwrap().iter().find(|e| e["id"] == id).map(|e| e["amount"].clone()).unwrap_or(Value::Null)
    };
    assert_eq!(amount(&receipt.id.to_hex()), json!({"unit": "sat", "value": 21}), "{inbox}");
    assert_eq!(amount(&nutzap.id.to_hex()), json!({"unit": "sat", "value": 100}), "{inbox}");
    assert_eq!(amount(&scruple.id.to_hex()), json!({"unit": "xsl", "value": 150000}), "{inbox}");

    // The type filter lists only the kinds asked for, and ignores any that
    // aren't notifications.
    let only = d.get("/api/events?view=inbox&kinds=9322").await.json();
    let got = ids(&only["items"]);
    assert!(got.contains(&scruple.id.to_hex()) && got.contains(&old.id.to_hex()) && got.len() == 2, "{only}");
    let junk = d.get("/api/events?view=inbox&kinds=0,x").await.json();
    assert_eq!(ids(&junk["items"]).len(), 4, "a filter of no notification kinds lists them all: {junk}");

    // The note in the archive adds them up, sats and XSL apart.
    let outbox = d.get("/api/events?view=outbox").await.json();
    let card = outbox["items"].as_array().unwrap().iter().find(|e| e["id"] == on.as_str()).cloned().unwrap();
    assert_eq!(card["zapped"], json!([{"unit": "sat", "value": 121}, {"unit": "xsl", "value": 150000}]), "{card}");

    // The week's total leaves out the old zap.
    let week = d.get("/api/zaps").await.json();
    assert_eq!(week["count"], 3, "{week}");
    assert_eq!(week["totals"], json!([{"unit": "sat", "value": 121}, {"unit": "xsl", "value": 150000}]), "{week}");
    let month = d.get("/api/zaps?days=30").await.json();
    assert_eq!(month["count"], 4, "{month}");
}
