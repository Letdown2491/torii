//! Threads and comments a member is part of. Replies in a conversation a
//! member is in, and comments on a member's articles, often neither come
//! from a follow nor tag the member, so ingest never sees them. torii
//! fetches them and lets that member, and only that member, read them. Old
//! comments on a member's article are kept as long as the article.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

/// Members A and B. A writes to `aw` and reads from `ar`; both follow F so
/// the feed has authors.
struct World {
    a: Keys,
    b: Keys,
    disc: FakeRelay,
    aw: FakeRelay,
    ar: FakeRelay,
}

async fn world() -> World {
    let (a, b, f) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, aw, ar) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&follow_list(&b, &[&f]));
    disc.seed(&relay_list(&a, &[&aw.url], &[&ar.url]));
    World { a, b, disc, aw, ar }
}

fn reply(by: &Keys, root: &Event, parent: Option<&Event>, text: &str) -> Event {
    let root_id = root.id.to_hex();
    let mut tags: Vec<Vec<String>> = vec![vec!["e".into(), root_id, String::new(), "root".into()]];
    if let Some(p) = parent {
        tags.push(vec!["e".into(), p.id.to_hex(), String::new(), "reply".into()]);
    }
    let refs: Vec<Vec<&str>> = tags.iter().map(|t| t.iter().map(String::as_str).collect()).collect();
    let refs: Vec<&[&str]> = refs.iter().map(Vec::as_slice).collect();
    event(by, 1, text, &refs)
}

#[tokio::test]
async fn replies_in_a_members_thread_become_readable_to_them_alone() {
    let w = world().await;
    // A's note, and a two-deep conversation under it by strangers who never
    // tag A, on A's read relay.
    let (t, u) = (Keys::generate(), Keys::generate());
    let note = event(&w.a, 1, "what do you think?", &[]);
    let first = reply(&t, &note, None, "I think so");
    let deeper = reply(&u, &note, Some(&first), "I don't");
    w.aw.seed(&note);
    w.ar.seed(&first);
    w.ar.seed(&deeper);

    let cfg = ToriiConfig::members(&[&w.a, &w.b]).discovery(&[&w.disc.url]).thread_completion(true);
    let mut torii = Torii::start(cfg).await;
    let (fid, did) = (first.id.to_hex(), deeper.id.to_hex());
    let thread = json!({"kinds": [1], "#e": [note.id.to_hex()]});
    let mut ca = torii.authed(&w.a).await;
    ca.query_until(thread.clone(), ROUTE, "the whole conversation under A's note", |got| has_id(got, &fid) && has_id(got, &did))
        .await;
    let theirs = torii.authed(&w.b).await.query(thread.clone()).await;
    assert!(!has_id(&theirs, &fid) && !has_id(&theirs, &did), "B can read A's conversation");
    // A filter naming no thread finds the replies too, for A alone.
    let feed = json!({"kinds": [1]});
    let got = ca.query(feed.clone()).await;
    assert!(has_id(&got, &fid) && has_id(&got, &did), "A's kinds-only view misses the conversation");
    let theirs = torii.authed(&w.b).await.query(feed).await;
    assert!(!has_id(&theirs, &fid) && !has_id(&theirs, &did), "B's kinds-only view shows A's conversation");
    // As does a filter naming the strangers who wrote the replies, beside
    // A, whom torii reads separately.
    let by = json!({"authors": [t.public_key().to_hex(), u.public_key().to_hex(), w.a.public_key().to_hex()], "kinds": [1]});
    let got = ca.query(by.clone()).await;
    assert!(has_id(&got, &fid) && has_id(&got, &did), "A can't find the replies by their authors");
    let theirs = torii.authed(&w.b).await.query(by).await;
    assert!(!has_id(&theirs, &fid) && !has_id(&theirs, &did), "B finds A's conversation by its authors");

    // It stays readable after a restart.
    torii.restart().await;
    let got = torii.authed(&w.a).await.query(thread).await;
    assert!(has_id(&got, &fid) && has_id(&got, &did), "A lost the conversation on restart");
}

#[tokio::test]
async fn a_mention_brings_its_replies_but_not_the_thread_it_claims() {
    let w = world().await;
    // A stranger mentions A in a note that claims to belong to someone
    // else's thread. Replies to the mention come along; the claimed thread
    // doesn't, or anyone could pull any thread into A's view.
    let (t, u, v) = (Keys::generate(), Keys::generate(), Keys::generate());
    let elsewhere = event(&v, 1, "an unrelated thread", &[]);
    let unrelated = reply(&v, &elsewhere, None, "nothing to do with A");
    let mention = event(&t, 1, "hey A", &[&["e", &elsewhere.id.to_hex(), "", "root"], &["p", &pk(&w.a)]]);
    let answer = reply(&u, &mention, None, "answering the mention");
    for e in [&elsewhere, &unrelated, &mention, &answer] {
        w.ar.seed(e);
    }
    let cfg = ToriiConfig::members(&[&w.a, &w.b]).discovery(&[&w.disc.url]).thread_completion(true);
    let torii = Torii::start(cfg).await;
    let mut ca = torii.authed(&w.a).await;
    let aid = answer.id.to_hex();
    ca.query_until(json!({"kinds": [1], "#e": [mention.id.to_hex()]}), ROUTE, "the reply to the mention", |got| {
        has_id(got, &aid)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let got = ca.query(json!({"kinds": [1], "#e": [elsewhere.id.to_hex()]})).await;
    assert!(!has_id(&got, &unrelated.id.to_hex()), "a mention pulled an unrelated thread into A's view");
}

#[tokio::test]
async fn comments_on_a_members_article_are_fetched_and_kept() {
    let w = world().await;
    // A's article, and comments on it by strangers who don't tag A: one
    // recent, one older than notes and comments are kept.
    let article = event(&w.a, 30023, "an essay", &[&["d", "essay"]]);
    w.aw.seed(&article);
    let coord = format!("30023:{}:essay", pk(&w.a));
    let (t, u) = (Keys::generate(), Keys::generate());
    let recent = event(&t, 1111, "nice essay", &[&["A", &coord], &["K", "30023"], &["a", &coord], &["k", "30023"]]);
    let old =
        event_at(&u, 1111, "an old comment", &[&["A", &coord], &["K", "30023"], &["a", &coord], &["k", "30023"]], days_ago(40));
    w.ar.seed(&recent);
    w.ar.seed(&old);
    let mut cfg = ToriiConfig::members(&[&w.a, &w.b]).discovery(&[&w.disc.url]).comment_backfill(true);
    cfg.retention_tiers = Some(vec![(30, vec![1, 1111])]);
    let torii = Torii::start(cfg).await;
    let mut ca = torii.authed(&w.a).await;

    // Go sweeps 90 s after startup.
    let (rid, oid) = (recent.id.to_hex(), old.id.to_hex());
    let comments = json!({"kinds": [1111], "#A": [coord]});
    ca.query_until(comments.clone(), Duration::from_secs(150), "comments on A's article", |got| {
        has_id(got, &rid) && has_id(got, &oid)
    })
    .await;
    let theirs = torii.authed(&w.b).await.query(comments.clone()).await;
    assert!(theirs.is_empty(), "B can read the comments on A's article");

    // A prune removes an old stranger note no one kept, and keeps the old
    // comment.
    let control = event_at(&t, 1, "old and unkept", &[], days_ago(40));
    ca.publish_ok(&control).await;
    let d = Dash::signed_in(&torii, &w.a).await;
    let cid = control.id.to_hex();
    eventually(Duration::from_secs(30), "a prune to remove the unkept note", || async {
        assert_eq!(d.post("/api/control?action=prune", &json!({})).await.status, 200);
        let got = torii.authed(&w.a).await.query(json!({"ids": [cid.clone()]})).await;
        (!has_id(&got, &cid)).then_some(())
    })
    .await;
    let got = ca.query(json!({"ids": [oid.clone()]})).await;
    assert!(has_id(&got, &oid), "an old comment on A's article was pruned");
}

/// A relay that sends its matches but never EOSE makes every fetch wait out
/// its timeout. What it sent is still granted: before, the job's own timeout
/// fired first and the member got nothing, for good.
#[tokio::test]
async fn a_relay_that_never_finishes_still_yields_the_thread() {
    let w = world().await;
    let t = Keys::generate();
    let note = event(&w.a, 1, "slow relays?", &[]);
    let answer = reply(&t, &note, None, "very");
    w.aw.seed(&note);
    w.ar.seed(&answer);
    w.ar.withhold_eose(true);

    let cfg = ToriiConfig::members(&[&w.a, &w.b]).discovery(&[&w.disc.url]).thread_completion(true);
    let torii = Torii::start(cfg).await;
    let id = answer.id.to_hex();
    let mut ca = torii.authed(&w.a).await;
    ca.query_until(
        json!({"kinds": [1], "#e": [note.id.to_hex()]}),
        Duration::from_secs(150),
        "the reply from a relay that never sends EOSE",
        |got| has_id(got, &id),
    )
    .await;
}

/// A block holds inside a member's threads too: a blocked author's reply in
/// a conversation the member is in stays hidden, while the rest shows.
#[tokio::test]
async fn a_blocked_authors_reply_stays_hidden_in_a_thread() {
    let w = world().await;
    let (pest, guest) = (Keys::generate(), Keys::generate());
    let note = event(&w.a, 1, "thoughts?", &[]);
    let rude = reply(&pest, &note, None, "rude");
    let kind = reply(&guest, &note, None, "kind");
    w.aw.seed(&note);
    w.ar.seed(&rude);
    w.ar.seed(&kind);

    let cfg = ToriiConfig::members(&[&w.a, &w.b]).discovery(&[&w.disc.url]).thread_completion(true).wot_inbox(true);
    let torii = Torii::start(cfg).await;
    let d = Dash::signed_in(&torii, &w.a).await;
    assert_eq!(d.post("/api/trust", &json!({"pubkey": pk(&pest), "mode": "block"})).await.status, 204);

    let thread = json!({"kinds": [1], "#e": [note.id.to_hex()]});
    let mut ca = torii.authed(&w.a).await;
    let got = ca.query_until(thread, ROUTE, "the guest's reply", |got| has_id(got, &kind.id.to_hex())).await;
    assert!(!has_id(&got, &rude.id.to_hex()), "a blocked author's reply showed in the thread");
}
