//! Per-member isolation. Members share one store, but each reads only what is
//! theirs: their own events, events by accounts they follow, and inbox events
//! that tag them. This holds on every read path: REQ, live subscriptions, COUNT
//! and negentropy.

use serde_json::json;
use torii_blackbox::*;

/// Two members, A and B, with B following C (an outside account). The follow
/// list is on the discovery relay before torii starts, so the first resolve
/// sees it.
struct World {
    t: Torii,
    a: Keys,
    b: Keys,
    c: Keys,
    _disc: FakeRelay,
}

async fn world() -> World {
    let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&b, &[&c]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    World { t, a, b, c, _disc: disc }
}

/// Wait until B's follow of C has been resolved, by checking B can read a note
/// of C's. Everything about follows depends on this.
async fn wait_follows(w: &World) {
    let mut a = w.t.authed(&w.a).await;
    let probe = event(&w.c, 1, "probe from c", &[]);
    a.publish_ok(&probe).await;
    let mut b = w.t.authed(&w.b).await;
    let pid = probe.id.to_hex();
    b.query_until(json!({"authors": [pk(&w.c)], "kinds": [1]}), ROUTE, "B's follow of C to resolve", |got| has_id(got, &pid))
        .await;
}

#[tokio::test]
async fn members_do_not_see_each_others_posts() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let note = event(&w.a, 1, "a's private-ish note", &[]);
    a.publish_ok(&note).await;

    let mut b = w.t.authed(&w.b).await;
    // B's own note answers the same queries, so an empty answer can't mean
    // the query itself is broken.
    let own = event(&w.b, 1, "b's own note", &[]);
    b.publish_ok(&own).await;
    let by_author = b.query(json!({"authors": [pk(&w.a), pk(&w.b)]})).await;
    assert!(has_id(&by_author, &own.id.to_hex()), "B's by-author query found nothing at all");
    assert!(!has_id(&by_author, &note.id.to_hex()), "B read A's events by author: {by_author:?}");
    let unscoped = b.query(json!({"kinds": [1]})).await;
    assert!(has_id(&unscoped, &own.id.to_hex()), "B's unscoped query found nothing at all");
    assert!(!has_id(&unscoped, &note.id.to_hex()), "an unscoped REQ leaked A's note to B");
}

#[tokio::test]
async fn by_id_lookups_pass_through() {
    // Fetching by id is how a client loads a thread parent or quoted note it saw
    // referenced; the caller already holds the id and the content is public.
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let note = event(&w.a, 1, "quotable", &[]);
    a.publish_ok(&note).await;
    let mut b = w.t.authed(&w.b).await;
    let got = b.query(json!({"ids": [note.id.to_hex()]})).await;
    assert!(has_id(&got, &note.id.to_hex()), "by-id lookup was scoped away");
}

#[tokio::test]
async fn follows_are_readable_but_not_by_others() {
    let w = world().await;
    wait_follows(&w).await;
    // A uploaded C's note, but A doesn't follow C: it isn't in A's feed.
    let mut a = w.t.authed(&w.a).await;
    let got = a.query(json!({"authors": [pk(&w.c)]})).await;
    assert!(got.is_empty(), "A sees C's notes without following C");
}

#[tokio::test]
async fn mentions_reach_the_tagged_member_only() {
    let w = world().await;
    let stranger = Keys::generate();
    let mut a = w.t.authed(&w.a).await;
    let b_hex = pk(&w.b);
    let mention = event(&stranger, 1, "hey B", &[&["p", &b_hex]]);
    a.publish_ok(&mention).await;

    let mut b = w.t.authed(&w.b).await;
    let inbox = b.query(json!({"#p": [b_hex], "kinds": [1]})).await;
    assert!(has_id(&inbox, &mention.id.to_hex()), "B can't see a note that mentions B");
    // A filter naming no tag finds it too: B's view isn't only B's follows.
    let all = b.query(json!({"kinds": [1]})).await;
    assert!(has_id(&all, &mention.id.to_hex()), "B's kinds-only view misses a mention of B");
    assert_eq!(b.count(json!({"kinds": [1]})).await.unwrap(), CountResult::Count(1));
    let all = b.query(json!({"limit": 10})).await;
    assert!(has_id(&all, &mention.id.to_hex()), "B's unfiltered view misses a mention of B");
    // And so does one naming its author, whom B doesn't follow, beside
    // one B does (B), which torii reads separately.
    let by = b.query(json!({"authors": [pk(&stranger), pk(&w.b)], "kinds": [1]})).await;
    assert!(has_id(&by, &mention.id.to_hex()), "B can't find a mention of B by its author");

    let a_view = a.query(json!({"kinds": [1]})).await;
    assert!(!has_id(&a_view, &mention.id.to_hex()), "A sees a mention addressed to B");
}

#[tokio::test]
async fn contact_lists_that_tag_a_member_stay_private() {
    // A kind:3 p-tags everyone its author follows. That must not make A's follow
    // list readable by B just because B is on it.
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let a_follows = follow_list(&w.a, &[&w.b]);
    a.publish_ok(&a_follows).await;
    // A mention of B answers the same query, so it is known to work.
    let b_hex = pk(&w.b);
    let mention = event(&w.a, 1, "hi B", &[&["p", &b_hex]]);
    a.publish_ok(&mention).await;
    let mut b = w.t.authed(&w.b).await;
    let got = b.query(json!({"#p": [b_hex]})).await;
    assert!(has_id(&got, &mention.id.to_hex()), "B's #p query didn't find a mention of B");
    assert!(!has_id(&got, &a_follows.id.to_hex()), "B read A's contact list via its p-tag");
}

#[tokio::test]
async fn live_subscriptions_are_scoped() {
    let w = world().await;
    let mut b = w.t.authed(&w.b).await;
    let (sub, _) = b.subscribe(json!({"kinds": [1]})).await.unwrap();

    let mut a = w.t.authed(&w.a).await;
    let private = event(&w.a, 1, "not for B", &[]);
    a.publish_ok(&private).await;
    let b_hex = pk(&w.b);
    let mention = event(&w.a, 1, "for B", &[&["p", &b_hex]]);
    a.publish_ok(&mention).await;

    // The mention arrives live, so the subscription works ...
    assert!(b.live_has(&sub, &mention.id.to_hex(), QUICK).await, "B's mention never arrived live");
    // ... and A's unrelated note never did. Both were published before the
    // mention, so if it were coming it would already be in the backlog.
    assert!(!b.live_has(&sub, &private.id.to_hex(), SETTLE).await, "A's note leaked to B's live subscription");
}

#[tokio::test]
async fn count_is_limited_to_own_data() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    for i in 0..3 {
        a.publish_ok(&event(&w.a, 1, &format!("a {i}"), &[])).await;
    }
    assert_eq!(a.count(json!({"authors": [pk(&w.a)]})).await.unwrap(), CountResult::Count(3));

    let mut b = w.t.authed(&w.b).await;
    // Another member's archive size is private.
    assert_eq!(b.count(json!({"authors": [pk(&w.a)]})).await.unwrap(), CountResult::Count(0));
    // So is another member's inbox size.
    assert_eq!(b.count(json!({"#p": [pk(&w.a)]})).await.unwrap(), CountResult::Count(0));
    // And an unscoped count would span the whole store.
    assert_eq!(b.count(json!({"kinds": [1]})).await.unwrap(), CountResult::Count(0));
    // A member's own inbox count is allowed.
    let b_hex = pk(&w.b);
    a.publish_ok(&event(&w.a, 1, "ping b", &[&["p", &b_hex]])).await;
    assert_eq!(b.count(json!({"#p": [b_hex], "kinds": [1]})).await.unwrap(), CountResult::Count(1));
}

#[tokio::test]
async fn negentropy_is_scoped() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let note = event(&w.a, 1, "sync me", &[]);
    a.publish_ok(&note).await;

    // A reconciles an empty set and is told about the note.
    let (_, need) = a.negentropy(json!({"authors": [pk(&w.a)]}), &[]).await.unwrap().expect("A's negentropy");
    assert!(need.contains(&note.id.to_hex()), "A's own note missing from A's negentropy: {need:?}");

    // B reconciling for A and B learns of B's own note only.
    let mut b = w.t.authed(&w.b).await;
    let own = event(&w.b, 1, "b's note", &[]);
    b.publish_ok(&own).await;
    let (_, need) = b.negentropy(json!({"authors": [pk(&w.a), pk(&w.b)]}), &[]).await.unwrap().expect("B's negentropy");
    assert!(need.contains(&own.id.to_hex()), "B's own note missing from B's negentropy: {need:?}");
    assert!(!need.contains(&note.id.to_hex()), "B's negentropy revealed A's note: {need:?}");
}

/// A NIP-04 DM (kind 4) is readable by its author and its recipient only:
/// not by the author's followers, not by id, and the recipient gets it even
/// without following the author.
#[tokio::test]
async fn nip04_dms_are_for_their_sender_and_recipient_alone() {
    let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b, &c])).await;
    let dm = event(&a, 4, "ciphertext?iv=x", &[&["p", &pk(&b)]]);
    let id = dm.id.to_hex();
    {
        let mut ca = t.authed(&c).await;
        ca.publish_ok(&follow_list(&c, &[&a])).await;
    }
    t.authed(&a).await.publish_ok(&dm).await;

    let mut sender = t.authed(&a).await;
    assert!(has_id(&sender.query(json!({"kinds": [4]})).await, &id), "the sender can't read their DM");
    let mut recipient = t.authed(&b).await;
    assert!(has_id(&recipient.query(json!({"kinds": [4], "#p": [pk(&b)]})).await, &id), "the recipient can't read it");
    let mut follower = t.authed(&c).await;
    assert!(!has_id(&follower.query(json!({"authors": [pk(&a)]})).await, &id), "a follower of the sender sees the DM");
    assert!(!has_id(&follower.query(json!({"ids": [id]})).await, &id), "the DM passed through by id");
    assert_eq!(follower.count(json!({"kinds": [4]})).await.unwrap(), CountResult::Count(0));
}
