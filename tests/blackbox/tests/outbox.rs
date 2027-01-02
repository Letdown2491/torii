//! Notes out: torii re-publishes a member's signed events to the member's NIP-65
//! write relays, and routes events that tag people to those people's read
//! relays. It never signs anything itself.

use std::time::Duration;

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

/// A member A whose kind:10002 lists `a_write` as write relay, and an outside
/// account X whose kind:10002 lists `x_read` as read relay. Both lists sit on
/// the discovery relay before torii starts.
struct World {
    t: Torii,
    a: Keys,
    x: Keys,
    a_write: FakeRelay,
    x_read: FakeRelay,
    _disc: FakeRelay,
}

async fn world() -> World {
    let (a, x) = (Keys::generate(), Keys::generate());
    let (disc, a_write, x_read) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&relay_list(&a, &[&a_write.url], &[]));
    disc.seed(&relay_list(&x, &[], &[&x_read.url]));
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    World { t, a, x, a_write, x_read, _disc: disc }
}

async fn arrives(relay: &FakeRelay, id: &str, what: &str) {
    eventually(ROUTE, what, || async { relay.got(id).then_some(()) }).await;
}

#[tokio::test]
async fn notes_go_to_the_authors_write_relays() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let note = event(&w.a, 1, "out into the world", &[]);
    a.publish_ok(&note).await;
    arrives(&w.a_write, &note.id.to_hex(), "A's note on A's write relay").await;
    // Exactly as signed: torii is a keyless hop, not a re-signer.
    let sent = w.a_write.received().into_iter().find(|e| id_of(e) == note.id.to_hex()).unwrap();
    assert_eq!(sent, serde_json::to_value(&note).unwrap(), "torii altered the event in transit");
}

#[tokio::test]
async fn replies_also_reach_the_tagged_persons_read_relays() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let x_hex = pk(&w.x);
    let reply = event(&w.a, 1, "@x hello", &[&["p", &x_hex]]);
    a.publish_ok(&reply).await;
    let id = reply.id.to_hex();
    arrives(&w.a_write, &id, "the reply on A's write relay").await;
    arrives(&w.x_read, &id, "the reply on X's read relay").await;
}

#[tokio::test]
async fn follow_lists_are_not_sent_to_the_people_they_list() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let follows = follow_list(&w.a, &[&w.x]);
    a.publish_ok(&follows).await;
    let id = follows.id.to_hex();
    arrives(&w.a_write, &id, "A's follow list on A's write relay").await;
    // Following someone isn't a notification; their inbox must not get it.
    never(SETTLE, "A's follow list on X's read relay", || async { w.x_read.got(&id) }).await;
}

#[tokio::test]
async fn ephemeral_events_are_not_blasted() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let eph = event(&w.a, 20001, "fleeting", &[]);
    let _ = a.publish(&eph).await.unwrap();
    let note = event(&w.a, 1, "control", &[]);
    a.publish_ok(&note).await;
    arrives(&w.a_write, &note.id.to_hex(), "the control note").await;
    never(SETTLE, "an ephemeral event on the write relay", || async { w.a_write.got(&eph.id.to_hex()) }).await;
}

#[tokio::test]
async fn other_peoples_events_are_not_blasted() {
    // A member may upload someone else's signed event (e.g. to keep a copy), but
    // torii only fans out events its members authored.
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let theirs = event(&w.x, 1, "x wrote this", &[]);
    a.publish_ok(&theirs).await;
    let mine = event(&w.a, 1, "control", &[]);
    a.publish_ok(&mine).await;
    arrives(&w.a_write, &mine.id.to_hex(), "the control note").await;
    never(SETTLE, "X's note blasted anywhere", || async {
        w.a_write.got(&theirs.id.to_hex()) || w.x_read.got(&theirs.id.to_hex())
    })
    .await;
}

#[tokio::test]
async fn gift_wraps_go_to_the_recipients_dm_relays_and_nowhere_else() {
    let w = world().await;
    let x_dm = FakeRelay::start().await;
    let mut a = w.t.authed(&w.a).await;
    // torii only routes to a kind:10050 it can find. Hand it X's list directly
    // (a member may upload any signed event), so the test needs no indexer.
    a.publish_ok(&dm_relay_list(&w.x, &[&x_dm.url])).await;

    let wrap = gift_wrap(&w.x);
    a.publish_ok(&wrap).await;
    let id = wrap.id.to_hex();
    arrives(&x_dm, &id, "the gift wrap on X's DM relay").await;
    // A DM is not a public note: not on A's outbox, not on X's public inbox
    // (checked after a settle, since a wrongful blast would come later).
    // Mail for a non-member is routed, not kept: no member can ever read it.
    // Asking as a member proves nothing (a wrap is only served to its
    // recipient), so make X a member and ask as X.
    tokio::time::sleep(SETTLE).await;
    assert!(!w.a_write.got(&id), "a gift wrap was blasted to the sender's write relay");
    assert!(!w.x_read.got(&id), "a gift wrap was sent to the recipient's NIP-65 read relay");
    let r = torii_blackbox::http::nip86(&w.t, Some(&w.a), "allowpubkey", json!([pk(&w.x)])).await;
    assert!(!torii_blackbox::http::is_error(&r), "{r}");
    let mut x = w.t.authed(&w.x).await;
    let got = x.query(json!({"ids": [id]})).await;
    assert!(got.is_empty(), "a gift wrap for a non-member was stored");
}

/// DM-relay lists are looked up on the configured discovery relays, not on a
/// fixed set of public ones.
#[tokio::test]
async fn dm_relay_lists_come_from_the_configured_discovery_relays() {
    let w = world().await;
    let x_dm = FakeRelay::start().await;
    w._disc.seed(&dm_relay_list(&w.x, &[&x_dm.url]));
    let mut a = w.t.authed(&w.a).await;
    let wrap = gift_wrap(&w.x);
    a.publish_ok(&wrap).await;
    arrives(&x_dm, &wrap.id.to_hex(), "the gift wrap, routed by a list from the discovery relay").await;
}

#[tokio::test]
async fn gift_wraps_for_members_are_kept_for_them() {
    let a = Keys::generate();
    let b = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let mut ca = t.authed(&a).await;
    let wrap = gift_wrap(&b);
    ca.publish_ok(&wrap).await;
    let mut cb = t.authed(&b).await;
    let got = cb.query(json!({"kinds": [1059], "#p": [pk(&b)]})).await;
    assert!(has_id(&got, &wrap.id.to_hex()), "B can't read a gift wrap addressed to B");
    // The wrap's author is a throwaway key and it doesn't tag A: A's scoped view
    // must not include it.
    let got = ca.query(json!({"kinds": [1059]})).await;
    assert!(!has_id(&got, &wrap.id.to_hex()), "A sees B's DMs");
}

/// Drafts, app data and the private-relay list are served to their author
/// alone, and a NIP-70 protected event is the author's to publish elsewhere:
/// none of them leave torii.
#[tokio::test]
async fn private_kinds_and_protected_events_stay_home() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let kept = [
        event(&w.a, 31234, "draft", &[&["d", "d1"], &["k", "1"]]),
        event(&w.a, 30078, "app data", &[&["d", "app"]]),
        event(&w.a, 78, "app data", &[]),
        event(&w.a, 10013, "private relays", &[]),
        event(&w.a, 1, "protected", &[&["-"]]),
    ];
    for ev in &kept {
        a.publish_ok(ev).await;
    }
    let note = event(&w.a, 1, "control", &[]);
    a.publish_ok(&note).await;
    arrives(&w.a_write, &note.id.to_hex(), "the control note").await;
    never(SETTLE, "a private or protected event on the write relay", || async {
        kept.iter().any(|ev| w.a_write.got(&ev.id.to_hex()))
    })
    .await;
}

/// torii's private addresses are never announced: a relay list naming one is
/// stored, not forwarded.
#[tokio::test]
async fn relay_lists_naming_torii_privately_are_not_forwarded() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let note = event(&w.a, 1, "control", &[]);
    a.publish_ok(&note).await;
    arrives(&w.a_write, &note.id.to_hex(), "the control note").await;
    let list = relay_list(&w.a, &[&w.a_write.url, &w.t.ws_url()], &[]);
    a.publish_ok(&list).await;
    let dm = event(&w.a, 10050, "", &[&["relay", &w.t.ws_url()]]);
    a.publish_ok(&dm).await;
    // A request to vanish sent to torii alone names it too.
    let vanish = event(&w.a, 62, "", &[&["relay", &w.t.ws_url()]]);
    a.publish_ok(&vanish).await;
    never(SETTLE, "an event naming torii's address forwarded", || async {
        [&list, &dm, &vanish].iter().any(|e| w.a_write.got(&e.id.to_hex()))
    })
    .await;
}

/// One member re-sending another's stored post doesn't blast it again (it
/// would spend the author's budget and could push stale versions).
#[tokio::test]
async fn a_members_resend_of_someone_elses_post_isnt_blasted() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let (disc, a_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&relay_list(&a, &[&a_write.url], &[]));
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;
    let note = event(&a, 1, "mine", &[]);
    ca.publish_ok(&note).await;
    let id = note.id.to_hex();
    arrives(&a_write, &id, "A's note on A's write relay").await;
    let mut cb = t.authed(&b).await;
    for _ in 0..3 {
        cb.publish_ok(&note).await;
    }
    tokio::time::sleep(SETTLE).await;
    let copies = a_write.received().iter().filter(|e| id_of(e) == id).count();
    assert_eq!(copies, 1, "B's re-sends of A's note were blasted");
}

/// NIP-59 wraps have one recipient; one naming several isn't routed.
#[tokio::test]
async fn a_gift_wrap_naming_several_recipients_isnt_routed() {
    let w = world().await;
    let (y, x_dm, y_dm) = (Keys::generate(), FakeRelay::start().await, FakeRelay::start().await);
    let mut a = w.t.authed(&w.a).await;
    a.publish_ok(&dm_relay_list(&w.x, &[&x_dm.url])).await;
    a.publish_ok(&dm_relay_list(&y, &[&y_dm.url])).await;
    let wrap = event(&Keys::generate(), 1059, "opaque", &[&["p", &pk(&w.x)], &["p", &pk(&y)]]);
    a.publish_ok(&wrap).await;
    tokio::time::sleep(SETTLE).await;
    let id = wrap.id.to_hex();
    assert!(!x_dm.got(&id) && !y_dm.got(&id), "a wrap with two recipients was routed");
}

/// Past the blast rate, posts wait their turn instead of being dropped.
#[tokio::test]
async fn posts_over_the_blast_rate_are_sent_late_not_dropped() {
    let w = world().await;
    let mut a = w.t.authed(&w.a).await;
    let notes: Vec<_> = (0..65).map(|i| event(&w.a, 1, &format!("burst {i}"), &[])).collect();
    for n in &notes {
        a.publish_ok(n).await;
    }
    // The budget is 60 a minute, so the last five go out a minute later.
    let wait = std::time::Duration::from_secs(100);
    for n in &notes {
        let id = n.id.to_hex();
        eventually(wait, "every note of the burst", || async { w.a_write.got(&id).then_some(()) }).await;
    }
}

/// Member A, whose only write relay is `w`, with torii started as `cfg`
/// makes it.
async fn one_relay(cfg: impl FnOnce(ToriiConfig) -> ToriiConfig, also: &[&Keys]) -> (Torii, Keys, FakeRelay, FakeRelay) {
    let a = Keys::generate();
    let (disc, w) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&relay_list(&a, &[&w.url], &[]));
    let mut members = vec![&a];
    members.extend_from_slice(also);
    let t = Torii::start(cfg(ToriiConfig::members(&members).discovery(&[&disc.url]))).await;
    (t, a, w, disc)
}

/// The Archive's card for one of the member's events, once `pred` holds.
async fn card(d: &Dash, id: &str, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
    eventually(ROUTE, what, || async {
        let p = d.get("/api/events?view=outbox").await.json();
        p["items"].as_array()?.iter().find(|e| e["id"] == id).filter(|c| pred(c)).cloned()
    })
    .await
}

#[tokio::test]
async fn a_relay_that_was_down_gets_the_note_on_a_later_try() {
    let (t, a, w, _disc) = one_relay(ToriiConfig::fast_retries, &[]).await;
    w.refuse(Some("error: down for maintenance"));
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "try, try again", &[]);
    c.publish_ok(&note).await;
    let id = note.id.to_hex();
    let d = Dash::signed_in(&t, &a).await;
    // The first send fails, and the Archive says why and that a retry is due.
    let failed = card(&d, &id, "the failed delivery on the Archive", |c| c["delivered"] == "0/1").await;
    let relay = &failed["delivery"][0];
    assert_eq!(relay["why"], "error: down for maintenance", "{failed}");
    assert!(relay["retry_at"].as_u64().is_some(), "no retry scheduled: {failed}");
    // The relay comes back, and a later try gets the note there.
    w.refuse(None);
    arrives(&w, &id, "the note on the recovered relay").await;
    let done = card(&d, &id, "the Archive to show the note delivered", |c| c["delivered"] == "1/1").await;
    let relay = &done["delivery"][0];
    assert_eq!(relay["ok"], true, "{done}");
    assert!(relay["retry_at"].is_null() && relay["why"].is_null(), "{done}");
    assert!(w.offered(&id) >= 2, "offered {} times", w.offered(&id));
    // Delivered: no more tries.
    let n = w.offered(&id);
    never(Duration::from_secs(5), "another send after delivery", || async { w.offered(&id) > n }).await;
}

#[tokio::test]
async fn a_relay_that_refuses_for_good_is_not_retried() {
    let (t, a, w, _disc) = one_relay(ToriiConfig::fast_retries, &[]).await;
    w.refuse(Some("blocked: not on the list"));
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "let me in", &[]);
    c.publish_ok(&note).await;
    let id = note.id.to_hex();
    let d = Dash::signed_in(&t, &a).await;
    let failed = card(&d, &id, "the refusal on the Archive", |c| c["delivered"] == "0/1").await;
    let relay = &failed["delivery"][0];
    assert_eq!(relay["why"], "blocked: not on the list", "{failed}");
    assert!(relay["retry_at"].is_null(), "a definitive refusal was scheduled for a retry: {failed}");
    // Longer than the whole (fast) schedule: sent once, never again.
    never(Duration::from_secs(6), "a retry of a blocked event", || async { w.offered(&id) > 1 }).await;
    assert_eq!(w.offered(&id), 1);
}

#[tokio::test]
async fn a_member_can_retry_their_own_failed_deliveries_by_hand() {
    let b = Keys::generate();
    let (t, a, w, _disc) = one_relay(|c| c, &[&b]).await;
    w.refuse(Some("restricted: come back later"));
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "by hand", &[]);
    c.publish_ok(&note).await;
    let id = note.id.to_hex();
    let d = Dash::signed_in(&t, &a).await;
    card(&d, &id, "the refusal on the Archive", |c| c["delivered"] == "0/1").await;
    w.refuse(None);

    // Only the event's author may retry it: another member, or nobody
    // signed in, can't.
    let other = Dash::signed_in(&t, &b).await;
    assert_eq!(other.post("/api/events/retry", &json!({"id": id})).await.status, 404);
    assert_eq!(Dash::new(&t).post("/api/events/retry", &json!({"id": id})).await.status, 401);
    assert_eq!(w.offered(&id), 1, "a refused retry sent the event");
    assert_eq!(d.post("/api/events/retry", &json!({"id": "nope"})).await.status, 400);
    assert_eq!(d.get("/api/events/retry").await.status, 405);

    // The author can, and the answer is the delivery as it now stands.
    let r = d.post("/api/events/retry", &json!({"id": id})).await;
    assert_eq!(r.status, 200, "{}", r.text);
    let j = r.json();
    assert_eq!(j["delivered"], "1/1", "{j}");
    assert_eq!(j["delivery"][0]["ok"], true, "{j}");
    assert!(w.got(&id), "the retried event isn't on the relay");
    card(&d, &id, "the Archive to show the note delivered", |c| c["delivered"] == "1/1").await;
    // Nothing left to retry.
    assert_eq!(d.post("/api/events/retry", &json!({"id": id})).await.status, 409);
}
