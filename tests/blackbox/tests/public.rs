//! Public mode (#20): with `[public] enabled` and a member opted in, anyone
//! may read that member's public events and send them replies from their
//! web of trust, as with Haven's outbox and inbox. Everything else stays
//! behind sign-in.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::http::nip11;
use torii_blackbox::*;

/// A opted in, B a member who didn't. F is A's follow, S a stranger.
struct World {
    t: Torii,
    a: Keys,
    b: Keys,
    f: Keys,
    s: Keys,
}

async fn world() -> World {
    let (a, b, f, s) = (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).public(&[&a]).short_timeouts()).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&follow_list(&a, &[&f])).await;
    World { t, a, b, f, s }
}

#[tokio::test]
async fn anyone_reads_an_opted_in_members_public_events_and_nothing_else() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut ca = w.t.authed(&w.a).await;
    let mut cb = w.t.authed(&w.b).await;
    let a_note = event(&w.a, 1, "hello world, from A", &[]);
    let a_dm = gift_wrap(&w.a);
    let b_note = event(&w.b, 1, "B didn't opt in", &[]);
    ca.publish_ok(&a_note).await;
    cb.publish_ok(&b_note).await;
    cb.publish_ok(&a_dm).await;

    let mut anon = w.t.connect().await;
    let got = anon.query(json!({"kinds": [1]})).await;
    assert!(has_id(&got, &a_note.id.to_hex()), "A's public note wasn't served");
    assert!(!has_id(&got, &b_note.id.to_hex()), "B's note was served though B didn't opt in");
    let wraps = anon.query(json!({"kinds": [1059], "#p": [a_hex]})).await;
    assert!(wraps.is_empty(), "a gift wrap was served without sign-in");
    let by_id = anon.query(json!({"ids": [b_note.id.to_hex()]})).await;
    assert!(by_id.is_empty(), "B's note was served by id");

    // Live: a new note of A's reaches a reader who never signed in.
    let (sub, _) = anon.subscribe(json!({"authors": [a_hex], "kinds": [1]})).await.unwrap();
    let later = event(&w.a, 1, "and another", &[]);
    ca.publish_ok(&later).await;
    assert!(anon.live_has(&sub, &later.id.to_hex(), Duration::from_secs(5)).await, "a live note wasn't delivered");

    // Past the 3 s sign-in deadline the reader is still connected.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let again = anon.query(json!({"ids": [a_note.id.to_hex()]})).await;
    assert!(has_id(&again, &a_note.id.to_hex()), "a public reader was disconnected");

    let info = nip11(&w.t).await;
    assert_eq!(info["limitation"]["auth_required"], false);
    assert_eq!(info["limitation"]["restricted_writes"], true);
}

#[tokio::test]
async fn replies_from_the_web_of_trust_get_in_and_strangers_dont() {
    let w = world().await;
    let (a_hex, b_hex) = (pk(&w.a), pk(&w.b));
    let mut ca = w.t.authed(&w.a).await;
    let own = event(&w.a, 1, "what do you all think?", &[]);
    ca.publish_ok(&own).await;
    let nid = own.id.to_hex();

    let mut anon = w.t.connect().await;
    let from_follow = event(&w.f, 1, "hi A, from F", &[&["p", &a_hex]]);
    let (ok, why) = anon.publish(&from_follow).await.unwrap();
    assert!(ok, "a follow's mention was refused: {why}");

    let from_stranger = event(&w.s, 1, "buy my coin", &[&["p", &a_hex]]);
    let (ok, why) = anon.publish(&from_stranger).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a stranger's mention: {ok} {why}");

    let reply = event(&w.s, 1, "good question", &[&["e", &nid, "", "root"], &["p", &a_hex]]);
    let (ok, why) = anon.publish(&reply).await.unwrap();
    assert!(ok, "a stranger's direct reply to A's note was refused: {why}");

    let to_b = event(&w.f, 1, "hi B", &[&["p", &b_hex]]);
    let (ok, why) = anon.publish(&to_b).await.unwrap();
    assert!(!ok && why.starts_with("restricted:"), "a mention of B, who didn't opt in: {ok} {why}");

    let untagged = event(&w.f, 1, "just posting", &[]);
    let (ok, why) = anon.publish(&untagged).await.unwrap();
    assert!(!ok && why.starts_with("restricted:"), "a note for nobody here: {ok} {why}");

    let protected = event(&w.f, 1, "only F may send this", &[&["p", &a_hex], &["-"]]);
    let (ok, why) = anon.publish(&protected).await.unwrap();
    assert!(!ok && why.starts_with("auth-required:"), "a protected event sent by someone else: {ok} {why}");

    let got = ca.query(json!({"#p": [a_hex], "kinds": [1]})).await;
    assert!(has_id(&got, &from_follow.id.to_hex()) && has_id(&got, &reply.id.to_hex()), "A doesn't see what got in");
    assert!(!has_id(&got, &from_stranger.id.to_hex()));

    // What got in is public too, as part of A's inbox.
    let public = anon.query(json!({"#p": [a_hex], "kinds": [1]})).await;
    assert!(has_id(&public, &from_follow.id.to_hex()), "an accepted reply isn't readable");
}

#[tokio::test]
async fn a_stranger_whose_reply_got_in_can_vanish() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut ca = w.t.authed(&w.a).await;
    let own = event(&w.a, 1, "a thread", &[]);
    ca.publish_ok(&own).await;
    let mut anon = w.t.connect().await;
    let reply = event(&w.s, 1, "a reply", &[&["e", &own.id.to_hex(), "", "root"], &["p", &a_hex]]);
    anon.publish_ok(&reply).await;

    anon.publish_ok(&event(&w.s, 62, "", &[&["relay", "ALL_RELAYS"]])).await;
    let rid = reply.id.to_hex();
    eventually(Duration::from_secs(10), "the stranger's reply to be erased", || async {
        let got = w.t.authed(&w.a).await.query(json!({"ids": [rid]})).await;
        got.is_empty().then_some(())
    })
    .await;
    // From before the request: refused. NIP-62 lets newer events in.
    let again = event_at(&w.s, 1, "from before", &[&["e", &own.id.to_hex(), "", "root"], &["p", &a_hex]], now() - 60);
    let (ok, why) = anon.publish(&again).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a vanished author's older reply: {ok} {why}");
}

#[tokio::test]
async fn gift_wraps_need_a_signed_in_sender_the_recipient_trusts() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let wrap = || event(&Keys::generate(), 1059, "sealed", &[&["p", &a_hex]]);

    let mut anon = w.t.connect().await;
    let (ok, why) = anon.publish(&wrap()).await.unwrap();
    assert!(!ok && why.starts_with("auth-required:"), "an anonymous wrap: {ok} {why}");

    let mut stranger = w.t.connect().await;
    assert!(stranger.auth(&w.s).await.unwrap().0);
    let (ok, why) = stranger.publish(&wrap()).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a stranger's wrap: {ok} {why}");

    let mut follow = w.t.connect().await;
    assert!(follow.auth(&w.f).await.unwrap().0);
    let sent = wrap();
    let (ok, why) = follow.publish(&sent).await.unwrap();
    assert!(ok, "a follow's wrap was refused: {why}");

    let mut ca = w.t.authed(&w.a).await;
    let got = ca.query(json!({"kinds": [1059], "#p": [a_hex]})).await;
    assert!(has_id(&got, &sent.id.to_hex()), "A didn't get the wrap");
}

#[tokio::test]
async fn off_by_default_and_switched_live() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut ca = t.authed(&a).await;
    let note = event(&a, 1, "public soon", &[]);
    ca.publish_ok(&note).await;

    let mut anon = t.connect().await;
    match anon.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "{m}"),
        Query::Events(e) => panic!("read without sign-in: {e:?}"),
    }
    assert_eq!(nip11(&t).await["limitation"]["auth_required"], true);

    let a_hex = pk(&a);
    t.edit_config(|c| {
        c.replace(&format!("pubkey = \"{a_hex}\"\n"), &format!("pubkey = \"{a_hex}\"\npublic = true\n"))
            + "\n[public]\nenabled = true\n"
    });
    eventually(Duration::from_secs(10), "public mode to switch on", || async {
        (nip11(&t).await["limitation"]["auth_required"] == false).then_some(())
    })
    .await;
    let mut anon = t.connect().await;
    let got = anon.query(json!({"kinds": [1]})).await;
    assert!(has_id(&got, &note.id.to_hex()), "A's note isn't public after the switch");
}
