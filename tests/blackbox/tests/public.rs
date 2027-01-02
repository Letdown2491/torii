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
    let rid = reply.id.to_hex();
    let before = w.t.authed(&w.a).await.query(json!({"ids": [rid]})).await;
    assert!(has_id(&before, &rid), "the reply wasn't stored, so its erase would prove nothing");

    anon.publish_ok(&event(&w.s, 62, "", &[&["relay", "ALL_RELAYS"]])).await;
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
    let first = wrap();
    let (ok, why) = stranger.publish(&first).await.unwrap();
    assert!(!ok && why.starts_with("restricted:"), "a stranger's wrap: {ok} {why}");
    // `restricted:` tells the client the key it signed in with is the
    // problem: signing in as someone the recipient trusts, on the same
    // connection, gets the same wrap in.
    assert!(stranger.auth(&w.f).await.unwrap().0);
    let (ok, why) = stranger.publish(&first).await.unwrap();
    assert!(ok, "the wrap resent after signing in as a follow was refused: {why}");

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

#[tokio::test]
async fn a_strangers_request_to_vanish_is_held_to_the_usual_checks_and_a_rate() {
    let w = world().await;
    let mut anon = w.t.connect().await;
    let ahead = event_at(&Keys::generate(), 62, "", &[&["relay", "ALL_RELAYS"]], now() + 3600);
    let (ok, why) = anon.publish(&ahead).await.unwrap();
    assert!(!ok && why.starts_with("invalid:"), "a request dated an hour ahead: {ok} {why}");
    let big = event(&Keys::generate(), 62, &"x".repeat(20_000), &[&["relay", "ALL_RELAYS"]]);
    let (ok, why) = anon.publish(&big).await.unwrap();
    assert!(!ok && why.starts_with("invalid:"), "a 20 KB request: {ok} {why}");
    // Each from a fresh key: one address gets a couple a minute.
    let mut refused = None;
    for _ in 0..4 {
        let (ok, why) = anon.publish(&event(&Keys::generate(), 62, "", &[&["relay", "ALL_RELAYS"]])).await.unwrap();
        if !ok {
            refused = Some(why);
            break;
        }
    }
    let why = refused.expect("four requests to vanish from one address in a minute were all taken");
    assert!(why.starts_with("rate-limited:"), "{why}");
}

#[tokio::test]
async fn a_forged_event_is_refused_for_its_signature_before_anything_else() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut anon = w.t.connect().await;
    let ev = event(&w.s, 1, "hi", &[&["p", &a_hex]]);
    let mut forged = serde_json::to_value(&ev).unwrap();
    forged["sig"] = json!("00".repeat(64));
    let (ok, why) = anon.publish_raw(forged).await.unwrap();
    assert!(!ok && why.starts_with("invalid:"), "a forged mention: {ok} {why}");
}

#[tokio::test]
async fn a_zap_receipt_counts_as_its_signers() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut anon = w.t.connect().await;
    // F, whom A follows, once signed a zap request. S wraps it in a receipt
    // of S's own, with content of S's choosing.
    let request = event(&w.f, 9734, "", &[&["p", &a_hex], &["amount", "21000"]]);
    let receipt = event(&w.s, 9735, "buy my coin", &[&["p", &a_hex], &["description", &request.as_json()]]);
    let (ok, why) = anon.publish(&receipt).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a stranger's receipt wrapping a follow's request: {ok} {why}");
    // Signed by someone A trusts, it gets in.
    let trusted = event(&w.f, 9735, "", &[&["p", &a_hex], &["description", &request.as_json()]]);
    let (ok, why) = anon.publish(&trusted).await.unwrap();
    assert!(ok, "a receipt signed by a follow: {why}");
}

#[tokio::test]
async fn ecash_zaps_count_as_their_senders() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut anon = w.t.connect().await;
    // A nutzap and a Scruple zap are signed by whoever sent them, so the
    // web of trust judges the sender: F, whom A follows, gets in.
    let proof = r#"{"amount":21,"id":"00","secret":"s","C":"02"}"#;
    let nutzap = event(&w.f, 9321, "", &[&["p", &a_hex], &["proof", proof]]);
    let (ok, why) = anon.publish(&nutzap).await.unwrap();
    assert!(ok, "a follow's nutzap: {why}");
    let scruple = event(&w.f, 9322, "", &[&["p", &a_hex], &["amount", "1000"]]);
    let (ok, why) = anon.publish(&scruple).await.unwrap();
    assert!(ok, "a follow's Scruple zap: {why}");
    // A stranger's zap for A, on none of A's notes, doesn't.
    let stranger = event(&w.s, 9322, "", &[&["p", &a_hex], &["amount", "1000"]]);
    let (ok, why) = anon.publish(&stranger).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a stranger's Scruple zap: {ok} {why}");
}

#[tokio::test]
async fn a_muted_senders_event_is_answered_as_if_taken_and_dropped() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut ca = w.t.authed(&w.a).await;
    // A follows F, publicly, and mutes F.
    ca.publish_ok(&event_at(&w.a, 10000, "", &[&["p", &pk(&w.f)]], now() - 10)).await;
    let mut anon = w.t.connect().await;
    let mention = event(&w.f, 1, "hi A", &[&["p", &a_hex]]);
    let (ok, why) = anon.publish(&mention).await.unwrap();
    assert!(ok && why.is_empty(), "a muted follow's mention was told apart from an accepted one: {ok} {why}");
    let mut cb = w.t.authed(&w.b).await;
    let got = cb.query(json!({"ids": [mention.id.to_hex()]})).await;
    assert!(got.is_empty(), "a muted sender's mention was stored");
    // A wrap from a muted sender, signed in, is answered the same way.
    let mut follow = w.t.connect().await;
    assert!(follow.auth(&w.f).await.unwrap().0);
    let wrap = event(&Keys::generate(), 1059, "sealed", &[&["p", &a_hex]]);
    let (ok, why) = follow.publish(&wrap).await.unwrap();
    assert!(ok && why.is_empty(), "a muted sender's wrap: {ok} {why}");
    let got = ca.query(json!({"ids": [wrap.id.to_hex()]})).await;
    assert!(got.is_empty(), "a muted sender's wrap was stored");
}

#[tokio::test]
async fn relay_lists_naming_a_private_address_are_not_public() {
    let w = world().await;
    let mut ca = w.t.authed(&w.a).await;
    let a_hex = pk(&w.a);
    let private = relay_list(&w.a, &[&w.t.ws_url(), "wss://relay.example.com"], &[]);
    ca.publish_ok(&private).await;
    let dm_relays = dm_relay_list(&w.a, &["wss://relay.example.com"]);
    ca.publish_ok(&dm_relays).await;
    let mut anon = w.t.connect().await;
    let got = anon.query(json!({"kinds": [10002, 10050], "authors": [a_hex]})).await;
    assert!(!has_id(&got, &private.id.to_hex()), "a relay list naming torii's private address was public");
    assert!(has_id(&got, &dm_relays.id.to_hex()), "a relay list naming only other relays wasn't public");
}

#[tokio::test]
async fn a_public_reader_gets_closed_past_its_subscriptions() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut anon = w.t.connect().await;
    for i in 0..16 {
        anon.subscribe(json!({"authors": [a_hex], "kinds": [1], "#t": [format!("t{i}")]})).await.unwrap();
    }
    let (sub, _) = anon.subscribe(json!({"authors": [a_hex], "kinds": [1]})).await.unwrap();
    let closed = anon.wait_for(Duration::from_secs(3), |v| v[0] == "CLOSED" && v[1] == sub.as_str()).await;
    let closed = closed.expect("the 17th public subscription wasn't CLOSED");
    assert!(closed[2].as_str().unwrap_or("").starts_with("blocked:"), "{closed}");
}

#[tokio::test]
async fn gift_wraps_are_held_to_the_tag_cap() {
    let w = world().await;
    let a_hex = pk(&w.a);
    let mut follow = w.t.connect().await;
    assert!(follow.auth(&w.f).await.unwrap().0);
    let others: Vec<String> = (0..16).map(|_| pk(&Keys::generate())).collect();
    let mut tags: Vec<&[&str]> = vec![];
    let a_tag = ["p", a_hex.as_str()];
    tags.push(&a_tag);
    let other_tags: Vec<[&str; 2]> = others.iter().map(|o| ["p", o.as_str()]).collect();
    tags.extend(other_tags.iter().map(|t| &t[..]));
    let wrap = event(&Keys::generate(), 1059, "sealed", &tags);
    let (ok, why) = follow.publish(&wrap).await.unwrap();
    assert!(!ok && why.starts_with("blocked:"), "a wrap tagging 17 people: {ok} {why}");
}
