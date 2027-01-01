//! Members' mute lists (NIP-51 kind 10000): a muted account's events are
//! hidden from that member only, filter on or off, and come back when
//! unmuted. Private mutes arrive through the dashboard, which decrypts them.

use serde_json::json;
use torii_blackbox::*;

#[tokio::test]
async fn a_mute_hides_an_account_from_that_member_only() {
    let (a, b, s) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a, &b]).wot_inbox(false)).await;
    let (a_hex, b_hex, s_hex) = (pk(&a), pk(&b), pk(&s));
    let mut ca = t.authed(&a).await;
    let mut cb = t.authed(&b).await;

    // A follows S, so S's posts are in A's feed and S's profile is A's to read.
    ca.publish_ok(&follow_list(&a, &[&s])).await;
    let profile = event(&s, 0, r#"{"name":"s"}"#, &[]);
    let post = event(&s, 1, "a post for followers", &[]);
    ca.publish_ok(&post).await;
    let mention = event(&s, 1, "hi both", &[&["p", &a_hex], &["p", &b_hex]]);
    ca.publish_ok(&profile).await;
    ca.publish_ok(&mention).await;
    let mid = mention.id.to_hex();
    let inbox_a = json!({"#p": [a_hex.clone()]});
    let got = ca.query(inbox_a.clone()).await;
    assert!(has_id(&got, &mid), "the mention was hidden before any mute");

    let mute = event_at(&a, 10000, "", &[&["p", &s_hex]], now() - 10);
    ca.publish_ok(&mute).await;
    let got = ca.query(inbox_a.clone()).await;
    assert!(!has_id(&got, &mid), "a muted account's mention was served");
    let got = ca.query(json!({"authors": [s_hex.clone()], "kinds": [1]})).await;
    assert!(!has_id(&got, &post.id.to_hex()), "a muted follow's post was served");
    // The profile stays, so clients can still show who it is.
    let got = ca.query(json!({"authors": [s_hex.clone()], "kinds": [0]})).await;
    assert!(has_id(&got, &profile.id.to_hex()), "a muted account's profile was hidden");
    // B never muted S.
    let got = cb.query(json!({"#p": [b_hex]})).await;
    assert!(has_id(&got, &mid), "A's mute hid the mention from B");

    // Live delivery respects the mute too.
    let (sub, _) = ca.subscribe(json!({"#p": [a_hex.clone()], "since": now()})).await.unwrap();
    let later = event(&s, 1, "still there?", &[&["p", &a_hex]]);
    cb.publish_ok(&later).await;
    assert!(
        !ca.live_has(&sub, &later.id.to_hex(), std::time::Duration::from_secs(2)).await,
        "a muted account's mention was delivered live"
    );

    // A newer list without S unmutes.
    let unmute = event_at(&a, 10000, "", &[], now());
    ca.publish_ok(&unmute).await;
    let got = ca.query(inbox_a).await;
    assert!(has_id(&got, &mid), "the mention stayed hidden after unmuting");
}

#[tokio::test]
async fn private_mutes_come_from_the_dashboard() {
    let (a, s) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a]).wot_inbox(false)).await;
    let (a_hex, s_hex) = (pk(&a), pk(&s));
    let mut ca = t.authed(&a).await;
    let mention = event(&s, 1, "hello", &[&["p", &a_hex]]);
    ca.publish_ok(&mention).await;
    let mid = mention.id.to_hex();

    let d = torii_blackbox::dashboard::Dash::signed_in(&t, &a).await;
    let r = d.post("/api/privatelists", &json!({"tags": [], "mutes": [s_hex]})).await;
    assert_eq!(r.status, 204, "private mutes were refused");
    let got = ca.query(json!({"#p": [a_hex.clone()]})).await;
    assert!(!has_id(&got, &mid), "a privately muted account's mention was served");

    // Kept across a restart.
    let mut t = t;
    t.restart().await;
    let mut ca = t.authed(&a).await;
    let got = ca.query(json!({"#p": [a_hex.clone()]})).await;
    assert!(!has_id(&got, &mid), "a private mute was lost on restart");

    let d = torii_blackbox::dashboard::Dash::signed_in(&t, &a).await;
    d.post("/api/privatelists", &json!({"tags": [], "mutes": []})).await;
    let got = ca.query(json!({"#p": [a_hex]})).await;
    assert!(has_id(&got, &mid), "clearing private mutes didn't unmute");
}
