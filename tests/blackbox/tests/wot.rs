//! Web-of-trust inbox filter: with `wot_inbox` on, mentions from accounts outside
//! a member's web of trust (follows plus follows-of-follows) are held back from
//! clients, except a direct reply to one of the member's own notes.

use serde_json::json;
use torii_blackbox::*;

#[tokio::test]
async fn strangers_are_filtered_but_replies_to_you_get_through() {
    // A follows F, F follows G. S is a stranger to both.
    let (a, f, g, s) = (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, a_read) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&follow_list(&f, &[&g]));
    disc.seed(&relay_list(&a, &[], &[&a_read.url]));

    let a_hex = pk(&a);
    let own_note = event_at(&a, 1, "what do you all think?", &[], now() - 900);
    let nid = own_note.id.to_hex();
    let from_follow = event_at(&f, 1, "hi A, from F", &[&["p", &a_hex]], now() - 800);
    let from_fof = event_at(&g, 1, "hi A, from G", &[&["p", &a_hex]], now() - 700);
    let from_stranger = event_at(&s, 1, "buy my coin A", &[&["p", &a_hex]], now() - 600);
    let reply_from_stranger = event_at(&s, 1, "good question", &[&["e", &nid, "", "root"], &["p", &a_hex]], now() - 500);
    let reaction_from_stranger = event_at(&s, 7, "+", &[&["e", &nid], &["p", &a_hex]], now() - 400);
    for e in [&from_follow, &from_fof, &from_stranger, &reply_from_stranger, &reaction_from_stranger] {
        a_read.seed(e);
    }

    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url]).wot_inbox(true)).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&own_note).await;

    // The filter loads in the background; wait until it hides the stranger's
    // mention, with everything collected first so "hidden" can't mean "never ingested".
    let inbox = json!({"#p": [a_hex], "kinds": [1, 7]});
    let ids = |evs: &[&nostr::prelude::Event]| evs.iter().map(|e| e.id.to_hex()).collect::<Vec<_>>();
    let kept = ids(&[&from_follow, &from_fof, &reply_from_stranger]);
    let hidden = ids(&[&from_stranger, &reaction_from_stranger]);
    let got = ca
        .query_until(inbox, std::time::Duration::from_secs(90), "the WoT filter to hide the stranger's mention", |got| {
            kept.iter().all(|id| has_id(got, id)) && hidden.iter().all(|id| !has_id(got, id))
        })
        .await;
    assert!(has_id(&got, &reply_from_stranger.id.to_hex()), "a stranger's direct reply to A's note was hidden");
}

#[tokio::test]
async fn filter_off_shows_everything() {
    let (a, s) = (Keys::generate(), Keys::generate());
    let (disc, a_read) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&relay_list(&a, &[], &[&a_read.url]));
    let a_hex = pk(&a);
    let from_stranger = event(&s, 1, "hello from nowhere", &[&["p", &a_hex]]);
    a_read.seed(&from_stranger);
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url]).wot_inbox(false)).await;
    let mut ca = t.authed(&a).await;
    let sid = from_stranger.id.to_hex();
    ca.query_until(json!({"#p": [a_hex]}), ROUTE, "the stranger's mention with the filter off", |got| has_id(got, &sid)).await;
}
