//! Fetching what events point at ("hydration"): a torii-only client must be
//! able to show the note a follow replied to, quoted or reposted, the notes a
//! member bookmarked, publicly or privately, and who wrote them. torii
//! fetches those from where the pointers say, and serves them by id.

use std::time::Duration;

use nostr::prelude::{Nip19Event, RelayUrl, ToBech32};
use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

/// The member, a follow F, and a stranger S whose notes live only on S's
/// relay, which nothing routes torii to.
struct World {
    a: Keys,
    f: Keys,
    s: Keys,
    disc: FakeRelay,
    fw: FakeRelay,
    sw: FakeRelay,
}

async fn world() -> World {
    let (a, f, s) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, fw, sw) = (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&a, &[&f]));
    disc.seed(&relay_list(&f, &[&fw.url], &[]));
    disc.seed(&relay_list(&s, &[&sw.url], &[]));
    World { a, f, s, disc, fw, sw }
}

/// One of S's notes, on S's relay only.
fn on_s(w: &World, what: &str) -> Event {
    let ev = event(&w.s, 1, what, &[]);
    w.sw.seed(&ev);
    ev
}

async fn readable_by_id(c: &mut Client, ids: &[String], what: &str) {
    readable_within(c, ids, Duration::from_secs(60), what).await;
}

async fn readable_within(c: &mut Client, ids: &[String], wait: Duration, what: &str) {
    c.query_until(json!({"ids": ids}), wait, what, |got| ids.iter().all(|id| has_id(got, id))).await;
}

/// F's notes on F's relay: a reply, a quote, a repost and a `nostr:` link,
/// each pointing at one of S's notes by id with S's relay as the hint.
fn pointing_notes(w: &World) -> Vec<Event> {
    let (parent, quoted, reposted, linked) =
        (on_s(&w, "the parent"), on_s(&w, "quoted"), on_s(&w, "reposted"), on_s(&w, "linked"));
    let sw = w.sw.url.as_str();
    let nevent = Nip19Event::new(linked.id).relays([RelayUrl::parse(sw).unwrap()]).to_bech32().unwrap();
    for ev in [
        event(&w.f, 1, "a reply", &[&["e", &parent.id.to_hex(), sw, "root"], &["p", &pk(&w.s)]]),
        event(&w.f, 1, "a quote", &[&["q", &quoted.id.to_hex(), sw]]),
        event(&w.f, 6, "", &[&["e", &reposted.id.to_hex(), sw], &["p", &pk(&w.s)]]),
        event(&w.f, 1, &format!("look at nostr:{nevent}"), &[]),
    ] {
        w.fw.seed(&ev);
    }
    vec![parent, quoted, reposted, linked]
}

#[tokio::test]
async fn what_a_follows_notes_point_at_is_fetched() {
    let w = world().await;
    let targets = pointing_notes(&w);
    let t = Torii::start(ToriiConfig::members(&[&w.a]).discovery(&[&w.disc.url])).await;
    let mut c = t.authed(&w.a).await;
    let ids: Vec<String> = targets.iter().map(|e| e.id.to_hex()).collect();
    readable_by_id(&mut c, &ids, "the parent, quoted, reposted and linked notes").await;
}

/// The author of a fetched note gets their profile fetched too, so a client
/// shows a name rather than a key. Go 0.38 means to (resolvePointer), asks
/// the discovery relay for it, and then doesn't store it.
#[tokio::test]
#[ignore = "Go 0.38 asks for the author's profile but never stores it"]
async fn a_fetched_notes_author_gets_a_profile() {
    let w = world().await;
    let profile = event(&w.s, 0, r#"{"name":"stranger"}"#, &[]);
    w.disc.seed(&profile);
    pointing_notes(&w);
    let t = Torii::start(ToriiConfig::members(&[&w.a]).discovery(&[&w.disc.url])).await;
    let mut c = t.authed(&w.a).await;
    readable_by_id(&mut c, &[profile.id.to_hex()], "the stranger's profile").await;
}

#[tokio::test]
async fn what_a_member_bookmarks_is_fetched() {
    let w = world().await;
    let (public, private) = (on_s(&w, "bookmarked"), on_s(&w, "bookmarked privately"));
    let t = Torii::start(ToriiConfig::members(&[&w.a]).discovery(&[&w.disc.url])).await;
    let mut c = t.authed(&w.a).await;
    let sw = w.sw.url.as_str();
    c.publish_ok(&event(&w.a, 10003, "", &[&["e", &public.id.to_hex(), sw]])).await;
    let d = Dash::signed_in(&t, &w.a).await;
    let r = d.post("/api/privatelists", &json!({"tags": [["e", private.id.to_hex(), sw]]})).await;
    assert_eq!(r.status, 204, "{}", r.text);
    // Fetched when the lists arrive, well before the startup pass (30 s in)
    // that would also find them.
    let ids = [public.id.to_hex(), private.id.to_hex()];
    readable_within(&mut c, &ids, Duration::from_secs(20), "the bookmarked notes").await;
}

#[tokio::test]
async fn saved_private_bookmarks_are_fetched_after_a_restart() {
    // A private bookmark saved by an earlier run, whose note torii never
    // fetched: startup fetches it, after a warm-up.
    let w = world().await;
    let note = on_s(&w, "saved before the restart");
    let refs = json!({pk(&w.a): {"tags": [["e", note.id.to_hex(), w.sw.url.clone()]]}});
    let cfg = ToriiConfig::members(&[&w.a]).discovery(&[&w.disc.url]).data_file("privaterefs.json", refs.to_string().as_bytes());
    let t = Torii::start(cfg).await;
    let mut c = t.authed(&w.a).await;
    readable_by_id(&mut c, &[note.id.to_hex()], "the privately bookmarked note").await;
    let _ = &w.f;
}
