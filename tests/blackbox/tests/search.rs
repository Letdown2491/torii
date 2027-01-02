//! NIP-50 search (#4): notes, comments, articles and profiles found by their
//! words, within exactly what the reader may see. A search never shows an
//! event the same filter without `search` wouldn't, on any read path.

use std::time::Duration;

use serde_json::{json, Value};
use torii_blackbox::*;

/// Two members, A and B. A follows C, an outside account; B doesn't.
struct World {
    t: Torii,
    a: Keys,
    b: Keys,
    c: Keys,
}

async fn world(public: bool) -> World {
    let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
    let mut cfg = ToriiConfig::members(&[&a, &b]);
    if public {
        cfg = cfg.public(&[&a]);
    }
    let t = Torii::start(cfg).await;
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&follow_list(&a, &[&c])).await;
    World { t, a, b, c }
}

/// Upload C's `ev` through A (a member may upload any signed event), and
/// wait until A's follow of C shows it.
async fn follows_note(w: &World, ev: &Event) {
    let mut ca = w.t.authed(&w.a).await;
    ca.publish_ok(ev).await;
    let id = ev.id.to_hex();
    ca.query_until(json!({"authors": [pk(&w.c)]}), ROUTE, "A's follow of C to resolve", |got| has_id(got, &id)).await;
}

fn ids(got: &[Value]) -> Vec<&str> {
    got.iter().map(id_of).collect()
}

#[tokio::test]
async fn members_find_by_words_only_what_they_may_see() {
    let w = world(false).await;
    let c_note = event_at(&w.c, 1, "A zebra crossing at dawn", &[], now() - 10);
    follows_note(&w, &c_note).await;
    let (c_hex, a_hex) = (c_note.id.to_hex(), pk(&w.a));
    let mut ca = w.t.authed(&w.a).await;
    let mut cb = w.t.authed(&w.b).await;
    let b_note = event(&w.b, 1, "zebra stripes, says B", &[]);
    cb.publish_ok(&b_note).await;
    let b_hex = b_note.id.to_hex();
    // A mention of A by a stranger: A's inbox, nobody else's.
    let mention = event_at(&Keys::generate(), 1, "hey A, a zebra for you", &[&["p", &a_hex]], now() - 5);
    cb.publish_ok(&mention).await;
    let m_hex = mention.id.to_hex();

    // A finds a follow's note and a mention, by any case and a prefix of
    // the last word, but not B's note.
    for q in ["zebra", "ZEBRA", "zebra cross", "dawn zeb"] {
        let got = ca.query(json!({"search": q})).await;
        assert!(has_id(&got, &c_hex), "A can't find C's note with {q:?}: {got:?}");
        assert!(!has_id(&got, &b_hex), "A found B's note with {q:?}");
    }
    let got = ca.query(json!({"search": "zebra"})).await;
    assert_eq!(ids(&got), [m_hex.as_str(), c_hex.as_str()], "newest first");
    assert!(ca.query(json!({"search": "zebra stripes"})).await.is_empty(), "A found B's note by its words");
    assert!(ca.query(json!({"search": "crossing nothing"})).await.is_empty(), "every word must match");

    // B finds only B's own: not A's follow's note, nor A's mention.
    let got = cb.query(json!({"search": "zebra"})).await;
    assert_eq!(ids(&got), [b_hex.as_str()], "B's search reached past B's view");
    assert!(cb.query(json!({"search": "dawn"})).await.is_empty(), "B found C's note, which only A follows");
    assert_eq!(cb.count(json!({"search": "zebra"})).await.unwrap(), CountResult::Count(1));
    assert_eq!(ca.count(json!({"search": "zebra"})).await.unwrap(), CountResult::Count(2));
    // By id, a search is checked like any other filter: a public note
    // passes through, as it does without the search, and only if it
    // matches.
    let by_id = cb.query(json!({"ids": [c_hex.clone()], "search": "dawn"})).await;
    let plain = cb.query(json!({"ids": [c_hex.clone()]})).await;
    assert_eq!(ids(&by_id), ids(&plain), "a search by id answered differently from the plain lookup");
    assert!(cb.query(json!({"ids": [c_hex.clone()], "search": "dusk"})).await.is_empty());

    // Live: B's search subscription gets B's new note, and not one of C's.
    let (sub, _) = cb.subscribe(json!({"search": "zebra"})).await.unwrap();
    let c_later = event(&w.c, 1, "another zebra", &[]);
    ca.publish_ok(&c_later).await;
    let b_later = event(&w.b, 1, "zebra, live", &[]);
    cb.publish_ok(&b_later).await;
    let mut seen = Vec::new();
    while let Some(ev) = cb.next_live(&sub, Duration::from_secs(2)).await {
        seen.push(id_of(&ev).to_string());
    }
    assert_eq!(seen, [b_later.id.to_hex()], "live search delivered the wrong events");
}

#[tokio::test]
async fn search_combines_with_kinds_authors_time_and_limit() {
    let w = world(false).await;
    let t0 = now() - 1000;
    let c_old = event_at(&w.c, 1, "heron by the river", &[], t0);
    follows_note(&w, &c_old).await;
    let mut ca = w.t.authed(&w.a).await;
    let a1 = event_at(&w.a, 1, "a heron again", &[], t0 + 100);
    let a2 = event_at(&w.a, 1111, "nice heron photo", &[], t0 + 200);
    let article = event_at(&w.a, 30023, "long words about birds", &[&["d", "herons"], &["title", "The Grey Heron"]], t0 + 300);
    let profile = event_at(&w.a, 0, r#"{"name":"Heron Watcher","about":"birds"}"#, &[], t0 + 400);
    let reaction = event_at(&w.a, 7, "heron", &[], t0 + 500);
    for ev in [&a1, &a2, &article, &profile, &reaction] {
        ca.publish_ok(ev).await;
    }
    let h = |e: &Event| e.id.to_hex();
    let q = |f: Value| {
        let mut f = f;
        f["search"] = json!("heron");
        f
    };
    let got = ca.query(q(json!({}))).await;
    assert_eq!(
        ids(&got),
        [h(&profile), h(&article), h(&a2), h(&a1), h(&c_old)],
        "kinds 0, 1, 1111 and 30023, newest first, no reactions"
    );
    let got = ca.query(q(json!({"kinds": [1]}))).await;
    assert_eq!(ids(&got), [h(&a1), h(&c_old)]);
    let got = ca.query(q(json!({"kinds": [0]}))).await;
    assert_eq!(ids(&got), [h(&profile)], "a profile by its name");
    let got = ca.query(q(json!({"authors": [pk(&w.c)]}))).await;
    assert_eq!(ids(&got), [h(&c_old)]);
    let got = ca.query(q(json!({"since": t0 + 100, "until": t0 + 300}))).await;
    assert_eq!(ids(&got), [h(&article), h(&a2), h(&a1)]);
    let got = ca.query(q(json!({"limit": 2}))).await;
    assert_eq!(ids(&got), [h(&profile), h(&article)]);
    let got = ca.query(q(json!({"kinds": [7]}))).await;
    assert!(got.is_empty(), "reactions aren't searched");
    // Extensions are ignored; a query of nothing else matches nothing.
    let got = ca.query(json!({"search": "include:spam language:en heron river"})).await;
    assert_eq!(ids(&got), [h(&c_old)]);
    assert!(ca.query(json!({"search": "include:spam"})).await.is_empty());
}

#[tokio::test]
async fn a_public_reader_searches_only_the_public_view() {
    let w = world(true).await;
    let c_note = event(&w.c, 1, "kestrel nest spotted", &[]);
    follows_note(&w, &c_note).await;
    let mut ca = w.t.authed(&w.a).await;
    let a_note = event(&w.a, 1, "a kestrel over the field", &[]);
    ca.publish_ok(&a_note).await;
    let mut cb = w.t.authed(&w.b).await;
    let b_note = event(&w.b, 1, "B's kestrel, not public", &[]);
    cb.publish_ok(&b_note).await;

    let mut anon = w.t.connect().await;
    let got = anon.query(json!({"search": "kestrel"})).await;
    assert_eq!(ids(&got), [a_note.id.to_hex()], "a public search reached past the public view");
    assert!(anon.query(json!({"search": "nest"})).await.is_empty(), "a follow's note was served publicly");
    // A, signed in, finds both.
    let got = ca.query(json!({"search": "kestrel"})).await;
    assert!(has_id(&got, &a_note.id.to_hex()) && has_id(&got, &c_note.id.to_hex()), "{got:?}");
    assert!(!has_id(&got, &b_note.id.to_hex()));
}
