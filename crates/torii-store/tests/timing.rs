//! Rough timings of the store's read paths, for comparing changes on one
//! machine. Not run by default:
//!
//! ```sh
//! cargo test --release -p torii-store --test timing -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use nostr::prelude::*;
use torii_store::{Limits, Store};

const BASE: u64 = 1_700_000_000;

fn best_of(n: usize, mut f: impl FnMut()) -> Duration {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
#[ignore]
fn timings() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 34).unwrap();
    // 500 authors with 200 notes each, a quarter of them mentioning someone.
    let keys: Vec<Keys> = (0..500).map(|_| Keys::generate()).collect();
    let t = Instant::now();
    for (a, k) in keys.iter().enumerate() {
        let evs: Vec<Event> = (0..200u64)
            .map(|i| {
                let mut b = EventBuilder::new(
                    Kind::TextNote,
                    format!("note {i} by {a}, with some words in it"),
                )
                .custom_created_at(Timestamp::from(BASE + i * 500 + a as u64));
                if i % 4 == 0 {
                    b = b.tag(Tag::public_key(keys[(a + 1) % keys.len()].public_key()));
                }
                b.finalize(k).unwrap()
            })
            .collect();
        store.save_many(&evs).unwrap();
    }
    println!("load: 100000 notes in {:.1?}", t.elapsed());
    // Each author's other kinds, so an author-only filter has several to
    // merge: a profile, a follow list, reactions, reposts and articles.
    for (a, k) in keys.iter().enumerate() {
        let at = |i: u64| Timestamp::from(BASE + i * 997 + a as u64);
        let mut evs = vec![
            EventBuilder::new(Kind::Metadata, "{}")
                .custom_created_at(at(1))
                .finalize(k)
                .unwrap(),
            EventBuilder::new(Kind::ContactList, "")
                .tag(Tag::public_key(keys[(a + 3) % keys.len()].public_key()))
                .custom_created_at(at(2))
                .finalize(k)
                .unwrap(),
        ];
        for i in 0..20u64 {
            evs.push(
                EventBuilder::new(Kind::Reaction, "+")
                    .custom_created_at(at(3 + i))
                    .finalize(k)
                    .unwrap(),
            );
        }
        for i in 0..10u64 {
            evs.push(
                EventBuilder::new(Kind::Repost, "")
                    .custom_created_at(at(30 + i))
                    .finalize(k)
                    .unwrap(),
            );
        }
        for i in 0..5u64 {
            evs.push(
                EventBuilder::new(Kind::LongFormTextNote, "article")
                    .tag(Tag::identifier(format!("a{i}")))
                    .custom_created_at(at(50 + i))
                    .finalize(k)
                    .unwrap(),
            );
        }
        store.save_many(&evs).unwrap();
    }

    // Filters naming authors and no kinds, as a profile page asks.
    for (n, limit) in [(1usize, 50usize), (1, 500), (100, 500), (500, 500)] {
        let f = Filter::new().authors(keys[..n].iter().map(|k| k.public_key()));
        let took = best_of(20, || {
            let (got, _) = store
                .query_json(&f, &[], limit, usize::MAX, |_, _| true)
                .unwrap();
            assert_eq!(got.len(), limit.min(n * 237));
        });
        println!("authors only, {n} author(s), limit {limit}: {took:.1?}");
    }

    let recent = Filter::new().kind(Kind::TextNote);
    let took = best_of(20, || {
        let (got, _) = store
            .query_json(&recent, &[], 500, usize::MAX, |_, _| true)
            .unwrap();
        assert_eq!(got.len(), 500);
    });
    println!("latest 500 notes: {took:.1?}");
    let some: Vec<EventId> = store
        .query(&recent, 2000, |_, _| true)
        .unwrap()
        .iter()
        .step_by(100)
        .map(|e| e.id)
        .collect();
    let by_id = Filter::new().ids(some);
    let took = best_of(20, || {
        let (got, _) = store
            .query_json(&by_id, &[], 20, usize::MAX, |_, _| true)
            .unwrap();
        assert_eq!(got.len(), 20);
    });
    println!("20 events by id: {took:.1?}");

    let f = Filter::new().kind(Kind::TextNote);
    let body = best_of(5, || {
        let (n, _) = store
            .count_within(&f, &[], Limits::NONE, |_| None, |_, _| true)
            .unwrap();
        assert_eq!(n, 100_000);
    });
    let index = best_of(5, || {
        let (n, _) = store
            .count_within(&f, &[], Limits::NONE, |_| Some(true), |_, _| true)
            .unwrap();
        assert_eq!(n, 100_000);
    });
    println!("count kind 1 (100000): bodies {body:.1?}, index {index:.1?}");

    let authors: Vec<PublicKey> = keys[..100].iter().map(|k| k.public_key()).collect();
    let feed = Filter::new().kind(Kind::TextNote).authors(authors);
    let body = best_of(5, || {
        store
            .query_ids(&feed, &[], usize::MAX, Limits::NONE, |_| None, |_, _| true)
            .unwrap();
    });
    let index = best_of(5, || {
        store
            .query_ids(
                &feed,
                &[],
                usize::MAX,
                Limits::NONE,
                |_| Some(true),
                |_, _| true,
            )
            .unwrap();
    });
    println!("negentropy ids, 100 authors (20000): bodies {body:.1?}, index {index:.1?}");

    let mentions = Filter::new()
        .kind(Kind::TextNote)
        .pubkey(keys[7].public_key());
    let unscoped = best_of(5, || {
        assert_eq!(store.count(&mentions).unwrap(), 50);
    });
    println!("count of a #p filter (50): {unscoped:.1?}");

    // NIP-50 search: every note holds "note", "by", "with", "some",
    // "words", "in" and "it"; a number is in about 700 notes, as its `i`
    // or its author's `a`.
    for (q, limit, want) in [
        ("words", 50, 50),
        ("some words", 50, 50),
        ("137", 500, 500),
        ("words 137", 500, 500),
        ("wor", 50, 50),
        ("137 nowhere", 50, 0),
    ] {
        let f = Filter::new().search(q);
        let took = best_of(20, || {
            let (got, _) = store
                .query_json(&f, &[], limit, usize::MAX, |_, _| true)
                .unwrap();
            assert_eq!(got.len(), want, "{q}");
        });
        println!("search {q:?}, limit {limit}: {took:.1?}");
    }
    // A common word none of whose events the reader may see: the walk
    // stops at its cap.
    let f = Filter::new().search("some words");
    let took = best_of(5, || {
        let (got, cut) = store
            .query_json(&f, &[], 50, usize::MAX, |_, _| false)
            .unwrap();
        assert!(got.is_empty() && cut);
    });
    println!("search a common word, nothing kept (capped): {took:.1?}");

    // Replace-on-write for an author with many addresses of one kind.
    let app = &keys[0];
    let addressed = |d: usize, ts: u64| {
        EventBuilder::new(Kind::from(30078), "state")
            .tag(Tag::identifier(format!("app/{d}")))
            .custom_created_at(Timestamp::from(ts))
            .finalize(app)
            .unwrap()
    };
    let many: Vec<Event> = (0..2000).map(|d| addressed(d, BASE)).collect();
    store.save_many(&many).unwrap();
    let updates: Vec<Event> = (0..200).map(|d| addressed(d, BASE + 1)).collect();
    // One transaction, so the disk sync doesn't hide the lookups.
    let t = Instant::now();
    store.save_many(&updates).unwrap();
    println!(
        "replace one of 2000 addresses: {:.1?} each",
        t.elapsed() / updates.len() as u32
    );
}
