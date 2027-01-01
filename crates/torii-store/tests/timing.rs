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
