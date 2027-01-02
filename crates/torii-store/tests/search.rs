//! NIP-50 search through the store: how a query walks the word index, and
//! how the index keeps up with deletion, replacement, retention and
//! upgrades.

use std::path::Path;

use nostr::prelude::*;
use torii_store::search::{self, Query};
use torii_store::{Limits, Saved, Store};

type Db<'a> = heed::Database<'a, heed::types::Bytes, heed::types::Bytes>;

const BASE: u64 = 1_700_000_000;

fn open(dir: &Path) -> Store {
    Store::open(dir, 1 << 30).unwrap()
}

fn event(keys: &Keys, kind: u16, content: &str, at: u64) -> Event {
    EventBuilder::new(Kind::from(kind), content)
        .custom_created_at(Timestamp::from(at))
        .finalize(keys)
        .unwrap()
}

fn find(store: &Store, f: &Filter) -> Vec<EventId> {
    store
        .query(f, usize::MAX, |_, _| true)
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect()
}

fn ids(evs: &[&Event]) -> Vec<EventId> {
    evs.iter().map(|e| e.id).collect()
}

/// Run `f` on the store's raw tables, with the store closed: the word
/// index and meta.
fn raw<T>(dir: &Path, f: impl FnOnce(&mut heed::RwTxn, Option<Db>, Db) -> T) -> T {
    // SAFETY: the store is closed, and nothing else in the test opens it.
    let env = unsafe {
        heed::EnvOpenOptions::new()
            .map_size(1 << 30)
            .max_dbs(16)
            .open(dir)
            .unwrap()
    };
    let w = env.write_txn().unwrap();
    let mut out = None;
    env.create_databases_and_commit(w, |o, w| -> heed::Result<_> {
        let words: Option<Db> = o.open_database(w, Some("words"))?;
        let meta: Db = o.open_database(w, Some("meta"))?.unwrap();
        out = Some(f(w, words, meta));
        Ok(heed::CommitOrAbort::<_, ()>::Commit(()))
    })
    .unwrap();
    env.prepare_for_closing().wait();
    out.unwrap()
}

fn word_entries(dir: &Path) -> u64 {
    raw(dir, |w, words, _| words.unwrap().len(w).unwrap())
}

/// How many entries the word index should hold for `evs`.
fn words_of(evs: &[&Event]) -> u64 {
    evs.iter().map(|e| search::words(e).len() as u64).sum()
}

#[test]
fn every_word_must_match_and_the_last_may_be_a_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let k = Keys::generate();
    let spring = event(&k, 1, "The garden in spring", BASE + 4);
    let party = event(&k, 1, "Garden party tonight!", BASE + 3);
    let cleaning = event(&k, 1111, "spring cleaning", BASE + 2);
    let tips = event(&k, 1, "gardening tips", BASE + 1);
    let reaction = event(&k, 7, "garden", BASE + 5);
    let profile = event(&k, 0, r#"{"name":"Garden Gnome","about":"moss"}"#, BASE);
    for ev in [&spring, &party, &cleaning, &tips, &reaction, &profile] {
        store.save(ev).unwrap();
    }
    let s = |q: &str| find(&store, &Filter::new().search(q));
    assert_eq!(s("garden"), ids(&[&spring, &party, &tips, &profile]));
    assert_eq!(s("GARD"), s("garden"));
    assert_eq!(s("garden spring"), ids(&[&spring]));
    // The last word is a prefix, the others whole words.
    assert_eq!(s("spring gard"), ids(&[&spring]));
    assert_eq!(s("gard spring"), Vec::<EventId>::new());
    assert_eq!(s("spring"), ids(&[&spring, &cleaning]));
    assert_eq!(s("include:spam language:en party"), ids(&[&party]));
    assert!(s("nothing").is_empty());
    assert!(s("include:spam").is_empty());
    assert!(s("").is_empty());
    // Profiles by name, and only the kinds search covers.
    // An event holding several words of a prefix comes once.
    let both = event(&k, 1, "garden gardening gardens", BASE + 6);
    store.save(&both).unwrap();
    assert_eq!(s("gard"), ids(&[&both, &spring, &party, &tips, &profile]));
    assert_eq!(s("tips gard"), ids(&[&tips]));
    let profiles = Filter::new().kind(Kind::Metadata).search("gnome");
    assert_eq!(find(&store, &profiles), ids(&[&profile]));
    assert!(s("moss").contains(&profile.id));
}

#[test]
fn results_come_newest_first_with_ties_in_id_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let k = Keys::generate();
    let mut same: Vec<Event> = (0..8)
        .map(|i| event(&k, 1, &format!("tea time {i}"), BASE + 10))
        .collect();
    let older: Vec<Event> = (0..3)
        .map(|i| event(&k, 1, &format!("tea time, older {i}"), BASE + 5 - i))
        .collect();
    // Saved in reverse, so serials run against the order wanted.
    for ev in older.iter().rev().chain(same.iter().rev()) {
        store.save(ev).unwrap();
    }
    store.save(&event(&k, 1, "tea only", BASE + 20)).unwrap();
    same.sort_by_key(|e| e.id);
    let want: Vec<EventId> = same.iter().chain(&older).map(|e| e.id).collect();
    // One word walked, and one walked with another looked up.
    for q in ["time", "tea time", "time tea", "older tea"] {
        let want: Vec<EventId> = same
            .iter()
            .chain(&older)
            .filter(|e| Query::parse(q).matches(e))
            .map(|e| e.id)
            .collect();
        for limit in 1..=want.len() {
            let got = store
                .query(&Filter::new().search(q), limit, |_, _| true)
                .unwrap();
            let got: Vec<EventId> = got.iter().map(|e| e.id).collect();
            assert_eq!(got, want[..limit], "{q:?}, limit {limit}");
        }
    }
    assert_eq!(find(&store, &Filter::new().search("tea time")), want);
    assert_eq!(
        store.count(&Filter::new().search("tea time")).unwrap(),
        want.len()
    );
}

#[test]
fn search_combines_with_the_rest_of_the_filter() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let (a, b) = (Keys::generate(), Keys::generate());
    let a1 = event(&a, 1, "rust is fun", BASE + 6);
    let b1 = event(&b, 1, "rust and iron", BASE + 5);
    let a2 = event(&a, 1111, "rust comments", BASE + 4);
    let article = EventBuilder::new(Kind::LongFormTextNote, "all about metal")
        .tags([
            Tag::identifier("x"),
            Tag::parse(["title", "Rust never sleeps"]).unwrap(),
        ])
        .custom_created_at(Timestamp::from(BASE + 3))
        .finalize(&b)
        .unwrap();
    let a3 = event(&a, 1, "old rust", BASE + 1);
    for ev in [&a1, &b1, &a2, &article, &a3] {
        store.save(ev).unwrap();
    }
    let f = Filter::new().search("rust");
    assert_eq!(find(&store, &f), ids(&[&a1, &b1, &a2, &article, &a3]));
    assert_eq!(
        find(&store, &f.clone().kind(Kind::TextNote)),
        ids(&[&a1, &b1, &a3])
    );
    assert_eq!(
        find(&store, &f.clone().kind(Kind::LongFormTextNote)),
        ids(&[&article])
    );
    assert!(find(&store, &f.clone().kind(Kind::Reaction)).is_empty());
    assert_eq!(
        find(&store, &f.clone().author(a.public_key())),
        ids(&[&a1, &a2, &a3])
    );
    let window = f
        .clone()
        .since(Timestamp::from(BASE + 2))
        .until(Timestamp::from(BASE + 5));
    assert_eq!(find(&store, &window), ids(&[&b1, &a2, &article]));
    let got = store.query(&f, 2, |_, _| true).unwrap();
    assert_eq!(ids(&got.iter().collect::<Vec<_>>()), ids(&[&a1, &b1]));
    // Two words, one looked up, with an author.
    let f = Filter::new()
        .search("rust fun")
        .authors([a.public_key(), b.public_key()]);
    assert_eq!(find(&store, &f), ids(&[&a1]));
    // By id: the ids are looked up, and the words checked on each.
    let f = Filter::new().ids([a1.id, b1.id]).search("iron");
    assert_eq!(find(&store, &f), ids(&[&b1]));
    assert_eq!(store.count(&Filter::new().search("rust")).unwrap(), 5);
}

#[test]
fn deletion_replacement_and_retention_take_words_out() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let k = Keys::generate();
    let kept = event(&k, 1, "apples and pears", BASE + 1);
    let deleted = event(&k, 1, "plums and cherries", BASE + 2);
    let pruned = event(&k, 1, "figs and dates", BASE + 3);
    let profile = event(&k, 0, r#"{"name":"Orchard Keeper"}"#, BASE + 4);
    let renamed = event(&k, 0, r#"{"name":"Vineyard Keeper"}"#, BASE + 5);
    for ev in [&kept, &deleted, &pruned, &profile] {
        store.save(ev).unwrap();
    }
    let s = |q: &str| find(&store, &Filter::new().search(q));
    assert_eq!(s("plums"), ids(&[&deleted]));
    assert_eq!(s("orchard"), ids(&[&profile]));

    let deletion = EventBuilder::new(Kind::EventDeletion, "")
        .tag(Tag::event(deleted.id))
        .custom_created_at(Timestamp::from(BASE + 6))
        .finalize(&k)
        .unwrap();
    assert!(matches!(
        store.save(&deletion).unwrap(),
        Saved::Stored { deleted: 1, .. }
    ));
    let Saved::Stored { replaced, .. } = store.save(&renamed).unwrap() else {
        panic!("the new profile wasn't stored");
    };
    assert_eq!(replaced, vec![profile.clone()]);
    // Retention removes events by id.
    assert_eq!(store.delete(&[pruned.id]).unwrap(), 1);
    assert!(s("plums").is_empty());
    assert!(s("orchard").is_empty());
    assert!(s("figs").is_empty());
    assert_eq!(s("keeper"), ids(&[&renamed]));
    assert_eq!(s("apples"), ids(&[&kept]));
    store.close();
    // Nothing of the removed events is left in the index.
    assert_eq!(word_entries(dir.path()), words_of(&[&kept, &renamed]));
}

#[test]
fn a_search_stops_at_its_limits_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let k = Keys::generate();
    let notes: Vec<Event> = (0..50)
        .map(|i| event(&k, 1, &format!("tea {i}"), BASE + i))
        .collect();
    store.save_many(&notes).unwrap();
    let f = Filter::new().search("tea");
    let walk = Limits {
        entries: 10,
        bodies: usize::MAX,
    };
    let (got, cut) = store
        .query_json_within(&f, &[], 100, walk, |_, _| true)
        .unwrap();
    assert!(cut);
    assert!(got.len() <= 10);
    let (got, cut) = store
        .query_json_within(&f, &[], 100, Limits::bodies(5), |_, _| true)
        .unwrap();
    assert!(cut);
    assert_eq!(got.len(), 5);
    let (got, cut) = store
        .query_json_within(&f, &[], 100, Limits::NONE, |_, _| true)
        .unwrap();
    assert!(!cut);
    assert_eq!(got.len(), 50);
}

#[test]
fn a_prefix_of_too_many_words_matches_only_itself() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let k = Keys::generate();
    let mut notes: Vec<Event> = (0..250)
        .map(|i| event(&k, 1, &format!("zed{i:03}"), BASE + i))
        .collect();
    let few: Vec<Event> = (0..3)
        .map(|i| event(&k, 1, &format!("qux{i}"), BASE + i))
        .collect();
    let itself = event(&k, 1, "zed", BASE);
    notes.extend(few.iter().cloned());
    notes.push(itself.clone());
    store.save_many(&notes).unwrap();
    assert_eq!(find(&store, &Filter::new().search("zed")), ids(&[&itself]));
    assert_eq!(find(&store, &Filter::new().search("qux")).len(), 3);
    assert_eq!(find(&store, &Filter::new().search("zed12")).len(), 10);
}

/// The schema 2 store 0.43.1 wrote (see tests/fixtures/schema2), copied
/// into `dir`, and the events it serves.
fn fixture(dir: &Path) -> Vec<Event> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema2");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::copy(here.join("data.mdb"), dir.join("data.mdb")).unwrap();
    std::fs::read_to_string(here.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| Event::from_json(l).unwrap())
        .collect()
}

/// Every event the fixture holds: those it serves, and the expired note it
/// keeps.
fn fixture_all(served: &[Event]) -> Vec<Event> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema2");
    let expired = std::fs::read_to_string(here.join("expired.json")).unwrap();
    let mut all = served.to_vec();
    all.push(Event::from_json(expired).unwrap());
    all
}

/// Whatever words the fixture's events hold, a search finds them.
fn fixture_searches(store: &Store, served: &[Event]) {
    for q in ["note", "note 1", "article", "hello", "nobody"] {
        let want: Vec<EventId> = served
            .iter()
            .filter(|e| Query::parse(q).matches(e))
            .map(|e| e.id)
            .collect();
        assert_eq!(find(store, &Filter::new().search(q)), want, "{q:?}");
    }
    assert!(!find(store, &Filter::new().search("note")).is_empty());
}

#[test]
fn the_upgrade_from_schema_2_builds_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let served = fixture(&live);
    let store = open(&live);
    fixture_searches(&store, &served);
    store.close();
    assert!(!torii_store::needs_upgrade(&live).unwrap());
    let all = fixture_all(&served);
    let all: Vec<&Event> = all.iter().collect();
    assert_eq!(word_entries(&live), words_of(&all));
}

#[test]
fn a_schema_3_store_without_the_index_builds_it_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let served = fixture(&live);
    open(&live).close();
    // As a schema 3 store from before search: no word index, nor the mark
    // that it is built.
    raw(&live, |w, words, meta| {
        // SAFETY: nothing else has the table open.
        unsafe { words.unwrap().remove(w).unwrap() };
        meta.delete(w, b"words_built").unwrap();
    });
    assert!(raw(&live, |_, words, _| words.is_none()));
    assert!(torii_store::needs_upgrade(&live).unwrap());
    let store = open(&live);
    fixture_searches(&store, &served);
    store.close();
    assert!(!torii_store::needs_upgrade(&live).unwrap());
    let all = fixture_all(&served);
    let all: Vec<&Event> = all.iter().collect();
    assert_eq!(word_entries(&live), words_of(&all));
    // A build cut short (the mark missing, the index partly there) runs
    // again and ends the same.
    raw(&live, |w, _, meta| {
        meta.delete(w, b"words_built").unwrap();
    });
    let store = open(&live);
    fixture_searches(&store, &served);
    store.close();
    assert_eq!(word_entries(&live), words_of(&all));
}
