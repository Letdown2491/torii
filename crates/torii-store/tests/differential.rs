//! Random events and random filters, checked against a plain in-memory model.
//! The model uses the same `Filter::match_event`, so this tests what the store
//! adds: index planning, the cursor merge, ordering, limits, replacement and
//! deletion.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;

use nostr::prelude::*;
use rand::rngs::StdRng;
use rand::seq::IndexedRandom;
use rand::{RngExt, SeedableRng};
use torii_store::{Cursor, Entry, Limits, Part, Saved, Store, expired};

const KINDS: [u16; 10] = [0, 1, 3, 5, 6, 7, 1059, 1111, 10002, 30023];
const BASE: u64 = 1_700_000_000;

#[derive(Default)]
struct Model {
    events: Vec<Event>,
}

impl Model {
    fn save(&mut self, ev: &Event) -> Saved {
        if self.events.iter().any(|e| e.id == ev.id) {
            return Saved::Duplicate;
        }
        let d = |e: &Event| {
            e.tags
                .iter()
                .find(|t| t.kind() == "d")
                .and_then(|t| t.content())
                .unwrap_or("")
                .to_string()
        };
        let values = |e: &Event, letter: &str| -> Vec<String> {
            e.tags
                .iter()
                .filter(|t| t.kind() == letter)
                .filter_map(|t| t.content().map(str::to_string))
                .collect()
        };
        // NIP-09, as a deletion's author would expect it.
        let names_by_address = |del: &Event, e: &Event| {
            (e.kind.is_replaceable() || e.kind.is_addressable())
                && e.pubkey == del.pubkey
                && e.created_at <= del.created_at
                && values(del, "a").iter().any(|a| {
                    let base = format!("{}:{}", e.kind.as_u16(), e.pubkey.to_hex());
                    *a == format!("{base}:{}", d(e)) || (e.kind.is_replaceable() && *a == base)
                })
        };
        if ev.kind == Kind::EventDeletion {
            let ids = values(ev, "e");
            let before = self.events.len();
            self.events.retain(|e| {
                !(e.pubkey == ev.pubkey
                    && e.kind != Kind::EventDeletion
                    && (ids.contains(&e.id.to_hex()) || names_by_address(ev, e)))
            });
            let deleted = before - self.events.len();
            self.events.push(ev.clone());
            return Saved::Stored {
                replaced: Vec::new(),
                deleted,
            };
        }
        let deleted = self.events.iter().any(|del| {
            del.kind == Kind::EventDeletion
                && del.pubkey == ev.pubkey
                && (values(del, "e").contains(&ev.id.to_hex()) || names_by_address(del, ev))
        });
        if deleted {
            return Saved::Deleted;
        }
        let mut replaced = Vec::new();
        if ev.kind.is_replaceable() || ev.kind.is_addressable() {
            let same = |o: &Event| {
                o.kind == ev.kind
                    && o.pubkey == ev.pubkey
                    && (!ev.kind.is_addressable() || d(o) == d(ev))
            };
            for o in self.events.iter().filter(|o| same(o)) {
                if o.created_at > ev.created_at || (o.created_at == ev.created_at && o.id < ev.id) {
                    return Saved::Superseded;
                }
                replaced.push(o.clone());
            }
            self.events.retain(|o| !same(o));
        }
        self.events.push(ev.clone());
        replaced.sort_by_key(|e| e.id);
        Saved::Stored {
            replaced,
            deleted: 0,
        }
    }

    fn query(&self, f: &Filter, limit: usize, keep: impl Fn(&Event) -> bool) -> Vec<EventId> {
        let now = Timestamp::now().as_secs();
        let mut hits: Vec<&Event> = self
            .events
            .iter()
            .filter(|e| f.match_event(e, MatchEventOptions::new()) && !expired(e, now) && keep(e))
            .collect();
        hits.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        hits.into_iter().take(limit).map(|e| e.id).collect()
    }
}

fn random_event(rng: &mut StdRng, keys: &[Keys], ids: &[EventId]) -> Event {
    let author = keys.choose(rng).unwrap();
    let kind = *KINDS.choose(rng).unwrap();
    let pk = |rng: &mut StdRng| keys.choose(rng).unwrap().public_key();
    let mut tags = Vec::new();
    match kind {
        3 => {
            for _ in 0..rng.random_range(1..6) {
                tags.push(Tag::public_key(pk(rng)));
            }
        }
        30023 => tags.push(Tag::identifier(
            ["x", "y", ""].choose(rng).unwrap().to_string(),
        )),
        5 => {
            for _ in 0..rng.random_range(0..3) {
                if let Some(id) = ids.choose(rng) {
                    tags.push(Tag::event(*id));
                }
            }
            if rng.random_bool(0.5) {
                // By address: mostly the author's own, in every form.
                let who = if rng.random_bool(0.8) {
                    author.public_key()
                } else {
                    pk(rng)
                };
                let coord = match rng.random_range(0..4) {
                    0 => format!(
                        "30023:{}:{}",
                        who.to_hex(),
                        ["x", "y", ""].choose(rng).unwrap()
                    ),
                    1 => format!("10002:{}:", who.to_hex()),
                    2 => format!("0:{}", who.to_hex()),
                    _ => format!("3:{}:", who.to_hex()),
                };
                tags.push(Tag::parse(["a", coord.as_str()]).unwrap());
            }
        }
        _ => {
            if rng.random_bool(0.5) {
                tags.push(Tag::public_key(pk(rng)));
            }
            if rng.random_bool(0.3) {
                // the same key twice must not confuse the index
                let p = pk(rng);
                tags.push(Tag::public_key(p));
                tags.push(Tag::public_key(p));
            }
            if rng.random_bool(0.4) && !ids.is_empty() {
                tags.push(Tag::event(*ids.choose(rng).unwrap()));
            }
        }
    }
    if rng.random_bool(0.3) {
        tags.push(Tag::hashtag(*["nostr", "rust", "Go"].choose(rng).unwrap()));
    }
    if rng.random_bool(0.05) {
        tags.push(Tag::expiration(Timestamp::from(BASE)));
    }
    if rng.random_bool(0.05) {
        tags.push(Tag::expiration(Timestamp::from(u64::MAX / 2)));
    }
    let ts = BASE + rng.random_range(0..300);
    EventBuilder::new(Kind::from(kind), "hi")
        .tags(tags)
        .custom_created_at(Timestamp::from(ts))
        .finalize(author)
        .unwrap()
}

fn random_filter(rng: &mut StdRng, keys: &[Keys], evs: &[Event]) -> Filter {
    let mut f = Filter::new();
    if rng.random_bool(0.1) {
        // Ids sharing a timestamp, half the time, so the tie order is tested.
        let pick = evs.choose(rng).unwrap();
        let mut ids: Vec<EventId> = (0..rng.random_range(1..4))
            .map(|_| evs.choose(rng).unwrap().id)
            .collect();
        if rng.random_bool(0.5) {
            ids.extend(
                evs.iter()
                    .filter(|e| e.created_at == pick.created_at)
                    .map(|e| e.id),
            );
        }
        f = f.ids(ids);
    }
    if rng.random_bool(0.4) {
        let a: Vec<PublicKey> = (0..rng.random_range(1..4))
            .map(|_| keys.choose(rng).unwrap().public_key())
            .collect();
        f = f.authors(a);
    }
    if rng.random_bool(0.5) {
        let k: Vec<Kind> = (0..rng.random_range(1..4))
            .map(|_| Kind::from(*KINDS.choose(rng).unwrap()))
            .collect();
        f = f.kinds(k);
    } else if rng.random_bool(0.05) {
        f.kinds = Some(BTreeSet::new());
    }
    if rng.random_bool(0.3) {
        let p: Vec<PublicKey> = (0..rng.random_range(1..3))
            .map(|_| keys.choose(rng).unwrap().public_key())
            .collect();
        f = f.pubkeys(p);
    }
    if rng.random_bool(0.15) {
        f = f.event(evs.choose(rng).unwrap().id);
    }
    if rng.random_bool(0.15) {
        f = f.hashtag(
            ["nostr", "rust", "Go", "none"]
                .choose(rng)
                .unwrap()
                .to_string(),
        );
    }
    if rng.random_bool(0.1) {
        f = f.identifier(["x", "y", ""].choose(rng).unwrap().to_string());
    }
    if rng.random_bool(0.3) {
        f = f.since(Timestamp::from(BASE + rng.random_range(0..300)));
    }
    if rng.random_bool(0.3) {
        f = f.until(Timestamp::from(BASE + rng.random_range(0..300)));
    }
    f
}

fn check(
    store: &Store,
    model: &Model,
    rng: &mut StdRng,
    keys: &[Keys],
    evs: &[Event],
    rounds: usize,
) {
    for _ in 0..rounds {
        let f = random_filter(rng, keys, evs);
        let limit = *[1, 3, 20, 10_000].choose(rng).unwrap();
        let got: Vec<EventId> = store
            .query(&f, limit, |_, _| true)
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(
            got,
            model.query(&f, limit, |_| true),
            "query {}",
            f.as_json()
        );

        let keep = |e: &Event| e.kind != Kind::Reaction;
        let got: Vec<EventId> = store
            .query(&f, limit, |e, _| keep(e))
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(
            got,
            model.query(&f, limit, keep),
            "query with keep {}",
            f.as_json()
        );

        assert_eq!(
            store.count(&f).unwrap(),
            model.query(&f, usize::MAX, |_| true).len(),
            "count {}",
            f.as_json()
        );

        // Parts that cover what `keep` accepts give the same answer: some
        // authors through their own index, and a set of ids through the
        // filter's, as scope asks for a member's follows and threads.
        let n = rng.random_range(0..keys.len());
        let some: HashSet<PublicKey> = keys.sample(rng, n).map(|k| k.public_key()).collect();
        let picked: HashSet<EventId> = evs.sample(rng, 40).map(|e| e.id).collect();
        let mut parts = Vec::new();
        let authors: Vec<PublicKey> = match &f.authors {
            Some(a) => a.iter().filter(|p| some.contains(p)).copied().collect(),
            None => some.iter().copied().collect(),
        };
        if authors.is_empty() {
            // Nothing to add: only the ids part covers `keep`.
        } else if rng.random_bool(0.2) {
            // Broader than the filter: any author. The filter still decides.
            let mut g = f.clone();
            g.authors = None;
            parts.push(Part::new(g));
        } else if rng.random_bool(0.5) {
            // Through each author's own index. Set, not `.authors()`: the
            // builder adds to the filter's own.
            let mut g = f.clone();
            g.authors = Some(authors.into_iter().collect());
            parts.push(Part::new(g));
        } else {
            // Through the filter's index, passing over other authors.
            parts.push(Part {
                filter: f.clone(),
                authors: Some(Arc::new(authors.into_iter().collect())),
                ids: None,
            });
        }
        parts.push(Part {
            filter: f.clone(),
            authors: None,
            ids: Some(Arc::new(picked.clone())),
        });
        let keep = |e: &Event| some.contains(&e.pubkey) || picked.contains(&e.id);
        let (got, _) = store
            .query_ids(&f, &parts, limit, Limits::NONE, |_| None, |e, _| keep(e))
            .unwrap();
        let got: Vec<EventId> = got
            .iter()
            .map(|(_, id)| EventId::from_byte_array(*id))
            .collect();
        let want = model.query(&f, limit, keep);
        assert_eq!(got, want, "query by parts {}", f.as_json());

        // The same from the index where it shows enough: a judge that
        // decides what it can from the entry, and now and then declines to,
        // must agree with `keep` on the bodies.
        let shy = rng.random_range(0..3u8);
        let judge = |e: &Entry| {
            if shy > 0 && e.id().as_bytes()[0] % 3 < shy - 1 {
                return None;
            }
            if picked.contains(&e.id()) {
                return Some(true);
            }
            e.author.map(|a| some.contains(&a))
        };
        let (got, _) = store
            .query_ids(&f, &parts, limit, Limits::NONE, judge, |e, _| keep(e))
            .unwrap();
        let got: Vec<EventId> = got
            .iter()
            .map(|(_, id)| EventId::from_byte_array(*id))
            .collect();
        assert_eq!(got, want, "query by parts, from the index {}", f.as_json());
        let (n, cut) = store
            .count_within(&f, &parts, Limits::NONE, judge, |e, _| keep(e))
            .unwrap();
        assert_eq!(
            (n, cut),
            (model.query(&f, usize::MAX, keep).len(), false),
            "count by parts, from the index {}",
            f.as_json()
        );
    }
}

#[test]
fn matches_the_model() {
    let mut rng = StdRng::seed_from_u64(7);
    let keys: Vec<Keys> = (0..8).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    let mut model = Model::default();

    let mut evs: Vec<Event> = Vec::new();
    let (mut refused, mut removed) = (0, 0);
    for _ in 0..1500 {
        let ids: Vec<EventId> = evs.iter().map(|e| e.id).collect();
        let ev = random_event(&mut rng, &keys, &ids);
        let mut got = store.save(&ev).unwrap();
        if let Saved::Stored { replaced, deleted } = &mut got {
            replaced.sort_by_key(|e| e.id);
            removed += *deleted;
        }
        if got == Saved::Deleted {
            refused += 1;
        }
        assert_eq!(got, model.save(&ev));
        evs.push(ev);
    }
    assert!(
        refused > 0 && removed > 0,
        "no deletion was tested ({refused} refused, {removed} removed)"
    );
    // Re-saving is a duplicate (or superseded, if it was replaced since).
    for ev in evs.sample(&mut rng, 50) {
        assert_eq!(store.save(ev).unwrap(), model.save(ev));
    }
    check(&store, &model, &mut rng, &keys, &evs, 600);

    // Delete a fifth, including some ids that are already gone.
    let doomed: Vec<EventId> = evs.sample(&mut rng, 300).map(|e| e.id).collect();
    let present = doomed
        .iter()
        .filter(|id| model.events.iter().any(|e| e.id == **id))
        .count();
    assert_eq!(store.delete(&doomed).unwrap(), present);
    model.events.retain(|e| !doomed.contains(&e.id));
    check(&store, &model, &mut rng, &keys, &evs, 600);

    // The retention page agrees with a kind + until query.
    for _ in 0..50 {
        let kind = Kind::from(*KINDS.choose(&mut rng).unwrap());
        let until = Timestamp::from(BASE + rng.random_range(0..300));
        let page = store.kind_page(kind, Cursor::Until(until), 25).unwrap();
        let mut want: Vec<&Event> = model
            .events
            .iter()
            .filter(|e| e.kind == kind && e.created_at <= until)
            .collect();
        want.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        let want: Vec<(EventId, PublicKey, Timestamp)> = want
            .iter()
            .take(25)
            .map(|e| (e.id, e.pubkey, e.created_at))
            .collect();
        let got: Vec<(EventId, PublicKey, Timestamp)> = page
            .iter()
            .map(|s| (s.id, s.pubkey, s.created_at))
            .collect();
        assert_eq!(got, want);
    }

    // Everything survives a close and reopen.
    store.close();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    check(&store, &model, &mut rng, &keys, &evs, 200);
}

#[test]
fn compacted_copy_holds_the_same_events() {
    let mut rng = StdRng::seed_from_u64(11);
    let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("live"), 1 << 30).unwrap();
    let evs: Vec<Event> = (0..400)
        .map(|_| random_event(&mut rng, &keys, &[]))
        .collect();
    store.save_many(&evs).unwrap();
    let ids: Vec<EventId> = evs.iter().take(200).map(|e| e.id).collect();
    store.delete(&ids).unwrap();
    assert!(store.used_bytes().unwrap() <= store.file_bytes().unwrap());

    let copy_dir = dir.path().join("copy");
    store.copy_compact_to(&copy_dir).unwrap();
    let all = Filter::new();
    let live: Vec<EventId> = store
        .query(&all, usize::MAX, |_, _| true)
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    let copy = Store::open(&copy_dir, 1 << 30).unwrap();
    let copied: Vec<EventId> = copy
        .query(&all, usize::MAX, |_, _| true)
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(live, copied);
    assert!(!live.is_empty());
}

/// Write `evs` as 0.42 and 0.43 kept them: schema 2, everything keyed by
/// event id. A copy of that layout, so an upgrade can be tested on stores
/// of any content; the fixture in tests/fixtures/schema2 was written by
/// 0.43.1's own store code, and checks this copy.
fn write_schema_2(dir: &Path, evs: &[Event]) {
    use sha2::{Digest, Sha256};
    std::fs::create_dir_all(dir).unwrap();
    let env = unsafe {
        heed::EnvOpenOptions::new()
            .map_size(1 << 30)
            .max_dbs(16)
            .open(dir)
            .unwrap()
    };
    let tag_key = |letter: u8, value: &str| -> Vec<u8> {
        let raw = (value.len() == 64
            && value
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| EventId::from_hex(value).unwrap().to_bytes());
        match raw {
            Some(raw) => [&[letter, 0][..], &raw].concat(),
            None => [&[letter, 1][..], &Sha256::digest(value.as_bytes())[..]].concat(),
        }
    };
    let w = env.write_txn().unwrap();
    env.create_databases_and_commit(w, |o, w| -> heed::Result<_> {
        let names = [
            "meta",
            "events",
            "created",
            "kinds",
            "authors",
            "author_kinds",
            "tags",
            "expiry",
            "addr",
        ];
        let mut t: Vec<heed::Database<heed::types::Bytes, heed::types::Bytes>> = Vec::new();
        for n in names {
            t.push(o.create_database(w, Some(n))?);
        }
        let [
            meta,
            events,
            created,
            kinds,
            authors,
            author_kinds,
            tags,
            expiry,
            addr,
        ] = t[..]
        else {
            unreachable!()
        };
        for ev in evs {
            let id = ev.id.to_bytes();
            let ts = (u64::MAX - ev.created_at.as_secs()).to_be_bytes();
            let k = ev.kind.as_u16().to_be_bytes();
            let pk = ev.pubkey.to_bytes();
            let c = |p: &[&[u8]]| p.concat();
            events.put(w, &id, ev.as_json().as_bytes())?;
            created.put(w, &c(&[&ts, &id]), &[])?;
            kinds.put(w, &c(&[&k, &ts, &id]), &pk)?;
            authors.put(w, &c(&[&pk, &ts, &id]), &k)?;
            author_kinds.put(w, &c(&[&pk, &k, &ts, &id]), &[])?;
            let tag = |name: &str| {
                ev.tags
                    .iter()
                    .find(|t| t.kind() == name)
                    .and_then(|t| t.content())
            };
            if let Some(exp) = tag("expiration").and_then(|v| v.parse::<u64>().ok()) {
                expiry.put(w, &id, &c(&[&exp.to_be_bytes(), &k]))?;
            }
            if ev.kind.is_addressable() {
                let d = Sha256::digest(tag("d").unwrap_or("").as_bytes());
                addr.put(w, &c(&[&pk, &k, &d, &ts, &id]), &[])?;
            }
            if ev.kind != Kind::ContactList {
                let mut seen = HashSet::new();
                for t in ev.tags.iter() {
                    if let (Some(letter), Some(value)) = (t.single_letter_tag(), t.content()) {
                        let tk = tag_key(letter.as_byte(), value);
                        if seen.insert(tk.clone()) {
                            tags.put(w, &c(&[&tk, &ts, &id]), &k)?;
                        }
                    }
                }
            }
        }
        meta.put(w, b"schema", &2u32.to_be_bytes())?;
        Ok(heed::CommitOrAbort::<_, ()>::Commit(()))
    })
    .unwrap();
    env.prepare_for_closing().wait();
}

/// Turn a schema 2 store into what 0.39 to 0.41 left: schema 1, without
/// the expiry and address indexes.
fn make_schema_1(dir: &Path) {
    let env = unsafe { heed::EnvOpenOptions::new().max_dbs(16).open(dir).unwrap() };
    let w = env.write_txn().unwrap();
    env.create_databases_and_commit(w, |o, w| -> heed::Result<_> {
        type Db<'a> = heed::Database<'a, heed::types::Bytes, heed::types::Bytes>;
        for name in ["expiry", "addr"] {
            let db: Db = o.create_database(w, Some(name))?;
            db.clear(w)?;
        }
        let meta: Db = o.create_database(w, Some("meta"))?;
        meta.put(w, b"schema", &1u32.to_be_bytes())?;
        Ok(heed::CommitOrAbort::<_, ()>::Commit(()))
    })
    .unwrap();
    env.prepare_for_closing().wait();
}

/// The schema 2 store 0.43.1 wrote (see tests/fixtures/schema2), copied
/// into `dir`, and the events it serves, newest first.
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

fn fixture_key(n: u8) -> Keys {
    Keys::parse(&format!("{n}{n}").repeat(32)).unwrap()
}

fn ids_of(evs: &[Event]) -> Vec<EventId> {
    evs.iter().map(|e| e.id).collect()
}

/// What any upgraded copy of the fixture must still do.
fn fixture_works(store: &Store, served: &[Event]) {
    let all = store
        .query(&Filter::new(), usize::MAX, |_, _| true)
        .unwrap();
    assert_eq!(
        ids_of(&all),
        ids_of(served),
        "the events or their order changed"
    );
    for (got, want) in all.iter().zip(served) {
        assert_eq!(got.as_json(), want.as_json());
    }
    let model = Model {
        events: served.to_vec(),
    };
    let keys: Vec<Keys> = (1..=3).map(fixture_key).collect();
    let mut rng = StdRng::seed_from_u64(41);
    check(store, &model, &mut rng, &keys, served, 200);
    // The expired note is kept, hidden, and found by the sweep.
    let expired = Event::from_json(
        std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema2/expired.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(store.get(&expired.id).unwrap().is_some());
    assert!(
        store
            .query(&Filter::new().id(expired.id), 1, |_, _| true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.expired_ids(Timestamp::now().as_secs()).unwrap(),
        vec![expired.id]
    );
    // Every event is a duplicate now, or superseded.
    for ev in served {
        assert_eq!(store.save(ev).unwrap(), Saved::Duplicate);
    }
    // Replacement still finds the stored versions: a's profile and b's
    // article x.
    let (a, b) = (fixture_key(1), fixture_key(2));
    let old_profile = EventBuilder::new(Kind::Metadata, "{}")
        .custom_created_at(Timestamp::from(1_767_000_000))
        .finalize(&a)
        .unwrap();
    assert_eq!(store.save(&old_profile).unwrap(), Saved::Superseded);
    let article = EventBuilder::new(Kind::LongFormTextNote, "article x, again")
        .tag(Tag::identifier("x"))
        .custom_created_at(Timestamp::from(1_767_000_100))
        .finalize(&b)
        .unwrap();
    let Saved::Stored { replaced, .. } = store.save(&article).unwrap() else {
        panic!("the new version wasn't stored");
    };
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].content, "article x 5");
    // The article b deleted by address stays deleted.
    let y = EventBuilder::new(Kind::LongFormTextNote, "article y, again")
        .tag(Tag::identifier("y"))
        .custom_created_at(Timestamp::from(1_767_000_006))
        .finalize(&b)
        .unwrap();
    assert_eq!(store.save(&y).unwrap(), Saved::Deleted);
}

#[test]
fn a_schema_2_store_written_by_0_43_is_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let served = fixture(&live);
    assert!(torii_store::needs_upgrade(&live).unwrap());
    let store = Store::open(&live, 1 << 30).unwrap();
    assert!(!sibling_exists(&live), "the upgrade left its copy behind");
    fixture_works(&store, &served);
    store.close();
    // Once upgraded, it opens as it is.
    assert!(!torii_store::needs_upgrade(&live).unwrap());
    let store = Store::open(&live, 1 << 30).unwrap();
    // The expired note isn't counted, and b's new article replaced one.
    assert_eq!(store.count(&Filter::new()).unwrap(), served.len());
}

#[test]
fn a_schema_1_store_is_upgraded_too() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let served = fixture(&live);
    make_schema_1(&live);
    assert!(torii_store::needs_upgrade(&live).unwrap());
    let store = Store::open(&live, 1 << 30).unwrap();
    fixture_works(&store, &served);
}

#[test]
fn an_older_store_of_any_content_upgrades_to_the_same_answers() {
    let mut rng = StdRng::seed_from_u64(23);
    let keys: Vec<Keys> = (0..8).map(|_| Keys::generate()).collect();
    let mut model = Model::default();
    let mut evs: Vec<Event> = Vec::new();
    for _ in 0..1500 {
        let ids: Vec<EventId> = evs.iter().map(|e| e.id).collect();
        let ev = random_event(&mut rng, &keys, &ids);
        model.save(&ev);
        evs.push(ev);
    }
    for schema in [2, 1] {
        let dir = tempfile::tempdir().unwrap();
        write_schema_2(dir.path(), &model.events);
        if schema == 1 {
            make_schema_1(dir.path());
        }
        let store = Store::open(dir.path(), 1 << 30).unwrap();
        let mut model = Model {
            events: model.events.clone(),
        };
        let mut rng = StdRng::seed_from_u64(24);
        check(&store, &model, &mut rng, &keys, &evs, 300);
        // Replacement, deletion and refusal go on as before.
        let mut more = evs.clone();
        for _ in 0..500 {
            let ids: Vec<EventId> = more.iter().map(|e| e.id).collect();
            let ev = random_event(&mut rng, &keys, &ids);
            let mut got = store.save(&ev).unwrap();
            if let Saved::Stored { replaced, .. } = &mut got {
                replaced.sort_by_key(|e| e.id);
            }
            assert_eq!(got, model.save(&ev), "schema {schema}");
            more.push(ev);
        }
        check(&store, &model, &mut rng, &keys, &more, 300);
    }
}

fn sibling_exists(dir: &Path) -> bool {
    ["compact", "old"].iter().any(|s| {
        let mut p = dir.as_os_str().to_os_string();
        p.push(".");
        p.push(s);
        Path::new(&p).exists()
    })
}

fn sibling(dir: &Path, suffix: &str) -> std::path::PathBuf {
    let mut p = dir.as_os_str().to_os_string();
    p.push(".");
    p.push(suffix);
    p.into()
}

#[test]
fn an_upgrade_without_room_says_so_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let served = fixture(&live);
    let before = std::fs::read(live.join("data.mdb")).unwrap();
    // A map too small for the new copy.
    let err = Store::open(&live, 1 << 16).err().expect("the upgrade fit");
    assert!(matches!(err, torii_store::Error::UpgradeFull), "{err}");
    assert!(err.to_string().contains("map_size_gb"), "{err}");
    assert_eq!(
        std::fs::read(live.join("data.mdb")).unwrap(),
        before,
        "the old store changed"
    );
    assert!(!sibling_exists(&live), "the failed copy was left behind");
    assert!(torii_store::needs_upgrade(&live).unwrap());
    // With room, the same store upgrades and keeps its events.
    let store = Store::open(&live, 1 << 26).unwrap();
    fixture_works(&store, &served);
}

#[test]
fn an_interrupted_upgrade_is_started_again_or_finished() {
    let dir = tempfile::tempdir().unwrap();
    // Cut off while copying: a half-written copy beside the old store.
    let live = dir.path().join("a");
    let served = fixture(&live);
    std::fs::create_dir_all(sibling(&live, "compact")).unwrap();
    std::fs::write(sibling(&live, "compact").join("data.mdb"), b"half a copy").unwrap();
    let store = Store::open(&live, 1 << 30).unwrap();
    fixture_works(&store, &served);
    store.close();
    assert!(!sibling_exists(&live));

    // Cut off between the two renames: only the old store, set aside.
    let live = dir.path().join("b");
    let served = fixture(&sibling(&live, "old"));
    assert!(torii_store::needs_upgrade(&live).unwrap());
    let store = Store::open(&live, 1 << 30).unwrap();
    fixture_works(&store, &served);
    store.close();

    // Cut off after the swap, before the old store was removed: the new
    // one stays.
    let live = dir.path().join("c");
    let served = fixture(&live);
    Store::open(&live, 1 << 30).unwrap().close();
    fixture(&sibling(&live, "old"));
    assert!(!torii_store::needs_upgrade(&live).unwrap());
    assert!(!sibling_exists(&live), "the old store wasn't cleared away");
    let store = Store::open(&live, 1 << 30).unwrap();
    assert_eq!(
        ids_of(
            &store
                .query(&Filter::new(), usize::MAX, |_, _| true)
                .unwrap()
        ),
        ids_of(&served)
    );
}

/// Events of one second whose ids share their first four bytes, which is
/// as much as index keys hold: found by hashing unsigned events until two
/// collide, then signing those two.
fn colliding_pair(keys: &Keys, at: Timestamp) -> (Event, Event) {
    let mut seen: std::collections::HashMap<[u8; 4], UnsignedEvent> = Default::default();
    for i in 0u64.. {
        let mut u = EventBuilder::new(Kind::TextNote, format!("grind {i}"))
            .custom_created_at(at)
            .finalize_unsigned(keys.public_key());
        let id = u.id();
        let pfx: [u8; 4] = id.as_bytes()[..4].try_into().unwrap();
        if let Some(other) = seen.remove(&pfx) {
            let (a, b) = (other.finalize(keys).unwrap(), u.finalize(keys).unwrap());
            return (a, b);
        }
        seen.insert(pfx, u);
    }
    unreachable!()
}

#[test]
fn ties_come_in_id_order_even_when_ids_share_a_prefix() {
    let keys = Keys::generate();
    let at = Timestamp::from(BASE);
    let (x, y) = colliding_pair(&keys, at);
    let (lo, hi) = if x.id < y.id { (x, y) } else { (y, x) };
    let mut crowd: Vec<Event> = (0..8)
        .map(|i| {
            EventBuilder::new(Kind::TextNote, format!("same second {i}"))
                .custom_created_at(at)
                .finalize(&keys)
                .unwrap()
        })
        .collect();
    let older = EventBuilder::new(Kind::TextNote, "older")
        .custom_created_at(Timestamp::from(BASE - 1))
        .finalize(&keys)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    // The higher id first, so it has the lower serial: index order alone
    // would put it first.
    store.save(&hi).unwrap();
    store.save_many(&crowd).unwrap();
    store.save(&lo).unwrap();
    store.save(&older).unwrap();
    crowd.extend([lo.clone(), hi.clone()]);
    crowd.sort_by_key(|e| e.id);
    let mut want = ids_of(&crowd);
    want.push(older.id);

    let f = Filter::new().kind(Kind::TextNote);
    for limit in 1..=want.len() {
        let got = store.query(&f, limit, |_, _| true).unwrap();
        assert_eq!(ids_of(&got), want[..limit], "limit {limit}");
        let (got, _) = store
            .query_ids(&f, &[], limit, Limits::NONE, |_| Some(true), |_, _| true)
            .unwrap();
        let got: Vec<EventId> = got
            .iter()
            .map(|(_, id)| EventId::from_byte_array(*id))
            .collect();
        assert_eq!(got, want[..limit], "ids from the index, limit {limit}");
    }
    // Through another index, and through several cursors at once.
    let by_author = Filter::new().author(keys.public_key());
    let got = store.query(&by_author, usize::MAX, |_, _| true).unwrap();
    assert_eq!(ids_of(&got), want);
    let part = Part {
        filter: f.clone(),
        authors: None,
        ids: Some(Arc::new([lo.id, hi.id].into())),
    };
    let (got, _) = store
        .query_ids(&f, &[part], 10, Limits::NONE, |_| None, |_, _| true)
        .unwrap();
    let got: Vec<EventId> = got
        .iter()
        .map(|(_, id)| EventId::from_byte_array(*id))
        .collect();
    assert_eq!(got, vec![lo.id, hi.id], "an id part");
    assert_eq!(store.count(&f).unwrap(), want.len());
    // Retention's pages, one event at a time, cross the pair in order.
    let mut seen = Vec::new();
    let mut from = Cursor::Until(at);
    while let Some(last) = store.kind_page(Kind::TextNote, from, 1).unwrap().pop() {
        seen.push(last.id);
        from = Cursor::After(last);
    }
    assert_eq!(seen, want);
    // Deleting the lower one leaves the higher in its place.
    store.delete(&[lo.id]).unwrap();
    let got = store.query(&f, usize::MAX, |_, _| true).unwrap();
    want.retain(|id| *id != lo.id);
    assert_eq!(ids_of(&got), want);
}

#[test]
fn filters_naming_authors_without_kinds_walk_every_kind() {
    let keys = Keys::generate();
    let other = Keys::generate();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    let mut mine = Vec::new();
    for (i, kind) in [0u16, 1, 7, 1, 30023, 3, 1, 65535, 7]
        .into_iter()
        .enumerate()
    {
        let mut b = EventBuilder::new(Kind::from(kind), format!("{i}"))
            .custom_created_at(Timestamp::from(BASE + i as u64));
        if kind == 30023 {
            b = b.tag(Tag::identifier("d"));
        }
        mine.push(b.finalize(&keys).unwrap());
        let theirs = EventBuilder::new(Kind::from(kind), "theirs")
            .custom_created_at(Timestamp::from(BASE + i as u64))
            .finalize(&other)
            .unwrap();
        store.save(&theirs).unwrap();
    }
    store.save_many(&mine).unwrap();
    mine.reverse();
    let f = Filter::new().author(keys.public_key());
    assert_eq!(
        ids_of(&store.query(&f, usize::MAX, |_, _| true).unwrap()),
        ids_of(&mine)
    );
    assert_eq!(store.count(&f).unwrap(), mine.len());
    let f = f
        .since(Timestamp::from(BASE + 2))
        .until(Timestamp::from(BASE + 6));
    assert_eq!(
        ids_of(&store.query(&f, usize::MAX, |_, _| true).unwrap()),
        ids_of(&mine[2..7])
    );
}

#[test]
fn refuses_another_schema() {
    let dir = tempfile::tempdir().unwrap();
    Store::open(dir.path(), 1 << 20).unwrap().close();
    {
        let env = unsafe {
            heed::EnvOpenOptions::new()
                .max_dbs(8)
                .open(dir.path())
                .unwrap()
        };
        let w = env.write_txn().unwrap();
        env.create_databases_and_commit(w, |o, w| -> heed::Result<_> {
            let meta: heed::Database<heed::types::Bytes, heed::types::Bytes> =
                o.create_database(w, Some("meta"))?;
            meta.put(w, b"schema", &99u32.to_be_bytes())?;
            Ok(heed::CommitOrAbort::<_, ()>::Commit(()))
        })
        .unwrap();
        env.prepare_for_closing().wait();
    }
    assert!(matches!(
        Store::open(dir.path(), 1 << 20),
        Err(torii_store::Error::Schema(99))
    ));
}

#[test]
fn kind_pages_walk_past_a_crowd_of_same_second_events() {
    let keys = Keys::generate();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    // 25 events in one second, more than a page, then 5 older ones.
    let mut evs: Vec<Event> = (0..25)
        .map(|i| {
            EventBuilder::new(Kind::TextNote, format!("same {i}"))
                .custom_created_at(Timestamp::from(BASE))
                .finalize(&keys)
                .unwrap()
        })
        .collect();
    evs.extend((1..=5).map(|i| {
        EventBuilder::new(Kind::TextNote, "older")
            .custom_created_at(Timestamp::from(BASE - i))
            .finalize(&keys)
            .unwrap()
    }));
    store.save_many(&evs).unwrap();

    let mut seen = Vec::new();
    let mut from = Cursor::Until(Timestamp::from(BASE));
    loop {
        let page = store.kind_page(Kind::TextNote, from, 10).unwrap();
        let Some(last) = page.last().copied() else {
            break;
        };
        seen.extend(page.iter().map(|s| s.id));
        from = Cursor::After(last);
    }
    let mut want: Vec<&Event> = evs.iter().collect();
    want.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
    assert_eq!(seen, want.iter().map(|e| e.id).collect::<Vec<_>>());
}

#[test]
fn compacts_in_place_and_keeps_working() {
    let mut rng = StdRng::seed_from_u64(3);
    let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let store = Store::open(&live, 1 << 30).unwrap();
    let evs: Vec<Event> = (0..3000)
        .map(|_| random_event(&mut rng, &keys, &[]))
        .collect();
    store.save_many(&evs).unwrap();
    let doomed: Vec<EventId> = evs.iter().skip(300).map(|e| e.id).collect();
    store.delete(&doomed).unwrap();

    let all = Filter::new();
    let ids = |s: &Store| -> Vec<EventId> {
        s.query(&all, usize::MAX, |_, _| true)
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect()
    };
    let before_ids = ids(&store);
    assert_eq!(
        store.compact(u64::MAX, 0.0).unwrap(),
        None,
        "below the size floor"
    );
    let (before, after) = store
        .compact(0, 0.3)
        .unwrap()
        .expect("most pages are free: it should compact");
    assert!(after < before, "{after} >= {before}");
    assert_eq!(ids(&store), before_ids);
    assert!(!dir.path().join("store.old").exists() && !dir.path().join("store.compact").exists());

    // Writes land in the new file and survive a reopen.
    let more = random_event(&mut rng, &keys, &[]);
    store.save(&more).unwrap();
    store.close();
    let store = Store::open(&live, 1 << 30).unwrap();
    assert!(store.get(&more.id).unwrap().is_some());
    assert_eq!(ids(&store).len(), before_ids.len() + 1);
}

#[test]
fn an_interrupted_swap_is_undone_on_open() {
    let keys = Keys::generate();
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let ev = EventBuilder::new(Kind::TextNote, "survivor")
        .finalize(&keys)
        .unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    store.save(&ev).unwrap();
    store.close();
    // A crash between the two renames: the original sits at store.old, the
    // live path is missing, and a half-written copy is left behind.
    std::fs::rename(&live, dir.path().join("store.old")).unwrap();
    std::fs::create_dir_all(dir.path().join("store.compact")).unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    assert!(store.get(&ev.id).unwrap().is_some());
    assert!(!dir.path().join("store.old").exists() && !dir.path().join("store.compact").exists());
}

/// A crash after both renames leaves the copy live and the original at
/// store.old. A copy that opens but is empty, when the original wasn't, is
/// no copy: the original is put back rather than deleted.
#[test]
fn an_empty_copy_never_replaces_a_store_with_events() {
    let keys = Keys::generate();
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let ev = EventBuilder::new(Kind::TextNote, "survivor")
        .finalize(&keys)
        .unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    store.save(&ev).unwrap();
    store.close();
    let empty = dir.path().join("empty");
    Store::open(&empty, 1 << 24).unwrap().close();
    std::fs::rename(&live, dir.path().join("store.old")).unwrap();
    std::fs::rename(&empty, &live).unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    assert!(
        store.get(&ev.id).unwrap().is_some(),
        "the empty copy was kept"
    );
    assert!(!dir.path().join("store.old").exists());
    store.close();

    // A good copy is kept: here the original itself, copied.
    let copy = dir.path().join("copy");
    Store::open(&live, 1 << 24)
        .unwrap()
        .copy_compact_to(&copy)
        .unwrap();
    std::fs::rename(&live, dir.path().join("store.old")).unwrap();
    std::fs::rename(&copy, &live).unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    assert!(store.get(&ev.id).unwrap().is_some());
    assert!(!dir.path().join("store.old").exists());
}

#[test]
fn concurrent_saves_share_commits_and_each_get_their_own_answer() {
    let mut rng = StdRng::seed_from_u64(23);
    let keys: Vec<Keys> = (0..6).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    // Plain notes only, so the answer for each save doesn't depend on order.
    let evs: Vec<Event> = (0..800)
        .map(|i| {
            EventBuilder::new(Kind::TextNote, format!("note {i}"))
                .custom_created_at(Timestamp::from(BASE + rng.random_range(0..300)))
                .finalize(keys.choose(&mut rng).unwrap())
                .unwrap()
        })
        .collect();
    // 16 threads each save every event, so every event is saved 16 times at
    // once: exactly one save may store it, the rest must be duplicates.
    let stored = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for t in 0..16 {
            let (store, evs, stored) = (&store, &evs, &stored);
            s.spawn(move || {
                for i in 0..evs.len() {
                    let ev = &evs[(i + t * 50) % evs.len()];
                    match store.save(ev).unwrap() {
                        Saved::Stored { replaced, .. } => {
                            assert!(replaced.is_empty());
                            stored.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Saved::Duplicate => {}
                        Saved::Superseded | Saved::Deleted => panic!("a note can't be superseded"),
                    }
                }
            });
        }
    });
    assert_eq!(stored.into_inner(), evs.len());
    let all = store
        .query(&Filter::new(), usize::MAX, |_, _| true)
        .unwrap();
    let want: BTreeSet<EventId> = evs.iter().map(|e| e.id).collect();
    assert_eq!(all.iter().map(|e| e.id).collect::<BTreeSet<_>>(), want);
}

#[test]
fn saves_that_wait_and_saves_with_callbacks_share_commits() {
    let mut rng = StdRng::seed_from_u64(29);
    let keys: Vec<Keys> = (0..6).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 30).unwrap();
    let evs: Vec<Event> = (0..600)
        .map(|i| {
            EventBuilder::new(Kind::TextNote, format!("note {i}"))
                .custom_created_at(Timestamp::from(BASE + rng.random_range(0..300)))
                .finalize(keys.choose(&mut rng).unwrap())
                .unwrap()
        })
        .collect();
    // Eight threads save every event and wait; eight more queue every event
    // with a callback, committing the queue when told to. Every save gets
    // one answer, and each event is stored exactly once.
    let (tx, rx) = std::sync::mpsc::channel::<Saved>();
    let stored = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for t in 0..16 {
            let (store, evs, stored, tx) = (&store, &evs, &stored, tx.clone());
            s.spawn(move || {
                for i in 0..evs.len() {
                    let ev = &evs[(i + t * 40) % evs.len()];
                    if t % 2 == 0 {
                        if matches!(store.save(ev).unwrap(), Saved::Stored { .. }) {
                            stored.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    } else {
                        let tx = tx.clone();
                        if store.save_then(ev, move |r| tx.send(r.unwrap()).unwrap()) {
                            store.commit_queued();
                        }
                    }
                }
            });
        }
    });
    drop(tx);
    let answers: Vec<Saved> = rx.iter().collect();
    assert_eq!(
        answers.len(),
        8 * evs.len(),
        "every callback is answered once"
    );
    let by_callback = answers
        .iter()
        .filter(|s| matches!(s, Saved::Stored { .. }))
        .count();
    assert_eq!(stored.into_inner() + by_callback, evs.len());
    let all = store
        .query(&Filter::new(), usize::MAX, |_, _| true)
        .unwrap();
    assert_eq!(all.len(), evs.len());
}

#[test]
fn a_full_store_says_so_and_recovers_with_a_larger_map() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 20).unwrap();
    let keys = Keys::generate();
    let mut saved = Vec::new();
    let err = loop {
        let ev = EventBuilder::new(Kind::TextNote, "x".repeat(2000))
            .custom_created_at(Timestamp::from(1_700_000_000 + saved.len() as u64))
            .finalize(&keys)
            .unwrap();
        match store.save(&ev) {
            Ok(_) => saved.push(ev.id),
            Err(e) => break e,
        }
        assert!(saved.len() < 10_000, "a 1 MB store never filled");
    };
    assert!(err.is_full(), "expected MDB_MAP_FULL, got {err}");
    // In a full LMDB even a delete fails (it writes new pages first): this
    // is why torii prunes at 90% of the map and stops fetching at 95%. The
    // way out once it happens is a larger map_size_gb and a restart.
    store.close();
    let store = Store::open(dir.path(), 4 << 20).unwrap();
    assert_eq!(
        store.delete(&saved[..saved.len() / 2]).unwrap(),
        saved.len() / 2
    );
    let ev = EventBuilder::new(Kind::TextNote, "after")
        .finalize(&keys)
        .unwrap();
    assert!(matches!(store.save(&ev), Ok(Saved::Stored { .. })));
}

#[test]
fn writes_during_compaction_go_on_and_are_kept() {
    let mut rng = StdRng::seed_from_u64(29);
    let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let store = Store::open(&live, 1 << 30).unwrap();
    let evs: Vec<Event> = (0..20_000)
        .map(|_| random_event(&mut rng, &keys, &[]))
        .collect();
    store.save_many(&evs).unwrap();
    let doomed: Vec<EventId> = evs.iter().skip(2_000).map(|e| e.id).collect();
    store.delete(&doomed).unwrap();

    // Save and delete from another thread while the copy runs.
    let during: Vec<Event> = (0..3_000)
        .map(|i| {
            EventBuilder::new(Kind::TextNote, format!("during {i}"))
                .custom_created_at(Timestamp::from(BASE + i))
                .finalize(&keys[0])
                .unwrap()
        })
        .collect();
    let gone = evs[0].id;
    let compacted = std::thread::scope(|s| {
        let writer = s.spawn(|| {
            for ev in &during {
                store.save(ev).unwrap();
            }
            store.delete(&[gone]).unwrap();
        });
        let r = store.compact(0, 0.3).unwrap();
        writer.join().unwrap();
        r
    });
    assert!(compacted.is_some(), "it should have compacted");
    // Whatever order they ran in, every write is there after the swap.
    for ev in &during {
        assert!(
            store.get(&ev.id).unwrap().is_some(),
            "a save made during compaction was lost"
        );
    }
    assert!(
        store.get(&gone).unwrap().is_none(),
        "a delete made during compaction was lost"
    );
    assert!(store.get(&evs[1].id).unwrap().is_some());
}

#[test]
fn an_unopenable_store_left_by_a_swap_gives_way_to_the_original() {
    let keys = Keys::generate();
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("store");
    let ev = EventBuilder::new(Kind::TextNote, "original")
        .finalize(&keys)
        .unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    store.save(&ev).unwrap();
    store.close();
    // The original at store.old, and garbage where the live store should be.
    std::fs::rename(&live, dir.path().join("store.old")).unwrap();
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(live.join("data.mdb"), b"not an lmdb file").unwrap();
    let store = Store::open(&live, 1 << 24).unwrap();
    assert!(
        store.get(&ev.id).unwrap().is_some(),
        "the original was deleted"
    );
}

#[test]
fn resizes_while_open() {
    let mut rng = StdRng::seed_from_u64(5);
    let keys: Vec<Keys> = (0..2).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), 1 << 24).unwrap();
    let evs: Vec<Event> = (0..500).map(|_| plain_note(&mut rng, &keys)).collect();
    store.save_many(&evs).unwrap();

    store.resize(1 << 30).unwrap();
    assert_eq!(store.map_bytes(), 1 << 30);
    let more = plain_note(&mut rng, &keys);
    store.save(&more).unwrap();
    assert!(store.get(&more.id).unwrap().is_some());
    assert!(store.get(&evs[0].id).unwrap().is_some());

    // Smaller than the file already is: refused, and nothing changes.
    assert!(store.resize(4096).is_err());
    assert_eq!(store.map_bytes(), 1 << 30);
    assert!(store.get(&more.id).unwrap().is_some());
}

#[test]
fn relocates_while_open_and_keeps_writes_made_during_the_copy() {
    let mut rng = StdRng::seed_from_u64(6);
    let keys: Vec<Keys> = (0..4).map(|_| Keys::generate()).collect();
    let dir = tempfile::tempdir().unwrap();
    let (from, to) = (dir.path().join("a/store"), dir.path().join("b/store"));
    let store = Arc::new(Store::open(&from, 1 << 30).unwrap());
    let evs: Vec<Event> = (0..3000).map(|_| plain_note(&mut rng, &keys)).collect();
    store.save_many(&evs).unwrap();

    // Writes keep coming while it moves.
    let writer = {
        let (store, keys) = (store.clone(), keys.clone());
        std::thread::spawn(move || {
            let mut rng = StdRng::seed_from_u64(7);
            (0..200)
                .map(|_| {
                    let ev = plain_note(&mut rng, &keys);
                    store.save(&ev).unwrap();
                    ev.id
                })
                .collect::<Vec<_>>()
        })
    };
    store.relocate(&to).unwrap();
    let written = writer.join().unwrap();
    assert_eq!(store.dir(), to);
    for id in evs.iter().map(|e| e.id).chain(written.iter().copied()) {
        assert!(store.get(&id).unwrap().is_some(), "{id} lost in the move");
    }
    // The old store is left for the caller, and the new one reopens.
    assert!(from.join("data.mdb").exists());
    let after = plain_note(&mut rng, &keys);
    store.save(&after).unwrap();
    Arc::into_inner(store).unwrap().close();
    let store = Store::open(&to, 1 << 30).unwrap();
    assert!(store.get(&after.id).unwrap().is_some());

    // A target that already holds a store is refused.
    let other = dir.path().join("c");
    Store::open(&other, 1 << 24).unwrap().close();
    assert!(store.relocate(&other).is_err());
    assert_eq!(store.dir(), to);
}

/// A kind 1 note with unique content: never replaced, never expired.
fn plain_note(rng: &mut StdRng, keys: &[Keys]) -> Event {
    let k = keys.choose(rng).unwrap();
    let n: u64 = rng.random();
    EventBuilder::new(Kind::TextNote, format!("note {n}"))
        .custom_created_at(Timestamp::from(1_700_000_000 + (n % 1_000_000)))
        .finalize(k)
        .unwrap()
}
