//! Ways in for the fuzz targets in `fuzz/`, built only with `--cfg fuzzing`,
//! which cargo fuzz sets. Each hands untrusted bytes to the code that parses
//! them in the relay, as they arrive there. None of them may panic.

use std::sync::Arc;

use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::prelude::*;
use serde_json::Value;

use crate::conn::FuzzConn;
use crate::own::OwnHosts;
use crate::scope::{Access, Ingested, View};

/// A relay with a small store: one member, their follow and a stranger, with
/// notes, mentions, a DM, a gift wrap, lists and an article among them.
pub struct Relay {
    view: Arc<View>,
    member: Keys,
    own: OwnHosts,
    stats: crate::stats::IngestStats,
}

fn keys(n: u8) -> Keys {
    Keys::new(SecretKey::from_slice(&[n; 32]).expect("a valid secret key"))
}

fn own() -> OwnHosts {
    let mut cfg: crate::config::Config = toml::from_str("").expect("the default config");
    cfg.service_url = "wss://relay.example".into();
    OwnHosts::new(&cfg)
}

impl Relay {
    /// A fresh store in a directory of its own under the system's temp dir.
    pub fn new() -> Relay {
        let dir = std::env::temp_dir().join(format!("torii-fuzz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = torii_store::Store::open(&dir, 1 << 30).expect("a fuzz store");
        let (member, follow, stranger) = (keys(1), keys(2), keys(3));
        let view = Arc::new(View::new(
            store,
            Access::new([member.public_key()]),
            500,
            true,
        ));
        let at = |i: u64| Timestamp::from(1_700_000_000 + i);
        let (m, f) = (member.public_key(), follow.public_key());
        let mut evs = vec![
            EventBuilder::new(Kind::Metadata, r#"{"name":"member"}"#),
            EventBuilder::new(Kind::ContactList, "").tag(Tag::public_key(f)),
            EventBuilder::new(Kind::RelayList, "")
                .tag(Tag::parse(["r", "wss://relay.example/"]).unwrap()),
            EventBuilder::new(Kind::LongFormTextNote, "an article").tag(Tag::identifier("article")),
            EventBuilder::new(Kind::Bookmarks, "").tag(Tag::hashtag("kept")),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, b)| b.custom_created_at(at(i as u64)).finalize(&member))
        .collect::<Vec<_>>();
        for i in 0..20u64 {
            let (who, tags) = match i % 4 {
                0 => (&member, vec![Tag::hashtag("torii")]),
                1 => (&follow, vec![Tag::public_key(m)]),
                2 => (&stranger, vec![Tag::public_key(m), Tag::hashtag("hi")]),
                _ => (&follow, vec![Tag::identifier("x")]),
            };
            evs.push(
                EventBuilder::new(Kind::TextNote, format!("note {i}"))
                    .tags(tags)
                    .custom_created_at(at(100 + i))
                    .finalize(who),
            );
        }
        evs.push(
            EventBuilder::new(Kind::EncryptedDirectMessage, "not really encrypted")
                .tag(Tag::public_key(m))
                .custom_created_at(at(200))
                .finalize(&stranger),
        );
        evs.push(
            EventBuilder::new(Kind::GiftWrap, "sealed")
                .tag(Tag::public_key(m))
                .custom_created_at(at(201))
                .finalize(&stranger),
        );
        for ev in evs {
            let ev = ev.expect("a signed seed event");
            let _ = view.ingest_outcome(&ev);
        }
        Relay {
            view,
            member,
            own: own(),
            stats: crate::stats::IngestStats::default(),
        }
    }

    /// Client messages, one per line, on one member's connection: REQ,
    /// COUNT, NEG-OPEN, NEG-MSG, CLOSE, EVENT and AUTH.
    pub fn client_messages(&self, text: &str) {
        let mut c = FuzzConn::new(self.member.public_key(), own());
        for line in text.lines() {
            let _ = c.message(&self.view, line);
        }
    }

    /// A message from an upstream relay, taken apart as the pool does, its
    /// event checked against a filter and, if it passes, stored as ingest
    /// would.
    pub fn upstream_message(&self, text: &str) {
        let Ok(v) = serde_json::from_str::<Value>(text) else {
            return;
        };
        let _ = (v[0].as_str(), v[1].as_str(), v[2] == true, v[3].as_str());
        let filter = Filter::new().kinds([Kind::TextNote, Kind::Metadata]);
        for f in [Filter::new(), filter] {
            if let Some(ev) = crate::pool::checked(v[2].clone(), &f) {
                let _ = self.view.ingest_outcome(&ev);
            }
        }
    }

    /// An event as an upstream relay might send it, signed afresh so it
    /// gets past the signature check into the store: it must then read
    /// back the same, and verify. Deleted afterwards, so the store stays
    /// small.
    pub fn upstream_event(&self, json: &str) {
        let Ok(ev) = Event::from_json(json) else {
            return;
        };
        let signed = EventBuilder::new(ev.kind, ev.content)
            .tags(ev.tags)
            .custom_created_at(ev.created_at)
            .finalize(&keys(4));
        let Ok(ev) = signed else {
            return;
        };
        let v = serde_json::to_value(&ev).expect("an event serializes");
        let Some(checked) = crate::pool::checked(v, &Filter::new()) else {
            panic!("a freshly signed event failed the check: {}", ev.as_json());
        };
        if let Ingested::New = self.view.ingest_outcome(&checked) {
            let back = self.view.has(&ev.id);
            assert!(back, "an ingested event isn't stored");
            let by_id = Filter::new().id(ev.id);
            let m = self.view.access().admit(self.member.public_key());
            let ms: Vec<_> = m.into_iter().collect();
            if let Ok(pages) = self.view.read_all(&ms, [&by_id]) {
                for j in pages.into_iter().flat_map(|(got, _)| got) {
                    let read = Event::from_json(&j).expect("the store serves valid JSON");
                    assert_eq!(read, ev, "the store changed an event");
                    assert!(read.verify().is_ok(), "a stored event no longer verifies");
                }
            }
            let _ = self.view.delete_ids(&[ev.id]);
        }
    }

    /// An `Authorization: Nostr <base64>` header for NIP-86, and a body for
    /// the dashboard's sign-in, both checked as NIP-98 auth.
    pub fn nip98(&self, data: &[u8]) {
        let nip98 = crate::nip98::Nip98::default();
        let want = crate::nip98::Expect {
            path: "/",
            method: "POST",
            payload: Some(b"{}"),
        };
        if let Ok(h) = axum::http::HeaderValue::from_bytes(data) {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("authorization", h);
            if let Ok(ev) = crate::nip86::auth_event(&headers) {
                let _ = nip98.verify(&self.own, &ev, &want, |_| true);
            }
        }
        if let Ok(ev) = serde_json::from_slice::<Event>(data) {
            let _ = nip98.verify(&self.own, &ev, &want, |_| true);
        }
    }

    /// An uploaded file for the dashboard's import: JSON lines, or a Haven
    /// backup (a ZIP of them).
    pub fn file_import(&self, body: &[u8]) {
        let _ =
            crate::dashboard::import_file(body, self.member.public_key(), &self.view, &self.stats);
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

/// NIP-77 messages as torii reads them, in both roles: as the relay a
/// client syncs with (`conn.rs`), and as the client of an upstream relay
/// during a reconcile (`pool.rs`). The first byte picks the role.
pub fn negentropy(data: &[u8]) {
    let Some((&role, msg)) = data.split_first() else {
        return;
    };
    let mut storage = NegentropyStorageVector::new();
    for i in 0..64u64 {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&i.to_be_bytes());
        id[31] = role;
        storage
            .insert(1_700_000_000 + i * 7, Id::from_byte_array(id))
            .expect("an item");
    }
    storage.seal().expect("sealed");
    let mut neg = Negentropy::owned(storage, 60_000).expect("a session");
    if role & 1 == 0 {
        let _ = neg.reconcile(msg);
    } else {
        let _ = neg.initiate();
        let (mut have, mut need) = (Vec::new(), Vec::new());
        let _ = neg.reconcile_with_ids(msg, &mut have, &mut need);
    }
}
