//! Fetching what events point at ("hydration"), so a client that reads only from torii is self-contained. torii
//! ingests follows' events and members' inboxes, but a follow's reply points
//! at a parent by someone else, a quote or repost at a stranger's note, and a
//! member's bookmarks at notes torii never ingested. For those, torii fetches
//! the referenced events, and their authors' profiles, into the store. They
//! are served by id, as any event is.
//!
//! Depth is one: events fetched here are stored directly and never queued in
//! turn. Relay hints come from untrusted tags, so they're only used if
//! they're plausible public relays.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use nostr::prelude::*;
use tokio::sync::mpsc;

use crate::AppState;
use crate::util::Locked as _;
use crate::{net, pool};

const WORKERS: usize = 4;
const QUEUE: usize = 512;
/// Pointers followed per event, so a note full of tags can't fan out.
const MAX_REFS: usize = 8;
/// Pointers followed per bookmark or pin list, which are meant to be deep.
const MAX_LIST_REFS: usize = 500;
/// Pointers remembered as already tried; the set starts over when full.
const SEEN_CAP: usize = 8000;
const TIMEOUT: Duration = Duration::from_secs(20);
/// Pointers fetched at once for a batch (private lists, startup).
const BATCH_CONCURRENCY: usize = 8;
const BATCH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Relays tried per pointer: hints, the author's write relays, discovery.
const MAX_RELAYS: usize = 6;
/// Stored lists per member re-read at startup.
const STARTUP_LISTS: usize = 128;
pub const STARTUP_WARMUP: Duration = Duration::from_secs(30);

/// Something an event points at.
#[derive(Debug, Clone, PartialEq)]
pub enum Pointer {
    Event {
        id: EventId,
        relays: Vec<String>,
        author: Option<PublicKey>,
    },
    /// An addressable event: kind, author, d tag.
    Addr {
        kind: Kind,
        author: PublicKey,
        d: String,
        relays: Vec<String>,
    },
    /// A bare mention: only the profile is wanted.
    Profile {
        pubkey: PublicKey,
        relays: Vec<String>,
    },
}

impl Pointer {
    fn key(&self) -> String {
        match self {
            Pointer::Event { id, .. } => format!("e:{id}"),
            Pointer::Addr {
                kind, author, d, ..
            } => format!("a:{}:{author}:{d}", kind.as_u16()),
            Pointer::Profile { pubkey, .. } => format!("p:{pubkey}"),
        }
    }
}

pub struct Hydrator {
    tx: mpsc::Sender<Event>,
    rx: Mutex<Option<mpsc::Receiver<Event>>>,
    seen: Mutex<HashSet<String>>,
}

impl Default for Hydrator {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            seen: Mutex::default(),
        }
    }
}

impl Hydrator {
    /// Queue an ingested event's references. If the queue is full the event
    /// is dropped: hydration is best effort and never holds up ingest.
    pub fn enqueue(&self, ev: &Event) {
        let _ = self.tx.try_send(ev.clone());
    }

    /// Events waiting for their references to be fetched.
    pub fn depth(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }

    /// Forget `key`, so a later reference tries again.
    pub fn forget(&self, key: &str) {
        self.seen.locked().remove(key);
    }

    /// True the first time `key` is seen (until the set starts over).
    pub fn first_time(&self, key: &str) -> bool {
        let mut s = self.seen.locked();
        if s.contains(key) {
            return false;
        }
        if s.len() >= SEEN_CAP {
            s.clear();
        }
        s.insert(key.to_string());
        true
    }
}

/// Start the workers, and after a warm-up fetch what members' stored lists
/// and saved private bookmarks point at.
pub fn start(state: Arc<AppState>) {
    let Some(rx) = state.hydrator.rx.locked().take() else {
        return;
    };
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    for _ in 0..WORKERS {
        let (state, rx) = (state.clone(), rx.clone());
        tokio::spawn(async move {
            loop {
                let Some(ev) = rx.lock().await.recv().await else {
                    return;
                };
                resolve_refs(&state, &ev).await;
            }
        });
    }
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_WARMUP).await;
        if state.paused() {
            return;
        }
        let cfg = state.config();
        for m in cfg.member_keys() {
            hydrate_member_lists(&state, m);
        }
        let ptrs: Vec<Pointer> = state
            .personal
            .all_private_refs()
            .iter()
            .filter_map(|t| pointer_from_tag(t))
            .collect();
        hydrate_all(state, ptrs).await;
    });
}

/// Queue a member's stored bookmark and pin lists, after an import brought
/// lists whose notes torii never saw.
pub fn hydrate_member_lists(state: &AppState, member: PublicKey) {
    let view = state.view.clone();
    let lists = tokio::task::block_in_place(|| {
        view.own_events(member, &crate::kinds::CONTENT_LISTS, STARTUP_LISTS)
    });
    for ev in lists {
        state.hydrator.enqueue(&ev);
    }
}

/// Fetch a batch of pointers, a few at a time.
pub async fn hydrate_all(state: Arc<AppState>, ptrs: Vec<Pointer>) {
    let run = futures_util::stream::iter(ptrs).for_each_concurrent(BATCH_CONCURRENCY, |p| {
        let state = state.clone();
        async move { resolve(&state, p).await }
    });
    let _ = tokio::time::timeout(BATCH_TIMEOUT, run).await;
}

async fn resolve_refs(state: &AppState, ev: &Event) {
    let list = is_content_list(ev.kind);
    let mut ptrs = reference_pointers(ev);
    let cap = if list { MAX_LIST_REFS } else { MAX_REFS };
    if ptrs.len() > cap {
        if list {
            tracing::info!(
                "resolve: list {} references {} items, hydrating the first {cap}",
                &ev.id.to_hex()[..8],
                ptrs.len()
            );
        }
        ptrs.truncate(cap);
    }
    for p in ptrs {
        resolve(state, p).await;
    }
}

/// Fetch one pointer into the store, unless it's there or was tried already,
/// then the profile of whoever wrote it.
pub async fn resolve(state: &AppState, p: Pointer) {
    // Paused: before `first_time`, so the pointer is fetched once resumed.
    if state.paused() || !state.hydrator.first_time(&p.key()) {
        return;
    }
    let view = state.view.clone();
    let (filter, hints, author) = match p {
        Pointer::Profile { pubkey, relays } => {
            fetch_profile(state, pubkey, relays).await;
            return;
        }
        Pointer::Event { id, relays, author } => {
            if tokio::task::block_in_place(|| view.has(&id)) {
                return;
            }
            (Filter::new().id(id), relays, author)
        }
        Pointer::Addr {
            kind,
            author,
            d,
            relays,
        } => {
            let f = Filter::new().kind(kind).author(author).identifier(d);
            let held = tokio::task::block_in_place(|| view.query_any(&f));
            if held {
                return;
            }
            (f, relays, Some(author))
        }
    };
    let relays = relays_for(state, hints, author).await;
    let got = pool::fetch_many(&relays, &filter, TIMEOUT).await;
    // For an address, only the newest version counts.
    let Some(ev) = got.into_iter().max_by_key(|e| e.created_at) else {
        return;
    };
    let new = tokio::task::block_in_place(|| view.ingest(&ev));
    if new {
        state.ingest_stats.record();
        tracing::info!(
            "resolve: hydrated referenced {} (kind {}) into the local feed",
            &ev.id.to_hex()[..8],
            ev.kind.as_u16()
        );
    }
    fetch_profile(state, ev.pubkey, Vec::new()).await;
}

/// The author's profile, if torii doesn't have one: from the discovery
/// relays (where profiles are looked up), the author's write relays, and
/// any hints.
async fn fetch_profile(state: &AppState, pk: PublicKey, hints: Vec<String>) {
    let key = format!("profile:{pk}");
    if !state.hydrator.first_time(&key) {
        return;
    }
    let view = state.view.clone();
    if tokio::task::block_in_place(|| view.latest(pk, Kind::Metadata)).is_some() {
        return;
    }
    let relays = relays_for(state, hints, Some(pk)).await;
    let f = Filter::new().author(pk).kind(Kind::Metadata);
    let found = pool::fetch_many(&relays, &f, TIMEOUT)
        .await
        .into_iter()
        .max_by_key(|e| e.created_at);
    match found {
        Some(ev) => {
            if tokio::task::block_in_place(|| view.ingest(&ev)) {
                state.ingest_stats.record();
            }
        }
        // Nothing (or no answer in time): let the next reference try again.
        None => state.hydrator.forget(&key),
    }
}

/// Where to look: plausible public hints first, then the author's write
/// relays, then the discovery relays; never torii itself.
async fn relays_for(
    state: &AppState,
    hints: Vec<String>,
    author: Option<PublicKey>,
) -> Vec<String> {
    let mut all = hints;
    if let Some(a) = author {
        all.extend(state.outbox.write_relays(a).await.into_iter().take(2));
    }
    all.extend(state.config().discovery_relays());
    let mut out = net::relay_targets(&state.own, all);
    out.truncate(MAX_RELAYS);
    out
}

pub fn is_content_list(k: Kind) -> bool {
    crate::kinds::CONTENT_LISTS.contains(&k.as_u16())
}

/// An `e` or `a` tag as a pointer.
pub fn pointer_from_tag(t: &[String]) -> Option<Pointer> {
    if t.len() < 2 {
        return None;
    }
    let hint = || {
        t.get(2)
            .filter(|r| !r.is_empty())
            .cloned()
            .into_iter()
            .collect()
    };
    match t[0].as_str() {
        "e" | "E" | "q" => Some(Pointer::Event {
            id: EventId::from_hex(&t[1]).ok()?,
            relays: hint(),
            author: t.get(4).and_then(|p| PublicKey::from_hex(p).ok()),
        }),
        "a" | "A" => {
            let mut parts = t[1].splitn(3, ':');
            let kind = Kind::from(parts.next()?.parse::<u16>().ok()?);
            let author = PublicKey::from_hex(parts.next()?).ok()?;
            let d = parts.next().unwrap_or_default().to_string();
            Some(Pointer::Addr {
                kind,
                author,
                d,
                relays: hint(),
            })
        }
        _ => None,
    }
}

/// What an event points at. Notes and comments: the reply parent and thread
/// root, quoted notes, and the `nostr:` links in the content. Reposts: the
/// reposted note. Bookmark and pin lists: every `e` and `a` entry. Event
/// pointers come first, so a note full of mentions can't crowd out a linked
/// note.
pub fn reference_pointers(ev: &Event) -> Vec<Pointer> {
    let tags: Vec<Vec<String>> = ev.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    let named = |name: &'static str| {
        tags.iter()
            .filter(move |t| t.first().is_some_and(|n| n == name))
    };
    let mut events: Vec<Pointer> = Vec::new();
    let mut profiles: Vec<Pointer> = Vec::new();
    let k = ev.kind.as_u16();
    if crate::kinds::is_threadable(k) {
        let e_tags: Vec<&Vec<String>> = named("e").collect();
        let marked = |m: &str| {
            e_tags
                .iter()
                .find(|t| t.get(3).is_some_and(|x| x == m))
                .copied()
        };
        // NIP-10: the "reply" marker, else "root", else the last e tag.
        let parent = marked("reply")
            .or_else(|| marked("root"))
            .or_else(|| e_tags.last().copied());
        // The "root" marker, else the first e tag; for comments, the E tag.
        let root = marked("root")
            .or_else(|| named("E").next())
            .or_else(|| e_tags.first().copied());
        for t in [parent, root].into_iter().flatten() {
            events.extend(pointer_from_tag(t));
        }
        for p in content_links(&ev.content) {
            match p {
                Pointer::Profile { .. } => profiles.push(p),
                _ => events.push(p),
            }
        }
    }
    if k == 6 || k == 16 {
        events.extend(named("e").next().and_then(|t| pointer_from_tag(t)));
    }
    for t in named("q") {
        events.extend(pointer_from_tag(t));
    }
    if is_content_list(ev.kind) {
        for t in named("e").chain(named("a")) {
            events.extend(pointer_from_tag(t));
        }
    }
    let mut seen = HashSet::new();
    events
        .into_iter()
        .chain(profiles)
        .filter(|p| seen.insert(p.key()))
        .collect()
}

/// `nostr:` links in a note's text (NIP-27).
fn content_links(content: &str) -> Vec<Pointer> {
    let mut out = Vec::new();
    for (i, _) in content.match_indices("nostr:") {
        let rest = &content[i + 6..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let Ok(n) = Nip19::from_bech32(&rest[..end]) else {
            continue;
        };
        let urls = |r: &[RelayUrl]| r.iter().map(|u| u.to_string()).collect::<Vec<_>>();
        out.push(match n {
            Nip19::EventId(id) => Pointer::Event {
                id,
                relays: Vec::new(),
                author: None,
            },
            Nip19::Event(e) => Pointer::Event {
                id: e.event_id,
                relays: urls(&e.relays),
                author: e.author,
            },
            Nip19::Coordinate(c) => Pointer::Addr {
                kind: c.coordinate.kind,
                author: c.coordinate.public_key,
                d: c.coordinate.identifier.clone(),
                relays: urls(&c.relays),
            },
            Nip19::Pubkey(pubkey) => Pointer::Profile {
                pubkey,
                relays: Vec::new(),
            },
            Nip19::Profile(p) => Pointer::Profile {
                pubkey: p.public_key,
                relays: urls(&p.relays),
            },
            _ => continue,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(keys: &Keys, content: &str, tags: Vec<Vec<&str>>) -> Event {
        let tags: Vec<Tag> = tags.into_iter().map(|t| Tag::parse(t).unwrap()).collect();
        EventBuilder::new(Kind::TextNote, content)
            .tags(tags)
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn replies_point_at_their_parent_and_root() {
        let k = Keys::generate();
        let (root, parent) = ("00".repeat(32), "11".repeat(32));
        let ev = note(
            &k,
            "",
            vec![
                vec!["e", &root, "wss://r.example", "root"],
                vec!["e", &parent, "", "reply"],
            ],
        );
        let ids: Vec<String> = reference_pointers(&ev)
            .into_iter()
            .map(|p| match p {
                Pointer::Event { id, .. } => id.to_hex(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(ids, vec![parent, root]);
    }

    #[test]
    fn links_in_the_text_come_after_tags_and_profiles_last() {
        let k = Keys::generate();
        let other = Keys::generate().public_key();
        let id = EventId::from_hex(&"22".repeat(32)).unwrap();
        let text = format!(
            "hi nostr:{} see nostr:{}.",
            other.to_bech32().unwrap(),
            Nip19Event::new(id).to_bech32().unwrap()
        );
        let ev = note(&k, &text, vec![vec!["q", &"33".repeat(32)]]);
        let got = reference_pointers(&ev);
        assert!(
            matches!(&got[0], Pointer::Event { id: i, .. } if *i == id),
            "{got:?}"
        );
        assert!(matches!(&got[1], Pointer::Event { .. }), "{got:?}");
        assert!(
            matches!(&got[2], Pointer::Profile { pubkey, .. } if *pubkey == other),
            "{got:?}"
        );
    }

    #[test]
    fn address_tags_parse() {
        let pk = Keys::generate().public_key().to_hex();
        let tag = vec![
            "a".to_string(),
            format!("30023:{pk}:my-post"),
            "wss://r".into(),
        ];
        match pointer_from_tag(&tag) {
            Some(Pointer::Addr {
                kind, d, relays, ..
            }) => {
                assert_eq!(
                    (kind.as_u16(), d.as_str(), relays),
                    (30023, "my-post", vec!["wss://r".to_string()])
                );
            }
            other => panic!("{other:?}"),
        }
    }
}
