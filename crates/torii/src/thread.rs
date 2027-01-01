//! Conversations a member is part of.
//!
//! Thread completion: fetching a reply's parent and root (hydrate.rs) isn't
//! the whole conversation. Replies that don't tag the member never reach the
//! inbox, so for any note a member wrote or was tagged in, torii fetches the
//! reply tree under it (three levels, 300 replies) from the member's read
//! relays. Those replies become readable to that member alone (the View's
//! thread context), without widening anyone else's view.
//!
//! Comment backfill: comments on a member's articles hang off the article's
//! address, not an event id, and are often older than comments are kept,
//! while the article is kept forever. A sweep fetches them by address,
//! makes them readable to the author, and keeps them from retention as long
//! as the article is there.
//!
//! A mention's own thread claims aren't trusted: for a note that only tags a
//! member, the thread is rooted at that note, so a stranger can't aim the
//! fetch at an unrelated conversation.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nostr::prelude::*;
use tokio::sync::mpsc;

use crate::util::Locked as _;
use crate::{AppState, net, pool};

const MAX_EVENTS: usize = 300;
const MAX_ROUNDS: usize = 3;
const MAX_RELAYS: usize = 8;
/// `#e` values per query, under relays' tag-list limits.
const E_CHUNK: usize = 50;
const WORKERS: usize = 2;
const QUEUE: usize = 256;
/// One fetch from the member's relays.
const TIMEOUT: Duration = Duration::from_secs(25);
/// One whole job: the relay lookup and every round's fetches. What a job
/// finds is granted as it goes, so running out of time loses nothing found.
const JOB_TIMEOUT: Duration = Duration::from_secs(180);
const FLUSH: Duration = Duration::from_secs(10);
/// Addressable kinds that carry comment threads: articles, wiki pages,
/// classifieds, videos.
const COMMENTABLE: [u16; 5] = [30023, 30818, 30402, 34235, 34236];
const MAX_ARTICLES: usize = 500;
const SWEEP_DELAY: Duration = Duration::from_secs(90);
const SWEEP_EVERY: Duration = Duration::from_secs(6 * 3600);

/// One conversation to fetch for one member: under a root event, or the
/// comments on an address.
pub enum Job {
    Thread {
        member: PublicKey,
        root: EventId,
        /// Root and parent, which may be by strangers, to make readable too.
        ancestors: Vec<EventId>,
    },
    Comments {
        member: PublicKey,
        coord: String,
    },
}

pub struct Threads {
    tx: mpsc::Sender<Job>,
    rx: Mutex<Option<mpsc::Receiver<Job>>>,
}

impl Default for Threads {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
        }
    }
}

impl Threads {
    /// Threads waiting to be completed.
    pub fn depth(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }

    /// Queue the conversation `ev` belongs to, for `member`. `trust_root`
    /// only for the member's own note: then its root and parent tags are
    /// followed; otherwise the thread is rooted at `ev` itself.
    pub fn enqueue(&self, state: &AppState, member: PublicKey, ev: &Event, trust_root: bool) {
        let k = ev.kind.as_u16();
        if !crate::kinds::is_threadable(k)
            || !state.config().ingest.thread_completion.unwrap_or(true)
        {
            return;
        }
        let mut root = ev.id;
        let mut ancestors = Vec::new();
        if trust_root {
            if let Some(r) = thread_root(ev) {
                root = r;
                ancestors.push(r);
            }
            ancestors.extend(parent(ev));
        }
        if !state.hydrator.first_time(&thread_key(member, root)) {
            return;
        }
        let _ = self.tx.try_send(Job::Thread {
            member,
            root,
            ancestors,
        });
    }

    /// Queue for whichever members `ev` involves: its author, if a member
    /// (trusted), and members it tags (rooted at `ev`).
    pub fn enqueue_from(&self, state: &AppState, ev: &Event, members: &HashSet<PublicKey>) {
        if members.contains(&ev.pubkey) {
            self.enqueue(state, ev.pubkey, ev, true);
        }
        for pk in ev.tags.public_keys() {
            if pk != ev.pubkey && members.contains(&pk) {
                self.enqueue(state, pk, ev, false);
            }
        }
    }
}

/// The key that marks a thread as fetched for a member.
fn thread_key(member: PublicKey, root: EventId) -> String {
    format!("thread:{member}:{root}")
}

/// Event-id tags named `name`, as slices.
fn tags<'a>(ev: &'a Event, name: &'static str) -> impl Iterator<Item = &'a [String]> {
    ev.tags
        .iter()
        .map(|t| t.as_slice())
        .filter(move |t| t.first().is_some_and(|n| n == name) && t.len() >= 2)
}

fn marked<'a>(ev: &'a Event, marker: &str) -> Option<&'a [String]> {
    tags(ev, "e").find(|t| t.get(3).is_some_and(|m| m == marker))
}

fn id_of(t: Option<&[String]>) -> Option<EventId> {
    t.and_then(|t| EventId::from_hex(&t[1]).ok())
}

/// The thread root a note names (NIP-10): the "root" e tag, else the first
/// e tag; for a comment (NIP-22), its E tag.
fn thread_root(ev: &Event) -> Option<EventId> {
    id_of(
        marked(ev, "root")
            .or_else(|| tags(ev, "E").next())
            .or_else(|| tags(ev, "e").next()),
    )
}

/// The note it answers: the "reply" e tag, else "root", else the last e tag.
fn parent(ev: &Event) -> Option<EventId> {
    id_of(
        marked(ev, "reply")
            .or_else(|| marked(ev, "root"))
            .or_else(|| tags(ev, "e").last()),
    )
}

/// Start the workers, the comment sweep and the writer.
pub fn start(state: Arc<AppState>) {
    let Some(rx) = state.threads.rx.locked().take() else {
        return;
    };
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    for _ in 0..WORKERS {
        let (state, rx) = (state.clone(), rx.clone());
        tokio::spawn(async move {
            loop {
                let Some(job) = rx.lock().await.recv().await else {
                    return;
                };
                let retry = match &job {
                    Job::Thread { member, root, .. } => Some(thread_key(*member, *root)),
                    Job::Comments { .. } => None,
                };
                // Paused: skip it, as unfinished, so the next note in the
                // thread asks again.
                let skipped = state.paused();
                if (skipped
                    || tokio::time::timeout(JOB_TIMEOUT, run(&state, job))
                        .await
                        .is_err())
                    && let Some(key) = retry
                {
                    // Unfinished: the next note in this thread tries again.
                    state.hydrator.forget(&key);
                }
            }
        });
    }
    let s = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(SWEEP_DELAY).await;
        loop {
            sweep_comments(&s);
            tokio::time::sleep(SWEEP_EVERY).await;
        }
    });
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(FLUSH);
        loop {
            tick.tick().await;
            flush(&state);
        }
    });
}

/// Save thread context and kept comments if they changed.
pub fn flush(state: &AppState) {
    if let Some(b) = state.view.threads_json_if_changed() {
        let _ = crate::personal::save_atomic(&state.personal.threads_path(), &b);
    }
    state.personal.flush_comments();
}

async fn run(state: &AppState, job: Job) {
    let member = match &job {
        Job::Thread { member, .. } | Job::Comments { member, .. } => *member,
    };
    let relays = relays_for(state, member).await;
    if relays.is_empty() {
        return;
    }
    match job {
        Job::Thread {
            member,
            root,
            ancestors,
        } => fetch_thread(state, member, root, ancestors, &relays).await,
        Job::Comments { member, coord } => fetch_comments(state, member, &coord, &relays).await,
    }
}

/// Walk the reply tree under `root`, level by level.
async fn fetch_thread(
    state: &AppState,
    member: PublicKey,
    root: EventId,
    ancestors: Vec<EventId>,
    relays: &[String],
) {
    let mut known: HashSet<EventId> = HashSet::from([root]);
    let mut frontier = vec![root];
    let view = state.view.clone();
    view.allow_thread(member, &ancestors);
    for _ in 0..MAX_ROUNDS {
        if frontier.is_empty() || known.len() >= MAX_EVENTS {
            break;
        }
        let mut next = Vec::new();
        'chunks: for chunk in frontier.chunks(E_CHUNK) {
            let f = Filter::new()
                .kinds([Kind::TextNote, Kind::Comment])
                .events(chunk.to_vec());
            let mut found = Vec::new();
            for ev in pool::fetch_many(relays, &f, TIMEOUT).await {
                if !known.insert(ev.id) {
                    continue;
                }
                tokio::task::block_in_place(|| view.ingest(&ev));
                found.push(ev.id);
                if known.len() >= MAX_EVENTS {
                    break;
                }
            }
            // Granted chunk by chunk, so a job cut short keeps what it found.
            view.allow_thread(member, &found);
            next.extend(found);
            if known.len() >= MAX_EVENTS {
                break 'chunks;
            }
        }
        frontier = next;
    }
}

/// The comments on one of a member's articles, under either tag spelling.
async fn fetch_comments(state: &AppState, member: PublicKey, coord: &str, relays: &[String]) {
    let mut seen: HashSet<EventId> = HashSet::new();
    let mut ids = Vec::new();
    let view = state.view.clone();
    // `A` is the root scope NIP-22 puts on every comment in the tree; `a`
    // catches clients that use the lowercase form.
    'tags: for letter in ['A', 'a'] {
        let Ok(tag) = SingleLetterTag::from_char(letter) else {
            continue;
        };
        let f = Filter::new()
            .kinds([Kind::TextNote, Kind::Comment])
            .custom_tag(tag, coord)
            .limit(MAX_EVENTS);
        for ev in pool::fetch_many(relays, &f, TIMEOUT).await {
            // Only what really cites the article, whatever a relay sends.
            if seen.contains(&ev.id) || !cites(&ev, coord) {
                continue;
            }
            if seen.len() >= MAX_EVENTS {
                tracing::info!(
                    "comments: {coord} has more than {MAX_EVENTS} comments; keeping the newest"
                );
                break 'tags;
            }
            seen.insert(ev.id);
            tokio::task::block_in_place(|| view.ingest(&ev));
            ids.push(ev.id);
        }
        // Granted after each query, so a job cut short keeps what it found.
        view.allow_thread(member, &ids);
        state.personal.protect_comments(coord, &ids);
        ids.clear();
    }
}

fn cites(ev: &Event, coord: &str) -> bool {
    ev.tags.iter().any(|t| {
        let s = t.as_slice();
        s.len() >= 2 && (s[0] == "A" || s[0] == "a") && s[1] == coord
    })
}

/// Queue the comments on every member's articles, and stop keeping
/// comments on articles that are gone.
fn sweep_comments(state: &AppState) {
    let cfg = state.config();
    if !cfg.ingest.comment_backfill.unwrap_or(true) || cfg.ingest.paused {
        return;
    }
    for member in cfg.member_keys() {
        let view = state.view.clone();
        let articles =
            tokio::task::block_in_place(|| view.own_events(member, &COMMENTABLE, MAX_ARTICLES));
        let live: HashSet<String> = articles.iter().filter_map(coordinate).collect();
        state.personal.forget_articles(&member, &live);
        for coord in live {
            if state
                .threads
                .tx
                .try_send(Job::Comments { member, coord })
                .is_err()
            {
                // Full: the rest wait for the next sweep.
                return;
            }
        }
    }
}

/// `kind:pubkey:d` of an addressable event.
fn coordinate(ev: &Event) -> Option<String> {
    let k = ev.kind.as_u16();
    if !(30000..40000).contains(&k) {
        return None;
    }
    let d = ev.tags.identifier().unwrap_or_default();
    Some(format!("{k}:{}:{d}", ev.pubkey.to_hex()))
}

/// The member's read relays (where conversations they're in land), else
/// the discovery relays; never torii itself.
async fn relays_for(state: &AppState, member: PublicKey) -> Vec<String> {
    let mut urls = state.outbox.read_relays(member).await;
    if urls.is_empty() {
        urls = state.config().discovery_relays();
    }
    let mut out = net::relay_targets(&state.own, urls);
    out.truncate(MAX_RELAYS);
    out
}
