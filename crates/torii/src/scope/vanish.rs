//! Requests to vanish (NIP-62). A kind 62 that names torii, or
//! `ALL_RELAYS`, asks torii to erase everything its author published up to
//! the request's `created_at`, along with the gift wraps addressed to them,
//! and to refuse those events from then on. It applies to anyone, members
//! included: NIP-62 says a relay that restricts who may post must follow it
//! whatever the author's status.
//!
//! torii keeps who asked, and up to when, in a file of its own, not in the
//! store: the erase would otherwise delete the request itself, and the
//! refusal has to survive a restart. A NIP-09 deletion of a request changes
//! nothing. The file is one JSON line per request, appended as they come
//! (the newest time for a key wins), and rewritten whole only when the
//! appends outgrow what it holds.
//!
//! One worker thread does the erasing, in arrival order. It retries a store
//! error a few times, and every saved request is erased again at startup
//! (it's idempotent), so an erase cut short by an error or a restart is
//! finished later. Until a key's erase has finished, reads hide what it
//! would remove.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::Duration;

use super::*;
use crate::util::{Locked as _, Shared as _};

/// `kinds::VANISH`'s tag value that means every relay.
const ALL_RELAYS: &str = "ALL_RELAYS";
/// Events erased per store write.
const ERASE_BATCH: usize = 1000;
/// Tries at one erase before it waits for the next start.
const ERASE_TRIES: u32 = 5;
/// The most requests held. Each is one key and a timestamp. Past this,
/// requests from people who aren't members are refused; a member's always
/// counts. None is ever forgotten, so a flood can't push a genuine request
/// out.
const MAX_REQUESTS: usize = 100_000;
/// The largest request taken. Only its tags matter: the content is a
/// reason, and the tags relay URLs.
pub(super) const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// Who asked to vanish, and up to when.
#[derive(Default)]
pub(super) struct Vanished {
    until: HashMap<PublicKey, Timestamp>,
    /// Keys whose erase hasn't finished yet: reads hide their events.
    pending: HashSet<PublicKey>,
}

/// Where the requests are saved, and which URLs are torii's own. Set once
/// at startup.
pub struct VanishSetup {
    pub path: PathBuf,
    pub own: Arc<crate::own::OwnHosts>,
}

/// What [`View::setup_vanish`] sets up: torii's URLs, the file, and the
/// erase worker's queue.
pub(super) struct Running {
    own: Arc<crate::own::OwnHosts>,
    /// Held while the file is written, so appends and rewrites don't
    /// interleave.
    file: Mutex<Log>,
    erase: Mutex<mpsc::Sender<PublicKey>>,
}

impl Running {
    pub(super) fn own(&self) -> &crate::own::OwnHosts {
        &self.own
    }
}

/// The requests file, and how many lines it holds.
struct Log {
    path: PathBuf,
    lines: usize,
}

/// One line of the file.
#[derive(serde::Serialize, serde::Deserialize)]
struct Line {
    pubkey: String,
    until: u64,
}

/// Set once by [`View::setup_vanish`].
pub(super) type Setup = OnceLock<Running>;

impl View {
    /// Load saved requests, say where to save new ones, and start erasing
    /// each again, finishing any erase a restart cut short. False if the
    /// file exists but none of it parses.
    pub fn setup_vanish(self: &Arc<Self>, setup: VanishSetup) -> bool {
        let (loaded, ok) = match std::fs::read(&setup.path) {
            Ok(b) => parse_file(&b),
            Err(_) => (HashMap::new(), true),
        };
        let (tx, rx) = mpsc::channel();
        let running = Running {
            own: setup.own,
            file: Mutex::new(Log {
                path: setup.path.clone(),
                lines: 0,
            }),
            erase: Mutex::new(tx),
        };
        if self.vanish_setup.set(running).is_err() {
            return ok;
        }
        {
            let mut v = self.vanished.writing();
            for (pk, t) in &loaded {
                let held = v.until.entry(*pk).or_insert(*t);
                *held = (*held).max(*t);
                v.pending.insert(*pk);
            }
        }
        // One line per key, and the current format, from the start.
        if ok && !loaded.is_empty() {
            let _ = self.rewrite_vanished(&mut self.vanish_running().file.locked());
        }
        let view: Weak<View> = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("vanish".into())
            .spawn(move || erase_worker(view, rx));
        if let Err(e) = spawned {
            tracing::error!("vanish: cannot start the erase worker: {e}");
        }
        if !loaded.is_empty() {
            tracing::info!(
                "vanish: {} requests held; erasing again what any of them left",
                loaded.len()
            );
        }
        let queue = self.vanish_running().erase.locked();
        for pk in loaded.keys() {
            let _ = queue.send(*pk);
        }
        ok
    }

    fn vanish_running(&self) -> &Running {
        self.vanish_setup.get().expect("vanish set up")
    }

    /// Save the requests at `path` from now on, starting now (a live
    /// `data_dir` change).
    pub fn relocate_vanished(&self, path: PathBuf) {
        let Some(r) = self.vanish_setup.get() else {
            return;
        };
        let mut log = r.file.locked();
        log.path = path;
        let _ = self.rewrite_vanished(&mut log);
    }

    /// Write every held request to the file, one line each.
    fn rewrite_vanished(&self, log: &mut Log) -> std::io::Result<()> {
        let mut out = Vec::new();
        let n = {
            let v = self.vanished.reading();
            for (pk, t) in &v.until {
                out.extend(line(pk, *t));
            }
            v.until.len()
        };
        crate::util::write_atomic(&log.path, &out)
            .inspect_err(|e| {
                tracing::error!(
                    "vanish: cannot write {}: {e}; requests to vanish are held in memory only until it can be",
                    log.path.display()
                )
            })
            .map(|()| log.lines = n)
    }

    /// Whether `ev` is a request to vanish that names torii.
    pub fn names_torii(&self, ev: &Event) -> bool {
        if ev.kind.as_u16() != kinds::VANISH {
            return false;
        }
        let own = self.vanish_setup.get().map(|r| &r.own);
        ev.tags.iter().filter(|t| t.kind() == "relay").any(|t| {
            t.content()
                .is_some_and(|u| u == ALL_RELAYS || own.is_some_and(|o| o.is_own_url(u)))
        })
    }

    /// Whether a request to vanish refuses `ev`: it was written, or is a
    /// gift wrap addressed to, someone who asked, no later than they asked.
    pub fn vanished(&self, ev: &Event) -> bool {
        let v = self.vanished.reading();
        if v.until.is_empty() {
            return false;
        }
        let gone = |pk: &PublicKey| v.until.get(pk).is_some_and(|t| ev.created_at <= *t);
        if gone(&ev.pubkey) {
            return true;
        }
        kinds::is_gift_wrap(ev.kind.as_u16()) && ev.tags.public_keys().any(|pk| gone(&pk))
    }

    /// Whether reads should hide `ev` because an erase that would remove it
    /// hasn't finished. None if `ev` doesn't show enough to say (an index
    /// entry without its author, or a gift wrap's entry, whose p-tags are in
    /// the body), which only happens while some erase is pending.
    pub(super) fn vanishing(&self, ev: &impl Facts) -> Option<bool> {
        let v = self.vanished.reading();
        if v.pending.is_empty() {
            return Some(false);
        }
        let at = ev.created_at();
        let gone =
            |pk: &PublicKey| v.pending.contains(pk) && v.until.get(pk).is_some_and(|t| at <= *t);
        if gone(&ev.author()?) {
            return Some(true);
        }
        if !kinds::is_gift_wrap(ev.kind()?) {
            return Some(false);
        }
        Some(ev.tagged()?.iter().any(gone))
    }

    /// Act on a request to vanish that names torii: refuse the author's
    /// events up to its time at once, save the request, and erase what's
    /// stored on the erase worker. A request no newer than one already held
    /// changes nothing.
    pub(super) fn vanish(&self, req: &Event) -> Gate {
        let (pk, until) = (req.pubkey, req.created_at);
        if req.created_at.as_secs() > Timestamp::now().as_secs() + MAX_FUTURE_SECS {
            return Gate::Invalid("invalid: a request to vanish dated in the future".into());
        }
        if req.as_json().len() > MAX_REQUEST_BYTES {
            return Gate::Invalid(format!(
                "invalid: a request to vanish is at most {} KB",
                MAX_REQUEST_BYTES / 1024
            ));
        }
        let member = self.access.admit(pk).is_some();
        let running = self.vanish_setup.get();
        // Writers take the file first, so the file and the map agree on
        // what's held; readers of the map never wait on the disk.
        let log = running.map(|r| r.file.locked());
        {
            let mut v = self.vanished.writing();
            if v.until.get(&pk).is_some_and(|t| *t >= until) {
                return Gate::Vanished;
            }
            if !member && !v.until.contains_key(&pk) && v.until.len() >= MAX_REQUESTS {
                static FULL: crate::util::Throttled = crate::util::Throttled::new(3600);
                FULL.log(|| {
                    format!("vanish: {MAX_REQUESTS} requests held; refusing new ones from people who aren't members")
                });
                return Gate::Invalid(
                    "rate-limited: this relay holds too many requests to vanish; try again later"
                        .into(),
                );
            }
            v.until.insert(pk, until);
            v.pending.insert(pk);
        }
        if member {
            tracing::info!(
                "vanish: member {} asked every relay to erase them; their events are being erased here too",
                &pk.to_hex()[..8]
            );
        }
        let (Some(running), Some(mut log)) = (running, log) else {
            return Gate::Vanished;
        };
        let saved = self.append_vanished(&mut log, &pk, until);
        drop(log);
        let _ = running.erase.locked().send(pk);
        match saved {
            Ok(()) => Gate::Vanished,
            Err(e) => Gate::Unsaved(format!(
                "error: the request is being honoured, but couldn't be saved ({e}); send it again"
            )),
        }
    }

    /// Append one request to the file, rewriting it instead once appends
    /// have made it twice the size of what it holds.
    fn append_vanished(
        &self,
        log: &mut Log,
        pk: &PublicKey,
        until: Timestamp,
    ) -> std::io::Result<()> {
        let held = self.vanished.reading().until.len();
        if log.lines >= 2 * held + 1024 {
            return self.rewrite_vanished(log);
        }
        let append = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log.path)?;
            f.write_all(&line(pk, until))?;
            f.sync_data()
        };
        match append() {
            Ok(()) => {
                log.lines += 1;
                Ok(())
            }
            Err(e) => {
                tracing::error!(
                    "vanish: cannot save the request of {} to {}: {e}; it is honoured until torii restarts",
                    &pk.to_hex()[..8],
                    log.path.display()
                );
                Err(e)
            }
        }
    }

    /// Delete what `pk` wrote and the gift wraps addressed to them, up to
    /// `until`. How many events went, and the store error that stopped it
    /// early, if one did.
    fn erase(&self, pk: PublicKey, until: Timestamp) -> (usize, Option<torii_store::Error>) {
        let filters = [
            Filter::new().author(pk).until(until),
            Filter::new()
                .pubkey(pk)
                .kind(Kind::from(kinds::GIFT_WRAP))
                .until(until),
        ];
        let mut total = 0;
        for f in filters {
            loop {
                let page = match self.store.query(&f, ERASE_BATCH, |_, _| true) {
                    Ok(p) => p,
                    Err(e) => return (total, Some(e)),
                };
                if page.is_empty() {
                    break;
                }
                let ids: Vec<EventId> = page.iter().map(|e| e.id).collect();
                match self.store.delete(&ids) {
                    // Found but not deleted: gone in the meantime. Asking
                    // again would find the same page.
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) => return (total, Some(e)),
                }
            }
        }
        (total, None)
    }

    /// Erase what `pk`'s request covers, retrying a failing store, and stop
    /// hiding their events once it's done.
    fn erase_held(&self, pk: PublicKey) {
        let Some(until) = self.vanished.reading().until.get(&pk).copied() else {
            return;
        };
        let short = &pk.to_hex()[..8];
        let mut erased = 0;
        for attempt in 1..=ERASE_TRIES {
            match self.erase(pk, until) {
                (n, None) => {
                    erased += n;
                    if erased > 0 {
                        tracing::info!(
                            "vanish: erased {erased} events of {short} up to {}",
                            until.as_secs()
                        );
                    }
                    let mut v = self.vanished.writing();
                    // A newer request is queued behind this one; it clears
                    // the flag when it's done.
                    if v.until.get(&pk) == Some(&until) {
                        v.pending.remove(&pk);
                    }
                    return;
                }
                (n, Some(e)) => {
                    erased += n;
                    tracing::warn!(
                        "vanish: erasing {short} failed after {erased} events (try {attempt} of {ERASE_TRIES}): {e}"
                    );
                    std::thread::sleep(Duration::from_secs(1 << attempt));
                }
            }
        }
        tracing::error!(
            "vanish: could not finish erasing {short}; their events stay hidden, and torii tries again at its next start"
        );
    }
}

/// Erase each key sent, in turn, for as long as the view lives.
fn erase_worker(view: Weak<View>, rx: mpsc::Receiver<PublicKey>) {
    while let Ok(pk) = rx.recv() {
        let Some(v) = view.upgrade() else {
            return;
        };
        v.erase_held(pk);
    }
}

fn line(pk: &PublicKey, until: Timestamp) -> Vec<u8> {
    let mut b = serde_json::to_vec(&Line {
        pubkey: pk.to_hex(),
        until: until.as_secs(),
    })
    .unwrap_or_default();
    b.push(b'\n');
    b
}

/// The requests a file holds, the newest per key, and false if it has
/// content but none of it parses. Reads 0.42's first format, a JSON array
/// of the signed requests, too. A line that doesn't parse (the tail of an
/// append a crash cut short) is skipped.
fn parse_file(b: &[u8]) -> (HashMap<PublicKey, Timestamp>, bool) {
    let mut out: HashMap<PublicKey, Timestamp> = HashMap::new();
    let mut keep = |pk: PublicKey, t: Timestamp| {
        let held = out.entry(pk).or_insert(t);
        *held = (*held).max(t);
    };
    if b.trim_ascii_start().starts_with(b"[") {
        return match serde_json::from_slice::<Vec<Event>>(b) {
            Ok(evs) => {
                for ev in evs.into_iter().filter(|e| e.verify().is_ok()) {
                    keep(ev.pubkey, ev.created_at);
                }
                (out, true)
            }
            Err(_) => (out, false),
        };
    }
    let mut bad = 0;
    for l in b
        .split(|c| *c == b'\n')
        .filter(|l| !l.trim_ascii().is_empty())
    {
        match serde_json::from_slice::<Line>(l)
            .ok()
            .and_then(|l| Some((PublicKey::from_hex(&l.pubkey).ok()?, l.until)))
        {
            Some((pk, t)) => keep(pk, Timestamp::from_secs(t)),
            None => bad += 1,
        }
    }
    if bad > 0 {
        tracing::warn!("vanish: skipped {bad} unreadable lines of the requests file");
    }
    let ok = bad == 0 || !out.is_empty();
    (out, ok)
}

/// What [`View::save`] and ingest do with a request to vanish or an event
/// it refuses. None: carry on and store it.
pub(super) enum Gate {
    /// A request naming torii, acted on and not stored.
    Vanished,
    /// Acted on, but not saved to disk: the client should send it again.
    Unsaved(String),
    /// A request naming torii that isn't taken, and why.
    Invalid(String),
    /// Refused: its author asked to vanish.
    Refused,
}

impl View {
    pub(super) fn vanish_gate(&self, ev: &Event) -> Option<Gate> {
        if self.names_torii(ev) {
            return Some(self.vanish(ev));
        }
        self.vanished(ev).then_some(Gate::Refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_keeps_the_newest_request_per_key_and_skips_a_torn_line() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let mut file = Vec::new();
        file.extend(line(&a, Timestamp::from_secs(20)));
        file.extend(line(&b, Timestamp::from_secs(5)));
        file.extend(line(&a, Timestamp::from_secs(10)));
        file.extend(b"{\"pubkey\":\"ab");
        let (got, ok) = parse_file(&file);
        assert!(ok);
        assert_eq!(got.get(&a), Some(&Timestamp::from_secs(20)));
        assert_eq!(got.get(&b), Some(&Timestamp::from_secs(5)));
        assert!(!parse_file(b"not json\n").1);
    }

    fn request(k: &Keys, at: u64, content: &str) -> Event {
        EventBuilder::new(Kind::from(kinds::VANISH), content)
            .tag(Tag::parse(["relay", ALL_RELAYS]).unwrap())
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(k)
            .unwrap()
    }

    #[test]
    fn requests_are_checked_bounded_and_never_forgotten() {
        let (v, dir) = super::super::tests::view();
        let now = Timestamp::now().as_secs();
        let k = Keys::generate();
        assert!(
            matches!(v.vanish(&request(&k, now + 3600, "")), Gate::Invalid(_)),
            "dated an hour ahead"
        );
        assert!(
            matches!(
                v.vanish(&request(&k, now, &"x".repeat(MAX_REQUEST_BYTES))),
                Gate::Invalid(_)
            ),
            "too big"
        );
        assert!(v.vanished.reading().until.is_empty());
        // Fill up with old requests.
        let genuine = Keys::generate();
        assert!(matches!(
            v.vanish(&request(&genuine, now - 60, "")),
            Gate::Vanished
        ));
        {
            let mut held = v.vanished.writing();
            let mut n = 0u32;
            while held.until.len() < MAX_REQUESTS {
                n += 1;
                let mut b = [7u8; 32];
                b[..4].copy_from_slice(&n.to_be_bytes());
                if let Ok(pk) = PublicKey::from_slice(&b) {
                    held.until.insert(pk, Timestamp::from_secs(1));
                }
            }
        }
        // A stranger's new request past the cap is refused, whatever its
        // date, and the genuine one stays.
        let late = Keys::generate();
        assert!(matches!(
            v.vanish(&request(&late, now, "")),
            Gate::Invalid(_)
        ));
        assert!(
            v.vanished
                .reading()
                .until
                .contains_key(&genuine.public_key())
        );
        assert!(!v.vanished.reading().until.contains_key(&late.public_key()));
        // A member's always counts.
        v.access.set([late.public_key()]);
        assert!(matches!(v.vanish(&request(&late, now, "")), Gate::Vanished));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_first_format_still_loads() {
        let k = Keys::generate();
        let req = EventBuilder::new(Kind::from(kinds::VANISH), "")
            .tag(Tag::parse(["relay", ALL_RELAYS]).unwrap())
            .finalize(&k)
            .unwrap();
        let file = serde_json::to_vec(&vec![&req]).unwrap();
        let (got, ok) = parse_file(&file);
        assert!(ok);
        assert_eq!(got.get(&k.public_key()), Some(&req.created_at));
    }
}
