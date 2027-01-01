//! Requests to vanish (NIP-62). A kind 62 that names torii, or
//! `ALL_RELAYS`, asks torii to erase everything its author published up to
//! the request's `created_at`, along with the gift wraps addressed to them,
//! and to refuse those events from then on. It applies to anyone, members
//! included: NIP-62 says a relay that restricts who may post must follow it
//! whatever the author's status.
//!
//! torii keeps the signed requests in their own file, not in the store: the
//! erase would otherwise delete the request itself, and the refusal has to
//! survive a restart. A NIP-09 deletion of a request changes nothing.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock, Weak};

use super::*;
use crate::util::Shared as _;

/// `kinds::VANISH`'s tag value that means every relay.
const ALL_RELAYS: &str = "ALL_RELAYS";
/// Events erased per store write.
const ERASE_BATCH: usize = 1000;
/// The most requests kept. Each is one key and a timestamp; past this, new
/// ones still erase but the oldest refusals are forgotten.
const MAX_REQUESTS: usize = 100_000;

/// Who asked to vanish, and up to when.
#[derive(Default)]
pub(super) struct Vanished {
    /// Where the requests are saved; a live `data_dir` change moves it.
    path: Option<PathBuf>,
    until: HashMap<PublicKey, Timestamp>,
    /// The signed requests, as stored in the file.
    requests: HashMap<PublicKey, Event>,
}

/// Where the requests are saved, and which URLs are torii's own. Set once
/// at startup.
pub struct VanishSetup {
    pub path: PathBuf,
    pub own: Arc<crate::own::OwnHosts>,
}

impl View {
    /// Load saved requests, and say where to save new ones. False if the
    /// file exists but doesn't parse.
    pub fn setup_vanish(self: &Arc<Self>, setup: VanishSetup) -> bool {
        let ok = match std::fs::read(&setup.path) {
            Ok(b) => match serde_json::from_slice::<Vec<Event>>(&b) {
                Ok(evs) => {
                    let mut v = self.vanished.writing();
                    v.path = Some(setup.path.clone());
                    for ev in evs.into_iter().filter(|e| e.verify().is_ok()) {
                        v.until.insert(ev.pubkey, ev.created_at);
                        v.requests.insert(ev.pubkey, ev);
                    }
                    true
                }
                Err(_) => false,
            },
            Err(_) => true,
        };
        self.vanished.writing().path = Some(setup.path.clone());
        let _ = self.vanish_setup.set((setup, Arc::downgrade(self)));
        ok
    }

    /// Save the requests at `path` from now on, starting now (a live
    /// `data_dir` change).
    pub fn relocate_vanished(&self, path: PathBuf) {
        let bytes = {
            let mut v = self.vanished.writing();
            v.path = Some(path.clone());
            serde_json::to_vec(&v.requests.values().collect::<Vec<_>>()).ok()
        };
        if let Some(b) = bytes {
            let _ = crate::personal::save_atomic(&path, &b);
        }
    }

    /// Whether `ev` is a request to vanish that names torii.
    pub fn names_torii(&self, ev: &Event) -> bool {
        if ev.kind.as_u16() != kinds::VANISH {
            return false;
        }
        let own = self.vanish_setup.get().map(|(s, _)| &s.own);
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

    /// Act on a request to vanish that names torii: refuse the author's
    /// events up to its time at once, and erase what's stored in the
    /// background. A request older than one already held changes nothing.
    pub(super) fn vanish(&self, req: &Event) {
        let (pk, until) = (req.pubkey, req.created_at);
        let snapshot = {
            let mut v = self.vanished.writing();
            if v.until.get(&pk).is_some_and(|t| *t >= until) {
                return;
            }
            if !v.until.contains_key(&pk) && v.until.len() >= MAX_REQUESTS {
                let oldest = v.until.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    v.until.remove(&k);
                    v.requests.remove(&k);
                }
            }
            v.until.insert(pk, until);
            v.requests.insert(pk, req.clone());
            serde_json::to_vec(&v.requests.values().collect::<Vec<_>>())
                .ok()
                .zip(v.path.clone())
        };
        let Some((_, me)) = self.vanish_setup.get() else {
            return;
        };
        if let Some((bytes, path)) = snapshot {
            let _ = crate::personal::save_atomic(&path, &bytes);
        }
        if self.access.admit(pk).is_some() {
            tracing::info!(
                "vanish: member {} asked every relay to erase them; their events are being erased here too",
                &pk.to_hex()[..8]
            );
        }
        let Some(view) = me.upgrade() else {
            return;
        };
        std::thread::spawn(move || {
            let n = view.erase(pk, until);
            tracing::info!(
                "vanish: erased {n} events of {} up to {}",
                &pk.to_hex()[..8],
                until.as_secs()
            );
        });
    }

    /// Delete what `pk` wrote and the gift wraps addressed to them, up to
    /// `until`. Returns how many events went.
    fn erase(&self, pk: PublicKey, until: Timestamp) -> usize {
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
                    Err(e) => {
                        tracing::warn!("vanish: reading {}: {e}", &pk.to_hex()[..8]);
                        break;
                    }
                };
                if page.is_empty() {
                    break;
                }
                let ids: Vec<EventId> = page.iter().map(|e| e.id).collect();
                match self.store.delete(&ids) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        }
        total
    }
}

/// Where requests are saved, torii's own URLs, and the view itself, for the
/// background erase. Set once by [`View::setup_vanish`].
pub(super) type Setup = OnceLock<(VanishSetup, Weak<View>)>;

/// What [`View::save`] and ingest do with a request to vanish or an event
/// it refuses. None: carry on and store it.
pub(super) enum Gate {
    /// A request naming torii, acted on and not stored.
    Vanished,
    /// Refused: its author asked to vanish.
    Refused,
}

impl View {
    pub(super) fn vanish_gate(&self, ev: &Event) -> Option<Gate> {
        if self.names_torii(ev) {
            self.vanish(ev);
            return Some(Gate::Vanished);
        }
        self.vanished(ev).then_some(Gate::Refused)
    }
}
