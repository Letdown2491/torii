//! The owner's ban lists, set through NIP-86 (`banpubkey`, `banevent` and
//! their pairs).
//!
//! A banned event is deleted from the store when it's banned, and refused
//! from then on from everyone: members, public mode's writers and ingest
//! alike.
//!
//! A banned key is no longer a member (NIP-86 removes it from the member
//! list), and torii refuses every event it signed that a client sends,
//! whether a member re-sends it or a stranger does in public mode. What it
//! wrote before the ban is kept, since a ban isn't an erase, but public
//! mode never serves it. Ingest still fetches a banned key's notes for the
//! members who follow them: that's each member's choice, and the owner has
//! `banevent` for a single event.
//!
//! Both lists live in a file of their own in the data dir, rewritten whole
//! on each change. They're short, and changed by hand, one call at a time.

use std::path::PathBuf;
use std::sync::Mutex;

use super::*;
use crate::util::{Locked as _, Shared as _};

/// The most keys, and the most events, each list holds.
pub const MAX_BANS: usize = 10_000;
/// The longest reason kept with a ban, in characters.
pub const MAX_REASON: usize = 500;

#[derive(Default, Clone)]
pub(super) struct Bans {
    pubkeys: HashMap<PublicKey, Ban>,
    events: HashMap<EventId, Ban>,
}

/// One ban: why, and when (Unix seconds).
#[derive(Clone, Default)]
pub struct Ban {
    pub reason: String,
    pub at: u64,
}

/// Where the lists are saved. Held while one is changed, so the file and
/// the lists in memory always agree.
pub(super) type File = Mutex<Option<PathBuf>>;

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Json {
    #[serde(default)]
    pubkeys: Vec<Entry>,
    #[serde(default)]
    events: Vec<Entry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    reason: String,
    #[serde(default)]
    at: u64,
}

impl Bans {
    fn to_json(&self) -> Vec<u8> {
        let entry = |pubkey: Option<String>, id: Option<String>, b: &Ban| Entry {
            pubkey,
            id,
            reason: b.reason.clone(),
            at: b.at,
        };
        let mut out = Json {
            pubkeys: self
                .pubkeys
                .iter()
                .map(|(pk, r)| entry(Some(pk.to_hex()), None, r))
                .collect(),
            events: self
                .events
                .iter()
                .map(|(id, r)| entry(None, Some(id.to_hex()), r))
                .collect(),
        };
        out.pubkeys.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
        out.events.sort_by(|a, b| a.id.cmp(&b.id));
        serde_json::to_vec_pretty(&out).unwrap_or_default()
    }

    /// The lists a file holds, or None if it doesn't parse. An entry that
    /// doesn't parse is skipped.
    fn parse(b: &[u8]) -> Option<Self> {
        let j: Json = serde_json::from_slice(b).ok()?;
        let ban = |e: &Entry| Ban {
            reason: e.reason.chars().take(MAX_REASON).collect(),
            at: e.at,
        };
        let mut bans = Self::default();
        for e in j.pubkeys.into_iter().take(MAX_BANS) {
            if let Some(pk) = e.pubkey.as_ref().and_then(|s| PublicKey::from_hex(s).ok()) {
                bans.pubkeys.insert(pk, ban(&e));
            }
        }
        for e in j.events.into_iter().take(MAX_BANS) {
            if let Some(id) = e.id.as_ref().and_then(|s| EventId::from_hex(s).ok()) {
                bans.events.insert(id, ban(&e));
            }
        }
        Some(bans)
    }
}

impl Ban {
    fn now(reason: &str) -> Self {
        Self {
            reason: reason.to_string(),
            at: Timestamp::now().as_secs(),
        }
    }
}

impl View {
    /// Load the ban lists, and save them at `path` from now on. False if
    /// the file exists but doesn't parse.
    pub fn setup_bans(&self, path: PathBuf) -> bool {
        let loaded = match std::fs::read(&path) {
            Ok(b) => Bans::parse(&b),
            Err(_) => Some(Bans::default()),
        };
        let ok = loaded.is_some();
        let bans = loaded.unwrap_or_default();
        let (keys, events) = (bans.pubkeys.len(), bans.events.len());
        *self.bans.writing() = bans;
        *self.bans_file.locked() = Some(path);
        if keys + events > 0 {
            tracing::info!("bans: {keys} keys and {events} events banned");
        }
        ok
    }

    /// Save the ban lists at `path` from now on, starting now (a live
    /// `data_dir` change).
    pub fn relocate_bans(&self, path: PathBuf) -> std::io::Result<()> {
        let mut file = self.bans_file.locked();
        *file = Some(path.clone());
        let b = self.bans.reading().to_json();
        crate::personal::save_atomic(&path, &b)
    }

    /// Change the lists: `f` edits a copy, which is saved, then put in
    /// effect. Nothing changes if `f` or the save fails.
    fn change_bans(
        &self,
        f: impl FnOnce(&mut Bans) -> std::result::Result<(), String>,
    ) -> std::result::Result<(), String> {
        let file = self.bans_file.locked();
        let mut next = self.bans.reading().clone();
        f(&mut next)?;
        if let Some(path) = file.as_ref() {
            crate::personal::save_atomic(path, &next.to_json())
                .map_err(|e| format!("error: couldn't save the ban list: {e}"))?;
        }
        *self.bans.writing() = next;
        Ok(())
    }

    /// Ban `pk`, or change the reason for an existing ban.
    pub fn ban_pubkey(&self, pk: PublicKey, reason: &str) -> std::result::Result<(), String> {
        self.change_bans(|b| {
            if !b.pubkeys.contains_key(&pk) && b.pubkeys.len() >= MAX_BANS {
                return Err(format!(
                    "blocked: the ban list is full ({MAX_BANS} keys); unban some first"
                ));
            }
            b.pubkeys.insert(pk, Ban::now(reason));
            Ok(())
        })
    }

    pub fn unban_pubkey(&self, pk: &PublicKey) -> std::result::Result<(), String> {
        if !self.pubkey_banned(pk) {
            return Ok(());
        }
        self.change_bans(|b| {
            b.pubkeys.remove(pk);
            Ok(())
        })
    }

    /// Ban the event `id`, deleting it from the store. How many events went
    /// (0 if torii didn't hold it).
    pub fn ban_event(&self, id: EventId, reason: &str) -> std::result::Result<usize, String> {
        self.change_bans(|b| {
            if !b.events.contains_key(&id) && b.events.len() >= MAX_BANS {
                return Err(format!(
                    "blocked: the ban list is full ({MAX_BANS} events); unban some first"
                ));
            }
            b.events.insert(id, Ban::now(reason));
            Ok(())
        })?;
        // Banned first, so a copy arriving meanwhile is refused, not stored
        // again after the delete.
        self.store
            .delete(&[id])
            .map_err(|e| format!("error: banned, but deleting the stored copy failed: {e}"))
    }

    pub fn unban_event(&self, id: &EventId) -> std::result::Result<(), String> {
        if !self.bans.reading().events.contains_key(id) {
            return Ok(());
        }
        self.change_bans(|b| {
            b.events.remove(id);
            Ok(())
        })
    }

    pub fn pubkey_banned(&self, pk: &PublicKey) -> bool {
        self.bans.reading().pubkeys.contains_key(pk)
    }

    pub fn event_banned(&self, id: &EventId) -> bool {
        self.bans.reading().events.contains_key(id)
    }

    /// The banned keys, newest ban first.
    pub fn banned_pubkeys(&self) -> Vec<(PublicKey, Ban)> {
        let mut v: Vec<_> = self
            .bans
            .reading()
            .pubkeys
            .iter()
            .map(|(k, b)| (*k, b.clone()))
            .collect();
        v.sort_by_key(|(k, b)| (std::cmp::Reverse(b.at), k.to_hex()));
        v
    }

    /// The banned events, newest ban first.
    pub fn banned_events(&self) -> Vec<(EventId, Ban)> {
        let mut v: Vec<_> = self
            .bans
            .reading()
            .events
            .iter()
            .map(|(id, b)| (*id, b.clone()))
            .collect();
        v.sort_by_key(|(id, b)| (std::cmp::Reverse(b.at), id.to_hex()));
        v
    }

    /// Why a client may not publish `ev` here, if a ban refuses it.
    pub(super) fn ban_refuses(&self, ev: &Event) -> Option<&'static str> {
        let b = self.bans.reading();
        if b.events.contains_key(&ev.id) {
            Some("blocked: this event is banned from this relay")
        } else if b.pubkeys.contains_key(&ev.pubkey) {
            Some("blocked: its author is banned from this relay")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_round_trips_and_skips_bad_entries() {
        let (pk, id) = (
            Keys::generate().public_key(),
            EventId::from_byte_array([7; 32]),
        );
        let mut b = Bans::default();
        b.pubkeys.insert(pk, Ban::now("spam"));
        b.events.insert(id, Ban::now(""));
        let json = b.to_json();
        let back = Bans::parse(&json).unwrap();
        let got = back.pubkeys.get(&pk).unwrap();
        assert_eq!((got.reason.as_str(), got.at), ("spam", b.pubkeys[&pk].at));
        assert_eq!(back.events.get(&id).map(|b| b.reason.as_str()), Some(""));
        let odd = br#"{"pubkeys":[{"pubkey":"nope"},{"pubkey":null}],"events":[{"reason":"x"}]}"#;
        let back = Bans::parse(odd).unwrap();
        assert!(back.pubkeys.is_empty() && back.events.is_empty());
        assert!(Bans::parse(b"not json").is_none());
    }

    #[test]
    fn a_banned_event_is_deleted_and_refused() {
        let (v, dir) = super::super::tests::view();
        let k = Keys::generate();
        let ev = EventBuilder::new(Kind::TextNote, "hi")
            .finalize(&k)
            .unwrap();
        assert!(matches!(v.ingest_outcome(&ev), Ingested::New));
        assert_eq!(v.ban_event(ev.id, "").unwrap(), 1);
        assert!(!v.has(&ev.id));
        assert!(matches!(v.ingest_outcome(&ev), Ingested::Skipped));
        assert!(v.ban_refuses(&ev).is_some());
        v.unban_event(&ev.id).unwrap();
        assert!(v.ban_refuses(&ev).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
