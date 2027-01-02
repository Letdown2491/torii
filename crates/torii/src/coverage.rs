//! Feed coverage: which of a member's follows torii can read, and why not
//! for the ones it can't.
//!
//! It is built only from what torii already knows, and sends nothing: the
//! follows' relay lists in the store, the rule ingest routes by
//! ([`feed_relays`]), this generation's relay profile (deliveries, and
//! relays that answered a feed REQ with CLOSED), the pool's failed dials,
//! and the saved reputation.
//!
//! A follow is covered when at least one relay torii reads them from works,
//! partly covered when others of those relays don't, and unreachable when
//! none does, or torii has no usable relay of theirs to read at all.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nostr::prelude::*;
use serde::Serialize;

use crate::AppState;
use crate::profile::RelayStat;

/// How many of an author's own relays the feed reads them from.
pub const RELAYS_PER_AUTHOR: usize = 2;
/// The most unreachable follows named in a report; the counts cover all.
pub const NAMED_MAX: usize = 200;

/// The relays the feed reads an author from, out of their usable write
/// relays: the first few, skipping those `dead` says deliver nothing while
/// `avoid` is on. An author whose relays are all dead keeps them, so they
/// are still sampled and can recover.
pub fn feed_relays(usable: Vec<String>, avoid: bool, dead: impl Fn(&str) -> bool) -> Vec<String> {
    if avoid {
        let live: Vec<String> = usable
            .iter()
            .filter(|u| !dead(u))
            .take(RELAYS_PER_AUTHOR)
            .cloned()
            .collect();
        if !live.is_empty() {
            return live;
        }
    }
    usable.into_iter().take(RELAYS_PER_AUTHOR).collect()
}

/// How one relay is doing for the feed, as far as torii can tell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    /// Delivering, or nothing says otherwise yet.
    Ok,
    /// torii's last dial to it failed.
    Offline,
    /// It answered the feed's REQ with CLOSED.
    Refusing,
    /// The saved reputation says it delivers next to nothing.
    Silent,
}

/// Why a follow is unreachable.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// torii has found no kind 10002 for them.
    NoRelayList,
    /// Their relay list names no relay torii can dial.
    NoUsableRelays,
    Offline,
    Refusing,
    Silent,
    /// A mix of the three above.
    Dead,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cover {
    Covered,
    Partly,
    Unreachable(Reason),
}

/// Classify one follow. `usable` is None without a relay list, else their
/// usable write relays.
pub fn classify(
    usable: Option<Vec<String>>,
    avoid: bool,
    health: impl Fn(&str) -> Health,
    dead: impl Fn(&str) -> bool,
) -> Cover {
    let Some(usable) = usable else {
        return Cover::Unreachable(Reason::NoRelayList);
    };
    if usable.is_empty() {
        return Cover::Unreachable(Reason::NoUsableRelays);
    }
    let read: Vec<Health> = feed_relays(usable, avoid, dead)
        .iter()
        .map(|u| health(u))
        .collect();
    let ok = read.iter().filter(|h| **h == Health::Ok).count();
    if ok == read.len() {
        return Cover::Covered;
    }
    if ok > 0 {
        return Cover::Partly;
    }
    let all = |h: Health| read.iter().all(|x| *x == h);
    Cover::Unreachable(if all(Health::Offline) {
        Reason::Offline
    } else if all(Health::Refusing) {
        Reason::Refusing
    } else if all(Health::Silent) {
        Reason::Silent
    } else {
        Reason::Dead
    })
}

#[derive(Serialize, Clone)]
pub struct Unreachable {
    pub pubkey: String,
    pub npub: String,
    pub name: String,
    pub reason: Reason,
    /// When torii last stored a note of theirs, if it has one.
    #[serde(rename = "lastNote", skip_serializing_if = "Option::is_none")]
    pub last_note: Option<u64>,
}

/// One member's coverage report.
#[derive(Serialize, Clone, Default)]
pub struct Report {
    /// Whether torii fetches this member's follows at all.
    pub ingesting: bool,
    /// Whether fetching is paused for everyone.
    pub paused: bool,
    pub follows: usize,
    pub covered: usize,
    pub partly: usize,
    pub unreachable: usize,
    /// Unreachable follows by reason.
    pub reasons: HashMap<String, usize>,
    /// The unreachable follows, up to [`NAMED_MAX`].
    pub named: Vec<Unreachable>,
    #[serde(rename = "namedMax")]
    pub named_max: usize,
}

/// `member`'s coverage, from the store and what ingest has learned. Reads
/// the store, so call it off the async workers (block_in_place).
pub fn report(state: &Arc<AppState>, member: PublicKey) -> Report {
    let cfg = state.config();
    let mut out = Report {
        named_max: NAMED_MAX,
        ingesting: cfg.ingest_keys().contains(&member),
        paused: cfg.ingest.paused,
        ..Default::default()
    };
    let view = &state.view;
    let Some(list) = view.latest(member, Kind::ContactList) else {
        return out;
    };
    let mut seen = HashSet::new();
    let follows: Vec<PublicKey> = list
        .tags
        .public_keys()
        .filter(|p| *p != member && seen.insert(*p))
        .take(crate::ingest::MAX_FOLLOWS_PER_MEMBER)
        .collect();
    out.follows = follows.len();
    let stats: HashMap<String, RelayStat> = state
        .profiler
        .snapshot()
        .into_iter()
        .map(|s| (s.url.clone(), s))
        .collect();
    let rep = &state.reputation;
    let dead = |u: &str| rep.is_empty(u);
    let health = |u: &str| -> Health {
        let st = stats.get(u);
        if st.is_some_and(|s| s.events > 0) {
            Health::Ok
        } else if crate::pool::failing(u) {
            Health::Offline
        } else if st.is_some_and(|s| s.refused) {
            Health::Refusing
        } else if rep.is_empty(u) {
            Health::Silent
        } else {
            Health::Ok
        }
    };
    let avoid = cfg.ingest.avoid_dead_relays;
    let mut missing: Vec<(PublicKey, Reason)> = Vec::new();
    for f in follows {
        let usable = view.latest(f, Kind::RelayList).map(|ev| {
            let (_, write) = crate::outbox::parse_relay_list(&ev);
            crate::net::relay_targets(&state.own, write)
        });
        match classify(usable, avoid, health, dead) {
            Cover::Covered => out.covered += 1,
            Cover::Partly => out.partly += 1,
            Cover::Unreachable(r) => {
                out.unreachable += 1;
                missing.push((f, r));
            }
        }
    }
    for (_, r) in &missing {
        let key = serde_json::to_value(r)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        *out.reasons.entry(key).or_default() += 1;
    }
    missing.truncate(NAMED_MAX);
    let keys: Vec<PublicKey> = missing.iter().map(|(k, _)| *k).collect();
    let cards = view.profile_cards(&keys);
    out.named = missing
        .into_iter()
        .map(|(k, reason)| Unreachable {
            pubkey: k.to_hex(),
            npub: k.to_bech32().unwrap_or_default(),
            name: cards
                .get(&k)
                .and_then(crate::util::profile_name)
                .unwrap_or_default(),
            reason,
            last_note: view
                .latest(k, Kind::TextNote)
                .map(|e| e.created_at.as_secs()),
        })
        .collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(us: &[&str]) -> Option<Vec<String>> {
        Some(us.iter().map(|u| u.to_string()).collect())
    }

    #[test]
    fn follows_are_classified_by_the_relays_the_feed_reads() {
        let health = |u: &str| match u {
            "wss://off" => Health::Offline,
            "wss://no" => Health::Refusing,
            "wss://quiet" => Health::Silent,
            _ => Health::Ok,
        };
        let dead = |u: &str| u == "wss://quiet";
        let c = |us: Option<Vec<String>>, avoid| classify(us, avoid, health, dead);
        assert_eq!(c(None, true), Cover::Unreachable(Reason::NoRelayList));
        assert_eq!(
            c(urls(&[]), true),
            Cover::Unreachable(Reason::NoUsableRelays)
        );
        assert_eq!(c(urls(&["wss://a"]), true), Cover::Covered);
        assert_eq!(c(urls(&["wss://a", "wss://off"]), true), Cover::Partly);
        assert_eq!(
            c(urls(&["wss://off"]), true),
            Cover::Unreachable(Reason::Offline)
        );
        assert_eq!(c(urls(&["wss://no", "wss://no2"]), true), Cover::Partly);
        assert_eq!(
            c(urls(&["wss://no"]), true),
            Cover::Unreachable(Reason::Refusing)
        );
        assert_eq!(
            c(urls(&["wss://off", "wss://no"]), true),
            Cover::Unreachable(Reason::Dead)
        );
        // Avoiding dead relays reads past a silent one; without it, the
        // feed reads the first two whatever they are.
        assert_eq!(c(urls(&["wss://quiet", "wss://a"]), true), Cover::Covered);
        assert_eq!(c(urls(&["wss://quiet", "wss://a"]), false), Cover::Partly);
        assert_eq!(
            c(urls(&["wss://quiet", "wss://off", "wss://a"]), false),
            Cover::Unreachable(Reason::Dead)
        );
        // All dead: the feed keeps them, and they stay unreachable.
        assert_eq!(
            c(urls(&["wss://quiet"]), true),
            Cover::Unreachable(Reason::Silent)
        );
    }
}
