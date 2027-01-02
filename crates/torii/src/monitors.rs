//! Relay monitors (NIP-66): what monitors the owner trusts say about the
//! source relays torii reads follows from.
//!
//! With `[discovery] monitors` set, torii asks the discovery relays, at most
//! hourly, for those monitors' kind 30166 reports on the relays its feed
//! routing could use (`#d` with the relays' URLs), and their kind 10166
//! announcements, for how often each publishes. Nothing is fetched with no
//! monitors set, and torii never publishes either kind.
//!
//! The reports live in memory only. They are small, a refresh replaces them
//! within the hour anyway, and the first routing after a start fetches them
//! before it dials anything, so a state file would only add a file to move
//! with `data_dir`. They aren't kept in the store, where they would count
//! against retention and sit beside members' events for no reason.
//!
//! What a monitor says about a relay, from its newest report on it:
//!
//! - **up** when the report is fresh and carries a round-trip time
//!   (`rtt-open`, `rtt-read` or `rtt-write`): the monitor reached the relay;
//! - **down** when the report is fresh but has no round-trip time, and the
//!   monitor's announcement says it checks connections (`c` of `open`,
//!   `read`, `write` or `ws`): it tried and got nothing;
//! - **down** when the report is stale while the monitor itself is still
//!   publishing: monitors stop reporting on relays they can't reach;
//! - nothing otherwise: no report, a fresh report from a monitor that doesn't
//!   say it checks connections, or a stale one from a monitor that has gone
//!   quiet itself.
//!
//! A report is fresh for three times the frequency the monitor announces
//! (clamped to between an hour and a week), or a day without one. A relay
//! is offline when at least one trusted monitor has a view of it and every
//! one that does says down. As NIP-66 asks, a relay no monitor mentions is
//! never skipped, and when the monitors would have torii skip more than
//! three quarters of the candidates, their verdicts are set aside.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nostr::prelude::*;

use crate::pool;
use crate::util::Locked as _;

/// Relay discovery events: one monitor's report on one relay.
pub const KIND_REPORT: u16 = 30166;
/// A monitor's announcement: how often it publishes and what it checks.
pub const KIND_ANNOUNCE: u16 = 10166;
/// The most monitor keys used; the config warns past it.
pub const MAX_MONITORS: usize = 16;
/// How often the reports are fetched again.
pub const REFRESH: Duration = Duration::from_secs(3600);
/// The most relays asked about in one refresh.
const MAX_RELAYS: usize = 5000;
/// Relays per query. Each is asked for with and without a trailing slash,
/// and the answer should fit under a relay's default limit.
const D_CHUNK: usize = 50;
/// Queries in flight at once.
const PARALLEL: usize = 4;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a report stays fresh when its monitor announces no frequency.
const DEFAULT_WINDOW: u64 = 24 * 3600;
/// Fresh for this many of the monitor's announced periods.
const WINDOW_PERIODS: u64 = 3;
const MIN_WINDOW: u64 = 3600;
const MAX_WINDOW: u64 = 7 * 24 * 3600;
/// Round trips above this count as slow when ordering a follow's relays.
pub const SLOW_MS: u32 = 1000;

/// One monitor's newest report on one relay.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub at: u64,
    /// `rtt-open`, else `rtt-read`, in milliseconds.
    pub rtt: Option<u32>,
    /// Whether it carried any round-trip time, `rtt-write` included.
    pub reached: bool,
}

/// What a monitor's announcement says.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Announce {
    /// How long its reports stay fresh, in seconds.
    pub window: u64,
    /// Whether it checks that relays take connections.
    pub checks_open: bool,
}

impl Default for Announce {
    fn default() -> Self {
        Self {
            window: DEFAULT_WINDOW,
            checks_open: false,
        }
    }
}

/// A relay's URL as torii writes it: normalized, with no trailing slash.
/// Monitors use RFC 3986 normalization, which keeps the slash of an empty
/// path, so both spellings map here.
pub fn relay_key(raw: &str) -> Option<String> {
    crate::net::normalize(raw)
}

/// The relay a kind 30166 event reports on, and what it says.
pub fn parse_report(ev: &Event) -> Option<(String, Report)> {
    if ev.kind != Kind::from(KIND_REPORT) {
        return None;
    }
    let (mut url, mut open, mut read, mut reached) = (None, None, None, false);
    for t in ev.tags.iter() {
        let s = t.as_slice();
        let (Some(name), Some(v)) = (s.first(), s.get(1)) else {
            continue;
        };
        let ms = || {
            v.trim()
                .parse::<f64>()
                .ok()
                .filter(|m| m.is_finite() && *m >= 0.0)
        };
        match name.as_str() {
            "d" if url.is_none() => url = relay_key(v),
            "rtt-open" => {
                open = open.or(ms());
                reached |= ms().is_some();
            }
            "rtt-read" => {
                read = read.or(ms());
                reached |= ms().is_some();
            }
            "rtt-write" => reached |= ms().is_some(),
            _ => {}
        }
    }
    let rtt = open.or(read).map(|m| m.min(f64::from(u32::MAX)) as u32);
    Some((
        url?,
        Report {
            at: ev.created_at.as_secs(),
            rtt,
            reached,
        },
    ))
}

/// What a kind 10166 announcement says.
pub fn parse_announce(ev: &Event) -> Announce {
    let mut out = Announce::default();
    for t in ev.tags.iter() {
        let s = t.as_slice();
        let (Some(name), Some(v)) = (s.first(), s.get(1)) else {
            continue;
        };
        match name.as_str() {
            "frequency" => {
                if let Ok(secs) = v.trim().parse::<u64>()
                    && secs > 0
                {
                    out.window = secs
                        .saturating_mul(WINDOW_PERIODS)
                        .clamp(MIN_WINDOW, MAX_WINDOW);
                }
            }
            "c" => {
                out.checks_open |= matches!(
                    v.to_ascii_lowercase().as_str(),
                    "open" | "read" | "write" | "ws"
                );
            }
            _ => {}
        }
    }
    out
}

/// What one monitor says about one relay, if anything.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Say {
    Up(Option<u32>),
    Down,
}

/// What one monitor, announced as `ann` and last heard from at
/// `last_seen`, says from its newest report on a relay.
pub fn judge(r: &Report, ann: Announce, last_seen: u64, now: u64) -> Option<Say> {
    let fresh = |at: u64| now.saturating_sub(at) <= ann.window;
    if fresh(r.at) {
        if r.reached {
            Some(Say::Up(r.rtt))
        } else if ann.checks_open {
            Some(Say::Down)
        } else {
            None
        }
    } else if fresh(last_seen) {
        // Still publishing, but no longer about this relay.
        Some(Say::Down)
    } else {
        None
    }
}

/// The trusted monitors' view of one relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct Verdict {
    /// Monitors that say it's up, and down.
    pub up: usize,
    pub down: usize,
    /// The fastest round trip reported, in milliseconds.
    pub rtt: Option<u32>,
}

impl Verdict {
    pub fn offline(&self) -> bool {
        self.down > 0 && self.up == 0
    }

    fn add(&mut self, s: Say) {
        match s {
            Say::Down => self.down += 1,
            Say::Up(rtt) => {
                self.up += 1;
                self.rtt = match (self.rtt, rtt) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
        }
    }
}

/// The candidates to skip: those the monitors say are offline, unless that
/// would be more than three quarters of them, which says more about the
/// monitors than the relays. The bool says the verdicts were set aside.
pub fn skip_set(
    candidates: &[String],
    verdict: impl Fn(&str) -> Verdict,
) -> (HashSet<String>, bool) {
    let off: HashSet<String> = candidates
        .iter()
        .filter(|u| verdict(u).offline())
        .cloned()
        .collect();
    if off.len() * 4 > candidates.len() * 3 {
        return (HashSet::new(), true);
    }
    (off, false)
}

/// What the routing in effect took from the monitors, so coverage judges by
/// the same verdicts routing used.
#[derive(Default, Clone)]
pub struct Routed {
    /// Source relays left out because the monitors say they're offline.
    pub skipped: HashSet<String>,
    /// Round trips the monitors report, by relay.
    pub rtt: HashMap<String, u32>,
}

#[derive(Default)]
struct Monitor {
    ann: Announce,
    /// The newest report it has published, on any relay.
    last_seen: u64,
}

#[derive(Default)]
struct Inner {
    /// The monitors the reports are from.
    keys: Vec<PublicKey>,
    fetched_at: Option<Instant>,
    /// Relays asked about since the last full refresh.
    asked: HashSet<String>,
    monitors: HashMap<PublicKey, Monitor>,
    reports: HashMap<String, HashMap<PublicKey, Report>>,
    routed: Routed,
}

#[derive(Default)]
pub struct Monitors {
    inner: Mutex<Inner>,
}

fn now() -> u64 {
    Timestamp::now().as_secs()
}

impl Monitors {
    /// Fetch reports from `keys` on the discovery relays `disc` for `urls`:
    /// all of them when the last full refresh is over an hour old (or
    /// `force`), else only those not asked about yet. With no keys, forget
    /// everything and fetch nothing.
    pub async fn refresh(&self, keys: &[PublicKey], disc: &[String], urls: &[String], force: bool) {
        let (ask, full) = {
            let mut g = self.inner.locked();
            if g.keys != keys {
                *g = Inner {
                    keys: keys.to_vec(),
                    ..Default::default()
                };
            }
            if keys.is_empty() || disc.is_empty() {
                return;
            }
            let full = force || g.fetched_at.is_none_or(|t| t.elapsed() >= REFRESH);
            let room = if full {
                MAX_RELAYS
            } else {
                MAX_RELAYS.saturating_sub(g.asked.len())
            };
            let ask: Vec<String> = urls
                .iter()
                .filter(|u| full || !g.asked.contains(*u))
                .take(room)
                .cloned()
                .collect();
            (ask, full)
        };
        if ask.is_empty() && !full {
            return;
        }
        let announce = Filter::new()
            .authors(keys.to_vec())
            .kind(Kind::from(KIND_ANNOUNCE));
        let announcements = pool::fetch_many(disc, &announce, FETCH_TIMEOUT).await;
        // Each monitor's newest report, on any relay: whether it still runs.
        let newest = futures_util::future::join_all(keys.iter().map(|k| {
            let f = Filter::new()
                .author(*k)
                .kind(Kind::from(KIND_REPORT))
                .limit(1);
            async move { pool::fetch_many(disc, &f, FETCH_TIMEOUT).await }
        }))
        .await;
        let mut reports = Vec::new();
        let queries: Vec<Filter> = ask
            .chunks(D_CHUNK)
            .map(|chunk| {
                let ds = chunk.iter().flat_map(|u| [u.clone(), format!("{u}/")]);
                Filter::new()
                    .authors(keys.to_vec())
                    .kind(Kind::from(KIND_REPORT))
                    .identifiers(ds)
            })
            .collect();
        for group in queries.chunks(PARALLEL) {
            let got = futures_util::future::join_all(
                group
                    .iter()
                    .map(|f| pool::fetch_many(disc, f, FETCH_TIMEOUT)),
            )
            .await;
            reports.extend(got.into_iter().flatten());
        }

        let mut g = self.inner.locked();
        if g.keys != keys {
            // The monitors changed while this ran; the next refresh asks anew.
            return;
        }
        let trusted = |ev: &Event| keys.contains(&ev.pubkey);
        let mut latest_ann: HashMap<PublicKey, u64> = HashMap::new();
        for ev in announcements.iter().filter(|e| trusted(e)) {
            let at = ev.created_at.as_secs();
            if latest_ann.get(&ev.pubkey).is_some_and(|t| *t >= at) {
                continue;
            }
            latest_ann.insert(ev.pubkey, at);
            g.monitors.entry(ev.pubkey).or_default().ann = parse_announce(ev);
        }
        if full {
            g.reports.clear();
            g.asked.clear();
        }
        for ev in newest
            .iter()
            .flatten()
            .chain(reports.iter())
            .filter(|e| trusted(e))
        {
            let m = g.monitors.entry(ev.pubkey).or_default();
            m.last_seen = m.last_seen.max(ev.created_at.as_secs());
        }
        let asked: HashSet<&String> = ask.iter().collect();
        for ev in reports.iter().filter(|e| trusted(e)) {
            let Some((url, r)) = parse_report(ev) else {
                continue;
            };
            if !asked.contains(&url) {
                continue;
            }
            let by = g.reports.entry(url).or_default();
            if by.get(&ev.pubkey).is_none_or(|old| old.at < r.at) {
                by.insert(ev.pubkey, r);
            }
        }
        g.asked.extend(ask);
        if full {
            g.fetched_at = Some(Instant::now());
        }
        tracing::debug!(
            "monitors: {} report(s) on {} relay(s) from {} monitor(s)",
            reports.len(),
            g.reports.len(),
            keys.len()
        );
    }

    /// The trusted monitors' view of `url` now.
    pub fn verdict(&self, url: &str) -> Verdict {
        let g = self.inner.locked();
        verdict_in(&g, url, now())
    }

    /// Which of `candidates` routing should skip and how fast the rest
    /// are, by what the monitors say now. The bool says their verdicts were
    /// set aside (see [`skip_set`]).
    pub fn decide(&self, candidates: &[String]) -> (Routed, bool) {
        let g = self.inner.locked();
        let t = now();
        let (skipped, set_aside) = skip_set(candidates, |u| verdict_in(&g, u, t));
        let rtt = candidates
            .iter()
            .filter_map(|u| verdict_in(&g, u, t).rtt.map(|r| (u.clone(), r)))
            .collect();
        (Routed { skipped, rtt }, set_aside)
    }

    /// Keep `r` as what the routing in effect took from the monitors.
    pub fn set_routed(&self, r: Routed) {
        self.inner.locked().routed = r;
    }

    /// What the routing in effect took from the monitors.
    pub fn routed(&self) -> Routed {
        self.inner.locked().routed.clone()
    }

    /// Whether any monitors are in use.
    pub fn active(&self) -> bool {
        !self.inner.locked().keys.is_empty()
    }
}

fn verdict_in(g: &Inner, url: &str, now: u64) -> Verdict {
    let mut v = Verdict::default();
    let Some(by) = g.reports.get(url) else {
        return v;
    };
    for (k, r) in by {
        let m = g.monitors.get(k);
        let (ann, seen) = m.map_or((Announce::default(), r.at), |m| {
            (m.ann, m.last_seen.max(r.at))
        });
        if let Some(s) = judge(r, ann, seen, now) {
            v.add(s);
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(keys: &Keys, age: u64, tags: &[&[&str]]) -> Event {
        let tags = tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap());
        EventBuilder::new(Kind::from(KIND_REPORT), "")
            .tags(tags)
            .custom_created_at(Timestamp::from(now() - age))
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn reports_are_read_by_their_normalized_url() {
        let k = Keys::generate();
        let ev = report(
            &k,
            0,
            &[
                &["d", "wss://Relay.Example.com/"],
                &["rtt-open", "234"],
                &["rtt-read", "120"],
                &["n", "clearnet"],
            ],
        );
        let (url, r) = parse_report(&ev).unwrap();
        assert_eq!(url, "wss://relay.example.com");
        assert_eq!((r.rtt, r.reached), (Some(234), true));

        // rtt-read stands in when there is no rtt-open; rtt-write alone
        // still says the relay was reached.
        let ev = report(
            &k,
            0,
            &[&["d", "wss://a.example/path/"], &["rtt-read", "80"]],
        );
        let (url, r) = parse_report(&ev).unwrap();
        assert_eq!(
            (url.as_str(), r.rtt, r.reached),
            ("wss://a.example/path", Some(80), true)
        );
        let ev = report(&k, 0, &[&["d", "wss://a.example"], &["rtt-write", "9"]]);
        assert_eq!(parse_report(&ev).unwrap().1.rtt, None);
        assert!(parse_report(&ev).unwrap().1.reached);

        // No round trip, or a nonsense one: not reached.
        let ev = report(&k, 0, &[&["d", "wss://a.example"], &["rtt-open", "fast"]]);
        assert!(!parse_report(&ev).unwrap().1.reached);
        // No usable d tag, or another kind: not a report.
        assert!(parse_report(&report(&k, 0, &[&["rtt-open", "5"]])).is_none());
        assert!(parse_report(&report(&k, 0, &[&["d", "https://a.example"]])).is_none());
        let other = EventBuilder::new(Kind::from(1), "")
            .tags([Tag::identifier("wss://a.example")])
            .finalize(&k)
            .unwrap();
        assert!(parse_report(&other).is_none());
    }

    #[test]
    fn announcements_set_the_freshness_window() {
        let k = Keys::generate();
        let ann = |tags: &[&[&str]]| {
            let tags = tags.iter().map(|t| Tag::parse(t.iter().copied()).unwrap());
            parse_announce(
                &EventBuilder::new(Kind::from(KIND_ANNOUNCE), "")
                    .tags(tags)
                    .finalize(&k)
                    .unwrap(),
            )
        };
        let a = ann(&[&["frequency", "3600"], &["c", "open"], &["c", "nip11"]]);
        assert_eq!(
            a,
            Announce {
                window: 3 * 3600,
                checks_open: true
            }
        );
        // Clamped both ways; nonsense leaves the default.
        assert_eq!(ann(&[&["frequency", "60"]]).window, MIN_WINDOW);
        assert_eq!(ann(&[&["frequency", "9999999"]]).window, MAX_WINDOW);
        assert_eq!(ann(&[&["frequency", "soon"]]).window, DEFAULT_WINDOW);
        assert!(!ann(&[&["c", "nip11"], &["c", "dns"]]).checks_open);
        assert!(ann(&[&["c", "ws"]]).checks_open);
    }

    #[test]
    fn what_counts_as_offline() {
        let t = 1_000_000;
        let ann = Announce {
            window: 3 * 3600,
            checks_open: true,
        };
        let quiet = Announce {
            window: 3 * 3600,
            checks_open: false,
        };
        let r = |age: u64, rtt: Option<u32>| Report {
            at: t - age,
            rtt,
            reached: rtt.is_some(),
        };
        // Fresh with a round trip: up.
        assert_eq!(
            judge(&r(60, Some(200)), ann, t, t),
            Some(Say::Up(Some(200)))
        );
        // Fresh with none, from a monitor that checks connections: down.
        assert_eq!(judge(&r(60, None), ann, t, t), Some(Say::Down));
        // ... from one that doesn't say it does: no view.
        assert_eq!(judge(&r(60, None), quiet, t, t), None);
        // Stale while the monitor still publishes elsewhere: down.
        assert_eq!(
            judge(&r(86_400, Some(200)), ann, t - 60, t),
            Some(Say::Down)
        );
        // Stale, and the monitor has gone quiet too: no view.
        assert_eq!(judge(&r(86_400, Some(200)), ann, t - 86_400, t), None);
        // Without an announcement, a day is fresh.
        let none = Announce::default();
        assert_eq!(
            judge(&r(20 * 3600, Some(5)), none, t, t),
            Some(Say::Up(Some(5)))
        );
        assert_eq!(judge(&r(30 * 3600, Some(5)), none, t, t), Some(Say::Down));

        // Offline only when every monitor with a view says down.
        let mut v = Verdict::default();
        assert!(!v.offline(), "no monitor mentions it: never offline");
        v.add(Say::Down);
        assert!(v.offline());
        v.add(Say::Up(Some(300)));
        v.add(Say::Up(Some(90)));
        assert!(!v.offline());
        assert_eq!(v.rtt, Some(90));
    }

    #[test]
    fn monitors_that_condemn_most_relays_are_set_aside() {
        let urls: Vec<String> = (0..8).map(|i| format!("wss://r{i}.example")).collect();
        let down = |n: usize| {
            move |u: &str| {
                let i: usize = u[7..u.len() - 8].parse().unwrap();
                Verdict {
                    down: usize::from(i < n),
                    ..Default::default()
                }
            }
        };
        let (off, aside) = skip_set(&urls, down(6));
        assert_eq!((off.len(), aside), (6, false));
        let (off, aside) = skip_set(&urls, down(7));
        assert!(off.is_empty() && aside);
    }

    #[tokio::test]
    async fn no_monitors_means_nothing_is_fetched_or_skipped() {
        let m = Monitors::default();
        // A discovery relay nobody listens on: a fetch would only time out.
        let disc = vec!["ws://127.0.0.1:9".to_string()];
        let urls = vec!["wss://a.example".to_string()];
        let started = Instant::now();
        m.refresh(&[], &disc, &urls, true).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!m.active());
        assert!(m.decide(&urls).0.skipped.is_empty());
    }
}
