//! How well each source relay feeds torii.
//!
//! The [`Profiler`] covers the current routing generation: for each relay the
//! feed subscribes to, how many authors it was asked about, how many events
//! it delivered, how long its first EOSE took and when it last delivered,
//! and whether it speaks NIP-77. The owner's dashboard shows it.
//!
//! The [`Reputation`] outlives restarts (relay-reputation.json, in the
//! format 0.38 wrote). Every few minutes each relay's new deliveries become one
//! sample of an average. A relay that has delivered next to nothing across
//! enough recent samples is dead weight, and routing avoids it while
//! `avoid_dead_relays` is on. A verdict expires after six hours so the relay
//! is tried again.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::util::Locked as _;
use serde::{Deserialize, Serialize};

/// A routed relay with nothing delivered this long after its subscription
/// is dead weight on the dashboard.
const DEAD_AFTER: Duration = Duration::from_secs(20);

#[derive(Clone)]
pub struct RelayStat {
    pub url: String,
    pub authors: usize,
    pub events: u64,
    pub subbed_at: Instant,
    pub last_event_at: Option<Instant>,
    pub eose_ms: u64,
    eosed: bool,
    /// The relay answered a feed REQ with CLOSED this generation.
    pub refused: bool,
    generation: u64,
    /// A negentropy reconcile has been tried.
    pub neg_checked: bool,
    pub neg_supported: bool,
    neg_checked_at: Option<Instant>,
    /// Events pulled in by negentropy.
    pub neg_gained: u64,
    /// Failed passes in a row: a relay that has proven capable gets one free.
    neg_fails: u32,
}

impl RelayStat {
    /// Routed some authors, and has delivered nothing for a while.
    pub fn dead_weight(&self) -> bool {
        self.authors > 0 && self.events == 0 && self.subbed_at.elapsed() > DEAD_AFTER
    }
}

#[derive(Default)]
pub struct Profiler {
    inner: Mutex<ProfilerInner>,
}

#[derive(Default)]
struct ProfilerInner {
    relays: HashMap<String, RelayStat>,
    generation: u64,
}

/// The fleet in numbers: relays, productive, dead weight, events delivered.
pub struct Totals {
    pub relays: usize,
    pub productive: usize,
    pub dead: usize,
    pub events: u64,
    /// Relays that have sent all they had (EOSE) or turned out dead weight.
    pub answered: usize,
}

impl Profiler {
    /// A new routing table: relays not subscribed under it stop counting.
    /// Relays the previous one didn't use either are forgotten, so a long
    /// run's churn of follows' relays doesn't pile up.
    pub fn start_generation(&self) {
        let mut p = self.inner.locked();
        let prev = p.generation;
        p.relays.retain(|_, s| s.generation >= prev);
        p.generation += 1;
    }

    pub fn on_subscribe(&self, url: &str, authors: usize) {
        let mut p = self.inner.locked();
        let generation = p.generation;
        let s = p
            .relays
            .entry(url.to_string())
            .or_insert_with(|| fresh(url));
        s.authors = authors;
        s.subbed_at = Instant::now();
        s.eosed = false;
        s.refused = false;
        s.generation = generation;
    }

    /// The relay ended a feed subscription with CLOSED.
    pub fn on_closed(&self, url: &str) {
        if let Some(s) = self.inner.locked().relays.get_mut(url) {
            s.refused = true;
        }
    }

    pub fn on_event(&self, url: &str) {
        let mut p = self.inner.locked();
        let s = p
            .relays
            .entry(url.to_string())
            .or_insert_with(|| fresh(url));
        s.events += 1;
        s.last_event_at = Some(Instant::now());
    }

    /// The relay's first EOSE this generation, `latency` after subscribing.
    pub fn on_eose(&self, url: &str, latency: Duration) {
        let mut p = self.inner.locked();
        if let Some(s) = p.relays.get_mut(url)
            && !s.eosed
        {
            s.eosed = true;
            s.eose_ms = latency.as_millis() as u64;
        }
    }

    /// The outcome of a reconcile pass against a relay. A relay that has
    /// worked keeps its standing through one failed pass (a flaky circuit
    /// or a restart); two in a row, or a first failure, mark it incapable.
    pub fn on_negentropy(&self, url: &str, supported: bool, gained: u64) {
        let mut p = self.inner.locked();
        let s = p
            .relays
            .entry(url.to_string())
            .or_insert_with(|| fresh(url));
        s.neg_checked = true;
        s.neg_checked_at = Some(Instant::now());
        s.neg_gained += gained;
        if supported {
            s.neg_supported = true;
            s.neg_fails = 0;
            return;
        }
        s.neg_fails += 1;
        if !s.neg_supported || s.neg_fails >= 2 {
            s.neg_supported = false;
        }
    }

    /// Whether to skip asking `url` for a reconcile: it was found incapable
    /// less than `recheck` ago. Capable relays are never skipped.
    pub fn neg_skip(&self, url: &str, recheck: Duration) -> bool {
        let p = self.inner.locked();
        p.relays.get(url).is_some_and(|s| {
            s.neg_checked
                && !s.neg_supported
                && s.neg_checked_at.is_some_and(|t| t.elapsed() < recheck)
        })
    }

    /// This generation's relays, most productive first.
    pub fn snapshot(&self) -> Vec<RelayStat> {
        let p = self.inner.locked();
        let mut out: Vec<RelayStat> = p
            .relays
            .values()
            .filter(|s| s.generation == p.generation)
            .cloned()
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.events));
        out
    }

    pub fn totals(&self) -> Totals {
        let mut t = Totals {
            relays: 0,
            productive: 0,
            dead: 0,
            events: 0,
            answered: 0,
        };
        for s in self.snapshot() {
            t.relays += 1;
            if s.eosed || s.dead_weight() {
                t.answered += 1;
            }
            t.events += s.events;
            if s.events > 0 {
                t.productive += 1;
            } else if s.dead_weight() {
                t.dead += 1;
            }
        }
        t
    }
}

fn fresh(url: &str) -> RelayStat {
    RelayStat {
        url: url.to_string(),
        authors: 0,
        events: 0,
        subbed_at: Instant::now(),
        last_event_at: None,
        eose_ms: 0,
        eosed: false,
        refused: false,
        generation: 0,
        neg_checked: false,
        neg_supported: false,
        neg_checked_at: None,
        neg_gained: 0,
        neg_fails: 0,
    }
}

/// Weight of a new sample in the average.
const ALPHA: f64 = 0.3;
/// Samples before a relay's average is trusted.
const MIN_SAMPLES: u32 = 5;
/// Fewer events per sample than this is "empty for this feed".
const EMPTY_BELOW: f64 = 1.0;
const MAX_RELAYS: usize = 2000;
/// A verdict older than this is stale and the relay gets another chance.
const RECOVERY_SECS: u64 = 6 * 3600;

pub const REPUTATION_FILE: &str = "relay-reputation.json";

#[derive(Serialize, Deserialize, Clone)]
struct Rep {
    ev: f64,
    n: u32,
    at: u64,
}

pub struct Reputation {
    /// Where it's saved; a live `data_dir` change moves it.
    path: Mutex<PathBuf>,
    inner: Mutex<RepInner>,
}

#[derive(Default)]
struct RepInner {
    m: HashMap<String, Rep>,
    /// The cumulative count seen at the last sample, this run only.
    last: HashMap<String, u64>,
    dirty: bool,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Reputation {
    /// Read the saved profile; missing or corrupt means empty.
    pub fn load(path: PathBuf) -> Self {
        let m = crate::personal::load_json(&path);
        Self {
            path: Mutex::new(path),
            inner: Mutex::new(RepInner {
                m,
                ..Default::default()
            }),
        }
    }

    /// Record a relay's cumulative delivered count; what's new since the last
    /// sample is one observation.
    pub fn sample(&self, url: &str, cumulative: u64) {
        let mut r = self.inner.locked();
        let prev = r.last.insert(url.to_string(), cumulative).unwrap_or(0);
        // A count that went down was reset (a new run): it's all new.
        let delta = if cumulative < prev {
            cumulative
        } else {
            cumulative - prev
        } as f64;
        let at = now();
        match r.m.get_mut(url) {
            Some(rep) => {
                rep.ev = rep.ev * (1.0 - ALPHA) + delta * ALPHA;
                rep.n += 1;
                rep.at = at;
            }
            None => {
                r.m.insert(
                    url.to_string(),
                    Rep {
                        ev: delta,
                        n: 1,
                        at,
                    },
                );
                while r.m.len() > MAX_RELAYS {
                    let Some(oldest) = r.m.iter().min_by_key(|(_, v)| v.at).map(|(k, _)| k.clone())
                    else {
                        break;
                    };
                    r.m.remove(&oldest);
                    r.last.remove(&oldest);
                }
            }
        }
        r.dirty = true;
    }

    /// Proven to deliver next to nothing: enough samples, a low average, and
    /// sampled recently enough that the verdict still holds.
    pub fn is_empty(&self, url: &str) -> bool {
        let r = self.inner.locked();
        let Some(rep) = r.m.get(url) else {
            return false;
        };
        rep.n >= MIN_SAMPLES
            && now().saturating_sub(rep.at) <= RECOVERY_SECS
            && rep.ev < EMPTY_BELOW
    }

    /// Save to `path` from now on, starting now.
    pub fn relocate(&self, path: PathBuf) -> std::io::Result<()> {
        *self.path.locked() = path;
        self.inner.locked().dirty = true;
        self.write()
    }

    pub fn save(&self) {
        let _ = self.write();
    }

    fn write(&self) -> std::io::Result<()> {
        let bytes = {
            let mut r = self.inner.locked();
            if !r.dirty {
                return Ok(());
            }
            r.dirty = false;
            serde_json::to_vec(&r.m)
        };
        let r = bytes
            .map_err(std::io::Error::other)
            .and_then(|b| crate::personal::save_atomic(&self.path.locked(), &b));
        if r.is_err() {
            // Try again at the next save.
            self.inner.locked().dirty = true;
        }
        r
    }
}

/// "12s", "5m", "3h": how long ago, as the dashboard shows it.
pub fn short_dur(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else {
        format!("{}h", s / 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_is_dead_weight_only_after_enough_empty_samples() {
        let dir = std::env::temp_dir().join(format!("torii-rep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = Reputation::load(dir.join(REPUTATION_FILE));
        for _ in 0..MIN_SAMPLES - 1 {
            r.sample("wss://empty", 0);
            r.sample("wss://busy", 0);
        }
        assert!(!r.is_empty("wss://empty"), "judged before enough samples");
        r.sample("wss://empty", 0);
        assert!(r.is_empty("wss://empty"));
        // Twenty new events since the last sample lift the average well clear.
        r.sample("wss://busy", 20);
        assert!(!r.is_empty("wss://busy"));
        // The verdict survives a restart.
        r.save();
        let again = Reputation::load(dir.join(REPUTATION_FILE));
        assert!(again.is_empty("wss://empty"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_profiler_forgets_relays_two_generations_unused() {
        let p = Profiler::default();
        p.start_generation();
        p.on_subscribe("wss://a", 1);
        p.on_subscribe("wss://b", 1);
        p.start_generation();
        p.on_subscribe("wss://a", 1);
        p.start_generation();
        let kept: Vec<String> = p.inner.locked().relays.keys().cloned().collect();
        assert_eq!(kept, vec!["wss://a".to_string()]);
    }

    #[test]
    fn short_durations() {
        assert_eq!(short_dur(Duration::from_secs(5)), "5s");
        assert_eq!(short_dur(Duration::from_secs(300)), "5m");
        assert_eq!(short_dur(Duration::from_secs(7300)), "2h");
    }
}
