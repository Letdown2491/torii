//! What the background jobs share with the dashboard: counters to show, and
//! signals to start a job now instead of at its next tick.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use crate::util::Locked as _;
use tokio::sync::Notify;

/// The dashboard's control buttons and settings saves.
#[derive(Default)]
pub struct Wake {
    /// Re-resolve the follow graph and restart the feed (with a backfill).
    pub resolve: Notify,
    /// Reload the webs of trust.
    pub wot: Notify,
    /// Run a retention pass.
    pub gc: Notify,
    /// Run a negentropy reconcile pass.
    pub reconcile: Notify,
}

/// Minutes the ingest sparkline covers.
const SERIES_MINUTES: usize = 30;

/// Ingest counters for the owner's dashboard.
pub struct IngestStats {
    ingested: AtomicU64,
    authors: AtomicUsize,
    /// Events stored per minute, oldest first; the last is the current minute.
    series: Mutex<VecDeque<u32>>,
}

impl Default for IngestStats {
    fn default() -> Self {
        Self {
            ingested: AtomicU64::new(0),
            authors: AtomicUsize::new(0),
            series: Mutex::new(VecDeque::from(vec![0; SERIES_MINUTES])),
        }
    }
}

impl IngestStats {
    /// Count one newly stored event.
    pub fn record(&self) {
        self.ingested.fetch_add(1, Ordering::Relaxed);
        if let Some(last) = self.series.locked().back_mut() {
            *last += 1;
        }
    }

    pub fn set_authors(&self, n: usize) {
        self.authors.store(n, Ordering::Relaxed);
    }

    pub fn ingested(&self) -> u64 {
        self.ingested.load(Ordering::Relaxed)
    }

    pub fn authors(&self) -> usize {
        self.authors.load(Ordering::Relaxed)
    }

    pub fn series(&self) -> Vec<u32> {
        self.series.locked().iter().copied().collect()
    }

    /// Start a new minute.
    fn tick(&self) {
        let mut s = self.series.locked();
        s.pop_front();
        s.push_back(0);
    }

    /// Advance the sparkline every minute.
    pub async fn run(self: std::sync::Arc<Self>) {
        let mut every = tokio::time::interval(Duration::from_secs(60));
        every.tick().await;
        loop {
            every.tick().await;
            self.tick();
        }
    }
}

/// Where the first pass after setup has got to.
#[derive(Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    /// Not warming up: already warmed once, paused, or no members yet.
    #[default]
    Idle,
    Follows,
    RelayLists,
    History,
    Done,
}

/// The first pass after setup, for the Overview: until it finishes, the
/// dashboard is mostly empty, and should look busy rather than broken.
#[derive(Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Warmup {
    pub stage: Stage,
    pub members: usize,
    /// Accounts the members follow (and the members themselves).
    pub follows: usize,
    /// Follows looked up so far, and relay lists found for them.
    pub checked: usize,
    pub relay_lists: usize,
    /// Relays subscribed to, and those that have sent everything they had
    /// (or turned out dead weight).
    pub relays: usize,
    pub answered: usize,
    /// Events stored since torii started.
    pub events: u64,
    pub lookback_hours: u64,
}

/// The file whose presence means a warm-up has finished once.
const WARMED: &str = "warmed-up";

/// Tracks the warm-up. Every method is a no-op unless it is running.
#[derive(Default)]
pub struct WarmupTracker {
    state: Mutex<Warmup>,
}

impl WarmupTracker {
    /// Begin, unless torii has warmed up in `data_dir` before.
    pub fn begin(&self, data_dir: &std::path::Path, members: usize) {
        // With no members there is nothing to fetch, and the Overview says so.
        if members == 0 || data_dir.join(WARMED).exists() {
            return;
        }
        let mut s = self.state.locked();
        if s.stage == Stage::Idle {
            *s = Warmup {
                stage: Stage::Follows,
                members,
                ..Warmup::default()
            };
        }
    }

    fn update(&self, f: impl FnOnce(&mut Warmup)) {
        let mut s = self.state.locked();
        if !matches!(s.stage, Stage::Idle | Stage::Done) {
            f(&mut s);
        }
    }

    pub fn relay_lists(&self, follows: usize) {
        self.update(|s| {
            s.stage = Stage::RelayLists;
            s.follows = follows;
        });
    }

    pub fn checked(&self, checked: usize, found: usize) {
        self.update(|s| {
            s.checked = checked;
            s.relay_lists = found;
        });
    }

    pub fn history(&self, relays: usize, lookback_hours: u64) {
        self.update(|s| {
            s.stage = Stage::History;
            s.relays = relays;
            s.lookback_hours = lookback_hours;
        });
    }

    pub fn answered(&self, answered: usize) {
        self.update(|s| s.answered = answered);
    }

    /// Finish, and remember it in `data_dir` so later starts skip it.
    pub fn finish(&self, data_dir: &std::path::Path) {
        let mut s = self.state.locked();
        if s.stage == Stage::Idle || s.stage == Stage::Done {
            return;
        }
        s.stage = Stage::Done;
        if let Err(e) = std::fs::write(data_dir.join(WARMED), b"") {
            tracing::warn!("ingest: cannot record the first warm-up: {e}");
        }
    }

    /// The warm-up while it runs, with `events` filled in.
    pub fn view(&self, events: u64) -> Option<Warmup> {
        let s = self.state.locked();
        matches!(s.stage, Stage::Follows | Stage::RelayLists | Stage::History).then(|| Warmup {
            events,
            ..s.clone()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh, empty folder for one test.
    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("torii-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_warm_up_runs_once_per_data_dir() {
        let dir = dir("warmup-once");
        let w = WarmupTracker::default();
        w.begin(&dir, 2);
        w.relay_lists(300);
        w.checked(200, 150);
        w.history(40, 6);
        w.answered(12);
        let v = w.view(9000).expect("warming up");
        assert!(v.stage == Stage::History);
        assert_eq!((v.follows, v.checked, v.relay_lists), (300, 200, 150));
        assert_eq!((v.relays, v.answered, v.events), (40, 12, 9000));
        w.finish(&dir);
        assert!(w.view(0).is_none());
        // Updates after the end change nothing, and the next start skips it.
        w.answered(40);
        assert!(w.view(0).is_none());
        let again = WarmupTracker::default();
        again.begin(&dir, 2);
        assert!(again.view(0).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_members_means_no_warm_up() {
        let dir = dir("warmup-none");
        let w = WarmupTracker::default();
        w.begin(&dir, 0);
        w.relay_lists(10);
        assert!(w.view(0).is_none());
        w.finish(&dir);
        assert!(!dir.join(WARMED).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
