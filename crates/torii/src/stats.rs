//! What the background jobs share with the dashboard: counters to show, and
//! signals to start a job now instead of at its next tick.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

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

/// Minutes the ingest sparkline covers, as in Go torii.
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
        if let Some(last) = self.series.lock().unwrap().back_mut() {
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
        self.series.lock().unwrap().iter().copied().collect()
    }

    /// Start a new minute.
    fn tick(&self) {
        let mut s = self.series.lock().unwrap();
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
