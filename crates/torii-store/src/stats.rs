//! Counts the store keeps about its writes, for torii's metrics.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// A fixed-bucket histogram, updated without locks. Bounds are upper
/// limits in the histogram's unit; the last bucket takes everything above.
pub struct Histogram {
    bounds: &'static [f64],
    /// Observations in microseconds (durations) or units (counts), so the
    /// sum is an integer.
    scale: f64,
    counts: [AtomicU64; MAX_BUCKETS],
    sum: AtomicU64,
}

const MAX_BUCKETS: usize = 16;

/// Seconds, from a millisecond to ten seconds.
const SECONDS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0,
];
/// Events per batch.
const SIZES: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0];

pub struct Snapshot {
    /// Each bucket's upper bound (None for the last) and its own count.
    pub buckets: Vec<(Option<f64>, u64)>,
    pub sum: f64,
}

impl Histogram {
    /// For durations.
    pub const fn seconds() -> Self {
        Self::new(SECONDS, 1e6)
    }

    /// For counts.
    pub const fn sizes() -> Self {
        Self::new(SIZES, 1.0)
    }

    const fn new(bounds: &'static [f64], scale: f64) -> Self {
        assert!(bounds.len() < MAX_BUCKETS);
        Self {
            bounds,
            scale,
            counts: [const { AtomicU64::new(0) }; MAX_BUCKETS],
            sum: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, d: Duration) {
        self.add(d.as_secs_f64());
    }

    pub fn add(&self, v: f64) {
        let i = self
            .bounds
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(self.bounds.len());
        self.counts[i].fetch_add(1, Relaxed);
        self.sum.fetch_add((v * self.scale) as u64, Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let buckets = (0..=self.bounds.len())
            .map(|i| (self.bounds.get(i).copied(), self.counts[i].load(Relaxed)))
            .collect();
        Snapshot {
            buckets,
            sum: self.sum.load(Relaxed) as f64 / self.scale,
        }
    }
}

/// What the store's writers have done since it opened.
pub struct WriteStats {
    pub commit: Histogram,
    pub batch: Histogram,
    stored: AtomicU64,
    duplicate: AtomicU64,
    superseded: AtomicU64,
    deleted: AtomicU64,
    failed: AtomicU64,
}

impl Default for WriteStats {
    fn default() -> Self {
        Self {
            commit: Histogram::seconds(),
            batch: Histogram::sizes(),
            stored: AtomicU64::new(0),
            duplicate: AtomicU64::new(0),
            superseded: AtomicU64::new(0),
            deleted: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }
    }
}

impl WriteStats {
    pub(crate) fn saved(&self, r: &crate::Result<crate::Saved>) {
        use crate::Saved;
        let c = match r {
            Ok(Saved::Stored { .. }) => &self.stored,
            Ok(Saved::Duplicate) => &self.duplicate,
            Ok(Saved::Superseded) => &self.superseded,
            Ok(Saved::Deleted) => &self.deleted,
            Err(_) => &self.failed,
        };
        c.fetch_add(1, Relaxed);
    }

    /// Saves by result, as metric labels.
    pub fn saves(&self) -> [(&'static str, u64); 5] {
        [
            ("stored", self.stored.load(Relaxed)),
            ("duplicate", self.duplicate.load(Relaxed)),
            ("superseded", self.superseded.load(Relaxed)),
            ("deleted", self.deleted.load(Relaxed)),
            ("failed", self.failed.load(Relaxed)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_land_in_their_bucket() {
        let h = Histogram::seconds();
        h.observe(Duration::from_micros(500));
        h.observe(Duration::from_millis(3));
        h.observe(Duration::from_secs(60));
        let s = h.snapshot();
        assert_eq!(s.buckets[0], (Some(0.001), 1));
        assert_eq!(s.buckets[2], (Some(0.005), 1));
        assert_eq!(s.buckets.last(), Some(&(None, 1)));
        assert!((s.sum - 60.0035).abs() < 1e-6, "{}", s.sum);
        let n = Histogram::sizes();
        n.add(3.0);
        assert_eq!(n.snapshot().buckets[2], (Some(4.0), 1));
    }
}
