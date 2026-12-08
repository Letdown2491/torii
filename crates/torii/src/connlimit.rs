//! A cap on websocket connections per client address, as Go torii's
//! ConnLimiter. Reads and writes already need NIP-42 AUTH, so on a public
//! instance the abuse left to an anonymous client is opening many sockets and
//! never authenticating; this bounds it.
//!
//! Loopback and trusted proxies are never capped: they stand for many real
//! clients (localhost, Tor, an onion, or a proxy that didn't forward
//! X-Forwarded-For).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::http::HeaderMap;

pub struct ConnLimiter {
    max: usize,
    trusted: Vec<String>,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    count: HashMap<IpAddr, usize>,
    last_log: Option<Instant>,
}

/// One admitted connection; dropping it frees the slot.
pub struct Slot {
    limiter: Arc<ConnLimiter>,
    ip: Option<IpAddr>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some(ip) = self.ip else {
            return;
        };
        let mut g = self.limiter.inner.lock().unwrap();
        if let Some(n) = g.count.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                g.count.remove(&ip);
            }
        }
    }
}

impl ConnLimiter {
    /// `max` of 0 turns the cap off.
    pub fn new(max: usize, trusted: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            max,
            trusted,
            inner: Mutex::default(),
        })
    }

    /// Admit a connection from `peer` and count it, or refuse it. The check
    /// and the count are one step, so a burst can't all pass before any of
    /// it is counted.
    pub fn acquire(self: &Arc<Self>, peer: IpAddr, headers: &HeaderMap) -> Option<Slot> {
        let ip = crate::dashboard::auth::client_ip(peer, headers, &self.trusted);
        let exempt = self.max == 0
            || ip.is_loopback()
            || self
                .trusted
                .iter()
                .any(|p| crate::dashboard::auth::in_prefix(ip, p));
        if exempt {
            return Some(Slot {
                limiter: self.clone(),
                ip: None,
            });
        }
        let mut g = self.inner.lock().unwrap();
        let n = g.count.entry(ip).or_default();
        if *n >= self.max {
            // At most one line a second, so a client parked at the cap
            // can't flood the log.
            if g.last_log.is_none_or(|t| t.elapsed().as_secs() >= 1) {
                g.last_log = Some(Instant::now());
                eprintln!(
                    "conn: rejecting connections from {ip} (per-IP cap {} reached)",
                    self.max
                );
            }
            return None;
        }
        *n += 1;
        Some(Slot {
            limiter: self.clone(),
            ip: Some(ip),
        })
    }
}
