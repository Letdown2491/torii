//! The HTTP server, and the gate every TCP connection passes.
//!
//! axum's own `serve` sets no timeouts, so a client that connects and sends
//! nothing, or sends headers a byte at a time, holds a file descriptor
//! forever. Here every connection gets a header-read timeout (which also
//! closes idle keep-alive connections), and a [`Ticket`] from the [`Gate`]:
//!
//! - Each client address (IPv6 by /64) may hold `max_conns_per_ip`
//!   connections that haven't signed in as a member. One more evicts the
//!   oldest of them instead of being refused, so someone holding sockets open
//!   can't lock real members out. That matters most where many clients share
//!   one address: every onion visitor arrives from the Tor sidecar's.
//! - A connection that signs in as a member stops counting against its
//!   address.
//! - The whole server holds at most a share of the descriptor limit; past
//!   it, the oldest connection that isn't a member's goes.
//!
//! Loopback and trusted proxies have no per-address cap here (they stand for
//! many clients); behind a proxy the websocket limiter counts the forwarded
//! address instead.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;

/// How long a client has to send a request's headers, and how long an idle
/// keep-alive connection stays open.
pub fn header_timeout() -> Duration {
    if std::env::var_os("TORII_TEST_SHORT_TIMEOUTS").is_some() {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(30)
    }
}

/// How long graceful shutdown waits for requests in flight.
const DRAIN: Duration = Duration::from_secs(10);

/// Serve `app` on `listener` until `shutdown` resolves.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    gate: Arc<Gate>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    // Each connection holds a clone of `alive`; on shutdown they are told to
    // finish, and `drained` yields None once all have.
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let (alive, mut drained) = tokio::sync::mpsc::channel::<()>(1);
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_timeout());
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // Out of descriptors, most likely: let some close.
                    eprintln!("http: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let Some(ticket) = gate.admit(peer.ip()) else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (app, t) = (app.clone(), ticket.clone());
        let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            req.extensions_mut().insert(t.clone());
            let app = app.clone();
            async move {
                Ok::<_, Infallible>(
                    app.oneshot(req.map(axum::body::Body::new))
                        .await
                        .unwrap_or_else(|e| match e {}),
                )
            }
        });
        let conn = http
            .serve_connection(TokioIo::new(tcp), svc)
            .with_upgrades();
        let (mut stopping, alive) = (stopping.clone(), alive.clone());
        tokio::spawn(async move {
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = ticket.evicted() => {}
                _ = async { let _ = stopping.wait_for(|s| *s).await; } => {
                    conn.as_mut().graceful_shutdown();
                    tokio::select! {
                        _ = conn => {}
                        _ = ticket.evicted() => {}
                    }
                }
            }
            drop(alive);
        });
    }
    drop(listener);
    let _ = stop.send(true);
    drop(alive);
    let _ = tokio::time::timeout(DRAIN, drained.recv()).await;
    Ok(())
}

/// Admits TCP connections. See the module docs.
pub struct Gate {
    per_addr: usize,
    total: usize,
    trusted: crate::net::Proxies,
    next: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Live connections by ticket id; ids grow, so the smallest is oldest.
    conns: std::collections::BTreeMap<u64, Entry>,
    /// Per address bucket, connections not signed in as a member.
    strangers: HashMap<IpAddr, usize>,
    last_log: Option<Instant>,
}

struct Entry {
    bucket: Option<IpAddr>,
    /// Counted in `strangers` (not a member, not evicted).
    counted: bool,
    ticket: std::sync::Weak<Ticket>,
}

/// One admitted connection. Dropping the last clone frees its place.
pub struct Ticket {
    id: u64,
    gate: Arc<Gate>,
    member: AtomicBool,
    evicted: AtomicBool,
    evict: Notify,
}

impl Ticket {
    /// Resolves once the gate wants this connection closed.
    pub async fn evicted(&self) {
        loop {
            let n = self.evict.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.evicted.load(Ordering::Acquire) {
                return;
            }
            n.await;
        }
    }

    /// The connection signed in as a member: it no longer counts against its
    /// address, and is never evicted.
    pub fn signed_in(&self) {
        if self.member.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut g = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.conns.get_mut(&self.id)
            && std::mem::replace(&mut e.counted, false)
            && let Some(b) = e.bucket
        {
            uncount(&mut g.strangers, b);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut g = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.conns.remove(&self.id)
            && e.counted
            && let Some(b) = e.bucket
        {
            uncount(&mut g.strangers, b);
        }
    }
}

fn uncount(m: &mut HashMap<IpAddr, usize>, b: IpAddr) {
    if let Some(n) = m.get_mut(&b) {
        *n -= 1;
        if *n == 0 {
            m.remove(&b);
        }
    }
}

impl Gate {
    /// `per_addr` of 0 turns the per-address cap off. `total` bounds all
    /// connections.
    pub fn new(per_addr: usize, total: usize, trusted: crate::net::Proxies) -> Arc<Self> {
        Arc::new(Self {
            per_addr,
            total: total.max(1),
            trusted,
            next: AtomicU64::new(0),
            inner: Mutex::default(),
        })
    }

    /// Admit a connection from `peer`, evicting another if a cap is reached.
    /// None only if every connection held is a member's.
    pub fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Arc<Ticket>> {
        let ip = peer.to_canonical();
        let exempt = ip.is_loopback() || self.trusted.contains(ip);
        let bucket = (!exempt && self.per_addr > 0).then(|| bucket(ip));
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = bucket
            && g.strangers.get(&b).copied().unwrap_or(0) >= self.per_addr
        {
            self.evict_oldest(&mut g, Some(b));
            if g.last_log.is_none_or(|t| t.elapsed().as_secs() >= 10) {
                g.last_log = Some(Instant::now());
                eprintln!(
                    "conn: {b} is holding {} connections that haven't signed in; closing the oldest",
                    self.per_addr
                );
            }
        }
        if g.conns.len() >= self.total && !self.evict_oldest(&mut g, None) {
            if g.last_log.is_none_or(|t| t.elapsed().as_secs() >= 10) {
                g.last_log = Some(Instant::now());
                eprintln!(
                    "conn: refusing a connection: all {} are members'",
                    self.total
                );
            }
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let t = Arc::new(Ticket {
            id,
            gate: self.clone(),
            member: AtomicBool::new(false),
            evicted: AtomicBool::new(false),
            evict: Notify::new(),
        });
        if let Some(b) = bucket {
            *g.strangers.entry(b).or_default() += 1;
        }
        g.conns.insert(
            id,
            Entry {
                bucket,
                counted: bucket.is_some(),
                ticket: Arc::downgrade(&t),
            },
        );
        Some(t)
    }

    /// Evict the oldest connection that isn't a member's (from `bucket`, if
    /// given). False if there is none. An evicted connection stops counting
    /// at once, though it takes a moment to close.
    fn evict_oldest(&self, g: &mut Inner, bucket: Option<IpAddr>) -> bool {
        let found = g.conns.iter_mut().find_map(|(_, e)| {
            let t = e.ticket.upgrade()?;
            let candidate = !t.member.load(Ordering::Acquire)
                && !t.evicted.load(Ordering::Acquire)
                && (bucket.is_none() || e.bucket == bucket);
            candidate.then_some((e, t))
        });
        let Some((e, t)) = found else {
            return false;
        };
        let counted = std::mem::replace(&mut e.counted, false);
        let b = e.bucket;
        t.evicted.store(true, Ordering::Release);
        t.evict.notify_waiters();
        if counted && let Some(b) = b {
            uncount(&mut g.strangers, b);
        }
        true
    }
}

/// The address a client is counted under: IPv4 as is, IPv6 by its /64, which
/// one subscriber usually holds whole.
pub fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

/// How many connections the server may hold: most of the descriptor limit,
/// raised first to the hard limit (Go does the same at startup). The rest is
/// left for the store, outbound relays and state files.
pub fn connection_budget() -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit read and write the struct we pass.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return 768;
        }
        if lim.rlim_cur < lim.rlim_max {
            let raised = libc::rlimit {
                rlim_cur: lim.rlim_max,
                rlim_max: lim.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                lim = raised;
            }
        }
    }
    let n = usize::try_from(lim.rlim_cur)
        .unwrap_or(usize::MAX)
        .min(1 << 20);
    n.saturating_sub(256).max(n / 2).max(64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_full_address_evicts_its_oldest_stranger_not_a_member() {
        let g = Gate::new(2, 100, crate::net::Proxies::default());
        let member = g.admit(ip("203.0.113.5")).unwrap();
        member.signed_in();
        let a = g.admit(ip("203.0.113.5")).unwrap();
        let b = g.admit(ip("203.0.113.5")).unwrap();
        let c = g.admit(ip("203.0.113.5")).unwrap();
        assert!(
            a.evicted.load(Ordering::Acquire),
            "the oldest stranger stayed"
        );
        assert!(
            !member.evicted.load(Ordering::Acquire),
            "a member was evicted"
        );
        assert!(!b.evicted.load(Ordering::Acquire) && !c.evicted.load(Ordering::Acquire));
        // Another address is counted apart.
        let d = g.admit(ip("203.0.113.6")).unwrap();
        assert!(!d.evicted.load(Ordering::Acquire) && !b.evicted.load(Ordering::Acquire));
    }

    #[test]
    fn ipv6_is_counted_by_its_slash_64() {
        let g = Gate::new(1, 100, crate::net::Proxies::default());
        let a = g.admit(ip("2001:db8:1:2::1")).unwrap();
        let _b = g.admit(ip("2001:db8:1:2:ffff::9")).unwrap();
        assert!(
            a.evicted.load(Ordering::Acquire),
            "a second address in the /64 wasn't counted with the first"
        );
        let c = g.admit(ip("2001:db8:1:3::1")).unwrap();
        assert!(!c.evicted.load(Ordering::Acquire));
        assert_eq!(bucket(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
    }

    #[test]
    fn loopback_and_trusted_proxies_have_no_per_address_cap() {
        let g = Gate::new(1, 100, crate::net::Proxies::parse(&["10.0.0.0/8".into()]));
        let held: Vec<_> = (0..5).map(|_| g.admit(ip("127.0.0.1")).unwrap()).collect();
        let proxied: Vec<_> = (0..5).map(|_| g.admit(ip("10.1.2.3")).unwrap()).collect();
        assert!(
            held.iter()
                .chain(&proxied)
                .all(|t| !t.evicted.load(Ordering::Acquire))
        );
    }

    #[test]
    fn the_total_evicts_strangers_and_refuses_only_when_all_are_members() {
        let g = Gate::new(0, 2, crate::net::Proxies::default());
        let a = g.admit(ip("198.51.100.1")).unwrap();
        let b = g.admit(ip("198.51.100.2")).unwrap();
        b.signed_in();
        let c = g.admit(ip("198.51.100.3")).unwrap();
        assert!(a.evicted.load(Ordering::Acquire));
        drop(a);
        c.signed_in();
        assert!(
            g.admit(ip("198.51.100.4")).is_none(),
            "admitted past a total of members"
        );
        drop(b);
        assert!(
            g.admit(ip("198.51.100.4")).is_some(),
            "a freed place wasn't reused"
        );
    }

    #[test]
    fn dropping_a_ticket_frees_its_place() {
        let g = Gate::new(1, 100, crate::net::Proxies::default());
        let a = g.admit(ip("203.0.113.9")).unwrap();
        drop(a);
        let b = g.admit(ip("203.0.113.9")).unwrap();
        let _c = g.admit(ip("203.0.113.10")).unwrap();
        assert!(!b.evicted.load(Ordering::Acquire));
        assert!(g.inner.lock().unwrap().conns.len() == 2);
    }
}
