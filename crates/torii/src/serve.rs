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
//! Loopback and trusted proxies have no per-address cap of their own (they
//! stand for many clients). A websocket that comes through a trusted proxy is
//! counted under the address the proxy forwards, once its request says which.
//!
//! Onion visitors all arrive from the Tor sidecar. On the onion listener
//! (`[tor] onion_listen`), Tor's `HiddenServiceExportCircuitID haproxy`
//! starts each connection with a PROXY protocol header naming its circuit,
//! and each circuit is counted as an address of its own, so one visitor
//! can't evict the others. Only Tor's word counts: the header must name a
//! circuit (Tor's fc00:dead:beef:4dad::/64, or UNKNOWN), and it is believed
//! only from loopback, a trusted proxy, or a host `TORII_ONION_FROM` names
//! (the Docker sidecar). From anyone else the connection is counted under
//! its own address.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::util::Locked as _;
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

/// How long Tor has to send a connection's PROXY header. It sends it at once.
const PROXY_WAIT: Duration = Duration::from_secs(5);
/// Onion connections still waiting for their PROXY header, at most.
const PROXY_PENDING: usize = 256;

/// Which of torii's listeners a request came in on. Each request carries it
/// as an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    /// `listen_addr`: the relay, and the dashboard unless it has its own.
    Relay,
    /// `[tor] onion_listen`: the relay over Tor.
    Onion,
    /// `[dashboard] listen_addr`: the dashboard's own.
    Dashboard,
    /// `[metrics] listen_addr`: Prometheus metrics.
    Metrics,
}

impl Port {
    pub fn label(self) -> &'static str {
        match self {
            Port::Relay => "relay listener",
            Port::Onion => "onion listener",
            Port::Dashboard => "dashboard listener",
            Port::Metrics => "metrics listener",
        }
    }
}

/// Serve `app` on `listener` until `shutdown` resolves. On the onion
/// listener, each connection starts with a PROXY protocol v1 header, and is
/// counted under the client it names. Stopping ends the accept loop and the
/// plain HTTP requests in flight; websockets already upgraded carry on.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    gate: Arc<Gate>,
    port: Port,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let proxied = port == Port::Onion;
    // Each connection holds a clone of `alive`; on shutdown they are told to
    // finish, and `drained` yields None once all have.
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let (alive, mut drained) = tokio::sync::mpsc::channel::<()>(1);
    let pending = Arc::new(tokio::sync::Semaphore::new(PROXY_PENDING));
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
                    tracing::warn!("http: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = tcp.set_nodelay(true);
        let (app, http, stopping, alive) =
            (app.clone(), http.clone(), stopping.clone(), alive.clone());
        if proxied {
            let Ok(permit) = pending.clone().try_acquire_owned() else {
                continue;
            };
            let gate = gate.clone();
            tokio::spawn(async move {
                let mut tcp = tcp;
                let client = match tokio::time::timeout(PROXY_WAIT, proxy_header(&mut tcp)).await {
                    Ok(Ok(_)) if !onion_peer(&gate, peer.ip()).await => {
                        warn_untrusted_onion_peer(peer.ip());
                        peer
                    }
                    Ok(Ok(client)) => client.map_or(peer, |ip| SocketAddr::new(ip, 0)),
                    Ok(Err(e)) => {
                        tracing::warn!("http: onion connection from {peer} dropped: {e}");
                        return;
                    }
                    Err(_) => return,
                };
                drop(permit);
                if let Some(ticket) = gate.admit(client.ip()) {
                    connection(tcp, client, ticket, port, app, http, stopping, alive).await;
                }
            });
        } else if let Some(ticket) = gate.admit(peer.ip()) {
            tokio::spawn(connection(
                tcp, peer, ticket, port, app, http, stopping, alive,
            ));
        }
    }
    drop(listener);
    let _ = stop.send(true);
    drop(alive);
    let _ = tokio::time::timeout(DRAIN, drained.recv()).await;
    Ok(())
}

/// Serve one admitted connection until it closes, is evicted, or the server
/// stops.
#[allow(clippy::too_many_arguments)]
async fn connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    ticket: Arc<Ticket>,
    port: Port,
    app: Router,
    http: hyper::server::conn::http1::Builder,
    mut stopping: tokio::sync::watch::Receiver<bool>,
    alive: tokio::sync::mpsc::Sender<()>,
) {
    let t = ticket.clone();
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req.extensions_mut().insert(t.clone());
        req.extensions_mut().insert(port);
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
}

/// Read a PROXY protocol v1 header, byte by byte so nothing after it is
/// consumed. The client it names, or None for `PROXY UNKNOWN`.
async fn proxy_header(tcp: &mut tokio::net::TcpStream) -> Result<Option<IpAddr>, String> {
    use tokio::io::AsyncReadExt as _;
    // The longest v1 header is 107 bytes.
    let mut line = Vec::with_capacity(108);
    while !line.ends_with(b"\r\n") {
        if line.len() >= 107 {
            return Err("PROXY header too long".into());
        }
        let b = tcp.read_u8().await.map_err(|e| e.to_string())?;
        line.push(b);
    }
    parse_proxy_header(&line[..line.len() - 2])
}

/// The circuit a PROXY header from Tor names. Tor only ever sends `TCP6`
/// with a source in fc00:dead:beef:4dad::/64, or `UNKNOWN`; a header that
/// names any other address is someone else's, and is refused.
fn parse_proxy_header(line: &[u8]) -> Result<Option<IpAddr>, String> {
    let line = std::str::from_utf8(line).map_err(|_| "PROXY header isn't text")?;
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return Err("no PROXY header; is Tor's HiddenServiceExportCircuitID haproxy set?".into());
    }
    match (parts.next(), parts.next()) {
        (Some("UNKNOWN"), _) => Ok(None),
        (Some("TCP4" | "TCP6"), Some(src)) => match src.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) if v6.segments()[..4] == TOR_CIRCUITS => Ok(Some(IpAddr::V6(v6))),
            Ok(ip) => Err(format!(
                "the PROXY header names {ip}, which isn't a Tor circuit"
            )),
            Err(_) => Err("bad address in PROXY header".into()),
        },
        _ => Err("bad PROXY header".into()),
    }
}

/// How long the addresses `TORII_ONION_FROM` names are kept before they are
/// looked up again.
const ONION_FROM_TTL: Duration = Duration::from_secs(60);

/// Whether `peer` may tell torii which circuit a connection is on: loopback
/// (Tor on the same machine), a trusted proxy, or a host `TORII_ONION_FROM`
/// names (a comma-separated list of names or addresses; the Docker setup
/// names the Tor sidecar).
async fn onion_peer(gate: &Gate, peer: IpAddr) -> bool {
    let peer = peer.to_canonical();
    if peer.is_loopback() || gate.trusts(peer) {
        return true;
    }
    static CACHE: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);
    if let Some((at, ips)) = &*CACHE.locked()
        && at.elapsed() < ONION_FROM_TTL
    {
        return ips.contains(&peer);
    }
    let names = std::env::var("TORII_ONION_FROM").unwrap_or_default();
    let mut ips = Vec::new();
    for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if let Ok(ip) = name.parse::<IpAddr>() {
            ips.push(ip.to_canonical());
        } else if let Ok(found) = tokio::net::lookup_host((name, 0)).await {
            ips.extend(found.map(|a| a.ip().to_canonical()));
        }
    }
    let ok = ips.contains(&peer);
    *CACHE.locked() = Some((Instant::now(), ips));
    ok
}

/// Say, at most once a minute, that a PROXY header came from somewhere
/// torii doesn't take it from.
fn warn_untrusted_onion_peer(peer: IpAddr) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.locked();
    if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
        *last = Some(Instant::now());
        tracing::warn!(
            "http: onion connection from {peer}, which isn't loopback, a trusted proxy or a host TORII_ONION_FROM names; its PROXY header is ignored and it counts as {peer}"
        );
    }
}

/// Admits TCP connections. See the module docs.
pub struct Gate {
    /// `max_conns_per_ip`, 0 for no cap. A settings change sets it live.
    per_addr: std::sync::atomic::AtomicUsize,
    total: usize,
    /// `trusted_proxies`, replaced live by a settings change.
    trusted: std::sync::RwLock<crate::net::Proxies>,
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

    /// The connection came through a trusted proxy for `client`: count it
    /// under that address from now on, evicting that address's oldest
    /// stranger if it is full, as [`Gate::admit`] does.
    pub fn forwarded_for(&self, client: IpAddr) {
        let gate = &self.gate;
        let client = client.to_canonical();
        if gate.per_addr() == 0
            || client.is_loopback()
            || gate.trusts(client)
            || self.member.load(Ordering::Acquire)
        {
            return;
        }
        let b = bucket(client);
        let mut g = gate.inner.locked();
        match g.conns.get(&self.id) {
            Some(e) if e.bucket.is_none() && !self.evicted.load(Ordering::Acquire) => {}
            _ => return,
        }
        gate.make_room(&mut g, b);
        *g.strangers.entry(b).or_default() += 1;
        if let Some(e) = g.conns.get_mut(&self.id) {
            e.bucket = Some(b);
            e.counted = true;
        }
    }

    /// The connection signed in as a member: it no longer counts against its
    /// address, and is never evicted.
    pub fn signed_in(&self) {
        if self.member.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut g = self.gate.inner.locked();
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
        let mut g = self.gate.inner.locked();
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
    /// Open connections, and how many of them a member has signed in on.
    pub fn counts(&self) -> (usize, usize) {
        let g = self.inner.locked();
        let members = g
            .conns
            .values()
            .filter(|e| {
                e.ticket
                    .upgrade()
                    .is_some_and(|t| t.member.load(Ordering::Acquire))
            })
            .count();
        (g.conns.len(), members)
    }

    /// `per_addr` of 0 turns the per-address cap off. `total` bounds all
    /// connections.
    pub fn new(per_addr: usize, total: usize, trusted: crate::net::Proxies) -> Arc<Self> {
        Arc::new(Self {
            per_addr: std::sync::atomic::AtomicUsize::new(per_addr),
            total: total.max(1),
            trusted: std::sync::RwLock::new(trusted),
            next: AtomicU64::new(0),
            inner: Mutex::default(),
        })
    }

    /// The per-address cap in effect; 0 for none.
    fn per_addr(&self) -> usize {
        self.per_addr.load(Ordering::Relaxed)
    }

    /// Whether `ip` is a trusted proxy.
    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(ip)
    }

    /// Take a new `max_conns_per_ip` and `trusted_proxies`. Connections
    /// already admitted keep their place; the new rules count from the next
    /// one.
    pub fn reconfigure(&self, per_addr: usize, trusted: crate::net::Proxies) {
        self.per_addr.store(per_addr, Ordering::Relaxed);
        *self
            .trusted
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = trusted;
    }

    /// Admit a connection from `peer`, evicting another if a cap is reached.
    /// None only if every connection held is a member's.
    pub fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Arc<Ticket>> {
        let ip = peer.to_canonical();
        let exempt = ip.is_loopback() || self.trusts(ip);
        let bucket = (!exempt && self.per_addr() > 0).then(|| bucket(ip));
        let mut g = self.inner.locked();
        if let Some(b) = bucket {
            self.make_room(&mut g, b);
        }
        if g.conns.len() >= self.total && !self.evict_oldest(&mut g, None) {
            if g.last_log.is_none_or(|t| t.elapsed().as_secs() >= 10) {
                g.last_log = Some(Instant::now());
                tracing::info!(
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

    /// If `b` holds its cap of strangers, evict the oldest of them.
    fn make_room(&self, g: &mut Inner, b: IpAddr) {
        let per_addr = self.per_addr();
        if g.strangers.get(&b).copied().unwrap_or(0) < per_addr {
            return;
        }
        self.evict_oldest(g, Some(b));
        if g.last_log.is_none_or(|t| t.elapsed().as_secs() >= 10) {
            g.last_log = Some(Instant::now());
            tracing::info!(
                "conn: {b} is holding {per_addr} connections that haven't signed in; closing the oldest"
            );
        }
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

/// The prefix Tor puts a circuit's id under, in the PROXY header of
/// `HiddenServiceExportCircuitID haproxy`: fc00:dead:beef:4dad::/64.
const TOR_CIRCUITS: [u16; 4] = [0xfc00, 0xdead, 0xbeef, 0x4dad];

/// Whether `ip` is a Tor circuit's address, from the onion listener.
pub fn is_tor_circuit(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V6(v6) if v6.segments()[..4] == TOR_CIRCUITS)
}

/// The one address all Tor circuits are counted under for public mode's
/// rates: the circuits' own prefix.
pub const TOR_SHARED: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(
    TOR_CIRCUITS[0],
    TOR_CIRCUITS[1],
    TOR_CIRCUITS[2],
    TOR_CIRCUITS[3],
    0,
    0,
    0,
    0,
));

/// The address a client is counted under: IPv4 as is, IPv6 by its /64, which
/// one subscriber usually holds whole. A Tor circuit counts on its own.
pub fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) if v6.segments()[..4] == TOR_CIRCUITS => IpAddr::V6(v6),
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
    // Room for the store, logs and the relay connections torii opens.
    n.saturating_sub(256 + crate::pool::MAX_OUTBOUND)
        .max(n / 2)
        .max(64)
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
    fn each_tor_circuit_is_counted_on_its_own() {
        let (a, b) = (
            ip("fc00:dead:beef:4dad::0:1"),
            ip("fc00:dead:beef:4dad::0:2"),
        );
        assert_ne!(bucket(a), bucket(b));
        assert_eq!(bucket(a), a);
        let g = Gate::new(1, 100, crate::net::Proxies::default());
        let first = g.admit(a).unwrap();
        let _other = g.admit(b).unwrap();
        assert!(
            !first.evicted.load(Ordering::Acquire),
            "another circuit evicted this one"
        );
        let _again = g.admit(a).unwrap();
        assert!(first.evicted.load(Ordering::Acquire));
    }

    #[test]
    fn proxy_headers_name_the_client() {
        assert_eq!(
            parse_proxy_header(b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 80"),
            Ok(Some(ip("fc00:dead:beef:4dad::0:1")))
        );
        assert_eq!(parse_proxy_header(b"PROXY UNKNOWN"), Ok(None));
        for bad in [
            &b"GET / HTTP/1.1"[..],
            // Only Tor's circuit addresses: never one that would pass for
            // loopback, or for a real client's address.
            b"PROXY TCP4 203.0.113.5 10.0.0.2 5000 3335",
            b"PROXY TCP4 127.0.0.1 127.0.0.1 5000 3335",
            b"PROXY TCP6 ::1 ::1 5000 3335",
            b"PROXY TCP6 2001:db8::1 ::1 5000 3335",
            b"PROXY TCP6 nonsense",
            b"PROXY",
            b"",
        ] {
            assert!(parse_proxy_header(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn only_tor_may_name_the_circuit() {
        let g = Gate::new(1, 100, crate::net::Proxies::parse(&["10.0.0.0/8".into()]));
        assert!(onion_peer(&g, ip("127.0.0.1")).await);
        assert!(onion_peer(&g, ip("::1")).await);
        assert!(onion_peer(&g, ip("10.1.2.3")).await, "a trusted proxy");
        assert!(
            !onion_peer(&g, ip("172.20.0.5")).await,
            "a neighbour on a shared network"
        );
        assert!(!onion_peer(&g, ip("203.0.113.5")).await);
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
        assert!(g.inner.locked().conns.len() == 2);
    }
}
