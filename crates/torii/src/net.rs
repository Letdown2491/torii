//! Outbound relay connections with the SSRF guard built into the dial.
//!
//! Members' relay lists (and anyone's kind:10002 or kind:10050) decide where
//! torii connects, so a crafted list must not aim it at torii's own host or
//! LAN. Checking a URL and dialling it afterwards would leave a DNS-rebinding
//! window between the two, so the guard resolves the host
//! once, refuses private, loopback, link-local and unspecified addresses, and
//! dials the address it checked.
//!
//! Literal loopback IPs are allowed under `TORII_TEST_ALLOW_LOOPBACK_RELAYS=1`
//! for the black-box suite, which runs its fake relays on 127.0.0.2.
//!
//! With `[tor] enabled`, every dial goes through Tor's SOCKS5 proxy and host
//! names (.onion ones included) are resolved inside Tor, never locally: a
//! local lookup would tell the resolver which relays torii talks to. The exit
//! can't reach torii's LAN, and literal private addresses are still refused.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use crate::util::Shared as _;
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;

pub const LOOPBACK_RELAYS_ENV: &str = "TORII_TEST_ALLOW_LOOPBACK_RELAYS";

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// TLS for outbound websockets: the system's roots through the platform
/// verifier, as reqwest uses for HTTP, so torii has one trust store. Built
/// once: tokio-tungstenite's own would read the roots on every dial.
fn tls() -> Option<tokio_tungstenite::Connector> {
    use rustls_platform_verifier::ConfigVerifierExt as _;
    static TLS: std::sync::LazyLock<Option<Arc<rustls::ClientConfig>>> = std::sync::LazyLock::new(
        || match rustls::ClientConfig::with_platform_verifier() {
            Ok(c) => Some(Arc::new(c)),
            Err(e) => {
                eprintln!(
                    "net: WARNING the platform's TLS verifier failed ({e}); reading the system's roots on each dial instead"
                );
                None
            }
        },
    );
    TLS.clone().map(tokio_tungstenite::Connector::Rustls)
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

static TOR: RwLock<Option<String>> = RwLock::new(None);

/// Route every later dial through the SOCKS5 proxy at `addr`, or, with
/// None, directly. True if that changed anything.
pub fn route_via_tor(addr: Option<&str>) -> bool {
    let new = addr.map(str::to_string);
    let mut g = TOR.writing();
    if *g == new {
        return false;
    }
    *g = new;
    true
}

/// The SOCKS5 proxy dials go through, when Tor is on.
pub fn tor_proxy() -> Option<String> {
    TOR.reading().clone()
}

/// Open a TCP stream to `host:port` through a SOCKS5 proxy, handing the
/// proxy the name to resolve.
pub async fn socks_connect(proxy: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    socks_connect_as(proxy, host, port, None).await
}

/// [`socks_connect`], offering `isolation` as the SOCKS username. Tor's
/// default IsolateSOCKSAuth puts streams with different credentials on
/// different circuits, so two members' subscriptions can't be linked by
/// the exit or the relay.
pub async fn socks_connect_as(
    proxy: &str,
    host: &str,
    port: u16,
    isolation: Option<&str>,
) -> Result<TcpStream, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = |e: std::io::Error| format!("socks: {e}");
    let mut s = TcpStream::connect(proxy).await.map_err(io)?;
    match isolation {
        Some(_) => s.write_all(&[5, 2, 0, 2]).await.map_err(io)?,
        None => s.write_all(&[5, 1, 0]).await.map_err(io)?,
    }
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).await.map_err(io)?;
    match (hello, isolation) {
        ([5, 0], _) => {}
        ([5, 2], Some(user)) => {
            let user = &user.as_bytes()[..user.len().min(255)];
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user);
            auth.extend_from_slice(&[1, b'x']);
            s.write_all(&auth).await.map_err(io)?;
            let mut ok = [0u8; 2];
            s.read_exact(&mut ok).await.map_err(io)?;
            if ok[1] != 0 {
                return Err("socks: the proxy refused the isolation credentials".into());
            }
        }
        _ => return Err("socks: the proxy wants authentication".into()),
    }
    let mut req = vec![5, 1, 0];
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            let len = u8::try_from(name.len()).map_err(|_| "socks: host name too long")?;
            req.push(3);
            req.push(len);
            req.extend_from_slice(name);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.map_err(io)?;
    if head[1] != 0 {
        return Err(format!(
            "socks: the proxy refused {host}:{port} (code {})",
            head[1]
        ));
    }
    // Skip the bound address the proxy reports.
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await.map_err(io)?;
            usize::from(len[0]) + 2
        }
        _ => return Err("socks: bad reply".into()),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).await.map_err(io)?;
    Ok(s)
}

/// Wait until the proxy can open a circuit (Tor has bootstrapped), up to
/// `limit`, so the first resolve doesn't fail and cache empty answers. The
/// probe dials the first of `relays` (the discovery relays torii is about
/// to use), so it reveals nothing they won't see anyway.
pub async fn wait_for_tor(proxy: &str, relays: &[String], limit: Duration) -> bool {
    let Some((host, port)) = relays.iter().find_map(|r| {
        let u = url::Url::parse(r).ok()?;
        Some((u.host_str()?.to_string(), u.port_or_known_default()?))
    }) else {
        return false;
    };
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        let probe = socks_connect(proxy, &host, port);
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(20), probe).await {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    false
}

pub fn loopback_relays_allowed() -> bool {
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    *ALLOWED.get_or_init(|| std::env::var(LOOPBACK_RELAYS_ENV).as_deref() == Ok("1"))
}

/// Addresses torii must never dial: anything that isn't the public
/// internet. That includes carrier-grade NAT (100.64.0.0/10, which Tailscale
/// uses for every node), the reserved, benchmarking and documentation
/// ranges, multicast, and the IPv6 forms that carry an IPv4 address (NAT64,
/// 6to4, IPv4-compatible), which are judged by the address inside.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| {
                std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
            };
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] & 0xffc0) == 0xfec0 // site-local, deprecated
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x2001 && s[1] == 0) // Teredo
                || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // discard
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1) // local-use NAT64
                // NAT64 well-known prefix, 64:ff9b::/96
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && private_v4(embedded(s[6], s[7])))
                // 6to4, 2002::/16, with the IPv4 address in bits 16 to 48
                || (s[0] == 0x2002 && private_v4(embedded(s[1], s[2])))
                // IPv4-compatible, ::a.b.c.d (deprecated)
                || (s[..6] == [0; 6] && private_v4(embedded(s[6], s[7])))
        }
    }
}

fn private_v4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || a == 0 // "this network"
        || (a == 100 && (b & 0xc0) == 64) // carrier-grade NAT, Tailscale
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 198 && (b & 0xfe) == 18) // benchmarking
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 240 // reserved
}

/// Normalize a relay URL: ws or wss only, lowercase host, no trailing slash.
/// None for anything else.
pub fn normalize(raw: &str) -> Option<String> {
    let mut raw = raw.trim().to_string();
    if !raw.contains("://") {
        raw = format!("wss://{raw}");
    }
    let u = Url::parse(&raw).ok()?;
    if !matches!(u.scheme(), "ws" | "wss") || u.host_str().is_none_or(str::is_empty) {
        return None;
    }
    let mut s = u.to_string();
    while s.ends_with('/') {
        s.pop();
    }
    Some(s)
}

/// Reverse proxies whose X-Forwarded-For torii believes (`trusted_proxies`),
/// parsed once when the config loads.
#[derive(Debug, Clone, Default)]
pub struct Proxies(Vec<(IpAddr, u32)>);

impl Proxies {
    /// The entries that are addresses or CIDRs; others are left out (the
    /// config warns about them).
    pub fn parse(list: &[String]) -> Self {
        Self(list.iter().filter_map(|p| parse_prefix(p)).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `ip` is one of the proxies.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|(net, bits)| match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(*n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(*n) & mask == u128::from(i) & mask
            }
            _ => false,
        })
    }

    /// The client's IP. X-Forwarded-For counts only when the direct peer is
    /// a trusted proxy, and then the right-most address that isn't one, so a
    /// client can't spoof it.
    pub fn client_ip(&self, peer: IpAddr, headers: &axum::http::HeaderMap) -> IpAddr {
        let peer = peer.to_canonical();
        if self.is_empty() || !self.contains(peer) {
            return peer;
        }
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(',')
            .rev()
            .filter_map(|p| p.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .find(|ip| !self.contains(*ip))
            .unwrap_or(peer)
    }
}

/// An address, or an address with a prefix length that fits it.
pub fn parse_prefix(prefix: &str) -> Option<(IpAddr, u32)> {
    let (addr, bits) = match prefix.trim().split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (prefix.trim(), None),
    };
    let addr = addr.parse::<IpAddr>().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(b) => b.parse::<u32>().ok().filter(|b| *b <= max)?,
        None => max,
    };
    Some((addr, bits))
}

/// The checks a host gets before any lookup: never localhost, and never a
/// literal private address (loopback only in the black-box suite). Returns
/// the address if the host is one, None for a name.
fn literal_guard(host: &str) -> Result<Option<IpAddr>, String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Err("refused: localhost".into());
    }
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) if is_private_ip(ip) && !(ip.is_loopback() && loopback_relays_allowed()) => {
            Err(format!("refused: {ip} is a private address"))
        }
        Ok(ip) => Ok(Some(ip)),
        Err(_) => Ok(None),
    }
}

/// A quick check without resolving: false for URLs that can never be dialed
/// (not ws/wss, "localhost", a literal private IP). The dial still checks the
/// resolved addresses.
pub fn plausible(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else { return false };
    matches!(u.scheme(), "ws" | "wss") && u.host_str().is_some_and(|h| literal_guard(h).is_ok())
}

/// Relay URLs torii may use, from any list of candidates: normalized,
/// dialable, not torii itself, each once, in the order given.
pub fn relay_targets(
    own: &crate::own::OwnHosts,
    urls: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in urls {
        if let Some(n) = normalize(&u)
            && !out.contains(&n)
            && plausible(&n)
            && !own.is_self_target(&n)
        {
            out.push(n);
        }
    }
    out
}

/// Resolve `url`'s host to the addresses torii may dial.
async fn resolve(u: &Url) -> Result<Vec<SocketAddr>, String> {
    let host = u.host_str().ok_or("no host")?;
    let port = u.port_or_known_default().ok_or("no port")?;
    match literal_guard(host)? {
        Some(ip) => Ok(vec![SocketAddr::new(ip, port)]),
        None => lookup_public(host, port).await,
    }
}

/// Resolve a host name, refusing it if any answer is a private address: a
/// name that resolves into the LAN at all is not a public host.
pub async fn lookup_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Err("refused: localhost".into());
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolving {host}: {e}"))?
        .collect();
    if let Some(a) = addrs.iter().find(|a| is_private_ip(a.ip())) {
        return Err(format!("refused: {host} resolves to private {}", a.ip()));
    }
    if addrs.is_empty() {
        return Err(format!("resolving {host}: no addresses"));
    }
    Ok(addrs)
}

/// The largest event torii stores, from a client or another relay, as its
/// JSON. A client's whole message is capped at this too.
pub const MAX_EVENT_BYTES: usize = 512_000;

/// Upstream messages are capped like client ones (tungstenite's default is
/// 64 MiB), with room for the `["EVENT", "<sub>", ...]` around an event.
fn ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    let cap = MAX_EVENT_BYTES + 4096;
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(cap))
        .max_frame_size(Some(cap))
}

/// Open a websocket to a relay, through the guard; under Tor, on a circuit
/// of its own for `isolation`.
pub async fn connect(url: &str, isolation: Option<&str>) -> Result<Ws, String> {
    let u = Url::parse(url).map_err(|e| e.to_string())?;
    if let Some(proxy) = tor_proxy() {
        let dial = async {
            let host = u.host_str().ok_or("no host")?;
            let port = u.port_or_known_default().ok_or("no port")?;
            literal_guard(host)?;
            // Over Tor, a cleartext websocket to a clearnet host crosses the
            // exit node unencrypted, REQs full of members' keys included.
            if u.scheme() == "ws" && !host.to_ascii_lowercase().ends_with(".onion") {
                return Err(
                    "refused: ws:// to a clearnet host isn't sent over Tor; use wss://".to_string(),
                );
            }
            let tcp = socks_connect_as(&proxy, host, port, isolation).await?;
            let (ws, _) =
                tokio_tungstenite::client_async_tls_with_config(url, tcp, Some(ws_config()), tls())
                    .await
                    .map_err(|e| e.to_string())?;
            Ok(ws)
        };
        // Circuits are slower to build than direct connections.
        return tokio::time::timeout(DIAL_TIMEOUT * 3, dial)
            .await
            .map_err(|_| "timed out".to_string())?;
    }
    let dial = async {
        let addrs = resolve(&u).await?;
        let mut last = String::from("no addresses");
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(tcp) => {
                    let _ = tcp.set_nodelay(true);
                    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(
                        url,
                        tcp,
                        Some(ws_config()),
                        tls(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    return Ok(ws);
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    };
    tokio::time::timeout(DIAL_TIMEOUT, dial)
        .await
        .map_err(|_| "timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let has = |p: &str, a: &str| Proxies::parse(&[p.to_string()]).contains(ip(a));
        assert!(has("10.0.0.0/8", "10.1.2.3"));
        assert!(!has("10.0.0.0/8", "11.1.2.3"));
        assert!(has("192.0.2.5", "192.0.2.5"));
        assert!(has("2001:db8::/32", "2001:db8::1"));
        assert!(has("0.0.0.0/0", "1.2.3.4"));
        assert!(!has("127.0.0.1", "::1"));
        assert!(has("127.0.0.1", "::ffff:127.0.0.1"));
        for bad in ["proxy.lan", "10.0.0.0/33", "::/129", "10.0.0.0/x", ""] {
            assert!(parse_prefix(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn forwarded_for_counts_only_from_a_trusted_proxy() {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "1.1.1.1, 2.2.2.2, 10.0.0.9".parse().unwrap(),
        );
        let trusted = Proxies::parse(&["10.0.0.0/8".to_string()]);
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let direct: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            trusted.client_ip(proxy, &h),
            "2.2.2.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(trusted.client_ip(direct, &h), direct);
        assert_eq!(Proxies::default().client_ip(proxy, &h), proxy);
    }

    #[test]
    fn private_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "100.64.0.1",
            "100.101.102.103",
            "100.127.255.254",
            "0.1.2.3",
            "198.18.0.1",
            "198.19.255.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "203.0.113.9",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:c0a8:0101::1",
            "2002:6440:0001::1",
            "::c0a8:101",
            "ff02::1",
            "fec0::1",
            "2001:db8::1",
            "2001:0:4136:e378::1",
            "192.0.0.8",
            "198.51.100.7",
            "100::1",
            "::",
            "::ffff:100.64.0.1",
            "2002:0a00:0001::1",
        ] {
            assert!(is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "198.20.0.1",
            "64:ff9b::808:808",
            "2002:0808:0808::1",
        ] {
            assert!(!is_private_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn normalizing() {
        assert_eq!(
            normalize("wss://Relay.Example.com/").as_deref(),
            Some("wss://relay.example.com")
        );
        assert_eq!(
            normalize("relay.example.com").as_deref(),
            Some("wss://relay.example.com")
        );
        assert_eq!(normalize("https://relay.example.com"), None);
        assert_eq!(normalize("wss://"), None);
    }

    #[tokio::test]
    async fn refuses_private_targets() {
        for url in [
            "ws://localhost:80",
            "ws://10.0.0.1",
            "wss://[fe80::1]",
            "ws://127.0.0.1:1",
        ] {
            assert!(
                connect(url, None).await.unwrap_err().starts_with("refused"),
                "{url}"
            );
        }
    }
}
