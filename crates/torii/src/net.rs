//! Outbound relay connections with the SSRF guard built into the dial.
//!
//! Members' relay lists (and anyone's kind:10002 or kind:10050) decide where
//! torii connects, so a crafted list must not aim it at torii's own host or
//! LAN. Go torii checks a URL first and dials it afterwards, which leaves a
//! DNS-rebinding window between the two. Here the guard resolves the host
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
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;

pub const LOOPBACK_RELAYS_ENV: &str = "TORII_TEST_ALLOW_LOOPBACK_RELAYS";

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

static TOR: RwLock<Option<String>> = RwLock::new(None);

/// Route every later dial through the SOCKS5 proxy at `addr`.
pub fn enable_tor(addr: &str) {
    *TOR.write().unwrap() = Some(addr.to_string());
}

/// The SOCKS5 proxy dials go through, when Tor is on.
pub fn tor_proxy() -> Option<String> {
    TOR.read().unwrap().clone()
}

/// Open a TCP stream to `host:port` through a SOCKS5 proxy, handing the
/// proxy the name to resolve.
pub async fn socks_connect(proxy: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = |e: std::io::Error| format!("socks: {e}");
    let mut s = TcpStream::connect(proxy).await.map_err(io)?;
    s.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).await.map_err(io)?;
    if hello != [5, 0] {
        return Err("socks: the proxy wants authentication".into());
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
/// `limit`, so the first resolve doesn't fail and cache empty answers.
pub async fn wait_for_tor(proxy: &str, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        let probe = socks_connect(proxy, "relay.primal.net", 443);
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

/// Addresses torii must never dial.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (s0 & 0xfe00) == 0xfc00 // unique local
                || (s0 & 0xffc0) == 0xfe80 // link-local
        }
    }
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

/// A quick check without resolving: false for URLs that can never be dialed
/// (not ws/wss, "localhost", a literal private IP). The dial still checks the
/// resolved addresses.
pub fn plausible(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else { return false };
    let Some(host) = u.host_str() else {
        return false;
    };
    if !matches!(u.scheme(), "ws" | "wss") || host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => !is_private_ip(ip) || (ip.is_loopback() && loopback_relays_allowed()),
        Err(_) => true,
    }
}

/// Resolve `url`'s host to the addresses torii may dial.
async fn resolve(u: &Url) -> Result<Vec<SocketAddr>, String> {
    let host = u.host_str().ok_or("no host")?;
    let port = u.port_or_known_default().ok_or("no port")?;
    if host.eq_ignore_ascii_case("localhost") {
        return Err("refused: localhost".into());
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_private_ip(ip) && !(ip.is_loopback() && loopback_relays_allowed()) {
            return Err(format!("refused: {ip} is a private address"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    lookup_public(host, port).await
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

/// Open a websocket to a relay, through the guard.
pub async fn connect(url: &str) -> Result<Ws, String> {
    let u = Url::parse(url).map_err(|e| e.to_string())?;
    if let Some(proxy) = tor_proxy() {
        let dial = async {
            let host = u.host_str().ok_or("no host")?;
            let port = u.port_or_known_default().ok_or("no port")?;
            if host.eq_ignore_ascii_case("localhost") {
                return Err("refused: localhost".to_string());
            }
            if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
                && is_private_ip(ip)
            {
                return Err(format!("refused: {ip} is a private address"));
            }
            let tcp = socks_connect(&proxy, host, port).await?;
            let (ws, _) =
                tokio_tungstenite::client_async_tls_with_config(url, tcp, Some(ws_config()), None)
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
                        None,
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

/// Turn Nagle's algorithm off on every connection a listener accepts.
///
/// torii writes each EVENT, EOSE and OK as its own small frame, and with
/// Nagle on each one can wait for the client's delayed ACK: about 40 ms per
/// reply. Go set `TCP_NODELAY` on every connection by default; tokio doesn't.
pub fn nodelay(
    listener: tokio::net::TcpListener,
) -> axum::serve::TapIo<tokio::net::TcpListener, fn(&mut TcpStream)> {
    use axum::serve::ListenerExt;
    fn set(tcp: &mut TcpStream) {
        let _ = tcp.set_nodelay(true);
    }
    listener.tap_io(set as fn(&mut TcpStream))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        ] {
            assert!(is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1"] {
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
                connect(url).await.unwrap_err().starts_with("refused"),
                "{url}"
            );
        }
    }
}
