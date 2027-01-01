//! The addresses torii answers to.
//!
//! A NIP-42 AUTH event names the relay it was signed for, and a NIP-98 event
//! the URL. torii must only accept ones signed for itself: a client signs AUTH
//! for every relay it talks to, so an event signed for `wss://evil.example`
//! is easy for evil.example to get. The request's `Host` header can't decide
//! this (the attacker sends it), so torii keeps its own list:
//!
//! - `service_url`, the public address,
//! - loopback (`localhost`, 127.0.0.0/8, ::1),
//! - the onion hostname, once Tor has written it,
//! - this machine's own addresses (outside a container, where they are the
//!   addresses clients use),
//! - and `private_hosts` from the config, for the names and addresses torii
//!   can't discover: a LAN hostname, a Tailscale MagicDNS name, the host's
//!   address when torii runs in Docker.
//!
//! The same list keeps the outbox and fetchers from ever dialling torii
//! itself, or announcing it. The private addresses are compared by host
//! alone: an SSH tunnel or a Docker port mapping moves torii to a port it
//! doesn't listen on, and the machine is still torii's. The public address
//! must match by port too (the scheme's default if none is given), since a
//! public host may run other services on other ports.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::util::Locked as _;

/// How long the machine's interface addresses are cached.
const IFACE_TTL: Duration = Duration::from_secs(60);

pub struct OwnHosts {
    /// What the config names; a settings change replaces it live.
    conf: std::sync::RwLock<Conf>,
    in_container: bool,
    cache: Mutex<Cache>,
}

/// The addresses the config names.
struct Conf {
    /// private_hosts, lowercased.
    named: Vec<String>,
    /// service_url's host and port: the one address torii may be announced
    /// at.
    public: Option<(String, u16)>,
    onion_file: String,
}

impl Conf {
    fn from(cfg: &Config) -> Self {
        let mut named: Vec<String> = Vec::new();
        for h in &cfg.private_hosts {
            if let Some(h) = host_of(h)
                && !named.contains(&h)
            {
                named.push(h);
            }
        }
        Self {
            named,
            public: host_of(&cfg.service_url).zip(port_of(&cfg.service_url)),
            onion_file: cfg.tor.onion_file.clone(),
        }
    }
}

#[derive(Default)]
struct Cache {
    onion: Option<String>,
    ifaces: Vec<IpAddr>,
    read: Option<Instant>,
}

impl OwnHosts {
    pub fn new(cfg: &Config) -> Self {
        Self {
            conf: std::sync::RwLock::new(Conf::from(cfg)),
            in_container: std::path::Path::new("/.dockerenv").exists()
                || std::path::Path::new("/run/.containerenv").exists(),
            cache: Mutex::default(),
        }
    }

    /// Take `service_url`, `private_hosts` and the onion file from a new
    /// config, at once: sign-ins signed for the old addresses are refused
    /// from here on.
    pub fn reconfigure(&self, cfg: &Config) {
        let next = Conf::from(cfg);
        let mut conf = self
            .conf
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if conf.onion_file != next.onion_file {
            // Read the new file at the next look.
            let mut c = self.cache.locked();
            c.onion = None;
            c.read = None;
        }
        *conf = next;
    }

    fn conf(&self) -> std::sync::RwLockReadGuard<'_, Conf> {
        self.conf
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Is `url` (or a bare host) one of torii's, for signing in? A private
    /// address on any port, or the public one on its own port.
    pub fn is_own_url(&self, url: &str) -> bool {
        let Some(h) = host_of(url) else {
            return false;
        };
        let public = self
            .conf()
            .public
            .as_ref()
            .is_some_and(|(ph, pp)| *ph == h && port_of(url).is_none_or(|p| p == *pp));
        public || self.is_private_host(&h)
    }

    /// The public address's host.
    fn public_host(&self) -> Option<String> {
        self.conf().public.as_ref().map(|(h, _)| h.clone())
    }

    /// Is this host (lowercase, no port, IPv6 without brackets) one of
    /// torii's private ones: loopback, private_hosts, the onion hostname or
    /// an interface address?
    fn is_private_host(&self, host: &str) -> bool {
        let loopback = host == "localhost"
            || host.ends_with(".localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        loopback || self.is_named_or_found(host)
    }

    /// Is this one of torii's addresses other than the public `service_url`?
    /// Those are never announced: a relay list naming one isn't forwarded.
    pub fn is_private_url(&self, url: &str) -> bool {
        host_of(url)
            .is_some_and(|h| self.public_host().as_ref() != Some(&h) && self.is_private_host(&h))
    }

    /// An event that names one of torii's addresses other than its public
    /// `service_url` in a relay tag: a relay list (NIP-65, NIP-17 DM relays),
    /// a request to vanish (NIP-62) sent only to torii, or anything else.
    /// torii stores it, but sending it on, or serving it to strangers, would
    /// publish a private address.
    pub fn names_private_address(&self, ev: &nostr::prelude::Event) -> bool {
        ev.tags.iter().any(|t| {
            matches!(t.kind(), "r" | "relay") && t.content().is_some_and(|u| self.is_private_url(u))
        })
    }

    /// Should a relay URL be skipped as torii itself? Any port of torii's
    /// hosts counts. Loopback doesn't: the SSRF guard already refuses it
    /// outside the test suite, whose fake relays live there.
    pub fn is_self_target(&self, url: &str) -> bool {
        host_of(url)
            .is_some_and(|h| self.public_host().as_ref() == Some(&h) || self.is_named_or_found(&h))
    }

    /// private_hosts, the onion hostname, interface addresses.
    fn is_named_or_found(&self, host: &str) -> bool {
        let onion_file = {
            let conf = self.conf();
            if conf.named.iter().any(|n| n == host) {
                return true;
            }
            conf.onion_file.clone()
        };
        let ip = host.parse::<IpAddr>().ok();
        let mut c = self.cache.locked();
        if c.read.is_none_or(|t| t.elapsed() >= IFACE_TTL) {
            c.read = Some(Instant::now());
            c.ifaces = if self.in_container {
                Vec::new()
            } else {
                interface_addrs()
            };
            if c.onion.is_none() && !onion_file.is_empty() {
                c.onion = std::fs::read_to_string(&onion_file)
                    .ok()
                    .and_then(|s| host_of(s.trim()));
            }
        }
        c.onion.as_deref() == Some(host) || ip.is_some_and(|ip| c.ifaces.contains(&ip))
    }
}

/// The host part of a URL or bare host[:port], lowercased, IPv6 without
/// brackets. None if there isn't one.
pub fn host_of(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("ws://{s}")
    };
    let u = url::Url::parse(&with_scheme).ok()?;
    let h = u.host_str()?.trim_start_matches('[').trim_end_matches(']');
    (!h.is_empty()).then(|| h.to_ascii_lowercase())
}

/// The port a URL names, or its scheme's default (80 for ws and http, 443
/// for wss and https). A bare host names none.
fn port_of(s: &str) -> Option<u16> {
    let s = s.trim();
    if s.contains("://") {
        url::Url::parse(s).ok()?.port_or_known_default()
    } else {
        url::Url::parse(&format!("ws://{s}")).ok()?.port()
    }
}

/// The machine's interface addresses.
fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list we only read, then free.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is a node of the list getifaddrs returned.
        let ifa = unsafe { &*p };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points at a sockaddr of the family it names.
            match i32::from(unsafe { (*ifa.ifa_addr).sa_family }) {
                libc::AF_INET => {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    out.push(IpAddr::from(sa.sin_addr.s_addr.to_ne_bytes()));
                }
                libc::AF_INET6 => {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    out.push(IpAddr::from(sa.sin6_addr.s6_addr));
                }
                _ => {}
            }
        }
        p = ifa.ifa_next;
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(service_url: &str, private: &[&str]) -> OwnHosts {
        let mut cfg: Config = toml::from_str("").unwrap();
        cfg.service_url = service_url.into();
        cfg.private_hosts = private.iter().map(|s| s.to_string()).collect();
        OwnHosts::new(&cfg)
    }

    #[test]
    fn hosts_are_compared_without_scheme_port_or_path() {
        assert_eq!(
            host_of("wss://Relay.Example:443/x").as_deref(),
            Some("relay.example")
        );
        assert_eq!(
            host_of("relay.example:8080").as_deref(),
            Some("relay.example")
        );
        assert_eq!(host_of("ws://[::1]:3334").as_deref(), Some("::1"));
        assert_eq!(host_of(""), None);
        let o = own("wss://relay.example", &["torii.lan", "100.64.1.2"]);
        assert!(o.is_own_url("wss://relay.example/"));
        assert!(o.is_own_url("https://RELAY.example/api/login"));
        assert!(o.is_own_url("wss://relay.example:443"));
        assert!(o.is_own_url("relay.example"));
        assert!(o.is_own_url("ws://torii.lan"));
        assert!(o.is_own_url("ws://100.64.1.2:3334"));
        assert!(o.is_own_url("ws://localhost:3334"));
        assert!(o.is_own_url("ws://127.0.0.1:3334"));
        assert!(o.is_own_url("ws://[::1]:3334"));
    }

    /// Another service on the public host is someone else's: an AUTH signed
    /// for it is refused. Private hosts are torii's on every port.
    #[test]
    fn the_public_host_counts_only_on_its_own_port() {
        let o = own("wss://relay.example", &["torii.lan"]);
        assert!(!o.is_own_url("wss://relay.example:8443"));
        assert!(!o.is_own_url("ws://relay.example"));
        assert!(!o.is_own_url("https://relay.example:3000/api/login"));
        assert!(o.is_own_url("ws://torii.lan:9999"));
        // It's still torii's host for never dialling itself.
        assert!(o.is_self_target("wss://relay.example:8443"));
        let o = own("http://relay.example:3334", &[]);
        assert!(o.is_own_url("ws://relay.example:3334"));
        assert!(!o.is_own_url("ws://relay.example"));
    }

    #[test]
    fn only_the_public_address_may_be_announced() {
        let o = own("wss://relay.example", &["torii.lan"]);
        assert!(!o.is_private_url("wss://relay.example"));
        assert!(o.is_private_url("ws://torii.lan:3334"));
        assert!(o.is_private_url("ws://127.0.0.1:3334"));
        assert!(!o.is_private_url("wss://other.example"));
    }

    #[test]
    fn other_hosts_are_refused() {
        let o = own("wss://relay.example", &[]);
        assert!(!o.is_own_url("wss://evil.example"));
        assert!(!o.is_own_url("wss://relay.example.evil.example"));
        assert!(!o.is_own_url("wss://evilrelay.example"));
        assert!(!o.is_own_url(""));
        // An unset service_url adds nothing.
        let o = own("", &[]);
        assert!(!o.is_own_url("wss://evil.example"));
    }

    #[test]
    fn the_onion_hostname_counts_once_tor_writes_it() {
        let file = std::env::temp_dir().join(format!("torii-own-test-{}", std::process::id()));
        std::fs::write(&file, "abcdefghij.onion\n").unwrap();
        let mut cfg: Config = toml::from_str("").unwrap();
        cfg.tor.onion_file = file.to_string_lossy().into_owned();
        let o = OwnHosts::new(&cfg);
        assert!(o.is_own_url("ws://abcdefghij.onion"));
        assert!(!o.is_own_url("ws://other.onion"));
        let _ = std::fs::remove_file(&file);
    }
}
