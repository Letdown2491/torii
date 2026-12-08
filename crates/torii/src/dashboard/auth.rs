//! Dashboard sign-in, as in Go torii's dashboard/auth.go. The browser signs a
//! NIP-98 event (kind 27235) for `POST /api/login` with its NIP-07 extension;
//! torii checks it, maps the key to a role and sets a session cookie, so the
//! extension isn't asked again on every poll. Sessions live in memory: a
//! restart signs everyone out.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use nostr::prelude::*;
use serde_json::json;

use super::{Dash, json_ok, text_error};
use crate::config::Config;

pub const SESSION_COOKIE: &str = "torii_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const NIP98_KIND: u16 = 27235;
/// How old (or how far ahead) a sign-in event may be.
const AUTH_WINDOW: u64 = 60;
const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_RATE_MAX: u32 = 20;
const LOGIN_BODY_MAX: usize = 64 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    None,
    Member,
    Owner,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Member => "member",
            Role::None => "none",
        }
    }

    /// A key's role under the current config.
    pub fn of(cfg: &Config, pk: &PublicKey) -> Role {
        if cfg.owner() == Some(*pk) {
            Role::Owner
        } else if cfg.member_keys().contains(pk) {
            Role::Member
        } else {
            Role::None
        }
    }
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, (PublicKey, Instant)>,
    /// Sign-in event ids seen lately, so one can't be replayed.
    seen: HashMap<EventId, Instant>,
    /// Sign-in attempts per client IP: window start and count.
    login: HashMap<IpAddr, (Instant, u32)>,
}

#[derive(Default)]
pub struct Sessions(Mutex<Inner>);

impl Sessions {
    /// Has this client address (IPv6 by /64) failed to sign in too often
    /// lately? Only failures count, so a stranger's junk can't use up a
    /// member's attempts; and past the limit a sign-in from a member's key
    /// is still checked (see [`login`]), so one shared address, like the Tor
    /// sidecar's, can't be locked out by one visitor.
    fn too_many_failures(&self, ip: IpAddr) -> bool {
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        s.login
            .retain(|_, (start, _)| now.duration_since(*start) <= LOGIN_RATE_WINDOW);
        s.login
            .get(&crate::serve::bucket(ip))
            .is_some_and(|w| w.1 >= LOGIN_RATE_MAX)
    }

    fn failed_login(&self, ip: IpAddr) {
        let mut s = self.0.lock().unwrap();
        let w = s
            .login
            .entry(crate::serve::bucket(ip))
            .or_insert((Instant::now(), 0));
        w.1 += 1;
    }

    fn create(&self, pk: PublicKey) -> String {
        let tok = super::random_hex::<32>();
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        s.sessions.retain(|_, (_, exp)| *exp > now);
        s.sessions.insert(tok.clone(), (pk, now + SESSION_TTL));
        tok
    }

    pub fn lookup(&self, tok: &str) -> Option<PublicKey> {
        let mut s = self.0.lock().unwrap();
        let (pk, exp) = *s.sessions.get(tok)?;
        if Instant::now() > exp {
            s.sessions.remove(tok);
            return None;
        }
        Some(pk)
    }

    fn drop_session(&self, tok: &str) {
        self.0.lock().unwrap().sessions.remove(tok);
    }

    /// Record a sign-in event id; false if it was already used.
    fn mark_fresh(&self, id: EventId) -> bool {
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        s.seen
            .retain(|_, t| now.duration_since(*t) <= Duration::from_secs(2 * AUTH_WINDOW));
        if s.seen.contains_key(&id) {
            return false;
        }
        s.seen.insert(id, now);
        true
    }
}

/// The session token in the request's cookies, if any.
pub fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == SESSION_COOKIE).then_some(v)
        })
}

/// The client's IP for rate limiting. X-Forwarded-For counts only when the
/// direct peer is a trusted proxy, and then the right-most address that isn't
/// one, so a client can't spoof it.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[String]) -> IpAddr {
    let peer = peer.to_canonical();
    let is_trusted = |ip: IpAddr| trusted.iter().any(|p| in_prefix(ip, p));
    if trusted.is_empty() || !is_trusted(peer) {
        return peer;
    }
    let xff = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    xff.split(',')
        .rev()
        .filter_map(|p| p.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .find(|ip| !is_trusted(*ip))
        .unwrap_or(peer)
}

/// Whether `prefix` is an address, or an address with a prefix length that
/// fits it.
pub fn valid_prefix(prefix: &str) -> bool {
    let (addr, bits) = match prefix.trim().split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (prefix.trim(), None),
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return false;
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    bits.is_none_or(|b| b.parse::<u32>().is_ok_and(|b| b <= max))
}

/// Whether `ip` is in `prefix`, a CIDR or a bare address.
pub fn in_prefix(ip: IpAddr, prefix: &str) -> bool {
    let (addr, bits) = match prefix.trim().split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()),
        None => (prefix.trim(), None),
    };
    let Ok(net) = addr.parse::<IpAddr>() else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits = bits.unwrap_or(32).min(32);
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits = bits.unwrap_or(128).min(128);
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// Check a NIP-98 sign-in event for this request: its kind, signature, age,
/// method, and a `u` tag naming one of torii's addresses and this path,
/// used once.
/// Check a sign-in event. With `members_only`, an event from a key that isn't
/// a member is refused before its signature is checked.
fn verify(
    d: &Dash,
    uri: &Uri,
    body: &[u8],
    members_only: bool,
) -> std::result::Result<PublicKey, &'static str> {
    if body.len() > LOGIN_BODY_MAX {
        return Err("malformed auth event");
    }
    let ev: Event = serde_json::from_slice(body).map_err(|_| "malformed auth event")?;
    if ev.kind != Kind::from(NIP98_KIND) {
        return Err("not a NIP-98 auth event");
    }
    if members_only && Role::of(&d.config(), &ev.pubkey) == Role::None {
        return Err("too many sign-in attempts, wait a minute");
    }
    if ev.verify().is_err() {
        return Err("invalid signature");
    }
    let now = Timestamp::now().as_secs();
    if ev.created_at.as_secs().abs_diff(now) > AUTH_WINDOW {
        return Err("auth event is stale, check your clock and retry");
    }
    let tag = |name: &str| {
        ev.tags
            .iter()
            .find(|t| t.as_slice().first().is_some_and(|k| k == name))
            .and_then(|t| t.content())
            .map(str::to_string)
    };
    if !tag("method").is_some_and(|m| m.eq_ignore_ascii_case("POST")) {
        return Err("auth event method mismatch");
    }
    let Some(u) = tag("u") else {
        return Err("auth event missing u tag");
    };
    // The host must be one of torii's own, never the request's Host header:
    // a hostile site can ask an owner to sign in to it and replay the event
    // here with its own Host.
    match url::Url::parse(&u) {
        Ok(p) if d.app.own.is_own_url(&u) && p.path() == uri.path() => {}
        _ => return Err("auth event was signed for a different endpoint"),
    }
    if !d.sessions.mark_fresh(ev.id) {
        return Err("auth event already used");
    }
    Ok(ev.pubkey)
}

pub async fn login(
    State(d): State<std::sync::Arc<Dash>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let cfg = d.config();
    let ip = client_ip(peer.ip(), &headers, &cfg.trusted_proxies);
    let throttled = d.sessions.too_many_failures(ip);
    let pk = match verify(&d, &uri, &body, throttled) {
        Ok(pk) => pk,
        Err(e) if throttled => {
            d.sessions.failed_login(ip);
            return text_error(
                StatusCode::TOO_MANY_REQUESTS,
                &format!("sign-in failed: {e}"),
            );
        }
        Err(e) => {
            // One line per refusal, with the address, for fail2ban. Until
            // the address is throttled; then this would flood the log.
            eprintln!("dashboard: sign-in refused from {ip}: {e}");
            d.sessions.failed_login(ip);
            return text_error(StatusCode::UNAUTHORIZED, &format!("sign-in failed: {e}"));
        }
    };
    let role = Role::of(&cfg, &pk);
    if role == Role::None {
        eprintln!(
            "dashboard: sign-in refused from {ip}: {} is not a member",
            pk.to_hex()
        );
        d.sessions.failed_login(ip);
        return text_error(
            StatusCode::FORBIDDEN,
            "your key is not a member of this relay",
        );
    }
    let tok = d.sessions.create(pk);
    // Secure only behind TLS: a Secure cookie is dropped over plain http on
    // localhost or the onion.
    let secure = cfg.service_url.starts_with("wss") || cfg.service_url.starts_with("https");
    let cookie = format!(
        "{SESSION_COOKIE}={tok}; Path=/; Max-Age={}; HttpOnly;{} SameSite=Strict",
        SESSION_TTL.as_secs(),
        if secure { " Secure;" } else { "" }
    );
    let mut resp = json_ok(json!({
        "role": role.name(),
        "pubkey": pk.to_hex(),
        "wot": cfg.ingest.wot_inbox != Some(false),
    }));
    resp.headers_mut()
        .insert(header::SET_COOKIE, cookie.parse().unwrap());
    resp
}

pub async fn logout(State(d): State<std::sync::Arc<Dash>>, headers: HeaderMap) -> Response {
    if let Some(tok) = session_token(&headers) {
        d.sessions.drop_session(tok);
    }
    (
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}=; Path=/; Max-Age=0"),
        )],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_prefix(ip("10.1.2.3"), "10.0.0.0/8"));
        assert!(!in_prefix(ip("11.1.2.3"), "10.0.0.0/8"));
        assert!(in_prefix(ip("192.0.2.5"), "192.0.2.5"));
        assert!(in_prefix(ip("2001:db8::1"), "2001:db8::/32"));
        assert!(in_prefix(ip("1.2.3.4"), "0.0.0.0/0"));
        assert!(!in_prefix(ip("::1"), "127.0.0.1"));
    }

    #[test]
    fn forwarded_for_counts_only_from_a_trusted_proxy() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "1.1.1.1, 2.2.2.2, 10.0.0.9".parse().unwrap(),
        );
        let trusted = vec!["10.0.0.0/8".to_string()];
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let direct: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            client_ip(proxy, &h, &trusted),
            "2.2.2.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(direct, &h, &trusted), direct);
        assert_eq!(client_ip(proxy, &h, &[]), proxy);
    }
}
