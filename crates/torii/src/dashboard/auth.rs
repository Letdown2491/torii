//! Dashboard sign-in. The browser signs a NIP-98 event (kind 27235) for
//! `POST /api/login`, with a NIP-07 extension or a NIP-46 remote signer;
//! torii checks it, maps the key to a role and sets a session cookie, so the
//! signer isn't asked again on every poll. Sessions live in memory: a
//! restart signs everyone out.
//!
//! The sign-in event carries a challenge torii issued for it moments before
//! (`GET /api/login/challenge`), as NIP-42 does: each is good once, for two
//! minutes, and only from the browser it was issued to (a cookie says
//! which). A sign-in event signed ahead of time, or lifted from someone
//! else's sign-in, is refused.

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
use crate::util::Locked as _;

/// The session cookie's name over plain http (localhost, an onion address,
/// a LAN), where a browser won't keep a Secure cookie.
pub const SESSION_COOKIE: &str = "torii_session";
/// Its name over https: Secure, and with the `__Host-` prefix, so no other
/// host on the same site can set or overwrite it.
pub const SECURE_SESSION_COOKIE: &str = "__Host-torii_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const LOGIN_BODY_MAX: usize = 64 << 10;
/// The cookie that ties a sign-in challenge to the browser that asked for
/// it. Sent only to `/api/login` and its challenge.
pub const LOGIN_COOKIE: &str = "torii_login";
/// How long a sign-in challenge is good for.
const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// Challenges waiting to be used, per client address (IPv6 by /64) and in
/// all. Past the first, the address's oldest goes; past the second, no more
/// are issued until some expire.
const CHALLENGES_PER_ADDR: usize = 16;
const CHALLENGES_MAX: usize = 10_000;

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
    challenges: HashMap<String, Challenge>,
}

/// A sign-in challenge waiting to be used.
struct Challenge {
    /// The browser it was issued to: its login cookie.
    browser: String,
    /// The client address it was issued to, by bucket.
    addr: IpAddr,
    issued: Instant,
}

#[derive(Default)]
pub struct Sessions(Mutex<Inner>);

impl Sessions {
    fn create(&self, pk: PublicKey) -> String {
        let tok = super::random_hex::<32>();
        let mut s = self.0.locked();
        let now = Instant::now();
        s.sessions.retain(|_, (_, exp)| *exp > now);
        s.sessions.insert(tok.clone(), (pk, now + SESSION_TTL));
        tok
    }

    pub fn lookup(&self, tok: &str) -> Option<PublicKey> {
        let mut s = self.0.locked();
        let (pk, exp) = *s.sessions.get(tok)?;
        if Instant::now() > exp {
            s.sessions.remove(tok);
            return None;
        }
        Some(pk)
    }

    fn drop_session(&self, tok: &str) {
        self.0.locked().sessions.remove(tok);
    }

    /// A new sign-in challenge for `browser` at `addr`, or None while too
    /// many are waiting.
    fn challenge(&self, browser: &str, addr: IpAddr) -> Option<String> {
        self.challenge_at(browser, addr, Instant::now())
    }

    fn challenge_at(&self, browser: &str, addr: IpAddr, now: Instant) -> Option<String> {
        let addr = crate::serve::bucket(addr);
        let mut s = self.0.locked();
        s.challenges
            .retain(|_, c| now.saturating_duration_since(c.issued) <= CHALLENGE_TTL);
        let mine: Vec<(&String, Instant)> = s
            .challenges
            .iter()
            .filter(|(_, c)| c.addr == addr)
            .map(|(k, c)| (k, c.issued))
            .collect();
        if mine.len() >= CHALLENGES_PER_ADDR
            && let Some(oldest) = mine
                .iter()
                .min_by_key(|(_, t)| *t)
                .map(|(k, _)| (*k).clone())
        {
            s.challenges.remove(&oldest);
        }
        if s.challenges.len() >= CHALLENGES_MAX {
            return None;
        }
        let c = super::random_hex::<32>();
        s.challenges.insert(
            c.clone(),
            Challenge {
                browser: browser.to_string(),
                addr,
                issued: now,
            },
        );
        Some(c)
    }

    /// Use up `challenge`: whether torii issued it to `browser` within the
    /// last two minutes. It can't be used again either way.
    fn redeem(&self, challenge: &str, browser: Option<&str>) -> bool {
        self.redeem_at(challenge, browser, Instant::now())
    }

    fn redeem_at(&self, challenge: &str, browser: Option<&str>, now: Instant) -> bool {
        let Some(c) = self.0.locked().challenges.remove(challenge) else {
            return false;
        };
        browser == Some(c.browser.as_str())
            && now.saturating_duration_since(c.issued) <= CHALLENGE_TTL
    }
}

/// The value of cookie `name` in the request, if any.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == name).then_some(v)
        })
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
            (k == SECURE_SESSION_COOKIE || k == SESSION_COOKIE).then_some(v)
        })
}

/// Check a sign-in event (see [`crate::nip98`]). With `members_only`, an
/// event from a key that isn't a member is refused before its signature is
/// checked.
/// Its challenge must be one torii issued to this browser (see the module
/// docs).
fn verify(
    d: &Dash,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    members_only: bool,
) -> std::result::Result<PublicKey, &'static str> {
    if body.len() > LOGIN_BODY_MAX {
        return Err("malformed auth event");
    }
    let ev: Event = serde_json::from_slice(body).map_err(|_| "malformed auth event")?;
    let want = crate::nip98::Expect {
        path: uri.path(),
        method: "POST",
        payload: None,
    };
    let cfg = d.config();
    let pk = d.app.nip98.verify(&d.app.own, &ev, &want, |pk| {
        !members_only || Role::of(&cfg, pk) != Role::None
    })?;
    let challenge = crate::util::tag_value(&ev, "challenge")
        .ok_or("auth event has no challenge; reload the page and sign in again")?;
    if !d.sessions.redeem(challenge, cookie(headers, LOGIN_COOKIE)) {
        return Err("auth event's challenge is unknown, used or expired; sign in again");
    }
    Ok(pk)
}

/// `GET /api/login/challenge`: a fresh challenge for the sign-in event, tied
/// to this browser by a short-lived cookie.
pub async fn login_challenge(
    State(d): State<std::sync::Arc<Dash>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = d.config().proxies.client_ip(peer.ip(), &headers);
    let browser = cookie(&headers, LOGIN_COOKIE)
        .filter(|b| b.len() == 64 && b.bytes().all(|c| c.is_ascii_hexdigit()))
        .map_or_else(super::random_hex::<32>, str::to_string);
    let Some(challenge) = d.sessions.challenge(&browser, ip) else {
        return text_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many sign-ins in progress; try again in a minute",
        );
    };
    let mut resp = json_ok(json!({ "challenge": challenge }));
    let h = resp.headers_mut();
    h.insert(
        header::SET_COOKIE,
        format!(
            "{LOGIN_COOKIE}={browser}; Path=/api/login; Max-Age={}; HttpOnly; SameSite=Strict",
            CHALLENGE_TTL.as_secs()
        )
        .parse()
        .unwrap(),
    );
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    resp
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
    let ip = cfg.proxies.client_ip(peer.ip(), &headers);
    let throttled = d.app.nip98.throttled(ip);
    let pk = match verify(&d, &uri, &headers, &body, throttled) {
        Ok(pk) => pk,
        Err(e) if throttled => {
            d.app.nip98.failed(ip);
            return text_error(
                StatusCode::TOO_MANY_REQUESTS,
                &format!("sign-in failed: {e}"),
            );
        }
        Err(e) => {
            // One line per refusal, with the address, for fail2ban. Until
            // the address is throttled; then this would flood the log.
            tracing::warn!("dashboard: sign-in refused from {ip}: {e}");
            d.app.nip98.failed(ip);
            return text_error(StatusCode::UNAUTHORIZED, &format!("sign-in failed: {e}"));
        }
    };
    let role = Role::of(&cfg, &pk);
    if role == Role::None {
        tracing::warn!(
            "dashboard: sign-in refused from {ip}: {} is not a member",
            pk.to_hex()
        );
        d.app.nip98.failed(ip);
        return text_error(
            StatusCode::FORBIDDEN,
            "your key is not a member of this relay",
        );
    }
    let tok = d.sessions.create(pk);
    // Secure only for a page served over https (the Origin a browser sends
    // says which): over plain http, on localhost or the onion, a browser
    // drops a Secure cookie.
    let secure = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.to_ascii_lowercase().starts_with("https://"));
    let cookie = if secure {
        format!(
            "{SECURE_SESSION_COOKIE}={tok}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
            SESSION_TTL.as_secs()
        )
    } else {
        format!(
            "{SESSION_COOKIE}={tok}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict",
            SESSION_TTL.as_secs()
        )
    };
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
    let mut resp = StatusCode::NO_CONTENT.into_response();
    for clear in [
        format!("{SESSION_COOKIE}=; Path=/; Max-Age=0"),
        format!("{SECURE_SESSION_COOKIE}=; Path=/; Max-Age=0; Secure"),
    ] {
        resp.headers_mut()
            .append(header::SET_COOKIE, clear.parse().unwrap());
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_is_good_once_for_its_browser_while_fresh() {
        let s = Sessions::default();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let c = s.challenge("browser-a", ip).unwrap();
        assert!(!s.redeem(&c, Some("browser-b")), "another browser used it");
        assert!(!s.redeem(&c, Some("browser-a")), "a tried challenge stayed");
        let c = s.challenge("browser-a", ip).unwrap();
        assert!(!s.redeem(&c, None), "no cookie");
        let c = s.challenge("browser-a", ip).unwrap();
        assert!(s.redeem(&c, Some("browser-a")));
        assert!(!s.redeem(&c, Some("browser-a")), "used twice");
        assert!(!s.redeem("made-up", Some("browser-a")));
        let t = Instant::now();
        let c = s.challenge_at("browser-a", ip, t).unwrap();
        assert!(
            !s.redeem_at(
                &c,
                Some("browser-a"),
                t + CHALLENGE_TTL + Duration::from_secs(1)
            ),
            "an expired challenge"
        );
    }

    #[test]
    fn one_address_cannot_crowd_out_the_others() {
        let s = Sessions::default();
        let (a, b): (IpAddr, IpAddr) = (
            "203.0.113.5".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        );
        let theirs = s.challenge("b", b).unwrap();
        let first = s.challenge("a", a).unwrap();
        for _ in 0..100 {
            s.challenge("a", a).unwrap();
        }
        assert_eq!(s.0.locked().challenges.len(), CHALLENGES_PER_ADDR + 1);
        assert!(
            s.redeem(&theirs, Some("b")),
            "another address's challenge was dropped"
        );
        assert!(!s.redeem(&first, Some("a")), "the address's oldest stayed");
    }
}
