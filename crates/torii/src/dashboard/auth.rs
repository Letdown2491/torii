//! Dashboard sign-in. The browser signs a NIP-98 event (kind 27235) for
//! `POST /api/login`, with a NIP-07 extension or a NIP-46 remote signer;
//! torii checks it, maps the key to a role and sets a session cookie, so the
//! signer isn't asked again on every poll. Sessions live in memory: a
//! restart signs everyone out.

use std::collections::HashMap;
use std::net::SocketAddr;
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
    let want = crate::nip98::Expect {
        path: uri.path(),
        method: "POST",
        payload: None,
    };
    let cfg = d.config();
    d.app.nip98.verify(&d.app.own, &ev, &want, |pk| {
        !members_only || Role::of(&cfg, pk) != Role::None
    })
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
    let pk = match verify(&d, &uri, &body, throttled) {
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
