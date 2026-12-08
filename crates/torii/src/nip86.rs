//! NIP-86 management API with NIP-98 HTTP auth, owner-only.

use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use nostr::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::AppState;
use crate::config::{Config, change_members};

const NIP98_WINDOW_SECS: u64 = 60;

fn err(msg: impl Into<String>) -> Value {
    json!({"error": msg.into()})
}

/// Verify a NIP-98 Authorization header for a POST of `body` to `path` on
/// one of torii's own addresses.
fn nip98(
    own: &crate::own::OwnHosts,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Result<PublicKey, String> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing auth")?;
    let token = auth.strip_prefix("Nostr ").ok_or("missing auth")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(token.trim())
        .map_err(|_| "invalid base64 auth")?;
    let ev = Event::from_json(&raw).map_err(|_| "invalid auth event json")?;
    ev.verify().map_err(|_| "invalid auth event")?;
    if ev.kind != Kind::HttpAuth {
        return Err("auth event is not kind 27235".into());
    }
    if ev.created_at.as_secs().abs_diff(Timestamp::now().as_secs()) > NIP98_WINDOW_SECS {
        return Err("auth event is too old".into());
    }
    let tag = |name: &str| {
        ev.tags
            .iter()
            .find(|t| t.as_slice().first().map(String::as_str) == Some(name))
            .and_then(|t| t.content().map(str::to_string))
    };
    // The host must be torii's own (never the Host header, which the caller
    // chooses), and the path this request's.
    let u = tag("u").unwrap_or_default();
    let same_path = url::Url::parse(&u)
        .is_ok_and(|p| p.path().trim_end_matches('/') == path.trim_end_matches('/'));
    if !own.is_own_url(&u) || !same_path {
        return Err("invalid \"u\" tag".into());
    }
    if !tag("method").is_some_and(|m| m.eq_ignore_ascii_case("POST")) {
        return Err("invalid \"method\" tag".into());
    }
    if tag("payload") != Some(hex::encode(Sha256::digest(body))) {
        return Err("invalid auth event payload hash".into());
    }
    Ok(ev.pubkey)
}

/// A missing or invalid Authorization header is a 401; everything after
/// that answers 200, with any error in the body.
pub async fn handle(
    state: Arc<AppState>,
    headers: HeaderMap,
    path: String,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    match nip98(&state.own, &headers, &path, &body) {
        Ok(caller) => (StatusCode::OK, call(state, caller, body).await),
        Err(e) => (StatusCode::UNAUTHORIZED, err(e)),
    }
}

async fn call(state: Arc<AppState>, caller: PublicKey, body: Vec<u8>) -> Value {
    // Ownership is read from the config file on each call, as in Go torii, so a
    // hand edit or a restart can't leave a stale owner in memory.
    let cfg = match Config::load(&state.config_path) {
        Ok(c) => c,
        Err(_) => return err("restricted: could not verify ownership"),
    };
    if cfg.owner() != Some(caller) {
        return err("restricted: management is limited to the relay owner");
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return err("invalid json body"),
    };
    let param_key = || {
        req["params"][0]
            .as_str()
            .and_then(|s| PublicKey::parse(s).ok())
    };
    match req["method"].as_str().unwrap_or("") {
        "supportedmethods" => {
            // The others, as NIP-86 asks.
            json!({"result": ["listallowedpubkeys", "allowpubkey", "banpubkey"]})
        }
        "listallowedpubkeys" => {
            let list: Vec<Value> = cfg
                .member_keys()
                .iter()
                .map(|k| json!({"pubkey": k.to_hex()}))
                .collect();
            json!({"result": list})
        }
        m @ ("allowpubkey" | "banpubkey") => {
            let Some(pk) = param_key() else {
                return err("invalid params: expected a pubkey");
            };
            let changed = change_members(&state.config_path, |keys| {
                if m == "allowpubkey" {
                    if !keys.contains(&pk) {
                        keys.push(pk);
                    }
                } else {
                    keys.retain(|k| *k != pk);
                }
            });
            let keys = match changed {
                Ok(keys) => keys,
                Err(e) => return err(format!("saving config: {e}")),
            };
            // As the dashboard does: members, follows, ingest and the web of
            // trust all take the change now.
            if let Err(e) = state.apply_config() {
                eprintln!("nip86: applying the member change: {e}");
                state.view.set_members(keys);
            }
            json!({"result": true})
        }
        other => err(format!("method {other} not supported")),
    }
}
