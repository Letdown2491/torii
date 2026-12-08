//! NIP-86 management API with NIP-98 HTTP auth, owner-only.

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use nostr::prelude::*;
use serde_json::{Value, json};

use crate::AppState;
use crate::config::{Config, change_members};
use crate::nip98::Expect;

fn err(msg: impl Into<String>) -> Value {
    json!({"error": msg.into()})
}

/// The NIP-98 event in an `Authorization: Nostr <base64>` header.
fn auth_event(headers: &HeaderMap) -> Result<Event, &'static str> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing auth")?;
    let token = auth.strip_prefix("Nostr ").ok_or("missing auth")?;
    if token.len() > 64 << 10 {
        return Err("auth header too large");
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(token.trim())
        .map_err(|_| "invalid base64 auth")?;
    Event::from_json(&raw).map_err(|_| "invalid auth event json")
}

/// A missing or invalid Authorization header is a 401; everything after
/// that answers 200, with any error in the body.
pub async fn handle(
    state: Arc<AppState>,
    ip: IpAddr,
    headers: HeaderMap,
    path: String,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    // Past the failure limit, only the owner's key is checked at all.
    let throttled = state.nip98.throttled(ip);
    let owner = state.config().owner();
    let want = Expect {
        path: &path,
        method: "POST",
        payload: Some(&body),
    };
    let checked = auth_event(&headers).and_then(|ev| {
        state.nip98.verify(&state.own, &ev, &want, |pk| {
            !throttled || owner == Some(*pk)
        })
    });
    match checked {
        Ok(caller) => (StatusCode::OK, call(state, caller, body).await),
        Err(e) => {
            state.nip98.failed(ip);
            (StatusCode::UNAUTHORIZED, err(e))
        }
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
            // Banning the owner would hand the relay to someone else (the
            // next member, when no owner is set): that takes a config edit.
            if m == "banpubkey" && cfg.owner() == Some(pk) {
                return err(
                    "refused: that key is the relay's owner; set another owner in config.toml first",
                );
            }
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
