//! NIP-86 management API with NIP-98 HTTP auth, owner-only.

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use nostr::prelude::*;
use serde_json::{Value, json};

use crate::config::{self, Config};
use crate::nip98::Expect;
use crate::scope::MAX_REASON;
use crate::{AppState, ConfigSaved};

fn err(msg: impl Into<String>) -> Value {
    json!({"error": msg.into()})
}

/// The NIP-98 event in an `Authorization: Nostr <base64>` header.
pub(crate) fn auth_event(headers: &HeaderMap) -> Result<Event, &'static str> {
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

/// The methods torii answers, as `supportedmethods` lists them.
const METHODS: [&str; 13] = [
    "listallowedpubkeys",
    "allowpubkey",
    "unallowpubkey",
    "banpubkey",
    "unbanpubkey",
    "listbannedpubkeys",
    "banevent",
    "unbanevent",
    "allowevent",
    "listbannedevents",
    "changerelayname",
    "changerelaydescription",
    "changerelayicon",
];

/// The longest relay name and description `changerelayname` and
/// `changerelaydescription` take, in characters, and the longest icon URL.
const MAX_NAME: usize = 100;
const MAX_DESCRIPTION: usize = 2000;
const MAX_ICON_URL: usize = 2000;

async fn call(state: Arc<AppState>, caller: PublicKey, body: Vec<u8>) -> Value {
    // Ownership is checked against the file as it is now, so a hand edit
    // can't leave a stale owner in effect, even for a second.
    let cfg = state.config_now();
    if cfg.owner() != Some(caller) {
        return err("restricted: management is limited to the relay owner");
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return err("invalid json body"),
    };
    let method = req["method"].as_str().unwrap_or("");
    // Config and file writes block; none of them takes long.
    match tokio::task::block_in_place(|| run(&state, &cfg, method, &req["params"])) {
        Ok(result) => json!({ "result": result }),
        Err(e) => err(e),
    }
}

fn run(state: &AppState, cfg: &Config, method: &str, params: &Value) -> Result<Value, String> {
    let view = &state.view;
    let done = Ok(Value::Bool(true));
    match method {
        // The others, as NIP-86 asks.
        "supportedmethods" => Ok(json!(METHODS)),
        "listallowedpubkeys" => Ok(cfg
            .member_keys()
            .iter()
            .map(|k| json!({"pubkey": k.to_hex()}))
            .collect()),
        "allowpubkey" => {
            let pk = pubkey(params)?;
            // NIP-86 has allowing lift a ban. torii makes that a step of
            // its own, so a key isn't let back in by a slip.
            if view.pubkey_banned(&pk) {
                return Err(
                    "blocked: that key is banned; lift the ban with unbanpubkey first".into(),
                );
            }
            change_members(state, pk, true)?;
            done
        }
        "unallowpubkey" => {
            let pk = pubkey(params)?;
            not_the_owner(cfg, &pk)?;
            change_members(state, pk, false)?;
            done
        }
        "banpubkey" => {
            let (pk, why) = (pubkey(params)?, reason(params)?);
            not_the_owner(cfg, &pk)?;
            // Banned first: once the member change applies, nothing they
            // send is taken.
            view.ban_pubkey(pk, &why)?;
            if cfg.member_keys().contains(&pk) {
                change_members(state, pk, false)?;
            }
            done
        }
        "unbanpubkey" => {
            view.unban_pubkey(&pubkey(params)?)?;
            done
        }
        "listbannedpubkeys" => Ok(view
            .banned_pubkeys()
            .into_iter()
            .map(|(pk, why)| with_reason(json!({"pubkey": pk.to_hex()}), why))
            .collect()),
        "banevent" => {
            let (id, why) = (event_id(params)?, reason(params)?);
            view.ban_event(id, &why)?;
            done
        }
        // torii keeps no list of allowed events: every event not banned is
        // allowed, so allowing one lifts its ban.
        "unbanevent" | "allowevent" => {
            view.unban_event(&event_id(params)?)?;
            done
        }
        "listbannedevents" => Ok(view
            .banned_events()
            .into_iter()
            .map(|(id, why)| with_reason(json!({"id": id.to_hex()}), why))
            .collect()),
        "changerelayname" => {
            let name = text(params, MAX_NAME, false)?;
            relay_info(state, "name", name)
        }
        "changerelaydescription" => {
            let description = text(params, MAX_DESCRIPTION, true)?;
            relay_info(state, "description", description)
        }
        "changerelayicon" => {
            let icon = text(params, MAX_ICON_URL, false)?;
            let web = |u: url::Url| matches!(u.scheme(), "https" | "http");
            if !icon.is_empty() && !url::Url::parse(&icon).is_ok_and(web) {
                return Err("invalid params: the icon must be an http or https URL".into());
            }
            relay_info(state, "icon", icon)
        }
        other => Err(format!("method {other} not supported")),
    }
}

fn pubkey(params: &Value) -> Result<PublicKey, String> {
    params[0]
        .as_str()
        .and_then(|s| PublicKey::parse(s.trim()).ok())
        .ok_or_else(|| "invalid params: expected a pubkey".into())
}

fn event_id(params: &Value) -> Result<EventId, String> {
    params[0]
        .as_str()
        .and_then(|s| EventId::from_hex(s.trim()).ok())
        .ok_or_else(|| "invalid params: expected a 32-byte hex event id".into())
}

/// The optional reason after the key or id.
fn reason(params: &Value) -> Result<String, String> {
    let why = match &params[1] {
        Value::Null => return Ok(String::new()),
        Value::String(s) => s.trim(),
        _ => return Err("invalid params: the reason must be a string".into()),
    };
    if why.chars().count() > MAX_REASON {
        return Err(format!(
            "invalid params: the reason can be at most {MAX_REASON} characters"
        ));
    }
    Ok(why.to_string())
}

/// The one text parameter of a `changerelay*` method, trimmed. Only a
/// description may span lines.
fn text(params: &Value, max: usize, lines: bool) -> Result<String, String> {
    let t = params[0]
        .as_str()
        .ok_or("invalid params: expected a string")?
        .trim();
    if t.chars().count() > max {
        return Err(format!("invalid params: at most {max} characters"));
    }
    if t.chars().any(|c| c.is_control() && !(lines && c == '\n')) {
        return Err("invalid params: control characters aren't allowed".into());
    }
    Ok(t.to_string())
}

fn with_reason(mut entry: Value, why: String) -> Value {
    if !why.is_empty() {
        entry["reason"] = json!(why);
    }
    entry
}

/// Removing the owner would hand the relay to someone else (the next
/// member, when no owner is set): that takes a config edit.
fn not_the_owner(cfg: &Config, pk: &PublicKey) -> Result<(), String> {
    if cfg.owner() == Some(*pk) {
        return Err(
            "refused: that key is the relay's owner; set another owner in config.toml first".into(),
        );
    }
    Ok(())
}

/// Add `pk` to the members, or remove them, in the file and in effect.
fn change_members(state: &AppState, pk: PublicKey, add: bool) -> Result<(), String> {
    let keys = config::change_members(&state.config_path, |keys| {
        if !add {
            keys.retain(|k| *k != pk);
        } else if !keys.contains(&pk) {
            keys.push(pk);
        }
    })
    .map_err(|e| format!("saving config: {e}"))?;
    // As the dashboard does: members, follows, ingest and the web of trust
    // all take the change now.
    if let Err(e) = state.apply_config() {
        tracing::warn!("nip86: applying the member change: {e}");
        state.view.set_members(keys);
    }
    Ok(())
}

/// Set one `[relay_info]` field and apply it, as a dashboard settings save
/// does. NIP-11 answers with it at once.
fn relay_info(state: &AppState, key: &str, v: String) -> Result<Value, String> {
    let saved = state.save_config(|doc| {
        config::table(doc, "relay_info")[key] = toml_edit::value(v);
    });
    match saved {
        Ok(ConfigSaved::Applied) => Ok(Value::Bool(true)),
        Ok(ConfigSaved::Kept(e)) => Err(format!(
            "saved to the config file, but it doesn't load ({e}), so the settings in effect stay"
        )),
        Err(e) => Err(format!("saving config: {e}")),
    }
}
