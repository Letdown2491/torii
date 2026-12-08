//! HTTP surfaces: NIP-11, `/healthz` and the NIP-86 management API.

use base64::Engine as _;
use nostr::prelude::Keys;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::torii::Torii;
use crate::util::event;

/// Fetch the NIP-11 relay information document.
pub async fn nip11(t: &Torii) -> Value {
    reqwest::Client::new()
        .get(t.http_url())
        .header("Accept", "application/nostr+json")
        .send()
        .await
        .expect("nip11 request")
        .json()
        .await
        .expect("nip11 json")
}

/// GET /healthz and return the status code.
pub async fn healthz(t: &Torii) -> u16 {
    reqwest::get(format!("{}/healthz", t.http_url())).await.expect("healthz").status().as_u16()
}

/// Call a NIP-86 method, signing the NIP-98 Authorization header with `keys`
/// (or sending none). Returns the JSON-RPC response body: `{"result": ..}` on
/// success or `{"error": ".."}` on refusal.
pub async fn nip86(t: &Torii, keys: Option<&Keys>, method: &str, params: Value) -> Value {
    nip86_status(t, keys, method, params).await.1
}

/// [`nip86`], with the HTTP status: 401 for a refused Authorization header,
/// 200 for anything past it (errors then come in the body).
pub async fn nip86_status(t: &Torii, keys: Option<&Keys>, method: &str, params: Value) -> (u16, Value) {
    let body = json!({"method": method, "params": params}).to_string();
    let auth = keys.map(|k| nip98_header(t, k, &body));
    nip86_raw(t, &body, auth.as_deref(), None).await
}

/// A NIP-98 Authorization header for POSTing `body` to torii's root.
pub fn nip98_header(t: &Torii, keys: &Keys, body: &str) -> String {
    nip98_header_for(keys, &t.http_url(), &hex::encode(Sha256::digest(body.as_bytes())))
}

/// POST `body` to the NIP-86 endpoint with this Authorization header (and
/// Host header, if given). Returns the status and the JSON body; a body that
/// isn't JSON panics, so a crash can't pass for a refusal.
pub async fn nip86_raw(t: &Torii, body: &str, auth: Option<&str>, host: Option<&str>) -> (u16, Value) {
    let mut req = reqwest::Client::new()
        .post(t.http_url())
        .header("Content-Type", "application/nostr+json+rpc")
        .body(body.to_string());
    if let Some(a) = auth {
        req = req.header("Authorization", a);
    }
    if let Some(h) = host {
        req = req.header("Host", h);
    }
    let resp = req.send().await.expect("nip86 request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("nip86 body");
    let v = serde_json::from_str(&text).unwrap_or_else(|_| panic!("NIP-86 answered {status} with a body that isn't JSON: {text}"));
    (status, v)
}

/// A NIP-98 Authorization header with these `u` and `payload` tags.
pub fn nip98_header_for(keys: &Keys, u: &str, payload: &str) -> String {
    let ev = event(keys, 27235, "", &[&["u", u], &["method", "POST"], &["payload", payload]]);
    let token = base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&ev).unwrap());
    format!("Nostr {token}")
}

/// Whether a NIP-86 response is a refusal.
pub fn is_error(resp: &Value) -> bool {
    resp.get("error").and_then(|e| e.as_str()).is_some_and(|e| !e.is_empty())
}
