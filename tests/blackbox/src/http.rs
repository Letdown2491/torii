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
    let body = json!({"method": method, "params": params}).to_string();
    let auth = keys.map(|k| nip98_header(t, k, &body));
    nip86_raw(t, &body, auth.as_deref()).await
}

/// A NIP-98 Authorization header for POSTing `body` to torii's root.
pub fn nip98_header(t: &Torii, keys: &Keys, body: &str) -> String {
    let hash = hex::encode(Sha256::digest(body.as_bytes()));
    let url = t.http_url();
    let ev = event(keys, 27235, "", &[&["u", &url], &["method", "POST"], &["payload", &hash]]);
    let token = base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&ev).unwrap());
    format!("Nostr {token}")
}

/// POST `body` to the NIP-86 endpoint with this Authorization header.
pub async fn nip86_raw(t: &Torii, body: &str, auth: Option<&str>) -> Value {
    let mut req = reqwest::Client::new()
        .post(t.http_url())
        .header("Content-Type", "application/nostr+json+rpc")
        .body(body.to_string());
    if let Some(a) = auth {
        req = req.header("Authorization", a);
    }
    let resp = req.send().await.expect("nip86 request");
    let text = resp.text().await.expect("nip86 body");
    serde_json::from_str(&text).unwrap_or_else(|_| json!({"error": text}))
}

/// Whether a NIP-86 response is a refusal.
pub fn is_error(resp: &Value) -> bool {
    resp.get("error").and_then(|e| e.as_str()).is_some_and(|e| !e.is_empty())
}
