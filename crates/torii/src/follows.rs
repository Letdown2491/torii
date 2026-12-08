//! Fetch members' follow lists (kind:3) from the discovery relays, so read
//! scoping knows each member's follows. Ingest will take this over.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;

use crate::AppState;

/// SSRF guard for outbound relay dials, mirroring Go torii: literal private,
/// loopback and link-local IPs and "localhost" are refused, except literal
/// loopback IPs under TORII_TEST_ALLOW_LOOPBACK_RELAYS=1 (black-box suite only).
/// TODO(port): Go also resolves hostnames and checks the addresses.
pub fn dial_allowed(url: &str) -> bool {
    let host = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = host.split('/').next().unwrap_or("");
    let host = host
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(host)
        .trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") || host.is_empty() {
        return false;
    }
    let Ok(ip) = host.parse::<IpAddr>() else {
        return true;
    };
    if ip.is_loopback() {
        return std::env::var("TORII_TEST_ALLOW_LOOPBACK_RELAYS").as_deref() == Ok("1");
    }
    let private = match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    };
    !private
}

pub async fn fetch_member_follows(state: Arc<AppState>, relays: Vec<String>) {
    let authors: Vec<String> = state
        .view
        .access()
        .list()
        .iter()
        .map(|k| k.to_hex())
        .collect();
    if authors.is_empty() {
        return;
    }
    for url in relays.into_iter().filter(|u| dial_allowed(u)) {
        let filter = json!({"authors": authors, "kinds": [3]});
        let fetch = async {
            let (mut ws, _) = tokio_tungstenite::connect_async(url.as_str()).await.ok()?;
            ws.send(Message::text(json!(["REQ", "follows", filter]).to_string()))
                .await
                .ok()?;
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Text(t) = msg else { continue };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(t.as_str()) else {
                    continue;
                };
                match v[0].as_str() {
                    Some("EVENT") => {
                        if let Ok(ev) = Event::from_value(v[2].clone())
                            && ev.verify().is_ok()
                        {
                            tokio::task::block_in_place(|| state.view.ingest(&ev));
                        }
                    }
                    Some("EOSE") | Some("CLOSED") => break,
                    _ => {}
                }
            }
            Some(())
        };
        let _ = tokio::time::timeout(Duration::from_secs(10), fetch).await;
    }
}

trait FromValue: Sized {
    fn from_value(v: serde_json::Value) -> Result<Self, serde_json::Error>;
}

impl FromValue for Event {
    fn from_value(v: serde_json::Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(v)
    }
}
