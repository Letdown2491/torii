//! NIP-86 management API: owner-only control of the member allowlist, applied
//! live and persisted across restarts.

use serde_json::json;
use torii_blackbox::http::{is_error, nip86};
use torii_blackbox::*;

async fn can_read(t: &Torii, keys: &Keys) -> bool {
    let mut c = t.connect().await;
    let (ok, _) = c.auth(keys).await.unwrap();
    ok && matches!(c.req(vec![json!({"kinds": [1], "limit": 1})]).await.unwrap(), Query::Events(_))
}

fn listed(resp: &serde_json::Value) -> Vec<String> {
    resp["result"].as_array().unwrap_or(&vec![]).iter().filter_map(|e| e["pubkey"].as_str().map(str::to_string)).collect()
}

#[tokio::test]
async fn only_the_owner_may_manage() {
    let (owner, member, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;

    let resp = nip86(&t, Some(&owner), "listallowedpubkeys", json!([])).await;
    assert!(!is_error(&resp), "owner refused: {resp}");
    let keys = listed(&resp);
    assert!(keys.contains(&pk(&owner)) && keys.contains(&pk(&member)), "member list incomplete: {keys:?}");

    for (who, keys) in [("a member", Some(&member)), ("a stranger", Some(&stranger)), ("an anonymous caller", None)] {
        let resp = nip86(&t, keys, "listallowedpubkeys", json!([])).await;
        assert!(is_error(&resp), "{who} could list members: {resp}");
        let resp = nip86(&t, keys, "allowpubkey", json!([pk(&stranger)])).await;
        assert!(is_error(&resp), "{who} could add a member: {resp}");
    }
    assert!(!can_read(&t, &stranger).await, "a refused allowpubkey still let the stranger in");
}

#[tokio::test]
async fn allow_and_ban_apply_live_and_persist() {
    let (owner, newcomer) = (Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    assert!(!can_read(&t, &newcomer).await);

    let resp = nip86(&t, Some(&owner), "allowpubkey", json!([pk(&newcomer)])).await;
    assert!(!is_error(&resp), "allowpubkey failed: {resp}");
    assert!(can_read(&t, &newcomer).await, "an allowed key can't read without a restart");

    t.restart().await;
    assert!(can_read(&t, &newcomer).await, "an allowed key lost access after a restart");

    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&newcomer)])).await;
    assert!(!is_error(&resp), "banpubkey failed: {resp}");
    assert!(!can_read(&t, &newcomer).await, "a banned key can still read");
    let keys = listed(&nip86(&t, Some(&owner), "listallowedpubkeys", json!([])).await);
    assert!(!keys.contains(&pk(&newcomer)), "a banned key is still listed");

    t.restart().await;
    assert!(!can_read(&t, &newcomer).await, "a ban didn't survive a restart");
}

#[tokio::test]
async fn auth_header_must_match_the_request() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    // A header signed for a different body (payload hash mismatch) is refused.
    use base64::Engine as _;
    let body = json!({"method": "listallowedpubkeys", "params": []}).to_string();
    let ev = event(&owner, 27235, "", &[&["u", &t.http_url()], &["method", "POST"], &["payload", &"00".repeat(32)]]);
    let token = base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&ev).unwrap());
    let resp: serde_json::Value = reqwest::Client::new()
        .post(t.http_url())
        .header("Content-Type", "application/nostr+json+rpc")
        .header("Authorization", format!("Nostr {token}"))
        .body(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap_or(json!({"error": "unparseable"}));
    assert!(is_error(&resp), "a NIP-98 header with the wrong payload hash was accepted: {resp}");
}

/// NIP-98 for another site, replayed here with that site's Host header.
#[tokio::test]
async fn auth_header_for_another_site_is_refused_whatever_the_host_header() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    use base64::Engine as _;
    use sha2::Digest as _;
    let body = json!({"method": "listallowedpubkeys", "params": []}).to_string();
    let hash = hex::encode(sha2::Sha256::digest(body.as_bytes()));
    let ev = event(&owner, 27235, "", &[&["u", "http://evil.example/"], &["method", "POST"], &["payload", &hash]]);
    let token = base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&ev).unwrap());
    let resp: serde_json::Value = reqwest::Client::new()
        .post(t.http_url())
        .header("Host", "evil.example")
        .header("Content-Type", "application/nostr+json+rpc")
        .header("Authorization", format!("Nostr {token}"))
        .body(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap_or(json!({"error": "unparseable"}));
    assert!(is_error(&resp), "NIP-98 signed for evil.example was accepted: {resp}");
}

/// A member added while torii runs reads their follows' notes at once, even
/// when torii already held their follow list (it keeps the lists of everyone
/// members follow).
#[tokio::test]
async fn a_member_added_live_gets_their_feed_at_once() {
    let (owner, newcomer, friend) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let note = event(&friend, 1, "from a friend", &[]);
    {
        // The owner passes on the newcomer's signed follow list and the
        // friend's note, as ingest would have stored them.
        let mut c = t.authed(&owner).await;
        c.publish_ok(&follow_list(&newcomer, &[&friend])).await;
        c.publish_ok(&note).await;
    }
    let resp = nip86(&t, Some(&owner), "allowpubkey", json!([pk(&newcomer)])).await;
    assert!(!is_error(&resp), "allowpubkey failed: {resp}");
    let mut c = t.authed(&newcomer).await;
    let got = c.query(json!({"authors": [pk(&friend)]})).await;
    assert!(has_id(&got, &note.id.to_hex()), "the new member's feed was empty: {got:?}");
}

/// A captured management request can't be sent again.
#[tokio::test]
async fn a_signed_request_works_once() {
    let (owner, other) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let body = json!({"method": "allowpubkey", "params": [pk(&other)]}).to_string();
    let auth = torii_blackbox::http::nip98_header(&t, &owner, &body);
    let first = torii_blackbox::http::nip86_raw(&t, &body, Some(&auth)).await;
    assert!(!is_error(&first), "{first}");
    let again = torii_blackbox::http::nip86_raw(&t, &body, Some(&auth)).await;
    assert!(is_error(&again), "a replayed request was accepted: {again}");
}

/// Banning the owner (here the implicit one, the first member) would hand
/// the relay to the next member, so it's refused.
#[tokio::test]
async fn the_owner_cant_be_banned() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member])).await;
    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&owner)])).await;
    assert!(is_error(&resp), "the owner banned themselves: {resp}");
    let resp = nip86(&t, Some(&owner), "listallowedpubkeys", json!([])).await;
    assert!(listed(&resp).contains(&pk(&owner)), "the owner is no longer a member: {resp}");
}
