//! NIP-86 management API: owner-only control of the member allowlist, applied
//! live and persisted across restarts.

use serde_json::json;
use torii_blackbox::http::{is_error, nip86, nip86_raw, nip86_status, nip98_header_for};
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

    for (who, keys, status, why) in [
        ("a member", Some(&member), 200, "restricted"),
        ("a stranger", Some(&stranger), 200, "restricted"),
        ("an anonymous caller", None, 401, "missing auth"),
    ] {
        for (method, params) in [("listallowedpubkeys", json!([])), ("allowpubkey", json!([pk(&stranger)]))] {
            let (got, resp) = nip86_status(&t, keys, method, params).await;
            assert_eq!(got, status, "{who}, {method}: {resp}");
            assert!(resp["error"].as_str().is_some_and(|e| e.contains(why)), "{who} could call {method}: {resp}");
        }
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
    let body = json!({"method": "listallowedpubkeys", "params": []}).to_string();
    let auth = nip98_header_for(&owner, &t.http_url(), &"00".repeat(32));
    let (status, resp) = nip86_raw(&t, &body, Some(&auth), None).await;
    assert_eq!(status, 401, "a NIP-98 header with the wrong payload hash was accepted: {resp}");
    assert!(resp["error"].as_str().is_some_and(|e| e.contains("payload")), "{resp}");
}

/// NIP-98 for another site, replayed here with that site's Host header.
#[tokio::test]
async fn auth_header_for_another_site_is_refused_whatever_the_host_header() {
    use sha2::Digest as _;
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let body = json!({"method": "listallowedpubkeys", "params": []}).to_string();
    let hash = hex::encode(sha2::Sha256::digest(body.as_bytes()));
    let auth = nip98_header_for(&owner, "http://evil.example/", &hash);
    let (status, resp) = nip86_raw(&t, &body, Some(&auth), Some("evil.example")).await;
    assert_eq!(status, 401, "NIP-98 signed for evil.example was accepted: {resp}");
    assert!(resp["error"].as_str().is_some_and(|e| e.contains("different endpoint")), "{resp}");
    // The same request signed for torii itself goes through.
    let auth = nip98_header_for(&owner, &t.http_url(), &hash);
    let (status, resp) = nip86_raw(&t, &body, Some(&auth), None).await;
    assert_eq!(status, 200, "{resp}");
    assert!(!is_error(&resp), "{resp}");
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
    let (_, first) = nip86_raw(&t, &body, Some(&auth), None).await;
    assert!(!is_error(&first), "{first}");
    let (status, again) = nip86_raw(&t, &body, Some(&auth), None).await;
    assert_eq!(status, 401, "a replayed request was accepted: {again}");
    assert!(again["error"].as_str().is_some_and(|e| e.contains("already used")), "{again}");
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
