//! NIP-86 management API: owner-only control of the member allowlist, the
//! ban lists and the relay's NIP-11 details, applied live and persisted
//! across restarts.

use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::http::{is_error, nip11, nip86, nip86_raw, nip86_status, nip98_header_for};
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

fn banned(resp: &serde_json::Value, field: &str) -> Vec<(String, Option<String>)> {
    resp["result"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .filter_map(|e| Some((e[field].as_str()?.to_string(), e["reason"].as_str().map(str::to_string))))
        .collect()
}

#[tokio::test]
async fn supportedmethods_lists_every_method() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let resp = nip86(&t, Some(&owner), "supportedmethods", json!([])).await;
    let got: Vec<&str> = resp["result"].as_array().unwrap().iter().filter_map(|m| m.as_str()).collect();
    for m in [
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
    ] {
        assert!(got.contains(&m), "{m} isn't listed: {resp}");
        // Each listed method answers rather than being unknown.
        let r = nip86(&t, Some(&owner), m, json!([])).await;
        assert!(!r["error"].as_str().is_some_and(|e| e.contains("not supported")), "{m}: {r}");
    }
    let r = nip86(&t, Some(&owner), "createrole", json!([])).await;
    assert!(r["error"].as_str().is_some_and(|e| e.contains("not supported")), "{r}");
}

/// `unallowpubkey` removes a member without banning them, so allowing them
/// again works.
#[tokio::test]
async fn unallow_removes_a_member_without_a_ban() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;
    assert!(can_read(&t, &member).await);
    let resp = nip86(&t, Some(&owner), "unallowpubkey", json!([pk(&member)])).await;
    assert!(!is_error(&resp), "{resp}");
    assert!(!can_read(&t, &member).await, "an unallowed key can still read");
    assert!(!listed(&nip86(&t, Some(&owner), "listallowedpubkeys", json!([])).await).contains(&pk(&member)));
    assert!(
        banned(&nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await, "pubkey").is_empty(),
        "unallow banned the key"
    );
    let resp = nip86(&t, Some(&owner), "allowpubkey", json!([pk(&member)])).await;
    assert!(!is_error(&resp), "{resp}");
    assert!(can_read(&t, &member).await);
    let resp = nip86(&t, Some(&owner), "unallowpubkey", json!([pk(&owner)])).await;
    assert!(is_error(&resp), "the owner unallowed themselves: {resp}");
}

/// A ban removes the member, keeps its reason, survives a restart, and
/// can't be undone by allowing the key again, here or in the dashboard,
/// until the ban is lifted.
#[tokio::test]
async fn a_ban_persists_and_the_key_cant_be_allowed_again() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;
    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&member), "spam"])).await;
    assert!(!is_error(&resp), "{resp}");
    assert_eq!(resp["result"], true);
    assert!(!can_read(&t, &member).await, "a banned member can still read");
    let list = banned(&nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await, "pubkey");
    assert_eq!(list, vec![(pk(&member), Some("spam".to_string()))]);

    t.restart().await;
    let list = banned(&nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await, "pubkey");
    assert_eq!(list, vec![(pk(&member), Some("spam".to_string()))], "the ban didn't survive a restart");
    let resp = nip86(&t, Some(&owner), "allowpubkey", json!([pk(&member)])).await;
    assert!(resp["error"].as_str().is_some_and(|e| e.contains("banned")), "a banned key was allowed again: {resp}");
    assert!(!can_read(&t, &member).await);

    // The dashboard's member list refuses the key too.
    let o = Dash::signed_in(&t, &owner).await;
    let mut cfg = o.get("/api/config").await.json();
    cfg["members"].as_array_mut().unwrap().push(json!({"pubkey": pk(&member), "ingest": true}));
    let r = o.post("/api/config", &cfg).await;
    assert_eq!(r.status, 400, "the dashboard added a banned key: {}", r.text);
    assert!(r.text.contains("banned"), "{}", r.text);
    assert!(!can_read(&t, &member).await);

    // Lifting the ban doesn't make them a member; allowing them then does.
    let resp = nip86(&t, Some(&owner), "unbanpubkey", json!([pk(&member)])).await;
    assert!(!is_error(&resp), "{resp}");
    assert!(banned(&nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await, "pubkey").is_empty());
    assert!(!can_read(&t, &member).await, "unbanning made the key a member");
    // A reason makes this call's signed body differ from the refused one's,
    // which a replay check would otherwise turn away within the second.
    let resp = nip86(&t, Some(&owner), "allowpubkey", json!([pk(&member), "welcome back"])).await;
    assert!(!is_error(&resp), "{resp}");
    assert!(can_read(&t, &member).await);

    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&owner)])).await;
    assert!(is_error(&resp), "the owner banned themselves: {resp}");
}

/// A banned event is deleted and refused when sent again, across a restart,
/// until its ban is lifted.
#[tokio::test]
async fn a_banned_event_is_deleted_and_refused() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;
    let note = event(&member, 1, "something the owner won't keep", &[]);
    let id = note.id.to_hex();
    t.authed(&member).await.publish_ok(&note).await;

    let resp = nip86(&t, Some(&owner), "banevent", json!([id, "off topic"])).await;
    assert!(!is_error(&resp), "{resp}");
    let mut c = t.authed(&member).await;
    assert!(c.query(json!({"ids": [id]})).await.is_empty(), "a banned event is still served");
    let (ok, why) = c.publish(&note).await.unwrap();
    assert!(!ok && why.contains("banned"), "a banned event was taken again: {why}");
    let list = banned(&nip86(&t, Some(&owner), "listbannedevents", json!([])).await, "id");
    assert_eq!(list, vec![(id.clone(), Some("off topic".to_string()))]);

    t.restart().await;
    let mut c = t.authed(&member).await;
    let (ok, why) = c.publish(&note).await.unwrap();
    assert!(!ok && why.contains("banned"), "a ban didn't survive a restart: {why}");

    // NIP-86's allowevent lifts the ban, as unbanevent does.
    for method in ["unbanevent", "allowevent"] {
        let resp = nip86(&t, Some(&owner), "banevent", json!([id, method])).await;
        assert!(!is_error(&resp), "{resp}");
        let resp = nip86(&t, Some(&owner), method, json!([id])).await;
        assert!(!is_error(&resp), "{method}: {resp}");
        assert!(banned(&nip86(&t, Some(&owner), "listbannedevents", json!([])).await, "id").is_empty(), "{method}");
    }
    let (ok, why) = c.publish(&note).await.unwrap();
    assert!(ok, "an unbanned event was refused: {why}");
}

/// In public mode a banned key can't write, and what it wrote before isn't
/// served to the public.
#[tokio::test]
async fn a_banned_key_cant_write_in_public_mode() {
    let (owner, follow) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner).public(&[&owner]).short_timeouts()).await;
    t.authed(&owner).await.publish_ok(&follow_list(&owner, &[&follow])).await;
    let mut anon = t.connect().await;
    let before = event(&follow, 1, "hi owner", &[&["p", &pk(&owner)]]);
    let (ok, why) = anon.publish(&before).await.unwrap();
    assert!(ok, "a follow's mention was refused: {why}");
    assert!(has_id(&anon.query(json!({"ids": [before.id.to_hex()]})).await, &before.id.to_hex()));

    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&follow)])).await;
    assert!(!is_error(&resp), "{resp}");
    let after = event(&follow, 1, "hi again", &[&["p", &pk(&owner)]]);
    let (ok, why) = anon.publish(&after).await.unwrap();
    assert!(!ok && why.contains("banned"), "a banned key wrote in public mode: {why}");
    assert!(anon.query(json!({"ids": [before.id.to_hex()]})).await.is_empty(), "a banned key's event is still public");
    // It's kept: the owner, who follows them, still reads it.
    let mut o = t.authed(&owner).await;
    assert!(has_id(&o.query(json!({"ids": [before.id.to_hex()]})).await, &before.id.to_hex()), "a ban erased stored events");
}

/// The relay's name, description and icon change live in NIP-11 and
/// persist in config.toml.
#[tokio::test]
async fn relay_info_changes_apply_live_and_persist() {
    let owner = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    for (method, value) in [
        ("changerelayname", "Tea house"),
        ("changerelaydescription", "Where we talk.\nMembers only."),
        ("changerelayicon", "https://example.com/icon.png"),
    ] {
        let resp = nip86(&t, Some(&owner), method, json!([value])).await;
        assert!(!is_error(&resp), "{method}: {resp}");
        assert_eq!(resp["result"], true);
    }
    let check = |info: &serde_json::Value| {
        assert_eq!(info["name"], "Tea house", "{info}");
        assert_eq!(info["description"], "Where we talk.\nMembers only.", "{info}");
        assert_eq!(info["icon"], "https://example.com/icon.png", "{info}");
    };
    check(&nip11(&t).await);
    let text = std::fs::read_to_string(t.config_path()).unwrap();
    assert!(text.contains("[relay_info]") && text.contains("Tea house"), "{text}");
    t.restart().await;
    check(&nip11(&t).await);

    for (method, value, why) in [
        ("changerelayicon", json!(["javascript:alert(1)"]), "http"),
        ("changerelayname", json!(["a\u{7}bell"]), "control"),
        ("changerelayname", json!(["x".repeat(101)]), "at most"),
        ("changerelaydescription", json!([42]), "string"),
    ] {
        let resp = nip86(&t, Some(&owner), method, value).await;
        assert!(resp["error"].as_str().is_some_and(|e| e.contains(why)), "{method}: {resp}");
    }
    check(&nip11(&t).await);
    // An empty icon clears it.
    let resp = nip86(&t, Some(&owner), "changerelayicon", json!([""])).await;
    assert!(!is_error(&resp), "{resp}");
    assert!(nip11(&t).await.get("icon").is_none());
}

#[tokio::test]
async fn ban_params_are_checked() {
    let (owner, other) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    for (method, params, why) in [
        ("banevent", json!(["abc"]), "event id"),
        ("banevent", json!([]), "event id"),
        ("banpubkey", json!(["nope"]), "pubkey"),
        ("banpubkey", json!([pk(&other), "x".repeat(501)]), "at most"),
        ("banpubkey", json!([pk(&other), 5]), "string"),
    ] {
        let resp = nip86(&t, Some(&owner), method, params).await;
        assert!(resp["error"].as_str().is_some_and(|e| e.contains(why)), "{method}: {resp}");
    }
    assert!(banned(&nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await, "pubkey").is_empty());
}
