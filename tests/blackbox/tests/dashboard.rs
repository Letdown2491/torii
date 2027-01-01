//! The dashboard: its page, NIP-98 sign-in, and role gating on the `/api/`
//! routes. Members see only their own numbers; only the owner sees the
//! relay's and changes its settings, which apply live and survive a restart.

use serde_json::{json, Value};
use std::time::Duration;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::http::nip86;
use torii_blackbox::*;

async fn can_read(t: &Torii, keys: &Keys) -> bool {
    let mut c = t.connect().await;
    let (ok, _) = c.auth(keys).await.unwrap();
    ok && matches!(c.req(vec![json!({"kinds": [1], "limit": 1})]).await.unwrap(), Query::Events(_))
}

#[tokio::test]
async fn the_page_is_served_with_a_fresh_nonce() {
    let t = Torii::start(ToriiConfig::default()).await;
    let d = Dash::new(&t);
    let nonce = |r: &dashboard::Resp| {
        let csp = r.header("content-security-policy");
        let n = csp.split("'nonce-").nth(1).and_then(|s| s.split('\'').next()).unwrap_or("").to_string();
        assert!(!n.is_empty(), "no script nonce in the CSP: {csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "CSP lets the page be framed: {csp}");
        n
    };
    let a = d.get("/").await;
    assert_eq!(a.status, 200);
    assert!(a.header("content-type").starts_with("text/html"), "{}", a.header("content-type"));
    assert_eq!(a.header("cache-control"), "no-store");
    let n = nonce(&a);
    assert!(a.text.contains(&format!("nonce=\"{n}\"")), "the page's script doesn't carry the CSP nonce");
    let scripts = a.text.matches("<script").count();
    assert_eq!(a.text.matches(&format!("<script nonce=\"{n}\"")).count(), scripts, "a script tag without the nonce");
    assert!(!a.text.contains("{{"), "a template placeholder was left in the page");
    // The kind names and groups the page's script reads, from torii's lists.
    let kinds = a.text.split(r#"id="kinds">"#).nth(1).and_then(|r| r.split("</script>").next()).expect("no kinds block");
    let kinds: serde_json::Value = serde_json::from_str(kinds).expect("the kinds block isn't JSON");
    assert_eq!(kinds["names"]["1"], "notes", "{kinds}");
    assert_eq!(kinds["names"]["34235"], "videos", "{kinds}");
    assert!(kinds["groups"].as_array().is_some_and(|g| g.iter().any(|g| g["label"] == "calendar")), "{kinds}");
    // Every script and stylesheet the page loads is served, as what it is.
    let assets: Vec<&str> = a.text.split("\"/assets/").skip(1).filter_map(|r| r.split('"').next()).collect();
    let mut names = assets.clone();
    names.sort();
    names.dedup();
    assert_eq!(names, ["app.css", "app.js", "circle.js", "haven.js", "icon.svg", "signer.js"], "the page's assets changed");
    for name in assets {
        let r = d.get(&format!("/assets/{name}")).await;
        assert_eq!(r.status, 200, "/assets/{name}");
        let want = match name.rsplit('.').next() {
            Some("css") => "text/css",
            Some("svg") => "image/svg+xml",
            _ => "text/javascript",
        };
        assert!(r.header("content-type").starts_with(want), "/assets/{name}: {}", r.header("content-type"));
        assert_eq!(r.header("x-content-type-options"), "nosniff", "/assets/{name}");
    }
    let b = d.get("/").await;
    assert_ne!(nonce(&b), n, "the nonce was reused");
}

#[tokio::test]
async fn healthz_says_ok_and_nothing_else() {
    let t = Torii::start(ToriiConfig::members(&[&Keys::generate()])).await;
    let r = Dash::new(&t).get("/healthz").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), json!({"status": "ok"}));
}

#[tokio::test]
async fn sign_in_maps_keys_to_roles() {
    let (owner, member, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;

    for (keys, role) in [(&owner, "owner"), (&member, "member")] {
        let mut d = Dash::new(&t);
        let body = d.login_event(keys).await;
        let r = d.post_login(body).await;
        assert_eq!(r.status, 200, "{role} refused: {}", r.text);
        assert_eq!(r.json()["role"], role);
        assert_eq!(r.json()["pubkey"], pk(keys));
        let cookie = r.header("set-cookie");
        assert!(cookie.starts_with("torii_session="), "no session cookie: {cookie}");
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), "weak cookie: {cookie}");
        assert!(!cookie.contains("Secure"), "a Secure cookie would be dropped over plain http: {cookie}");
        let s = d.get("/api/session").await.json();
        assert_eq!((s["role"].as_str(), s["pubkey"].as_str()), (Some(role), Some(pk(keys).as_str())));
    }

    let mut d = Dash::new(&t);
    let body = d.login_event(&stranger).await;
    let r = d.post_login(body).await;
    assert_eq!(r.status, 403, "a stranger signed in: {}", r.text);
    assert!(d.cookie.is_none());

    let s = Dash::new(&t).get("/api/session").await.json();
    assert_eq!(s["role"], "none");
    assert_eq!(s["gated"], true);
    assert!(s.get("pubkey").is_none(), "an anonymous session has a pubkey: {s}");
}

/// Ports aren't compared for torii's private addresses, loopback here: an SSH
/// tunnel or a Docker port mapping puts the dashboard on a port torii doesn't
/// listen on.
#[tokio::test]
async fn sign_in_refuses_bad_events() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let mut d = Dash::new(&t);
    let login = format!("{}/api/login", t.http_url());
    let wrong_path = format!("{}/api/logout", t.http_url());

    let mut tampered: Value = serde_json::from_str(&d.login_event(&owner).await).unwrap();
    let theirs = Dash::new(&t).challenge().await;
    tampered["content"] = json!("tampered");
    let cases = [
        ("a stale event", d.login_event_with(&owner, 27235, &login, "POST", now() - 300).await),
        ("an event from the future", d.login_event_with(&owner, 27235, &login, "POST", now() + 300).await),
        ("another host", d.login_event_with(&owner, 27235, "http://evil.test/api/login", "POST", now()).await),
        ("another endpoint", d.login_event_with(&owner, 27235, &wrong_path, "POST", now()).await),
        ("the wrong method", d.login_event_with(&owner, 27235, &login, "GET", now()).await),
        ("the wrong kind", d.login_event_with(&owner, 1, &login, "POST", now()).await),
        ("a tampered event", tampered.to_string()),
        ("garbage", "not json".to_string()),
        // Every sign-in carries a challenge torii issued to this browser.
        ("no challenge", Dash::login_event_raw(&owner, 27235, &login, "POST", now(), None)),
        ("a made-up challenge", Dash::login_event_raw(&owner, 27235, &login, "POST", now(), Some(&"ab".repeat(32)))),
        ("another browser's challenge", Dash::login_event_raw(&owner, 27235, &login, "POST", now(), Some(&theirs))),
    ];
    let refusals = cases.len();
    for (what, body) in cases {
        let r = d.post_login(body).await;
        assert_eq!(r.status, 401, "{what} signed in ({}): {}", r.status, r.text);
    }
    // Each refusal is logged with the client's address, for fail2ban.
    let refused = "dashboard: sign-in refused from 127.0.0.1";
    let log = t.wait_log(refused, refusals).await;
    assert_eq!(log.matches(refused).count(), refusals, "{log}");

    let challenge = d.challenge().await;
    let good = Dash::login_event_raw(&owner, 27235, &login, "POST", now(), Some(&challenge));
    assert_eq!(d.post_login(good.clone()).await.status, 200, "a good event was refused");
    assert_eq!(d.post_login(good).await.status, 401, "a sign-in event was accepted twice");
    // A new event can't reuse the challenge either.
    let again = Dash::login_event_raw(&owner, 27235, &login, "POST", now() - 1, Some(&challenge));
    let r = d.post_login(again).await;
    assert_eq!(r.status, 401, "a challenge was used twice");
    assert!(r.text.contains("challenge"), "{}", r.text);

    let r = d.get("/api/login").await;
    assert_eq!(r.status, 405, "GET /api/login: {}", r.status);
}

#[tokio::test]
async fn sign_in_is_rate_limited() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let mut d = Dash::new(&t);
    for _ in 0..20 {
        assert_eq!(d.post_login("{}".into()).await.status, 401);
    }
    let r = d.post_login("{}".into()).await;
    assert_eq!(r.status, 429, "the 21st failed sign-in in a minute got {}", r.status);
    // A stranger's well-signed event is refused too until the window passes.
    let stranger = d.login_event(&Keys::generate()).await;
    assert_eq!(d.post_login(stranger).await.status, 429);
    // But a member still gets in: many clients can share one address (every
    // onion visitor comes from the Tor sidecar's), and one of them mustn't
    // lock the rest out.
    let good = d.login_event(&owner).await;
    let r = d.post_login(good).await;
    assert_eq!(r.status, 200, "a member was locked out by others' failures: {}", r.text);
}

#[tokio::test]
async fn the_api_is_gated_by_role() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;
    let anon = Dash::new(&t);
    let mut forged = Dash::new(&t);
    forged.cookie = Some(format!("torii_session={}", "ab".repeat(32)));
    let m = Dash::signed_in(&t, &member).await;
    let o = Dash::signed_in(&t, &owner).await;

    for path in ["/api/stats", "/api/config", "/api/network"] {
        assert_eq!(anon.get(path).await.status, 401, "{path} without a session");
        assert_eq!(forged.get(path).await.status, 401, "{path} with a forged session");
        assert_eq!(o.get(path).await.status, 200, "{path} as the owner");
    }
    assert_eq!(m.get("/api/stats").await.status, 200, "stats as a member");
    for path in ["/api/config", "/api/network"] {
        assert_eq!(m.get(path).await.status, 403, "{path} as a member");
    }
    let r = m.post("/api/control?action=prune", &json!({})).await;
    assert_eq!(r.status, 403, "a member ran a control action");
    let r = m.post("/api/config", &json!({"members": []})).await;
    assert_eq!(r.status, 403, "a member saved settings");
    let r = m.post("/api/quick", &json!({"key": "pause", "on": true})).await;
    assert_eq!(r.status, 403, "a member flipped a quick toggle");

    // A member removed from the config loses their session's access at once.
    let resp = nip86(&t, Some(&owner), "banpubkey", json!([pk(&member)])).await;
    assert!(resp.get("error").is_none_or(|e| e.as_str() == Some("")), "{resp}");
    assert_eq!(m.get("/api/stats").await.status, 401, "a removed member kept dashboard access");

    // Signing out ends the session.
    let r = o.post("/api/logout", &json!({})).await;
    assert_eq!(r.status, 204);
    assert_eq!(o.get("/api/stats").await.status, 401, "a signed-out session still works");
}

#[tokio::test]
async fn members_see_only_their_own_numbers() {
    let (owner, member) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner)).await;
    let mut c = t.authed(&member).await;
    c.publish_ok(&event(&member, 1, "one", &[])).await;
    c.publish_ok(&event(&member, 1, "two", &[])).await;
    let mut c = t.authed(&owner).await;
    c.publish_ok(&event(&owner, 1, "owner's", &[])).await;

    let s = Dash::signed_in(&t, &member).await.get("/api/stats").await.json();
    assert_eq!(s["scoped"], true, "a member got the relay's stats: {s}");
    assert_eq!(s["notes"], 2, "a member's own event count: {s}");
    assert_eq!(s["members"], 2);
    for k in ["stored", "dbBytes", "ingested", "authors"] {
        assert_eq!(s[k], 0, "a member saw the relay's {k}: {s}");
    }
    for k in ["kinds", "relayRows", "series"] {
        assert!(s[k].as_array().is_none_or(Vec::is_empty), "a member saw the relay's {k}: {s}");
    }

    let s = Dash::signed_in(&t, &owner).await.get("/api/stats").await.json();
    assert!(s.get("scoped").is_none(), "the owner got scoped stats: {s}");
    assert_eq!(s["owner"], pk(&owner));
    assert_eq!(s["stored"], 3, "stored: {s}");
    let notes = s["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == 1).map(|k| k["count"].clone());
    assert_eq!(notes, Some(json!(3)), "kind counts: {s}");
    assert!(s["dbBytes"].as_u64() > Some(0), "dbBytes: {s}");
    assert!(s["relayRows"].is_array() && s["series"].is_array(), "{s}");
}

#[tokio::test]
async fn control_actions_are_post_only_and_known() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let o = Dash::signed_in(&t, &owner).await;
    for action in ["prune", "resolve", "backfill", "reconcile"] {
        let r = o.post(&format!("/api/control?action={action}"), &json!({})).await;
        assert_eq!(r.status, 200, "{action}: {}", r.text);
        assert_eq!(r.json(), json!({"status": "started"}));
    }
    assert_eq!(o.post("/api/control?action=nope", &json!({})).await.status, 400);
    assert_eq!(o.get("/api/control?action=prune").await.status, 405);
}

#[tokio::test]
async fn the_network_panel_is_read_only_without_an_env_file() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let o = Dash::signed_in(&t, &owner).await;
    let n = o.get("/api/network").await.json();
    assert_eq!(n["canApply"], false, "{n}");
    assert!(n["bind"].is_string() && n["mode"].is_string(), "{n}");
    assert_eq!(o.post("/api/network", &json!({"bind": "not an ip"})).await.status, 400);
    assert_eq!(o.post("/api/network", &json!({"bind": "0.0.0.0"})).await.status, 400);

    // Outside Docker it shows the relay's own listen_addr.
    assert_eq!((n["bind"].as_str(), n["mode"].as_str()), (Some("127.0.0.1"), Some("localhost")), "{n}");
    let port = t.http_url().rsplit_once(':').unwrap().1.to_string();
    t.edit_config(|c| c.replace(&format!("listen_addr = \"127.0.0.1:{port}\""), &format!("listen_addr = \"0.0.0.0:{port}\"")));
    let moved = format!("now listening on 0.0.0.0:{port}");
    assert!(t.wait_log(&moved, 1).await.contains(&moved), "the relay didn't move");
    let n = o.get("/api/network").await.json();
    assert_eq!((n["bind"].as_str(), n["mode"].as_str()), (Some("0.0.0.0"), Some("lan")), "{n}");
}

#[tokio::test]
async fn settings_save_apply_live_and_persist() {
    let (owner, newcomer) = (Keys::generate(), Keys::generate());
    let mut t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let o = Dash::signed_in(&t, &owner).await;
    let mut cfg = o.get("/api/config").await.json();
    assert_eq!(cfg["owner"], pk(&owner));
    assert_eq!(cfg["members"].as_array().map(Vec::len), Some(1), "{cfg}");
    assert_eq!(cfg["retention"]["notes"], 30, "{cfg}");
    assert!(!can_read(&t, &newcomer).await, "the newcomer could read before being added");

    // A bad key is refused and nothing changes.
    let mut bad = cfg.clone();
    bad["members"].as_array_mut().unwrap().push(json!({"pubkey": "npub1nope", "ingest": true}));
    let r = o.post("/api/config", &bad).await;
    assert_eq!(r.status, 400, "a bad member key was saved: {}", r.text);
    assert_eq!(o.get("/api/config").await.json()["members"].as_array().map(Vec::len), Some(1));

    cfg["members"].as_array_mut().unwrap().push(json!({"pubkey": pk(&newcomer), "ingest": false}));
    cfg["retention"]["notes"] = json!(45);
    cfg["retention"]["mediaForever"] = json!(true);
    let r = o.post("/api/config", &cfg).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(r.json()["status"], "applied", "{}", r.text);
    assert!(can_read(&t, &newcomer).await, "a member added in settings couldn't read");

    let check = |c: &Value| {
        let members = c["members"].as_array().unwrap();
        assert!(members.iter().any(|m| m["pubkey"] == pk(&newcomer) && m["ingest"] == false), "{c}");
        assert_eq!(c["retention"]["notes"], 45, "{c}");
        assert_eq!(c["retention"]["mediaForever"], true, "{c}");
        assert_eq!(c["retention"]["longForever"], false, "{c}");
    };
    check(&o.get("/api/config").await.json());
    t.restart().await;
    let o = Dash::signed_in(&t, &owner).await;
    check(&o.get("/api/config").await.json());
    assert!(can_read(&t, &newcomer).await, "a member added in settings lost access on restart");
}

/// A hostile site can ask the owner to sign in to it, then replay the event
/// here with its own Host header. The `u` tag must name torii's own address.
#[tokio::test]
async fn a_sign_in_signed_for_another_site_is_refused_whatever_the_host_header() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let mut d = Dash::new(&t);
    let body = d.login_event_with(&owner, 27235, "http://evil.example/api/login", "POST", now()).await;
    let r = reqwest::Client::new()
        .post(format!("{}/api/login", t.http_url()))
        .header("Host", "evil.example")
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401, "a sign-in for evil.example was accepted");
}

/// Another page on the same site (a service on another localhost port, whose
/// requests carry torii's cookie because cookies ignore the port) can't
/// change anything, and a settings body without members leaves them alone.
#[tokio::test]
async fn other_pages_on_the_same_site_cant_change_anything() {
    let (owner, attacker) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let mut o = Dash::signed_in(&t, &owner).await;
    let members = |c: &Value| c["members"].as_array().map(Vec::len);
    let cfg = o.get("/api/config").await.json();
    let mut evil = cfg.clone();
    evil["members"] = json!([{"pubkey": pk(&attacker), "ingest": true}]);

    let port = t.http_url().rsplit(':').next().unwrap().to_string();
    let other = if port == "9999" { "http://localhost:9998" } else { "http://localhost:9999" };
    for origin in [Some(other.to_string()), Some("null".to_string()), None] {
        o.origin = origin.clone();
        let r = o.post_raw("/api/config", evil.to_string()).await;
        assert_eq!(r.status, 403, "a POST with Origin {origin:?} got {}: {}", r.status, r.text);
        assert_eq!(o.post("/api/control?action=prune", &json!({})).await.status, 403);
    }
    o.origin = Some(t.http_url());
    let after = o.get("/api/config").await.json();
    assert_eq!(members(&after), Some(1), "{after}");
    assert_eq!(after["members"][0]["pubkey"], pk(&owner));

    // A body without members keeps them.
    let mut partial = cfg.clone();
    partial.as_object_mut().unwrap().remove("members");
    let r = o.post("/api/config", &partial).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(members(&o.get("/api/config").await.json()), Some(1), "a body without members wiped them");
}

/// Saving settings keeps the file's comments and a retention tier written by
/// hand.
#[tokio::test]
async fn saving_settings_keeps_comments_and_hand_made_tiers() {
    let owner = Keys::generate();
    let mut cfg = ToriiConfig::members(&[&owner]);
    cfg.retention_tiers = Some(vec![(30, vec![1, 6, 7, 16, 1111]), (7, vec![1984])]);
    let t = Torii::start(cfg).await;
    let path = t.config_path();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("# my notes about this relay\n{text}")).unwrap();

    let o = Dash::signed_in(&t, &owner).await;
    let mut c = o.get("/api/config").await.json();
    c["retention"]["notes"] = json!(45);
    let r = o.post("/api/config", &c).await;
    assert_eq!(r.status, 200, "{}", r.text);
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.contains("# my notes about this relay"), "the comment was lost:\n{after}");
    assert!(after.contains("1984"), "the hand-made tier was lost:\n{after}");
    assert!(after.contains("45"), "the change wasn't saved:\n{after}");
}

/// Every default kind is offered even when switched off, and switching all
/// of them off is refused (no kinds would load as the defaults).
#[tokio::test]
async fn kinds_can_be_switched_back_on_and_not_all_off() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let o = Dash::signed_in(&t, &owner).await;
    let mut c = o.get("/api/config").await.json();
    assert!(c["defaultKinds"].as_array().is_some_and(|k| k.contains(&json!(20))), "{c}");
    c["kinds"] = json!([1]);
    assert_eq!(o.post("/api/config", &c).await.status, 200);
    let c = o.get("/api/config").await.json();
    assert_eq!(c["kinds"], json!([1]));
    assert!(c["defaultKinds"].as_array().is_some_and(|k| k.contains(&json!(20))), "pictures lost their toggle");
    let mut c = c;
    c["kinds"] = json!([]);
    let r = o.post("/api/config", &c).await;
    assert_eq!(r.status, 400, "{}", r.text);
    assert!(r.text.contains("at least one kind"), "{}", r.text);
}

/// The licences of what torii is built from are served, unauthenticated,
/// and linked from the page; the signer script carries noble's licence.
#[tokio::test]
async fn third_party_licences_are_served() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let d = Dash::new(&t);
    let r = d.get("/licenses").await;
    assert_eq!(r.status, 200);
    assert!(r.text.contains("The OpenLDAP Public License"), "LMDB's licence is missing");
    assert!(r.text.contains("noble-secp256k1"), "noble's licence is missing");
    let page = d.get("/").await;
    assert!(page.text.contains("href=\"/licenses\""), "the page doesn't link the licences");
    let js = d.get("/assets/signer.js").await;
    assert!(
        js.text.starts_with("/*! noble-secp256k1") && js.text.contains("Permission is hereby granted"),
        "signer.js lacks noble's licence"
    );
}

#[tokio::test]
async fn quick_toggles_change_their_setting_live() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).owner(&owner)).await;
    let o = Dash::signed_in(&t, &owner).await;
    let stats = o.get("/api/stats").await.json();
    assert_eq!((stats["paused"].as_bool(), stats["wotInbox"].as_bool()), (Some(false), Some(false)));

    for (key, field, on) in [("pause", "paused", true), ("wot", "wotInbox", true)] {
        let r = o.post("/api/quick", &json!({"key": key, "on": on})).await;
        assert_eq!(r.status, 200, "{key}: {}", r.text);
        assert_eq!(o.get("/api/stats").await.json()[field].as_bool(), Some(on), "{key} didn't apply");
    }
    // The settings page shows the same, and the file keeps it.
    let adv = &o.get("/api/config").await.json()["advanced"];
    assert_eq!((adv["paused"].as_bool(), adv["wotInbox"].as_bool()), (Some(true), Some(true)));
    let file = std::fs::read_to_string(t.config_path()).unwrap();
    assert!(file.contains("paused = true"), "the pause isn't in the config file:\n{file}");

    // And back.
    let r = o.post("/api/quick", &json!({"key": "pause", "on": false})).await;
    assert_eq!(r.status, 200);
    assert_eq!(o.get("/api/stats").await.json()["paused"].as_bool(), Some(false));

    let r = o.post("/api/quick", &json!({"key": "members", "on": true})).await;
    assert_eq!(r.status, 400, "an unknown toggle was accepted");
}

/// A form on another page can only send form data or plain text, so every
/// write must be JSON; and each route takes only its own methods, so a GET
/// (a link, an image) never signs anyone out or changes anything.
#[tokio::test]
async fn writes_must_be_json_and_routes_keep_to_their_methods() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let o = Dash::signed_in(&t, &owner).await;
    for ct in ["application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x"] {
        let r = o.post_typed("/api/control?action=prune", ct, String::new()).await;
        assert_eq!(r.status, 415, "a {ct} write got {}: {}", r.status, r.text);
        let r = o.post_typed("/api/quick", ct, r#"{"key":"pause","on":true}"#.into()).await;
        assert_eq!(r.status, 415, "a {ct} toggle got {}", r.status);
    }
    assert_eq!(o.get("/api/stats").await.json()["paused"].as_bool(), Some(false), "a form-encoded write applied");
    assert_eq!(o.get("/api/logout").await.status, 405, "GET /api/logout was served");
    assert_eq!(o.get("/api/session").await.json()["role"], "owner", "a GET signed the owner out");
    assert_eq!(o.get("/api/quick").await.status, 405);
    assert_eq!(o.post("/api/stats", &json!({})).await.status, 405);
    assert_eq!(o.post("/api/logout", &json!({})).await.status, 204);
    assert_eq!(o.get("/api/session").await.json()["role"], "none", "POST /api/logout didn't sign out");
}

/// Over https the session cookie is Secure and `__Host-`, so no other host on
/// the site can plant or overwrite it; a page at service_url on another port
/// is another origin.
#[tokio::test]
async fn the_https_session_cookie_is_host_only() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner]).setting(r#"service_url = "wss://relay.test""#)).await;
    let mut d = Dash::new(&t);
    d.origin = Some("https://relay.test".into());
    let body = d.login_event_with(&owner, 27235, "https://relay.test/api/login", "POST", now()).await;
    let r = d.post_login(body).await;
    assert_eq!(r.status, 200, "{}", r.text);
    let cookie = r.header("set-cookie");
    assert!(cookie.starts_with("__Host-torii_session="), "{cookie}");
    assert!(cookie.contains("Secure") && cookie.contains("Path=/") && !cookie.contains("Domain"), "{cookie}");
    assert_eq!(d.get("/api/session").await.json()["role"], "owner");

    d.origin = Some("https://relay.test:8443".into());
    let r = d.post("/api/control?action=prune", &json!({})).await;
    assert_eq!(r.status, 403, "a page on another port of the public host got {}", r.status);
}

/// Under Docker the Network Access panel writes TORII_BIND into the host's
/// `.env`, bind-mounted as a single file into a directory torii can't write:
/// it can't be renamed over, so torii writes it in place, keeping the rest.
#[tokio::test]
async fn the_bind_is_saved_into_a_mounted_env_file() {
    use std::os::unix::fs::PermissionsExt;
    let owner = Keys::generate();
    let etc = tempfile::tempdir().unwrap();
    let env = etc.path().join("host.env");
    std::fs::write(&env, "# the host's settings\nTORII_BIND=127.0.0.1\nTORII_PORT=3334\n").unwrap();
    std::fs::set_permissions(etc.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let mut cfg = ToriiConfig::members(&[&owner]);
    cfg.env = vec![("TORII_ENV_FILE".into(), env.to_string_lossy().into_owned()), ("TORII_BIND".into(), "127.0.0.1".into())];
    let t = Torii::start(cfg).await;
    let o = Dash::signed_in(&t, &owner).await;
    let n = o.get("/api/network").await.json();
    assert_eq!((n["mode"].as_str(), n["canApply"].as_bool()), (Some("localhost"), Some(true)), "{n}");

    let r = o.post("/api/network", &json!({"bind": "0.0.0.0"})).await;
    std::fs::set_permissions(etc.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(r.status, 200, "{}", r.text);
    assert!(r.text.contains("docker compose up -d"), "{}", r.text);
    let after = std::fs::read_to_string(&env).unwrap();
    assert_eq!(after, "# the host's settings\nTORII_BIND=0.0.0.0\nTORII_PORT=3334\n");
}

#[tokio::test]
async fn the_overview_shows_the_first_warm_up_until_it_ends() {
    let (owner, member, f) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (disc, f_write) = (FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&owner, &[&f]));
    disc.seed(&relay_list(&f, &[&f_write.url], &[]));
    // F's relay sends nothing and never says it's done, which holds the
    // warm-up in its last step until torii writes the relay off as dead
    // weight (20 s without an event).
    f_write.withhold_eose(true);
    let mut t = Torii::start(ToriiConfig::members(&[&owner, &member]).owner(&owner).discovery(&[&disc.url])).await;

    let o = Dash::signed_in(&t, &owner).await;
    let w = eventually(ROUTE, "the warm-up fetching history", || async {
        let w = o.get("/api/stats").await.json()["warmup"].clone();
        (w["stage"] == "history").then_some(w)
    })
    .await;
    // Both members and F; F's relay list was found; F's relay hasn't answered.
    assert_eq!(w["members"], 2, "{w}");
    assert_eq!(w["follows"], 3, "{w}");
    assert_eq!(w["relayLists"], 1, "{w}");
    assert!(w["answered"].as_u64() < w["relays"].as_u64(), "{w}");

    // A member sees that torii is busy, but none of the relay's numbers.
    let m = Dash::signed_in(&t, &member).await.get("/api/stats").await.json();
    assert_eq!(m["warmup"]["stage"], "history", "{m}");
    for k in ["members", "follows", "relayLists", "relays"] {
        assert_eq!(m["warmup"][k], 0, "a member saw the warm-up's {k}: {m}");
    }

    eventually(Duration::from_secs(60), "the warm-up to end", || async {
        o.get("/api/stats").await.json().get("warmup").is_none().then_some(())
    })
    .await;

    // It ran once: a restart doesn't show it again.
    t.restart().await;
    t.wait_log("ingest: live feed", 2).await;
    let s = Dash::signed_in(&t, &owner).await.get("/api/stats").await.json();
    assert!(s.get("warmup").is_none(), "the warm-up came back after a restart: {s}");
}

/// The Overview's connect panel lists the clients that signed in as the
/// member lately (#7), by User-Agent, and only the member's own.
#[tokio::test]
async fn members_see_their_own_recent_clients() {
    let a = Keys::generate();
    let b = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a, &b])).await;
    let da = Dash::signed_in(&t, &a).await;
    assert_eq!(da.get("/api/stats").await.json()["clients"], json!([]), "a client before any signed in");

    let mut c = Client::connect_with(&t.ws_url(), &[("User-Agent", "Amethyst/1.0")]).await.unwrap();
    assert!(c.auth(&a).await.unwrap().0);
    let _ = t.authed(&b).await;
    let clients = da.get("/api/stats").await.json()["clients"].clone();
    let list = clients.as_array().unwrap();
    assert_eq!(list.len(), 1, "A sees another member's client, or none: {clients}");
    assert_eq!(list[0]["agent"], "Amethyst/1.0");
    assert!(list[0]["at"].as_u64().unwrap() > 0);

    // The same client again moves up rather than filling the list.
    let mut again = Client::connect_with(&t.ws_url(), &[("User-Agent", "Amethyst/1.0")]).await.unwrap();
    assert!(again.auth(&a).await.unwrap().0);
    assert_eq!(da.get("/api/stats").await.json()["clients"].as_array().unwrap().len(), 1);
}
