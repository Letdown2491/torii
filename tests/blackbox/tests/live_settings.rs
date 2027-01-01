//! Every setting applies live (#101): addresses, limits, the map size and the
//! data directory change without a restart, and clients already connected
//! stay connected.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::http::nip11;
use torii_blackbox::torii::free_port;
use torii_blackbox::*;

const APPLY: Duration = Duration::from_secs(15);

async fn http_status(url: &str) -> Option<u16> {
    let c = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().unwrap();
    c.get(url).send().await.ok().map(|r| r.status().as_u16())
}

#[tokio::test]
async fn the_relay_moves_to_a_new_address_and_open_connections_stay() {
    let a = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut old_conn = t.authed(&a).await;
    let before = event(&a, 1, "before the move", &[]);
    old_conn.publish_ok(&before).await;
    let old_url = t.ws_url();

    t.move_to_port(free_port());
    let new_url = t.ws_url();
    eventually(APPLY, "the relay listening on its new port", || async { Client::connect(&new_url).await.ok().map(|_| ()) }).await;
    let mut c = t.authed(&a).await;
    assert!(has_id(&c.query(json!({"ids": [before.id.to_hex()]})).await, &before.id.to_hex()));

    // The old address takes no new connections, but the one open there
    // carries on.
    eventually(APPLY, "the old port to stop accepting", || async { Client::connect(&old_url).await.is_err().then_some(()) })
        .await;
    let after = event(&a, 1, "after the move", &[]);
    old_conn.publish_ok(&after).await;
    assert!(has_id(&c.query(json!({"ids": [after.id.to_hex()]})).await, &after.id.to_hex()));
}

#[tokio::test]
async fn the_dashboard_moves_to_its_own_address_and_back() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let relay = t.http_url();
    assert_eq!(http_status(&format!("{relay}/api/session")).await, Some(200));

    let port = free_port();
    let own = format!("http://127.0.0.1:{port}");
    t.edit_config(|c| format!("{c}\n[dashboard]\nlisten_addr = \"127.0.0.1:{port}\"\n"));
    eventually(APPLY, "the dashboard on its own address", || async {
        (http_status(&format!("{own}/api/session")).await == Some(200)).then_some(())
    })
    .await;
    assert_eq!(http_status(&format!("{own}/")).await, Some(200), "the dashboard page");
    assert_eq!(http_status(&format!("{relay}/api/session")).await, Some(404), "the dashboard still answers on the relay port");
    assert_eq!(http_status(&format!("{relay}/healthz")).await, Some(200));

    // Back on the relay port.
    t.edit_config(|c| c.replace(&format!("\n[dashboard]\nlisten_addr = \"127.0.0.1:{port}\"\n"), ""));
    eventually(APPLY, "the dashboard back on the relay port", || async {
        (http_status(&format!("{relay}/api/session")).await == Some(200)).then_some(())
    })
    .await;
    eventually(APPLY, "its own address closed", || async {
        http_status(&format!("{own}/api/session")).await.is_none().then_some(())
    })
    .await;
}

#[tokio::test]
async fn new_addresses_are_accepted_for_sign_in_at_once() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let try_auth = |relay: &'static str| {
        let (url, a) = (t.ws_url(), a.clone());
        async move {
            let mut c = Client::connect(&url).await.unwrap();
            let ch = c.challenge().await.unwrap();
            c.auth_with(&a, relay, &ch).await.unwrap().0
        }
    };
    assert!(!try_auth("ws://relay.lan").await, "an unknown host was accepted");
    assert!(!try_auth("wss://relay.example.com").await, "an unknown host was accepted");

    t.edit_config(|c| format!("private_hosts = [\"relay.lan\"]\nservice_url = \"wss://relay.example.com\"\n{c}"));
    eventually(APPLY, "sign-ins for the new addresses", || async {
        (try_auth("ws://relay.lan").await && try_auth("wss://relay.example.com").await).then_some(())
    })
    .await;
}

#[tokio::test]
async fn the_query_limit_changes_live() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    for i in 0..5 {
        c.publish_ok(&event_at(&a, 1, &format!("n{i}"), &[], now() - i)).await;
    }
    t.edit_config(|cfg| {
        let line = cfg.lines().find(|l| l.starts_with("max_query_limit")).unwrap().to_string();
        cfg.replace(&line, "max_query_limit = 2")
    });
    eventually(APPLY, "NIP-11 to show the new limit", || async {
        (nip11(&t).await["limitation"]["max_limit"] == 2).then_some(())
    })
    .await;
    let got = c.query(json!({"authors": [pk(&a)], "kinds": [1], "limit": 10})).await;
    assert_eq!(got.len(), 2, "a REQ got more than the new limit");
}

#[tokio::test]
async fn the_map_size_and_data_dir_change_live() {
    let a = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "moving house", &[]);
    c.publish_ok(&note).await;

    t.edit_config(|cfg| cfg.replace("map_size_gb = 1", "map_size_gb = 2"));
    let log = t.wait_log("map_size_gb now 2, applied live", 1).await;
    assert!(log.contains("map_size_gb now 2, applied live"), "the map size didn't change live");
    let later = event(&a, 1, "after the resize", &[]);
    c.publish_ok(&later).await;

    // A request to vanish, whose record must move with the data.
    let gone = Keys::generate();
    c.publish_ok(&event(&gone, 62, "", &[&["relay", "ALL_RELAYS"]])).await;

    let old = t.dir().join("data");
    let new = t.dir().join("elsewhere");
    t.edit_config(|cfg| {
        cfg.replace(&format!("data_dir = {:?}", old.to_str().unwrap()), &format!("data_dir = {:?}", new.to_str().unwrap()))
    });
    let log = t.wait_log("data moved to", 1).await;
    assert!(log.contains("data moved to"), "the data didn't move:\n{log}");
    assert!(new.join("store/data.mdb").exists(), "no store at the new data_dir");
    assert!(old.join("store/data.mdb").exists(), "the old store was removed");
    assert!(new.join("vanished.json").exists(), "requests to vanish didn't move");

    // Same connection, same events, and writes land in the new store.
    for ev in [&note, &later] {
        assert!(has_id(&c.query(json!({"ids": [ev.id.to_hex()]})).await, &ev.id.to_hex()));
    }
    let moved = event(&a, 1, "after the move", &[]);
    c.publish_ok(&moved).await;
    t.restart().await;
    let mut c = t.authed(&a).await;
    for ev in [&note, &later, &moved] {
        assert!(has_id(&c.query(json!({"ids": [ev.id.to_hex()]})).await, &ev.id.to_hex()), "lost in the move");
    }
}

/// A move that fails leaves the data where it was, and the config must say
/// so: otherwise the next start opens an empty store at the new folder.
#[tokio::test]
async fn a_data_dir_move_that_fails_puts_the_config_back() {
    let a = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut c = t.authed(&a).await;
    let note = event(&a, 1, "staying put", &[]);
    c.publish_ok(&note).await;

    // A folder inside a file can't be made.
    std::fs::write(t.dir().join("a-file"), b"").unwrap();
    let old = t.dir().join("data");
    let new = t.dir().join("a-file").join("data");
    let (old_line, new_line) =
        (format!("data_dir = {:?}", old.to_str().unwrap()), format!("data_dir = {:?}", new.to_str().unwrap()));
    t.edit_config(|cfg| cfg.replace(&old_line, &new_line));
    let log = t.wait_log("data_dir put back to", 1).await;
    assert!(log.contains("can't move the data to"), "the move didn't fail:\n{log}");
    assert!(log.contains("data_dir put back to"), "the config wasn't put back:\n{log}");
    let cfg = std::fs::read_to_string(t.config_path()).unwrap();
    assert!(cfg.contains(&old_line) && !cfg.contains(&new_line), "the config names the failed folder:\n{cfg}");

    let o = Dash::signed_in(&t, &a).await;
    let warnings = o.get("/api/stats").await.json()["configWarnings"].to_string();
    assert!(warnings.contains("back to"), "the owner wasn't told: {warnings}");

    t.restart().await;
    let mut c = t.authed(&a).await;
    assert!(has_id(&c.query(json!({"ids": [note.id.to_hex()]})).await, &note.id.to_hex()), "restarted on an empty store");
}

/// The store moved but a state file didn't: the old copy still holds it, so
/// the owner mustn't be told to delete it.
#[tokio::test]
async fn a_data_dir_move_with_missing_state_keeps_the_old_copy() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let old = t.dir().join("data");
    let new = t.dir().join("elsewhere");
    // A folder where a state file goes: the file can't be written.
    std::fs::create_dir_all(new.join("privaterefs.json")).unwrap();
    t.edit_config(|cfg| {
        cfg.replace(&format!("data_dir = {:?}", old.to_str().unwrap()), &format!("data_dir = {:?}", new.to_str().unwrap()))
    });
    let log = t.wait_log("couldn't be written there", 1).await;
    assert!(log.contains("couldn't be written there (privaterefs.json)"), "the missing file wasn't named:\n{log}");
    let o = Dash::signed_in(&t, &a).await;
    let warnings = o.get("/api/stats").await.json()["configWarnings"].to_string();
    assert!(warnings.contains("Keep the old copy"), "{warnings}");
    assert!(!warnings.contains("can be deleted"), "told to delete the only copy: {warnings}");
}

/// A dashboard address that won't bind mustn't take the dashboard off the
/// relay port, or nobody can reach it to fix the setting.
#[tokio::test]
async fn a_dashboard_address_that_fails_to_bind_keeps_it_on_the_relay_port() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let relay = t.http_url();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    t.edit_config(|c| format!("{c}\n[dashboard]\nlisten_addr = \"127.0.0.1:{port}\"\n"));
    let log = t.wait_log(&format!("can't listen on 127.0.0.1:{port}"), 1).await;
    assert!(log.contains(&format!("can't listen on 127.0.0.1:{port}")), "the bind didn't fail:\n{log}");
    assert_eq!(http_status(&format!("{relay}/api/session")).await, Some(200), "the dashboard left the relay port");
    drop(taken);
}
