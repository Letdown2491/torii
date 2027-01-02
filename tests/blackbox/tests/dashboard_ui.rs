//! The dashboard in a real browser (#12): an owner and a member sign in with
//! a NIP-07 extension, open every tab, and the page logs no errors and gets
//! no failed requests.
//!
//! Needs Chromium through Playwright: `npm ci` in tests/blackbox/js, then
//! `npx playwright-core install --with-deps chromium`. Without it the test
//! says so and passes, unless TORII_UI_TESTS=1 (as in CI), where it fails.
//! TORII_UI_SHOTS=<dir> saves screenshots of every view, at desktop and
//! phone widths.

use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use torii_blackbox::*;

fn js_dir() -> String {
    format!("{}/js", env!("CARGO_MANIFEST_DIR"))
}

/// Whether Playwright is installed; if it isn't and isn't required, the
/// test is skipped.
fn browser_available() -> bool {
    let ok = std::process::Command::new("node")
        .current_dir(js_dir())
        .args(["-e", "import('playwright-core').then(()=>process.exit(0),()=>process.exit(1))"])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        assert!(
            std::env::var("TORII_UI_TESTS").is_err(),
            "TORII_UI_TESTS is set but playwright-core isn't installed in tests/blackbox/js"
        );
        eprintln!("skipped: playwright-core isn't installed in tests/blackbox/js (see this file's header)");
    }
    ok
}

/// Run the browser as `keys`, signing what the page asks it to.
async fn browse(t: &Torii, role: &str, keys: &Keys) -> Value {
    let mut cmd = tokio::process::Command::new("node");
    cmd.arg(format!("{}/dashboard_ui.mjs", js_dir())).args([t.http_url().as_str(), role, pk(keys).as_str()]);
    if let Ok(dir) = std::env::var("TORII_UI_SHOTS") {
        std::fs::create_dir_all(&dir).unwrap();
        cmd.arg(dir);
    }
    let mut child = cmd
        .current_dir(js_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("run node");
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let run = async {
        while let Some(line) = out.next_line().await.unwrap() {
            if let Some(ev) = line.strip_prefix("SIGN ") {
                let v: Value = serde_json::from_str(ev).unwrap();
                let tags: Vec<Vec<String>> = serde_json::from_value(v["tags"].clone()).unwrap();
                let tags: Vec<Vec<&str>> = tags.iter().map(|t| t.iter().map(String::as_str).collect()).collect();
                let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
                let signed = event_at(
                    keys,
                    v["kind"].as_u64().unwrap() as u16,
                    v["content"].as_str().unwrap_or_default(),
                    &tags,
                    v["created_at"].as_u64().unwrap_or_else(now),
                );
                stdin.write_all(format!("{}\n", serde_json::to_string(&signed).unwrap()).as_bytes()).await.unwrap();
            } else if let Some(r) = line.strip_prefix("RESULT ") {
                return serde_json::from_str::<Value>(r).unwrap();
            }
        }
        panic!("the browser script ended without a result");
    };
    tokio::time::timeout(Duration::from_secs(180), run).await.expect("the browser run timed out")
}

#[tokio::test]
async fn every_view_loads_without_errors_for_an_owner_and_a_member() {
    if !browser_available() {
        return;
    }
    let owner = Keys::generate();
    let member = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner, &member])).await;
    // Something to show: notes, a profile, and a reply to the owner.
    let mut c = t.authed(&owner).await;
    // The owner's write relay refuses everything, so the Archive has a
    // failed delivery to show and retry.
    let w = FakeRelay::start().await;
    w.refuse(Some("blocked: not taking notes from tests"));
    c.publish_ok(&relay_list(&owner, &[&w.url], &[])).await;
    c.publish_ok(&event(&owner, 0, r#"{"name":"Owner","about":"runs this relay"}"#, &[])).await;
    let note = event(&owner, 1, "hello from the owner", &[]);
    c.publish_ok(&note).await;
    let mut m = t.authed(&member).await;
    m.publish_ok(&event(&member, 0, r#"{"name":"Member"}"#, &[])).await;
    let id = note.id.to_hex();
    let opk = pk(&owner);
    m.publish_ok(&event(&member, 1, "a reply", &[&["e", &id, "", "root"], &["p", &opk]])).await;
    // A banned key with a profile, and a banned event, for Settings' Banned list.
    let spammer = Keys::generate();
    c.publish_ok(&event(&spammer, 0, r#"{"name":"Spammer"}"#, &[])).await;
    let junk = event(&member, 1, "junk", &[]);
    for (method, params) in [("banpubkey", json!([pk(&spammer), "spam"])), ("banevent", json!([junk.id.to_hex(), "off topic"]))] {
        let resp = torii_blackbox::http::nip86(&t, Some(&owner), method, params).await;
        assert!(!torii_blackbox::http::is_error(&resp), "{method}: {resp}");
    }
    // Each follows someone with no relay list, for the coverage views.
    let ghost = Keys::generate();
    c.publish_ok(&follow_list(&owner, &[&ghost])).await;
    m.publish_ok(&follow_list(&member, &[&ghost])).await;

    let r = browse(&t, "owner", &owner).await;
    assert_eq!(r["role"], "owner", "{r}");
    assert!(r["errors"].as_array().unwrap().is_empty(), "the owner's views logged errors: {:#}", r["errors"]);
    let tabs = r["tabs"].as_array().unwrap();
    assert!(tabs.len() >= 4, "the owner saw only {tabs:?}");
    assert!(!r["settings"].as_array().unwrap().is_empty(), "the owner has no Settings: {r}");
    assert!(r["signer"].as_str().unwrap().contains("extension"), "the signer isn't shown: {r}");
    let acts = &r["actions"];
    assert!(acts["relays"].as_str().unwrap().contains("published"), "the relay list wasn't published: {acts}");
    assert!(acts["settings"].as_str().unwrap().starts_with('✓'), "settings didn't save: {acts}");
    assert_eq!(acts["monitorsColumn"], true, "Sources has no monitors column once one is set: {acts}");
    let saved = std::fs::read_to_string(t.config_path()).unwrap();
    assert!(saved.contains(&format!("monitors = [\"{}\"]", pk(&owner))), "the relay monitor wasn't saved:\n{saved}");
    assert!(acts["export"].as_str().unwrap().ends_with(".jsonl"), "no export: {acts}");
    assert_eq!(acts["publicSetup"], true, "\"set up\" didn't open the public card: {acts}");
    assert_eq!(acts["paused"], true, "the pause tile didn't turn on: {acts}");
    assert_eq!(acts["resumed"], true, "the pause tile didn't turn off: {acts}");
    assert_eq!(acts["publicOn"], true, "public mode didn't turn on from its tile: {acts}");
    assert_eq!(acts["publicCollapsed"], true, "the public card didn't collapse: {acts}");
    assert_eq!(acts["publicOff"], true, "public mode didn't turn off from its tile: {acts}");
    assert!(acts["why"].as_str().unwrap_or_default().contains("blocked: not taking notes"), "the refusal isn't shown: {acts}");
    assert_eq!(acts["retry"], "0/1", "the manual retry didn't run: {acts}");
    assert!(w.offered(&id) >= 2, "the retry didn't reach the relay");
    assert_eq!(acts["cardGone"], true, "the deleted note's card stayed: {acts}");
    assert_eq!(acts["deleted"], 1, "the server didn't delete the note: {acts}");
    assert_eq!(acts["bans"], 2, "the Banned list didn't show both bans: {acts}");
    assert!(acts["banNames"][0].as_str().is_some_and(|n| n.contains("Spammer")), "the banned key isn't named: {acts}");
    assert_eq!(acts["bansHidden"], true, "the Banned list stayed after unbanning: {acts}");
    let left = torii_blackbox::http::nip86(&t, Some(&owner), "listbannedpubkeys", json!([])).await;
    assert_eq!(left["result"], json!([]), "Unban didn't lift the ban: {left}");
    assert_coverage(acts);

    let r = browse(&t, "member", &member).await;
    assert_eq!(r["role"], "member", "{r}");
    assert!(r["errors"].as_array().unwrap().is_empty(), "the member's views logged errors: {:#}", r["errors"]);
    assert!(!r["tabs"].as_array().unwrap().iter().any(|t| t == "sources"), "a member sees Sources: {r}");
    assert!(r["tabs"].as_array().unwrap().iter().any(|t| t == "relays"), "a member can't reach their relays: {r}");
    assert!(r["actions"]["relays"].as_str().unwrap().contains("published"), "the member's relay list wasn't published: {r}");
    assert!(r["actions"].get("settings").is_none(), "a member saved the relay's settings: {r}");
    assert!(r["actions"].get("paused").is_none(), "a member saw the relay controls: {r}");
    assert_coverage(&r["actions"]);
}

/// The Overview's note about follows torii can't read led to the list.
fn assert_coverage(acts: &Value) {
    assert_eq!(acts["coverageNote"], "1 person you follow may be missing notes", "{acts}");
    assert_eq!(acts["coverageShown"], true, "the note's link didn't show the list: {acts}");
    assert_eq!(acts["coverageRows"], 1, "{acts}");
}
