//! Signing in to the dashboard through a NIP-46 remote signer: a bunker://
//! URI pasted in, or a nostrconnect:// URI a phone signer scans. The page's
//! signer script (served at /assets/signer.js) runs in Node, against a fake
//! bunker on a fake relay, and signs in for real.
//!
//! Needs Node 22 or later on the PATH (for its built-in WebSocket).

use std::process::Stdio;
use std::time::Duration;

use nostr::nips::nip44;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use torii_blackbox::bunker::FakeBunker;
use torii_blackbox::*;

fn js(name: &str) -> String {
    format!("{}/js/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn base(t: &Torii) -> String {
    t.http_url()
}

/// Run the sign-in script; for `connect`, hand its URI to the bunker, after
/// the impostor (if any) answers it first with the wrong secret.
async fn sign_in(t: &Torii, bunker: &FakeBunker, impostor: Option<&FakeBunker>, mode: &str, arg: &str) -> Value {
    let note =
        nip44::encrypt(bunker.user.secret_key(), &bunker.user.public_key(), "private bookmarks", nip44::Version::V2).unwrap();
    let mut child = Command::new("node")
        .arg(js("signer_login.mjs"))
        .args([base(t).as_str(), mode, arg, note.as_str()])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("run node (Node 22+ must be on the PATH)");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let run = async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some(uri) = line.strip_prefix("URI ") {
                assert!(uri.contains("perms=") && uri.contains("secret="), "{uri}");
                assert!(uri.contains("name=torii") && uri.contains("image="), "the URI doesn't say who is asking: {uri}");
                if let Some(i) = impostor {
                    i.accept_wrongly(uri);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                bunker.accept(uri);
            } else if let Some(r) = line.strip_prefix("RESULT ") {
                return serde_json::from_str::<Value>(r).unwrap();
            }
        }
        panic!("the signer script ended without a result");
    };
    tokio::time::timeout(Duration::from_secs(60), run).await.expect("sign-in through the signer timed out")
}

fn check(r: &Value, bunker: &FakeBunker) {
    let me = bunker.user.public_key().to_hex();
    assert_eq!(r["pubkey"], me, "{r}");
    assert_eq!(r["login"]["status"], 200, "{r}");
    assert_eq!(r["login"]["role"], "owner", "{r}");
    assert_eq!(r["login"]["sessionPubkey"], me, "{r}");
    assert_eq!(r["decrypted"], "private bookmarks", "{r}");
    assert_eq!(r["restoredPubkey"], me, "a reload lost the signer: {r}");
    assert_eq!(r["restoredLogin"]["status"], 200, "{r}");
    assert_eq!(r["afterForget"], true, "{r}");
    assert_eq!(r["keptForTabOnly"], true, "a session nobody asked to remember was kept in localStorage: {r}");
    assert_eq!(r["rememberedRestores"], true, "{r}");
    assert_eq!(r["expiredRefused"], true, "an expired session was restored or kept: {r}");
    // NIP-46: asked where to talk after connecting, told when the session ends.
    let m = bunker.methods();
    assert!(m.contains(&"switch_relays".to_string()), "never asked switch_relays: {m:?}");
    assert_eq!(m.last().map(String::as_str), Some("logout"), "sign-out didn't tell the signer: {m:?}");
}

#[tokio::test]
async fn sign_in_with_a_bunker_uri() {
    let a = Keys::generate();
    let relay = FakeRelay::start().await;
    let bunker = FakeBunker::start(&relay, a.clone()).await;
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let r = sign_in(&t, &bunker, None, "bunker", &bunker.uri()).await;
    check(&r, &bunker);
    let m = bunker.methods();
    assert_eq!(m.first().map(String::as_str), Some("connect"), "{m:?}");
    // A bunker:// URI says nothing about the client, so connect does (NIP-46
    // client metadata, the fourth param), with perms as the third.
    let p = bunker.params_of("connect").unwrap();
    assert!(p[2].as_str().is_some_and(|s| s.contains("sign_event")), "perms: {p}");
    let meta: Value = serde_json::from_str(p[3].as_str().expect("client metadata")).expect("metadata JSON");
    assert_eq!(meta["name"], "torii", "{meta}");
    assert_eq!(meta["url"], base(&t), "{meta}");
    assert!(meta["image"].as_str().is_some_and(|i| i.ends_with("/assets/icon.svg")), "{meta}");
    assert!(m.contains(&"sign_event".to_string()) && m.contains(&"nip44_decrypt".to_string()), "{m:?}");

    // A wrong secret is refused.
    let wrong = bunker.uri().replace(&bunker.secret, "00");
    let mut child = Command::new("node")
        .arg(js("signer_login.mjs"))
        .args([base(&t).as_str(), "bunker", wrong.as_str(), "x"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait()).await.expect("refusal timed out").unwrap();
    assert!(!status.success(), "connected with the wrong secret");
}

#[tokio::test]
async fn sign_in_by_scanning_a_nostrconnect_uri() {
    let a = Keys::generate();
    let relay = FakeRelay::start().await;
    let bunker = FakeBunker::start(&relay, a.clone()).await;
    // Someone else's signer on the same relay answers first, without the
    // URI's secret. The page must wait for the one that has it.
    let impostor = FakeBunker::start(&relay, Keys::generate()).await;
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let r = sign_in(&t, &bunker, Some(&impostor), "connect", &relay.url).await;
    check(&r, &bunker);
}

/// A signer that moves its users to other relays answers switch_relays with
/// them, and the session moves: the rest of the sign-in runs there, and a
/// reload connects there.
#[tokio::test]
async fn the_signer_can_move_the_session_to_other_relays() {
    let a = Keys::generate();
    let (old, new) = (FakeRelay::start().await, FakeRelay::start().await);
    let bunker = FakeBunker::start_on(&[&old, &new], a.clone()).await;
    bunker.switch_to(&[new.url.as_str()]);
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let r = sign_in(&t, &bunker, None, "bunker", &bunker.uri()).await;
    check(&r, &bunker);
    assert_eq!(r["relays"], serde_json::json!([new.url]), "{r}");
    let asked = |relay: &FakeRelay| relay.received().iter().filter(|e| e["kind"] == 24133).count();
    // On the new relay: sign_event, nip44_decrypt, the reload's switch_relays and logout at least.
    assert!(asked(&new) >= 4, "the session didn't move: {} requests on the new relay", asked(&new));
}

/// The sign-in page asks the server for the nostrconnect:// QR code.
#[tokio::test]
async fn the_qr_endpoint_draws_a_code() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let http = reqwest::Client::new();
    let r = http.post(format!("{}/api/qr", base(&t))).body("nostrconnect://abc?relay=wss%3A%2F%2Fr").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("image/svg+xml"));
    assert!(r.text().await.unwrap().contains("<svg"));
    let r = http.post(format!("{}/api/qr", base(&t))).body("x".repeat(5000)).send().await.unwrap();
    assert_eq!(r.status(), 400, "an oversized QR request was drawn");
    let r = http.get(format!("{}/assets/signer.js", base(&t))).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("toriiNip46"));
}

/// The signer's own NIP-44 (WebCrypto plus a small ChaCha20) against the
/// spec's test vectors, run on the script torii serves.
#[tokio::test]
async fn the_signers_nip44_matches_the_spec_vectors() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let out = Command::new("node").arg(js("nip44_vectors.mjs")).arg(base(&t)).output().await.expect("run node");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{text}");
    // 91 spec vectors, plus 9 checks of the extended length prefix (two of the
    // vectors' "invalid" lengths are valid since nips#1907).
    assert!(text.lines().any(|l| l.trim() == "ok: 100 NIP-44 vectors"), "not every vector ran: {text}");
}
