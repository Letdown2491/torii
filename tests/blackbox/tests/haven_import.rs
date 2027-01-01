//! Importing a Haven backup (#103): the ZIP `haven backup` writes, one JSON
//! lines file per relay. Each relay's events go where torii keeps their
//! like: the member's own from outbox and private, their gift wraps from
//! chat, and what tags them from inbox. Nothing else comes across.

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

/// A ZIP of `files`, stored (not compressed), as a test fixture.
fn zip(files: &[(&str, String)]) -> Vec<u8> {
    let (mut out, mut dir) = (Vec::new(), Vec::new());
    for (name, data) in files {
        let at = out.len() as u32;
        let fields = |h: &mut Vec<u8>| {
            h.extend(0u16.to_le_bytes()); // flags
            h.extend(0u16.to_le_bytes()); // stored
            h.extend([0u8; 8]); // time, date, crc (unchecked)
            h.extend((data.len() as u32).to_le_bytes());
            h.extend((data.len() as u32).to_le_bytes());
            h.extend((name.len() as u16).to_le_bytes());
            h.extend(0u16.to_le_bytes());
        };
        out.extend(0x0403_4b50u32.to_le_bytes());
        out.extend(20u16.to_le_bytes());
        fields(&mut out);
        out.extend(name.as_bytes());
        out.extend(data.as_bytes());
        dir.extend(0x0201_4b50u32.to_le_bytes());
        dir.extend([20, 0, 20, 0]);
        fields(&mut dir);
        dir.extend([0u8; 10]);
        dir.extend(at.to_le_bytes());
        dir.extend(name.as_bytes());
    }
    let dir_at = out.len() as u32;
    out.extend(&dir);
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0u8; 4]);
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((files.len() as u16).to_le_bytes());
    out.extend((dir.len() as u32).to_le_bytes());
    out.extend(dir_at.to_le_bytes());
    out.extend([0u8; 2]);
    out
}

fn lines(evs: &[Value]) -> String {
    evs.iter().map(|e| format!("{e}\n")).collect()
}

#[tokio::test]
async fn a_haven_backup_lands_where_torii_keeps_each_relays_events() {
    let (a, b, f, c) = (Keys::generate(), Keys::generate(), Keys::generate(), Keys::generate());
    let a_hex = pk(&a);
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let d = Dash::signed_in(&t, &a).await;
    let j = |e: &Event| serde_json::to_value(e).unwrap();

    let own = event(&a, 1, "from my Haven outbox", &[]);
    let someone_elses = event(&b, 1, "not A's", &[]);
    let mut tampered = j(&event(&a, 1, "original", &[]));
    tampered["content"] = json!("tampered");
    let draft = event(&a, 30078, "app data", &[&["d", "x"]]);
    let wrap = gift_wrap(&a);
    let wrap_for_c = gift_wrap(&c);
    let mention = event(&f, 1, "hi A", &[&["p", &a_hex]]);
    let untagged = event(&f, 1, "just posting", &[]);

    let backup = zip(&[
        ("outbox.jsonl", lines(&[j(&own), j(&someone_elses), tampered])),
        ("private.jsonl", lines(&[j(&draft)])),
        ("chat.jsonl", lines(&[j(&wrap), j(&wrap_for_c)])),
        ("inbox.jsonl", lines(&[j(&mention), j(&untagged)])),
        ("blossom.jsonl", "not events\n".into()),
    ]);
    let r = d.post_bytes("/api/import/file", "application/zip", backup.clone()).await;
    assert_eq!(
        r.json(),
        json!({"imported": 4, "duplicate": 0, "invalid": 1, "failed": 0, "skipped": 3, "truncated": false}),
        "{}",
        r.text
    );
    // Again: nothing new.
    let r = d.post_bytes("/api/import/file", "application/zip", backup).await;
    assert_eq!(r.json()["imported"], 0, "{}", r.text);
    assert_eq!(r.json()["duplicate"], 4, "{}", r.text);

    let mut ca = t.authed(&a).await;
    let got = ca.query(json!({"ids": [own.id.to_hex(), draft.id.to_hex(), wrap.id.to_hex(), mention.id.to_hex()]})).await;
    assert_eq!(got.len(), 4, "A doesn't see all of what came across: {got:?}");
    let strays = ca.query(json!({"ids": [someone_elses.id.to_hex(), wrap_for_c.id.to_hex(), untagged.id.to_hex()]})).await;
    assert!(strays.is_empty(), "events that aren't A's came across: {strays:?}");
}

/// Run haven.js in Node against `haven`, signing as `keys` when asked.
async fn pull_from(t: &Torii, d: &Dash, haven: &str, keys: &Keys) -> Value {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let script = format!("{}/js/haven_pull.mjs", env!("CARGO_MANIFEST_DIR"));
    let mut child = tokio::process::Command::new("node")
        .arg(script)
        .args([t.http_url().as_str(), haven, d.cookie.as_deref().unwrap(), pk(keys).as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("run node (Node 22+ must be on the PATH)");
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let run = async {
        while let Some(line) = out.next_line().await.unwrap() {
            if let Some(ev) = line.strip_prefix("SIGN ") {
                let v: Value = serde_json::from_str(ev).unwrap();
                let tags: Vec<Vec<String>> = serde_json::from_value(v["tags"].clone()).unwrap();
                let tags: Vec<&[String]> = tags.iter().map(Vec::as_slice).collect();
                let tags: Vec<Vec<&str>> = tags.iter().map(|t| t.iter().map(String::as_str).collect()).collect();
                let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
                let signed = event(keys, v["kind"].as_u64().unwrap() as u16, v["content"].as_str().unwrap(), &tags);
                stdin.write_all(format!("{}\n", serde_json::to_string(&signed).unwrap()).as_bytes()).await.unwrap();
            } else if let Some(r) = line.strip_prefix("RESULT ") {
                return serde_json::from_str::<Value>(r).unwrap();
            }
        }
        panic!("the Haven script ended without a result");
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), run).await.expect("the Haven import timed out")
}

#[tokio::test]
async fn a_running_haven_is_pulled_through_the_members_own_signer() {
    let (a, b, f) = (Keys::generate(), Keys::generate(), Keys::generate());
    let a_hex = pk(&a);
    let haven = torii_blackbox::haven::FakeHaven::start(a.public_key()).await;
    // More notes than one page, several to a second, so paging has to
    // carry on past same-second events.
    let base = now() - 10_000;
    let notes: Vec<Event> = (0..450).map(|i| event_at(&a, 1, &format!("note {i}"), &[], base + i / 3)).collect();
    for n in &notes {
        haven.seed("outbox", n);
    }
    let secret = event(&a, 30078, "app data", &[&["d", "x"]]);
    haven.seed("private", &secret);
    let wrap = gift_wrap(&a);
    haven.seed("chat", &wrap);
    let mention = event(&f, 1, "hi A", &[&["p", &a_hex]]);
    haven.seed("inbox", &mention);
    haven.seed("outbox", &event(&b, 1, "someone else's", &[]));

    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let d = Dash::signed_in(&t, &a).await;
    let r = pull_from(&t, &d, &haven.url, &a).await;
    assert!(r["error"].is_null(), "{r}");
    assert_eq!(r["got"], json!({"outbox": 450, "private": 1, "chat": 1, "inbox": 1}), "{r}");
    assert_eq!(r["totals"]["imported"], 453, "{r}");

    let mut ca = t.authed(&a).await;
    let got = ca.query(json!({"authors": [a_hex], "kinds": [1], "limit": 500})).await;
    assert_eq!(got.len(), 450, "not every note came across");
    let rest = ca.query(json!({"ids": [secret.id.to_hex(), wrap.id.to_hex(), mention.id.to_hex()]})).await;
    assert_eq!(rest.len(), 3, "{rest:?}");

    // Again: nothing new. And signing in as someone else gets nothing private.
    let r = pull_from(&t, &d, &format!("{}/private/", haven.url), &a).await;
    assert_eq!(r["totals"]["duplicate"], 453, "{r}");
    let r = pull_from(&t, &d, &haven.url, &b).await;
    assert!(r["error"].as_str().is_some_and(|e| e.contains("refused the sign-in")), "{r}");
}
