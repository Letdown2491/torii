//! Public mode's switches (#102): the owner turns it on for a domain from
//! the dashboard, each member opts in, and the bundled proxy asks torii
//! which domain to get a certificate for.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::dashboard::Dash;
use torii_blackbox::http::nip11;
use torii_blackbox::*;

async fn tls_ask(t: &Torii, domain: &str) -> u16 {
    reqwest::get(format!("{}/tls-ask?domain={domain}", t.http_url())).await.unwrap().status().as_u16()
}

#[tokio::test]
async fn the_owner_turns_it_on_and_a_member_opts_in() {
    let (owner, m) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&owner, &m])).await;
    let (od, md) = (Dash::signed_in(&t, &owner).await, Dash::signed_in(&t, &m).await);

    // Off: a member can't opt in, and the proxy gets no certificate.
    assert_eq!(md.post("/api/public", &json!({"me": true})).await.status, 409);
    assert_eq!(tls_ask(&t, "relay.example.com").await, 404);
    // Only the owner has the operator's switch, and a domain must be one.
    assert_eq!(md.post("/api/public", &json!({"on": true, "domain": "relay.example.com"})).await.status, 403);
    for bad in ["", "localhost", "192.0.2.1", "relay.example.com:443"] {
        let r = od.post("/api/public", &json!({"on": true, "domain": bad})).await;
        assert_eq!(r.status, 400, "{bad:?} was taken");
    }

    let r = od.post("/api/public", &json!({"on": true, "domain": "wss://Relay.Example.com/"})).await;
    assert_eq!(r.status, 200, "{}", r.text);
    let conf = std::fs::read_to_string(t.config_path()).unwrap();
    assert!(conf.contains("domain = \"relay.example.com\""), "{conf}");
    assert!(conf.contains("service_url = \"wss://relay.example.com\""), "{conf}");
    assert_eq!(tls_ask(&t, "relay.example.com").await, 200);
    assert_eq!(tls_ask(&t, "other.example.com").await, 404);
    assert_eq!(nip11(&t).await["limitation"]["auth_required"], false);

    let st = md.get("/api/public").await.json();
    assert_eq!(st["enabled"], true);
    assert_eq!(st["url"], "wss://relay.example.com");
    assert_eq!(st["me"], false);

    // The member opts in: their notes are public at once.
    let mut cm = t.authed(&m).await;
    let note = event(&m, 1, "now public", &[]);
    cm.publish_ok(&note).await;
    let mut anon = t.connect().await;
    assert!(anon.query(json!({"ids": [note.id.to_hex()]})).await.is_empty());
    assert_eq!(md.post("/api/public", &json!({"me": true})).await.status, 200);
    assert_eq!(md.get("/api/public").await.json()["me"], true);
    let got = anon.query(json!({"ids": [note.id.to_hex()]})).await;
    assert!(has_id(&got, &note.id.to_hex()), "the member's note isn't public after opting in");

    // Their relay lists, signed in the browser and saved as usual, are seen.
    cm.publish_ok(&event(&m, 10002, "", &[&["r", "wss://relay.example.com/"]])).await;
    cm.publish_ok(&event(&m, 10050, "", &[&["relay", "wss://relay.example.com"]])).await;
    eventually(Duration::from_secs(5), "the lists to name the public address", || async {
        let st = md.get("/api/public").await.json();
        (st["inRelays"] == true && st["inDms"] == true && st["dmCount"] == 1).then_some(())
    })
    .await;

    // Off: private again, at once, and the proxy stops getting certificates.
    assert_eq!(od.post("/api/public", &json!({"on": false})).await.status, 200);
    assert_eq!(tls_ask(&t, "relay.example.com").await, 404);
    let mut anon = t.connect().await;
    match anon.req(vec![json!({"ids": [note.id.to_hex()]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("auth-required:"), "{m}"),
        Query::Events(e) => panic!("read without sign-in after switching off: {e:?}"),
    }
    // The domain is kept for next time, and the member's lists still name it.
    let st = md.get("/api/public").await.json();
    assert_eq!(
        (st["enabled"].clone(), st["domain"].clone(), st["inRelays"].clone()),
        (json!(false), json!("relay.example.com"), json!(true))
    );
    let r = od.post("/api/public", &json!({"on": true})).await;
    assert_eq!(r.status, 200, "{}", r.text);
    assert_eq!(tls_ask(&t, "relay.example.com").await, 200);
}

#[tokio::test]
async fn the_check_says_which_step_is_missing() {
    let owner = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&owner])).await;
    let od = Dash::signed_in(&t, &owner).await;
    assert_eq!(od.get("/api/public/check").await.status, 409, "checked with no domain");
    // .invalid never resolves (RFC 2606).
    assert_eq!(od.post("/api/public", &json!({"on": true, "domain": "torii-test.invalid"})).await.status, 200);
    let r = od.get("/api/public/check").await.json();
    let steps = r["steps"].as_array().unwrap();
    assert_eq!(steps[0]["step"], "DNS");
    assert_eq!(steps[0]["ok"], false, "{r}");
    assert!(steps[1..].iter().all(|s| s["ok"].is_null()), "later steps ran: {r}");
}
