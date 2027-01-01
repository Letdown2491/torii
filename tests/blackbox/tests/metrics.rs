//! Prometheus metrics (#66): only on `[metrics] listen_addr`, never on the
//! relay's or the dashboard's port, and they count what clients do.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::torii::free_port;
use torii_blackbox::*;

async fn get(url: &str) -> Option<(u16, String)> {
    let c = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().unwrap();
    let r = c.get(url).send().await.ok()?;
    let status = r.status().as_u16();
    Some((status, r.text().await.unwrap_or_default()))
}

/// The value of the sample `line` starts, as in `torii_subscriptions 1`.
fn sample(body: &str, line: &str) -> Option<f64> {
    body.lines()
        .find_map(|l| l.strip_prefix(line)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
async fn metrics_are_served_on_their_own_address_only() {
    let a = Keys::generate();
    let port = free_port();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let relay = t.http_url();
    assert_eq!(get(&format!("{relay}/metrics")).await.map(|r| r.0), Some(404), "metrics on the relay port");

    let url = format!("http://127.0.0.1:{port}/metrics");
    t.edit_config(|c| format!("{c}\n[metrics]\nlisten_addr = \"127.0.0.1:{port}\"\n"));
    let body = eventually(Duration::from_secs(15), "the metrics listener", || async {
        get(&url).await.filter(|r| r.0 == 200).map(|r| r.1)
    })
    .await;
    assert!(body.contains("# TYPE torii_req_seconds histogram"), "{body}");
    assert!(sample(&body, "torii_process_resident_memory_bytes").is_some_and(|v| v > 0.0), "{body}");
    assert_eq!(get(&format!("{relay}/metrics")).await.map(|r| r.0), Some(404), "metrics leaked onto the relay port");

    // What a member does shows up.
    let mut c = t.authed(&a).await;
    c.publish_ok(&event_at(&a, 1, "counted", &[], now())).await;
    let dup = event_at(&a, 1, "twice", &[], now());
    c.publish_ok(&dup).await;
    let _ = c.publish(&dup).await.unwrap();
    let _ = c.query(json!({"kinds": [1]})).await;
    c.send(json!(["REQ", "live", {"kinds": [1], "limit": 0}])).await.unwrap();
    let body = eventually(Duration::from_secs(5), "the counts", || async {
        let b = get(&url).await?.1;
        (sample(&b, "torii_subscriptions") == Some(1.0)).then_some(b)
    })
    .await;
    assert_eq!(sample(&body, r#"torii_events_received_total{outcome="accepted"}"#), Some(2.0), "{body}");
    assert_eq!(sample(&body, r#"torii_events_received_total{outcome="duplicate"}"#), Some(1.0), "{body}");
    assert!(sample(&body, "torii_req_seconds_count").is_some_and(|n| n >= 2.0), "{body}");
    assert!(sample(&body, r#"torii_store_saves_total{result="stored"}"#).is_some_and(|n| n >= 2.0), "{body}");
    assert!(sample(&body, r#"torii_connections{state="member"}"#).is_some_and(|n| n >= 1.0), "{body}");

    // Turned off, live.
    drop(c);
    t.edit_config(|c| c.replace(&format!("\n[metrics]\nlisten_addr = \"127.0.0.1:{port}\"\n"), ""));
    eventually(Duration::from_secs(15), "the metrics listener closed", || async {
        get(&url).await.is_none().then_some(())
    })
    .await;
}
