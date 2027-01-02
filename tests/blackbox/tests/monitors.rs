//! Relay monitors (NIP-66, #25): torii skips a follow's relay that every
//! trusted monitor reports offline, ignores monitors it doesn't trust, and
//! never skips a member's own relays.

use std::time::Duration;

use serde_json::{json, Value};
use torii_blackbox::dashboard::Dash;
use torii_blackbox::*;

/// A monitor's kind 30166 report on `url`, `age` seconds old.
fn report(monitor: &Keys, url: &str, age: u64, rtt_open: Option<&str>) -> Event {
    let d = ["d", url];
    let rtt = ["rtt-open", rtt_open.unwrap_or_default()];
    let mut tags: Vec<&[&str]> = vec![&d, &["n", "clearnet"]];
    if rtt_open.is_some() {
        tags.push(&rtt);
    }
    event_at(monitor, 30166, "", &tags, now() - age)
}

/// A monitor's kind 10166 announcement: hourly, checking connections.
fn announce(monitor: &Keys) -> Event {
    event(monitor, 10166, "", &[&["frequency", "3600"], &["c", "open"], &["c", "nip11"]])
}

fn asked_for(relay: &FakeRelay, who: &Keys) -> bool {
    let hex = json!(pk(who));
    relay.reqs().iter().any(|r| r["authors"].as_array().is_some_and(|a| a.contains(&hex)))
}

#[tokio::test]
async fn a_relay_trusted_monitors_report_offline_is_not_dialled() {
    // M follows F1, whose only relay X the trusted monitor has stopped
    // reporting on, and F2, whose relay Y only an untrusted key calls
    // offline. M's own write relay Z is reported offline too, but is M's.
    let (m, f1, f2) = (Keys::generate(), Keys::generate(), Keys::generate());
    let (trusted, stranger) = (Keys::generate(), Keys::generate());
    let (disc, x, y, z) =
        (FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await, FakeRelay::start().await);
    disc.seed(&follow_list(&m, &[&f1, &f2]));
    disc.seed(&relay_list(&f1, &[&x.url], &[]));
    disc.seed(&relay_list(&f2, &[&y.url], &[]));
    disc.seed(&relay_list(&m, &[&z.url], &[]));
    x.seed(&event(&f1, 1, "on a relay the monitors call offline", &[]));
    let on_y = event(&f2, 1, "on a relay only a stranger calls offline", &[]);
    y.seed(&on_y);
    z.seed(&event(&m, 1, "M's own note", &[]));

    // The trusted monitor still publishes (Z's report is fresh), but its
    // report on X is two days old: it stopped seeing X. Its report on Z is
    // fresh with no round trip: it tried and failed. Monitors write the
    // URL with a trailing slash.
    disc.seed(&announce(&trusted));
    disc.seed(&report(&trusted, &format!("{}/", x.url), 2 * 86_400, Some("120")));
    disc.seed(&report(&trusted, &z.url, 60, None));
    // The stranger says Y is down and X is up: neither counts.
    disc.seed(&announce(&stranger));
    disc.seed(&report(&stranger, &y.url, 60, None));
    disc.seed(&report(&stranger, &x.url, 60, Some("50")));

    let t = Torii::start(ToriiConfig::members(&[&m]).owner(&m).discovery(&[&disc.url]).monitors(&[&trusted])).await;
    let mut c = t.authed(&m).await;
    let yid = on_y.id.to_hex();
    c.query_until(json!({"authors": [pk(&f2)]}), ROUTE, "F2's note from Y", |got| has_id(got, &yid)).await;
    eventually(ROUTE, "M's own write relay asked for M's notes", || async { asked_for(&z, &m).then_some(()) }).await;
    // F1 is looked for on the discovery relays instead.
    eventually(ROUTE, "F1 asked about on the discovery relay", || async { asked_for(&disc, &f1).then_some(()) }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(x.connections(), 0, "torii dialled a relay the trusted monitor reports offline");

    // Coverage says why F1 can't be read.
    let d = Dash::signed_in(&t, &m).await;
    let cov = d.get("/api/coverage").await.json();
    let reason = |who: &Keys| -> Option<String> {
        cov["named"]
            .as_array()?
            .iter()
            .find(|u| u["pubkey"] == pk(who))
            .map(|u| u["reason"].as_str().unwrap_or_default().to_string())
    };
    assert_eq!(reason(&f1).as_deref(), Some("monitors_offline"), "{cov}");
    assert_eq!(reason(&f2), None, "{cov}");

    // Sources shows the skipped relay, and the monitors' view beside
    // torii's numbers: Z is down by their account, yet read.
    let s = d.get("/api/stats").await.json();
    assert_eq!(s["monitors"]["skippedCount"], 1, "{s}");
    assert_eq!(s["monitors"]["skipped"], json!([x.url]), "{s}");
    let row = |url: &str| -> Value {
        s["relayRows"].as_array().unwrap().iter().find(|r| r["url"] == url).cloned().unwrap_or(Value::Null)
    };
    assert_eq!(row(&z.url)["mon"]["down"], 1, "{s}");
    assert_eq!(row(&y.url)["mon"], Value::Null, "an untrusted monitor's view is shown: {s}");

    // With the monitors taken out of the config, X is read again, live.
    t.edit_config(|cfg| cfg.lines().filter(|l| !l.starts_with("monitors")).collect::<Vec<_>>().join("\n"));
    eventually(Duration::from_secs(60), "X dialled once no monitor is trusted", || async { (x.connections() > 0).then_some(()) })
        .await;
    let s = d.get("/api/stats").await.json();
    assert!(s.get("monitors").is_none(), "{s}");
}
