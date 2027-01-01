//! NIP-11 relay information and the health endpoint.

use torii_blackbox::http::{healthz, nip11};
use torii_blackbox::*;

#[tokio::test]
async fn healthz_answers_ok() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    assert_eq!(healthz(&t).await, 200);
}

/// `torii -health` is the container health check: it asks the running
/// relay's /healthz and exits 0, or 1 when nothing answers.
#[tokio::test]
async fn the_health_flag_probes_the_running_relay() {
    let a = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    assert!(t.health_check().await, "-health failed against a running torii");
    t.shut_down().await;
    assert!(!t.health_check().await, "-health passed with torii stopped");
}

#[tokio::test]
async fn nip11_advertises_a_private_relay() {
    let a = Keys::generate();
    let mut cfg = ToriiConfig::members(&[&a]);
    cfg.max_query_limit = 123;
    cfg.relay_info = vec![r#"contact = "ops@example.org""#.into(), r#"icon = "https://example.org/icon.png""#.into()];
    let t = Torii::start(cfg).await;
    let info = nip11(&t).await;

    assert_eq!(info["name"], "torii-blackbox");
    assert_eq!(info["contact"], "ops@example.org", "{info}");
    assert_eq!(info["icon"], "https://example.org/icon.png", "{info}");
    let lim = &info["limitation"];
    assert_eq!(lim["auth_required"], true, "reads must be advertised as auth-gated: {info}");
    assert_eq!(lim["restricted_writes"], true, "writes must be advertised as restricted: {info}");
    assert_eq!(lim["max_limit"], 123, "max_limit must reflect max_query_limit: {info}");

    let nips: Vec<u64> = info["supported_nips"].as_array().expect("supported_nips").iter().filter_map(|n| n.as_u64()).collect();
    // Exactly these: a NIP added or dropped should be a deliberate change here too.
    assert_eq!(nips, [1, 9, 11, 40, 42, 45, 62, 67, 70, 77, 86], "supported_nips changed");
    // torii is not a search relay; advertising NIP-50 would make clients send it queries it can't answer.
    assert!(!nips.contains(&50), "NIP-50 must not be advertised");
}

/// A hand edit to the config applies without a restart: a member added by
/// hand gets in, and NIP-11 shows the new name. A broken edit keeps the
/// settings in effect.
#[tokio::test]
async fn hand_edits_to_the_config_apply_live() {
    let (a, b) = (Keys::generate(), Keys::generate());
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    let mut cb = t.authed(&b).await;
    match cb.req(vec![serde_json::json!({"kinds": [1]})]).await.unwrap() {
        Query::Closed(m) => assert!(m.starts_with("restricted:"), "{m}"),
        Query::Events(_) => panic!("a non-member was served"),
    }

    // A broken edit: torii carries on as it was.
    let good = std::fs::read_to_string(t.config_path()).unwrap();
    std::fs::write(t.config_path(), format!("{good}\nmax_query_limit = [\n")).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(nip11(&t).await["name"], "torii-blackbox");
    let mut ca = t.authed(&a).await;
    ca.publish_ok(&event(&a, 1, "still here", &[])).await;

    let edited = good.replace("name = \"torii-blackbox\"", "name = \"renamed by hand\"")
        + &format!("\n[[members]]\npubkey = \"{}\"\ningest = false\n", pk(&b));
    std::fs::write(t.config_path(), edited).unwrap();
    eventually(std::time::Duration::from_secs(10), "the hand edit to apply", || async {
        (nip11(&t).await["name"] == "renamed by hand").then_some(())
    })
    .await;
    let mut cb = t.authed(&b).await;
    match cb.req(vec![serde_json::json!({"kinds": [1]})]).await.unwrap() {
        Query::Events(_) => {}
        Query::Closed(m) => panic!("a member added by hand was refused: {m}"),
    }
}
