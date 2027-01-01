//! Logging (#15): leveled lines with timestamps, `RUST_LOG` per module,
//! and JSON lines for log collectors.

use torii_blackbox::*;

fn with_env(mut cfg: ToriiConfig, k: &str, v: &str) -> ToriiConfig {
    cfg.env.push((k.into(), v.into()));
    cfg
}

#[tokio::test]
async fn lines_carry_a_level_and_debug_shows_only_when_asked() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a])).await;
    t.authed(&a).await;
    let log = t.wait_log("ingest: ", 1).await;
    let line = log.lines().find(|l| l.contains("ingest: ")).unwrap();
    assert!(line.contains(" INFO ") && line.starts_with("20"), "no timestamp or level: {line}");
    assert!(!log.contains("signed in as"), "a debug line showed at the default level");

    let t = Torii::start(with_env(ToriiConfig::members(&[&a]), "RUST_LOG", "info,torii::conn=debug")).await;
    t.authed(&a).await;
    let log = t.wait_log("signed in as", 1).await;
    let line = log.lines().find(|l| l.contains("signed in as")).unwrap();
    assert!(line.contains("DEBUG"), "{line}");
    assert!(!line.contains(&pk(&a)), "the whole key was logged: {line}");
}

#[tokio::test]
async fn json_lines_for_log_collectors() {
    let a = Keys::generate();
    let t = Torii::start(with_env(ToriiConfig::members(&[&a]), "TORII_LOG_FORMAT", "json")).await;
    let log = t.wait_log("ingest: ", 1).await;
    let line = log.lines().find(|l| l.contains("ingest: ")).unwrap();
    let v: serde_json::Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
    assert_eq!(v["level"], "INFO", "{v}");
    assert!(v["target"].as_str().is_some_and(|t| t.starts_with("torii")), "{v}");
    assert!(v["fields"]["message"].as_str().is_some_and(|m| m.starts_with("ingest: ")), "{v}");
}
