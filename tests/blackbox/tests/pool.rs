//! Upstream connections: torii keeps a connection to a relay open and reuses
//! it, rather than dialing for every event, and backs off from a relay that
//! keeps refusing it, rather than redialing it for every event.

use std::time::Duration;

use torii_blackbox::*;

#[tokio::test]
async fn connections_are_reused_and_dead_relays_are_left_alone() {
    let a = Keys::generate();
    let (disc, live) = (FakeRelay::start().await, FakeRelay::start().await);
    let dead = DeadRelay::start().await;
    disc.seed(&relay_list(&a, &[&live.url, &dead.url], &[]));
    let t = Torii::start(ToriiConfig::members(&[&a]).discovery(&[&disc.url])).await;
    let mut ca = t.authed(&a).await;

    let mut ids = Vec::new();
    for i in 0..6 {
        let note = event(&a, 1, &format!("note {i}"), &[]);
        ca.publish_ok(&note).await;
        ids.push(note.id.to_hex());
        let id = note.id.to_hex();
        eventually(ROUTE, "the note at A's live write relay", || async { live.got(&id).then_some(()) }).await;
    }
    // Let any last retries to the dead relay land before counting.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(live.connections() <= 2, "{} connections for 6 notes to one relay", live.connections());
    assert!(dead.attempts() <= 2, "a refusing relay was dialed {} times for 6 notes", dead.attempts());
}
