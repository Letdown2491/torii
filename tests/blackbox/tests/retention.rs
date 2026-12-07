//! Retention: other people's regular events age out per kind tier, while a
//! member's own events, replaceable events and DMs are kept.

use std::time::Duration;

use serde_json::json;
use torii_blackbox::*;

/// Member A following F, with a 30-day tier for kind 1.
async fn world() -> (Torii, Keys, Keys, FakeRelay) {
    let (a, f) = (Keys::generate(), Keys::generate());
    let disc = FakeRelay::start().await;
    disc.seed(&follow_list(&a, &[&f]));
    let mut cfg = ToriiConfig::members(&[&a]).discovery(&[&disc.url]);
    cfg.retention_tiers = Some(vec![(30, vec![1])]);
    cfg.retention_default_days = Some(90);
    (Torii::start(cfg).await, a, f, disc)
}

#[tokio::test]
async fn events_age_out_when_they_cross_their_window() {
    let (mut t, a, f, _disc) = world().await;
    // 15 seconds short of the 30-day window: kept now, due by the next pass.
    let edge = event_at(&f, 1, "F, about to age out", &[], days_ago(30) + 15);
    let recent = event_at(&f, 1, "F, 5 days ago", &[], days_ago(5));
    let profile = event_at(&f, 0, r#"{"name":"f"}"#, &[], days_ago(400));
    let a_hex = pk(&a);
    let a_old = event_at(&a, 1, "A, 400 days ago", &[], days_ago(400));
    let dm_old = event_at(&Keys::generate(), 1059, "opaque", &[&["p", &a_hex]], days_ago(400));
    let (eid, rid) = (edge.id.to_hex(), recent.id.to_hex());
    {
        let mut ca = t.authed(&a).await;
        for e in [&edge, &recent, &profile, &a_old, &dm_old] {
            ca.publish_ok(e).await;
        }
        ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's notes readable before ageing", |got| {
            has_id(got, &eid) && has_id(got, &rid)
        })
        .await;
    }

    // Let the edge note cross its window, then restart: a pass runs at startup.
    tokio::time::sleep(Duration::from_secs(17)).await;
    t.restart().await;
    let mut ca = t.authed(&a).await;
    // F's notes are only readable once A's follows resolve again, and the
    // startup pass runs in the background: wait for both.
    let got = ca
        .query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's aged-out note pruned, F's recent one kept", |got| {
            has_id(got, &rid) && !has_id(got, &eid)
        })
        .await;
    assert!(has_id(&got, &profile.id.to_hex()), "a replaceable profile was age-pruned");

    let mine = ca.query(json!({"authors": [a_hex.clone()]})).await;
    assert!(has_id(&mine, &a_old.id.to_hex()), "a member's own 400-day-old note was pruned");
    let dms = ca.query(json!({"kinds": [1059], "#p": [a_hex]})).await;
    assert!(has_id(&dms, &dm_old.id.to_hex()), "a member's old DM was pruned");
}

/// Known gap in Go 0.38. Each pass remembers a per-kind floor (the last
/// cutoff) and stops paging once it passes it, on the assumption that only the
/// dashboard import can insert events older than their window (and import resets
/// the floor). A client can too, by publishing someone else's old event. With a
/// small store the pass's first page still reaches it, but behind more than one
/// page (1000) of kept events, such as a member's own archive, it is never
/// pruned. Run with `--ignored` to check a fix.
#[tokio::test]
#[ignore = "known gap in Go 0.38: an old event uploaded by a client behind a large archive is never pruned"]
async fn old_uploads_behind_a_large_archive_are_pruned() {
    let (mut t, a, f, _disc) = world().await;
    let old = event_at(&f, 1, "F, 40 days ago", &[], days_ago(40));
    let recent = event_at(&f, 1, "F, 5 days ago", &[], days_ago(5));
    {
        let mut ca = t.authed(&a).await;
        // 1100 of A's own notes from 35 days ago: exempt from pruning, and
        // between the cutoff and F's old note.
        for i in 0..1100 {
            ca.publish_ok(&event_at(&a, 1, &format!("archive {i}"), &[], days_ago(35) - i)).await;
        }
        ca.publish_ok(&old).await;
        ca.publish_ok(&recent).await;
    }
    // Restart in a later second than the first pass, so the new cutoff is past
    // the floor that pass saved and this pass actually scans.
    tokio::time::sleep(Duration::from_secs(2)).await;
    t.restart().await;
    let mut ca = t.authed(&a).await;
    let (oid, rid) = (old.id.to_hex(), recent.id.to_hex());
    ca.query_until(json!({"authors": [pk(&f)]}), ROUTE, "F's 40-day-old upload pruned under a 30-day tier", |got| {
        has_id(got, &rid) && !has_id(got, &oid)
    })
    .await;
}
