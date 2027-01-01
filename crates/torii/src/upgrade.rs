//! Moving torii 0.38's events into this store, once, on the first start.
//!
//! 0.38 kept events in `data_dir/events`; this build keeps them in
//! `data_dir/store`. While the old folder exists and the move hasn't
//! finished, startup reads it in batches, checks each event's id and
//! signature, and saves it through the store (which keeps the newest version
//! of replaceable events). Expired events stay behind. Progress is saved
//! after every batch in `data_dir/upgrade-0.38.json`, so a restart picks up
//! where the last one stopped; saving an event twice does nothing. The old
//! folder is left for the owner to delete.

use std::path::{Path, PathBuf};
use std::time::Instant;

use nostr::prelude::Timestamp;
use serde::{Deserialize, Serialize};
use torii_store::Store;
use torii_store::legacy::Legacy;

/// 0.38's store, inside the data dir.
pub const OLD_DIR: &str = "events";
const PROGRESS: &str = "upgrade-0.38.json";
/// Events per transaction: few commits, and enough per batch to spread the
/// signature checks over every core.
const BATCH: usize = 5_000;
/// The new store needs about as much room as the old one; this leaves a margin.
const ROOM: f64 = 1.2;

/// How far the move has got, as saved between starts.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Progress {
    /// The next 0.38 serial to read.
    pub next: u32,
    pub done: bool,
    /// Events saved into the new store (or already there).
    pub moved: u64,
    /// Expired events left behind.
    pub expired: u64,
    /// Records that didn't decode or failed their signature check.
    pub unreadable: u64,
    /// Set when a start skipped the move for lack of disk space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_of_disk: Option<String>,
    /// Why the last attempt stopped, if it failed partway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Events the new store refused one by one (not for lack of room).
    #[serde(default)]
    pub failed: u64,
    /// The serial a read failed at, and how many starts in a row it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stuck: Option<(u32, u32)>,
}

/// Starts in a row a read may fail at one serial before that record is
/// skipped (and counted as unreadable).
const STUCK_STARTS: u32 = 3;

fn progress_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PROGRESS)
}

/// The saved progress, if a move ever started.
pub fn progress(data_dir: &Path) -> Option<Progress> {
    serde_json::from_slice(&std::fs::read(progress_path(data_dir)).ok()?).ok()
}

fn save_progress(data_dir: &Path, p: &Progress) -> std::io::Result<()> {
    let tmp = data_dir.join(format!("{PROGRESS}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(p).unwrap_or_default())?;
    std::fs::rename(tmp, progress_path(data_dir))
}

/// Whether there are 0.38 events still to move.
pub fn pending(data_dir: &Path) -> bool {
    Legacy::data_bytes(&data_dir.join(OLD_DIR)) > 0 && !progress(data_dir).is_some_and(|p| p.done)
}

/// What the owner's dashboard shows: the finished move while the old folder
/// is still there, or a move held up by disk space. None otherwise.
pub fn status(data_dir: &Path) -> Option<serde_json::Value> {
    let old = data_dir.join(OLD_DIR);
    let bytes = Legacy::data_bytes(&old);
    if bytes == 0 {
        return None;
    }
    let p = progress(data_dir)?;
    if !p.done && p.short_of_disk.is_none() && p.last_error.is_none() {
        return None;
    }
    Some(serde_json::json!({
        "done": p.done,
        "moved": p.moved,
        "expired": p.expired,
        "unreadable": p.unreadable,
        "failed": p.failed,
        "shortOfDisk": p.short_of_disk,
        "lastError": p.last_error,
        "oldBytes": bytes,
        "oldPath": old.display().to_string(),
    }))
}

/// Delete 0.38's store, once everything in it has moved. Returns the bytes
/// freed.
pub fn delete_old(data_dir: &Path) -> Result<u64, String> {
    if !progress(data_dir).is_some_and(|p| p.done) {
        return Err("0.38's events haven't all moved yet".into());
    }
    let old = data_dir.join(OLD_DIR);
    let bytes = Legacy::data_bytes(&old);
    std::fs::remove_dir_all(&old).map_err(|e| format!("can't delete {}: {e}", old.display()))?;
    tracing::info!(
        "upgrade: deleted 0.38's store ({}), freeing {} MB",
        old.display(),
        bytes >> 20
    );
    Ok(bytes)
}

/// Move what's left of 0.38's store into `store`. Blocking: run it before
/// torii serves. Errors leave the progress saved, for the next start.
pub fn run(store: &Store, data_dir: &Path) -> Result<Progress, String> {
    run_once(store, data_dir).inspect_err(|e| {
        // Saved for the dashboard: torii serves without the rest of the old
        // events, and the owner should know why.
        let mut p = progress(data_dir).unwrap_or_default();
        if p.short_of_disk.is_none() {
            p.last_error = Some(e.clone());
            let _ = save_progress(data_dir, &p);
        }
    })
}

fn run_once(store: &Store, data_dir: &Path) -> Result<Progress, String> {
    let old = data_dir.join(OLD_DIR);
    let mut p = progress(data_dir).unwrap_or_default();
    p.short_of_disk = None;
    p.last_error = None;
    let need = (Legacy::data_bytes(&old) as f64 * ROOM) as u64;
    let have = torii_store::available_bytes(data_dir).unwrap_or(u64::MAX);
    let need_now = need.saturating_sub(store.file_bytes().unwrap_or(0));
    if have < need_now {
        let why = format!(
            "needs about {} MB free, {} MB available",
            need_now >> 20,
            have >> 20
        );
        p.short_of_disk = Some(why.clone());
        let _ = save_progress(data_dir, &p);
        return Err(format!(
            "not enough disk space to move 0.38's events ({why}); starting without them, and trying again at the next start"
        ));
    }
    let legacy = Legacy::open(&old)
        .map_err(|e| format!("can't open 0.38's store in {}: {e}", old.display()))?;
    let total = legacy.len().unwrap_or(0);
    tracing::info!(
        "upgrade: moving {total} events from 0.38's store ({}) into {}; torii starts when this is done",
        old.display(),
        data_dir.join("store").display()
    );
    let started = Instant::now();
    let mut last_report = Instant::now();
    loop {
        let batch = match legacy.batch(p.next, BATCH) {
            Ok(b) => {
                p.stuck = None;
                b
            }
            Err(e) => {
                // The same record failing start after start would hold the
                // move up for good: after a few, skip it and say so.
                let tries = match p.stuck {
                    Some((at, n)) if at == p.next => n + 1,
                    _ => 1,
                };
                if tries >= STUCK_STARTS {
                    tracing::warn!(
                        "upgrade: skipping 0.38 record {} after {tries} failed reads ({e})",
                        p.next
                    );
                    p.unreadable += 1;
                    p.next += 1;
                    p.stuck = None;
                    save_progress(data_dir, &p)
                        .map_err(|e| format!("saving upgrade progress: {e}"))?;
                    continue;
                }
                p.stuck = Some((p.next, tries));
                let _ = save_progress(data_dir, &p);
                return Err(format!("reading 0.38's store at record {}: {e}", p.next));
            }
        };
        let now = Timestamp::now().as_secs();
        let (keep, gone): (Vec<_>, Vec<_>) = batch
            .events
            .into_iter()
            .partition(|ev| !torii_store::expired(ev, now));
        match store.save_many(&keep) {
            Ok(_) => p.moved += keep.len() as u64,
            // No room: stop, keep the place, and try again at the next start.
            Err(e) if e.is_full() => return Err(format!("saving 0.38's events: {e}")),
            // Something about one event: save them one by one, and count
            // (and name) the ones the store won't take.
            Err(_) => {
                for ev in &keep {
                    match store.save(ev) {
                        Ok(_) => p.moved += 1,
                        Err(e) if e.is_full() => return Err(format!("saving 0.38's events: {e}")),
                        Err(e) => {
                            tracing::warn!("upgrade: couldn't move event {}: {e}", ev.id);
                            p.failed += 1;
                        }
                    }
                }
            }
        }
        p.expired += gone.len() as u64;
        p.unreadable += batch.unreadable as u64;
        match batch.next {
            Some(n) => p.next = n,
            None => p.done = true,
        }
        save_progress(data_dir, &p).map_err(|e| format!("saving upgrade progress: {e}"))?;
        if p.done {
            break;
        }
        if last_report.elapsed().as_secs() >= 5 {
            let seen = p.moved + p.expired + p.unreadable;
            let rate = seen as f64 / started.elapsed().as_secs_f64().max(0.001);
            let left = total.saturating_sub(seen) as f64 / rate.max(1.0);
            tracing::info!(
                "upgrade: {seen} of {total} events read ({rate:.0}/s, about {left:.0} s to go)"
            );
            last_report = Instant::now();
        }
    }
    tracing::warn!(
        "upgrade: done in {:.0?}: {} events moved, {} expired ones left behind, {} unreadable, {} refused by the new store. {} can be deleted.",
        started.elapsed(),
        p.moved,
        p.expired,
        p.unreadable,
        p.failed,
        old.display()
    );
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Short of disk, the move is put off: torii starts without the old
    /// events, says why in the log and on the owner's dashboard, and leaves
    /// 0.38's store untouched for the next start.
    #[test]
    fn short_of_disk_puts_the_move_off_and_says_so() {
        let dir = std::env::temp_dir().join(format!("torii-upgrade-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let old = dir.join(OLD_DIR);
        std::fs::create_dir_all(&old).unwrap();
        // A sparse data.mdb far larger than any test disk: 8 TiB, within
        // ext4's 16 TiB file limit.
        const HUGE: u64 = 1 << 43;
        let f = std::fs::File::create(old.join("data.mdb")).unwrap();
        f.set_len(HUGE).unwrap();
        let store = Store::open(&dir.join("store"), 1 << 20).unwrap();

        let e = run(&store, &dir).unwrap_err();
        assert!(e.contains("not enough disk space"), "{e}");
        let note = status(&dir).expect("no dashboard note");
        assert!(
            note["shortOfDisk"]
                .as_str()
                .is_some_and(|w| w.contains("MB free")),
            "{note}"
        );
        assert_eq!(note["done"], false);
        assert_eq!(note["lastError"], serde_json::Value::Null, "{note}");
        assert_eq!(Legacy::data_bytes(&old), HUGE, "0.38's store was touched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
