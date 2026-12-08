//! Retention: regular events age out per kind once they pass their window,
//! except members' own events and the events members' bookmark, pin and
//! curation lists point at. Replaceable and addressable kinds are kept (one
//! version each), and so is anything outside the windows, DMs among them.
//! A global size cap prunes deeper when the live data outgrows it, and
//! compaction gives freed pages back to the disk.
//!
//! Each pass walks a kind's whole tail below the cutoff through the kind
//! index, which carries each event's author, so exempt events cost an index
//! read, not an event read. Go keeps a per-kind floor and stops there instead,
//! which never reaches an old event a client uploads behind more than a page
//! of kept ones. Without a floor that can't happen.
//!
//! Ids from members' private lists, which the dashboard decrypts and hands
//! over, are kept too.
//!
//! TODO(port): Go's kept comments on members' articles, deleting
//! NIP-40-expired events (they are already never served), a free-disk check
//! before compacting.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use nostr::prelude::*;
use torii_store::Cursor;

use crate::AppState;
use crate::config::Config;
use crate::scope::View;

const PAGE: usize = 1000;
/// Bookmark, pin and curation lists: what they point at is kept.
pub const CONTENT_LIST_KINDS: [u16; 7] = [10001, 10003, 30001, 30003, 30004, 30005, 30006];
const LIST_SCAN_CAP: usize = 4096;
const COMPACT_EVERY: Duration = Duration::from_secs(2 * 3600);
/// Don't compact files smaller than this.
const COMPACT_FLOOR: u64 = 256 << 20;
/// Compact once at least this share of the file is free pages.
const COMPACT_FREE: f64 = 0.5;
const DAY: u64 = 86_400;

/// Prune at startup, then every `gc_interval_minutes`.
pub async fn run(state: Arc<AppState>) {
    loop {
        let s = state.clone();
        let cfg = Config::load(&state.config_path).unwrap_or_else(|_| state.cfg.clone());
        let every = Duration::from_secs(cfg.retention.gc_interval_minutes * 60);
        let protected = s.personal.protected_ids();
        match tokio::task::spawn_blocking(move || pass(&s.view, &cfg, &protected)).await {
            Ok(Ok(n)) if n > 0 => eprintln!("gc: pruned {n} aged-out events"),
            Ok(Err(e)) => eprintln!("gc: pass failed: {e}"),
            _ => {}
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = state.wake.gc.notified() => {}
        }
    }
}

/// Compact when the store is mostly free pages: at startup, then every two
/// hours.
pub async fn compact_loop(state: Arc<AppState>) {
    loop {
        let s = state.clone();
        match tokio::task::spawn_blocking(move || s.view.compact(COMPACT_FLOOR, COMPACT_FREE)).await
        {
            Ok(Ok(Some((before, after)))) => {
                eprintln!("store: compacted {} MB to {} MB", before >> 20, after >> 20)
            }
            Ok(Err(e)) => eprintln!("store: compaction failed: {e}"),
            _ => {}
        }
        tokio::time::sleep(COMPACT_EVERY).await;
    }
}

/// One prune pass. Returns how many events it deleted.
/// `protected` holds ids from members' private lists, which only the
/// dashboard can read.
pub fn pass(view: &View, cfg: &Config, protected: &HashSet<EventId>) -> torii_store::Result<usize> {
    let members = cfg.member_keys();
    let exempt: HashSet<PublicKey> = members.iter().copied().collect();
    let (mut listed, capped) = view.listed_ids(&members, &CONTENT_LIST_KINDS, LIST_SCAN_CAP)?;
    listed.extend(protected.iter().copied());
    if capped {
        eprintln!(
            "gc: WARNING read the first {LIST_SCAN_CAP} member lists only; some listed events may age out"
        );
    }
    let windows = cfg.retention_windows();
    let now = Timestamp::now().as_secs();
    let mut deleted = 0;
    for (kind, days) in &windows {
        let cutoff = Timestamp::from(now.saturating_sub(days * DAY));
        deleted += prune(view, Kind::from(*kind), cutoff, &exempt, &listed)?;
    }

    // The size cap: if the live data is still over it, prune every windowed
    // kind back to half the longest window (at least a day).
    let cap = cfg.global_max_bytes();
    if cap > 0 && view.used_bytes()? > cap {
        let half = (cfg.max_retention_days() / 2).max(1);
        eprintln!(
            "gc: WARNING live data is over the {} GB cap; pruning everything older than {half} days except members' own and listed events",
            cfg.retention.global_max_gb
        );
        let cutoff = Timestamp::from(now.saturating_sub(half * DAY));
        for kind in windows.keys() {
            deleted += prune(view, Kind::from(*kind), cutoff, &exempt, &listed)?;
        }
    }
    Ok(deleted)
}

/// Delete `kind` events created at or before `cutoff`, except exempt
/// authors' and listed ones.
fn prune(
    view: &View,
    kind: Kind,
    cutoff: Timestamp,
    exempt: &HashSet<PublicKey>,
    listed: &HashSet<EventId>,
) -> torii_store::Result<usize> {
    let mut from = Cursor::Until(cutoff);
    let mut deleted = 0;
    loop {
        let page = view.retention_page(kind, from, PAGE)?;
        let Some(last) = page.last().copied() else {
            break;
        };
        let doomed: Vec<EventId> = page
            .iter()
            .filter(|s| !exempt.contains(&s.pubkey) && !listed.contains(&s.id))
            .map(|s| s.id)
            .collect();
        if !doomed.is_empty() {
            deleted += view.delete_ids(&doomed)?;
        }
        if page.len() < PAGE {
            break;
        }
        from = Cursor::After(last);
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Access;

    #[test]
    fn keeps_members_own_and_listed_events() {
        let dir = std::env::temp_dir().join(format!("torii-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (member, stranger) = (Keys::generate(), Keys::generate());
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[[members]]\npubkey = \"{}\"\n\n[[retention.tiers]]\ndays = 30\nkinds = [1]\n",
                member.public_key().to_hex()
            ),
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        let store = torii_store::Store::open(&dir.join("store"), 1 << 26).unwrap();
        let view = View::new(store, Access::new(cfg.member_keys()), 500, false);

        let at = |k: &Keys, days: u64, text: &str| {
            let ts = Timestamp::from(Timestamp::now().as_secs() - days * DAY);
            EventBuilder::new(Kind::TextNote, text)
                .custom_created_at(ts)
                .finalize(k)
                .unwrap()
        };
        let old = at(&stranger, 40, "old");
        let listed = at(&stranger, 40, "bookmarked");
        let recent = at(&stranger, 5, "recent");
        let own = at(&member, 400, "mine");
        let bookmarks = EventBuilder::new(Kind::from(10003), "")
            .tags([Tag::event(listed.id)])
            .finalize(&member)
            .unwrap();
        for ev in [&old, &listed, &recent, &own, &bookmarks] {
            assert!(view.ingest(ev));
        }
        let private = at(&stranger, 40, "privately bookmarked");
        assert!(view.ingest(&private));
        assert_eq!(pass(&view, &cfg, &HashSet::from([private.id])).unwrap(), 1);
        let kept = |id: EventId| {
            view.latest(old.pubkey, Kind::TextNote).is_some() && {
                let page = view
                    .retention_page(Kind::TextNote, Cursor::Until(Timestamp::now()), 100)
                    .unwrap();
                page.iter().any(|s| s.id == id)
            }
        };
        assert!(!kept(old.id), "the stranger's 40-day-old note survived");
        assert!(kept(listed.id), "a bookmarked note was pruned");
        assert!(kept(recent.id));
        assert!(kept(own.id), "a member's own note was pruned");
        assert!(kept(private.id), "a privately bookmarked note was pruned");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
