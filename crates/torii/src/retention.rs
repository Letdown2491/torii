//! Retention: regular events age out per kind once they pass their window,
//! except members' own events and the events members' bookmark, pin and
//! curation lists point at. Replaceable and addressable kinds are kept (one
//! version each), and so is anything outside the windows, DMs among them.
//! A global size cap, never past 90% of the store's map, prunes deeper when
//! the live data outgrows it, down to fetched events of any age, and
//! compaction gives freed pages back to the disk.
//!
//! Each pass walks a kind's whole tail below the cutoff through the kind
//! index, which carries each event's author, so exempt events cost an index
//! read, not an event read. Go keeps a per-kind floor and stops there instead,
//! which never reaches an old event a client uploads behind more than a page
//! of kept ones. Without a floor that can't happen.
//!
//! Ids from members' private lists, which the dashboard decrypts and hands
//! over, are kept too, and so are comments on members' articles.
//!
//! NIP-40-expired events are never served, and each pass deletes them
//! (`sweep_expired`), whatever their window. Expired deletion requests
//! (kind 5) stay, so what they deleted can't be stored again.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use nostr::prelude::*;
use torii_store::Cursor;

use crate::AppState;
use crate::config::Config;
use crate::scope::View;

const PAGE: usize = 1000;
const LIST_SCAN_CAP: usize = 4096;
const COMPACT_EVERY: Duration = Duration::from_secs(2 * 3600);
/// Don't compact files smaller than this.
const COMPACT_FLOOR: u64 = 256 << 20;
/// Compact once at least this share of the file is free pages.
const COMPACT_FREE: f64 = 0.5;
const DAY: u64 = 86_400;
/// How often to check the store's size between passes.
const SIZE_CHECK: Duration = Duration::from_secs(5);

/// Prune at startup, then every `gc_interval_minutes`, and as soon as the
/// store passes its size cap. Every few seconds the store is measured, which
/// also stops or resumes storing fetched events near the map's end.
pub async fn run(state: Arc<AppState>) {
    loop {
        let s = state.clone();
        let cfg = state.config();
        let every = Duration::from_secs(cfg.retention.gc_interval_minutes * 60);
        let limit = cfg.prune_above_bytes(state.view.map_bytes());
        let protected = s.personal.protected_ids();
        match tokio::task::spawn_blocking(move || {
            let r = pass(&s.view, &cfg, &protected);
            // Thread context pointing at events that are gone only uses up
            // the per-member cap.
            let gone = s.view.prune_threads();
            if gone > 0 {
                tracing::info!("gc: dropped {gone} thread-context ids whose events are gone");
            }
            r
        })
        .await
        {
            Ok(Ok(n)) if n > 0 => tracing::info!("gc: pruned {n} aged-out events"),
            Ok(Err(e)) => tracing::warn!("gc: pass failed: {e}"),
            _ => {}
        }
        // A pass that couldn't get under the cap isn't retried by size: the
        // next one comes on schedule, or when something wakes it.
        let mut by_size = state.view.check_size().is_ok_and(|used| used <= limit);
        let due = tokio::time::Instant::now() + every;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(due) => break,
                _ = state.wake.gc.notified() => break,
                _ = tokio::time::sleep(SIZE_CHECK) => {
                    let over = state.view.check_size().is_ok_and(|used| used > limit);
                    if over && by_size {
                        break;
                    }
                    by_size |= !over;
                }
            }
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
                tracing::info!("store: compacted {} MB to {} MB", before >> 20, after >> 20)
            }
            Ok(Err(e)) => tracing::warn!("store: compaction failed: {e}"),
            _ => {}
        }
        tokio::time::sleep(COMPACT_EVERY).await;
    }
}

/// One prune pass. Returns how many events it deleted.
/// `protected` holds ids from members' private lists, which only the
/// dashboard can read.
pub fn pass(view: &View, cfg: &Config, protected: &HashSet<EventId>) -> torii_store::Result<usize> {
    pass_under(
        view,
        cfg,
        protected,
        cfg.prune_above_bytes(view.map_bytes()),
    )
}

/// [`pass`], pruning by size above `limit` bytes.
fn pass_under(
    view: &View,
    cfg: &Config,
    protected: &HashSet<EventId>,
    limit: u64,
) -> torii_store::Result<usize> {
    let members = cfg.member_keys();
    let exempt: HashSet<PublicKey> = members.iter().copied().collect();
    let (mut listed, capped) =
        view.listed_ids(&members, &crate::kinds::CONTENT_LISTS, LIST_SCAN_CAP)?;
    listed.extend(protected.iter().copied());
    if capped {
        tracing::warn!(
            "gc: read the first {LIST_SCAN_CAP} member lists only; some listed events may age out"
        );
    }
    let now = Timestamp::now().as_secs();
    let expired = view.sweep_expired(now)?;
    if expired > 0 {
        tracing::info!("gc: deleted {expired} expired events (NIP-40)");
    }
    let windows = cfg.retention_windows();
    let mut deleted = 0;
    for (kind, days) in &windows {
        let cutoff = Timestamp::from(now.saturating_sub(days * DAY));
        deleted += prune(view, Kind::from(*kind), cutoff, &exempt, &listed)?;
    }

    // The size cap: while the live data is over it, prune every windowed
    // kind deeper, halving the window each round down to nothing, so events
    // fetched for members go whatever their age.
    if view.used_bytes()? > limit {
        tracing::warn!(
            "gc: the store is over its {} MB size cap; pruning fetched events, oldest first, except members' own and listed ones",
            limit >> 20
        );
        let mut days = cfg.max_retention_days() / 2;
        loop {
            let cutoff = Timestamp::from(now.saturating_sub(days * DAY));
            for kind in windows.keys() {
                deleted += prune(view, Kind::from(*kind), cutoff, &exempt, &listed)?;
            }
            if days == 0 || view.used_bytes()? <= limit {
                break;
            }
            days /= 2;
        }
        if view.used_bytes()? > limit {
            tracing::warn!(
                "gc: the store is still over its size cap: what's left is members' own events, the events they list, and kinds that never age out. Raise map_size_gb or global_max_gb."
            );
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

    #[test]
    fn over_the_cap_fetched_events_go_whatever_their_age() {
        let dir = std::env::temp_dir().join(format!("torii-gc-cap-{}", std::process::id()));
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
        let store = torii_store::Store::open(&dir.join("store"), 1 << 28).unwrap();
        let view = View::new(store, Access::new(cfg.member_keys()), 500, false);
        let now = Timestamp::now().as_secs();
        let note = |k: &Keys, secs_ago: u64| {
            EventBuilder::new(Kind::TextNote, "y".repeat(1500))
                .custom_created_at(Timestamp::from(now - secs_ago))
                .finalize(k)
                .unwrap()
        };
        // All inside the 30-day window: age alone prunes nothing.
        for i in 0..2000 {
            assert!(view.ingest(&note(&stranger, 60 + i)));
        }
        let mine: Vec<Event> = (0..50).map(|i| note(&member, 30 + i)).collect();
        for ev in &mine {
            assert!(view.ingest(ev));
        }
        assert_eq!(pass(&view, &cfg, &HashSet::new()).unwrap(), 0);
        let limit = view.used_bytes().unwrap() / 2;
        let n = pass_under(&view, &cfg, &HashSet::new(), limit).unwrap();
        assert!(n > 0);
        assert!(view.used_bytes().unwrap() <= limit, "still over the cap");
        let left = view
            .retention_page(Kind::TextNote, Cursor::Until(Timestamp::now()), 5000)
            .unwrap();
        for ev in &mine {
            assert!(
                left.iter().any(|s| s.id == ev.id),
                "a member's note was pruned"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_cap_never_reaches_the_map() {
        let mut cfg: Config = toml::from_str("").unwrap();
        cfg.retention.global_max_gb = 10;
        assert_eq!(cfg.prune_above_bytes(10 << 30), (10u64 << 30) / 10 * 9);
        assert_eq!(cfg.prune_above_bytes(16 << 30), 10 << 30);
        cfg.retention.global_max_gb = 0;
        assert_eq!(cfg.prune_above_bytes(16 << 30), (16u64 << 30) / 10 * 9);
        cfg.map_size_gb = 10;
        cfg.retention.global_max_gb = 12;
        assert!(cfg.cap_warning().is_some());
        cfg.retention.global_max_gb = 10;
        assert!(cfg.cap_warning().is_some(), "a cap equal to the map");
        cfg.retention.global_max_gb = 9;
        assert!(cfg.cap_warning().is_none());
        cfg.retention.global_max_gb = 0;
        assert!(cfg.cap_warning().is_none(), "no cap");
    }

    #[test]
    fn near_the_end_of_the_map_fetched_events_are_dropped() {
        let dir = std::env::temp_dir().join(format!("torii-gc-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = torii_store::Store::open(&dir.join("store"), 1 << 20).unwrap();
        let view = View::new(store, Access::new([]), 500, false);
        let k = Keys::generate();
        let note = |i: u64| {
            EventBuilder::new(Kind::TextNote, "z".repeat(2000))
                .custom_created_at(Timestamp::from(1_700_000_000 + i))
                .finalize(&k)
                .unwrap()
        };
        let mut i = 0;
        while view.check_size().unwrap()
            <= (view.map_bytes() as f64 * crate::scope::FETCH_STOP) as u64
        {
            if !view.ingest(&note(i)) {
                break;
            }
            i += 1;
            assert!(i < 10_000);
        }
        assert!(
            !view.ingest(&note(i + 1)),
            "a fetched event was stored past the stop"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn thread_context_for_events_that_are_gone_is_dropped() {
        let dir = std::env::temp_dir().join(format!("torii-gc-threads-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let member = Keys::generate();
        let store = torii_store::Store::open(&dir.join("store"), 1 << 26).unwrap();
        let view = View::new(store, Access::new([member.public_key()]), 500, false);
        let stranger = Keys::generate();
        let kept = EventBuilder::new(Kind::TextNote, "kept")
            .finalize(&stranger)
            .unwrap();
        let gone = EventBuilder::new(Kind::TextNote, "gone")
            .finalize(&stranger)
            .unwrap();
        assert!(view.ingest(&kept) && view.ingest(&gone));
        view.allow_thread(member.public_key(), &[kept.id, gone.id]);
        assert_eq!(view.prune_threads(), 0);
        view.delete_ids(&[gone.id]).unwrap();
        assert_eq!(view.prune_threads(), 1);
        let json = String::from_utf8(view.threads_json_if_changed().unwrap()).unwrap();
        assert!(
            json.contains(&kept.id.to_hex()) && !json.contains(&gone.id.to_hex()),
            "{json}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expired_events_are_swept_whoever_wrote_them() {
        let dir = std::env::temp_dir().join(format!("torii-gc-expired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let member = Keys::generate();
        let store = torii_store::Store::open(&dir, 1 << 26).unwrap();
        let view = View::new(store, Access::new([member.public_key()]), 500, false);
        let now = Timestamp::now().as_secs();
        let note = |k: &Keys, expires: Option<u64>| {
            let tags: Vec<Tag> = expires
                .map(|t| Tag::expiration(Timestamp::from(t)))
                .into_iter()
                .collect();
            EventBuilder::new(Kind::TextNote, "hi")
                .tags(tags)
                .finalize(k)
                .unwrap()
        };
        let evs = [
            note(&Keys::generate(), Some(now + 100)),
            note(&member, Some(now + 100)),
            note(&member, Some(now + 10_000)),
            note(&member, None),
        ];
        for ev in &evs {
            assert!(view.ingest(ev));
        }
        assert_eq!(
            view.sweep_expired(now).unwrap(),
            0,
            "nothing has expired yet"
        );
        assert_eq!(view.count_kind(1), 4);
        assert_eq!(view.sweep_expired(now + 200).unwrap(), 2);
        assert!(!view.has(&evs[0].id) && !view.has(&evs[1].id));
        assert!(view.has(&evs[2].id) && view.has(&evs[3].id));
        assert_eq!(
            view.sweep_expired(now + 200).unwrap(),
            0,
            "a second sweep found more"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A deletion request that carries an expiration is what keeps what it
    /// deleted from being stored again, so the sweep leaves it.
    #[test]
    fn expired_deletions_stay_and_keep_their_events_out() {
        let dir = std::env::temp_dir().join(format!("torii-gc-tomb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let alice = Keys::generate();
        let store = torii_store::Store::open(&dir, 1 << 26).unwrap();
        let view = View::new(store, Access::new([alice.public_key()]), 500, false);
        let now = Timestamp::now().as_secs();
        let note = EventBuilder::new(Kind::TextNote, "oops")
            .finalize(&alice)
            .unwrap();
        let article = EventBuilder::new(Kind::from(30023), "draft")
            .tag(Tag::identifier("post"))
            .finalize(&alice)
            .unwrap();
        let coord = format!("30023:{}:post", alice.public_key().to_hex());
        let expires = Tag::expiration(Timestamp::from(now + 100));
        let by_id = EventBuilder::new(Kind::EventDeletion, "")
            .tags([Tag::event(note.id), expires.clone()])
            .finalize(&alice)
            .unwrap();
        let by_address = EventBuilder::new(Kind::EventDeletion, "")
            .tags([Tag::parse(["a", coord.as_str()]).unwrap(), expires])
            .finalize(&alice)
            .unwrap();
        for ev in [&note, &article, &by_id, &by_address] {
            assert!(view.ingest(ev));
        }
        assert!(!view.has(&note.id) && !view.has(&article.id));
        assert_eq!(
            view.sweep_expired(now + 200).unwrap(),
            0,
            "a deletion was swept"
        );
        assert!(view.has(&by_id.id) && view.has(&by_address.id));
        // Brought back by a re-broadcast or an import: still refused.
        view.ingest(&note);
        view.ingest(&article);
        assert!(!view.has(&note.id), "a deleted note came back");
        assert!(!view.has(&article.id), "a deleted article came back");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
