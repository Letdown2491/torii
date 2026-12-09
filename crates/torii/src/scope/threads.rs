//! Thread context: which conversations each member is in, so replies in
//! them reach the member even without a mention, capped and pruned.

use super::*;

impl View {
    /// Load Go torii's threads.json: member hex -> event id hex -> true.
    /// False if the file doesn't parse.
    pub fn load_threads(&self, json: &[u8]) -> bool {
        let Ok(raw) = serde_json::from_slice::<HashMap<String, HashMap<String, bool>>>(json) else {
            return false;
        };
        let mut t = self.threads.write().unwrap();
        for (member, ids) in raw {
            if let Ok(m) = PublicKey::from_hex(&member) {
                let set: HashSet<EventId> = ids
                    .keys()
                    .filter_map(|h| EventId::from_hex(h).ok())
                    .collect();
                t.insert(m, std::sync::Arc::new(set));
            }
        }
        true
    }

    /// The thread context to save, if it changed since the last call.
    pub fn threads_json_if_changed(&self) -> Option<Vec<u8>> {
        if !self
            .threads_dirty
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        let raw: HashMap<String, HashMap<String, bool>> = self
            .threads
            .read()
            .unwrap()
            .iter()
            .map(|(m, ids)| (m.to_hex(), ids.iter().map(|i| (i.to_hex(), true)).collect()))
            .collect();
        serde_json::to_vec(&raw).ok()
    }

    /// Make `ids` readable to `member` as context of a conversation they're
    /// in. Past the per-member cap, the rest stay unreadable.
    pub fn allow_thread(&self, member: PublicKey, ids: &[EventId]) {
        if ids.is_empty() {
            return;
        }
        let mut all = self.threads.write().unwrap();
        // Copied only if a reader still holds the old snapshot.
        let set = std::sync::Arc::make_mut(all.entry(member).or_default());
        let before = set.len();
        let mut capped = false;
        for id in ids {
            if set.len() >= MAX_THREAD_IDS_PER_MEMBER && !set.contains(id) {
                capped = true;
                break;
            }
            set.insert(*id);
        }
        if set.len() != before {
            self.threads_dirty
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if capped {
            eprintln!(
                "thread: member {} at thread-context cap ({MAX_THREAD_IDS_PER_MEMBER}); older threads stay inbox-only",
                &member.to_hex()[..8]
            );
        }
    }

    /// Drop thread-context ids whose events are gone (pruned or deleted), so
    /// the per-member cap holds live conversations, not history. Returns how
    /// many went.
    pub fn prune_threads(&self) -> usize {
        let snapshot: Vec<(PublicKey, Vec<EventId>)> = self
            .threads
            .read()
            .unwrap()
            .iter()
            .map(|(pk, s)| (*pk, s.iter().copied().collect()))
            .collect();
        let mut dropped = 0;
        for (pk, mut ids) in snapshot {
            let had = ids.len();
            if self.store.retain_stored(&mut ids).is_err() || ids.len() == had {
                continue;
            }
            let keep: HashSet<EventId> = ids.into_iter().collect();
            let mut all = self.threads.write().unwrap();
            if let Some(s) = all.get_mut(&pk) {
                // Ids granted meanwhile are kept: only those checked and gone
                // are dropped.
                let set = std::sync::Arc::make_mut(s);
                let n = set.len();
                set.retain(|id| keep.contains(id) || self.store.get(id).ok().flatten().is_some());
                dropped += n - set.len();
            }
        }
        if dropped > 0 {
            self.threads_dirty
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        dropped
    }

    pub(super) fn in_thread(&self, m: &Member, id: &EventId) -> bool {
        self.threads
            .read()
            .unwrap()
            .get(&m.pubkey())
            .is_some_and(|s| s.contains(id))
    }
}
