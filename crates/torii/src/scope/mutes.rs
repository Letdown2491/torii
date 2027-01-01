//! Members' mute lists (NIP-51 kind 10000). A muted account's posts,
//! replies, reactions and the rest are hidden from that member, live and
//! stored, whether or not the web-of-trust filter is on. Each member's mutes
//! are their own: one member's list never hides anything from another.
//!
//! The public `p` tags come from the member's newest kind 10000 in the
//! store. The private ones are encrypted to the member, so torii can't read
//! them: the dashboard decrypts them with the member's signer and hands over
//! the keys (see `personal.rs`), as it does for private bookmarks.

use super::*;
use crate::util::Shared as _;

use crate::kinds::MUTE_LIST;

/// The most muted keys kept per member, public and private each.
const MAX_MUTES_PER_MEMBER: usize = 10_000;

/// A member's mutes: from their newest public list, and from the dashboard's
/// last decrypt of its private part.
#[derive(Default)]
pub(super) struct Mutes {
    at: Option<Timestamp>,
    public: HashSet<PublicKey>,
    private: HashSet<PublicKey>,
}

/// Kinds a mute doesn't hide: the account's profile, follow list,
/// deletions and replaceable lists. Clients need them to show who an
/// account is, even a muted one, and none of them lands in a feed.
fn mute_exempt(k: u16) -> bool {
    matches!(k, 0 | 3 | 5) || (10000..20000).contains(&k)
}

impl View {
    /// Whether `member` muted `author`.
    pub(super) fn muted(&self, member: &PublicKey, author: &PublicKey) -> bool {
        self.mutes
            .reading()
            .get(member)
            .is_some_and(|m| m.public.contains(author) || m.private.contains(author))
    }

    /// Whether a mute hides `author`'s events of kind `k` from `member`.
    /// Their own events never are.
    pub(super) fn mute_hides(&self, member: &PublicKey, author: &PublicKey, k: u16) -> bool {
        author != member && !mute_exempt(k) && self.muted(member, author)
    }

    /// Load members' mute lists from the store (at startup, and when the
    /// members change).
    pub fn load_mutes(&self) {
        let members = self.access.list();
        if members.is_empty() {
            return;
        }
        let f = Filter::new().authors(members).kind(Kind::from(MUTE_LIST));
        match self.store.query(&f, usize::MAX, |_, _| true) {
            Ok(lists) => lists.iter().for_each(|ev| self.note_mutes(ev)),
            Err(e) => tracing::warn!("store: loading mute lists: {e}"),
        }
    }

    /// Record a kind 10000 if it's a member's and newer than what we have.
    pub(super) fn note_mutes(&self, ev: &Event) {
        if ev.kind.as_u16() != MUTE_LIST || self.access.admit(ev.pubkey).is_none() {
            return;
        }
        let mut all = self.mutes.writing();
        let m = all.entry(ev.pubkey).or_default();
        if m.at.is_some_and(|at| at >= ev.created_at) {
            return;
        }
        m.at = Some(ev.created_at);
        m.public = ev.tags.public_keys().take(MAX_MUTES_PER_MEMBER).collect();
        drop(all);
        self.forget_stats(Some(&ev.pubkey));
    }

    /// Replace a member's private mutes with the keys the dashboard
    /// decrypted.
    pub fn set_private_mutes(&self, member: PublicKey, keys: impl IntoIterator<Item = PublicKey>) {
        self.change_private_mutes(member, keys);
        self.forget_stats(Some(&member));
    }

    fn change_private_mutes(&self, member: PublicKey, keys: impl IntoIterator<Item = PublicKey>) {
        let keys: HashSet<PublicKey> = keys.into_iter().take(MAX_MUTES_PER_MEMBER).collect();
        let mut all = self.mutes.writing();
        if keys.is_empty() {
            if let Some(m) = all.get_mut(&member) {
                m.private.clear();
            }
            return;
        }
        all.entry(member).or_default().private = keys;
    }

    /// Drop the mutes of accounts that are no longer members.
    pub(super) fn keep_mutes_of(&self, keep: &HashSet<PublicKey>) {
        self.mutes.writing().retain(|pk, _| keep.contains(pk));
    }

    /// How many accounts a member has muted, public and private together.
    pub fn mute_count(&self, member: &PublicKey) -> usize {
        self.mutes
            .reading()
            .get(member)
            .map_or(0, |m| m.public.union(&m.private).count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_and_lists_stay_visible() {
        for k in [0, 3, 5, 10000, 10002, 10050] {
            assert!(mute_exempt(k), "{k}");
        }
        for k in [1, 6, 7, 16, 1111, 9735, 9802, 30023, 20] {
            assert!(!mute_exempt(k), "{k}");
        }
    }
}
