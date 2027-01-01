//! The kind sets torii's rules are written in, in one place. The dashboard
//! gets its names and groups from here too (in the page, as JSON).

/// NIP-04's encrypted direct message. Deprecated, but clients still send
/// it, and its tags name who talks to whom.
pub const NIP04_DM: u16 = 4;
/// NIP-59's gift wrap: a sealed DM, readable by its recipient alone.
pub const GIFT_WRAP: u16 = 1059;
/// NIP-59's ephemeral gift wrap: a DM for whoever is connected, never stored.
pub const EPHEMERAL_GIFT_WRAP: u16 = 21059;

pub fn is_gift_wrap(k: u16) -> bool {
    k == GIFT_WRAP || k == EPHEMERAL_GIFT_WRAP
}

/// Direct messages, of any kind.
pub fn is_dm(k: u16) -> bool {
    k == NIP04_DM || is_gift_wrap(k)
}

/// Kinds where a p-tag means "addressed to you": what a member's inbox holds,
/// and what the WoT filter judges. Zaps of every kind among them.
pub const INBOX: [u16; 8] = [1, 1111, 6, 16, 7, ZAP_RECEIPT, NUTZAP, SCRUPLE_ZAP];

pub fn is_inbox(k: u16) -> bool {
    INBOX.contains(&k)
}

/// Kinds private to their author: NIP-78 app data, NIP-37 drafts and their
/// checkpoints, and the private-relay list. Served to no one else, and never
/// republished.
pub const AUTHOR_ONLY: [u16; 5] = [78, 1234, 10013, 30078, 31234];

pub fn is_author_only(k: u16) -> bool {
    AUTHOR_ONLY.contains(&k)
}

/// Kinds only their author or their recipient may read, whoever else holds
/// the id.
pub fn is_private(k: u16) -> bool {
    is_dm(k) || is_author_only(k)
}

/// Notes and comments: the kinds that make up a thread.
pub fn is_threadable(k: u16) -> bool {
    matches!(k, 1 | 1111)
}

/// Kinds whose p-tags mean "tell this person": the outbox also sends them to
/// the tagged people's read relays. Follow lists, profiles and relay lists
/// carry p-tags too, but must not. Highlights (9802) tag the author of what
/// was highlighted, who should hear of it. Zap receipts (9735) are inbox
/// kinds but not here: the zapper's wallet service signs and sends them, so
/// they're never a member's to send.
pub fn is_notify(k: u16) -> bool {
    matches!(k, 1 | 1111 | 6 | 16 | 7 | 9802)
}

/// Reposts: kind 6 for notes, kind 16 for anything else.
pub fn is_repost(k: u16) -> bool {
    matches!(k, 6 | 16)
}

/// A repost whose content embeds a NIP-70 protected event. NIP-70 says a
/// repost of a protected event must not embed it, and relays should refuse
/// one that does: it would carry the event to relays its author never
/// chose. Only the embedded event's tags are read; an empty or unparseable
/// content embeds nothing.
pub fn embeds_protected(k: u16, content: &str) -> bool {
    if !is_repost(k) || !content.trim_start().starts_with('{') {
        return false;
    }
    let Ok(inner) = serde_json::from_str::<serde_json::Value>(content) else {
        return false;
    };
    inner["tags"].as_array().is_some_and(|tags| {
        tags.iter().any(|t| {
            t.as_array()
                .and_then(|t| t.first())
                .and_then(|v| v.as_str())
                == Some("-")
        })
    })
}

/// Lists whose entries are notes a member chose to keep: what they point at
/// is fetched and kept as long as the list names it.
pub const CONTENT_LISTS: [u16; 7] = [10001, 10003, 30001, 30003, 30004, 30005, 30006];

/// NIP-51's mute list.
pub const MUTE_LIST: u16 = 10000;

/// The lists whose private part the dashboard decrypts for torii: the
/// content lists, and the mute list.
pub const PRIVATE_LISTS: [u16; 8] = [10001, 10003, 30001, 30003, 30004, 30005, 30006, MUTE_LIST];

/// NIP-62's request to vanish.
pub const VANISH: u16 = 62;
/// NIP-57's zap receipt, signed by the recipient's wallet service.
pub const ZAP_RECEIPT: u16 = 9735;
/// NIP-61's nutzap: Cashu eCash for the recipient, signed by its sender.
pub const NUTZAP: u16 = 9321;
/// A Scruple eCash zap (nips#2579): the token itself, signed by its sender.
pub const SCRUPLE_ZAP: u16 = 9322;

/// Zaps that carry their money: eCash only the recipient's wallet can spend.
/// Signed by whoever sent them, unlike a zap receipt.
pub fn is_ecash_zap(k: u16) -> bool {
    matches!(k, NUTZAP | SCRUPLE_ZAP)
}

/// Zaps of any kind.
pub fn is_zap(k: u16) -> bool {
    k == ZAP_RECEIPT || is_ecash_zap(k)
}

/// What torii ingests when `[ingest] kinds` is empty.
pub const DEFAULT_INGEST: [u16; 19] = [
    0, 3, 10002, // profiles, follow lists, relay lists
    1,     // notes
    6, 16,   // reposts
    1111, // comments
    7, 9735, // reactions, zaps
    20,   // pictures
    21, 22, 34235, 34236, // videos
    9802,  // highlights
    1337,  // code
    30023, // articles
    30818, // wiki
    30402, // classifieds
];

/// The dashboard's three retention buckets.
pub const TIER_NOTES: [u16; 6] = [1, 6, 16, 1111, 7, 9735];
pub const TIER_MEDIA: [u16; 5] = [20, 21, 22, 34235, 34236];
pub const TIER_LONG: [u16; 5] = [9802, 1337, 30023, 30818, 30402];

/// Kinds the dashboard toggles together, as one switch.
pub const GROUPS: [(&str, &[u16]); 4] = [
    ("reposts", &[6, 16]),
    ("videos", &[21, 22, 34235, 34236]),
    (
        "git repo",
        &[1617, 1621, 1630, 1631, 1632, 1633, 30617, 30618],
    ),
    ("calendar", &[31922, 31923, 31924, 31925]),
];

/// What the dashboard calls each kind. Kinds in a group take its name.
const NAMES: [(u16, &str); 36] = [
    (0, "profiles"),
    (1, "notes"),
    (3, "follows"),
    (4, "legacy DMs"),
    (7, "reactions"),
    (20, "pictures"),
    (1059, "DMs"),
    (1063, "files"),
    (1111, "comments"),
    (1337, "code"),
    (1984, "reports"),
    (9321, "nutzaps"),
    (9322, "Scruple zaps"),
    (9735, "zaps"),
    (9802, "highlights"),
    (10000, "mute list"),
    (10001, "pinned notes"),
    (10002, "relay lists"),
    (10003, "bookmarks"),
    (10004, "communities"),
    (10005, "public chats"),
    (10006, "blocked relays"),
    (10007, "search relays"),
    (10015, "interests"),
    (10030, "emojis"),
    (10050, "DM relays"),
    (30000, "follow sets"),
    (30002, "relay sets"),
    (30003, "bookmark sets"),
    (30015, "interest sets"),
    (30023, "articles"),
    (30030, "emoji sets"),
    (30402, "classifieds"),
    (30818, "wiki"),
    (21059, "DMs"),
    (31234, "drafts"),
];

/// The names and groups, as the dashboard page reads them.
pub fn for_dashboard() -> serde_json::Value {
    let mut names = serde_json::Map::new();
    for (k, n) in NAMES {
        names.insert(k.to_string(), n.into());
    }
    for (label, ks) in GROUPS {
        for k in ks {
            names.insert(k.to_string(), label.into());
        }
    }
    let groups: Vec<serde_json::Value> = GROUPS
        .iter()
        .map(|(label, ks)| serde_json::json!({"label": label, "kinds": ks}))
        .collect();
    serde_json::json!({"names": names, "groups": groups, "defaults": DEFAULT_INGEST})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sets_agree() {
        // Every inbox kind is kept by the notes tier, and ingested by default,
        // except eCash zaps: they carry the recipient's money, so no tier
        // ages them out, and torii doesn't fetch the ones others were sent.
        for k in INBOX {
            let ecash = is_ecash_zap(k);
            assert_eq!(TIER_NOTES.contains(&k), !ecash, "{k}");
            assert_eq!(DEFAULT_INGEST.contains(&k), !ecash, "{k}");
        }
        for k in [NUTZAP, SCRUPLE_ZAP] {
            assert!(
                is_inbox(k) && is_zap(k) && !TIER_MEDIA.contains(&k) && !TIER_LONG.contains(&k)
            );
        }
        // Private kinds are never ingested from other relays by default.
        for k in AUTHOR_ONLY {
            assert!(!DEFAULT_INGEST.contains(&k), "{k}");
        }
        assert!(is_private(GIFT_WRAP) && is_private(EPHEMERAL_GIFT_WRAP) && is_private(NIP04_DM));
        // Each tier's kinds are ingested by default, and in one tier only.
        let tiers = [&TIER_NOTES[..], &TIER_MEDIA, &TIER_LONG];
        for (i, t) in tiers.iter().enumerate() {
            for k in t.iter() {
                assert!(DEFAULT_INGEST.contains(k), "{k}");
                assert!(
                    tiers
                        .iter()
                        .enumerate()
                        .all(|(j, o)| j == i || !o.contains(k)),
                    "{k}"
                );
            }
        }
        let names = for_dashboard();
        assert_eq!(names["names"]["16"], "reposts");
        assert_eq!(names["names"]["30617"], "git repo");
    }

    #[test]
    fn reposts_embedding_protected_events() {
        let protected = r#"{"id":"00","kind":1,"tags":[["-"],["p","ab"]],"content":"x"}"#;
        let open = r#"{"id":"00","kind":1,"tags":[["p","ab"]],"content":"x"}"#;
        assert!(embeds_protected(6, protected));
        assert!(embeds_protected(16, protected));
        assert!(!embeds_protected(6, open));
        assert!(!embeds_protected(6, ""));
        assert!(!embeds_protected(6, "not json"));
        // Only reposts are judged: a note quoting JSON is just text.
        assert!(!embeds_protected(1, protected));
    }
}
