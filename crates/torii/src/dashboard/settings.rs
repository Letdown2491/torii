//! The owner's settings form: what the page shows ([`Settings::of`]) and how
//! a saved form edits the config file ([`Settings::apply`]), keeping every
//! part of the file the form doesn't cover.

use nostr::prelude::PublicKey;
use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item, Table, value};

use crate::config::{self, Config};
use crate::kinds::{DEFAULT_INGEST, TIER_LONG, TIER_MEDIA, TIER_NOTES};

#[derive(Serialize, Deserialize, Default)]
pub struct Member {
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    ingest: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Retention {
    notes: i64,
    media: i64,
    #[serde(rename = "longform")]
    long_form: i64,
    #[serde(rename = "defaultDays")]
    default_days: i64,
    #[serde(rename = "gcMinutes")]
    gc_minutes: i64,
    #[serde(rename = "globalGB")]
    global_gb: i64,
    #[serde(rename = "notesForever")]
    notes_forever: bool,
    #[serde(rename = "mediaForever")]
    media_forever: bool,
    #[serde(rename = "longForever")]
    long_forever: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Tor {
    enabled: bool,
    socks5: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Advanced {
    refresh_minutes: i64,
    initial_lookback_hours: i64,
    backfill_page_size: i64,
    backfill_max_pages: i64,
    reconcile_hours: i64,
    max_authors_per_req: i64,
    negentropy_sync: bool,
    avoid_dead_relays: bool,
    wot_inbox: bool,
    thread_completion: bool,
    comment_backfill: bool,
    paused: bool,
}

/// The settings page's form. A part missing
/// from a saved form leaves its settings as they are.
#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    members: Option<Vec<Member>>,
    kinds: Option<Vec<i64>>,
    retention: Option<Retention>,
    tor: Option<Tor>,
    discovery: Option<Vec<String>>,
    /// `[discovery] monitors`: the NIP-66 relay monitors the owner trusts.
    monitors: Option<Vec<String>>,
    owner: String,
    advanced: Option<Advanced>,
    wot_size: usize,
    /// What torii ingests when no kinds are set, so the page can offer a
    /// toggle for each even when it's off. Sent, never read.
    default_kinds: Vec<u16>,
    /// Members' profile names by hex key, where torii holds their profile.
    /// Sent, never read.
    #[serde(skip_deserializing)]
    names: std::collections::BTreeMap<String, String>,
}

/// The form's three retention tiers, by the kinds each covers.
const TIERS: [&[u16]; 3] = [&TIER_NOTES, &TIER_MEDIA, &TIER_LONG];

fn as_i64(v: impl TryInto<i64>) -> i64 {
    v.try_into().unwrap_or(i64::MAX)
}

/// A count for the file: zero or negative falls back to the default on load,
/// so both are stored as 0.
fn count(v: i64) -> Item {
    value(v.max(0))
}

fn kind_list(ks: &[u16]) -> Item {
    value(
        ks.iter()
            .map(|k| i64::from(*k))
            .collect::<toml_edit::Array>(),
    )
}

impl Settings {
    /// Name the members the form lists, from `name(hex key)`.
    pub fn with_names(mut self, name: impl Fn(&str) -> Option<String>) -> Self {
        for m in self.members.iter().flatten() {
            if let Some(n) = name(&m.pubkey) {
                self.names.insert(m.pubkey.clone(), n);
            }
        }
        self
    }

    /// The form for `cfg`, as the page shows it.
    pub fn of(cfg: &Config, wot_size: usize) -> Self {
        let (i, r) = (&cfg.ingest, &cfg.retention);
        let days = |kind: u16| {
            r.tiers
                .iter()
                .flatten()
                .find(|t| t.kinds.contains(&kind))
                .map_or(r.default_days, |t| t.days)
        };
        let forever = |group: &[u16]| group.iter().all(|k| r.keep_forever.contains(k));
        Self {
            members: (!cfg.members.is_empty()).then(|| {
                cfg.members
                    .iter()
                    .map(|m| Member {
                        pubkey: m.pubkey.clone(),
                        ingest: m.ingest != Some(false),
                    })
                    .collect()
            }),
            kinds: Some(i.kinds.iter().map(|k| i64::from(*k)).collect()),
            retention: Some(Retention {
                notes: as_i64(days(TIER_NOTES[0])),
                media: as_i64(days(TIER_MEDIA[0])),
                long_form: as_i64(days(TIER_LONG[0])),
                default_days: as_i64(r.default_days),
                gc_minutes: as_i64(r.gc_interval_minutes),
                global_gb: as_i64(r.global_max_gb),
                notes_forever: forever(&TIER_NOTES),
                media_forever: forever(&TIER_MEDIA),
                long_forever: forever(&TIER_LONG),
            }),
            tor: Some(Tor {
                enabled: cfg.tor.enabled,
                socks5: cfg.tor.socks5.clone(),
            }),
            discovery: Some(cfg.discovery.relays.clone()),
            monitors: Some(cfg.discovery.monitors.clone()),
            owner: cfg.owner().map(|o| o.to_hex()).unwrap_or_default(),
            advanced: Some(Advanced {
                refresh_minutes: as_i64(i.refresh_minutes),
                initial_lookback_hours: as_i64(i.initial_lookback_hours),
                backfill_page_size: as_i64(i.backfill_page_size),
                backfill_max_pages: as_i64(i.backfill_max_pages),
                reconcile_hours: as_i64(i.reconcile_hours),
                max_authors_per_req: as_i64(i.max_authors_per_req),
                negentropy_sync: i.negentropy_sync,
                avoid_dead_relays: i.avoid_dead_relays,
                wot_inbox: i.wot_inbox != Some(false),
                thread_completion: i.thread_completion != Some(false),
                comment_backfill: i.comment_backfill != Some(false),
                paused: i.paused,
            }),
            wot_size,
            default_kinds: DEFAULT_INGEST.to_vec(),
            names: Default::default(),
        }
    }

    /// Refuse a form that would write a config that doesn't do what it says.
    pub fn check(&self) -> Result<(), String> {
        // No kinds in the file means the defaults, so an empty list can't be
        // saved: it would switch everything back on at the next load.
        if self.kinds.as_ref().is_some_and(Vec::is_empty) {
            return Err(
                "switch on at least one kind; with none, torii would ingest the defaults".into(),
            );
        }
        if self
            .retention
            .as_ref()
            .is_some_and(|r| r.global_gb > config::MAX_GB as i64)
        {
            return Err(format!(
                "the store size cap can be at most {} GB",
                config::MAX_GB
            ));
        }
        // A malformed key would write a config that fails to load.
        for m in self.members.iter().flatten() {
            if let Err(e) = PublicKey::parse(&m.pubkey) {
                return Err(format!("invalid member pubkey {}: {e}", m.pubkey));
            }
        }
        // A mistyped monitor would only be left out with a warning, so
        // refuse it here, where the owner sees why.
        for m in self.monitors.iter().flatten() {
            if PublicKey::parse(m).is_err() {
                return Err(format!(
                    "relay monitor {m} isn't a public key (npub or hex)"
                ));
            }
        }
        if self
            .monitors
            .as_ref()
            .is_some_and(|m| m.len() > crate::monitors::MAX_MONITORS)
        {
            return Err(format!(
                "list at most {} relay monitors",
                crate::monitors::MAX_MONITORS
            ));
        }
        Ok(())
    }

    /// Refuse to add a key the owner banned, so a ban isn't undone by
    /// accident: it's lifted in the Banned list first. A banned key already in the file, put back
    /// by hand, stays: the form only lists what's there.
    pub fn check_bans(
        &self,
        cfg: &Config,
        banned: impl Fn(&PublicKey) -> bool,
    ) -> Result<(), String> {
        let now = cfg.member_keys();
        for m in self.members.iter().flatten() {
            let Ok(pk) = PublicKey::parse(&m.pubkey) else {
                continue;
            };
            if banned(&pk) && !now.contains(&pk) {
                return Err(format!(
                    "{} is banned; unban them under Banned first",
                    m.pubkey
                ));
            }
        }
        Ok(())
    }

    /// Write the form into the config document. `cfg` is the config in
    /// effect, for what the form keeps of it.
    pub fn apply(&self, doc: &mut DocumentMut, cfg: &Config) {
        if let Some(members) = &self.members {
            let list: Vec<(PublicKey, Option<bool>)> = members
                .iter()
                .filter_map(|m| {
                    PublicKey::parse(&m.pubkey)
                        .ok()
                        .map(|pk| (pk, Some(m.ingest)))
                })
                .collect();
            config::set_members(doc, &list);
        }
        if let Some(ks) = &self.kinds {
            let ks: Vec<u16> = ks.iter().filter_map(|k| u16::try_from(*k).ok()).collect();
            config::table(doc, "ingest")["kinds"] = kind_list(&ks);
        }
        if let Some(adv) = &self.advanced {
            adv.apply(config::table(doc, "ingest"));
        }
        if let Some(ret) = &self.retention {
            ret.apply(config::table(doc, "retention"), &cfg.retention.keep_forever);
        }
        if let Some(t) = &self.tor {
            let tor = config::table(doc, Toggle::Tor.table());
            tor[Toggle::Tor.key()] = value(t.enabled);
            if !t.socks5.is_empty() {
                tor["socks5"] = value(t.socks5.clone());
            }
        }
        if let Some(relays) = &self.discovery {
            config::table(doc, "discovery")["relays"] =
                value(relays.iter().cloned().collect::<toml_edit::Array>());
        }
        if let Some(keys) = &self.monitors {
            let t = config::table(doc, "discovery");
            // No monitors is the default: leave the key out rather than
            // write an empty list into a file that never had one.
            if !keys.is_empty() || t.get("monitors").is_some() {
                t["monitors"] = value(keys.iter().cloned().collect::<toml_edit::Array>());
            }
        }
    }
}

impl Advanced {
    fn apply(&self, ing: &mut Table) {
        ing["refresh_minutes"] = count(self.refresh_minutes);
        ing["initial_lookback_hours"] = count(self.initial_lookback_hours);
        ing["backfill_page_size"] = count(self.backfill_page_size);
        ing["backfill_max_pages"] = count(self.backfill_max_pages);
        ing["reconcile_hours"] = count(self.reconcile_hours);
        ing["max_authors_per_req"] = count(self.max_authors_per_req);
        ing["negentropy_sync"] = value(self.negentropy_sync);
        ing["avoid_dead_relays"] = value(self.avoid_dead_relays);
        ing[Toggle::Wot.key()] = value(self.wot_inbox);
        ing["thread_completion"] = value(self.thread_completion);
        ing["comment_backfill"] = value(self.comment_backfill);
        ing[Toggle::Pause.key()] = value(self.paused);
    }
}

/// The Overview's quick toggles, each one switch in the config. Settings
/// writes the same keys, so both name them here.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Toggle {
    Tor,
    Wot,
    Pause,
}

impl Toggle {
    fn table(self) -> &'static str {
        match self {
            Toggle::Tor => "tor",
            Toggle::Wot | Toggle::Pause => "ingest",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Toggle::Tor => "enabled",
            Toggle::Wot => "wot_inbox",
            Toggle::Pause => "paused",
        }
    }

    /// Switch it on or off in the config file's document.
    pub fn set(self, doc: &mut DocumentMut, on: bool) {
        config::table(doc, self.table())[self.key()] = value(on);
    }
}

impl Retention {
    /// The form's three tiers replace their own entries (found by their first
    /// kind); any other tier written by hand stays. Its "keep forever" boxes
    /// cover its own tiers; other kinds pinned by hand stay pinned.
    fn apply(&self, r: &mut Table, keep_forever: &[u16]) {
        let days = [self.notes, self.media, self.long_form];
        let mut tiers = r
            .get("tiers")
            .cloned()
            .and_then(|i| i.into_array_of_tables().ok())
            .unwrap_or_default();
        let mut done = [false; 3];
        for t in tiers.iter_mut() {
            let first = t
                .get("kinds")
                .and_then(Item::as_array)
                .and_then(|a| a.get(0))
                .and_then(toml_edit::Value::as_integer);
            if let Some(i) = TIERS.iter().position(|ks| first == Some(i64::from(ks[0]))) {
                t["days"] = count(days[i]);
                t["kinds"] = kind_list(TIERS[i]);
                done[i] = true;
            }
        }
        for (i, ks) in TIERS.iter().enumerate() {
            if !done[i] {
                let mut t = Table::new();
                t["days"] = count(days[i]);
                t["kinds"] = kind_list(ks);
                tiers.push(t);
            }
        }
        r.insert("tiers", Item::ArrayOfTables(tiers));
        r["global_max_gb"] = count(self.global_gb);
        r["default_days"] = count(self.default_days);
        r["gc_interval_minutes"] = count(self.gc_minutes);

        let ours: Vec<u16> = TIERS.iter().flat_map(|ks| ks.iter().copied()).collect();
        let mut keep: Vec<u16> = keep_forever
            .iter()
            .copied()
            .filter(|k| !ours.contains(k))
            .collect();
        for (on, group) in [self.notes_forever, self.media_forever, self.long_forever]
            .into_iter()
            .zip(TIERS)
        {
            if on {
                keep.extend_from_slice(group);
            }
        }
        r["keep_forever"] = kind_list(&keep);
    }
}
