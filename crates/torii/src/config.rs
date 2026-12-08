//! torii's config.toml, as far as the port has got. Unknown keys are ignored,
//! so a Go torii config loads unchanged.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nostr::prelude::PublicKey;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    #[serde(default)]
    pub service_url: String,
    /// Names and addresses torii also answers to that it can't discover: a
    /// LAN hostname, a MagicDNS name, the host's address under Docker. NIP-42
    /// AUTH and dashboard sign-ins signed for them are accepted. See own.rs.
    #[serde(default)]
    pub private_hosts: Vec<String>,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_limit")]
    pub max_query_limit: usize,
    #[serde(default = "default_map_size_gb")]
    pub map_size_gb: usize,
    #[serde(default)]
    pub relay_info: RelayInfo,
    #[serde(default)]
    pub members: Vec<Member>,
    #[serde(default)]
    pub dashboard: Dashboard,
    #[serde(default)]
    pub discovery: Discovery,
    #[serde(default)]
    pub ingest: Ingest,
    #[serde(default)]
    pub retention: Retention,
    #[serde(default)]
    pub tor: Tor,
    /// Proxies whose X-Forwarded-For is believed (CIDRs or addresses).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Websocket connections one client address may hold. Missing or 0
    /// means 32; negative turns the cap off. Loopback and trusted proxies
    /// are never capped.
    #[serde(default)]
    pub max_conns_per_ip: i64,
    #[serde(skip)]
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelayInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub contact: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Member {
    pub pubkey: String,
    /// Whether this member's follows drive ingestion (default true).
    #[serde(default)]
    pub ingest: Option<bool>,
}

/// `[ingest]`. Zero or missing values take Go torii's defaults in [`Config::load`].
#[derive(Debug, Clone, Deserialize)]
pub struct Ingest {
    #[serde(default)]
    pub kinds: Vec<u16>,
    #[serde(default)]
    pub refresh_minutes: u64,
    #[serde(default)]
    pub initial_lookback_hours: u64,
    #[serde(default)]
    pub backfill_page_size: usize,
    #[serde(default)]
    pub backfill_max_pages: usize,
    #[serde(default)]
    pub max_authors_per_req: usize,
    /// Filter the inbox to the member's web of trust; unset means on.
    #[serde(default)]
    pub wot_inbox: Option<bool>,
    #[serde(default = "yes")]
    pub negentropy_sync: bool,
    #[serde(default)]
    pub reconcile_hours: u64,
    #[serde(default = "yes")]
    pub avoid_dead_relays: bool,
    #[serde(default)]
    pub thread_completion: Option<bool>,
    #[serde(default)]
    pub comment_backfill: Option<bool>,
}

impl Default for Ingest {
    fn default() -> Self {
        Self {
            kinds: Vec::new(),
            refresh_minutes: 0,
            initial_lookback_hours: 0,
            backfill_page_size: 0,
            backfill_max_pages: 0,
            max_authors_per_req: 0,
            wot_inbox: None,
            negentropy_sync: true,
            reconcile_hours: 0,
            avoid_dead_relays: true,
            thread_completion: None,
            comment_backfill: None,
        }
    }
}

fn yes() -> bool {
    true
}

/// `[tor]`: route outbound connections through a SOCKS5 proxy (see net.rs).
#[derive(Debug, Clone, Deserialize)]
pub struct Tor {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_socks5")]
    pub socks5: String,
    /// The hidden service's hostname file, to show the .onion address.
    #[serde(default)]
    pub onion_file: String,
}

impl Default for Tor {
    fn default() -> Self {
        Self {
            enabled: false,
            socks5: default_socks5(),
            onion_file: String::new(),
        }
    }
}

fn default_socks5() -> String {
    "127.0.0.1:9050".into()
}

/// `[retention]`.
#[derive(Debug, Clone, Deserialize)]
pub struct Retention {
    #[serde(default)]
    pub default_days: u64,
    /// 0 means no cap; missing means 10, as in Go torii.
    #[serde(default = "default_global_max_gb")]
    pub global_max_gb: u64,
    #[serde(default)]
    pub gc_interval_minutes: u64,
    /// Missing or empty means the default tiers.
    #[serde(default)]
    pub tiers: Option<Vec<RetentionTier>>,
    #[serde(default)]
    pub keep_forever: Vec<u16>,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            default_days: 0,
            global_max_gb: default_global_max_gb(),
            gc_interval_minutes: 0,
            tiers: None,
            keep_forever: Vec::new(),
        }
    }
}

fn default_global_max_gb() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
pub struct RetentionTier {
    pub days: u64,
    #[serde(default)]
    pub kinds: Vec<u16>,
}

/// What torii ingests when `[ingest] kinds` is empty, as in Go torii.
pub const DEFAULT_INGEST_KINDS: [u16; 19] = [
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

/// The default retention tiers: notes 30 days, media 90, long-form 365.
fn default_tiers() -> Vec<RetentionTier> {
    vec![
        RetentionTier {
            days: 30,
            kinds: TIER_NOTES.to_vec(),
        },
        RetentionTier {
            days: 90,
            kinds: TIER_MEDIA.to_vec(),
        },
        RetentionTier {
            days: 365,
            kinds: TIER_LONG.to_vec(),
        },
    ]
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Dashboard {
    #[serde(default)]
    pub owner: String,
    /// Serve the dashboard on this address instead of the relay port.
    #[serde(default)]
    pub listen_addr: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Discovery {
    #[serde(default)]
    pub relays: Vec<String>,
}

fn default_listen() -> String {
    "127.0.0.1:3334".into()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_limit() -> usize {
    500
}

fn default_map_size_gb() -> usize {
    16
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).context("parsing config")?;
        cfg.path = path.to_path_buf();
        if cfg.max_query_limit == 0 {
            cfg.max_query_limit = default_limit();
        }
        if cfg.map_size_gb == 0 {
            cfg.map_size_gb = default_map_size_gb();
        }
        cfg.max_conns_per_ip = match cfg.max_conns_per_ip {
            n if n < 0 => 0,
            0 => 32,
            n => n.min(100_000),
        };
        let i = &mut cfg.ingest;
        if i.kinds.is_empty() {
            i.kinds = DEFAULT_INGEST_KINDS.to_vec();
        }
        fix(&mut i.refresh_minutes, 15, 1440);
        fix(&mut i.initial_lookback_hours, 6, 8760);
        fix(&mut i.backfill_page_size, 200, 1000);
        fix(&mut i.backfill_max_pages, 20, 5000);
        fix(&mut i.max_authors_per_req, 50, 500);
        fix(&mut i.reconcile_hours, 3, 720);
        let r = &mut cfg.retention;
        fix(&mut r.default_days, 90, 36500);
        fix(&mut r.gc_interval_minutes, 60, 10080);
        // As in Go torii: no tiers means the default tiers, and a tier without
        // days uses default_days.
        if r.tiers.as_ref().is_none_or(Vec::is_empty) {
            r.tiers = Some(default_tiers());
        }
        let default_days = r.default_days;
        for t in r.tiers.iter_mut().flatten() {
            fix(&mut t.days, default_days, 36500);
        }
        Ok(cfg)
    }

    /// Members whose follows drive ingestion.
    pub fn ingest_keys(&self) -> Vec<PublicKey> {
        self.members
            .iter()
            .filter(|m| m.ingest != Some(false))
            .filter_map(|m| PublicKey::parse(&m.pubkey).ok())
            .collect()
    }

    /// The retention window in days for a regular kind, or None if it is
    /// kept forever (replaceable, addressable, ephemeral or pinned).
    pub fn retention_days(&self, kind: u16) -> Option<u64> {
        let k = nostr::prelude::Kind::from(kind);
        if !k.is_regular() || self.retention.keep_forever.contains(&kind) {
            return None;
        }
        let tiers = self.retention.tiers.as_deref().unwrap_or_default();
        Some(
            tiers
                .iter()
                .find(|t| t.kinds.contains(&kind))
                .map_or(self.retention.default_days, |t| t.days),
        )
    }

    /// Regular kinds that age out, with their windows in days, as Go torii
    /// has it: every kind in a tier, and every ingested kind at the default
    /// window, except pinned ones. Other kinds (DMs among them) are never
    /// age-pruned.
    pub fn retention_windows(&self) -> std::collections::HashMap<u16, u64> {
        let regular = |k: u16| {
            nostr::prelude::Kind::from(k).is_regular() && !self.retention.keep_forever.contains(&k)
        };
        let mut out = std::collections::HashMap::new();
        for t in self.retention.tiers.as_deref().unwrap_or_default() {
            for k in t.kinds.iter().copied().filter(|k| regular(*k)) {
                out.insert(k, t.days);
            }
        }
        for k in self.ingest.kinds.iter().copied().filter(|k| regular(*k)) {
            out.entry(k).or_insert(self.retention.default_days);
        }
        out
    }

    /// Bytes `[retention] global_max_gb` allows; 0 means no cap.
    pub fn global_max_bytes(&self) -> u64 {
        self.retention.global_max_gb << 30
    }

    /// Where retention starts pruning by size: `global_max_gb`, but never
    /// past 90% of the store's map. Used pages can't exceed the map, and once
    /// they reach it every write fails, deletes included, so the cap has to
    /// act with room to spare.
    /// `map` is the size the store was opened with (a changed map_size_gb
    /// takes a restart).
    pub fn prune_above_bytes(&self, map: u64) -> u64 {
        let room = map / 10 * 9;
        match self.global_max_bytes() {
            0 => room,
            cap => cap.min(room),
        }
    }

    /// A note when `global_max_gb` is past the map, so the map decides.
    pub fn cap_warning(&self) -> Option<String> {
        let cap = self.retention.global_max_gb;
        (cap as u128 > self.map_size_gb as u128).then(|| {
            format!(
                "NOTE: [retention] global_max_gb ({cap}) is larger than map_size_gb ({}), so the store would fill before the cap; torii prunes at 90% of the map instead. Raise map_size_gb to use the whole cap.",
                self.map_size_gb
            )
        })
    }

    /// The longest retention window: backfill goes no deeper.
    pub fn max_retention_days(&self) -> u64 {
        let tiers = self.retention.tiers.as_deref().unwrap_or_default();
        tiers
            .iter()
            .map(|t| t.days)
            .fold(self.retention.default_days, u64::max)
    }

    /// `[discovery] relays`, or the defaults when none are set.
    pub fn discovery_relays(&self) -> Vec<String> {
        if self.discovery.relays.is_empty() {
            crate::DEFAULT_DISCOVERY_RELAYS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            self.discovery.relays.clone()
        }
    }

    pub fn member_keys(&self) -> Vec<PublicKey> {
        self.members
            .iter()
            .filter_map(|m| PublicKey::parse(&m.pubkey).ok())
            .collect()
    }

    /// The owner: `[dashboard] owner`, else the first member (as in Go torii).
    pub fn owner(&self) -> Option<PublicKey> {
        PublicKey::parse(&self.dashboard.owner)
            .ok()
            .or_else(|| self.member_keys().first().copied())
    }
}

/// Zero means unset: use the default. Anything above `max` is clamped.
fn fix<T: PartialEq + PartialOrd + Default + Copy>(v: &mut T, default: T, max: T) {
    if *v == T::default() {
        *v = default;
    }
    if *v > max {
        *v = max;
    }
}

/// Rewrite the `[[members]]` list in the config file, keeping everything else,
/// including each kept member's own settings.
pub fn save_members(path: &Path, members: &[PublicKey]) -> Result<()> {
    edit(path, |doc| {
        set_members(doc, members);
        Ok(())
    })
}

/// Edit the config file as a TOML table, keeping every key the edit doesn't
/// touch, then check the result still loads before it replaces the file.
pub fn edit(path: &Path, f: impl FnOnce(&mut toml::Table) -> Result<()>) -> Result<()> {
    let text = std::fs::read_to_string(path)?;
    let mut doc: toml::Table = toml::from_str(&text)?;
    f(&mut doc)?;
    let out = toml::to_string(&doc)?;
    let _: Config = toml::from_str(&out).context("the edited config doesn't parse")?;
    // Prefer a temp file and a rename. Under Docker the config is a bind-mounted
    // file in a directory torii can't write, so fall back to writing in place,
    // as Go torii does.
    let tmp = path.with_extension("toml.tmp");
    if std::fs::write(&tmp, &out).is_ok() {
        if std::fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(&tmp);
    }
    std::fs::write(path, out)?;
    Ok(())
}

/// Replace `[[members]]` with `members`, keeping each kept member's settings.
fn set_members(doc: &mut toml::Table, members: &[PublicKey]) {
    let existing: Vec<toml::Table> = match doc.get("members") {
        Some(toml::Value::Array(a)) => a.iter().filter_map(|v| v.as_table().cloned()).collect(),
        _ => Vec::new(),
    };
    let list: Vec<toml::Value> = members
        .iter()
        .map(|pk| {
            let kept = existing.iter().find(|t| {
                t.get("pubkey")
                    .and_then(|v| v.as_str())
                    .and_then(|s| PublicKey::parse(s).ok())
                    == Some(*pk)
            });
            let t = kept.cloned().unwrap_or_else(|| {
                let mut t = toml::Table::new();
                t.insert("pubkey".into(), toml::Value::String(pk.to_hex()));
                t.insert("ingest".into(), toml::Value::Boolean(true));
                t
            });
            toml::Value::Table(t)
        })
        .collect();
    doc.insert("members".into(), toml::Value::Array(list));
}

/// The table at `key` in `doc`, created if missing.
pub fn table<'a>(doc: &'a mut toml::Table, key: &str) -> &'a mut toml::Table {
    let v = doc
        .entry(key)
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    if !v.is_table() {
        *v = toml::Value::Table(toml::Table::new());
    }
    v.as_table_mut().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::ToBech32;

    #[test]
    fn saving_members_keeps_their_settings() {
        let dir = std::env::temp_dir().join(format!("torii-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let (a, b, c) = (
            nostr::prelude::Keys::generate().public_key(),
            nostr::prelude::Keys::generate().public_key(),
            nostr::prelude::Keys::generate().public_key(),
        );
        let text = format!(
            "listen_addr = \"127.0.0.1:1\"\n\n[[members]]\npubkey = \"{}\"\ningest = false\n\n[[members]]\npubkey = \"{}\"\n",
            a.to_bech32().unwrap(),
            b.to_hex()
        );
        std::fs::write(&path, text).unwrap();
        save_members(&path, &[a, c]).unwrap();
        let cfg = Config::load(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(cfg.member_keys(), vec![a, c]);
        assert_eq!(cfg.ingest_keys(), vec![c], "a's ingest = false was lost");
        assert_eq!(cfg.listen_addr, "127.0.0.1:1");
    }

    #[test]
    fn defaults_follow_go() {
        let dir = std::env::temp_dir().join(format!("torii-config-d-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "[ingest]\nmax_authors_per_req = 9999\n").unwrap();
        let cfg = Config::load(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(cfg.ingest.max_authors_per_req, 500);
        assert_eq!(cfg.ingest.refresh_minutes, 15);
        assert_eq!(cfg.ingest.kinds.len(), 19);
        assert_eq!(cfg.retention_days(1), Some(30));
        assert_eq!(cfg.retention_days(20), Some(90));
        assert_eq!(
            cfg.retention_days(4),
            Some(90),
            "an untiered regular kind gets default_days"
        );
        assert_eq!(
            cfg.retention_days(30023),
            None,
            "addressable kinds are kept"
        );
        assert_eq!(cfg.max_retention_days(), 365);
        let w = cfg.retention_windows();
        assert_eq!(w.get(&1), Some(&30));
        assert_eq!(w.get(&1337), Some(&365));
        assert_eq!(w.get(&1059), None, "DMs never age out");
        assert_eq!(w.get(&0), None, "profiles are replaceable");
    }
}
