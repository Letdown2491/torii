//! torii's config.toml. Unknown keys are ignored, so an older config loads
//! unchanged, but each is named in a warning, since a misspelled key is
//! otherwise a setting that silently does nothing.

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
    /// `[public]`: public mode (see scope/public.rs).
    #[serde(default)]
    pub public: Public,
    /// `[metrics]`: Prometheus metrics on a listener of their own.
    #[serde(default)]
    pub metrics: Metrics,
    /// Proxies whose X-Forwarded-For is believed (CIDRs or addresses).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// `trusted_proxies`, parsed.
    #[serde(skip)]
    pub proxies: crate::net::Proxies,
    /// Websocket connections one client address may hold. Missing or 0
    /// means 32; negative turns the cap off. Loopback and trusted proxies
    /// are never capped.
    #[serde(default)]
    pub max_conns_per_ip: i64,
    #[serde(skip)]
    pub path: PathBuf,
    /// Mistakes found while loading that torii worked around: logged at
    /// startup and shown on the owner's dashboard.
    #[serde(skip)]
    pub warnings: Vec<String>,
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
    /// Whether this member opted in to public mode: anyone may read the
    /// events they wrote, and send them replies and mentions (default no).
    #[serde(default)]
    pub public: Option<bool>,
}

/// `[ingest]`. Zero or missing values take the defaults in [`Config::load`].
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
    /// Stop fetching from other relays: the live feed, inbox and DM
    /// subscriptions, backfill, reconcile, the web-of-trust lists,
    /// hydration and thread completion. Clients, members' own posts and the
    /// outbox carry on.
    #[serde(default)]
    pub paused: bool,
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
            paused: false,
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
    /// Where the hidden service connects with a PROXY header for each
    /// circuit (`HiddenServiceExportCircuitID haproxy`), so each onion
    /// visitor is counted on its own. `TORII_ONION_LISTEN` overrides it.
    #[serde(default)]
    pub onion_listen: String,
}

impl Tor {
    /// The onion listener's address, if there is one.
    pub fn onion_listen(&self) -> Option<String> {
        std::env::var("TORII_ONION_LISTEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| Some(self.onion_listen.clone()).filter(|s| !s.trim().is_empty()))
    }
}

impl Default for Tor {
    fn default() -> Self {
        Self {
            enabled: false,
            socks5: default_socks5(),
            onion_file: String::new(),
            onion_listen: String::new(),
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
    /// 0 means no cap; missing means 10.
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

use crate::kinds::{DEFAULT_INGEST, TIER_LONG, TIER_MEDIA, TIER_NOTES};
use crate::util::{Locked as _, Shared as _};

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

/// `[public]`. Off by default; each member opts in as well.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Public {
    /// The operator's switch for the whole relay.
    #[serde(default)]
    pub enabled: bool,
    /// The public domain, as the dashboard's switch sets it: torii is
    /// `wss://<domain>`, and the bundled proxy gets a certificate for it.
    #[serde(default)]
    pub domain: String,
}

/// The most `map_size_gb` or `global_max_gb` may be: 64 TiB, about what a
/// 64-bit machine can map.
pub const MAX_GB: u64 = 1 << 16;

/// `gb` GiB in bytes, saturating rather than wrapping.
fn gib(gb: u64) -> u64 {
    gb.saturating_mul(1 << 30)
}

/// Whether two listen addresses would fight over one socket.
fn addresses_clash(a: &str, b: &str) -> bool {
    use std::net::SocketAddr;
    match (a.parse::<SocketAddr>(), b.parse::<SocketAddr>()) {
        (Ok(a), Ok(b)) => {
            a.port() == b.port()
                && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
        }
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Where the bundled proxy (docker-compose.yml's `public` profile) reaches
/// torii from: its fixed address on the `torii-edge` network.
pub const BUNDLED_PROXY: &str = "172.31.254.2";

/// A domain as the owner typed it, cleaned to a bare lowercase host name:
/// any scheme, path and trailing dot dropped. An IP address or a name
/// without a dot is refused, since no certificate can be issued for it.
pub fn clean_domain(s: &str) -> Result<String, String> {
    let s = s.trim().to_ascii_lowercase();
    let s = s.split_once("://").map_or(s.as_str(), |(_, rest)| rest);
    let host = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    let bad = || format!("{host:?} isn't a domain name, such as relay.example.com");
    if host.parse::<std::net::IpAddr>().is_ok() || host.contains(':') {
        return Err(format!(
            "{host:?} is an address; use a domain name, such as relay.example.com"
        ));
    }
    if host.len() > 253 || !host.contains('.') {
        return Err(bad());
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !host.split('.').all(label_ok)
        || host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad());
    }
    Ok(host.to_string())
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
pub struct Metrics {
    /// Serve `/metrics` on this address; empty for none.
    #[serde(default)]
    pub listen_addr: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Discovery {
    #[serde(default)]
    pub relays: Vec<String>,
    /// NIP-66 relay monitors whose reports steer feed routing (see
    /// monitors.rs), as npubs or hex keys. None means the feature is off.
    #[serde(default)]
    pub monitors: Vec<String>,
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
        Self::from_text(&text, path)
    }

    /// Parse and check a config's text, as [`Self::load`] does for the file
    /// at `path`.
    pub fn from_text(text: &str, path: &Path) -> Result<Self> {
        let mut unknown = Vec::new();
        let de = toml::Deserializer::parse(text).context("parsing config")?;
        let mut cfg: Config = serde_ignored::deserialize(de, |key| unknown.push(key.to_string()))
            .context("parsing config")?;
        cfg.path = path.to_path_buf();
        cfg.check_listeners()?;
        // Sizes are in GiB; far past what any machine maps, their bytes
        // would overflow.
        if cfg.map_size_gb > MAX_GB as usize {
            anyhow::bail!(
                "map_size_gb {} is more than torii can map (at most {MAX_GB})",
                cfg.map_size_gb
            );
        }
        if cfg.retention.global_max_gb > MAX_GB {
            anyhow::bail!(
                "[retention] global_max_gb {} is more than any store can hold (at most {MAX_GB}; 0 means no cap)",
                cfg.retention.global_max_gb
            );
        }
        let monitors = cfg.monitor_keys().len();
        let w = &mut cfg.warnings;
        for m in &cfg.discovery.monitors {
            if PublicKey::parse(m).is_err() {
                w.push(format!(
                    "[discovery] monitor `{m}` isn't a valid public key (npub or hex) and is left out"
                ));
            }
        }
        if monitors > crate::monitors::MAX_MONITORS {
            w.push(format!(
                "[discovery] monitors lists {monitors} keys; only the first {} are used",
                crate::monitors::MAX_MONITORS
            ));
        }
        for key in unknown {
            w.push(format!(
                "unknown setting `{key}` is ignored (misspelled, or not used by this version)"
            ));
        }
        for m in &cfg.members {
            if PublicKey::parse(&m.pubkey).is_err() {
                w.push(format!(
                    "member `{}` isn't a valid public key (npub or hex) and is left out",
                    m.pubkey
                ));
            }
        }
        // A mistyped owner would quietly hand the relay to the first member.
        if !cfg.dashboard.owner.trim().is_empty() && PublicKey::parse(&cfg.dashboard.owner).is_err()
        {
            anyhow::bail!(
                "[dashboard] owner `{}` isn't a valid public key (npub or hex); fix it, or remove it to make the first member the owner",
                cfg.dashboard.owner
            );
        }
        cfg.trusted_proxies.retain(|p| {
            let ok = crate::net::parse_prefix(p).is_some();
            if !ok {
                w.push(format!(
                    "trusted_proxies entry `{p}` isn't an address or CIDR and is left out"
                ));
            }
            ok
        });
        cfg.proxies = crate::net::Proxies::parse(&cfg.trusted_proxies);
        if cfg.max_conns_per_ip > 100_000 {
            w.push(format!(
                "max_conns_per_ip {} is above the most allowed, 100000, and is capped there",
                cfg.max_conns_per_ip
            ));
        }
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
            i.kinds = DEFAULT_INGEST.to_vec();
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
        // No tiers means the default tiers, and a tier without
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

    /// Regular kinds that age out, with their windows in days: every kind in a tier, and every ingested kind at the default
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
        gib(self.retention.global_max_gb)
    }

    /// The store's map size, `map_size_gb`, in bytes.
    pub fn map_bytes(&self) -> usize {
        usize::try_from(gib(self.map_size_gb as u64)).unwrap_or(usize::MAX)
    }

    /// Refuse two listeners on one address: the second bind would fail, at
    /// startup or live. Addresses on one port clash when their hosts are
    /// the same or either is a wildcard (0.0.0.0, ::).
    fn check_listeners(&self) -> Result<()> {
        let onion = self.tor.onion_listen();
        let named = [
            ("listen_addr", Some(self.listen_addr.as_str())),
            ("[tor] onion_listen", onion.as_deref()),
            (
                "[dashboard] listen_addr",
                Some(self.dashboard.listen_addr.as_str()),
            ),
            (
                "[metrics] listen_addr",
                Some(self.metrics.listen_addr.as_str()),
            ),
        ];
        let named: Vec<(&str, &str)> = named
            .into_iter()
            .filter_map(|(n, a)| Some((n, a?.trim())).filter(|(_, a)| !a.is_empty()))
            .collect();
        for (i, (a_name, a)) in named.iter().enumerate() {
            for (b_name, b) in &named[i + 1..] {
                if addresses_clash(a, b) {
                    anyhow::bail!(
                        "{b_name} ({b}) clashes with {a_name} ({a}); each listener needs an address of its own (leave [dashboard] listen_addr empty to serve the dashboard on the relay's port)"
                    );
                }
            }
        }
        Ok(())
    }

    /// Where retention starts pruning by size: `global_max_gb`, but never
    /// past 90% of the store's map. Used pages can't exceed the map, and once
    /// they reach it every write fails, deletes included, so the cap has to
    /// act with room to spare.
    /// `map` is the store's map size now (a changed map_size_gb applies
    /// live).
    pub fn prune_above_bytes(&self, map: u64) -> u64 {
        let room = map / 10 * 9;
        match self.global_max_bytes() {
            0 => room,
            cap => cap.min(room),
        }
    }

    /// A note when `global_max_gb` reaches the map, so the map decides.
    pub fn cap_warning(&self) -> Option<String> {
        let cap = self.retention.global_max_gb;
        (cap > 0 && cap as u128 >= self.map_size_gb as u128).then(|| {
            format!(
                "[retention] global_max_gb ({cap}) isn't smaller than map_size_gb ({}), so the store would fill before the cap; torii prunes at 90% of the map instead. Raise map_size_gb above the cap to use all of it.",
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

    /// The NIP-66 monitors the owner listed, deduplicated.
    pub fn monitor_keys(&self) -> Vec<PublicKey> {
        let mut out: Vec<PublicKey> = Vec::new();
        for k in self
            .discovery
            .monitors
            .iter()
            .filter_map(|m| PublicKey::parse(m).ok())
        {
            if !out.contains(&k) {
                out.push(k);
            }
        }
        out
    }

    /// The monitors torii uses: [`Self::monitor_keys`], up to
    /// [`crate::monitors::MAX_MONITORS`].
    pub fn monitors_used(&self) -> Vec<PublicKey> {
        let mut k = self.monitor_keys();
        k.truncate(crate::monitors::MAX_MONITORS);
        k
    }

    pub fn member_keys(&self) -> Vec<PublicKey> {
        self.members
            .iter()
            .filter_map(|m| PublicKey::parse(&m.pubkey).ok())
            .collect()
    }

    /// With public mode on, the members who opted in to it. None with it off.
    pub fn public_members(&self) -> Option<Vec<PublicKey>> {
        self.public.enabled.then(|| {
            self.members
                .iter()
                .filter(|m| m.public == Some(true))
                .filter_map(|m| PublicKey::parse(&m.pubkey).ok())
                .collect()
        })
    }

    /// The owner: `[dashboard] owner`, else the first member.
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
/// The running config: loaded once, shared, and loaded again only when the
/// file changes (a dashboard or NIP-86 save, or a hand edit). Reading it is a
/// pointer copy; at most once a second it also checks the file's modification
/// time and size.
pub struct Live {
    path: std::path::PathBuf,
    cur: std::sync::RwLock<std::sync::Arc<Config>>,
    seen: std::sync::Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    /// The file's modification time and size at the last load attempt.
    stamp: Option<(std::time::SystemTime, u64)>,
    checked: Option<std::time::Instant>,
}

/// How often [`Live::changed`] looks at the file, unless asked to now.
const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

impl Live {
    pub fn new(path: &Path, cfg: Config) -> Self {
        Self {
            path: path.to_path_buf(),
            cur: std::sync::RwLock::new(std::sync::Arc::new(cfg)),
            seen: std::sync::Mutex::new(Seen {
                stamp: stamp(path),
                checked: Some(std::time::Instant::now()),
            }),
        }
    }

    /// The config in effect.
    pub fn get(&self) -> std::sync::Arc<Config> {
        self.cur.reading().clone()
    }

    /// If the file changed since it was last read, load it and return the
    /// new config, which is then in effect. A file that no longer loads is
    /// logged (once per error) and the settings in effect are kept, with a
    /// warning for the owner's Overview. `now` skips the once-a-second limit.
    pub fn changed(&self, now: bool) -> Option<std::sync::Arc<Config>> {
        // Readers on the hot path don't queue up: if another is checking,
        // the config in effect is current enough.
        let mut seen = match self.seen.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if !now => return None,
            Err(std::sync::TryLockError::WouldBlock) => self.seen.locked(),
        };
        if !now && seen.checked.is_some_and(|t| t.elapsed() < CHECK_EVERY) {
            return None;
        }
        seen.checked = Some(std::time::Instant::now());
        let st = stamp(&self.path);
        if st == seen.stamp {
            return None;
        }
        seen.stamp = st;
        match Config::load(&self.path) {
            Ok(cfg) => Some(self.set(cfg)),
            Err(e) => {
                tracing::warn!(
                    "config: {} doesn't load ({e:#}); keeping the settings torii had",
                    self.path.display()
                );
                let mut cfg = (*self.get()).clone();
                cfg.warnings.retain(|w| !w.starts_with(NO_LOAD));
                cfg.warnings.push(format!(
                    "{NO_LOAD} ({e:#}); torii is using the settings it had"
                ));
                self.set(cfg);
                None
            }
        }
    }

    /// Load the file now, as after torii saved it: an error is returned, and
    /// the settings in effect are kept.
    pub fn reload(&self) -> Result<std::sync::Arc<Config>> {
        let mut seen = self.seen.locked();
        let st = stamp(&self.path);
        let cfg = Config::load(&self.path)?;
        seen.stamp = st;
        seen.checked = Some(std::time::Instant::now());
        Ok(self.set(cfg))
    }

    fn set(&self, cfg: Config) -> std::sync::Arc<Config> {
        let cfg = std::sync::Arc::new(cfg);
        *self.cur.writing() = cfg.clone();
        cfg
    }
}

const NO_LOAD: &str = "the config file doesn't load";

fn stamp(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

#[cfg(test)]
fn save_members(path: &Path, members: &[PublicKey]) -> Result<()> {
    change_members(path, |m| *m = members.to_vec()).map(|_| ())
}

/// Change the member list as it is in the file, under the edit lock, so
/// two changes at once both land. Returns the new list.
pub fn change_members(path: &Path, f: impl FnOnce(&mut Vec<PublicKey>)) -> Result<Vec<PublicKey>> {
    let mut out = Vec::new();
    edit(path, |doc| {
        let mut keys: Vec<PublicKey> = doc
            .get("members")
            .and_then(|i| i.as_array_of_tables())
            .map(|a| {
                a.iter()
                    .filter_map(|t| t.get("pubkey").and_then(|v| v.as_str()))
                    .filter_map(|s| PublicKey::parse(s).ok())
                    .collect()
            })
            .unwrap_or_default();
        f(&mut keys);
        let list: Vec<(PublicKey, Option<bool>)> = keys.iter().map(|pk| (*pk, None)).collect();
        set_members(doc, &list);
        out = keys;
        Ok(())
    })?;
    Ok(out)
}

/// Edit the config file in place of its text, keeping its comments, key
/// order and every key the edit doesn't touch; check the result still loads;
/// then replace the file. Edits are serialized, so a dashboard save and a
/// NIP-86 change at the same moment can't drop one another.
pub fn edit(path: &Path, f: impl FnOnce(&mut toml_edit::DocumentMut) -> Result<()>) -> Result<()> {
    static EDITS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one_at_a_time = EDITS.locked();
    let text = std::fs::read_to_string(path)?;
    let mut doc: toml_edit::DocumentMut = text.parse().context("parsing config")?;
    f(&mut doc)?;
    let out = doc.to_string();
    Config::from_text(&out, path).context("the edited config doesn't load")?;
    write_file(path, out.as_bytes())
}

/// Replace a file's contents durably. Prefer a uniquely named temp file,
/// synced, then a rename. Under Docker the config is a bind-mounted file in a
/// directory torii can't write, where neither works: then keep a `.bak` and
/// write in place, synced.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if crate::util::write_atomic(path, bytes).is_ok() {
        return Ok(());
    }
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".bak");
    let _ = std::fs::copy(path, &bak);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Replace `[[members]]` with `members`, keeping each kept member's entry as
/// it was written (settings and comments).
pub fn set_members(doc: &mut toml_edit::DocumentMut, members: &[(PublicKey, Option<bool>)]) {
    let existing: Vec<toml_edit::Table> = doc
        .get("members")
        .and_then(|i| i.as_array_of_tables())
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();
    let mut list = toml_edit::ArrayOfTables::new();
    for (pk, ingest) in members {
        let kept = existing.iter().find(|t| {
            t.get("pubkey")
                .and_then(|v| v.as_str())
                .and_then(|s| PublicKey::parse(s).ok())
                == Some(*pk)
        });
        let mut t = kept.cloned().unwrap_or_else(|| {
            let mut t = toml_edit::Table::new();
            t["pubkey"] = toml_edit::value(pk.to_hex());
            t["ingest"] = toml_edit::value(true);
            t
        });
        if let Some(on) = ingest {
            t["ingest"] = toml_edit::value(*on);
        }
        list.push(t);
    }
    doc.insert("members", toml_edit::Item::ArrayOfTables(list));
}

/// Set `key` in member `pk`'s `[[members]]` table; false if they have none.
pub fn set_member_flag(
    doc: &mut toml_edit::DocumentMut,
    pk: &PublicKey,
    key: &str,
    on: bool,
) -> bool {
    let Some(list) = doc
        .get_mut("members")
        .and_then(|i| i.as_array_of_tables_mut())
    else {
        return false;
    };
    for t in list.iter_mut() {
        let this = t
            .get("pubkey")
            .and_then(|v| v.as_str())
            .and_then(|s| PublicKey::parse(s).ok());
        if this == Some(*pk) {
            t[key] = toml_edit::value(on);
            return true;
        }
    }
    false
}

/// The table at `key` in `doc`, created if missing or not a table.
pub fn table<'a>(doc: &'a mut toml_edit::DocumentMut, key: &str) -> &'a mut toml_edit::Table {
    if !doc.get(key).is_some_and(toml_edit::Item::is_table) {
        doc.insert(key, toml_edit::Item::Table(toml_edit::Table::new()));
    }
    doc[key].as_table_mut().expect("just made a table")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::ToBech32;

    #[test]
    fn domains_are_cleaned_or_refused() {
        for (typed, want) in [
            ("relay.example.com", "relay.example.com"),
            (" wss://Relay.Example.com/ ", "relay.example.com"),
            ("https://relay.example.com/path?x#y", "relay.example.com"),
            ("relay.example.com.", "relay.example.com"),
        ] {
            assert_eq!(clean_domain(typed).as_deref(), Ok(want), "{typed}");
        }
        for typed in [
            "",
            "localhost",
            "192.0.2.1",
            "[::1]",
            "relay.example.com:443",
            "-a.example.com",
            "a..b",
            "a_b.example.com",
            "1.2.3.4.5",
        ] {
            assert!(clean_domain(typed).is_err(), "{typed} was taken");
        }
    }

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

    /// Under Docker the config is a bind-mounted file in a directory torii
    /// can't write: the temp-and-rename fails, so the file is written in
    /// place, with a `.bak` of what was there.
    #[test]
    fn a_config_in_a_read_only_directory_is_written_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("torii-cfg-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("config.toml");
        std::fs::write(&p, "old = 1\n").unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root (as in a build container) writes anyway, so there is no
        // fallback to see.
        if std::fs::File::create(d.join("probe")).is_ok() {
            eprintln!("skipped: running with the privilege to write a read-only directory");
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        let r = write_file(&p, b"new = 2\n");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        r.unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new = 2\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn edits_keep_comments_and_order() {
        let dir = std::env::temp_dir().join(format!("torii-config-c-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let a = nostr::prelude::Keys::generate().public_key();
        std::fs::write(
            &path,
            "# torii's config\nlisten_addr = \"127.0.0.1:1\"  # where it listens\n\n# the people\n[[members]]\npubkey = \"PK\"\n\n[retention]\n# keep notes a month\ndefault_days = 30\n"
                .replace("PK", &a.to_hex()),
        )
        .unwrap();
        let b = nostr::prelude::Keys::generate().public_key();
        save_members(&path, &[a, b]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        for kept in [
            "# torii's config",
            "# where it listens",
            "# the people",
            "# keep notes a month",
        ] {
            assert!(text.contains(kept), "lost {kept:?}:\n{text}");
        }
        assert!(
            text.find("listen_addr").unwrap() < text.find("[retention]").unwrap(),
            "{text}"
        );
        assert!(text.contains(&b.to_hex()));
    }

    #[test]
    fn member_changes_at_the_same_time_all_land() {
        let dir = std::env::temp_dir().join(format!("torii-config-m-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "listen_addr = \"127.0.0.1:1\"\n").unwrap();
        let keys: Vec<PublicKey> = (0..16)
            .map(|_| nostr::prelude::Keys::generate().public_key())
            .collect();
        std::thread::scope(|s| {
            for k in &keys {
                let path = &path;
                s.spawn(move || change_members(path, |m| m.push(*k)).unwrap());
            }
        });
        let cfg = Config::load(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let got = cfg.member_keys();
        assert_eq!(got.len(), keys.len(), "a concurrent change was lost");
        assert!(keys.iter().all(|k| got.contains(k)));
    }

    fn load_text(name: &str, text: &str) -> Result<Config> {
        let dir = std::env::temp_dir().join(format!("torii-config-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, text).unwrap();
        let cfg = Config::load(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        cfg
    }

    #[test]
    fn the_example_configs_load_without_warnings() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        // Both match the defaults, and neither sets the default lists, so a
        // change to those reaches everyone who started from them.
        let bare = load_text("bare", "").unwrap();
        let settled = |c: &Config| {
            let i = &c.ingest;
            let mut w: Vec<_> = c.retention_windows().into_iter().collect();
            w.sort_unstable();
            format!(
                "{:?} {} {} {} {} {} {} {} {} {} {} {w:?} {:?}",
                i.kinds,
                i.refresh_minutes,
                i.initial_lookback_hours,
                i.backfill_page_size,
                i.backfill_max_pages,
                i.max_authors_per_req,
                i.negentropy_sync,
                i.reconcile_hours,
                i.avoid_dead_relays,
                c.retention.default_days,
                c.retention.global_max_gb,
                c.discovery.relays,
            )
        };
        for name in ["config.example.toml", "config.docker.toml.example"] {
            let cfg = Config::load(&root.join(name)).unwrap();
            assert!(cfg.warnings.is_empty(), "{name}: {:?}", cfg.warnings);
            assert_eq!(
                settled(&cfg),
                settled(&bare),
                "{name} differs from the defaults"
            );
            let doc: toml_edit::DocumentMut = std::fs::read_to_string(root.join(name))
                .unwrap()
                .parse()
                .unwrap();
            for (table, key) in [
                ("ingest", "kinds"),
                ("retention", "tiers"),
                ("discovery", "relays"),
            ] {
                assert!(
                    doc.get(table).and_then(|t| t.get(key)).is_none(),
                    "{name} pins {table}.{key}"
                );
            }
        }
    }

    #[test]
    fn config_mistakes_are_named() {
        let pk = nostr::prelude::Keys::generate().public_key().to_hex();
        let cfg = load_text(
            "warn",
            &format!(
                "max_conns_per_ip = 200000\ntrusted_proxies = [\"10.0.0.0/8\", \"10.0.0.0/33\", \"proxy.lan\"]\n\n[ingest]\nwot_inbx = false\n\n[retenton]\ndefault_days = 3\n\n[[members]]\npubkey = \"{pk}\"\n\n[[members]]\npubkey = \"npub1nope\"\n"
            ),
        )
        .unwrap();
        let all = cfg.warnings.join("\n");
        for want in [
            "ingest.wot_inbx",
            "retenton",
            "npub1nope",
            "10.0.0.0/33",
            "proxy.lan",
            "200000",
        ] {
            assert!(all.contains(want), "no warning about {want}:\n{all}");
        }
        assert_eq!(cfg.warnings.len(), 6, "{all}");
        assert_eq!(cfg.trusted_proxies, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(cfg.max_conns_per_ip, 100_000);
    }

    #[test]
    fn a_bad_owner_or_a_shared_dashboard_address_refuses_to_load() {
        let e = load_text("owner", "[dashboard]\nowner = \"npub1typo\"\n").unwrap_err();
        assert!(format!("{e:#}").contains("owner"), "{e:#}");
        let e = load_text(
            "listen",
            "listen_addr = \"127.0.0.1:4000\"\n[dashboard]\nlisten_addr = \"127.0.0.1:4000\"\n",
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("listen_addr"), "{e:#}");
    }

    #[test]
    fn two_listeners_on_one_address_refuse_to_load() {
        for (name, text) in [
            (
                "onion-dash",
                "[tor]\nonion_listen = \"127.0.0.1:3335\"\n[dashboard]\nlisten_addr = \"127.0.0.1:3335\"\n",
            ),
            (
                "relay-onion",
                "listen_addr = \"0.0.0.0:3334\"\n[tor]\nonion_listen = \"127.0.0.1:3334\"\n",
            ),
            (
                "onion-metrics",
                "[tor]\nonion_listen = \"[::1]:9000\"\n[metrics]\nlisten_addr = \"[::]:9000\"\n",
            ),
        ] {
            let e = load_text(name, text).unwrap_err();
            assert!(format!("{e:#}").contains("clashes"), "{name}: {e:#}");
        }
        // The documented layout: relay, onion and dashboard apart.
        load_text(
            "apart",
            "listen_addr = \"127.0.0.1:3334\"\n[tor]\nonion_listen = \"127.0.0.1:3335\"\n[dashboard]\nlisten_addr = \"127.0.0.1:3336\"\n[metrics]\nlisten_addr = \"127.0.0.2:3335\"\n",
        )
        .unwrap();
    }

    #[test]
    fn sizes_that_would_wrap_refuse_to_load() {
        // 2^34 + 1 GiB shifted into bytes wraps to 1 GiB.
        for (name, text) in [
            ("cap", "[retention]\nglobal_max_gb = 17179869185\n"),
            ("map", "map_size_gb = 17179869185\n"),
        ] {
            let e = load_text(name, text).unwrap_err();
            assert!(format!("{e:#}").contains("at most"), "{name}: {e:#}");
        }
        let cfg = load_text(
            "big",
            "map_size_gb = 65536\n[retention]\nglobal_max_gb = 65536\n",
        )
        .unwrap();
        assert_eq!(cfg.global_max_bytes(), 1 << 46);
        assert_eq!(cfg.map_bytes() as u64, 1 << 46);
    }

    #[test]
    fn an_edit_that_would_not_load_is_refused() {
        let dir = std::env::temp_dir().join(format!("torii-config-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let before = "listen_addr = \"127.0.0.1:3334\"\n";
        std::fs::write(&path, before).unwrap();
        let r = edit(&path, |doc| {
            table(doc, "dashboard")["listen_addr"] = toml_edit::value("127.0.0.1:3334");
            Ok(())
        });
        assert!(r.is_err(), "a clashing edit was written");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_config_that_stops_loading_keeps_the_old_settings_and_says_so() {
        let dir = std::env::temp_dir().join(format!("torii-config-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "max_query_limit = 77\n").unwrap();
        let live = Live::new(&path, Config::load(&path).unwrap());
        assert!(
            live.changed(true).is_none(),
            "an unchanged file was loaded again"
        );

        std::fs::write(&path, "max_query_limit = [\n").unwrap();
        assert!(live.changed(true).is_none());
        let cfg = live.get();
        assert_eq!(cfg.max_query_limit, 77);
        assert!(
            cfg.warnings.iter().any(|w| w.contains("doesn't load")),
            "{:?}",
            cfg.warnings
        );
        assert!(live.reload().is_err());

        std::fs::write(&path, "max_query_limit = 88\n").unwrap();
        let cfg = live.changed(true).expect("the fixed file wasn't loaded");
        assert_eq!(cfg.max_query_limit, 88);
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        assert_eq!(live.get().max_query_limit, 88);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
