//! torii: a private relay for you and people you trust. Members sign in
//! with NIP-42 and each sees only their own events, their follows' events and
//! what is addressed to them.
//!
//! The relay is this library and `main.rs` only calls [`main`]. It is a
//! library so the fuzz targets in `fuzz/` can reach the parsers; nothing but
//! [`main`] and, with `--cfg fuzzing`, [`fuzz`] is meant for use outside.

mod config;
mod conn;
mod coverage;
mod dashboard;
mod hydrate;
mod ingest;
mod kinds;
mod listen;
mod metrics;
mod monitors;
mod net;
mod nip86;
mod nip98;
mod outbox;
mod own;
mod personal;
mod pool;
mod profile;
mod retention;
mod scope;
mod serve;
mod stats;
mod thread;
mod upgrade;
mod util;
mod zaps;

#[cfg(fuzzing)]
pub mod fuzz;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nostr::prelude::Event;
use serde_json::json;
use tokio::sync::broadcast;

use crate::config::Config;
use crate::scope::{Access, View};

/// Where relay lists and follow lists are looked up when `[discovery] relays`
/// is empty.
pub const DEFAULT_DISCOVERY_RELAYS: [&str; 3] = [
    "wss://purplepag.es",
    "wss://nos.lol",
    "wss://relay.primal.net",
];

/// A new event for live subscribers, serialized once for every connection
/// it goes to.
pub struct LiveEvent {
    pub ev: Event,
    pub json: String,
}

impl LiveEvent {
    pub fn new(ev: Event) -> Self {
        let json = ev.as_json();
        Self { ev, json }
    }
}

/// What [`AppState::save_config`] did with a saved change.
pub enum ConfigSaved {
    Applied,
    /// Written, but the file doesn't load, for this reason.
    Kept(anyhow::Error),
}

pub struct AppState {
    pub view: Arc<View>,
    /// Wakes the committer thread: members' saves queued with nobody
    /// committing them (see [`View::save_then`]).
    pub commit: std::sync::mpsc::Sender<()>,
    pub outbox: Arc<outbox::Outbox>,
    /// The addresses torii answers to (see own.rs).
    pub own: Arc<own::OwnHosts>,
    pub live: broadcast::Sender<Arc<LiveEvent>>,
    pub config_path: PathBuf,
    /// The config torii started with. Every setting applies live, so
    /// nothing reads this; [`Self::config`] has the config in effect.
    pub cfg: Config,
    settings: Arc<config::Live>,
    pub wake: stats::Wake,
    pub personal: Arc<personal::Personal>,
    pub ingest_stats: Arc<stats::IngestStats>,
    /// The first pass after setup, for the dashboard.
    pub warmup: stats::WarmupTracker,
    /// How the current routing's relays are doing.
    pub profiler: Arc<profile::Profiler>,
    /// Which relays have proven to deliver nothing, across restarts.
    pub reputation: Arc<profile::Reputation>,
    /// What trusted NIP-66 monitors say about the source relays.
    pub monitors: Arc<monitors::Monitors>,
    /// Fetches what ingested events point at.
    pub hydrator: Arc<hydrate::Hydrator>,
    /// Fetches conversations members are in.
    pub threads: Arc<thread::Threads>,
    /// Admits every TCP connection, on the relay's and the dashboard's
    /// listeners alike.
    pub gate: Arc<serve::Gate>,
    /// Each member's last few signed-in clients, for their Overview.
    pub clients: conn::RecentClients,
    /// NIP-98 auth for the dashboard sign-in and NIP-86.
    pub nip98: nip98::Nip98,
    /// The listeners, moved live when their addresses change. Set once
    /// they're bound.
    pub listeners: std::sync::OnceLock<Arc<listen::Listeners>>,
    /// Public mode's per-address rates for readers who aren't members.
    pub public_rate: conn::PublicRate,
    /// A `map_size_gb` or `data_dir` change being applied; one at a time.
    storage_change: Arc<std::sync::Mutex<()>>,
    /// What the last storage change said, for the owner's dashboard: why it
    /// failed, or where the old data directory was left.
    pub storage_notes: Arc<std::sync::Mutex<Vec<String>>>,
}

impl AppState {
    /// The config in effect. A change to the file (a dashboard or NIP-86
    /// save, or a hand edit) is picked up within a second and applied.
    pub fn config(&self) -> Arc<Config> {
        if let Some(cfg) = self.settings.changed(false) {
            self.apply(&cfg);
        }
        self.settings.get()
    }

    /// Whether fetching from other relays is paused (`[ingest] paused`).
    pub fn paused(&self) -> bool {
        self.config().ingest.paused
    }

    /// The config as the file has it this moment, for decisions that must
    /// not use a settings change older than a second (who the owner is).
    pub fn config_now(&self) -> Arc<Config> {
        if let Some(cfg) = self.settings.changed(true) {
            self.apply(&cfg);
        }
        self.settings.get()
    }

    /// Load and apply the config torii just saved. Errors if it doesn't
    /// load, keeping the settings in effect.
    pub fn apply_config(&self) -> anyhow::Result<()> {
        let cfg = self.settings.reload()?;
        self.apply(&cfg);
        Ok(())
    }

    /// Write a change to the config file and put it into effect, as the
    /// dashboard's settings and NIP-86 do. [`ConfigSaved::Kept`] means the file
    /// was written but doesn't apply, so the settings in effect stay.
    pub fn save_config(
        &self,
        change: impl FnOnce(&mut toml_edit::DocumentMut),
    ) -> anyhow::Result<ConfigSaved> {
        config::edit(&self.config_path, |doc| {
            change(doc);
            Ok(())
        })?;
        Ok(match self.apply_config() {
            Ok(()) => ConfigSaved::Applied,
            Err(e) => ConfigSaved::Kept(e),
        })
    }

    /// Move the store to a new `data_dir`, or give it a new `map_size_gb`,
    /// in the background. Both copy or reopen the store while it serves.
    /// Changes wait their turn, and each applies the config in effect when
    /// its turn comes, not the one that queued it.
    fn apply_storage(&self, cfg: &Config) {
        if self.view.map_bytes() == cfg.map_bytes() as u64
            && self.view.store_dir() == cfg.data_dir.join("store")
        {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (view, personal, reputation, settings) = (
            self.view.clone(),
            self.personal.clone(),
            self.reputation.clone(),
            self.settings.clone(),
        );
        let (lock, notes) = (self.storage_change.clone(), self.storage_notes.clone());
        rt.spawn_blocking(move || {
            let _one = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let cfg = settings.get();
            let (map, dir) = (cfg.map_bytes(), cfg.data_dir.clone());
            let mut said = Vec::new();
            let from = view.store_dir();
            let to = dir.join("store");
            if from != to {
                let old = from.parent().unwrap_or(&from).to_path_buf();
                match move_data_dir(&view, &personal, &reputation, &from, &dir) {
                    Ok(Moved::Whole) => {
                        tracing::info!("settings: data moved to {}, applied live", dir.display());
                        said.push(format!(
                            "data_dir moved to {}. The old copy at {} is no longer used and can be deleted.",
                            dir.display(),
                            old.display()
                        ));
                    }
                    Ok(Moved::Partly(missing)) => {
                        let line = format!(
                            "data_dir moved to {}, but some state files couldn't be written there ({missing}). Keep the old copy at {}, and copy those files over from it before restarting torii.",
                            dir.display(),
                            old.display()
                        );
                        tracing::warn!("settings: {line}");
                        said.push(line);
                    }
                    Err(e) => {
                        tracing::warn!("settings: can't move the data to {}: {e}", dir.display());
                        said.push(format!(
                            "data_dir: can't move the data to {}: {e}. {}",
                            dir.display(),
                            put_data_dir_back(&cfg.path, &old)
                        ));
                    }
                }
            }
            if view.map_bytes() != map as u64 {
                match view.resize_store(map) {
                    Ok(()) => tracing::info!("settings: map_size_gb now {}, applied live", map >> 30),
                    Err(e) => {
                        tracing::warn!("settings: can't change map_size_gb: {e}");
                        said.push(format!("map_size_gb: {e}"));
                    }
                }
            }
            *notes.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = said;
        });
    }

    /// Put a new config into effect: the member list, the WoT filter switch,
    /// the discovery relays, a fresh resolve and trust load, and Tor. Other
    /// settings are read where they're used; those that need a restart are
    /// listed in config.example.toml.
    fn apply(&self, cfg: &Config) {
        self.view.set_members(cfg.member_keys());
        self.view.set_max_limit(cfg.max_query_limit);
        self.view.set_public(cfg.public_members());
        self.own.reconfigure(cfg);
        self.gate
            .reconfigure(cfg.max_conns_per_ip as usize, cfg.proxies.clone());
        self.view.set_wot_inbox(cfg.ingest.wot_inbox != Some(false));
        self.outbox.set_discovery(cfg.discovery_relays());
        // Tor routing, on, off or to another proxy: connections that went
        // the old way close and redial the new way. First, so the resolve
        // below already dials the new way.
        let proxy = cfg.tor.enabled.then_some(cfg.tor.socks5.as_str());
        if net::route_via_tor(proxy) {
            pool::forget_penalties();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(pool::close_rerouted());
            }
            match proxy {
                Some(p) => tracing::info!("tor: outbound routing through {p}, applied live"),
                None => tracing::info!(
                    "tor: outbound routing off, applied live; relays are dialled directly"
                ),
            }
        }
        if let (Some(l), Ok(rt)) = (
            self.listeners.get().cloned(),
            tokio::runtime::Handle::try_current(),
        ) {
            let cfg = cfg.clone();
            rt.spawn(async move { l.apply(&cfg).await });
        }
        self.apply_storage(cfg);
        self.wake.resolve.notify_one();
        self.wake.wot.notify_one();
        tracing::info!("settings: reloaded and applied live");
    }
}

/// Command-line flags (`-config x`, `--config=x`).
struct Args {
    config: PathBuf,
    /// Probe `/healthz` and exit 0 or 1, for container health checks.
    health: bool,
    /// `-verbose`: torii's own debug messages too.
    verbose: bool,
}

fn args() -> Args {
    let mut out = Args {
        config: PathBuf::from("config.toml"),
        health: false,
        verbose: false,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let flag = a.trim_start_matches('-');
        match flag.split_once('=') {
            Some(("config", p)) => out.config = PathBuf::from(p),
            _ => match flag {
                "config" => {
                    if let Some(p) = it.next() {
                        out.config = PathBuf::from(p);
                    }
                }
                "health" => out.health = true,
                "verbose" => out.verbose = true,
                _ => {
                    eprintln!("unknown flag {a}; usage: torii [-config path] [-health] [-verbose]");
                    std::process::exit(2);
                }
            },
        }
    }
    out
}

/// Ask a running torii's `/healthz` on `listen_addr`: 0 if it answers 200.
async fn health_probe(listen_addr: &str) -> i32 {
    let Some((host, port)) = listen_addr.rsplit_once(':') else {
        return 1;
    };
    let host = match host.trim_matches(['[', ']']) {
        "" | "0.0.0.0" | "::" => "127.0.0.1",
        h => h,
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    // Plain HTTP over a socket: an HTTPS-capable client would need the
    // system's CA certificates, which a minimal container may not have.
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let probe = async {
        let mut sock = tokio::net::TcpStream::connect(format!("{host}:{port}")).await?;
        sock.write_all(
            format!("GET /healthz HTTP/1.0\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut head = [0u8; 12];
        let mut n = 0;
        while n < head.len() {
            match sock.read(&mut head[n..]).await? {
                0 => break,
                k => n += k,
            }
        }
        std::io::Result::Ok(head[..n] == *b"HTTP/1.0 200" || head[..n] == *b"HTTP/1.1 200")
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
        Ok(Ok(true)) => 0,
        _ => 1,
    }
}

/// Bound to every interface, or to an address other than loopback.
fn non_loopback(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    match host.trim_matches(['[', ']']) {
        "" | "0.0.0.0" | "::" => true,
        "localhost" => false,
        h => h
            .parse::<std::net::IpAddr>()
            .map_or(true, |ip| !ip.is_loopback()),
    }
}

/// Startup warnings about settings that quietly break things.
fn warn_about(cfg: &Config) {
    let tls = cfg.service_url.starts_with("wss") || cfg.service_url.starts_with("https");
    if !cfg.trusted_proxies.is_empty() && !tls {
        tracing::warn!(
            "config: trusted_proxies is set (public TLS front) but service_url={:?} is not wss://, so clients' sign-ins for the public address will be refused. Set service_url to your public wss:// URL.",
            cfg.service_url
        );
    }
    if cfg.service_url.is_empty() && cfg.private_hosts.is_empty() && non_loopback(&cfg.listen_addr)
    {
        tracing::warn!(
            "config: NOTE listen_addr={:?} is not loopback, and neither service_url nor private_hosts is set. torii accepts sign-ins for localhost, its onion address and this machine's own addresses. If clients reach it by any other name (a LAN hostname, a MagicDNS name, a TLS proxy's domain, or the host's address when torii runs in Docker), add that to private_hosts, or set service_url to the public wss:// URL, or every AUTH will be refused.",
            cfg.listen_addr
        );
    }
    if let Some(note) = cfg.cap_warning() {
        tracing::info!("config: NOTE {note}");
    }
    for w in &cfg.warnings {
        tracing::warn!("config: {w}");
    }
    if cfg.member_keys().is_empty() {
        tracing::warn!(
            "config: no [[members]] configured; every read will be rejected as unauthorized. Add at least your own npub to config."
        );
    }
}

/// Clears a "job running" flag however the job ends, a panic included, so
/// the job can be started again without a restart.
pub struct ClearOnDrop<'a>(pub &'a std::sync::atomic::AtomicBool);

impl Drop for ClearOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How long shutdown may take before torii exits anyway.
const SHUTDOWN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// The largest client message torii reads.
const MAX_MESSAGE_BYTES: usize = net::MAX_EVENT_BYTES;

async fn root(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    ticket: Option<axum::Extension<Arc<serve::Ticket>>>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(ws) = ws {
        let ticket = ticket.map(|axum::Extension(t)| t);
        // Through a trusted proxy, the client is the address it forwards.
        let client = state.config().proxies.client_ip(peer.ip(), &headers);
        let agent = conn::agent_of(&headers);
        if let Some(t) = &ticket
            && client != peer.ip().to_canonical()
        {
            t.forwarded_for(client);
        }
        // A bigger message ends the connection
        // before it is buffered, AUTH or not.
        return ws
            .max_message_size(MAX_MESSAGE_BYTES)
            .max_frame_size(MAX_MESSAGE_BYTES)
            .on_upgrade(move |socket| async move {
                conn::serve(socket, state, ticket, client, agent).await;
            });
    }
    let wants_nip11 = headers
        .get(header::ACCEPT)
        .and_then(|a| a.to_str().ok())
        .is_some_and(|a| a.contains("application/nostr+json"));
    if wants_nip11 {
        let cfg = state.config();
        // In public mode anyone may read members' public events and send
        // them replies, so reads aren't behind AUTH; writes are still
        // restricted to what's addressed to members.
        let public = state.view.public_mode();
        let description = if public && cfg.relay_info.description.is_empty() {
            "A personal relay: it serves its members' public notes, and takes replies and mentions for them."
        } else {
            cfg.relay_info.description.as_str()
        };
        let mut info = json!({
            "name": cfg.relay_info.name,
            "description": description,
            "software": "https://github.com/Letdown2491/torii",
            "version": env!("CARGO_PKG_VERSION"),
            "supported_nips": [1, 9, 11, 40, 42, 45, 50, 62, 67, 70, 77, 86],
            "limitation": {
                "auth_required": !public,
                "restricted_writes": true,
                "max_limit": state.view.max_limit(),
                "default_limit": state.view.max_limit(),
                "max_message_length": MAX_MESSAGE_BYTES,
                "max_subscriptions": conn::limits::SUBSCRIPTIONS,
                "max_filters": conn::limits::FILTERS,
                "max_subid_length": conn::limits::SUBID_LENGTH,
            },
        });
        // Unset fields are left out, not sent empty: "" isn't a URL.
        for (k, v) in [
            ("icon", &cfg.relay_info.icon),
            ("contact", &cfg.relay_info.contact),
        ] {
            if !v.is_empty() {
                info[k] = json!(v);
            }
        }
        return (
            [(header::CONTENT_TYPE, "application/nostr+json")],
            cors(),
            Json(info),
        )
            .into_response();
    }
    if state.config().dashboard.listen_addr.trim().is_empty() {
        return dashboard::index();
    }
    (StatusCode::OK, "torii: connect with a nostr client").into_response()
}

async fn management(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let ip = state.config().proxies.client_ip(peer.ip(), &headers);
    let (status, resp) = nip86::handle(state, ip, headers, path, body.to_vec()).await;
    (
        status,
        [(header::CONTENT_TYPE, "application/nostr+json+rpc")],
        cors(),
        Json(resp),
    )
        .into_response()
}

/// NIP-11 asks for all three CORS headers, so web clients can read the
/// relay's information (and, with NIP-98 auth, call NIP-86).
fn cors() -> [(header::HeaderName, &'static str); 3] {
    [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Accept, Authorization, Content-Type",
        ),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
    ]
}

/// Run `work` on a blocking thread before torii serves: an upgrade.
/// Meanwhile the relay address answers `/healthz` with 200 and
/// `{"status": "upgrading"}` (so a container health check doesn't restart
/// torii partway) and 503, saying `busy`, to everything else.
async fn while_upgrading<T: Send + 'static>(
    cfg: &Config,
    gate: Arc<serve::Gate>,
    busy: &'static str,
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let listener = tokio::net::TcpListener::bind(&cfg.listen_addr).await?;
    let waiting = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status": "upgrading"})) }),
        )
        .fallback(move || async move {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "30")],
                busy,
            )
        });
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve::serve(listener, waiting, gate, serve::Port::Relay, async {
            let _ = stopped.await;
        })
        .await
    });
    let done = tokio::task::spawn_blocking(work).await;
    let _ = stop.send(());
    server.await??;
    done?
}

/// Move 0.38's events into `store` before torii serves (see
/// [`while_upgrading`]).
async fn upgrade_from_0_38(
    store: torii_store::Store,
    cfg: &Config,
    gate: Arc<serve::Gate>,
) -> anyhow::Result<torii_store::Store> {
    let data_dir = cfg.data_dir.clone();
    let (path, map) = (cfg.data_dir.join("store"), cfg.map_bytes());
    let busy = "torii is moving its events over from 0.38 and will be back shortly.\n";
    while_upgrading(cfg, gate, busy, move || {
        if let Err(e) = upgrade::run(&store, &data_dir) {
            tracing::warn!("upgrade: {e}");
        }
        // LMDB keeps the pages of the move's large transactions for reuse,
        // tens of MB the relay never needs again: reopening lets them go.
        store.close();
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        // SAFETY: malloc_trim only hands free heap memory back to the system.
        unsafe {
            libc::malloc_trim(0);
        }
        Ok(torii_store::Store::open(&path, map)?)
    })
    .await
}

/// Open the store, first rewriting it in this release's layout if an
/// older release wrote it (see [`while_upgrading`]).
async fn open_store(cfg: &Config, gate: Arc<serve::Gate>) -> anyhow::Result<torii_store::Store> {
    let (path, map) = (cfg.data_dir.join("store"), cfg.map_bytes());
    if !torii_store::needs_upgrade(&path)? {
        return Ok(torii_store::Store::open(&path, map)?);
    }
    let busy = "torii is upgrading its store and will be back shortly.\n";
    while_upgrading(cfg, gate, busy, move || {
        Ok(torii_store::Store::open(&path, map)?)
    })
    .await
}

/// The dashboard's routes on the relay port answer only while it has no
/// listener of its own: not as soon as the config names an address, which
/// may not bind, but once that address is actually listening.
async fn dashboard_here(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let cfg = state.config();
    let own = match state.listeners.get() {
        Some(l) => l.dashboard_own(),
        None => !cfg.dashboard.listen_addr.trim().is_empty(),
    };
    if own {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(req).await
}

/// A browser's CORS preflight for the relay URL.
async fn preflight() -> Response {
    (StatusCode::NO_CONTENT, cors()).into_response()
}

/// How a data directory move ended, once the store itself moved.
enum Moved {
    /// Everything is in the new directory.
    Whole,
    /// The store moved, but these state files didn't make it.
    Partly(String),
}

/// Move torii's data to `to` while it serves: the store as a compacted copy,
/// then the small state files, which are written fresh from memory there.
/// The old directory is left in place. An error means nothing moved: torii
/// still uses the old directory.
fn move_data_dir(
    view: &View,
    personal: &personal::Personal,
    reputation: &profile::Reputation,
    from_store: &std::path::Path,
    to: &std::path::Path,
) -> anyhow::Result<Moved> {
    std::fs::create_dir_all(to)?;
    view.relocate_store(&to.join("store"))?;
    let mut missing = Vec::new();
    let mut failed = |name: &std::ffi::OsStr, e: &dyn std::fmt::Display| {
        tracing::warn!(
            "settings: can't write {} in the new data_dir: {e}",
            name.display()
        );
        missing.push(name.to_string_lossy().into_owned());
    };
    // Every file torii keeps beside the store, copied as it is: the ones
    // nothing holds in memory (the warm-up marker, the 0.38 move's
    // progress) stay that way, and the rest are written fresh below.
    let mut old_files = Vec::new();
    // Past the store's move, nothing returns an error: the store is in the
    // new directory now, and a missing file is reported instead.
    if let Some(from) = from_store.parent() {
        match std::fs::read_dir(from) {
            Ok(dir) => {
                for e in dir.flatten() {
                    let (path, name) = (e.path(), e.file_name());
                    if !path.is_file() {
                        continue;
                    }
                    if !to.join(&name).exists()
                        && let Err(e) = std::fs::copy(&path, to.join(&name))
                    {
                        // A temporary file that was renamed away meanwhile.
                        if e.kind() == std::io::ErrorKind::NotFound {
                            continue;
                        }
                        failed(&name, &e);
                    }
                    old_files.push(name);
                }
            }
            Err(e) => failed(std::ffi::OsStr::new("the old folder's other files"), &e),
        }
    }
    for (name, e) in personal.relocate(to) {
        failed(std::ffi::OsStr::new(name), &e);
    }
    if let Err(e) = reputation.relocate(to.join(profile::REPUTATION_FILE)) {
        failed(std::ffi::OsStr::new(profile::REPUTATION_FILE), &e);
    }
    view.relocate_vanished(to.join(VANISHED_FILE));
    if let Err(e) = view.relocate_bans(to.join(BANS_FILE)) {
        failed(std::ffi::OsStr::new(BANS_FILE), &e);
    }
    if let Err(e) = personal::save_atomic(&personal.trust_path(), &view.trust_json()) {
        failed(std::ffi::OsStr::new(personal::TRUST), &e);
    }
    // Whatever the old directory held must be in the new one as a file.
    for name in old_files {
        if !to.join(&name).is_file() && !missing.iter().any(|m| *m == *name.to_string_lossy()) {
            missing.push(name.to_string_lossy().into_owned());
        }
    }
    Ok(if missing.is_empty() {
        Moved::Whole
    } else {
        missing.sort();
        missing.dedup();
        Moved::Partly(missing.join(", "))
    })
}

/// After a failed move, point the config's `data_dir` back at `old`, where
/// the data still is, so a restart doesn't open an empty store. Says what
/// happened, for the owner.
fn put_data_dir_back(path: &std::path::Path, old: &std::path::Path) -> String {
    let Some(old_text) = old.to_str() else {
        return format!(
            "The config still names the new folder: set data_dir back to {} before restarting torii, or it starts with an empty store.",
            old.display()
        );
    };
    match config::edit(path, |doc| {
        doc["data_dir"] = toml_edit::value(old_text);
        Ok(())
    }) {
        Ok(()) => {
            tracing::info!("settings: data_dir put back to {old_text}, where the data still is");
            format!("data_dir is back to {old_text}, where the data still is.")
        }
        Err(e) => {
            tracing::warn!("settings: can't put data_dir back to {old_text}: {e:#}");
            format!(
                "The config still names the new folder, and putting it back failed ({e:#}): set data_dir back to {old_text} before restarting torii, or it starts with an empty store."
            )
        }
    }
}

/// The requests to vanish torii honours (see scope/vanish.rs).
const VANISHED_FILE: &str = "vanished.json";
/// The owner's ban lists (see scope/bans.rs).
const BANS_FILE: &str = "bans.json";

/// Logs go to stderr, one line each, with a timestamp and level. `RUST_LOG`
/// picks what's shown, per module (`RUST_LOG=torii::outbox=debug`);
/// without it, info and up, or torii's own debug messages too with
/// `-verbose`. `TORII_LOG_FORMAT=json` writes JSON lines, with each
/// message's module, for log collectors.
fn init_logging(verbose: bool) {
    use tracing_subscriber::EnvFilter;
    let default = if verbose {
        "info,torii=debug,torii_store=debug"
    } else {
        "info"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    let json = std::env::var("TORII_LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"));
    let fmt = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    // Messages name their subsystem already ("ingest: ..."), so the plain
    // format leaves the module out, as the lines read before.
    let _ = if json {
        fmt.json().with_target(true).try_init()
    } else {
        fmt.with_target(false).try_init()
    };
}

/// Run torii: read the config the command line names and serve until a
/// shutdown signal.
pub fn main() -> anyhow::Result<()> {
    limit_arenas();
    run()
}

/// glibc gives each thread that allocates under contention an arena of its
/// own, and keeps what they free. REQs run on tokio's blocking threads, a
/// couple of hundred under load, and the arenas held twice the memory torii
/// used. Eight hold it to about half, for a tenth of peak query throughput.
/// `MALLOC_ARENA_MAX`, if set, still decides.
fn limit_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        // SAFETY: called first thing in main, before any other thread
        // exists; mallopt only changes the allocator's tuning.
        unsafe {
            libc::mallopt(libc::M_ARENA_MAX, 8);
        }
    }
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    let args = args();
    init_logging(args.verbose);
    metrics::started();
    let path = args.config;
    let cfg = Config::load(&path)?;
    // rustls needs a crypto provider chosen before any HTTP client is built.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Probe only: the running torii holds the store.
    if args.health {
        std::process::exit(health_probe(&cfg.listen_addr).await);
    }
    warn_about(&cfg);
    if net::loopback_relays_allowed() {
        tracing::warn!(
            "WARNING: TORII_TEST_ALLOW_LOOPBACK_RELAYS=1: dialing relays on loopback IPs. Black-box suite only."
        );
    }
    if cfg.tor.enabled {
        net::route_via_tor(Some(&cfg.tor.socks5));
        tracing::info!(
            "tor: outbound connections routed through SOCKS5 {}",
            cfg.tor.socks5
        );
    }
    let gate = serve::Gate::new(
        cfg.max_conns_per_ip as usize,
        serve::connection_budget(),
        cfg.proxies.clone(),
    );
    let mut store = open_store(&cfg, gate.clone()).await?;
    if upgrade::pending(&cfg.data_dir) {
        store = upgrade_from_0_38(store, &cfg, gate.clone()).await?;
    }
    let view = View::new(
        store,
        Access::new(cfg.member_keys()),
        cfg.max_query_limit,
        cfg.ingest.wot_inbox != Some(false),
    );
    view.load_follows();
    view.load_mutes();
    view.set_public(cfg.public_members());
    let view = Arc::new(view);
    let discovery = cfg.discovery_relays();
    let personal = Arc::new(personal::Personal::load(&cfg.data_dir));
    // A file that doesn't parse is moved aside, so the next change doesn't
    // overwrite every member's lists with just that change.
    if let Ok(b) = std::fs::read(personal.trust_path())
        && !view.load_trust(&b)
    {
        personal::set_aside(&personal.trust_path(), "not the expected JSON");
    }
    for (member, keys) in personal.all_private_mutes() {
        view.set_private_mutes(member, keys);
    }
    if let Ok(b) = std::fs::read(personal.threads_path())
        && !view.load_threads(&b)
    {
        personal::set_aside(&personal.threads_path(), "not the expected JSON");
    }
    let own = Arc::new(own::OwnHosts::new(&cfg));
    let vanished = cfg.data_dir.join(VANISHED_FILE);
    if !view.setup_vanish(scope::VanishSetup {
        path: vanished.clone(),
        own: own.clone(),
    }) {
        personal::set_aside(&vanished, "not the expected JSON");
    }
    let bans = cfg.data_dir.join(BANS_FILE);
    if !view.setup_bans(bans.clone()) {
        personal::set_aside(&bans, "not the expected JSON");
    }
    let outbox = Arc::new(outbox::Outbox::new(
        view.clone(),
        personal.clone(),
        discovery.clone(),
        own.clone(),
    ));
    let (live, _) = broadcast::channel(4096);
    // Members' saves commit on a thread of their own, so a busy blocking
    // pool never holds up a write (and the live events waiting on it).
    let (commit, wake) = std::sync::mpsc::channel::<()>();
    {
        let view = view.clone();
        // What a save's answer sets off (the outbox's sends) runs on tokio.
        let rt = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("commit".into())
            .spawn(move || {
                let _rt = rt.enter();
                while wake.recv().is_ok() {
                    view.commit_queued();
                }
            })?;
    }
    let state = Arc::new(AppState {
        view,
        commit,
        outbox,
        own,
        live,
        settings: Arc::new(config::Live::new(&path, cfg.clone())),
        config_path: path,
        cfg: cfg.clone(),
        wake: stats::Wake::default(),
        personal,
        ingest_stats: Arc::default(),
        warmup: Default::default(),
        profiler: Arc::default(),
        monitors: Arc::default(),
        hydrator: Arc::default(),
        threads: Arc::default(),
        gate: gate.clone(),
        clients: conn::RecentClients::default(),
        nip98: nip98::Nip98::default(),
        listeners: std::sync::OnceLock::new(),
        public_rate: conn::PublicRate::default(),
        storage_change: Arc::default(),
        storage_notes: Arc::default(),
        reputation: Arc::new(profile::Reputation::load(
            cfg.data_dir.join(profile::REPUTATION_FILE),
        )),
    });

    hydrate::start(state.clone());
    thread::start(state.clone());
    tokio::spawn(ingest::Ingest::new(state.clone()).run());
    tokio::spawn(retention::run(state.clone()));
    tokio::spawn(state.outbox.clone().retry_loop());
    // Hand edits to the config apply without waiting for something to ask.
    {
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                s.config();
            }
        });
    }
    // Delivery records change with every post a member sends on: save them
    // every few seconds rather than each time.
    {
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let p = s.personal.clone();
                let _ = tokio::task::spawn_blocking(move || p.save_blasts()).await;
            }
        });
    }
    tokio::spawn(retention::compact_loop(state.clone()));
    tokio::spawn(state.ingest_stats.clone().run());

    // The dashboard shares the relay port unless it has an address of its own,
    // which keeps the sign-in and settings off a public relay port.
    // The dashboard's routes are on the relay port too, where they answer
    // only while the dashboard has no address of its own; moving it needs no
    // new router.
    let relay_app =
        Router::new()
            .route("/", get(root).post(management).options(preflight))
            .route("/healthz", get(dashboard::health))
            .route("/tls-ask", get(dashboard::tls_ask))
            .with_state(state.clone())
            .merge(dashboard::router(state.clone()).route_layer(
                axum::middleware::from_fn_with_state(state.clone(), dashboard_here),
            ));
    let listeners = listen::Listeners::new(
        gate.clone(),
        relay_app,
        dashboard::own_router(state.clone()),
        Router::new()
            .route("/metrics", get(metrics::serve))
            .with_state(state.clone()),
    );
    listeners.start(&cfg).await?;
    let _ = state.listeners.set(listeners.clone());

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!("torii: shutting down");
    // A second signal, or a shutdown that overruns, ends it at once.
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => tracing::warn!("torii: second signal, exiting now"),
            _ = tokio::signal::ctrl_c() => tracing::warn!("torii: second signal, exiting now"),
            _ = tokio::time::sleep(SHUTDOWN_DEADLINE) => tracing::warn!("torii: shutdown took too long, exiting now"),
        }
        std::process::exit(1);
    });
    // Save what's only written on a timer, so a restart loses nothing.
    let save = |s: &AppState| {
        tokio::task::block_in_place(|| {
            thread::flush(s);
            s.reputation.save();
            s.personal.save_blasts();
        })
    };
    save(&state);
    listeners.stop().await;
    // Again, for what connections changed while they drained.
    save(&state);
    Ok(())
}
