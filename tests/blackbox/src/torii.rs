//! Runs the torii binary under test.
//!
//! The contract with the binary is deliberately small, so any build of torii,
//! whatever it is written in, can satisfy it:
//! - it is started as `$TORII_BIN --config <path>`;
//! - it reads the TOML config format of `config.example.toml`;
//! - it serves `/healthz` on `listen_addr` once it is up;
//! - it shuts down cleanly on SIGTERM, keeping its data dir for the next start;
//! - with `TORII_TEST_ALLOW_LOOPBACK_RELAYS=1` it will dial relays on literal
//!   loopback IPs, so tests can run fake upstream relays.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use nostr::prelude::Keys;
use tempfile::TempDir;
use tokio::process::{Child, Command};

use crate::client::Client;
use crate::util::pk;

/// Settings for one torii instance. Fields map onto config.toml keys.
#[derive(Clone)]
pub struct ToriiConfig {
    /// Members as (hex pubkey, ingest).
    pub members: Vec<(String, bool)>,
    /// `[dashboard] owner`; NIP-86 management is limited to this key.
    pub owner: Option<String>,
    /// `[discovery] relays`. Defaults to an unreachable loopback port so a test
    /// never dials torii's built-in public defaults.
    pub discovery: Vec<String>,
    /// `[discovery] monitors` (hex): trusted NIP-66 relay monitors.
    pub monitors: Vec<String>,
    /// `[ingest] wot_inbox`.
    pub wot_inbox: bool,
    /// Public mode: Some turns `[public] enabled` on, with these members
    /// (hex) opted in.
    pub public: Option<Vec<String>>,
    pub max_query_limit: u32,
    /// `[[retention.tiers]]` as (days, kinds). None keeps torii's defaults.
    pub retention_tiers: Option<Vec<(u32, Vec<u16>)>>,
    pub retention_default_days: Option<u32>,
    /// `[tor] socks5`, with Tor enabled.
    pub tor_socks5: Option<String>,
    /// `[ingest] avoid_dead_relays`, off unless a test is about it, so a
    /// relay's history can't steer routing in other tests.
    pub avoid_dead_relays: bool,
    /// `[ingest] negentropy_sync`, off unless a test is about it.
    pub negentropy_sync: bool,
    /// `[ingest] thread_completion`, off unless a test is about it.
    pub thread_completion: bool,
    /// `[ingest] comment_backfill`, off unless a test is about it.
    pub comment_backfill: bool,
    /// Files put in the data dir before the first start: (name, contents).
    pub data_files: Vec<(String, Vec<u8>)>,
    /// Extra top-level config lines, such as `max_conns_per_ip = 2`.
    pub settings: Vec<String>,
    /// Extra `[relay_info]` lines, such as `contact = "..."`.
    pub relay_info: Vec<String>,
    /// `TORII_TEST_SHORT_TIMEOUTS`: a 2 s header timeout and a 3 s sign-in
    /// deadline, for the tests about them.
    pub short_timeouts: bool,
    /// Extra environment for the torii process, such as `TORII_ENV_FILE`.
    pub env: Vec<(String, String)>,
}

impl Default for ToriiConfig {
    fn default() -> Self {
        Self {
            members: Vec::new(),
            owner: None,
            discovery: vec!["ws://127.0.0.2:9".into()],
            monitors: Vec::new(),
            wot_inbox: false,
            public: None,
            max_query_limit: 500,
            retention_tiers: None,
            retention_default_days: None,
            tor_socks5: None,
            data_files: Vec::new(),
            settings: Vec::new(),
            relay_info: Vec::new(),
            avoid_dead_relays: false,
            negentropy_sync: false,
            thread_completion: false,
            comment_backfill: false,
            short_timeouts: false,
            env: Vec::new(),
        }
    }
}

impl ToriiConfig {
    /// A config with these keys as ingesting members.
    pub fn members(keys: &[&Keys]) -> Self {
        Self { members: keys.iter().map(|k| (pk(k), true)).collect(), ..Self::default() }
    }

    pub fn owner(mut self, keys: &Keys) -> Self {
        self.owner = Some(pk(keys));
        self
    }

    pub fn discovery(mut self, urls: &[&str]) -> Self {
        self.discovery = urls.iter().map(|u| u.to_string()).collect();
        self
    }

    /// Trust these keys as NIP-66 relay monitors.
    pub fn monitors(mut self, keys: &[&Keys]) -> Self {
        self.monitors = keys.iter().map(|k| pk(k)).collect();
        self
    }

    /// Public mode on, with these members opted in.
    pub fn public(mut self, opted: &[&Keys]) -> Self {
        self.public = Some(opted.iter().map(|k| pk(k)).collect());
        self
    }

    pub fn wot_inbox(mut self, on: bool) -> Self {
        self.wot_inbox = on;
        self
    }

    pub fn tor(mut self, socks5: &str) -> Self {
        self.tor_socks5 = Some(socks5.to_string());
        self
    }

    pub fn thread_completion(mut self, on: bool) -> Self {
        self.thread_completion = on;
        self
    }

    pub fn comment_backfill(mut self, on: bool) -> Self {
        self.comment_backfill = on;
        self
    }

    pub fn negentropy_sync(mut self, on: bool) -> Self {
        self.negentropy_sync = on;
        self
    }

    pub fn avoid_dead_relays(mut self, on: bool) -> Self {
        self.avoid_dead_relays = on;
        self
    }

    /// Add a top-level config line, as written in config.toml.
    pub fn short_timeouts(mut self) -> Self {
        self.short_timeouts = true;
        self
    }

    /// `TORII_TEST_FAST_RETRIES`: failed deliveries are retried after 1, 2,
    /// 3 and 4 seconds rather than a minute to six hours.
    pub fn fast_retries(mut self) -> Self {
        self.env.push(("TORII_TEST_FAST_RETRIES".into(), "1".into()));
        self
    }

    pub fn setting(mut self, line: &str) -> Self {
        self.settings.push(line.to_string());
        self
    }

    /// Put a state file in the data dir before torii first starts, as if an
    /// earlier run had left it.
    pub fn data_file(mut self, name: &str, contents: &[u8]) -> Self {
        self.data_files.push((name.to_string(), contents.to_vec()));
        self
    }

    fn render(&self, port: u16, data_dir: &str) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "listen_addr = \"127.0.0.1:{port}\"");
        let _ = writeln!(s, "data_dir = {data_dir:?}");
        let _ = writeln!(s, "max_query_limit = {}", self.max_query_limit);
        let _ = writeln!(s, "map_size_gb = 1");
        for line in &self.settings {
            let _ = writeln!(s, "{line}");
        }
        let _ = writeln!(s, "\n[relay_info]\nname = \"torii-blackbox\"");
        for line in &self.relay_info {
            let _ = writeln!(s, "{line}");
        }
        for (m, ingest) in &self.members {
            let _ = writeln!(s, "\n[[members]]\npubkey = \"{m}\"\ningest = {ingest}");
            if self.public.as_ref().is_some_and(|p| p.contains(m)) {
                let _ = writeln!(s, "public = true");
            }
        }
        if let Some(o) = &self.owner {
            let _ = writeln!(s, "\n[dashboard]\nowner = \"{o}\"");
        }
        let disc: Vec<String> = self.discovery.iter().map(|d| format!("{d:?}")).collect();
        let _ = writeln!(s, "\n[discovery]\nrelays = [{}]", disc.join(", "));
        if !self.monitors.is_empty() {
            let m: Vec<String> = self.monitors.iter().map(|k| format!("{k:?}")).collect();
            let _ = writeln!(s, "monitors = [{}]", m.join(", "));
        }
        let _ = writeln!(
            s,
            "{}\n[ingest]\nnegentropy_sync = {}\nwot_inbox = {}\nthread_completion = {}\ncomment_backfill = {}\navoid_dead_relays = {}",
            if self.public.is_some() { "\n[public]\nenabled = true\n" } else { "" },
            self.negentropy_sync,
            self.wot_inbox,
            self.thread_completion,
            self.comment_backfill,
            self.avoid_dead_relays
        );
        let _ = writeln!(s, "\n[retention]\ngc_interval_minutes = 60\nglobal_max_gb = 0");
        if let Some(d) = self.retention_default_days {
            let _ = writeln!(s, "default_days = {d}");
        }
        if let Some(tiers) = &self.retention_tiers {
            for (days, kinds) in tiers {
                let k: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
                let _ = writeln!(s, "\n[[retention.tiers]]\ndays = {days}\nkinds = [{}]", k.join(", "));
            }
        }
        if let Some(proxy) = &self.tor_socks5 {
            let _ = writeln!(s, "\n[tor]\nenabled = true\nsocks5 = {proxy:?}");
        }
        s
    }
}

pub struct Torii {
    dir: TempDir,
    port: u16,
    child: Option<Child>,
    pub config: ToriiConfig,
}

fn binary() -> PathBuf {
    match std::env::var_os("TORII_BIN") {
        Some(p) => PathBuf::from(p),
        None => panic!("set TORII_BIN to the torii binary under test (see tests/blackbox/README.md)"),
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Torii {
    /// Start a fresh torii with `config` and wait until `/healthz` answers.
    pub async fn start(config: ToriiConfig) -> Self {
        let dir = tempfile::Builder::new().prefix("torii-blackbox-").tempdir().expect("tempdir");
        let mut t = Self { dir, port: free_port(), child: None, config };
        t.spawn().await;
        t
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.path().join("config.toml")
    }

    /// The temp directory this torii's config, log and data live in.
    pub fn dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// Rewrite the config file by hand, as an operator would.
    pub fn edit_config(&self, f: impl FnOnce(String) -> String) {
        let cfg = std::fs::read_to_string(self.config_path()).unwrap();
        std::fs::write(self.config_path(), f(cfg)).unwrap();
    }

    /// Move the relay to `port` by editing `listen_addr`; `ws_url` and the
    /// rest follow at once, so wait for torii to apply it before using them.
    pub fn move_to_port(&mut self, port: u16) {
        let old = format!("listen_addr = \"127.0.0.1:{}\"", self.port);
        let new = format!("listen_addr = \"127.0.0.1:{port}\"");
        self.edit_config(|c| c.replace(&old, &new));
        self.port = port;
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join("torii.log")
    }

    /// Start torii, on a new port if another test took this one first:
    /// `free_port` can only offer a port that was free a moment ago.
    async fn spawn(&mut self) {
        for _ in 0..5 {
            if self.spawn_once().await {
                return;
            }
            let old = format!("listen_addr = \"127.0.0.1:{}\"", self.port);
            self.port = free_port();
            let new = format!("listen_addr = \"127.0.0.1:{}\"", self.port);
            let cfg = std::fs::read_to_string(self.config_path()).unwrap().replace(&old, &new);
            std::fs::write(self.config_path(), cfg).unwrap();
        }
        panic!("torii couldn't get a free port:\n{}", self.log_tail(60));
    }

    /// One start. False if the port was already taken.
    async fn spawn_once(&mut self) -> bool {
        let data = self.dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        // Only (re)write the config on first start: torii may have rewritten it
        // (NIP-86 membership changes), and a restart must keep those.
        if !self.config_path().exists() {
            std::fs::write(self.config_path(), self.config.render(self.port, data.to_str().unwrap())).unwrap();
            for (name, contents) in &self.config.data_files {
                std::fs::create_dir_all(data.join(name).parent().unwrap()).unwrap();
                std::fs::write(data.join(name), contents).unwrap();
            }
        }
        let log = std::fs::OpenOptions::new().create(true).append(true).open(self.log_path()).unwrap();
        // This start's part of the (appended) log begins here.
        let from = log.metadata().map_or(0, |m| m.len() as usize);
        let mut cmd = Command::new(binary());
        if self.config.short_timeouts {
            cmd.env("TORII_TEST_SHORT_TIMEOUTS", "1");
        }
        cmd.envs(self.config.env.iter().map(|(k, v)| (k, v)));
        let child = cmd
            .arg("--config")
            .arg(self.config_path())
            .env("TORII_TEST_ALLOW_LOOPBACK_RELAYS", "1")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .expect("spawn torii");
        self.child = Some(child);
        self.wait_healthy(from).await
    }

    /// Wait until this torii (not another test's on the same port) answers.
    /// False if it couldn't bind its port.
    async fn wait_healthy(&mut self, from: usize) -> bool {
        let url = format!("{}/healthz", self.http_url());
        let http = reqwest::Client::new();
        let mine = format!("listening on 127.0.0.1:{}", self.port);
        let since = |p: &std::path::Path| {
            std::fs::read(p).map(|b| String::from_utf8_lossy(&b[from.min(b.len())..]).to_string()).unwrap_or_default()
        };
        for _ in 0..200 {
            if let Some(Ok(Some(status))) = self.child.as_mut().map(|c| c.try_wait()) {
                if since(&self.log_path()).to_ascii_lowercase().contains("address already in use") {
                    self.child = None;
                    return false;
                }
                panic!("torii exited during startup ({status}):\n{}", self.log_tail(60));
            }
            // Until this process says it listens, an answer on the port could
            // be someone else's.
            if !since(&self.log_path()).contains(&mine) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            // While it moves a 0.38 store over, torii answers "upgrading".
            if let Ok(r) = http.get(&url).send().await {
                if r.status().is_success() && r.json::<serde_json::Value>().await.is_ok_and(|v| v["status"] == "ok") {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("torii never became healthy:\n{}", self.log_tail(60));
    }

    /// Stop with SIGTERM (falling back to SIGKILL) and start again on the same
    /// data dir, config and port.
    pub async fn restart(&mut self) {
        self.stop().await;
        self.spawn().await;
    }

    /// Run `torii -health -config <this config>` and return whether it
    /// exited 0, as a container health check would.
    pub async fn health_check(&self) -> bool {
        Command::new(binary())
            .arg("-health")
            .arg("-config")
            .arg(self.config_path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .expect("run torii -health")
            .success()
    }

    /// Send torii a signal (SIGTERM, SIGINT…).
    pub fn signal(&self, sig: i32) {
        if let Some(pid) = self.child.as_ref().and_then(|c| c.id()) {
            unsafe {
                libc::kill(pid as i32, sig);
            }
        }
    }

    /// Wait up to `limit` for torii to exit. True if it did.
    pub async fn wait_exit(&mut self, limit: Duration) -> bool {
        let Some(child) = self.child.as_mut() else { return true };
        let exited = tokio::time::timeout(limit, child.wait()).await.is_ok();
        if exited {
            self.child = None;
        }
        exited
    }

    /// Stop torii (SIGTERM, then SIGKILL) without starting it again.
    pub async fn shut_down(&mut self) {
        self.stop().await;
    }

    async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
            }
            if tokio::time::timeout(Duration::from_secs(15), child.wait()).await.is_err() {
                let _ = child.kill().await;
            }
        }
    }

    /// The running process's id, for reading its `/proc` entries.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}", self.port)
    }

    pub fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// A fresh, unauthenticated connection.
    pub async fn connect(&self) -> Client {
        Client::connect(&self.ws_url()).await.expect("connect to torii")
    }

    /// A connection authenticated as `keys`, asserting the AUTH succeeded.
    pub async fn authed(&self, keys: &Keys) -> Client {
        let mut c = self.connect().await;
        let (ok, msg) = c.auth(keys).await.expect("auth");
        assert!(ok, "AUTH rejected: {msg}");
        c
    }

    /// The last `n` lines torii logged, for failure output.
    pub fn log_tail(&self, n: usize) -> String {
        let log = std::fs::read_to_string(self.log_path()).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(n)..].join("\n")
    }

    /// torii's whole log, once `what` appears in it at least `count` times,
    /// or after five seconds. Lines reach the log a little after torii acts,
    /// later still when it runs in a container, so a test that looks for
    /// lines must wait for them.
    pub async fn wait_log(&self, what: &str, count: usize) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let log = std::fs::read_to_string(self.log_path()).unwrap_or_default();
            if log.matches(what).count() >= count || tokio::time::Instant::now() >= deadline {
                return log;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Torii {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("---- torii log (last 80 lines) ----\n{}\n----", self.log_tail(80));
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}
