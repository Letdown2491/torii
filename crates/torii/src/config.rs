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
    #[serde(skip)]
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RelayInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Member {
    pub pubkey: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Dashboard {
    #[serde(default)]
    pub owner: String,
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
    10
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
        Ok(cfg)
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

/// Rewrite the `[[members]]` list in the config file, keeping everything else.
pub fn save_members(path: &Path, members: &[PublicKey]) -> Result<()> {
    let text = std::fs::read_to_string(path)?;
    let mut doc: toml::Table = toml::from_str(&text)?;
    let list: Vec<toml::Value> = members
        .iter()
        .map(|pk| {
            let mut t = toml::Table::new();
            t.insert("pubkey".into(), toml::Value::String(pk.to_hex()));
            t.insert("ingest".into(), toml::Value::Boolean(true));
            toml::Value::Table(t)
        })
        .collect();
    doc.insert("members".into(), toml::Value::Array(list));
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, toml::to_string(&doc)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}
