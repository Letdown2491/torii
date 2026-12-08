//! torii, the Rust port: a private relay for a small group. Members sign in
//! with NIP-42 and each sees only their own events, their follows' events and
//! what is addressed to them.

mod config;
mod conn;
mod follows;
mod nip86;
mod scope;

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

pub struct AppState {
    pub view: View,
    pub live: broadcast::Sender<Arc<Event>>,
    pub config_path: PathBuf,
    pub cfg: Config,
}

fn config_path() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "--config" || a == "-config" {
            if let Some(p) = it.next() {
                return PathBuf::from(p);
            }
        } else if let Some(p) = a.strip_prefix("--config=") {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("config.toml")
}

/// The URL clients reach us at: service_url if set, else derived from Host.
fn base_url(state: &AppState, headers: &HeaderMap, scheme: &str) -> String {
    if !state.cfg.service_url.is_empty() {
        return state.cfg.service_url.clone();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or(&state.cfg.listen_addr);
    format!("{scheme}://{host}")
}

async fn root(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(ws) = ws {
        let url = base_url(&state, &headers, "ws");
        return ws.on_upgrade(move |socket| conn::serve(socket, state, url));
    }
    let wants_nip11 = headers
        .get(header::ACCEPT)
        .and_then(|a| a.to_str().ok())
        .is_some_and(|a| a.contains("application/nostr+json"));
    if wants_nip11 {
        let info = json!({
            "name": state.cfg.relay_info.name,
            "description": state.cfg.relay_info.description,
            "software": "https://github.com/Letdown2491/torii",
            "version": env!("CARGO_PKG_VERSION"),
            "supported_nips": [1, 9, 11, 40, 42, 45, 70, 77, 86],
            "limitation": {
                "auth_required": true,
                "restricted_writes": true,
                "max_limit": state.cfg.max_query_limit,
            },
        });
        return (
            [
                (header::CONTENT_TYPE, "application/nostr+json"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            Json(info),
        )
            .into_response();
    }
    (StatusCode::OK, "torii: connect with a nostr client").into_response()
}

async fn management(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let url = base_url(&state, &headers, "http");
    let resp = nip86::handle(state, headers, url, body.to_vec()).await;
    (
        [(header::CONTENT_TYPE, "application/nostr+json+rpc")],
        Json(resp),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let path = config_path();
    let cfg = Config::load(&path)?;
    if std::env::var("TORII_TEST_ALLOW_LOOPBACK_RELAYS").as_deref() == Ok("1") {
        eprintln!(
            "WARNING: TORII_TEST_ALLOW_LOOPBACK_RELAYS=1: dialing relays on loopback IPs. Black-box suite only."
        );
    }
    let store = torii_store::Store::open(&cfg.data_dir.join("store"), cfg.map_size_gb << 30)?;
    let view = View::new(store, Access::new(cfg.member_keys()), cfg.max_query_limit);
    view.load_follows();
    let (live, _) = broadcast::channel(4096);
    let state = Arc::new(AppState {
        view,
        live,
        config_path: path,
        cfg: cfg.clone(),
    });

    tokio::spawn(follows::fetch_member_follows(
        state.clone(),
        cfg.discovery.relays.clone(),
    ));

    let app = Router::new()
        .route("/", get(root).post(management))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&cfg.listen_addr).await?;
    eprintln!(
        "torii {} listening on {}",
        env!("CARGO_PKG_VERSION"),
        cfg.listen_addr
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await?;
    Ok(())
}
