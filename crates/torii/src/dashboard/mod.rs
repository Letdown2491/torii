//! The dashboard: its web page (`index.html`, with `app.css`, `app.js` and `circle.js`,
//! carried over from Go torii)
//! and the JSON API behind it, with Go torii's routes, roles and response
//! shapes. The page shell is open to everyone and carries no data;
//! every `/api/` route but sign-in is gated by role. Members see their own
//! numbers; only the owner sees the relay's and changes its settings.

pub mod auth;
mod import;
mod member;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use nostr::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AppState;
use crate::config::{self, Config};
use crate::kinds::{GIFT_WRAP, TIER_LONG, TIER_MEDIA, TIER_NOTES};
use auth::{Role, Sessions, session_token};

const INDEX_HTML: &str = include_str!("index.html");
const KIND_COUNT_TTL: Duration = Duration::from_secs(120);

pub struct Dash {
    app: Arc<AppState>,
    sessions: Sessions,
    /// Per-kind counts walk whole kind indexes, so they're kept a while.
    kind_counts: Mutex<Option<(Instant, Vec<KindCount>, usize)>>,
    avatars: reqwest::Client,
    /// Members with a file import running.
    file_imports: Mutex<HashSet<PublicKey>>,
    imports: import::Jobs,
    /// When each member last published a relay list from the dashboard.
    relay_posts: Mutex<HashMap<PublicKey, Instant>>,
    /// Each member's private-list fetch; a new sync replaces the old one.
    private_fetches: Mutex<HashMap<PublicKey, tokio::task::JoinHandle<()>>>,
    /// The avatar client through the Tor proxy, and which proxy it uses.
    tor_avatars: Mutex<Option<(String, reqwest::Client)>>,
}

impl Dash {
    /// The config as it is on disk now, as everywhere else in the port.
    fn config(&self) -> Arc<Config> {
        self.app.config()
    }
}

/// The dashboard's routes. They sit on the relay port, or on their own
/// listener when `[dashboard] listen_addr` is set.
pub fn router(app: Arc<AppState>) -> Router {
    // no_proxy: an HTTP(S)_PROXY in the environment would otherwise resolve
    // names itself, past the PublicOnly check.
    let avatars = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicOnly))
        .build()
        .expect("avatar client");
    let d = Arc::new(Dash {
        app,
        sessions: Sessions::default(),
        kind_counts: Mutex::new(None),
        avatars,
        file_imports: Mutex::default(),
        relay_posts: Mutex::default(),
        private_fetches: Mutex::default(),
        tor_avatars: Mutex::default(),
        imports: Mutex::default(),
    });
    Router::new()
        .route("/assets/signer.js", get(signer_js))
        .route("/assets/app.js", get(app_js))
        .route("/assets/app.css", get(app_css))
        .route("/assets/circle.js", get(circle_js))
        .route("/assets/icon.svg", get(icon_svg))
        .route("/licenses", get(licenses))
        .route("/api/qr", any(qr))
        .route("/api/login", any(auth::login))
        .route("/api/logout", any(auth::logout))
        .route("/api/session", any(session))
        .route("/api/profile", any(profile))
        .route("/api/avatar", any(avatar))
        .route("/api/stats", any(stats))
        .route("/api/control", any(control))
        .route("/api/config", any(settings))
        .route("/api/network", any(network))
        .route("/api/relays", any(member::relays))
        .route("/api/dmrelays", any(member::dm_relays))
        .route("/api/follows", any(member::follows))
        .route("/api/delete", any(member::delete))
        .route("/api/lists", any(member::lists))
        .route(
            "/api/privatelists",
            any(member::private_lists).layer(DefaultBodyLimit::max(4 << 20)),
        )
        .route("/api/events", any(member::events))
        .route("/api/inbox/dismiss", any(member::dismiss))
        .route("/api/export", any(member::export))
        .route("/api/import", any(import::import))
        .route("/api/trust", any(member::trust))
        .route("/api/wot/suggest", any(member::suggest))
        .route("/api/wot/graph", any(member::graph))
        .route(
            "/api/import/file",
            any(member::file_import).layer(DefaultBodyLimit::max(member::FILE_IMPORT_MAX)),
        )
        .layer(axum::middleware::from_fn_with_state(
            d.clone(),
            same_origin_writes,
        ))
        .with_state(d)
}

/// Refuse requests that change something unless they come from the
/// dashboard's own page. `SameSite=Strict` alone lets any page on the same
/// site through: another service on localhost (cookies ignore the port), or a
/// sibling subdomain of a public instance, could post a form to /api/config
/// and replace the members.
///
/// A browser always sends `Origin` on a POST, and a page can't forge it. It
/// must match the `Host` the request came in on, or `service_url`'s host for
/// a proxy that rewrites `Host`. Without `Origin`, the request is from no
/// browser, and is let through only without a session cookie (signing in
/// still needs a signed event).
async fn same_origin_writes(
    State(d): State<Arc<Dash>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let h = req.headers();
    let refuse = |why: &str| text_error(StatusCode::FORBIDDEN, why);
    match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => {
            let host = h.get(header::HOST).and_then(|v| v.to_str().ok());
            let public = crate::own::host_of(&d.app.cfg.service_url);
            if !same_origin(origin, host, public.as_deref()) {
                return refuse("cross-origin request refused");
            }
        }
        None => {
            let cross = h
                .get("sec-fetch-site")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v != "same-origin" && v != "none");
            if cross || session_token(h).is_some() {
                return refuse("cross-origin request refused");
            }
        }
    }
    next.run(req).await
}

/// Is `origin` the page torii serves on `host` (the request's Host header),
/// or on `public` (service_url's host)? Default ports are ignored.
fn same_origin(origin: &str, host: Option<&str>, public: Option<&str>) -> bool {
    let Ok(o) = url::Url::parse(origin) else {
        return false;
    };
    let Some(oh) = o.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let authority = match o.port() {
        Some(p) => format!("{oh}:{p}"),
        None => oh.clone(),
    };
    let strip = |h: &str| {
        let h = h.to_ascii_lowercase();
        h.strip_suffix(":80")
            .or_else(|| h.strip_suffix(":443"))
            .map(str::to_string)
            .unwrap_or(h)
    };
    host.is_some_and(|h| strip(h) == authority)
        || public.is_some_and(|p| {
            p.trim_start_matches('[').trim_end_matches(']')
                == oh.trim_start_matches('[').trim_end_matches(']')
        })
}

/// The kinds' names and groups, for the page (see kinds.rs). `<` is escaped
/// so nothing in it can end the script element.
static KINDS_JSON: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    crate::kinds::for_dashboard()
        .to_string()
        .replace('<', "\\u003c")
});

/// The page shell. A fresh nonce per response lets its inline script run
/// under a strict Content-Security-Policy.
pub fn index() -> Response {
    let nonce = random_hex::<16>();
    let csp = format!(
        "default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let html = INDEX_HTML
        .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
        .replace("{{NONCE}}", &nonce)
        .replace("{{KINDS}}", &KINDS_JSON);
    (
        [
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::CONTENT_TYPE, "text/html; charset=utf-8".into()),
        ],
        html,
    )
        .into_response()
}

/// The NIP-46 signer client: noble-secp256k1, then torii's signer.js, in
/// one function so the library's names stay out of the page's globals. The
/// library is an ES module; its two export statements are the only change.
/// Its MIT licence goes first, in full, as the licence asks.
static SIGNER_JS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let noble = include_str!("vendor/noble-secp256k1.js")
        .replace("export const __TEST", "const __TEST")
        .replace("export { etc,", "void { etc,");
    format!(
        "/*! noble-secp256k1 3.2.0, https://github.com/paulmillr/noble-secp256k1
{}*/
(function () {{
'use strict';
{noble}
{}
}})();
",
        include_str!("vendor/noble-secp256k1.LICENSE").replace("*/", "* /"),
        include_str!("signer.js")
    )
});

async fn signer_js() -> Response {
    asset("text/javascript; charset=utf-8", SIGNER_JS.as_str())
}

async fn app_js() -> Response {
    asset("text/javascript; charset=utf-8", include_str!("app.js"))
}

async fn circle_js() -> Response {
    asset("text/javascript; charset=utf-8", include_str!("circle.js"))
}

/// The licences of the code torii is built from, which they ask to travel
/// with every copy (scripts/notices.sh writes the file).
async fn licenses() -> Response {
    asset(
        "text/plain; charset=utf-8",
        include_str!("../../../../THIRD-PARTY-NOTICES"),
    )
}

/// torii's mark, for remote signers to show beside the session (NIP-46
/// client metadata). The page's favicon is the same drawing, inline.
async fn icon_svg() -> Response {
    asset("image/svg+xml", include_str!("icon.svg"))
}

async fn app_css() -> Response {
    asset("text/css; charset=utf-8", include_str!("app.css"))
}

/// A file the page loads. `no-cache` revalidates on each load, so an upgrade
/// never pairs a new page with an old script.
fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

/// A QR code, as SVG, for the nostrconnect:// URI the sign-in page shows,
/// so a phone signer can scan it. Open before sign-in, so it takes only a
/// short text and does nothing else.
async fn qr(method: Method, body: Bytes) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if body.is_empty() || body.len() > 2048 {
        return text_error(StatusCode::BAD_REQUEST, "text too long");
    }
    let Ok(code) = qrcode::QrCode::new(&body) else {
        return text_error(StatusCode::BAD_REQUEST, "text too long");
    };
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build();
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        svg,
    )
        .into_response()
}

pub fn random_hex<const N: usize>() -> String {
    let mut b = [0u8; N];
    // rand's thread generator: a CSPRNG seeded from the operating system.
    rand::fill(&mut b);
    hex::encode(b)
}

/// Go's http.Error: plain text and a newline.
fn text_error(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        format!("{msg}\n"),
    )
        .into_response()
}

fn json_ok(v: impl Serialize) -> Response {
    let mut body = serde_json::to_string(&v).unwrap_or_else(|_| "null".into());
    body.push('\n');
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Who is calling: the config now, the session's key and its role.
struct Caller {
    cfg: Arc<Config>,
    pk: Option<PublicKey>,
    role: Role,
}

impl Dash {
    /// The caller's role is checked against the config on every request, so a
    /// removed member loses access at once.
    fn caller(&self, headers: &HeaderMap) -> Caller {
        let cfg = self.config();
        let pk = session_token(headers).and_then(|t| self.sessions.lookup(t));
        let role = pk.map_or(Role::None, |pk| Role::of(&cfg, &pk));
        Caller { cfg, pk, role }
    }

    fn require(
        &self,
        headers: &HeaderMap,
        min: Role,
    ) -> Result<(Arc<Config>, PublicKey), Response> {
        let c = self.caller(headers);
        match (c.role, c.pk) {
            (have, Some(pk)) if have >= min => Ok((c.cfg, pk)),
            (Role::None, _) | (_, None) => Err(text_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized: sign in with your nostr key",
            )),
            _ => Err(text_error(
                StatusCode::FORBIDDEN,
                "forbidden: relay owner only",
            )),
        }
    }
}

/// `/healthz`: up or not, and nothing else.
/// 200 while torii serves. A move from 0.38 that stopped partway is named
/// in `warnings`: torii serves, but without the events it didn't move.
pub async fn health(State(app): State<Arc<AppState>>) -> Response {
    let mut out = json!({"status": "ok"});
    if let Some(p) = crate::upgrade::progress(&app.cfg.data_dir)
        && !p.done
        && let Some(why) = p.short_of_disk.or(p.last_error)
    {
        out["warnings"] = json!([format!("the move from 0.38 is incomplete: {why}")]);
    }
    json_ok(out)
}

/// Who am I: what the page uses to decide what to show. No network.
async fn session(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let c = d.caller(&headers);
    let gated = !c.cfg.members.is_empty();
    let mut m = json!({
        "role": c.role.name(),
        "gated": gated,
        "setup": !gated,
        "wot": c.cfg.ingest.wot_inbox != Some(false),
    });
    if let Some(pk) = c.pk {
        m["pubkey"] = json!(pk.to_hex());
        m["wotSize"] = json!(d.app.view.wot_size(&pk));
    }
    json_ok(m)
}

/// A member's kind:0, from the store or else the discovery relays.
async fn metadata(d: &Dash, cfg: &Config, pk: PublicKey, wait: Duration) -> Option<Metadata> {
    let view = d.app.view.clone();
    let mut ev = tokio::task::block_in_place(|| view.latest(pk, Kind::Metadata));
    if ev.is_none() {
        let relays = discovery(cfg);
        let f = Filter::new().author(pk).kind(Kind::Metadata).limit(1);
        ev = crate::pool::fetch_many(&relays, &f, wait)
            .await
            .into_iter()
            .max_by_key(|e| e.created_at);
        if let Some(e) = &ev {
            tokio::task::block_in_place(|| view.ingest(e));
        }
    }
    Metadata::from_json(&ev?.content).ok()
}

fn discovery(cfg: &Config) -> Vec<String> {
    cfg.discovery_relays()
}

fn npub_short(pk: &PublicKey) -> String {
    let npub = pk.to_bech32().unwrap_or_default();
    match (npub.get(..7), npub.get(58..)) {
        (Some(a), Some(b)) => format!("{a}…{b}"),
        _ => npub,
    }
}

/// The signed-in member's name and picture for the header.
async fn profile(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, pk) = match d.require(&headers, Role::Member) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let md = metadata(&d, &cfg, pk, Duration::from_secs(6))
        .await
        .unwrap_or_default();
    let name = [md.name, md.display_name]
        .into_iter()
        .flatten()
        .find(|n| !n.is_empty())
        .unwrap_or_else(|| npub_short(&pk));
    json_ok(json!({
        "pubkey": pk.to_hex(),
        "picture": md.picture.unwrap_or_default(),
        "name": name,
        "npub": npub_short(&pk),
    }))
}

/// Resolves only to public addresses, so a member's picture URL can't aim
/// torii at its own host or LAN, with no gap between check and connect.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs = crate::net::lookup_public(name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// A picture URL torii may fetch: http(s), and not a literal private
/// address. Names are checked by [`PublicOnly`] as they resolve.
fn avatar_url(picture: &str) -> Option<url::Url> {
    let url = url::Url::parse(picture).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let ip: Option<std::net::IpAddr> = match url.host()? {
        url::Host::Ipv4(v4) => Some(v4.into()),
        url::Host::Ipv6(v6) => Some(v6.into()),
        url::Host::Domain(_) => None,
    };
    if ip.is_some_and(crate::net::is_private_ip) {
        return None;
    }
    Some(url)
}

/// The signed-in member's picture, fetched by torii, so the browser never
/// contacts the picture's host and the strict img-src CSP holds.
async fn avatar(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, pk) = match d.require(&headers, Role::Member) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let fetch = async {
        let picture = metadata(&d, &cfg, pk, Duration::from_secs(6))
            .await
            .and_then(|m| m.picture)
            .unwrap_or_default();
        let Some(url) = avatar_url(&picture) else {
            return Err(text_error(StatusCode::NOT_FOUND, "no avatar"));
        };
        // Under Tor the picture is fetched through the proxy, which resolves
        // the name, so the picture's host never sees torii's address.
        let client = match crate::net::tor_proxy() {
            Some(proxy) => d
                .tor_avatars(&proxy)
                .ok_or_else(|| text_error(StatusCode::BAD_GATEWAY, "avatar fetch failed"))?,
            None => d.avatars.clone(),
        };
        let Ok(mut resp) = client.get(url).send().await else {
            return Err(text_error(StatusCode::BAD_GATEWAY, "avatar fetch failed"));
        };
        let ct = avatar_type(resp.headers().get(header::CONTENT_TYPE));
        let (true, Some(ct)) = (resp.status() == StatusCode::OK, ct) else {
            return Err(text_error(StatusCode::BAD_GATEWAY, "not an image"));
        };
        let mut body = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend_from_slice(&chunk);
                    if body.len() > AVATAR_MAX {
                        return Err(text_error(StatusCode::BAD_GATEWAY, "avatar too large"));
                    }
                }
                Ok(None) => break,
                // A cut-off image isn't served as if it were whole.
                Err(_) => return Err(text_error(StatusCode::BAD_GATEWAY, "avatar fetch failed")),
            }
        }
        Ok((ct, body))
    };
    match tokio::time::timeout(AVATAR_TIMEOUT, fetch).await {
        Ok(Ok((ct, body))) => (
            [
                (header::CONTENT_TYPE, ct),
                (header::CACHE_CONTROL, "private, max-age=300".into()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "sandbox; default-src 'none'".into(),
                ),
            ],
            body,
        )
            .into_response(),
        Ok(Err(r)) => r,
        Err(_) => text_error(StatusCode::BAD_GATEWAY, "avatar fetch failed"),
    }
}

/// Avatar formats served: raster images, which can't run script.
const AVATAR_TYPES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
];
const AVATAR_MAX: usize = 4 << 20;

/// The content type to serve an avatar with, if it is a raster format (an
/// SVG can carry script, so it isn't served).
fn avatar_type(ct: Option<&axum::http::HeaderValue>) -> Option<String> {
    let ct = ct?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    AVATAR_TYPES.contains(&ct.as_str()).then_some(ct)
}
/// The whole avatar request, profile lookup included.
const AVATAR_TIMEOUT: Duration = Duration::from_secs(8);

impl Dash {
    /// The avatar client for the Tor proxy at `proxy`, built once.
    fn tor_avatars(&self, proxy: &str) -> Option<reqwest::Client> {
        let mut g = self.tor_avatars.lock().unwrap();
        if let Some((p, c)) = g.as_ref()
            && p == proxy
        {
            return Some(c.clone());
        }
        let c = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .proxy(reqwest::Proxy::all(format!("socks5h://{proxy}")).ok()?)
            .build()
            .ok()?;
        *g = Some((proxy.to_string(), c.clone()));
        Some(c)
    }
}

#[derive(Serialize, Clone)]
struct KindCount {
    kind: u16,
    count: usize,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct StatsResponse {
    name: String,
    owner: String,
    service_url: String,
    onion: String,
    tor: bool,
    members: usize,
    ingested: u64,
    authors: usize,
    relays: usize,
    productive: usize,
    dead: usize,
    idle: usize,
    delivered: u64,
    stored: usize,
    #[serde(rename = "dbBytes")]
    db_bytes: u64,
    /// Pages in use, and where retention starts pruning by size.
    #[serde(rename = "usedBytes")]
    used_bytes: u64,
    #[serde(rename = "capBytes")]
    cap_bytes: u64,
    #[serde(rename = "mapBytes")]
    map_bytes: u64,
    neg_capable: usize,
    neg_checked: usize,
    neg_gained: u64,
    series: Option<Vec<u32>>,
    kinds: Option<Vec<KindCount>>,
    relay_rows: Option<Vec<Value>>,
    /// The move from 0.38's store, while there's something to tell the owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    upgrade: Option<Value>,
    /// Config mistakes torii worked around, for the owner to fix.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    config_warnings: Vec<String>,
    // A member's own numbers; never the relay's.
    #[serde(skip_serializing_if = "is_false")]
    scoped: bool,
    #[serde(skip_serializing_if = "is_zero")]
    following: usize,
    #[serde(skip_serializing_if = "is_zero")]
    notes: usize,
    #[serde(skip_serializing_if = "is_zero")]
    inbox: usize,
    #[serde(skip_serializing_if = "is_zero")]
    inbox_total: usize,
    #[serde(rename = "wotSize", skip_serializing_if = "is_zero")]
    wot_size: usize,
}

fn is_false(b: &bool) -> bool {
    !b
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn onion(cfg: &Config) -> String {
    if cfg.tor.onion_file.is_empty() {
        return String::new();
    }
    std::fs::read_to_string(&cfg.tor.onion_file)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

async fn stats(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, pk) = match d.require(&headers, Role::Member) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut out = StatsResponse {
        name: cfg.relay_info.name.clone(),
        owner: cfg.owner().map(|o| o.to_hex()).unwrap_or_default(),
        service_url: cfg.service_url.clone(),
        onion: onion(&cfg),
        tor: cfg.tor.enabled,
        members: cfg.member_keys().len(),
        ..Default::default()
    };
    let view = d.app.view.clone();
    if Role::of(&cfg, &pk) < Role::Owner {
        // A member sees only their own numbers.
        let Some(m) = view.access().admit(pk) else {
            return text_error(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let ms = tokio::task::block_in_place(|| view.member_stats(&m));
        out.scoped = true;
        out.following = ms.following;
        out.notes = ms.notes;
        out.inbox = ms.inbox;
        out.inbox_total = ms.inbox_total;
        out.wot_size = view.wot_size(&pk);
        return json_ok(out);
    }
    let (kinds, stored) = d.kind_counts(&cfg);
    let st = &d.app.ingest_stats;
    out.ingested = st.ingested();
    out.authors = st.authors();
    out.stored = stored;
    out.db_bytes = view.file_bytes();
    out.used_bytes = tokio::task::block_in_place(|| view.used_bytes()).unwrap_or(0);
    out.map_bytes = view.map_bytes();
    out.cap_bytes = cfg.prune_above_bytes(out.map_bytes);
    out.series = Some(st.series());
    out.kinds = Some(kinds);
    let t = d.app.profiler.totals();
    out.relays = t.relays;
    out.productive = t.productive;
    out.dead = t.dead;
    out.idle = t.relays - t.productive - t.dead;
    out.delivered = t.events;
    let rows = d.app.profiler.snapshot();
    for st in &rows {
        out.neg_checked += usize::from(st.neg_checked);
        out.neg_capable += usize::from(st.neg_checked && st.neg_supported);
        out.neg_gained += st.neg_gained;
    }
    out.upgrade = crate::upgrade::status(&cfg.data_dir);
    out.config_warnings = cfg.warnings.clone();
    out.config_warnings.extend(cfg.cap_warning());
    out.relay_rows = Some(
        rows.into_iter()
            .map(|st| {
                let neg = match (st.neg_checked, st.neg_supported) {
                    (false, _) => "",
                    (true, true) => "yes",
                    (true, false) => "no",
                };
                json!({
                    "url": st.url,
                    "authors": st.authors,
                    "events": st.events,
                    "eoseMs": st.eose_ms,
                    "lastEventAgo": st
                        .last_event_at
                        .map(|t| crate::profile::short_dur(t.elapsed()))
                        .unwrap_or_else(|| "-".into()),
                    "dead": st.dead_weight(),
                    "neg": neg,
                    "negGained": st.neg_gained,
                })
            })
            .collect(),
    );
    json_ok(out)
}

impl Dash {
    /// Stored events per ingested kind, plus gift wraps (shown as DMs).
    fn kind_counts(&self, cfg: &Config) -> (Vec<KindCount>, usize) {
        let mut cache = self.kind_counts.lock().unwrap();
        if let Some((at, kinds, total)) = &*cache
            && at.elapsed() < KIND_COUNT_TTL
        {
            return (kinds.clone(), *total);
        }
        let view = &self.app.view;
        let kinds: Vec<KindCount> = tokio::task::block_in_place(|| {
            cfg.ingest
                .kinds
                .iter()
                .copied()
                .chain([GIFT_WRAP])
                .map(|kind| KindCount {
                    kind,
                    count: view.count_kind(kind),
                })
                .filter(|k| k.count > 0)
                .collect()
        });
        let total = kinds.iter().map(|k| k.count).sum();
        *cache = Some((Instant::now(), kinds.clone(), total));
        (kinds, total)
    }
}

#[derive(Deserialize)]
struct ControlQuery {
    #[serde(default)]
    action: String,
}

/// The owner's one-off actions.
async fn control(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<ControlQuery>,
) -> Response {
    if let Err(r) = d.require(&headers, Role::Owner) {
        return r;
    }
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let wake = &d.app.wake;
    match q.action.as_str() {
        // A resolve restarts the feed with a backfill: one action. "backfill"
        // is still accepted for scripts written against older pages.
        "backfill" | "resolve" => wake.resolve.notify_one(),
        "reconcile" => wake.reconcile.notify_one(),
        "prune" => wake.gc.notify_one(),
        // The 0.38 store, after the upgrade moved everything out of it.
        "delete-old-store" => {
            return match tokio::task::block_in_place(|| {
                crate::upgrade::delete_old(&d.app.cfg.data_dir)
            }) {
                Ok(bytes) => json_ok(json!({"status": "deleted", "bytes": bytes})),
                Err(e) => text_error(StatusCode::CONFLICT, &e),
            };
        }
        _ => return text_error(StatusCode::BAD_REQUEST, "unknown action"),
    }
    json_ok(json!({"status": "started"}))
}

#[derive(Serialize, Deserialize, Default)]
struct SettingsMember {
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    ingest: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct SettingsRetention {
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
struct SettingsTor {
    enabled: bool,
    socks5: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SettingsAdvanced {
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
}

/// The settings page's form, as Go torii's settingsPayload.
#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    members: Option<Vec<SettingsMember>>,
    kinds: Option<Vec<i64>>,
    retention: Option<SettingsRetention>,
    tor: Option<SettingsTor>,
    discovery: Option<Vec<String>>,
    owner: String,
    advanced: Option<SettingsAdvanced>,
    wot_size: usize,
    /// What torii ingests when no kinds are set, so the page can offer a
    /// toggle for each even when it's off. Sent, never read.
    default_kinds: Vec<u16>,
}

fn tier_days(cfg: &Config, kind: u16) -> u64 {
    cfg.retention
        .tiers
        .iter()
        .flatten()
        .find(|t| t.kinds.contains(&kind))
        .map_or(cfg.retention.default_days, |t| t.days)
}

fn all_kept(cfg: &Config, group: &[u16]) -> bool {
    !group.is_empty() && group.iter().all(|k| cfg.retention.keep_forever.contains(k))
}

/// The owner's settings: GET to read, POST to save and apply.
async fn settings(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (cfg, pk) = match d.require(&headers, Role::Owner) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if method == Method::POST {
        return save_settings(&d, &cfg, &body);
    }
    let i = &cfg.ingest;
    let r = &cfg.retention;
    let as_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let p = Settings {
        members: (!cfg.members.is_empty()).then(|| {
            cfg.members
                .iter()
                .map(|m| SettingsMember {
                    pubkey: m.pubkey.clone(),
                    ingest: m.ingest != Some(false),
                })
                .collect()
        }),
        kinds: Some(i.kinds.iter().map(|k| i64::from(*k)).collect()),
        retention: Some(SettingsRetention {
            notes: as_i64(tier_days(&cfg, TIER_NOTES[0])),
            media: as_i64(tier_days(&cfg, TIER_MEDIA[0])),
            long_form: as_i64(tier_days(&cfg, TIER_LONG[0])),
            default_days: as_i64(r.default_days),
            gc_minutes: as_i64(r.gc_interval_minutes),
            global_gb: as_i64(r.global_max_gb),
            notes_forever: all_kept(&cfg, &TIER_NOTES),
            media_forever: all_kept(&cfg, &TIER_MEDIA),
            long_forever: all_kept(&cfg, &TIER_LONG),
        }),
        tor: Some(SettingsTor {
            enabled: cfg.tor.enabled,
            socks5: cfg.tor.socks5.clone(),
        }),
        discovery: Some(cfg.discovery.relays.clone()),
        owner: cfg.owner().map(|o| o.to_hex()).unwrap_or_default(),
        advanced: Some(SettingsAdvanced {
            refresh_minutes: as_i64(i.refresh_minutes),
            initial_lookback_hours: as_i64(i.initial_lookback_hours),
            backfill_page_size: i.backfill_page_size as i64,
            backfill_max_pages: i.backfill_max_pages as i64,
            reconcile_hours: as_i64(i.reconcile_hours),
            max_authors_per_req: i.max_authors_per_req as i64,
            negentropy_sync: i.negentropy_sync,
            avoid_dead_relays: i.avoid_dead_relays,
            wot_inbox: i.wot_inbox != Some(false),
            thread_completion: i.thread_completion != Some(false),
            comment_backfill: i.comment_backfill != Some(false),
        }),
        wot_size: d.app.view.wot_size(&pk),
        default_kinds: crate::kinds::DEFAULT_INGEST.to_vec(),
    };
    json_ok(p)
}

fn save_settings(d: &Dash, cfg: &Config, body: &[u8]) -> Response {
    if body.len() > 256 << 10 {
        return text_error(StatusCode::BAD_REQUEST, "bad request: body too large");
    }
    let p: Settings = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => return text_error(StatusCode::BAD_REQUEST, &format!("bad request: {e}")),
    };
    // A malformed key would write a config that fails to load on restart.
    // No members in the body leaves them as they are; only a list replaces
    // them.
    // No kinds in the file means the defaults, so an empty list can't be
    // saved: it would switch everything back on at the next load.
    if p.kinds.as_ref().is_some_and(Vec::is_empty) {
        return text_error(
            StatusCode::BAD_REQUEST,
            "switch on at least one kind; with none, torii would ingest the defaults",
        );
    }
    let members = p.members;
    for m in members.iter().flatten() {
        if let Err(e) = PublicKey::parse(&m.pubkey) {
            return text_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid member pubkey {}: {e}", m.pubkey),
            );
        }
    }
    // Zero or negative falls back to the default on load, as in Go torii; the
    // file stores 0 for both, since the port reads counts as unsigned. A part
    // of the form that isn't in the body leaves its settings as they are.
    use toml_edit::{Item, value};
    let n = |v: i64| value(v.max(0));
    let kinds = |ks: &[u16]| {
        value(
            ks.iter()
                .map(|k| i64::from(*k))
                .collect::<toml_edit::Array>(),
        )
    };
    let edited = config::edit(&cfg.path, |doc| {
        if let Some(members) = &members {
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
        if let Some(ks) = &p.kinds {
            let ingest_kinds: Vec<u16> = ks.iter().filter_map(|k| u16::try_from(*k).ok()).collect();
            config::table(doc, "ingest")["kinds"] = kinds(&ingest_kinds);
        }
        if let Some(adv) = &p.advanced {
            let ing = config::table(doc, "ingest");
            ing["refresh_minutes"] = n(adv.refresh_minutes);
            ing["initial_lookback_hours"] = n(adv.initial_lookback_hours);
            ing["backfill_page_size"] = n(adv.backfill_page_size);
            ing["backfill_max_pages"] = n(adv.backfill_max_pages);
            ing["reconcile_hours"] = n(adv.reconcile_hours);
            ing["max_authors_per_req"] = n(adv.max_authors_per_req);
            ing["negentropy_sync"] = value(adv.negentropy_sync);
            ing["avoid_dead_relays"] = value(adv.avoid_dead_relays);
            ing["wot_inbox"] = value(adv.wot_inbox);
            ing["thread_completion"] = value(adv.thread_completion);
            ing["comment_backfill"] = value(adv.comment_backfill);
        }
        if let Some(ret) = &p.retention {
            let r = config::table(doc, "retention");
            // The form's three tiers replace their own entries; any other
            // tier written by hand stays.
            let builtins = [
                (ret.notes, &TIER_NOTES[..]),
                (ret.media, &TIER_MEDIA[..]),
                (ret.long_form, &TIER_LONG[..]),
            ];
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
                if let Some(i) = builtins
                    .iter()
                    .position(|(_, ks)| first == Some(i64::from(ks[0])))
                {
                    t["days"] = n(builtins[i].0);
                    t["kinds"] = kinds(builtins[i].1);
                    done[i] = true;
                }
            }
            for (i, (days, ks)) in builtins.iter().enumerate() {
                if !done[i] {
                    let mut t = toml_edit::Table::new();
                    t["days"] = n(*days);
                    t["kinds"] = kinds(ks);
                    tiers.push(t);
                }
            }
            r.insert("tiers", Item::ArrayOfTables(tiers));
            r["global_max_gb"] = n(ret.global_gb);
            r["default_days"] = n(ret.default_days);
            r["gc_interval_minutes"] = n(ret.gc_minutes);
            // The form's "keep forever" boxes cover its own tiers; other kinds
            // pinned by hand stay pinned.
            let ours: Vec<u16> = builtins
                .iter()
                .flat_map(|(_, ks)| ks.iter().copied())
                .collect();
            let mut keep: Vec<u16> = cfg
                .retention
                .keep_forever
                .iter()
                .copied()
                .filter(|k| !ours.contains(k))
                .collect();
            for (on, group) in [
                (ret.notes_forever, &TIER_NOTES[..]),
                (ret.media_forever, &TIER_MEDIA[..]),
                (ret.long_forever, &TIER_LONG[..]),
            ] {
                if on {
                    keep.extend_from_slice(group);
                }
            }
            r["keep_forever"] = kinds(&keep);
        }
        if let Some(t) = &p.tor {
            let tor = config::table(doc, "tor");
            tor["enabled"] = value(t.enabled);
            if !t.socks5.is_empty() {
                tor["socks5"] = value(t.socks5.clone());
            }
        }
        if let Some(relays) = &p.discovery {
            config::table(doc, "discovery")["relays"] =
                value(relays.iter().cloned().collect::<toml_edit::Array>());
        }
        Ok(())
    });
    if let Err(e) = edited {
        return text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("could not write config: {e}"),
        );
    }
    match d.app.apply_config() {
        Ok(()) => json_ok(json!({
            "status": "applied",
            "note": "applied live · switching Tor off or changing the bind address needs a restart",
        })),
        Err(e) => json_ok(json!({
            "status": "saved",
            "note": format!("saved, but live-apply failed ({e}); restart to apply"),
        })),
    }
}

/// The Network Access panel: which host interface the port is published on.
/// Under Docker that's TORII_BIND in the mounted .env, which only takes
/// effect on `docker compose up -d`; without the .env it is read-only.
async fn network(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = d.require(&headers, Role::Owner) {
        return r;
    }
    let env_file = std::env::var("TORII_ENV_FILE").unwrap_or_default();
    if method == Method::POST {
        #[derive(Deserialize)]
        struct Body {
            bind: String,
        }
        let Ok(b) = serde_json::from_slice::<Body>(&body[..body.len().min(4 << 10)]) else {
            return text_error(StatusCode::BAD_REQUEST, "bad request");
        };
        let bind = b.bind.trim();
        if bind.parse::<std::net::IpAddr>().is_err() {
            return text_error(
                StatusCode::BAD_REQUEST,
                "invalid bind address; use 127.0.0.1, 0.0.0.0, or an IP",
            );
        }
        if env_file.is_empty() {
            return text_error(
                StatusCode::BAD_REQUEST,
                "this deployment doesn't manage the bind here; set listen_addr in config and restart",
            );
        }
        if let Err(e) = set_env_var(&env_file, "TORII_BIND", bind) {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("could not write the env file: {e}"),
            );
        }
        return json_ok(json!({
            "status": "saved",
            "note": "run `docker compose up -d` on the host to apply the new binding",
        }));
    }
    let bind = std::env::var("TORII_BIND")
        .ok()
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "127.0.0.1".into());
    let mode = match bind.as_str() {
        "127.0.0.1" | "localhost" | "::1" => "localhost",
        "0.0.0.0" | "::" => "lan",
        _ => "custom",
    };
    json_ok(json!({"bind": bind, "mode": mode, "canApply": !env_file.is_empty()}))
}

/// Set KEY=value in a dotenv file, keeping the rest of it.
fn set_env_var(path: &str, key: &str, value: &str) -> std::io::Result<()> {
    let data = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut lines: Vec<String> = data.split('\n').map(str::to_string).collect();
    let prefix = format!("{key}=");
    match lines.iter_mut().find(|l| l.trim().starts_with(&prefix)) {
        Some(l) => *l = format!("{key}={value}"),
        None => lines.push(format!("{key}={value}")),
    }
    // A bind-mounted file can't be renamed over: write_file falls back to
    // writing it in place.
    crate::config::write_file(std::path::Path::new(path), lines.join("\n").as_bytes())
        .map_err(std::io::Error::other)
}

/// Serve the dashboard on its own address (`[dashboard] listen_addr`).
pub async fn serve_apart(app: Arc<AppState>, addr: String) -> anyhow::Result<()> {
    let gate = app.gate.clone();
    let router = router(app).route("/", axum::routing::get(|| async { index() }));
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!(
        "dashboard on private listener {addr} (relay port serves the wire protocol and /healthz only)"
    );
    crate::serve::serve(listener, router, gate, std::future::pending()).await?;
    Ok(())
}

#[cfg(test)]
mod avatar_tests {
    use super::{PublicOnly, avatar_type, avatar_url};
    use axum::http::HeaderValue;
    use reqwest::dns::Resolve as _;

    #[test]
    fn avatar_urls_must_be_public_http() {
        for ok in [
            "https://example.com/a.png",
            "http://8.8.8.8/a.png",
            "https://[2606:4700::1111]/a.png",
        ] {
            assert!(avatar_url(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "file:///etc/passwd",
            "data:image/png;base64,AAAA",
            "ftp://example.com/a.png",
            "http://127.0.0.1/a.png",
            "http://10.0.0.1/a.png",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/a.png",
            "http://[::ffff:192.168.1.1]/a.png",
            "http://[fd00::1]/a.png",
            "http://100.100.100.100/a.png",
            // The URL parser reads these as 127.0.0.1.
            "http://0x7f000001/a.png",
            "http://2130706433/a.png",
        ] {
            assert!(avatar_url(bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_avatar_resolver_refuses_private_names() {
        let r = PublicOnly.resolve("localhost".parse().unwrap()).await;
        assert!(r.is_err(), "localhost resolved for an avatar");
    }

    #[test]
    fn only_raster_images_are_served() {
        let t = |v: &str| avatar_type(Some(&HeaderValue::from_str(v).unwrap()));
        assert_eq!(t("image/png").as_deref(), Some("image/png"));
        assert_eq!(
            t("Image/JPEG; charset=binary").as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(t("image/svg+xml"), None);
        assert_eq!(t("text/html"), None);
        assert_eq!(t("image/x-icon"), None);
        assert_eq!(avatar_type(None), None);
    }
}
