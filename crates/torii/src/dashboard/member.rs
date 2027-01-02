//! The dashboard's per-member routes.
//! Every one is self-scoped: the session's key is the only member it reads or
//! changes. torii never signs: lists and deletions arrive signed by the
//! member's browser extension, and torii checks them before storing and
//! sending them on.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use nostr::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::auth::Role;
use super::{Dash, json_ok, text_error};
use crate::config::Config;
use crate::outbox::parse_relay_list;
use crate::scope::{InboxVerdict, Member, View};
use crate::util::Locked as _;

const MAX_IMPORT_EVENTS: usize = 100_000;
pub const FILE_IMPORT_MAX: usize = 100 << 20;

impl Dash {
    /// The signed-in member, with a token for scoped reads.
    pub(super) fn member(&self, headers: &HeaderMap) -> Result<(Arc<Config>, Member), Response> {
        let (cfg, pk) = self.require(headers, Role::Member)?;
        match self.app.view.access().admit(pk) {
            Some(m) => Ok((cfg, m)),
            None => Err(text_error(StatusCode::UNAUTHORIZED, "unauthorized")),
        }
    }
}

/// A signed event of `kind` by `pk` from the request body, id and signature
/// checked.
fn signed_event(body: &[u8], pk: PublicKey, kind: u16) -> Result<Event, Response> {
    // A follow list of thousands of p-tags needs more room than a relay list.
    let max = if kind == 3 { 1 << 20 } else { 64 << 10 };
    let bad = |s, m| Err(text_error(s, m));
    if body.len() > max {
        return bad(
            StatusCode::PAYLOAD_TOO_LARGE,
            if kind == 3 {
                "event too large (1 MiB at most)"
            } else {
                "event too large (64 KiB at most)"
            },
        );
    }
    let Ok(ev) = serde_json::from_slice::<Event>(body) else {
        return bad(StatusCode::BAD_REQUEST, "malformed event");
    };
    if ev.kind != Kind::from(kind) {
        return bad(StatusCode::BAD_REQUEST, "unexpected event kind");
    }
    if ev.pubkey != pk {
        return bad(
            StatusCode::FORBIDDEN,
            "you can only publish your own events",
        );
    }
    if ev.verify().is_err() {
        return bad(StatusCode::BAD_REQUEST, "invalid signature");
    }
    Ok(ev)
}

/// Store a member's own list, signed in the dashboard.
fn save_own(d: &Dash, ev: &Event) -> Result<(), Response> {
    let view = d.app.view.clone();
    match tokio::task::block_in_place(|| view.save_own(ev)) {
        Ok(crate::scope::Saved::Failed(e)) | Err(e) => Err(text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("store error: {e}"),
        )),
        Ok(_) => Ok(()),
    }
}

#[derive(Serialize)]
struct RelayEntry {
    url: String,
    read: bool,
    write: bool,
}

/// The least time between two relay-list saves by one member.
const RELAY_POST_GAP: Duration = Duration::from_secs(10);
/// The most write relays a saved relay list is sent to.
const MAX_RELAY_LIST_TARGETS: usize = 20;
/// The most private-list references one sync fetches.
const MAX_PRIVATE_FETCH: usize = 2_000;

/// GET: the member's NIP-65 relay list, one row per relay. POST: a signed
/// kind:10002, stored, sent to the relays it lists for writing and to the
/// discovery relays, and applied to ingest at once.
pub async fn relays(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    if method == Method::POST {
        // Each save reaches every listed relay and re-resolves the feed.
        {
            let mut last = d.relay_posts.locked();
            if last.get(&pk).is_some_and(|t| t.elapsed() < RELAY_POST_GAP) {
                return text_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "relay list saved moments ago; try again in a few seconds",
                );
            }
            last.insert(pk, Instant::now());
        }
        let ev = match signed_event(&body, pk, 10002) {
            Ok(ev) => ev,
            Err(r) => return r,
        };
        if let Err(r) = save_own(&d, &ev) {
            return r;
        }
        let (_, write) = parse_relay_list(&ev);
        let write = write.into_iter().take(MAX_RELAY_LIST_TARGETS).collect();
        let (ok, failed) = d.app.outbox.publish_to(&ev, write, true).await;
        d.app.wake.resolve.notify_one();
        return json_ok(json!({
            "published": ok.len(),
            "failed": failed.len(),
            "ok": ok,
            "failedRelays": failed,
            "private": d.app.outbox.names_private_address(&ev),
        }));
    }
    let view = d.app.view.clone();
    let list = tokio::task::block_in_place(|| view.latest(pk, Kind::RelayList));
    let entries: Vec<RelayEntry> = list
        .iter()
        .flat_map(|ev| ev.tags.iter())
        .filter_map(|t| {
            let s = t.as_slice();
            if s.len() < 2 || s[0] != "r" {
                return None;
            }
            let marker = s.get(2).map(String::as_str);
            Some(RelayEntry {
                url: s[1].clone(),
                read: marker != Some("write"),
                write: marker != Some("read"),
            })
        })
        .collect();
    json_ok(entries)
}

/// GET: the member's NIP-17 DM relays (kind:10050), from the store only.
/// POST: a signed kind:10050, stored and sent to their write relays and the
/// discovery relays.
pub async fn dm_relays(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    if method == Method::POST {
        let ev = match signed_event(&body, pk, 10050) {
            Ok(ev) => ev,
            Err(r) => return r,
        };
        if let Err(r) = save_own(&d, &ev) {
            return r;
        }
        let write = d.app.outbox.write_relays(pk).await;
        let (ok, failed) = d.app.outbox.publish_to(&ev, write, true).await;
        d.app.wake.resolve.notify_one();
        return json_ok(json!({
            "published": ok.len(),
            "failed": failed.len(),
            "private": d.app.outbox.names_private_address(&ev),
        }));
    }
    let view = d.app.view.clone();
    let list = tokio::task::block_in_place(|| view.latest(pk, Kind::from(10050)));
    let urls: Vec<String> = list
        .iter()
        .flat_map(|ev| ev.tags.iter())
        .filter_map(|t| {
            let s = t.as_slice();
            (s.len() >= 2 && s[0] == "relay").then(|| s[1].clone())
        })
        .collect();
    json_ok(urls)
}

/// GET: the member's follow list, for the page to add to. POST: a signed
/// kind:3, stored, sent to their write relays, and applied to ingest.
pub async fn follows(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    if method == Method::POST {
        let ev = match signed_event(&body, pk, 3) {
            Ok(ev) => ev,
            Err(r) => return r,
        };
        if let Err(r) = save_own(&d, &ev) {
            return r;
        }
        let write = d.app.outbox.write_relays(pk).await;
        let (ok, failed) = d.app.outbox.publish_to(&ev, write, false).await;
        d.app.wake.resolve.notify_one();
        return json_ok(json!({"published": ok.len(), "failed": failed.len()}));
    }
    let view = d.app.view.clone();
    match tokio::task::block_in_place(|| view.latest(pk, Kind::ContactList)) {
        Some(ev) => json_ok(json!({"tags": ev.tags, "content": ev.content})),
        None => json_ok(json!({"tags": [], "content": ""})),
    }
}

/// Which of the member's follows torii can read (see coverage.rs). Their
/// own follows only, whoever asks.
pub async fn coverage(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    json_ok(&*d.coverage(m.pubkey(), super::COVERAGE_FRESH))
}

/// A member's signed NIP-09 deletion: their own events it names are removed,
/// the tombstone is kept, and it goes to their write relays.
pub async fn delete(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    let ev = match signed_event(&body, pk, 5) {
        Ok(ev) => ev,
        Err(r) => return r,
    };
    let view = d.app.view.clone();
    let deleted = match tokio::task::block_in_place(|| view.delete_own(&ev)) {
        Ok(n) => n,
        Err(e) => {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("store error: {e}"),
            );
        }
    };
    let write = d.app.outbox.write_relays(pk).await;
    let (ok, failed) = d.app.outbox.publish_to(&ev, write, false).await;
    json_ok(json!({"deleted": deleted, "published": ok.len(), "failed": failed.len()}))
}

/// The member's own content lists and mute list, raw, for the page to
/// decrypt.
pub async fn lists(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let view = d.app.view.clone();
    let lists =
        match tokio::task::block_in_place(|| view.member_lists(&m, &crate::kinds::PRIVATE_LISTS)) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("dashboard: cannot read lists: {e}");
                return text_error(StatusCode::INTERNAL_SERVER_ERROR, "cannot read your lists");
            }
        };
    // The page takes null for none.
    if lists.is_empty() {
        return json_ok(Value::Null);
    }
    json_ok(lists)
}

#[derive(Deserialize)]
struct PrivateBody {
    #[serde(default)]
    tags: Vec<Vec<String>>,
    /// Keys from the private part of the member's mute list.
    #[serde(default)]
    mutes: Vec<String>,
}

/// The e and a tags the page decrypted from the member's private lists. They
/// replace the member's previous set; retention keeps what they name, and
/// what torii doesn't have yet is fetched.
pub async fn private_lists(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(b) = serde_json::from_slice::<PrivateBody>(&body) else {
        return text_error(StatusCode::BAD_REQUEST, "malformed body");
    };
    let ptrs: Vec<crate::hydrate::Pointer> = b
        .tags
        .iter()
        .filter_map(|t| crate::hydrate::pointer_from_tag(t))
        .take(MAX_PRIVATE_FETCH)
        .collect();
    let mutes: Vec<PublicKey> = b
        .mutes
        .iter()
        .filter_map(|h| PublicKey::from_hex(h).ok())
        .collect();
    if let Err(e) = d.app.personal.set_private_refs(&m.pubkey(), b.tags, &mutes) {
        return text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("couldn't save: {e}"),
        );
    }
    d.app.view.set_private_mutes(m.pubkey(), mutes);
    // Fetch what they point at, in the background; a newer sync replaces
    // one still running, so syncs can't pile up.
    let job = tokio::spawn(crate::hydrate::hydrate_all(d.app.clone(), ptrs));
    if let Some(old) = d.private_fetches.locked().insert(m.pubkey(), job) {
        old.abort();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct PageQuery {
    view: String,
    before: String,
    limit: String,
    all: String,
    hidden: String,
    /// Inbox kinds to list, comma-separated; empty means every one.
    kinds: String,
}

#[derive(Serialize)]
struct EventCard {
    id: String,
    pubkey: String,
    /// The author's profile name, when torii holds their profile.
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    kind: u16,
    content: String,
    at: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    delivered: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery: Option<Vec<crate::personal::BlastRelay>>,
    /// What a zap in the inbox brought, as it says.
    #[serde(skip_serializing_if = "Option::is_none")]
    amount: Option<crate::zaps::Amount>,
    /// What the member's own event was zapped, by unit.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    zapped: Vec<crate::zaps::Amount>,
}

/// One page of the member's inbox or outbox. The inbox drops dismissed items
/// and, with the WoT filter on, what it hides (`all=1` shows those too,
/// `hidden=1` shows only them, for review). The outbox shows delivery.
pub async fn events(
    State(d): State<Arc<Dash>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    let before = q.before.parse::<u64>().unwrap_or(0);
    let limit = match q.limit.parse::<usize>() {
        Ok(n) if (1..=200).contains(&n) => n,
        _ => 100,
    };
    let inbox = q.view == "inbox";
    // The Notifications type filter: inbox kinds only, anything else ignored.
    let only: Vec<u16> = q
        .kinds
        .split(',')
        .filter_map(|k| k.trim().parse().ok())
        .filter(|k| crate::kinds::is_inbox(*k))
        .collect();
    let wot_on = inbox && d.app.view.wot_inbox();
    let hidden_only = q.hidden == "1";
    let apply_wot = wot_on && q.all != "1" && !hidden_only;
    let dismissed = if inbox {
        d.app.personal.dismissed(&pk)
    } else {
        HashSet::new()
    };
    let view = d.app.view.clone();
    let page = tokio::task::block_in_place(|| {
        view.event_page(
            &m,
            inbox,
            &only,
            (before > 0).then(|| Timestamp::from(before)),
            limit,
            |ev, verdict| {
                if !inbox {
                    return ev.kind == Kind::EventDeletion;
                }
                if dismissed.contains(&ev.id) {
                    return true;
                }
                if hidden_only {
                    return !wot_on || verdict(ev) != InboxVerdict::Hidden;
                }
                apply_wot && matches!(verdict(ev), InboxVerdict::Hidden | InboxVerdict::Blocked)
            },
        )
    });
    let (evs, next) = match page {
        Ok(x) => x,
        Err(e) => {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("store error: {e}"),
            );
        }
    };
    let blasts = if inbox {
        Default::default()
    } else {
        d.app.personal.blasts(&pk)
    };
    // Who wrote each notification, by name where torii has their profile.
    let names = if inbox {
        let mut keys: Vec<PublicKey> = evs.iter().map(|e| e.pubkey).collect();
        keys.sort_unstable();
        keys.dedup();
        tokio::task::block_in_place(|| d.app.view.profile_cards(&keys))
    } else {
        Default::default()
    };
    // What each of the member's own events on the page was zapped.
    let mut zapped: HashMap<EventId, Vec<crate::zaps::Amount>> = HashMap::new();
    if !inbox && !evs.is_empty() {
        let ids: Vec<EventId> = evs.iter().map(|e| e.id).collect();
        let zaps = tokio::task::block_in_place(|| view.member_zaps(&m, None, &ids, ZAPS_PER_PAGE));
        for z in zaps.unwrap_or_default() {
            let Some(a) = crate::zaps::amount(&z) else {
                continue;
            };
            // The note a zap is for: its first e tag the page holds.
            let on = z.tags.iter().find_map(|t| {
                let s = t.as_slice();
                (s.len() >= 2 && s[0] == "e")
                    .then(|| EventId::from_hex(&s[1]).ok())
                    .flatten()
                    .filter(|id| ids.contains(id))
            });
            if let Some(id) = on {
                zapped.entry(id).or_default().push(a);
            }
        }
    }
    let items: Vec<EventCard> = evs
        .into_iter()
        .map(|ev| {
            let id = ev.id.to_hex();
            let rec = blasts.get(&id);
            EventCard {
                amount: inbox.then(|| crate::zaps::amount(&ev)).flatten(),
                zapped: crate::zaps::totals(zapped.remove(&ev.id).unwrap_or_default()),
                name: display_name(names.get(&ev.pubkey)),
                pubkey: ev.pubkey.to_hex(),
                kind: ev.kind.as_u16(),
                content: ev.content.chars().take(400).collect(),
                at: ev.created_at.as_secs(),
                delivered: rec
                    .map(|r| format!("{}/{}", r.ok, r.ok + r.failed))
                    .unwrap_or_default(),
                delivery: rec.and_then(|r| r.relays.clone()),
                id,
            }
        })
        .collect();
    json_ok(json!({"items": items, "nextBefore": next}))
}

/// The most zaps read for one page of the member's own events.
const ZAPS_PER_PAGE: usize = 5_000;
/// The most zaps one total reads.
const ZAPS_PER_TOTAL: usize = 20_000;

#[derive(Deserialize)]
pub struct ZapsQuery {
    #[serde(default)]
    days: String,
}

/// What the member was zapped in the last `days` (7 unless 1 to 365), as
/// their inbox shows it: one total per unit, never converted.
pub async fn zaps(
    State(d): State<Arc<Dash>>,
    headers: HeaderMap,
    Query(q): Query<ZapsQuery>,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let days = match q.days.parse::<u64>() {
        Ok(n) if (1..=365).contains(&n) => n,
        _ => 7,
    };
    let since = Timestamp::from(Timestamp::now().as_secs().saturating_sub(days * 86_400));
    let view = d.app.view.clone();
    let zaps = match tokio::task::block_in_place(|| {
        view.member_zaps(&m, Some(since), &[], ZAPS_PER_TOTAL)
    }) {
        Ok(z) => z,
        Err(e) => {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("store error: {e}"),
            );
        }
    };
    let capped = zaps.len() >= ZAPS_PER_TOTAL;
    let amounts: Vec<_> = zaps.iter().filter_map(crate::zaps::amount).collect();
    json_ok(json!({
        "days": days,
        "count": amounts.len(),
        "totals": crate::zaps::totals(amounts),
        "capped": capped,
    }))
}

#[derive(Deserialize)]
struct DismissBody {
    id: String,
}

/// Hide an item from the member's own inbox page.
pub async fn dismiss(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(b) = serde_json::from_slice::<DismissBody>(&body[..body.len().min(4 << 10)]) else {
        return text_error(StatusCode::BAD_REQUEST, "missing id");
    };
    let Ok(id) = EventId::from_hex(&b.id) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid event id");
    };
    if let Err(e) = d.app.personal.dismiss(&m.pubkey(), &id) {
        return text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("couldn't save: {e}"),
        );
    }
    json_ok(json!({"ok": true}))
}

/// Send one of the member's own events again to the relays that didn't
/// take it, now, and answer with its delivery as it then stands. Only the
/// member's own delivery records are looked in, so another member's event
/// is unknown here.
pub async fn retry(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(b) = serde_json::from_slice::<DismissBody>(&body[..body.len().min(4 << 10)]) else {
        return text_error(StatusCode::BAD_REQUEST, "missing id");
    };
    let Ok(id) = EventId::from_hex(&b.id) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid event id");
    };
    use crate::outbox::RetryRefused as R;
    match d.app.outbox.retry_now(m.pubkey(), id).await {
        Ok(rec) => json_ok(json!({
            "delivered": format!("{}/{}", rec.ok, rec.ok + rec.failed),
            "delivery": rec.relays,
        })),
        Err(R::Unknown) => text_error(StatusCode::NOT_FOUND, "no delivery of yours to retry"),
        Err(R::NothingFailed) => text_error(StatusCode::CONFLICT, "every relay already has it"),
        Err(R::Busy) => text_error(StatusCode::CONFLICT, "already being retried"),
        Err(R::RateLimited) => text_error(
            StatusCode::TOO_MANY_REQUESTS,
            "you're sending too much at once; try again in a minute",
        ),
        Err(R::TimedOut) => text_error(
            StatusCode::GATEWAY_TIMEOUT,
            "the relays didn't answer in time",
        ),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ExportQuery {
    scope: String,
    dms: String,
}

/// The member's events as JSON lines, streamed: their own (the default), or
/// everything they can read (`scope=full`), with their gift wraps if `dms=1`.
pub async fn export(
    State(d): State<Arc<Dash>>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (full, dms) = (q.scope == "full", q.dms == "1");
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(64);
    let view = d.app.view.clone();
    tokio::task::spawn_blocking(move || {
        let r = view.export(&m, full, dms, |ev| {
            let mut line = serde_json::to_vec(ev).unwrap_or_default();
            line.push(b'\n');
            // A closed channel means the download was dropped.
            tx.blocking_send(Ok(Bytes::from(line))).is_ok()
        });
        if let Err(e) = r {
            tracing::warn!("export: {e}");
            // An error in the stream aborts the response before its end, so
            // the browser reports a failed download instead of saving a file
            // that looks complete.
            let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
        }
    });
    let stream =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|b| (b, rx)) });
    (
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"torii-export.jsonl\"",
            ),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

/// Load an uploaded file of signed events (JSON lines, or JSON objects one
/// after another). Each is verified; whose they are doesn't matter, since
/// scoping decides who may read them. One import per member at a time.
pub async fn file_import(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    if method != Method::POST {
        return text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    // Who's asking comes first: the body, up to FILE_IMPORT_MAX, is read
    // only for a member with no other import running.
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    if !d.file_imports.locked().insert(pk) {
        return text_error(StatusCode::CONFLICT, "an import is already running");
    }
    // Cleared however this ends, a dropped upload included.
    let _running = Running(&d.file_imports, pk);
    let body = match axum::body::to_bytes(body, FILE_IMPORT_MAX).await {
        Ok(b) => b,
        Err(_) => {
            return text_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the file is too large, or the upload was cut off",
            );
        }
    };
    let view = d.app.view.clone();
    let stats = d.app.ingest_stats.clone();
    let counts = tokio::task::spawn_blocking(move || import_file(&body, pk, &view, &stats)).await;
    match counts {
        Ok(c) => json_ok(c),
        Err(e) => text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("the import stopped: {e}"),
        ),
    }
}

/// What [`file_import`] does with the upload, once it has checked who sent
/// it: JSON lines, or a Haven backup (a ZIP of them), into the store as
/// `pk`'s import.
pub(crate) fn import_file(
    body: &[u8],
    pk: PublicKey,
    view: &View,
    stats: &crate::stats::IngestStats,
) -> ImportCounts {
    let mut c = ImportCounts::default();
    // Whether to go on: false once the import is cut short.
    let mut load = |lines: &[u8], keep: &dyn Fn(&Event) -> bool| -> bool {
        let mut at = 0;
        let mut stream = serde_json::Deserializer::from_slice(lines).into_iter::<Event>();
        while let Some(ev) = stream.next() {
            if c.imported + c.duplicate + c.invalid + c.failed + c.skipped >= MAX_IMPORT_EVENTS {
                c.truncated = true;
                break;
            }
            // A line that isn't an event: count it, and carry on from the
            // next line that starts one.
            let Ok(ev) = ev else {
                c.invalid += 1;
                // byte_offset is the end of the last good event: the
                // broken one starts at the next non-space byte.
                let end = at + stream.byte_offset();
                let bad = lines[end..]
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .map_or(lines.len(), |i| end + i);
                let from = bad + 1;
                let Some(next) = next_object(lines, from) else {
                    break;
                };
                at = next;
                stream = serde_json::Deserializer::from_slice(&lines[at..]).into_iter();
                continue;
            };
            if !keep(&ev) {
                c.skipped += 1;
                continue;
            }
            if ev.verify().is_err() {
                c.invalid += 1;
                continue;
            }
            match view.ingest_outcome(&ev) {
                crate::scope::Ingested::New => {
                    stats.record();
                    c.imported += 1;
                }
                crate::scope::Ingested::Skipped => c.duplicate += 1,
                crate::scope::Ingested::Failed(e) => {
                    c.failed += 1;
                    c.error.get_or_insert(e);
                }
            }
        }
        !c.truncated
    };
    if super::unzip::is_zip(body) {
        // A Haven backup: one JSON-lines file per relay (see haven_keeps).
        let r = super::unzip::for_each(
            body,
            |n| HAVEN_RELAYS.iter().any(|r| n == format!("{r}.jsonl")),
            HAVEN_LIMITS,
            |name, lines| {
                let relay = name.trim_end_matches(".jsonl");
                load(lines, &|ev| haven_keeps(relay, ev, pk))
            },
        );
        if let Err(e) = r {
            c.error.get_or_insert(e);
        }
    } else {
        load(body, &|_| true);
    }
    c
}

/// Haven's relays whose backups torii reads. Its `blossom.jsonl` is a blob
/// index, not events worth keeping.
const HAVEN_RELAYS: [&str; 4] = ["outbox", "private", "chat", "inbox"];
/// How far one Haven backup may inflate: each file, and all of them. A
/// backup's JSON lines compress several times over, and the event cap
/// (`MAX_IMPORT_EVENTS`) stops well before these in any real one.
const HAVEN_LIMITS: super::unzip::Limits = super::unzip::Limits {
    entry: 256 << 20,
    total: 512 << 20,
};

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Which events from Haven's `relay` backup torii keeps for `me` (#103):
/// their own from the outbox and private relays (author-only kinds stay
/// author-only by kind), gift wraps addressed to them from the chat relay,
/// and what tags them from the inbox, which the web-of-trust filter then
/// judges as it does anything else.
fn haven_keeps(relay: &str, ev: &Event, me: PublicKey) -> bool {
    let tags_me = || ev.tags.public_keys().any(|p| p == me);
    match relay {
        "outbox" | "private" => ev.pubkey == me,
        "chat" => ev.kind.as_u16() == crate::kinds::GIFT_WRAP && tags_me(),
        "inbox" => tags_me(),
        _ => false,
    }
}

/// A member's file import in progress, forgotten when dropped.
struct Running<'a>(
    &'a std::sync::Mutex<std::collections::HashSet<PublicKey>>,
    PublicKey,
);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.locked().remove(&self.1);
    }
}

/// Where the next line starting with `{` begins, at or after `from`.
fn next_object(lines: &[u8], from: usize) -> Option<usize> {
    let rest = lines.get(from..)?;
    rest.windows(2)
        .position(|w| w == b"\n{")
        .map(|i| from + i + 1)
}

/// What a file import did. `truncated` when it stopped at the event cap;
/// `failed` events the store refused, with the first reason; `skipped`
/// events a Haven backup held that aren't this member's to bring.
#[derive(Serialize, Default)]
pub(crate) struct ImportCounts {
    imported: usize,
    duplicate: usize,
    invalid: usize,
    failed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    skipped: usize,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Deserialize)]
struct TrustBody {
    #[serde(default)]
    pubkey: String,
    mode: crate::scope::TrustMode,
}

#[derive(Serialize)]
struct NamedKey {
    pubkey: String,
    name: String,
}

#[derive(Serialize)]
struct SenderCount {
    pubkey: String,
    name: String,
    count: usize,
    last: u64,
    kind: u16,
    sample: String,
}

fn display_name(md: Option<&Metadata>) -> String {
    md.and_then(crate::util::profile_name).unwrap_or_default()
}

/// The member's allow and block lists for the WoT filter. GET: both lists,
/// the accounts the filter is holding back, and the inbox numbers. POST
/// `{pubkey, mode}`: allow, block or clear one account.
pub async fn trust(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    let view = d.app.view.clone();
    if method == Method::POST {
        let Ok(b) = serde_json::from_slice::<TrustBody>(&body[..body.len().min(4 << 10)]) else {
            return text_error(StatusCode::BAD_REQUEST, "malformed body or invalid mode");
        };
        let Ok(target) = PublicKey::parse(&b.pubkey) else {
            return text_error(StatusCode::BAD_REQUEST, "invalid pubkey");
        };
        if !view.set_trust(pk, target, b.mode) {
            return text_error(StatusCode::CONFLICT, "trust list is full (max 5000)");
        }
        if let Err(e) =
            crate::personal::save_atomic(&d.app.personal.trust_path(), &view.trust_json())
        {
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("applied, but couldn't be saved, so it will be lost on restart: {e}"),
            );
        }
        // Their mentions were held back from hydration; fetch for them now.
        if b.mode == crate::scope::TrustMode::Allow {
            for ev in tokio::task::block_in_place(|| view.held_mentions(pk, target, 200)) {
                d.app.hydrator.enqueue(&ev);
            }
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    let (allow, block) = view.trust_overrides(&pk);
    let dismissed = d.app.personal.dismissed(&pk);
    let (senders, stats, cards) = tokio::task::block_in_place(|| {
        let senders = view.filtered_senders(&m, &dismissed);
        let mut keys: Vec<PublicKey> = allow.iter().chain(&block).copied().collect();
        keys.extend(senders.iter().flatten().take(60).map(|s| s.pubkey));
        (senders, view.member_stats(&m), view.profile_cards(&keys))
    });
    let named = |ks: &[PublicKey]| -> Vec<NamedKey> {
        ks.iter()
            .map(|k| NamedKey {
                pubkey: k.to_hex(),
                name: display_name(cards.get(k)),
            })
            .collect()
    };
    let senders: Option<Vec<SenderCount>> = senders.map(|ss| {
        ss.into_iter()
            .take(60)
            .map(|s| SenderCount {
                pubkey: s.pubkey.to_hex(),
                name: display_name(cards.get(&s.pubkey)),
                count: s.count,
                last: s.last,
                kind: s.kind,
                sample: s.sample,
            })
            .collect()
    });
    json_ok(json!({
        "allow": named(&allow),
        "block": named(&block),
        "senders": senders,
        "wotSize": view.wot_size(&pk),
        "inbox": stats.inbox,
        "inboxTotal": stats.inbox_total,
    }))
}

/// "Your circle also follows": accounts many of the member's follows follow,
/// ranked by how many. Names come from the store, then the discovery relays.
pub async fn suggest(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let view = d.app.view.clone();
    let Some(list) = tokio::task::block_in_place(|| view.circle(&m)) else {
        return json_ok(Value::Null);
    };
    let keys: Vec<PublicKey> = list.iter().map(|(k, _)| *k).collect();
    let cards = profile_cards_fetching(&d, &cfg, &keys).await;
    let out: Vec<Value> = list
        .into_iter()
        .map(|(k, v)| {
            json!({"pubkey": k.to_hex(), "name": display_name(cards.get(&k)), "vouchers": v})
        })
        .collect();
    json_ok(out)
}

/// Profiles for `keys` from the store, fetching any without a name from the
/// discovery relays (and keeping what comes back).
async fn profile_cards_fetching(
    d: &Dash,
    cfg: &Config,
    keys: &[PublicKey],
) -> std::collections::HashMap<PublicKey, Metadata> {
    let view = d.app.view.clone();
    let mut cards = tokio::task::block_in_place(|| view.profile_cards(keys));
    let missing: Vec<PublicKey> = keys
        .iter()
        .filter(|k| display_name(cards.get(k)).is_empty())
        .copied()
        .collect();
    if !missing.is_empty() {
        let f = Filter::new().authors(missing).kind(Kind::Metadata);
        let wait = std::time::Duration::from_secs(12);
        for ev in crate::pool::fetch_many(&super::discovery(cfg), &f, wait).await {
            tokio::task::block_in_place(|| view.ingest(&ev));
            if let Ok(md) = Metadata::from_json(&ev.content) {
                cards.entry(ev.pubkey).or_insert(md);
            }
        }
    }
    cards
}

/// The "Your Circle" map: the member, their best-connected follows and the
/// accounts most of those follow. Links are pairs of indexes into `nodes`,
/// where 0 is the member.
pub async fn graph(State(d): State<Arc<Dash>>, headers: HeaderMap) -> Response {
    let (cfg, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let view = d.app.view.clone();
    let Some(g) = tokio::task::block_in_place(|| view.graph(&m)) else {
        return json_ok(Value::Null);
    };
    let me = m.pubkey();
    let mut keys: Vec<PublicKey> = vec![me];
    keys.extend(g.nodes.iter().map(|n| n.pubkey));
    let mut named: HashSet<PublicKey> = keys.iter().copied().collect();
    for n in &g.nodes {
        for v in n.via.iter().take(GRAPH_VIA) {
            if named.insert(*v) {
                keys.push(*v);
            }
        }
    }
    let cards = profile_cards_fetching(&d, &cfg, &keys).await;
    let index: std::collections::HashMap<PublicKey, usize> = std::iter::once(me)
        .chain(g.nodes.iter().map(|n| n.pubkey))
        .enumerate()
        .map(|(i, k)| (k, i))
        .collect();
    let mut links: Vec<[usize; 2]> = Vec::new();
    for (i, n) in g.nodes.iter().enumerate() {
        if n.ring == 1 {
            links.push([0, i + 1]);
        } else {
            for v in &n.via {
                if let Some(&j) = index.get(v)
                    && j != 0
                {
                    links.push([j, i + 1]);
                }
            }
        }
    }
    let person = |k: &PublicKey| json!({"pubkey": k.to_hex(), "npub": k.to_bech32().unwrap_or_default(), "name": display_name(cards.get(k))});
    let mut nodes = vec![{
        let mut v = person(&me);
        v["ring"] = json!(0);
        v["score"] = json!(0);
        v["via"] = json!([]);
        v
    }];
    for n in &g.nodes {
        let mut v = person(&n.pubkey);
        v["ring"] = json!(n.ring);
        v["score"] = json!(n.score);
        v["via"] = Value::Array(
            n.via
                .iter()
                .take(GRAPH_VIA)
                .map(|k| json!({"pubkey": k.to_hex(), "name": display_name(cards.get(k))}))
                .collect(),
        );
        nodes.push(v);
    }
    json_ok(json!({"follows": g.follows, "extended": g.extended, "nodes": nodes, "links": links}))
}

/// How many of the follows connecting a node the map names.
const GRAPH_VIA: usize = 24;
