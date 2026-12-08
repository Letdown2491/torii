//! "Import your history": pull a member's own past events from their write
//! relays (plus any they name), and their gift wraps from their DM relays,
//! back to `since`. It runs in the background; the page polls for progress.
//! As in Go torii's ingest/import.go.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use futures_util::StreamExt;
use nostr::prelude::*;
use serde::{Deserialize, Serialize};

use super::{Dash, json_ok, text_error};
use crate::net;

const MAX_EXTRA_RELAYS: usize = 20;
const MAX_PAGES: usize = 500;
const TIMEOUT: Duration = Duration::from_secs(30 * 60);
const PAGE_TIMEOUT: Duration = Duration::from_secs(90);
const CONCURRENCY: usize = 8;

/// What the page shows of an import.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    running: bool,
    finished: bool,
    pulled: u64,
    relays: usize,
    done: usize,
    /// 0 to 100 of the time window; -1 with no lower bound.
    percent: i64,
    oldest: u64,
    since: u64,
    started_at: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

/// One member's running or last import. Progress comes from each relay's
/// backward cursor, which walks from now toward `since`.
pub struct Job {
    since: u64,
    now: u64,
    pulled: AtomicU64,
    running: AtomicBool,
    inner: Mutex<JobInner>,
}

#[derive(Default)]
struct JobInner {
    cursors: Vec<u64>,
    dones: Vec<bool>,
    error: String,
}

impl Job {
    fn status(&self) -> Progress {
        let mut p = Progress {
            running: self.running.load(Ordering::Relaxed),
            pulled: self.pulled.load(Ordering::Relaxed),
            since: self.since,
            started_at: self.now,
            ..Default::default()
        };
        let j = self.inner.lock().unwrap();
        p.relays = j.cursors.len();
        p.error = j.error.clone();
        let mut oldest = self.now;
        let mut sweep = 0.0;
        for (c, done) in j.cursors.iter().zip(&j.dones) {
            if *done {
                p.done += 1;
                sweep += 1.0;
            } else if self.since > 0 && self.now > self.since {
                let f = self.now.saturating_sub(*c) as f64 / (self.now - self.since) as f64;
                sweep += f.clamp(0.0, 1.0);
            }
            oldest = oldest.min(*c);
        }
        p.finished = !p.running && p.relays > 0;
        p.percent = if self.since == 0 {
            -1
        } else if p.relays > 0 {
            (100.0 * sweep / p.relays as f64) as i64
        } else {
            0
        };
        if oldest < self.now {
            p.oldest = oldest;
        }
        p
    }
}

pub type Jobs = Mutex<HashMap<PublicKey, Arc<Job>>>;

#[derive(Deserialize, Default)]
#[serde(default)]
struct Body {
    since: i64,
    relays: Vec<String>,
}

/// POST starts an import (unless one is running) and GET reports on it; both
/// answer with its progress.
pub async fn import(
    State(d): State<Arc<Dash>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (cfg, m) = match d.member(&headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let pk = m.pubkey();
    if method == Method::POST {
        // An empty body imports everything; one that doesn't parse is a
        // mistake, not a request for the defaults.
        let b: Body = if body.iter().all(u8::is_ascii_whitespace) {
            Body::default()
        } else if body.len() > 64 << 10 {
            return text_error(StatusCode::PAYLOAD_TOO_LARGE, "import settings too large");
        } else {
            match serde_json::from_slice(&body) {
                Ok(b) => b,
                Err(e) => {
                    return text_error(
                        StatusCode::BAD_REQUEST,
                        &format!("bad import settings: {e}"),
                    );
                }
            }
        };
        let job = {
            let mut jobs = d.imports.lock().unwrap();
            match jobs.get(&pk) {
                Some(j) if j.running.load(Ordering::Relaxed) => None,
                _ => {
                    let j = Arc::new(Job {
                        since: b.since.max(0) as u64,
                        now: Timestamp::now().as_secs(),
                        pulled: AtomicU64::new(0),
                        running: AtomicBool::new(true),
                        inner: Mutex::default(),
                    });
                    jobs.insert(pk, j.clone());
                    Some(j)
                }
            }
        };
        if let Some(job) = job {
            let page = cfg.ingest.backfill_page_size;
            let d = d.clone();
            tokio::spawn(async move {
                let _running = crate::ClearOnDrop(&job.running);
                let _ = tokio::time::timeout(TIMEOUT, run(&d, pk, b.relays, page, &job)).await;
                // Imported lists point at notes torii never saw.
                crate::hydrate::hydrate_member_lists(&d.app, pk);
            });
        }
    }
    let status = d.imports.lock().unwrap().get(&pk).map(|j| j.status());
    json_ok(status.unwrap_or(Progress {
        percent: -1,
        ..Default::default()
    }))
}

async fn run(d: &Dash, pk: PublicKey, extra: Vec<String>, page: usize, job: &Job) {
    let app = &d.app;
    // Their own events of every kind from where they write, and their gift
    // wraps from where they receive DMs.
    let mut write = app.outbox.write_relays(pk).await;
    write.extend(
        extra
            .iter()
            .filter_map(|u| net::normalize(u))
            .filter(|u| net::plausible(u))
            .take(MAX_EXTRA_RELAYS),
    );
    let own = Filter::new().author(pk);
    let dms = Filter::new().kind(Kind::GiftWrap).pubkey(pk);
    let mut targets: Vec<(String, Filter)> = Vec::new();
    let mut add = |urls: Vec<String>, f: &Filter| {
        for u in urls.into_iter().filter_map(|u| net::normalize(&u)) {
            if !app.outbox.is_self(&u)
                && net::plausible(&u)
                && !targets.iter().any(|(t, tf)| *t == u && tf == f)
            {
                targets.push((u, f.clone()));
            }
        }
    };
    add(write, &own);
    add(app.outbox.dm_relays(pk).await, &dms);
    {
        let mut j = job.inner.lock().unwrap();
        j.cursors = vec![job.now; targets.len()];
        j.dones = vec![false; targets.len()];
        if targets.is_empty() {
            j.error = "no relays found; add an extra relay".into();
        }
    }
    let horizon = job.since;
    futures_util::stream::iter(targets.into_iter().enumerate())
        .for_each_concurrent(CONCURRENCY, |(i, (url, f))| async move {
            let mut until = job.now;
            for _ in 0..MAX_PAGES {
                if until <= horizon {
                    break;
                }
                let q = f.clone().until(Timestamp::from(until)).limit(page);
                let evs = crate::pool::fetch(&url, &q, PAGE_TIMEOUT).await;
                let Some(oldest) = evs.iter().map(|e| e.created_at.as_secs()).min() else {
                    break;
                };
                let view = app.view.clone();
                let new = tokio::task::block_in_place(|| {
                    evs.iter()
                        .filter(|e| e.created_at.as_secs() >= horizon && view.ingest(e))
                        .count()
                });
                for _ in 0..new {
                    app.ingest_stats.record();
                }
                job.pulled.fetch_add(new as u64, Ordering::Relaxed);
                if oldest >= until {
                    break;
                }
                until = oldest.saturating_sub(1);
                job.inner.lock().unwrap().cursors[i] = until;
            }
            job.inner.lock().unwrap().dones[i] = true;
        })
        .await;
    eprintln!(
        "import: pulled {} events and DMs for {} (since {})",
        job.pulled.load(Ordering::Relaxed),
        &pk.to_hex()[..8],
        job.since
    );
}
