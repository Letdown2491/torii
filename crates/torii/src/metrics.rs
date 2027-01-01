//! Prometheus metrics, served at `/metrics` on `[metrics] listen_addr` and
//! nowhere else: a listener of its own, off unless the config names one, so
//! the numbers never reach the relay's port (public or not) or the
//! dashboard's. The text format is simple enough to write by hand.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use axum::extract::State;
use axum::response::{IntoResponse, Response};

use crate::AppState;

pub use torii_store::Histogram;

/// How long each REQ, COUNT and negentropy message took to answer, by what
/// it was.
pub static REQ: Histogram = Histogram::seconds();
pub static COUNT: Histogram = Histogram::seconds();
pub static NEG: Histogram = Histogram::seconds();

/// Live events a connection fell too far behind to be sent.
pub static LAGGED: AtomicU64 = AtomicU64::new(0);
/// Open subscriptions, across every connection.
pub static SUBSCRIPTIONS: AtomicI64 = AtomicI64::new(0);

/// What clients' EVENTs got, by the OK's verdict: `accepted`, or the
/// machine-readable prefix of the refusal (NIP-01), such as `blocked`.
static EVENTS: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];
const OUTCOMES: [&str; 11] = [
    "accepted",
    "duplicate",
    "blocked",
    "rate-limited",
    "invalid",
    "pow",
    "restricted",
    "auth-required",
    "mute",
    "error",
    "other",
];

/// Count the verdicts among a connection's replies to its EVENTs. Other
/// messages (EOSE, NOTICE, ...) are passed over.
pub fn count_oks(replies: &[String]) {
    for r in replies {
        if let Some(outcome) = verdict(r) {
            let i = OUTCOMES.iter().position(|o| *o == outcome).unwrap_or(10);
            EVENTS[i].fetch_add(1, Relaxed);
        }
    }
}

/// `["OK","<id>",true,"duplicate: ..."]` to `duplicate`.
fn verdict(reply: &str) -> Option<&'static str> {
    let rest = reply.strip_prefix("[\"OK\",\"")?.get(64..)?;
    let (ok, msg) = if let Some(m) = rest.strip_prefix("\",true,\"") {
        (true, m)
    } else {
        (false, rest.strip_prefix("\",false,\"")?)
    };
    let prefix = msg.split_once(':').map(|(p, _)| p);
    Some(match (ok, prefix) {
        (true, Some("duplicate")) => "duplicate",
        (true, _) => "accepted",
        (false, Some(p)) => OUTCOMES[1..10]
            .iter()
            .find(|o| **o == p)
            .copied()
            .unwrap_or("other"),
        (false, None) => "other",
    })
}

/// Keeps [`SUBSCRIPTIONS`] up to date for one connection, and takes its
/// share back when the connection ends, however it ends.
#[derive(Default)]
pub struct SubGauge(i64);

impl SubGauge {
    pub fn set(&mut self, n: usize) {
        let n = n as i64;
        if n != self.0 {
            SUBSCRIPTIONS.fetch_add(n - self.0, Relaxed);
            self.0 = n;
        }
    }
}

impl Drop for SubGauge {
    fn drop(&mut self) {
        SUBSCRIPTIONS.fetch_sub(self.0, Relaxed);
    }
}

/// Run `f`, timing it into `h`.
pub fn timed<T>(h: &Histogram, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let out = f();
    h.observe(t.elapsed());
    out
}

pub async fn serve(State(state): State<Arc<AppState>>) -> Response {
    let body = tokio::task::spawn_blocking(move || render(&state))
        .await
        .unwrap_or_default();
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

fn render(state: &AppState) -> String {
    let mut o = String::with_capacity(8 << 10);
    let mut w = Writer(&mut o);

    let (conns, members) = state.gate.counts();
    w.head("connections", "gauge", "Open connections to torii's listeners (websocket and HTTP), by whether a member has signed in on them.");
    w.line("connections", r#"state="member""#, members);
    w.line(
        "connections",
        r#"state="other""#,
        conns.saturating_sub(members),
    );
    w.head(
        "subscriptions",
        "gauge",
        "Open REQ subscriptions across all connections.",
    );
    w.line("subscriptions", "", SUBSCRIPTIONS.load(Relaxed).max(0));

    w.head(
        "events_received_total",
        "counter",
        "Clients' EVENTs, by the relay's answer: accepted, or the reason prefix of a refusal.",
    );
    for (o, n) in OUTCOMES.iter().zip(&EVENTS) {
        w.line(
            "events_received_total",
            &format!(r#"outcome="{o}""#),
            n.load(Relaxed),
        );
    }
    w.head(
        "events_fetched_total",
        "counter",
        "Events stored from other relays.",
    );
    w.line("events_fetched_total", "", state.ingest_stats.ingested());

    for (name, h, what) in [
        ("req_seconds", &REQ, "REQ"),
        ("count_seconds", &COUNT, "COUNT"),
        ("negentropy_seconds", &NEG, "negentropy message"),
    ] {
        w.head(
            name,
            "histogram",
            &format!("Time to answer a {what}, stored events only."),
        );
        w.histogram(name, h);
    }

    let s = state.view.write_stats();
    w.head(
        "store_commit_seconds",
        "histogram",
        "Time to commit one batch of saved events.",
    );
    w.histogram("store_commit_seconds", &s.commit);
    w.head(
        "store_batch_events",
        "histogram",
        "Events in one committed batch.",
    );
    w.histogram("store_batch_events", &s.batch);
    w.head(
        "store_saves_total",
        "counter",
        "Events the store was asked to save, by result.",
    );
    for (label, n) in s.saves() {
        w.line("store_saves_total", &format!(r#"result="{label}""#), n);
    }
    if let Ok(used) = state.view.used_bytes() {
        w.head("store_used_bytes", "gauge", "Bytes the store's tables use.");
        w.line("store_used_bytes", "", used);
    }
    w.head(
        "store_map_bytes",
        "gauge",
        "The store's map size (map_size_gb): its ceiling.",
    );
    w.line("store_map_bytes", "", state.view.map_bytes());

    w.head(
        "live_dropped_total",
        "counter",
        "Live events not sent to a connection that fell too far behind.",
    );
    w.line("live_dropped_total", "", LAGGED.load(Relaxed));
    w.head(
        "upstream_connections",
        "gauge",
        "Open connections to other relays.",
    );
    w.line("upstream_connections", "", crate::pool::open_count());
    w.head(
        "queue_depth",
        "gauge",
        "Work waiting in torii's background queues.",
    );
    w.line("queue_depth", r#"queue="hydrate""#, state.hydrator.depth());
    w.line("queue_depth", r#"queue="threads""#, state.threads.depth());

    if let Some(p) = Process::read() {
        w.head("process_resident_memory_bytes", "gauge", "Resident memory.");
        w.line("process_resident_memory_bytes", "", p.rss);
        w.head("process_open_fds", "gauge", "Open file descriptors.");
        w.line("process_open_fds", "", p.fds);
        w.head("process_threads", "gauge", "OS threads.");
        w.line("process_threads", "", p.threads);
    }
    w.head(
        "process_uptime_seconds",
        "gauge",
        "Seconds since torii started.",
    );
    w.line("process_uptime_seconds", "", started().elapsed().as_secs());
    w.head("build_info", "gauge", "torii's version, always 1.");
    w.line(
        "build_info",
        &format!(r#"version="{}""#, env!("CARGO_PKG_VERSION")),
        1,
    );
    o
}

struct Writer<'a>(&'a mut String);

impl Writer<'_> {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(
            self.0,
            "# HELP torii_{name} {help}\n# TYPE torii_{name} {kind}"
        );
    }

    fn line(&mut self, name: &str, labels: &str, v: impl std::fmt::Display) {
        if labels.is_empty() {
            let _ = writeln!(self.0, "torii_{name} {v}");
        } else {
            let _ = writeln!(self.0, "torii_{name}{{{labels}}} {v}");
        }
    }

    fn histogram(&mut self, name: &str, h: &Histogram) {
        let snap = h.snapshot();
        let mut cum = 0;
        for (le, n) in &snap.buckets {
            cum += n;
            let le = le.map_or("+Inf".to_string(), |v| v.to_string());
            let _ = writeln!(self.0, "torii_{name}_bucket{{le=\"{le}\"}} {cum}");
        }
        let _ = writeln!(self.0, "torii_{name}_sum {}", snap.sum);
        let _ = writeln!(self.0, "torii_{name}_count {cum}");
    }
}

/// When torii started, as first asked (at startup, by main).
pub fn started() -> Instant {
    static AT: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *AT.get_or_init(Instant::now)
}

struct Process {
    rss: u64,
    fds: usize,
    threads: u64,
}

impl Process {
    /// From /proc; None where there is none.
    fn read() -> Option<Self> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        };
        Some(Self {
            rss: field("VmRSS:")? * 1024,
            threads: field("Threads:")?,
            fds: std::fs::read_dir("/proc/self/fd").ok()?.count(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_read_from_ok_replies() {
        let id = "a".repeat(64);
        let ok =
            |accepted: bool, msg: &str| serde_json::json!(["OK", id, accepted, msg]).to_string();
        assert_eq!(verdict(&ok(true, "")), Some("accepted"));
        assert_eq!(
            verdict(&ok(true, "duplicate: already have it")),
            Some("duplicate")
        );
        assert_eq!(
            verdict(&ok(false, "blocked: not a member")),
            Some("blocked")
        );
        assert_eq!(
            verdict(&ok(false, "rate-limited: slow down")),
            Some("rate-limited")
        );
        assert_eq!(verdict(&ok(false, "something odd")), Some("other"));
        assert_eq!(verdict(&ok(false, "weird: prefix")), Some("other"));
        assert_eq!(verdict(r#"["EOSE","x"]"#), None);
        assert_eq!(verdict(r#"["NOTICE","OK"]"#), None);
    }

    #[test]
    fn the_gauge_gives_back_what_it_counted() {
        let before = SUBSCRIPTIONS.load(Relaxed);
        {
            let mut g = SubGauge::default();
            g.set(3);
            g.set(5);
            assert_eq!(SUBSCRIPTIONS.load(Relaxed) - before, 5);
        }
        assert_eq!(SUBSCRIPTIONS.load(Relaxed), before);
    }
}
