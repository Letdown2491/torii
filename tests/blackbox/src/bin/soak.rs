//! The soak test: torii for minutes or hours under a steady load, watching
//! its memory, descriptors, threads, store size and query latency, and
//! failing when any of them keeps climbing.
//!
//! The load: follows posting notes, reactions and profile updates to their
//! fake write relays, which torii ingests; members connecting, querying,
//! counting, publishing and dropping, some cleanly and some not; live
//! subscribers that come and go. And some hostile traffic, from another
//! address: sockets that never finish their request, websockets that never
//! sign in, oversized and tag-stuffed upstream events, and mention floods
//! from strangers.
//!
//! Every sample interval it records torii's anonymous and file-backed
//! memory, open descriptors, threads, store size and query
//! latencies (see the CSV's header). At the end it compares a late window
//! (the last fifth of the run) with an early one (from a fifth to two
//! fifths in, once caches have filled): a median that grew by more than the
//! tolerance plus a fixed slack fails the run, and so does a store that grew
//! faster late than early. The store grows with what's ingested, so only
//! its rate is judged.
//!
//!   TORII_BIN=target/release/torii cargo run --release --bin soak -- --minutes 10
//!
//! Flags: `--minutes` (10), `--sample-secs` (a sixtieth of the run, at least 5),
//! `--tolerance` (0.25), `--out` (soak-<time>.csv in the current directory).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpSocket, TcpStream};
use torii_blackbox::client::Query;
use torii_blackbox::*;

/// Hostile traffic comes from here, so the per-address connection cap it
/// runs into doesn't also shut out the members on 127.0.0.1.
const HOSTILE_IP: [u8; 4] = [127, 0, 0, 3];
/// Half-open sockets and silent websockets held open at once: more than the
/// per-address cap of 32, so some are refused.
const HOSTILE_MAX: usize = 40;

struct Args {
    minutes: f64,
    sample: Duration,
    tolerance: f64,
    out: PathBuf,
}

fn args() -> Args {
    let mut a = Args { minutes: 10.0, sample: Duration::ZERO, tolerance: 0.25, out: PathBuf::new() };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage(&format!("{flag} needs a value"))).clone();
        match flag.as_str() {
            "--minutes" => a.minutes = val().parse().unwrap_or_else(|_| usage("--minutes takes a number")),
            "--sample-secs" => {
                a.sample = Duration::from_secs(val().parse().unwrap_or_else(|_| usage("--sample-secs takes a number")))
            }
            "--tolerance" => a.tolerance = val().parse().unwrap_or_else(|_| usage("--tolerance takes a number")),
            "--out" => a.out = PathBuf::from(val()),
            _ => usage(&format!("unknown flag {flag}")),
        }
    }
    if a.sample.is_zero() {
        a.sample = Duration::from_secs_f64((a.minutes).max(5.0));
    }
    if a.out.as_os_str().is_empty() {
        a.out = PathBuf::from(format!("soak-{}.csv", now()));
    }
    a
}

fn usage(why: &str) -> ! {
    eprintln!("{why}\nusage: soak [--minutes 10] [--sample-secs N] [--tolerance 0.25] [--out file.csv]");
    std::process::exit(2);
}

/// A small, fast, good-enough random source for picking who does what.
struct Rng(u64);

impl Rng {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        Rng((now() ^ (u64::from(std::process::id()) << 32) ^ (seq << 48)) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// What the load has done, for the CSV.
#[derive(Default)]
struct Counters {
    pushed: AtomicU64,
    published: AtomicU64,
    queries: AtomicU64,
    errors: AtomicU64,
    hostile: AtomicU64,
    /// Query latencies since the last sample, in microseconds.
    latencies: Mutex<Vec<u64>>,
}

struct World {
    members: Vec<Keys>,
    follows: Vec<Keys>,
    writes: Vec<FakeRelay>,
    inbox: FakeRelay,
    url: String,
    stop: AtomicBool,
    n: Counters,
}

impl World {
    fn running(&self) -> bool {
        !self.stop.load(Ordering::Relaxed)
    }

    fn follows_of(&self, m: usize) -> &[Keys] {
        let half = self.follows.len() / 2;
        match m {
            0 => &self.follows,
            1 => &self.follows[..half],
            _ => &self.follows[half..],
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let args = args();
    let members: Vec<Keys> = (0..3).map(|_| Keys::generate()).collect();
    let follows: Vec<Keys> = (0..40).map(|_| Keys::generate()).collect();
    let disc = FakeRelay::start().await;
    let mut writes = Vec::new();
    for _ in 0..4 {
        writes.push(FakeRelay::start().await);
    }
    let inbox = FakeRelay::start().await;
    for r in writes.iter().chain([&inbox]) {
        r.keep_at_most(5_000);
    }
    let half = follows.len() / 2;
    let f: Vec<&Keys> = follows.iter().collect();
    for (i, m) in members.iter().enumerate() {
        let theirs = match i {
            0 => &f[..],
            1 => &f[..half],
            _ => &f[half..],
        };
        disc.seed(&follow_list(m, theirs));
        disc.seed(&relay_list(m, &[], &[&inbox.url]));
    }
    for (i, k) in follows.iter().enumerate() {
        disc.seed(&relay_list(k, &[&writes[i % writes.len()].url], &[]));
    }

    let m: Vec<&Keys> = members.iter().collect();
    let mut t = Torii::start(ToriiConfig::members(&m).discovery(&[&disc.url]).setting("max_conns_per_ip = 64")).await;
    let Some(pid) = t.pid() else {
        eprintln!("soak: torii has no pid");
        return ExitCode::FAILURE;
    };
    let store = t.dir().join("data/store");

    // Routing first: a follow's note reaches member 0.
    let first = event(&follows[0], 1, "soak: routed", &[]);
    {
        let mut c = t.authed(&members[0]).await;
        let id = first.id.to_hex();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            writes[0].push(&first);
            if has_id(&c.query(json!({"ids": [id]})).await, &id) {
                break;
            }
            if Instant::now() > deadline {
                eprintln!("soak: torii never ingested a follow's note\n{}", t.log_tail(40));
                return ExitCode::FAILURE;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    let w = Arc::new(World {
        members,
        follows,
        writes,
        inbox,
        url: t.ws_url(),
        stop: AtomicBool::new(false),
        n: Counters::default(),
    });
    let mut tasks = vec![tokio::spawn(ingest(w.clone())), tokio::spawn(floods(w.clone())), tokio::spawn(hostile(w.clone()))];
    for i in 0..4 {
        tasks.push(tokio::spawn(churn(w.clone(), i)));
    }
    for i in 0..3 {
        tasks.push(tokio::spawn(subscriber(w.clone(), i)));
    }

    let total = Duration::from_secs_f64(args.minutes * 60.0);
    eprintln!("soak: {} minutes, a sample every {}s, writing {}", args.minutes, args.sample.as_secs(), args.out.display());
    let mut out = std::fs::File::create(&args.out).expect("create the CSV");
    let _ = writeln!(out, "{}", Sample::HEADER);
    let started = Instant::now();
    let mut samples = Vec::new();
    let mut probe: Option<Client> = None;
    let mut failure = None;
    while started.elapsed() < total {
        tokio::time::sleep(args.sample.min(total.saturating_sub(started.elapsed()))).await;
        let Some(proc_) = ProcStats::read(pid) else {
            failure = Some(format!("torii exited\n{}", t.log_tail(60)));
            break;
        };
        let probe_ms = probe_latency(&mut probe, &t, &w.members[0], &w.follows).await;
        let mut lat = std::mem::take(&mut *w.n.latencies.lock().unwrap());
        lat.sort_unstable();
        let s = Sample {
            t: started.elapsed().as_secs_f64(),
            proc_,
            store_kb: store_kb(&store),
            probe_ms,
            load_p50_ms: pct(&lat, 0.50),
            load_p95_ms: pct(&lat, 0.95),
            pushed: w.n.pushed.load(Ordering::Relaxed),
            published: w.n.published.load(Ordering::Relaxed),
            queries: w.n.queries.load(Ordering::Relaxed),
            errors: w.n.errors.load(Ordering::Relaxed),
            hostile: w.n.hostile.load(Ordering::Relaxed),
        };
        let _ = writeln!(out, "{}", s.csv());
        eprintln!("{}", s.line());
        samples.push(s);
    }
    w.stop.store(true, Ordering::Relaxed);
    for task in tasks {
        task.abort();
    }
    if failure.is_none() && !t.health_check().await {
        failure = Some("torii's health check failed at the end".into());
    }
    t.shut_down().await;

    let verdict = judge(&samples, args.tolerance);
    println!("\n{}", verdict.report);
    if let Some(f) = failure {
        println!("FAIL: {f}");
        return ExitCode::FAILURE;
    }
    if verdict.failed {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Follows posting to their write relays, about ten events a second: notes,
/// some mentioning or replying, reactions and the odd profile update.
async fn ingest(w: Arc<World>) {
    let mut rng = Rng::new();
    let mut recent: Vec<String> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    while w.running() {
        tick.tick().await;
        let i = rng.below(w.follows.len());
        let k = &w.follows[i];
        let m = pk(&w.members[rng.below(w.members.len())]);
        let ev = match rng.below(20) {
            0 => event(k, 0, &format!(r#"{{"name":"follow {i}","about":"{}"}}"#, rng.next()), &[]),
            1..=3 if !recent.is_empty() => {
                let e = &recent[rng.below(recent.len())];
                event(k, 7, "+", &[&["e", e.as_str()]])
            }
            4..=5 => event(k, 1, &format!("hey {}", rng.next()), &[&["p", &m]]),
            6..=7 if !recent.is_empty() => {
                let e = &recent[rng.below(recent.len())];
                event(k, 1, &format!("a reply {}", rng.next()), &[&["e", e.as_str(), "", "root"]])
            }
            _ => event(k, 1, &format!("note {} {}", rng.next(), "words ".repeat(rng.below(40))), &[]),
        };
        if ev.kind.as_u16() == 1 {
            recent.push(ev.id.to_hex());
            if recent.len() > 200 {
                recent.remove(0);
            }
        }
        w.writes[i % w.writes.len()].push(&ev);
        w.n.pushed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Every 30 s, 300 strangers mention member 0 at once on its read relay;
/// every 45 s a follow's relay sends an event over the size limit, and one
/// stuffed with 2,000 tags.
async fn floods(w: Arc<World>) {
    let mut rng = Rng::new();
    let m0 = pk(&w.members[0]);
    let mut n = 0u64;
    while w.running() {
        tokio::time::sleep(Duration::from_secs(15)).await;
        n += 1;
        if n % 2 == 0 {
            let burst: Vec<Event> =
                (0..300).map(|i| event(&Keys::generate(), 1, &format!("hi {i} {}", rng.next()), &[&["p", &m0]])).collect();
            for ev in &burst {
                w.inbox.push(ev);
            }
            w.n.pushed.fetch_add(300, Ordering::Relaxed);
        }
        if n % 3 == 0 {
            let i = rng.below(w.follows.len());
            let relay = &w.writes[i % w.writes.len()];
            relay.push(&event(&w.follows[i], 1, &"x".repeat(700_000), &[]));
            let ps: Vec<String> = (0..2_000).map(|_| pk(&Keys::generate())).collect();
            let tags: Vec<Vec<&str>> = ps.iter().map(|p| vec!["p", p.as_str()]).collect();
            let refs: Vec<&[&str]> = tags.iter().map(|t| t.as_slice()).collect();
            relay.push(&event(&w.follows[i], 1, "tag-stuffed", &refs));
            // And one whose signature is wrong.
            let mut bad = serde_json::to_value(event(&w.follows[i], 1, "forged", &[])).unwrap();
            bad["content"] = json!("changed after signing");
            relay.push_raw(bad);
            w.n.pushed.fetch_add(3, Ordering::Relaxed);
        }
    }
}

/// Members connecting, reading, counting, publishing and going away: half
/// the time cleanly, half by dropping the socket.
async fn churn(w: Arc<World>, worker: usize) {
    let mut rng = Rng::new();
    while w.running() {
        let mi = (worker + rng.below(3)) % w.members.len();
        let m = &w.members[mi];
        let session = async {
            let mut c = Client::connect(&w.url).await?;
            let (ok, why) = c.auth(m).await?;
            anyhow::ensure!(ok, "AUTH refused: {why}");
            let authors: Vec<String> = w.follows_of(mi).iter().take(20).map(pk).collect();
            for f in [
                json!({"authors": authors, "kinds": [1, 7], "limit": 50}),
                json!({"#p": [pk(m)], "kinds": [1], "limit": 50}),
                json!({"authors": [pk(m)], "limit": 20}),
            ] {
                let t = Instant::now();
                match c.req(vec![f]).await? {
                    Query::Events(_) => {
                        w.n.latencies.lock().unwrap().push(t.elapsed().as_micros() as u64);
                        w.n.queries.fetch_add(1, Ordering::Relaxed);
                    }
                    Query::Closed(why) => anyhow::bail!("REQ closed: {why}"),
                }
            }
            c.count(json!({"kinds": [1], "#p": [pk(m)]})).await?;
            let (ok, why) = c.publish(&event(m, 1, &format!("member note {}", rng.next()), &[])).await?;
            anyhow::ensure!(ok, "publish refused: {why}");
            w.n.published.fetch_add(1, Ordering::Relaxed);
            anyhow::Ok(c)
        };
        match tokio::time::timeout(Duration::from_secs(30), session).await {
            Ok(Ok(c)) => {
                if rng.below(2) == 0 {
                    drop(c);
                } else {
                    let mut c = c;
                    let _ = c.send(json!(["CLOSE", "none"])).await;
                    drop(c);
                }
            }
            Ok(Err(e)) => {
                w.n.errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("soak: a member session failed: {e}");
            }
            Err(_) => {
                w.n.errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("soak: a member session took over 30 s");
            }
        }
        tokio::time::sleep(Duration::from_millis(250 + rng.below(500) as u64)).await;
    }
}

/// A member's live feed, read for a minute or so, then dropped.
async fn subscriber(w: Arc<World>, mi: usize) {
    let mut rng = Rng::new();
    while w.running() {
        let m = &w.members[mi % w.members.len()];
        let authors: Vec<String> = w.follows_of(mi).iter().map(pk).collect();
        if let Ok(mut c) = Client::connect(&w.url).await {
            if c.auth(m).await.is_ok_and(|(ok, _)| ok) {
                if let Ok((sub, _)) = c.subscribe(json!({"authors": authors, "kinds": [1], "limit": 10})).await {
                    let until = Instant::now() + Duration::from_secs(40 + rng.below(40) as u64);
                    while Instant::now() < until && w.running() {
                        let _ = c.next_live(&sub, Duration::from_secs(2)).await;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn hostile_socket(addr: &str) -> std::io::Result<TcpStream> {
    let s = TcpSocket::new_v4()?;
    s.bind((HOSTILE_IP, 0).into())?;
    s.connect(addr.parse().expect("a socket address")).await
}

/// From another address: sockets that send half a request and stall,
/// websockets that never sign in, and clients that ask and never read.
async fn hostile(w: Arc<World>) {
    let mut rng = Rng::new();
    let addr = w.url.trim_start_matches("ws://").to_string();
    let open = Arc::new(AtomicU64::new(0));
    while w.running() {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        if open.load(Ordering::Relaxed) as usize >= HOSTILE_MAX {
            continue;
        }
        let (addr, url, open, kind) = (addr.clone(), w.url.clone(), open.clone(), rng.below(3));
        let hold = Duration::from_secs(20 + rng.below(140) as u64);
        w.n.hostile.fetch_add(1, Ordering::Relaxed);
        open.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _ = tokio::time::timeout(hold, async {
                let Ok(mut s) = hostile_socket(&addr).await else { return };
                match kind {
                    // Half a request, then nothing.
                    0 => {
                        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: soak\r\nUpgrade: websock").await;
                        std::future::pending::<()>().await;
                    }
                    // A websocket that never signs in.
                    1 => {
                        let Ok((_ws, _)) = tokio_tungstenite::client_async(url.as_str(), s).await else { return };
                        std::future::pending::<()>().await;
                    }
                    // Asks for a lot, in a loop, and never reads a reply.
                    _ => {
                        let Ok((mut ws, _)) = tokio_tungstenite::client_async(url.as_str(), s).await else { return };
                        use futures_util::SinkExt as _;
                        for i in 0.. {
                            let req = json!(["REQ", format!("h{i}"), {"kinds": [1], "limit": 500}]).to_string();
                            if ws.send(tokio_tungstenite::tungstenite::Message::text(req)).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            })
            .await;
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// The median of five typical queries on a connection kept open, in ms;
/// NaN if torii didn't answer.
async fn probe_latency(probe: &mut Option<Client>, t: &Torii, m: &Keys, follows: &[Keys]) -> f64 {
    if probe.is_none() {
        let signed_in = async {
            let mut c = Client::connect(&t.ws_url()).await?;
            anyhow::ensure!(c.auth(m).await?.0, "AUTH refused");
            anyhow::Ok(c)
        };
        if let Ok(Ok(c)) = tokio::time::timeout(Duration::from_secs(10), signed_in).await {
            *probe = Some(c);
        }
    }
    let Some(c) = probe.as_mut() else { return f64::NAN };
    let authors: Vec<String> = follows.iter().map(pk).collect();
    let filters = [
        json!({"authors": authors, "kinds": [1], "limit": 100}),
        json!({"#p": [pk(m)], "kinds": [1], "limit": 100}),
        json!({"kinds": [0], "authors": authors}),
        json!({"authors": [pk(m)], "limit": 50}),
        json!({"kinds": [7], "limit": 100}),
    ];
    let mut ms = Vec::new();
    for f in filters {
        let t0 = Instant::now();
        match c.req(vec![f]).await {
            Ok(Query::Events(_)) => ms.push(t0.elapsed().as_secs_f64() * 1e3),
            _ => {
                *probe = None;
                return f64::NAN;
            }
        }
    }
    ms.sort_by(f64::total_cmp);
    ms[ms.len() / 2]
}

/// What `/proc` says about torii.
#[derive(Clone, Copy)]
struct ProcStats {
    rss_anon_kb: u64,
    rss_file_kb: u64,
    fds: u64,
    threads: u64,
}

impl ProcStats {
    fn read(pid: u32) -> Option<ProcStats> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        if status.lines().any(|l| l.starts_with("State:") && l.contains("zombie")) {
            return None;
        }
        let field = |name: &str| {
            status.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0)
        };
        let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as u64;
        Some(ProcStats {
            rss_anon_kb: field("RssAnon:"),
            rss_file_kb: field("RssFile:") + field("RssShmem:"),
            fds,
            threads: field("Threads:"),
        })
    }
}

/// The length of the files under `dir`. LMDB writes pages without a
/// memory-mapped write, so its file ends at the highest page it has used:
/// this grows only when the free pages run out. (Blocks on disk would lag,
/// and jump when the filesystem allocates.)
fn store_kb(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len() / 1024).sum()).unwrap_or(0)
}

fn pct(sorted_us: &[u64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return f64::NAN;
    }
    let i = ((sorted_us.len() - 1) as f64 * p).round() as usize;
    sorted_us[i] as f64 / 1e3
}

struct Sample {
    t: f64,
    proc_: ProcStats,
    store_kb: u64,
    probe_ms: f64,
    load_p50_ms: f64,
    load_p95_ms: f64,
    pushed: u64,
    published: u64,
    queries: u64,
    errors: u64,
    hostile: u64,
}

impl Sample {
    const HEADER: &'static str = "t_s,rss_anon_kb,rss_file_kb,fds,threads,store_kb,probe_ms,load_p50_ms,load_p95_ms,pushed,published,queries,errors,hostile";

    fn csv(&self) -> String {
        let p = &self.proc_;
        format!(
            "{:.0},{},{},{},{},{},{:.2},{:.2},{:.2},{},{},{},{},{}",
            self.t,
            p.rss_anon_kb,
            p.rss_file_kb,
            p.fds,
            p.threads,
            self.store_kb,
            self.probe_ms,
            self.load_p50_ms,
            self.load_p95_ms,
            self.pushed,
            self.published,
            self.queries,
            self.errors,
            self.hostile
        )
    }

    fn line(&self) -> String {
        let p = &self.proc_;
        format!(
            "{:>6.0}s  anon {:>6.1} MB  file {:>6.1} MB  fds {:>4}  threads {:>3}  store {:>6.1} MB  probe {:>6.2} ms  load p95 {:>6.2} ms  pushed {}  published {}  errors {}",
            self.t,
            p.rss_anon_kb as f64 / 1024.0,
            p.rss_file_kb as f64 / 1024.0,
            p.fds,
            p.threads,
            self.store_kb as f64 / 1024.0,
            self.probe_ms,
            self.load_p95_ms,
            self.pushed,
            self.published,
            self.errors
        )
    }
}

struct Verdict {
    failed: bool,
    report: String,
}

fn median(mut v: Vec<f64>) -> f64 {
    v.retain(|x| x.is_finite());
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Least-squares slope of (t, y), per minute.
fn slope(pts: &[(f64, f64)]) -> f64 {
    let n = pts.len() as f64;
    if pts.len() < 2 {
        return f64::NAN;
    }
    let (mx, my) = (pts.iter().map(|p| p.0).sum::<f64>() / n, pts.iter().map(|p| p.1).sum::<f64>() / n);
    let num: f64 = pts.iter().map(|(x, y)| (x - mx) * (y - my)).sum();
    let den: f64 = pts.iter().map(|(x, _)| (x - mx).powi(2)).sum();
    if den == 0.0 {
        f64::NAN
    } else {
        num / den * 60.0
    }
}

/// Compare the late window with the early one (see the module's doc).
fn judge(samples: &[Sample], tolerance: f64) -> Verdict {
    let Some(end) = samples.last().map(|s| s.t) else {
        return Verdict { failed: true, report: "FAIL: no samples".into() };
    };
    let early: Vec<&Sample> = samples.iter().filter(|s| s.t >= end * 0.2 && s.t < end * 0.4).collect();
    let late: Vec<&Sample> = samples.iter().filter(|s| s.t >= end * 0.8).collect();
    if early.len() < 2 || late.len() < 2 {
        return Verdict { failed: true, report: "FAIL: too few samples to compare; run longer or sample more often".into() };
    }
    let mut failed = false;
    let mut report = format!(
        "soak: {:.1} minutes, {} samples; early window {:.0}-{:.0}s, late {:.0}-{:.0}s, tolerance {:.0}%\n",
        end / 60.0,
        samples.len(),
        early[0].t,
        early[early.len() - 1].t,
        late[0].t,
        end,
        tolerance * 100.0
    );
    let mut check = |name: &str, unit: &str, slack: f64, get: &dyn Fn(&Sample) -> f64| {
        let (a, b) = (median(early.iter().map(|s| get(s)).collect()), median(late.iter().map(|s| get(s)).collect()));
        let limit = a * (1.0 + tolerance) + slack;
        let bad = b.is_finite() && a.is_finite() && b > limit;
        failed |= bad || !b.is_finite();
        report += &format!(
            "  {:<4} {name:<22} early {a:>9.2} {unit:<3} late {b:>9.2} {unit:<3} limit {limit:>9.2}\n",
            if bad || !b.is_finite() { "FAIL" } else { "ok" }
        );
    };
    check("anonymous memory", "MB", 24.0, &|s| s.proc_.rss_anon_kb as f64 / 1024.0);
    check("open descriptors", "", 16.0, &|s| s.proc_.fds as f64);
    check("threads", "", 8.0, &|s| s.proc_.threads as f64);
    check("probe query median", "ms", 10.0, &|s| s.probe_ms);
    check("load query p95", "ms", 20.0, &|s| s.load_p95_ms);
    let rate = |w: &[&Sample]| slope(&w.iter().map(|s| (s.t, s.store_kb as f64 / 1024.0)).collect::<Vec<_>>());
    let (a, b) = (rate(&early), rate(&late));
    let limit = a.max(0.0) * (1.0 + tolerance) + 1.0;
    let bad = b > limit;
    failed |= bad;
    report += &format!(
        "  {:<4} {:<22} early {a:>9.2} MB/m late {b:>9.2} MB/m limit {limit:>9.2}\n",
        if bad { "FAIL" } else { "ok" },
        "store growth"
    );
    let errors = samples.last().map_or(0, |s| s.errors);
    let sessions = samples.last().map_or(0, |s| s.queries / 3);
    if errors * 100 > sessions.max(1) {
        failed = true;
        report += &format!("  FAIL member sessions failing: {errors} of about {sessions}\n");
    } else {
        report += &format!("  ok   member sessions failing: {errors} of about {sessions}\n");
    }
    report += if failed { "FAIL: something trends upward (see above)" } else { "PASS" };
    Verdict { failed, report }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(anon_mb: impl Fn(f64) -> f64, store_mb: impl Fn(f64) -> f64) -> Verdict {
        let samples: Vec<Sample> = (1..=60)
            .map(|i| {
                let t = i as f64 * 10.0;
                Sample {
                    t,
                    proc_: ProcStats { rss_anon_kb: (anon_mb(t) * 1024.0) as u64, rss_file_kb: 0, fds: 40, threads: 20 },
                    store_kb: (store_mb(t) * 1024.0) as u64,
                    probe_ms: 1.0,
                    load_p50_ms: 1.0,
                    load_p95_ms: 2.0,
                    pushed: 0,
                    published: 0,
                    queries: 300,
                    errors: 0,
                    hostile: 0,
                }
            })
            .collect();
        judge(&samples, 0.25)
    }

    #[test]
    fn steady_use_passes() {
        let v = run(|t| 60.0 + (t / 7.0).sin(), |t| t / 60.0 * 2.0);
        assert!(!v.failed, "{}", v.report);
    }

    #[test]
    fn a_leak_fails() {
        let v = run(|t| 60.0 + t / 60.0 * 10.0, |t| t / 60.0 * 2.0);
        assert!(v.failed, "{}", v.report);
        assert!(v.report.contains("FAIL anonymous memory"), "{}", v.report);
    }

    #[test]
    fn a_store_growing_faster_fails() {
        let v = run(|_| 60.0, |t| (t / 60.0).powi(2));
        assert!(v.failed, "{}", v.report);
        assert!(v.report.contains("FAIL store growth"), "{}", v.report);
    }
}
