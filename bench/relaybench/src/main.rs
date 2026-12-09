//! A relay benchmark: the same corpus and the same workload against any relay.
//!
//! relaybench gen <dir>                      write corpus.jsonl and meta.json
//! relaybench write <url> <dir>              16 writers publish their own notes
//! relaybench query <url> <dir>              query latency, then concurrent throughput
//! relaybench live <url> <dir>               live delivery to 100 subscribers
//! relaybench load <url> <dir>               publish the whole corpus over websockets

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use rand::{Rng, RngExt, SeedableRng, rngs::StdRng, seq::IndexedRandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_tungstenite::tungstenite::Message;

const AUTHORS: usize = 1000;
const NOTES: usize = 200;
const FOLLOWS: usize = 500;
const WRITERS: usize = 16;

fn key(label: &str) -> Keys {
    let h = Sha256::digest(format!("relaybench-{label}").as_bytes());
    Keys::new(SecretKey::from_slice(&h).unwrap())
}

fn now() -> u64 {
    Timestamp::now().as_secs()
}

const WORDS: &[&str] = &[
    "nostr", "relay", "torii", "garden", "morning", "coffee", "bitcoin", "lightning", "privacy", "outbox", "the", "a",
    "is", "and", "of", "to", "in", "it", "that", "for", "with", "on", "this", "today", "really", "think", "good",
    "people", "new", "time", "zap", "note", "client", "keys", "sovereign", "fast", "small", "world", "music", "photo",
];

fn sentence(rng: &mut impl Rng) -> String {
    let n = rng.random_range(8..70);
    let mut s = String::new();
    for i in 0..n {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(WORDS.choose(rng).unwrap());
    }
    s
}

// ---------------------------------------------------------------- gen

fn gen_corpus(dir: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let t0 = now();
    let authors: Vec<Keys> = (0..AUTHORS).map(|i| key(&format!("author-{i}"))).collect();
    let reader = key("reader");
    let writers: Vec<Keys> = (0..WRITERS).map(|i| key(&format!("writer-{i}"))).collect();
    // Note ids are needed across authors for replies, so plan every note first:
    // (author, created_at, reply-to index, mention index), then sign in parallel.
    let mut rng = StdRng::seed_from_u64(7);
    struct Plan {
        author: usize,
        at: u64,
        content: String,
        mention: Option<usize>,
    }
    let mut plans = Vec::with_capacity(AUTHORS * NOTES);
    for a in 0..AUTHORS {
        for _ in 0..NOTES {
            let at = t0 - rng.random_range(60..20 * 86400);
            let mention = rng.random_bool(0.25).then(|| rng.random_range(0..AUTHORS));
            plans.push(Plan { author: a, at, content: sentence(&mut rng), mention });
        }
    }
    // Roots are signed first (no e tags); 30% of notes then reply to a root.
    let threads = 8;
    let chunk = plans.len().div_ceil(threads);
    let signed: Vec<Event> = std::thread::scope(|s| {
        let hs: Vec<_> = plans
            .chunks(chunk)
            .map(|c| {
                let authors = &authors;
                s.spawn(move || {
                    c.iter()
                        .map(|p| {
                            let mut tags = vec![];
                            if let Some(m) = p.mention {
                                tags.push(Tag::public_key(authors[m].public_key()));
                            }
                            EventBuilder::new(Kind::TextNote, &p.content)
                                .tags(tags)
                                .custom_created_at(Timestamp::from(p.at))
                                .finalize(&authors[p.author])
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    // Replies: 20% of authors' extra notes reply to a random root.
    let mut reply_plans = vec![];
    for a in 0..AUTHORS {
        for _ in 0..(NOTES / 4) {
            let root = signed.choose(&mut rng).unwrap();
            let at = (root.created_at.as_secs() + rng.random_range(1..3600)).min(t0 - 30);
            reply_plans.push((a, at, root.id, root.pubkey, sentence(&mut rng)));
        }
    }
    let chunk = reply_plans.len().div_ceil(threads);
    let replies: Vec<Event> = std::thread::scope(|s| {
        let hs: Vec<_> = reply_plans
            .chunks(chunk)
            .map(|c| {
                let authors = &authors;
                s.spawn(move || {
                    c.iter()
                        .map(|(a, at, id, pk, content)| {
                            EventBuilder::new(Kind::TextNote, content)
                                .tags([Tag::event(*id), Tag::public_key(*pk)])
                                .custom_created_at(Timestamp::from(*at))
                                .finalize(&authors[*a])
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let mut all: Vec<Event> = vec![];
    for (i, k) in authors.iter().enumerate() {
        let meta = json!({"name": format!("author {i}"), "about": sentence(&mut rng)}).to_string();
        all.push(EventBuilder::new(Kind::Metadata, meta).custom_created_at(Timestamp::from(t0 - 86400)).finalize(k).unwrap());
        let follows: Vec<Tag> = (0..150).map(|_| Tag::public_key(authors.choose(&mut rng).unwrap().public_key())).collect();
        all.push(EventBuilder::new(Kind::ContactList, "").tags(follows).custom_created_at(Timestamp::from(t0 - 86400)).finalize(k).unwrap());
    }
    // The reader follows the first 500 authors and every writer.
    let mut rf: Vec<Tag> = authors[..FOLLOWS].iter().map(|k| Tag::public_key(k.public_key())).collect();
    rf.extend(writers.iter().map(|k| Tag::public_key(k.public_key())));
    all.push(EventBuilder::new(Kind::ContactList, "").tags(rf).custom_created_at(Timestamp::from(t0 - 3600)).finalize(&reader).unwrap());
    for k in &writers {
        let rf: Vec<Tag> = authors[..FOLLOWS].iter().map(|a| Tag::public_key(a.public_key())).collect();
        all.push(EventBuilder::new(Kind::ContactList, "").tags(rf).custom_created_at(Timestamp::from(t0 - 3600)).finalize(k).unwrap());
    }
    // Sort oldest first, so stores see a realistic arrival order.
    all.extend(signed.iter().cloned());
    all.extend(replies.iter().cloned());
    all.sort_by_key(|e| e.created_at);
    let mut out = String::with_capacity(all.len() * 600);
    for e in &all {
        out.push_str(&e.as_json());
        out.push('\n');
    }
    std::fs::write(format!("{dir}/corpus.jsonl"), out).unwrap();

    // Query material, from the followed half only, so every relay must find it.
    let followed: Vec<PublicKey> = authors[..FOLLOWS].iter().map(|k| k.public_key()).collect();
    let fset: std::collections::HashSet<PublicKey> = followed.iter().copied().collect();
    let visible_notes: Vec<&Event> = signed.iter().filter(|e| fset.contains(&e.pubkey)).collect();
    let mut reply_count: HashMap<EventId, usize> = HashMap::new();
    for r in &replies {
        if fset.contains(&r.pubkey) {
            if let Some(id) = r.tags.event_ids().next() {
                *reply_count.entry(id).or_default() += 1;
            }
        }
    }
    let mut roots: Vec<(EventId, usize)> = reply_count.into_iter().filter(|(_, n)| *n >= 2).collect();
    roots.sort_by(|a, b| b.1.cmp(&a.1));
    let ids: Vec<String> = visible_notes.sample(&mut rng, 2000).map(|e| e.id.to_hex()).collect();
    let meta = json!({
        "generated_at": t0,
        "events": all.len(),
        "reader": reader.secret_key().to_secret_hex(),
        "reader_pk": reader.public_key().to_hex(),
        "writers": writers.iter().map(|k| k.secret_key().to_secret_hex()).collect::<Vec<_>>(),
        "writer_pks": writers.iter().map(|k| k.public_key().to_hex()).collect::<Vec<_>>(),
        "follows": followed.iter().map(|p| p.to_hex()).collect::<Vec<_>>(),
        "ids": ids,
        "roots": roots.iter().take(500).map(|(id, _)| id.to_hex()).collect::<Vec<_>>(),
    });
    std::fs::write(format!("{dir}/meta.json"), serde_json::to_string_pretty(&meta).unwrap()).unwrap();
    println!("{} events, {} MB", all.len(), std::fs::metadata(format!("{dir}/corpus.jsonl")).unwrap().len() >> 20);
}

// ---------------------------------------------------------------- connections

type Sink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;
type Stream = futures_util::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

async fn next_json(rx: &mut Stream) -> Option<Value> {
    loop {
        match rx.next().await? {
            Ok(Message::Text(t)) => return serde_json::from_str(t.as_str()).ok(),
            Ok(Message::Close(_)) | Err(_) => return None,
            _ => continue,
        }
    }
}

/// Connects, and signs in with `keys` if the relay asks (on connect, or when
/// a probe REQ is refused, as khatru does).
async fn connect(url: &str, keys: &[Keys]) -> (Sink, Stream) {
    let cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(64 << 20))
        .max_frame_size(Some(64 << 20));
    let (ws, _) = tokio_tungstenite::connect_async_with_config(url, Some(cfg), true).await.expect("connect");
    let (mut tx, mut rx) = ws.split();
    tx.send(Message::text(json!(["REQ", "probe", {"ids": ["0".repeat(64)]}]).to_string())).await.unwrap();
    // pending: AUTH sent, OKs still to come; done: every key signed in.
    let (mut pending, mut asked) = (0usize, false);
    let mut probe_done = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !(probe_done && pending == 0) {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(Some(m)) = tokio::time::timeout(left, next_json(&mut rx)).await else { break };
        match m[0].as_str() {
            Some("AUTH") if !asked && !keys.is_empty() => {
                asked = true;
                let challenge = m[1].as_str().unwrap();
                for k in keys {
                    let ev = EventBuilder::new(Kind::Authentication, "")
                        .tags([Tag::parse(["relay", url]).unwrap(), Tag::parse(["challenge", challenge]).unwrap()])
                        .finalize(k)
                        .unwrap();
                    tx.send(Message::text(json!(["AUTH", ev]).to_string())).await.unwrap();
                    pending += 1;
                }
            }
            Some("OK") if pending > 0 => {
                if m[2] != json!(true) {
                    panic!("auth refused: {m}");
                }
                pending -= 1;
            }
            Some("EOSE") | Some("CLOSED") if m[1] == "probe" => probe_done = true,
            _ => {}
        }
    }
    tx.send(Message::text(json!(["CLOSE", "probe"]).to_string())).await.unwrap();
    (tx, rx)
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

fn meta(dir: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{dir}/meta.json")).unwrap()).unwrap()
}

fn keys_of(v: &Value) -> Keys {
    Keys::parse(v.as_str().unwrap()).unwrap()
}

// ---------------------------------------------------------------- load

/// Publishes the corpus as fast as the relay acks it, over 8 connections.
async fn load(url: &str, dir: &str) {
    let text = std::fs::read_to_string(format!("{dir}/corpus.jsonl")).unwrap();
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let reader = keys_of(&meta(dir)["reader"]);
    let t = Instant::now();
    let parts = 8;
    let chunk = lines.len().div_ceil(parts);
    let mut hs = vec![];
    let ok = Arc::new(AtomicU64::new(0));
    for c in lines.chunks(chunk).map(|c| c.to_vec()) {
        let url = url.to_owned();
        let ok = ok.clone();
        let reader = reader.clone();
        hs.push(tokio::spawn(async move {
            // A relay that asks (torii) gets the reader, a member, signed in.
            let (tx, rx) = connect(&url, &[reader]).await;
            publish(tx, rx, c, 200, ok).await
        }));
    }
    for h in hs {
        h.await.unwrap();
    }
    let el = t.elapsed().as_secs_f64();
    println!(
        "{}",
        json!({"test": "load", "events": lines.len(), "accepted": ok.load(Ordering::Relaxed), "secs": el, "per_sec": lines.len() as f64 / el})
    );
}

/// Sends `events` with up to `window` unacknowledged, and returns ack latencies (ms).
async fn publish(mut tx: Sink, mut rx: Stream, events: Vec<String>, window: usize, ok: Arc<AtomicU64>) -> Vec<f64> {
    let sem = Arc::new(Semaphore::new(window));
    let sent: Arc<Mutex<HashMap<String, Instant>>> = Arc::default();
    let n = events.len();
    let reader = {
        let sem = sem.clone();
        let sent = sent.clone();
        tokio::spawn(async move {
            let mut lat = Vec::with_capacity(n);
            let mut seen = 0;
            let mut first_err: Option<String> = None;
            while seen < n {
                let Ok(Some(m)) = tokio::time::timeout(Duration::from_secs(30), next_json(&mut rx)).await else {
                    eprintln!("publish: stalled after {seen}/{n} acks");
                    // Wake the sender, which may be waiting for a permit.
                    sem.close();
                    break;
                };
                if m[0] != "OK" {
                    continue;
                }
                seen += 1;
                if m[2] == json!(true) || m[3].as_str().is_some_and(|s| s.starts_with("duplicate")) {
                    ok.fetch_add(1, Ordering::Relaxed);
                } else if first_err.is_none() {
                    first_err = Some(m[3].to_string());
                    eprintln!("publish: refused: {m}");
                }
                if let Some(t) = sent.lock().await.remove(m[1].as_str().unwrap_or_default()) {
                    lat.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                sem.add_permits(1);
            }
            lat
        })
    };
    for e in events {
        // Closed when the reader gave up on the relay.
        let Ok(permit) = sem.acquire().await else {
            break;
        };
        permit.forget();
        let id = e[7..71].to_owned(); // {"id":"<64 hex>"...
        sent.lock().await.insert(id, Instant::now());
        if let Err(err) = tx.send(Message::text(format!(r#"["EVENT",{e}]"#))).await {
            eprintln!("publish: connection lost: {err}");
            break;
        }
    }
    reader.await.unwrap()
}

// ---------------------------------------------------------------- write

async fn write(url: &str, dir: &str) {
    let m = meta(dir);
    let per = 3000;
    let writers: Vec<Keys> = m["writers"].as_array().unwrap().iter().map(keys_of).collect();
    // Sign everything up front: the clock measures the relay, not us.
    let t0 = now();
    let batches: Vec<Vec<String>> = writers
        .iter()
        .enumerate()
        .map(|(w, k)| {
            let mut rng = StdRng::seed_from_u64(w as u64 + 100);
            (0..per)
                .map(|i| {
                    EventBuilder::new(Kind::TextNote, format!("{} #{w}-{i}", sentence(&mut rng)))
                        .custom_created_at(Timestamp::from(t0 - (per - i) as u64 / 50))
                        .finalize(k)
                        .unwrap()
                        .as_json()
                })
                .collect()
        })
        .collect();
    let ok = Arc::new(AtomicU64::new(0));
    let mut conns = vec![];
    for k in &writers {
        conns.push(connect(url, std::slice::from_ref(k)).await);
    }
    let t = Instant::now();
    let mut hs = vec![];
    for ((tx, rx), evs) in conns.into_iter().zip(batches) {
        let ok = ok.clone();
        hs.push(tokio::spawn(publish(tx, rx, evs, 64, ok)));
    }
    let mut lat = vec![];
    for h in hs {
        lat.extend(h.await.unwrap());
    }
    let el = t.elapsed().as_secs_f64();
    let total = writers.len() * per;
    println!(
        "{}",
        json!({"test": "write", "events": total, "accepted": ok.load(Ordering::Relaxed), "secs": el,
               "per_sec": total as f64 / el, "ack_p50_ms": pct(&mut lat, 0.5), "ack_p99_ms": pct(&mut lat, 0.99)})
    );
}

// ---------------------------------------------------------------- query

fn query_mix(m: &Value, rng: &mut impl Rng) -> Vec<(&'static str, Value)> {
    let follows: Vec<&str> = m["follows"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let ids: Vec<&str> = m["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let roots: Vec<&str> = m["roots"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    vec![
        ("feed_500_authors", json!({"authors": follows, "kinds": [1], "limit": 500})),
        ("profiles_100", json!({"authors": follows[..100], "kinds": [0]})),
        ("author_timeline", json!({"authors": [follows.choose(rng).unwrap()], "kinds": [1], "limit": 50})),
        ("thread_replies", json!({"#e": [roots.choose(rng).unwrap()], "kinds": [1]})),
        ("ids_20", json!({"ids": ids.sample(rng, 20).collect::<Vec<_>>()})),
        ("mentions", json!({"#p": [follows.choose(rng).unwrap()], "kinds": [1], "limit": 100})),
        ("recent_kind1", json!({"kinds": [1], "limit": 100})),
    ]
}

/// Runs one REQ to EOSE; returns (ms, events).
async fn req(tx: &mut Sink, rx: &mut Stream, sub: &str, filter: &Value) -> (f64, usize) {
    let t = Instant::now();
    tx.send(Message::text(json!(["REQ", sub, filter]).to_string())).await.unwrap();
    let mut n = 0;
    loop {
        let m = tokio::time::timeout(Duration::from_secs(30), next_json(rx)).await.ok().flatten().expect("req stalled");
        match m[0].as_str() {
            Some("EVENT") if m[1] == sub => n += 1,
            Some("EOSE") if m[1] == sub => break,
            Some("CLOSED") if m[1] == sub => {
                eprintln!("query {sub}: closed: {m}");
                return (t.elapsed().as_secs_f64() * 1000.0, n);
            }
            _ => {}
        }
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    tx.send(Message::text(json!(["CLOSE", sub]).to_string())).await.unwrap();
    (ms, n)
}

async fn query(url: &str, dir: &str) {
    let m = meta(dir);
    let reader = keys_of(&m["reader"]);
    let (mut tx, mut rx) = connect(url, std::slice::from_ref(&reader)).await;
    let mut rng = StdRng::seed_from_u64(42);
    // Warm up once, then 100 rounds of each query, one at a time.
    for (_, f) in query_mix(&m, &mut rng) {
        req(&mut tx, &mut rx, "warm", &f).await;
    }
    let mut lat: HashMap<&str, (Vec<f64>, Vec<usize>)> = HashMap::new();
    for round in 0..100 {
        for (name, f) in query_mix(&m, &mut rng) {
            let (ms, n) = req(&mut tx, &mut rx, &format!("q{round}"), &f).await;
            let e = lat.entry(name).or_default();
            e.0.push(ms);
            e.1.push(n);
        }
    }
    let mut names: Vec<_> = lat.keys().copied().collect();
    names.sort();
    for name in names {
        let (v, n) = lat.get_mut(name).unwrap();
        let avg_n = n.iter().sum::<usize>() as f64 / n.len() as f64;
        println!(
            "{}",
            json!({"test": "query", "query": name, "p50_ms": pct(v, 0.5), "p99_ms": pct(v, 0.99), "events": avg_n})
        );
    }
    drop((tx, rx));

    // Throughput: 32 connections run the mix for 15 s.
    let conns = 32;
    let done = Arc::new(AtomicU64::new(0));
    let evs = Arc::new(AtomicU64::new(0));
    let stop = Instant::now() + Duration::from_secs(15);
    let mut hs = vec![];
    let start = Instant::now();
    for c in 0..conns {
        let url = url.to_owned();
        let m = m.clone();
        let reader = reader.clone();
        let (done, evs) = (done.clone(), evs.clone());
        hs.push(tokio::spawn(async move {
            let (mut tx, mut rx) = connect(&url, std::slice::from_ref(&reader)).await;
            let mut rng = StdRng::seed_from_u64(1000 + c);
            let mut i = 0;
            while Instant::now() < stop {
                for (_, f) in query_mix(&m, &mut rng) {
                    i += 1;
                    let (_, n) = req(&mut tx, &mut rx, &format!("t{i}"), &f).await;
                    done.fetch_add(1, Ordering::Relaxed);
                    evs.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }));
    }
    for h in hs {
        h.await.unwrap();
    }
    let el = start.elapsed().as_secs_f64();
    println!(
        "{}",
        json!({"test": "query_throughput", "conns": conns, "queries_per_sec": done.load(Ordering::Relaxed) as f64 / el,
               "events_per_sec": evs.load(Ordering::Relaxed) as f64 / el})
    );
}

// ---------------------------------------------------------------- live

async fn live(url: &str, dir: &str) {
    let m = meta(dir);
    let reader = keys_of(&m["reader"]);
    let writer = keys_of(&m["writers"][0]);
    let subs = 100;
    let n = 1000usize;
    let sent: Arc<std::sync::Mutex<HashMap<String, Instant>>> = Arc::default();
    let (lat_tx, mut lat_rx) = mpsc::unbounded_channel::<(usize, f64)>();
    let mut hs = vec![];
    let ready = Arc::new(AtomicU64::new(0));
    for s in 0..subs {
        let (url, reader, sent, lat_tx, ready) = (url.to_owned(), reader.clone(), sent.clone(), lat_tx.clone(), ready.clone());
        let wpk = writer.public_key().to_hex();
        hs.push(tokio::spawn(async move {
            let (mut tx, mut rx) = connect(&url, std::slice::from_ref(&reader)).await;
            tx.send(Message::text(json!(["REQ", "live", {"authors": [wpk], "kinds": [1], "since": now()}]).to_string()))
                .await
                .unwrap();
            loop {
                let m = next_json(&mut rx).await.unwrap();
                if m[0] == "EOSE" {
                    break;
                }
            }
            ready.fetch_add(1, Ordering::Relaxed);
            let mut got = 0;
            while got < n {
                let Ok(Some(m)) = tokio::time::timeout(Duration::from_secs(10), next_json(&mut rx)).await else { break };
                if m[0] == "EVENT" {
                    got += 1;
                    let id = m[2]["id"].as_str().unwrap();
                    let t = sent.lock().unwrap().get(id).copied();
                    if let Some(t) = t {
                        let _ = lat_tx.send((s, t.elapsed().as_secs_f64() * 1000.0));
                    }
                }
            }
        }));
    }
    drop(lat_tx);
    while ready.load(Ordering::Relaxed) < subs as u64 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut tx, mut rx) = connect(url, std::slice::from_ref(&writer)).await;
    tokio::spawn(async move { while next_json(&mut rx).await.is_some() {} });
    let t0 = now();
    let mut tick = tokio::time::interval(Duration::from_millis(2)); // 500 events/s
    for i in 0..n {
        tick.tick().await;
        let ev = EventBuilder::new(Kind::TextNote, format!("live {i}")).custom_created_at(Timestamp::from(t0)).finalize(&writer).unwrap();
        sent.lock().unwrap().insert(ev.id.to_hex(), Instant::now());
        tx.send(Message::text(json!(["EVENT", ev]).to_string())).await.unwrap();
    }
    let mut lat = vec![];
    while let Some((_, ms)) = lat_rx.recv().await {
        lat.push(ms);
    }
    for h in hs {
        let _ = h.await;
    }
    println!(
        "{}",
        json!({"test": "live", "subs": subs, "events": n, "delivered": lat.len(), "expected": subs * n,
               "p50_ms": pct(&mut lat, 0.5), "p99_ms": pct(&mut lat, 0.99), "max_ms": pct(&mut lat, 1.0)})
    );
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gen") => gen_corpus(&a[2]),
        Some("load") => load(&a[2], &a[3]).await,
        Some("write") => write(&a[2], &a[3]).await,
        Some("query") => query(&a[2], &a[3]).await,
        Some("live") => live(&a[2], &a[3]).await,
        _ => eprintln!("usage: relaybench gen|load|write|query|live ..."),
    }
}
