//! Sockets that hold a descriptor without doing anything are closed: a TCP
//! connection that sends no request, one that never finishes its headers,
//! and a websocket that never signs in. torii runs with
//! `TORII_TEST_SHORT_TIMEOUTS` here: a 2 s header timeout and a 3 s sign-in
//! deadline (30 s and 2 minutes in production).

use std::time::{Duration, Instant};

use nostr::prelude::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use torii_blackbox::{Query, Torii, ToriiConfig};

/// Wait for the server to close `tcp`, returning how long that took.
async fn closed_within(tcp: &mut TcpStream, limit: Duration) -> Duration {
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(limit.saturating_sub(start.elapsed()), tcp.read(&mut buf)).await {
            Err(_) => panic!("the connection was still open after {limit:?}"),
            Ok(Ok(0)) | Ok(Err(_)) => return start.elapsed(),
            Ok(Ok(_)) => {}
        }
    }
}

#[tokio::test]
async fn silent_and_slow_http_connections_are_closed() {
    let t = Torii::start(ToriiConfig::members(&[&Keys::generate()]).short_timeouts()).await;
    let addr = t.http_url().trim_start_matches("http://").to_string();

    // Connects and sends nothing.
    let mut idle = TcpStream::connect(&addr).await.unwrap();
    closed_within(&mut idle, Duration::from_secs(8)).await;

    // Starts a request and never finishes its headers.
    let mut slow = TcpStream::connect(&addr).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    closed_within(&mut slow, Duration::from_secs(8)).await;

    // A finished request is answered, and the idle keep-alive connection
    // after it is closed too.
    let mut kept = TcpStream::connect(&addr).await.unwrap();
    kept.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 512];
    let n = kept.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    closed_within(&mut kept, Duration::from_secs(8)).await;

    assert!(t.health_check().await, "torii stopped answering");
}

#[tokio::test]
async fn a_websocket_that_never_signs_in_is_closed() {
    let a = Keys::generate();
    let t = Torii::start(ToriiConfig::members(&[&a]).short_timeouts()).await;
    let mut stranger = t.connect().await;
    let mut member = t.authed(&a).await;

    let start = Instant::now();
    let err = stranger.wait_for(Duration::from_secs(10), |_| false).await.unwrap_err();
    assert!(format!("{err:#}").contains("closed"), "not closed: {err:#}");
    assert!(start.elapsed() < Duration::from_secs(8));

    // The member's connection outlives the deadline.
    tokio::time::sleep(Duration::from_secs(2)).await;
    match member.req(vec![json!({"kinds": [1]})]).await.unwrap() {
        Query::Events(_) => {}
        Query::Closed(m) => panic!("the member's REQ was closed: {m}"),
    }
}

/// A second SIGTERM ends a shutdown that is still waiting for connections
/// to close, instead of being ignored.
#[tokio::test]
async fn a_second_signal_ends_shutdown_at_once() {
    let a = Keys::generate();
    let mut t = Torii::start(ToriiConfig::members(&[&a])).await;
    let _held = t.authed(&a).await;
    t.signal(libc::SIGTERM);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    t.signal(libc::SIGTERM);
    assert!(t.wait_exit(std::time::Duration::from_secs(3)).await, "torii ignored the second signal");
}
