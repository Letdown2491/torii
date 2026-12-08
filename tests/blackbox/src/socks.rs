//! A fake SOCKS5 proxy standing in for Tor. It records every host torii asks
//! it to reach. Hosts ending in `.onion` exist only here: they are connected to
//! the fake relays on 127.0.0.2 at the requested port, so a torii that
//! resolved them itself would fail to reach them. Any other host gets a
//! successful reply and is then hung up on, which is enough for a circuit
//! check. Like Tor, it takes a username (any password) when offered one, and
//! records which, since Tor isolates circuits by it.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct FakeSocks {
    pub addr: String,
    asked: Arc<Mutex<Vec<String>>>,
    /// `(username, host:port)` for each request that sent one.
    users: Arc<Mutex<Vec<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSocks {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
        let addr = listener.local_addr().unwrap().to_string();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let users = Arc::new(Mutex::new(Vec::new()));
        let task = {
            let (asked, users) = (asked.clone(), users.clone());
            tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    let (asked, users) = (asked.clone(), users.clone());
                    tokio::spawn(async move {
                        let _ = serve(s, asked, users).await;
                    });
                }
            })
        };
        Self { addr, asked, users, task }
    }

    /// `(username, host:port)` for each request made with a username.
    pub fn users(&self) -> Vec<(String, String)> {
        self.users.lock().unwrap().clone()
    }

    /// Every `host:port` asked for, as the client named it.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// `ws://<name>.onion:<port>` for a fake relay: reachable only through the
/// proxy (which maps every name to loopback), and, being an onion, allowed
/// without TLS.
pub fn onion_style(relay_url: &str, name: &str) -> String {
    let port = relay_url.rsplit(':').next().unwrap();
    format!("ws://{name}.onion:{port}")
}

async fn serve(
    mut s: TcpStream,
    asked: Arc<Mutex<Vec<String>>>,
    users: Arc<Mutex<Vec<(String, String)>>>,
) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    s.read_exact(&mut methods).await?;
    let mut user = None;
    if methods.contains(&2) {
        s.write_all(&[5, 2]).await?;
        let mut ver_len = [0u8; 2];
        s.read_exact(&mut ver_len).await?;
        let mut name = vec![0u8; usize::from(ver_len[1])];
        s.read_exact(&mut name).await?;
        let mut plen = [0u8; 1];
        s.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; usize::from(plen[0])];
        s.read_exact(&mut pass).await?;
        s.write_all(&[1, 0]).await?;
        user = Some(String::from_utf8_lossy(&name).to_string());
    } else {
        s.write_all(&[5, 0]).await?;
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut b = vec![0u8; usize::from(len[0])];
            s.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).to_string()
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    asked.lock().unwrap().push(format!("{host}:{port}"));
    if let Some(u) = user {
        users.lock().unwrap().push((u, format!("{host}:{port}")));
    }
    let ok = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if !host.ends_with(".onion") {
        return s.write_all(&ok).await;
    }
    let Ok(mut up) = TcpStream::connect(("127.0.0.2", port)).await else {
        return s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    s.write_all(&ok).await?;
    tokio::io::copy_bidirectional(&mut s, &mut up).await?;
    Ok(())
}
