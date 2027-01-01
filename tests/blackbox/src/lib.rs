//! Black-box test harness for torii.
//!
//! Everything here talks to a torii *binary* over the wire: websockets (NIP-01,
//! NIP-42, NIP-45, NIP-77) and HTTP (NIP-11, NIP-86, `/healthz`, the dashboard API). Nothing reaches
//! into torii's code. Point `TORII_BIN` at the binary under test.
//!
//! The pieces:
//! - [`torii::Torii`] starts a torii process with a generated config in a temp dir.
//! - [`client::Client`] is a minimal nostr client that speaks the raw protocol.
//! - [`fake::FakeRelay`] is an in-memory upstream relay on a loopback IP, standing
//!   in for the public relays torii routes to and ingests from.
//! - [`http`] covers NIP-11, `/healthz` and the NIP-86 management API.
//! - [`socks::FakeSocks`] is a SOCKS5 proxy standing in for Tor.
//! - [`dashboard::Dash`] is a browser session on the dashboard's `/api/` routes.
//! - [`bunker::FakeBunker`] is a NIP-46 remote signer holding a member's key.

pub mod bunker;
pub mod client;
pub mod dashboard;
pub mod fake;
pub mod haven;
pub mod http;
pub mod socks;
pub mod torii;
pub mod util;

pub use client::{Client, CountResult, Query};
pub use fake::{DeadRelay, FakeRelay};
pub use nostr::prelude::{Event, Keys};
pub use torii::{Torii, ToriiConfig};
pub use util::*;
