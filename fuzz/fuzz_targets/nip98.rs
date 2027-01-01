//! NIP-98 auth: an `Authorization: Nostr <base64>` header for NIP-86, and
//! the dashboard sign-in's body.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static RELAY: LazyLock<torii::fuzz::Relay> = LazyLock::new(torii::fuzz::Relay::new);

fuzz_target!(|data: &[u8]| RELAY.nip98(data));
