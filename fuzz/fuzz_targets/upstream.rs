//! What an upstream relay sends: its messages as the pool takes them apart,
//! and, signed afresh, its events through ingest into the store and back.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static RELAY: LazyLock<torii::fuzz::Relay> = LazyLock::new(torii::fuzz::Relay::new);

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        RELAY.upstream_message(text);
        RELAY.upstream_event(text);
    }
});
