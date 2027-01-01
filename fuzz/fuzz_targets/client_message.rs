//! Client messages on a member's connection, one per line: REQ and its
//! filters, COUNT, NEG-OPEN and NEG-MSG, CLOSE, EVENT and AUTH.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static RELAY: LazyLock<torii::fuzz::Relay> = LazyLock::new(torii::fuzz::Relay::new);

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        RELAY.client_messages(text);
    }
});
