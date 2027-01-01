//! The dashboard's file import: JSON lines, or a Haven backup's ZIP.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;

static RELAY: LazyLock<torii::fuzz::Relay> = LazyLock::new(torii::fuzz::Relay::new);

fuzz_target!(|data: &[u8]| RELAY.file_import(data));
