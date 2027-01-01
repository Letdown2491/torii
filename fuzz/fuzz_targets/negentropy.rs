//! NIP-77 messages, as the relay a client syncs with and as the client of an
//! upstream relay. The first byte picks the role.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| torii::fuzz::negentropy(data));
