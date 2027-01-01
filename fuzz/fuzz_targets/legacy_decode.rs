//! A record from torii 0.38's store. Whatever decodes must encode back to a
//! record that decodes to the same event, with the same id; and the event,
//! with the id its fields hash to, must survive the JSON the store keeps.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nostr::prelude::*;
use torii_store::legacy::{decode, encode};

fuzz_target!(|data: &[u8]| {
    let Some(ev) = decode(data) else {
        return;
    };
    let again = decode(&encode(&ev)).expect("a re-encoded record decodes");
    assert_eq!(again.id, ev.id, "re-encoding changed the id");
    assert_eq!(again, ev, "re-encoding changed the event");

    let id = EventId::compute(&ev.pubkey, &ev.created_at, &ev.kind, &ev.tags, &ev.content);
    let fixed = Event::new(id, ev.pubkey, ev.created_at, ev.kind, ev.tags.clone(), ev.content.clone(), ev.sig);
    assert!(fixed.verify_id(), "an id computed from the fields doesn't check");
    let stored = Event::from_json(fixed.as_json()).expect("the stored JSON parses");
    assert_eq!(stored, fixed, "the JSON round trip changed the event");
    assert!(stored.verify_id(), "the JSON round trip broke the id");
});
