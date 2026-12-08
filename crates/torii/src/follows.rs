//! Fetch members' follow lists (kind:3) from the discovery relays, so read
//! scoping knows each member's follows. Ingest will take this over.

use std::sync::Arc;
use std::time::Duration;

use nostr::prelude::*;

use crate::AppState;
use crate::{net, pool};

pub async fn fetch_member_follows(state: Arc<AppState>, relays: Vec<String>) {
    let authors = state.view.access().list();
    if authors.is_empty() {
        return;
    }
    let relays: Vec<String> = relays.into_iter().filter(|u| net::plausible(u)).collect();
    let filter = Filter::new().authors(authors).kind(Kind::ContactList);
    for ev in pool::fetch_many(&relays, &filter, Duration::from_secs(10)).await {
        tokio::task::block_in_place(|| state.view.ingest(&ev));
    }
}
