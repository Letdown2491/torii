package ingest

import (
	"context"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/sdk"
)

// Web-of-trust inbox filtering. The inbox collects every event that p-tags a
// member from their read relays (inbox.go), which on the open network includes
// mention/reply/reaction/zap spam from accounts with no connection to the member.
// This filters the inbox to the member's web of trust: the people they follow plus
// follows-of-follows (degree<=2), computed by the SDK. Opt-in via ingest.wot_inbox;
// events are always stored, only the view is filtered, so a "show all" toggle (in
// the dashboard) recovers anything the filter hid. The relay-serve path has no
// bypass on purpose: clients get the curated view, the dashboard is the raw one.

// resolveWoT (re)loads each member's web-of-trust membership filter. Expensive (it
// fetches every follow's follow list), so it runs on a slow ticker, not per
// request; the SDK caches follow lists (~daily) and coalesces concurrent loads. A
// no-op when wot_inbox is off, and guarded against overlapping runs.
func (e *Engine) resolveWoT(ctx context.Context) {
	if !e.conf().Ingest.WoTInbox {
		return
	}
	if !e.wotResolving.CompareAndSwap(false, true) {
		return // a load is already in progress
	}
	defer e.wotResolving.Store(false)

	members := memberPubkeys(e.conf())
	loaded := make(map[nostr.PubKey]sdk.WotXorFilter, len(members))
	for _, member := range members {
		loaded[member] = e.sys.LoadWoTFilter(ctx, member)
	}

	e.wotMu.Lock()
	if e.wot == nil {
		e.wot = make(map[nostr.PubKey]sdk.WotXorFilter, len(loaded))
	}
	for member, nf := range loaded {
		old := e.wot[member]
		// Keep last-good rather than replace with a bad load: an empty result is a
		// total fetch failure, and a filter that collapsed below half its previous
		// size is almost certainly a partial failure (timed-out follow-of-follow
		// fetches), not real unfollowing. Replacing with a shrunken filter would
		// hide legit authors, breaking the "never hide a real item" promise.
		if nf.Items == 0 || (old.Items > 0 && nf.Items < old.Items/2) {
			continue
		}
		e.wot[member] = nf
	}
	for member := range e.wot {
		if _, ok := loaded[member]; !ok {
			delete(e.wot, member) // drop members no longer configured
		}
	}
	e.wotMu.Unlock()
	e.log.Printf("wot: refreshed web-of-trust filters for %d member(s)", len(loaded))
}

// RefreshWoT kicks a web-of-trust reload, e.g. after wot_inbox is toggled on via
// the dashboard settings, so it takes effect promptly instead of on the next
// hourly tick. A no-op before Run has started, or when wot_inbox is off.
func (e *Engine) RefreshWoT() {
	if ctx := e.runCtx; ctx != nil {
		go e.resolveWoT(ctx)
	}
}

// WoTSize returns the number of accounts in member's loaded web-of-trust filter
// (0 if not loaded or filtering is off), for the dashboard to show.
func (e *Engine) WoTSize(member nostr.PubKey) int {
	e.wotMu.RLock()
	defer e.wotMu.RUnlock()
	return e.wot[member].Items
}

// wotFor returns member's cached web-of-trust filter (zero value if not loaded),
// snapshotted once per query so the hot filtering loop needs no per-event lock.
func (e *Engine) wotFor(member nostr.PubKey) sdk.WotXorFilter {
	e.wotMu.RLock()
	defer e.wotMu.RUnlock()
	return e.wot[member]
}

// wotHidden reports whether an inbox event from author should be hidden from
// member: author isn't the member, isn't a follow, and isn't in the web-of-trust
// filter wf. An unloaded/empty filter fails open (hides nothing); the SDK's XOR
// filter has false positives but no false negatives, so a genuine WoT author is
// never hidden (at worst a little spam leaks). Shared by the dashboard and the
// relay-serve path so the rule lives in one place. fs is member's follow snapshot.
func wotHidden(member, author nostr.PubKey, fs map[nostr.PubKey]struct{}, wf sdk.WotXorFilter) bool {
	if wf.Items == 0 || author == member {
		return false
	}
	if _, follow := fs[author]; follow {
		return false
	}
	return !wf.Contains(author)
}
