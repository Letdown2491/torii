package ingest

import (
	"context"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/sdk"
)

// Web-of-trust inbox filtering. The inbox collects every event that p-tags a
// member from their read relays (inbox.go), which on the open network includes
// mention/reply/reaction/zap spam from accounts with no connection to the member.
// This filters the inbox view to the member's web of trust: the people they follow
// plus follows-of-follows (degree<=2), computed by the SDK. Opt-in via
// ingest.wot_inbox; events are always stored, only the view is filtered, so a
// "show all" toggle recovers anything the filter hid.

// resolveWoT (re)loads each member's web-of-trust membership filter. Expensive
// (it fetches every follow's follow list), so it runs on the refresh cycle, not
// per request; the SDK caches follow lists and coalesces concurrent loads. A no-op
// when wot_inbox is off.
func (e *Engine) resolveWoT(ctx context.Context) {
	if !e.conf().Ingest.WoTInbox {
		return
	}
	next := make(map[nostr.PubKey]sdk.WotXorFilter)
	for _, member := range memberPubkeys(e.conf()) {
		next[member] = e.sys.LoadWoTFilter(ctx, member)
	}
	e.wotMu.Lock()
	e.wot = next
	e.wotMu.Unlock()
	e.log.Printf("wot: loaded web-of-trust filters for %d member(s)", len(next))
}

// inWoT reports whether author is within member's web of trust (or is the member).
// Fails open when the filter isn't loaded yet, so the inbox is never wrongly
// emptied during startup. The SDK's XOR filter has false positives but no false
// negatives, so this never hides an item from a genuine WoT author (at worst a
// little spam leaks through).
func (e *Engine) inWoT(member, author nostr.PubKey) bool {
	if author == member {
		return true
	}
	e.wotMu.RLock()
	f, ok := e.wot[member]
	e.wotMu.RUnlock()
	if !ok || f.Items == 0 {
		return true // not loaded / empty: don't filter
	}
	return f.Contains(author)
}
