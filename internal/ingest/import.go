package ingest

import (
	"context"
	"sync"
	"sync/atomic"

	"fiatjaf.com/nostr"
)

// importMaxPages bounds how deep an import walks each relay — generous, since the
// whole point is to reach back through a member's history, not just the recent
// window the normal backfill covers.
const importMaxPages = 500

// ImportHistory pulls a member's own past events (all kinds) newer than `since`
// (0 = as far back as the relays hold) into the local store, from their declared
// NIP-65 write relays plus any extra relays the caller names — useful for relays
// they've since dropped from their list. A member's own events are retention-
// exempt, so this is a durable archive claim. Store-only (no broadcast). Returns
// the number of newly-stored events.
func (e *Engine) ImportHistory(ctx context.Context, member nostr.PubKey, since nostr.Timestamp, extra []string) int {
	seen := map[string]bool{}
	var relays []string
	add := func(list []string) {
		for _, r := range list {
			if n := nostr.NormalizeURL(r); n != "" && !seen[n] {
				seen[n] = true
				relays = append(relays, n)
			}
		}
	}
	add(e.declaredWriteRelays(ctx, member))
	add(extra)
	if len(relays) == 0 {
		return 0
	}

	from := nostr.Now()
	base := nostr.Filter{Authors: []nostr.PubKey{member}} // all kinds — it's their archive
	var total atomic.Uint64
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, url := range relays {
		wg.Add(1)
		sem <- struct{}{}
		go func(u string) {
			defer wg.Done()
			defer func() { <-sem }()
			e.backfillPages(ctx, u, base, from, since, importMaxPages, false, &total)
		}(url)
	}
	wg.Wait()

	n := int(total.Load())
	e.log.Printf("import: pulled %d events for %s from %d relays (since %d)",
		n, member.Hex()[:8], len(relays), since)
	return n
}
