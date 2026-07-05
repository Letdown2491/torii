package ingest

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/config"
)

// inboxKinds are the "directed at you" events torii collects for a member's
// inbox: replies/mentions, comments, reposts, reactions, and zaps.
var inboxKinds = []nostr.Kind{1, 1111, 6, 16, 7, 9735}

// startInbox subscribes to each member's declared read (inbox) relays for events
// that tag them, pulling their inbox into the local store. This is the mirror of
// the feed aggregator — torii harvests a member's mentions FROM their public read
// relays — so torii itself never has to appear in anyone's public kind:10002.
// Runs under the same generation context as the feed, so it's re-resolved and
// torn down together. When doBackfill is set (initial resolve, not a refresh) it
// also walks history behind the live window so the inbox is a member's *whole*
// inbox, not just "since torii started".
func (e *Engine) startInbox(ctx context.Context, since nostr.Timestamp, doBackfill bool) {
	members := memberPubkeys(e.conf())
	if len(members) == 0 {
		return
	}

	// Group each member's read relays: relay -> [members who read there].
	routing := map[string][]nostr.PubKey{}
	for _, m := range members {
		for _, r := range e.sys.FetchInboxRelays(ctx, m, 4) {
			if n := nostr.NormalizeURL(r); n != "" {
				routing[n] = append(routing[n], m)
			}
		}
	}
	if len(routing) == 0 {
		return
	}

	for relayURL, mems := range routing {
		filter := nostr.Filter{
			Tags:  nostr.TagMap{"p": pubkeyHexes(mems)},
			Kinds: inboxKinds,
			Since: since,
		}
		go func(url string, f nostr.Filter) {
			events, _ := e.sys.Pool.SubscribeManyNotifyEOSE(ctx, []string{url}, f,
				nostr.SubscriptionOptions{Label: "torii-inbox"})
			for ev := range events {
				// Store + broadcast (a new mention should appear live), then
				// hydrate what the mention references so threads render.
				_ = e.sys.Publisher.Publish(ctx, ev.Event)
				e.enqueueRefs(ev.Event)
			}
		}(relayURL, filter)
	}
	e.log.Printf("ingest: inbox across %d relays for %d member(s)", len(routing), len(members))

	if doBackfill {
		go e.inboxBackfill(ctx, routing, since)
	}
}

// inboxBackfill walks each read relay backward from the live window down to the
// retention horizon, pulling older mentions the live subscription missed. Mirrors
// the feed backfill: store-only (these aren't live, so don't broadcast as new)
// and paged with an Until cursor. Runs once per resolve, off the initial pass.
func (e *Engine) inboxBackfill(ctx context.Context, routing map[string][]nostr.PubKey, from nostr.Timestamp) {
	var wg sync.WaitGroup
	var total atomic.Uint64
	sem := make(chan struct{}, 8) // cap concurrently-backfilling relays

	// Page each inbox kind only as deep as it's retained (notes 30d, reactions/
	// zaps at the default), not to the global max — same anti-churn rule as the
	// feed. Inbox relays aren't part of the source fleet, so don't profile them.
	for _, tier := range e.tierByWindow(inboxKinds) {
		horizon := nostr.Timestamp(time.Now().AddDate(0, 0, -tier.days).Unix())
		if from <= horizon {
			continue
		}
		for relayURL, mems := range routing {
			wg.Add(1)
			sem <- struct{}{}
			go func(url string, hexes []string, kinds []nostr.Kind, h nostr.Timestamp) {
				defer wg.Done()
				defer func() { <-sem }()
				e.backfillPages(ctx, url,
					nostr.Filter{Tags: nostr.TagMap{"p": hexes}, Kinds: kinds}, from, h, false, &total)
			}(relayURL, pubkeyHexes(mems), tier.kinds, horizon)
		}
	}
	wg.Wait()
	if n := total.Load(); n > 0 {
		e.log.Printf("ingest: inbox backfill added %d historical mentions", n)
	}
}

// InboxItem is one collected mention, for the dashboard Inbox tab.
type InboxItem struct {
	ID      string `json:"id"`
	Pubkey  string `json:"pubkey"`
	Kind    int    `json:"kind"`
	Content string `json:"content"`
	At      int64  `json:"at"`
}

// Inbox returns a member's most recent collected mentions — events that tag them,
// newest first. Inherently self-scoped: the filter is #p == member.
func (e *Engine) Inbox(member nostr.PubKey, limit int) []InboxItem {
	out := make([]InboxItem, 0, limit)
	for ev := range e.store.QueryEvents(nostr.Filter{
		Tags:  nostr.TagMap{"p": []string{member.Hex()}},
		Kinds: inboxKinds,
		Limit: limit,
	}, limit) {
		c := ev.Content
		if r := []rune(c); len(r) > 280 {
			c = string(r[:280])
		}
		out = append(out, InboxItem{
			ID: ev.ID.Hex(), Pubkey: ev.PubKey.Hex(), Kind: int(ev.Kind),
			Content: c, At: int64(ev.CreatedAt),
		})
	}
	return out
}

func memberPubkeys(c *config.Config) []nostr.PubKey {
	ms := c.ResolvedMembers()
	out := make([]nostr.PubKey, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Pubkey)
	}
	return out
}

func pubkeyHexes(pks []nostr.PubKey) []string {
	out := make([]string, len(pks))
	for i, pk := range pks {
		out[i] = pk.Hex()
	}
	return out
}
