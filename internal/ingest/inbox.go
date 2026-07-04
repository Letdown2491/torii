package ingest

import (
	"context"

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
// torn down together.
func (e *Engine) startInbox(ctx context.Context, since nostr.Timestamp) {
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
