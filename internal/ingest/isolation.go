package ingest

import (
	"context"
	"iter"

	"fiatjaf.com/nostr"
)

// Per-member read isolation. torii aggregates every member's feed and inbox into
// one shared store, but each member is an isolated tenant: they may read only the
// events that belong to *them*. "Belong" means one of three things:
//
//   - their own posts (they authored it),
//   - posts by an account they follow (their feed),
//   - events that tag them (their inbox).
//
// Everything else — another member's follow graph, another member's mentions — is
// invisible, even though it sits in the same store. This is a privacy boundary
// within the trusted group, not a secrecy claim about the content (the events are
// public); it stops one member from enumerating another's graph or inbox.

// scopeOverfetch multiplies a query's limit before filtering, so scoping doesn't
// starve a legitimate page (we drop non-entitled events, then cap at the caller's
// limit). Bounded so a huge requested limit can't blow up the query.
const scopeOverfetch = 4

// ScopeRead wraps a store query with per-member read isolation for member `who`.
// By-id queries pass through untouched: the caller already holds the id and the
// content is public, so this is how a client pulls thread parents and quoted
// events it saw referenced in its own feed. Everything else is filtered to the
// events `who` is entitled to see.
func (e *Engine) ScopeRead(ctx context.Context, who nostr.PubKey, filter nostr.Filter,
	query func(context.Context, nostr.Filter) iter.Seq[nostr.Event]) iter.Seq[nostr.Event] {

	if len(filter.IDs) > 0 {
		return query(ctx, filter)
	}

	// Over-fetch so post-filter capping still fills the requested page.
	q := filter
	limit := filter.Limit
	if limit > 0 {
		q.Limit = limit * scopeOverfetch
		if max := e.conf().MaxQueryLimit * scopeOverfetch; max > 0 && q.Limit > max {
			q.Limit = max
		}
	}

	return func(yield func(nostr.Event) bool) {
		n := 0
		for evt := range query(ctx, q) {
			if !e.entitled(who, &evt) {
				continue
			}
			if !yield(evt) {
				return
			}
			if limit > 0 {
				if n++; n >= limit {
					return
				}
			}
		}
	}
}

// MemberStats is a member's personal, isolation-scoped view for the dashboard:
// only their own numbers, never the trusted group's aggregate.
type MemberStats struct {
	Following int   `json:"following"` // accounts they follow
	Notes     int64 `json:"notes"`     // their own stored events
	Inbox     int64 `json:"inbox"`     // events that tag them
}

// MemberStats computes the scoped counts a non-owner member is allowed to see.
func (e *Engine) MemberStats(member nostr.PubKey) MemberStats {
	e.followMu.RLock()
	following := len(e.follows[member])
	e.followMu.RUnlock()
	if following > 0 {
		following-- // the set includes the member themselves
	}
	notes, _ := e.store.CountEvents(nostr.Filter{Authors: []nostr.PubKey{member}})
	inbox, _ := e.store.CountEvents(nostr.Filter{Tags: nostr.TagMap{"p": []string{member.Hex()}}})
	return MemberStats{Following: following, Notes: int64(notes), Inbox: int64(inbox)}
}

// entitled reports whether member `who` may see event `evt`: their own post, a
// post by an account they follow, or an event that tags them (their inbox).
func (e *Engine) entitled(who nostr.PubKey, evt *nostr.Event) bool {
	if evt.PubKey == who {
		return true
	}

	e.followMu.RLock()
	fs := e.follows[who]
	e.followMu.RUnlock()
	if fs != nil {
		if _, ok := fs[evt.PubKey]; ok {
			return true
		}
	}

	// Their inbox: any event that p-tags them.
	for tag := range evt.Tags.FindAll("p") {
		if len(tag) >= 2 {
			if pk, err := nostr.PubKeyFromHex(tag[1]); err == nil && pk == who {
				return true
			}
		}
	}
	return false
}
