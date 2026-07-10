package ingest

import (
	"context"
	"iter"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"
)

// expired reports whether an event has a NIP-40 expiration tag that is in the past.
func expired(evt *nostr.Event) bool {
	exp := nip40.GetExpiration(evt.Tags)
	return exp != -1 && exp < nostr.Now()
}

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

// CanServe reports whether member `who` may receive evt on a LIVE subscription. It
// applies the same isolation + web-of-trust rules ScopeRead applies to stored
// reads, so the broadcast (live) path and the REQ (stored) path return the same
// scoped view. Backs the relay's PreventBroadcast hook: without it, khatru would
// push every ingested event to any matching subscription, leaking one member's
// feed/inbox (and DM gift-wrap metadata) to another.
func (e *Engine) CanServe(who nostr.PubKey, evt *nostr.Event) bool {
	if expired(evt) {
		return false // NIP-40: never broadcast an expired event
	}
	e.followMu.RLock()
	fs := e.follows[who]
	e.followMu.RUnlock()
	if !entitled(fs, who, evt) {
		// Not entitled: readable only as backfilled thread context, which (like
		// ScopeRead) is exempt from the WoT filter.
		tc := e.threadSet(who.Hex())
		return tc != nil && tc[evt.ID.Hex()]
	}
	if e.conf().WoTInboxEnabled() && isInboxKind(evt.Kind) &&
		e.inboxSuppressed(who, evt, fs, e.wotFor(who), e.trustFor(who)) {
		return false // entitled inbox item, but outside the member's web of trust
	}
	return true
}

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

	// Snapshot the follow set once so the whole page sees a consistent view even
	// if a resolve swaps e.follows mid-query, and to avoid per-event lock traffic.
	e.followMu.RLock()
	fs := e.follows[who]
	e.followMu.RUnlock()

	// Web-of-trust inbox filter (phase 2): when enabled, an inbox item that is in
	// the store only because it p-tags the member (not authored by a follow or the
	// member) is served only if its author is in the member's web of trust. Cuts
	// mention/reaction/zap spam from what clients see, mirroring the dashboard
	// filter. DMs (kind:1059) are not inbox kinds, so they are never WoT-filtered.
	// The filter is snapshotted once here, like fs, so the loop needs no per-event
	// lock. Clients have no bypass by design; the dashboard is the raw view. (One
	// deliberate exception to the no-per-event-lock rule: the direct-reply
	// carve-out inside inboxSuppressed takes ownMu per suppressed-candidate event,
	// because ownNotes is maintained in place and can't be snapshotted; its kind
	// gate skips the lock for most events and the cost is measured noise.)
	applyWoT := e.conf().WoTInboxEnabled()
	wf := e.wotFor(who)
	ts := e.trustFor(who)
	// Snapshot the member's thread-context set once, like fs, so the loop needs no
	// per-event lock. nil (the common case: no backfilled threads) costs nothing.
	// whoHex is hoisted for the same reason: entitled's p-tag compare needs it per
	// event, and Hex() allocates.
	whoHex := who.Hex()
	tc := e.threadSet(whoHex)

	return func(yield func(nostr.Event) bool) {
		n := 0
		for evt := range query(ctx, q) {
			if expired(&evt) {
				continue // NIP-40: never serve an event past its expiration
			}
			// Thread context: replies torii backfilled for a conversation this member
			// is in are readable even though the member neither authored nor follows
			// their author and wasn't p-tagged. Checked only for events that fail
			// entitlement, and it bypasses the WoT filter too (you asked for this
			// thread, so its replies are not spam to hide).
			byThread := false
			if !entitledHex(fs, who, whoHex, &evt) {
				if tc == nil || !tc[evt.ID.Hex()] {
					continue
				}
				byThread = true
			}
			if !byThread && applyWoT && isInboxKind(evt.Kind) && e.inboxSuppressed(who, &evt, fs, wf, ts) {
				continue // inbox item from outside the member's web of trust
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

// CountAllowed reports whether member `who` may run this COUNT. Only self-scoped
// counts are permitted — their own events / feed (authors ⊆ their follows ∪ self)
// or their inbox (#p == self). Anything else is denied: COUNT can't be
// entitlement-filtered without enumerating, so an unscoped or other-member count
// would otherwise leak another member's archive/inbox size (or probe event
// existence by id).
func (e *Engine) CountAllowed(who nostr.PubKey, filter nostr.Filter) bool {
	if ps := filter.Tags["p"]; len(ps) > 0 {
		for _, p := range ps {
			if pk, err := nostr.PubKeyFromHex(p); err != nil || pk != who {
				return false
			}
		}
		return true
	}
	if len(filter.Authors) > 0 {
		e.followMu.RLock()
		fs := e.follows[who]
		e.followMu.RUnlock()
		for _, a := range filter.Authors {
			if a == who {
				continue
			}
			if _, ok := fs[a]; ok {
				continue
			}
			return false
		}
		return true
	}
	return false // unscoped count would span the whole store
}

// maxCountScan bounds countScoped's enumeration so an accurate count can't scan an
// unbounded store; a member's inbox is retention-bounded well under this.
const maxCountScan = 100000

// countScoped counts the events `who` would actually receive for filter: entitled,
// and (for inbox kinds, when WoT is on) within their web of trust. It enumerates
// the store because COUNT can't apply these predicates, so it's used only where an
// accurate, view-consistent count matters more than COUNT's usual cheapness.
func (e *Engine) countScoped(who nostr.PubKey, filter nostr.Filter) uint32 {
	e.followMu.RLock()
	fs := e.follows[who]
	e.followMu.RUnlock()
	applyWoT := e.conf().WoTInboxEnabled()
	wf := e.wotFor(who)
	ts := e.trustFor(who)
	whoHex := who.Hex() // hoisted: entitled's p-tag compare needs it per event, and Hex() allocates
	var n uint32
	for evt := range e.store.QueryEvents(filter, maxCountScan) {
		if !entitledHex(fs, who, whoHex, &evt) {
			continue
		}
		if applyWoT && isInboxKind(evt.Kind) && e.inboxSuppressed(who, &evt, fs, wf, ts) {
			continue
		}
		n++
	}
	return n
}

// WoTCount returns an entitlement+WoT-accurate count for a self-scoped inbox count
// (#p == who) when the WoT filter is on, matching what a REQ would actually return;
// ok is false to fall through to the raw (cheaper) store count in every other case.
func (e *Engine) WoTCount(who nostr.PubKey, filter nostr.Filter) (uint32, bool) {
	if !e.conf().WoTInboxEnabled() {
		return 0, false
	}
	ps := filter.Tags["p"]
	if len(ps) != 1 || ps[0] != who.Hex() {
		return 0, false // not a self inbox count; the store count is correct
	}
	return e.countScoped(who, filter), true
}

// MemberStats is a member's personal, isolation-scoped view for the dashboard:
// only their own numbers, never the trusted group's aggregate.
type MemberStats struct {
	Following  int   `json:"following"`  // accounts they follow
	Notes      int64 `json:"notes"`      // their own stored events
	Inbox      int64 `json:"inbox"`      // inbox events they'd see (WoT-filtered when on)
	InboxTotal int64 `json:"inboxTotal"` // all inbox events before filtering; the difference is filtered
}

type memberStatEntry struct {
	stats MemberStats
	at    time.Time
}

// memberStatTTL caches a member's scoped counts so the 5s dashboard poll doesn't
// re-run CountEvents every tick.
const memberStatTTL = 20 * time.Second

// MemberStats computes (memoized) the scoped counts a non-owner member may see.
func (e *Engine) MemberStats(member nostr.PubKey) MemberStats {
	e.memberStatMu.Lock()
	if c, ok := e.memberStat[member]; ok && time.Since(c.at) < memberStatTTL {
		e.memberStatMu.Unlock()
		return c.stats
	}
	e.memberStatMu.Unlock()

	e.followMu.RLock()
	following := len(e.follows[member])
	e.followMu.RUnlock()
	if following > 0 {
		following-- // the set includes the member themselves
	}
	notes, _ := e.store.CountEvents(nostr.Filter{Authors: []nostr.PubKey{member}})
	// Count the inbox as the member's view shows it: inbox kinds only, and (when
	// on) WoT-filtered, so the stat matches the Notifications list rather than
	// over-counting non-inbox p-tags and filtered spam.
	inboxFilter := nostr.Filter{Tags: nostr.TagMap{"p": []string{member.Hex()}}, Kinds: inboxKinds}
	total, _ := e.store.CountEvents(inboxFilter)
	inbox := int64(total)
	if e.conf().WoTInboxEnabled() {
		inbox = int64(e.countScoped(member, inboxFilter))
	}
	s := MemberStats{Following: following, Notes: int64(notes), Inbox: inbox, InboxTotal: int64(total)}

	e.memberStatMu.Lock()
	if e.memberStat == nil {
		e.memberStat = map[nostr.PubKey]memberStatEntry{}
	}
	e.memberStat[member] = memberStatEntry{stats: s, at: time.Now()}
	e.memberStatMu.Unlock()
	return s
}

// entitled reports whether member `who` (with follow set fs) may see event `evt`:
// their own post, a post by an account they follow, or a *message* directed at
// them (an inbox-kind event that p-tags them).
//
// The kind gate on the p-tag branch is load-bearing for isolation: a contact list
// (kind:3) p-tags everyone the author follows, and a mute list p-tags the muted —
// without the gate, member B could read member A's follow graph or mute list just
// because it happens to p-tag B. Only "directed at you" message kinds count as
// inbox, matching what startInbox actually collects.
func entitled(fs map[nostr.PubKey]struct{}, who nostr.PubKey, evt *nostr.Event) bool {
	return entitledHex(fs, who, who.Hex(), evt)
}

// entitledHex is entitled with the member's hex form precomputed: Hex() allocates a
// 64-byte string per call, so the scan loops (ScopeRead, countScoped — up to 100k
// events per pass) hoist it once instead of allocating per event.
func entitledHex(fs map[nostr.PubKey]struct{}, who nostr.PubKey, whoHex string, evt *nostr.Event) bool {
	if evt.PubKey == who {
		return true
	}
	if fs != nil {
		if _, ok := fs[evt.PubKey]; ok {
			return true
		}
	}
	if !isInboxKind(evt.Kind) && !isDMKind(evt.Kind) {
		return false
	}
	// Compare the p-tag hex string directly rather than decoding every tag to a
	// PubKey: a broad inbox scan can hit events p-tagging dozens of people, and this
	// runs per event. Real p-tags are lowercase hex (as who.Hex() produces), so a
	// non-matching tag costs a string compare, not a Schnorr-point decode. A
	// non-standard uppercase-hex p-tag simply won't match here; that only fails
	// closed (a malformed mention isn't served), never a leak.
	for tag := range evt.Tags.FindAll("p") {
		if len(tag) >= 2 && tag[1] == whoHex {
			return true
		}
	}
	return false
}

// isInboxKind reports whether a p-tag on this kind means "directed at you".
func isInboxKind(k nostr.Kind) bool {
	for _, ik := range inboxKinds {
		if ik == k {
			return true
		}
	}
	return false
}
