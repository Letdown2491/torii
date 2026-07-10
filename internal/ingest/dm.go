package ingest

import (
	"context"
	"time"

	"fiatjaf.com/nostr"
)

// torii handles NIP-17 DMs as a *blind* relay: it never decrypts or creates gift
// wraps (all crypto is client-side). It only transports opaque kind:1059 gift
// wraps — collecting a member's from their DM relays, and routing a member's
// outgoing ones to recipients' DM relays. DM routing uses kind:10050 (the DM
// relay list), not kind:10002.

// dmKinds is the gift-wrap kind torii collects/routes. Kinds 13 (seal) and 14
// (rumor) live *inside* the wrap and never touch a relay.
//
// By design, 1059 is in NO retention tier (see config.RetentionWindows), so a
// member's DMs are kept indefinitely like their own archive rather than age-pruned
// — only the global size cap bounds them. Non-member wraps are never stored at all
// (see RouteOnly), so this doesn't accumulate other people's mail.
var dmKinds = []nostr.Kind{1059}

func isDMKind(k nostr.Kind) bool { return k == 1059 }

// dmLookback is the live-subscription window for gift wraps. It must exceed
// NIP-59's up-to-2-day created_at fuzz, or the relay would filter out a freshly
// sent wrap whose timestamp was randomized into the past. Deep history comes from
// import, not here.
const dmLookback = 72 * time.Hour

// startDMInbox subscribes to each member's declared kind:10050 DM relays for gift
// wraps addressed to them, pulling their (opaque) DMs into the local store. The
// private-mirror of the DM outbox: torii harvests from the member's own DM relays,
// so it never has to appear in anyone's public kind:10050.
func (e *Engine) startDMInbox(ctx context.Context, dialGate chan struct{}) {
	members := memberPubkeys(e.conf())
	if len(members) == 0 {
		return
	}

	routing := e.routeMembersByRelay(ctx, members, e.dmRelays)
	if len(routing) == 0 {
		return
	}
	for url := range routing {
		e.keep(url) // these back live DM subscriptions; prunePool must not close them
	}

	since := nostr.Timestamp(time.Now().Add(-dmLookback).Unix())
	for relayURL, mems := range routing {
		filter := nostr.Filter{Tags: nostr.TagMap{"p": pubkeyHexes(mems)}, Kinds: dmKinds, Since: since}
		go func(url string, f nostr.Filter) {
			release := e.acquireDial(dialGate)
			defer release()
			events, eosed := e.sys.Pool.SubscribeManyNotifyEOSE(ctx, []string{url}, f,
				nostr.SubscriptionOptions{Label: "torii-dm-inbox"})
			e.armDialRelease(ctx, url, eosed, time.Time{}, release)
			for ev := range events {
				ev := ev
				e.safeCall("dm-event", func() {
					// Store + broadcast the opaque wrap; no reference hydration (torii
					// can't read it, and it references nothing resolvable).
					_ = e.sys.Publisher.Publish(ctx, ev.Event)
				})
			}
		}(relayURL, filter)
	}
	e.log.Printf("dm: inbox across %d relays for %d member(s)", len(routing), len(members))
}

// RouteOnly reports whether an accepted client event should be routed to its
// destination but NOT stored locally: a NIP-17 gift wrap addressed to a
// non-member (someone else's mail). torii already forwards it via blastDM, so
// keeping it would be dead weight no member can ever read. A wrap addressed to a
// member (a received DM or a sent self-copy) is kept.
func (e *Engine) RouteOnly(evt nostr.Event) bool {
	if !isDMKind(evt.Kind) {
		return false
	}
	cfg := e.conf()
	for tag := range evt.Tags.FindAll("p") {
		if len(tag) >= 2 {
			if pk, err := nostr.PubKeyFromHex(tag[1]); err == nil && cfg.IsMember(pk) {
				return false // addressed to a member — keep it
			}
		}
	}
	return true
}

// OnMemberPublish dispatches an event accepted from member `who`'s connection:
// gift wraps route to the recipient's DM relays (connection-gated, since the
// wrap's author is a random key), everything else goes through the regular outbox.
func (e *Engine) OnMemberPublish(who nostr.PubKey, evt nostr.Event) {
	if isDMKind(evt.Kind) {
		go e.blastDM(who, evt)
		return
	}
	if isContentList(evt.Kind) {
		e.enqueueRefs(evt) // hydrate the notes this bookmark/pin list points at
	}
	// Client writes land via khatru's store path, not the ingest publisher, so the
	// onStored hook never sees them: record the member's own note here so replies
	// to it pass the WoT carve-out immediately (their newest notes are exactly the
	// ones most likely to draw replies).
	e.noteOwn(&evt)
	e.Blast(evt)
}

// DM anti-abuse bounds for the connection-gated send path: a compromised member
// key or a looping client shouldn't be able to turn torii into a spam amplifier.
const (
	maxDMRelays  = 8    // relays fanned to per recipient (a crafted kind:10050 can't be huge)
	dmNegTTL     = 1800 // seconds to remember "recipient has no kind:10050" (skip re-fetch)
	maxDMSeen    = 4096 // recently-routed ids kept for replay suppression
	dmRateWindow = 60   // seconds
	dmRateMax    = 120  // gift wraps a member may send per window
)

// dmAllow gates a DM send: it drops replays of an already-routed wrap (route-only
// wraps aren't stored, so khatru's dedup can't) and enforces a per-member rate
// limit. Returns false to silently drop.
func (e *Engine) dmAllow(who nostr.PubKey, id string) bool {
	now := time.Now().Unix()
	e.dmMu.Lock()
	defer e.dmMu.Unlock()
	if e.dmSeen == nil {
		e.dmSeen = map[string]bool{}
	}
	if e.dmSeen[id] {
		return false // already routed this wrap — replay
	}
	if e.dmRate == nil {
		e.dmRate = map[string][]int64{}
	}
	mh, cut := who.Hex(), now-dmRateWindow
	kept := e.dmRate[mh][:0]
	for _, t := range e.dmRate[mh] {
		if t >= cut {
			kept = append(kept, t)
		}
	}
	if len(kept) >= dmRateMax {
		e.dmRate[mh] = kept
		return false // rate-limited
	}
	e.dmRate[mh] = append(kept, now)
	if len(e.dmSeen) >= maxDMSeen {
		e.dmSeen = map[string]bool{} // crude bound; a cleared id may re-route once
	}
	e.dmSeen[id] = true
	return true
}

// blastDM routes a gift wrap to each p-tagged recipient's kind:10050 DM relays.
// torii never signs or reads it — it's a keyless transport hop. Deliberately does
// NOT recordBlast: a persisted per-relay record of where each wrap went would be a
// recipient-metadata trail (recipient DM relays correlate to recipients), which
// would break the blind/private DM posture.
func (e *Engine) blastDM(who nostr.PubKey, evt nostr.Event) {
	defer e.recovered("blastDM")
	if !e.dmAllow(who, evt.ID.Hex()) {
		return // replay or over the per-member rate limit
	}
	ctx, cancel := context.WithTimeout(e.bgCtx, 45*time.Second)
	defer cancel()

	relays := e.dmBlastTargets(ctx, evt)
	if len(relays) == 0 {
		e.log.Printf("dm: no DM relays for gift wrap %s, not routed", evt.ID.Hex()[:8])
		return
	}
	ok, failed := e.publishAll(ctx, relays, evt)
	e.log.Printf("dm: routed gift wrap %s to %d/%d DM relays", evt.ID.Hex()[:8], len(ok), len(ok)+len(failed))
}

// dmBlastTargets returns the kind:10050 DM relays of each p-tagged recipient — the
// DM mirror of blastTargets. Capped and self-filtered like the outbox path.
func (e *Engine) dmBlastTargets(ctx context.Context, evt nostr.Event) []string {
	set := urlSet{skipHost: e.selfHost()}
	n := 0
	for tag := range evt.Tags.FindAll("p") {
		if len(tag) < 2 {
			continue
		}
		pk, err := nostr.PubKeyFromHex(tag[1])
		if err != nil {
			continue
		}
		set.add(e.dmRelays(ctx, pk)...)
		if n++; n >= maxBlastRecipients {
			break
		}
	}
	return set.out
}

// dmRelays resolves a pubkey's kind:10050 DM relays — from the local store, or
// fetched from the indexers (and cached) if we don't have their list yet. Used
// for both members (whose inbox we collect) and recipients (where we route a
// gift wrap). Empty means they haven't opted into NIP-17 DMs. Capped at
// maxDMRelays, and a negative cache avoids re-fetching for the common case of a
// recipient with no list.
func (e *Engine) dmRelays(ctx context.Context, pk nostr.PubKey) []string {
	if r := e.DeclaredDMRelays(ctx, pk); len(r) > 0 {
		return capRelays(r)
	}
	e.dmMu.Lock()
	if t, ok := e.dmNeg[pk]; ok && time.Now().Unix()-t < dmNegTTL {
		e.dmMu.Unlock()
		return nil // recently checked, no kind:10050 — skip the indexer round-trip
	}
	e.dmMu.Unlock()

	fctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for ev := range e.sys.Pool.FetchMany(fctx, relayListIndexers, nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10050}, Limit: 1,
	}, nostr.SubscriptionOptions{Label: "torii-dm-relays"}) {
		_, _ = e.store.ReplaceEvent(ev.Event) // cache for next time
	}
	r := e.DeclaredDMRelays(ctx, pk)
	if len(r) == 0 {
		e.dmMu.Lock()
		if e.dmNeg == nil || len(e.dmNeg) > 10000 {
			e.dmNeg = map[nostr.PubKey]int64{}
		}
		e.dmNeg[pk] = time.Now().Unix()
		e.dmMu.Unlock()
	}
	return capRelays(r)
}

func capRelays(s []string) []string {
	if len(s) > maxDMRelays {
		return s[:maxDMRelays]
	}
	return s
}
