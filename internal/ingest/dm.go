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
func (e *Engine) startDMInbox(ctx context.Context) {
	members := memberPubkeys(e.conf())
	if len(members) == 0 {
		return
	}

	routing := map[string][]nostr.PubKey{}
	for _, m := range members {
		for _, r := range e.dmRelays(ctx, m) {
			if n := nostr.NormalizeURL(r); n != "" {
				routing[n] = append(routing[n], m)
			}
		}
	}
	if len(routing) == 0 {
		return
	}

	since := nostr.Timestamp(time.Now().Add(-dmLookback).Unix())
	for relayURL, mems := range routing {
		filter := nostr.Filter{Tags: nostr.TagMap{"p": pubkeyHexes(mems)}, Kinds: dmKinds, Since: since}
		go func(url string, f nostr.Filter) {
			events, _ := e.sys.Pool.SubscribeManyNotifyEOSE(ctx, []string{url}, f,
				nostr.SubscriptionOptions{Label: "torii-dm-inbox"})
			for ev := range events {
				// Store + broadcast the opaque wrap; no reference hydration (torii
				// can't read it, and it references nothing resolvable).
				_ = e.sys.Publisher.Publish(ctx, ev.Event)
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

// OnMemberPublish dispatches an event accepted from a member's connection: gift
// wraps route to the recipient's DM relays (connection-gated, since the wrap's
// author is a random key), everything else goes through the regular outbox.
func (e *Engine) OnMemberPublish(evt nostr.Event) {
	if isDMKind(evt.Kind) {
		go e.blastDM(evt)
		return
	}
	e.Blast(evt)
}

// blastDM routes a gift wrap to each p-tagged recipient's kind:10050 DM relays.
// torii never signs or reads it — it's a keyless transport hop.
func (e *Engine) blastDM(evt nostr.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	relays := e.dmBlastTargets(ctx, evt)
	if len(relays) == 0 {
		e.log.Printf("dm: no DM relays for gift wrap %s — not routed", evt.ID.Hex()[:8])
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
// gift wrap). Empty means they haven't opted into NIP-17 DMs.
func (e *Engine) dmRelays(ctx context.Context, pk nostr.PubKey) []string {
	if r := e.declaredDMRelays(ctx, pk); len(r) > 0 {
		return r
	}
	fctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for ev := range e.sys.Pool.FetchMany(fctx, relayListIndexers, nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10050}, Limit: 1,
	}, nostr.SubscriptionOptions{Label: "torii-dm-relays"}) {
		_, _ = e.store.ReplaceEvent(ev.Event) // cache for next time
	}
	return e.declaredDMRelays(ctx, pk)
}
