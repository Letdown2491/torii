package ingest

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip65"
)

// The outbox blaster makes torii a keyless write proxy: when a member publishes
// a signed event to torii, torii re-publishes that same signed event to the
// member's own NIP-65 write relays (with a retry for flaky ones). torii never
// signs anything — the event is already signed by the member's client — so a
// user can point their client at torii alone and still have their posts
// propagate to the network. Events torii *ingests* never pass through here
// (that path writes to the store directly, bypassing khatru's OnEventSaved).

const (
	blastHistory        = 50 // recent blasts kept for the dashboard
	blastRateWindow     = 60 // seconds
	blastRateMax        = 60 // events a member may fan out to relays per window
	maxConcurrentBlasts = 16 // concurrent outbox blast goroutines
)

// BlastRecord is one outbox publish, surfaced on the dashboard's Outbox tab.
type BlastRecord struct {
	ID     string       `json:"id"`     // event id (hex)
	Kind   int          `json:"kind"`   // event kind
	Pubkey string       `json:"pubkey"` // author (hex)
	At     int64        `json:"at"`     // unix seconds
	OK     int          `json:"ok"`     // relays that accepted
	Failed int          `json:"failed"` // relays that rejected/errored
	Relays []BlastRelay `json:"relays"`
}

// BlastRelay is the per-relay outcome of a blast.
type BlastRelay struct {
	URL string `json:"url"`
	OK  bool   `json:"ok"`
}

// Blast re-publishes a member's own signed event to their write relays. Safe to
// call from khatru's OnEventSaved hook; it filters and runs asynchronously.
func (e *Engine) Blast(evt nostr.Event) {
	if !e.blastable(evt) {
		return
	}
	if !e.blastAllow(evt.PubKey) {
		e.log.Printf("outbox: rate-limited blasts for %s (over %d/%ds)", evt.PubKey.Hex()[:8], blastRateMax, blastRateWindow)
		return
	}
	go e.blast(evt)
}

// blastAllow is a per-member rate limit on outbox fan-out, so a looping or
// compromised client can't spawn unbounded blast goroutines + relay dials.
func (e *Engine) blastAllow(who nostr.PubKey) bool {
	now := time.Now().Unix()
	e.blastMu.Lock()
	defer e.blastMu.Unlock()
	if e.blastRate == nil {
		e.blastRate = map[string][]int64{}
	}
	mh, cut := who.Hex(), now-blastRateWindow
	kept := e.blastRate[mh][:0]
	for _, t := range e.blastRate[mh] {
		if t >= cut {
			kept = append(kept, t)
		}
	}
	if len(kept) >= blastRateMax {
		e.blastRate[mh] = kept
		return false
	}
	e.blastRate[mh] = append(kept, now)
	return true
}

// blastable reports whether an event should be fanned out: it must be authored
// by a member, and not an ephemeral or direct-message kind (DMs route to the
// recipient's inbox, not the sender's outbox — handled by the DM zone later).
func (e *Engine) blastable(evt nostr.Event) bool {
	if !e.conf().IsMember(evt.PubKey) {
		return false
	}
	if evt.Kind.IsEphemeral() {
		return false
	}
	switch evt.Kind {
	case 4, 1059, 1060: // legacy + gift-wrapped DMs
		return false
	}
	return true
}

const maxBlastRecipients = 8 // cap tagged inboxes notified per event, to bound fan-out
const maxWriteRelays = 10    // cap an author's own outbox targets, so a bloated kind:10002 can't amplify every post

// notifyKind reports whether an event's p-tags mean "notify this person" — i.e.
// it should also reach each tagged user's inbox (read) relays, per the outbox
// model's publish rule. Kinds like 3 (follow list) and 0/10002 also carry p-tags
// but must NOT be routed to those people's inboxes.
func notifyKind(k nostr.Kind) bool {
	switch k {
	case 1, 1111, 6, 16, 7, 9802: // notes/replies, comments, reposts, reactions, highlights
		return true
	}
	return false
}

func (e *Engine) blast(evt nostr.Event) {
	defer e.recovered("blast")
	e.blastSem <- struct{}{} // bound concurrent fan-out (rate limit above bounds the spawn rate)
	defer func() { <-e.blastSem }()
	ctx, cancel := context.WithTimeout(e.bgCtx, 60*time.Second)
	defer cancel()

	relays := e.blastTargets(ctx, evt)
	if len(relays) == 0 {
		e.log.Printf("outbox: no relays for %s, not blasting %s (kind %d)",
			evt.PubKey.Hex()[:8], evt.ID.Hex()[:8], evt.Kind)
		return
	}

	ok, failed := e.publishAll(ctx, relays, evt)
	if len(failed) > 0 { // one retry pass for the flaky ones
		rctx, rcancel := context.WithTimeout(e.bgCtx, 30*time.Second)
		ok2, failed2 := e.publishAll(rctx, failed, evt)
		rcancel()
		ok, failed = append(ok, ok2...), failed2
	}

	e.recordBlast(evt, ok, failed)
	e.log.Printf("outbox: blasted %s (kind %d) to %d/%d relays",
		evt.ID.Hex()[:8], evt.Kind, len(ok), len(ok)+len(failed))
}

// publishAll publishes evt to every url and partitions the results.
func (e *Engine) publishAll(ctx context.Context, urls []string, evt nostr.Event) (ok, failed []string) {
	for res := range e.sys.Pool.PublishMany(ctx, urls, evt) {
		if res.Error == nil {
			ok = append(ok, res.RelayURL)
		} else {
			failed = append(failed, res.RelayURL)
		}
	}
	return ok, failed
}

// urlSet accumulates normalized, deduplicated relay URLs, optionally skipping our
// own host so torii never targets or advertises itself.
type urlSet struct {
	seen     map[string]bool
	out      []string
	skipHost string
}

func (u *urlSet) add(urls ...string) {
	for _, r := range urls {
		n := nostr.NormalizeURL(r)
		if n == "" || u.seen[n] {
			continue
		}
		if u.skipHost != "" && strings.Contains(n, u.skipHost) {
			continue // never point at / advertise ourselves
		}
		if isLocalOrPrivateURL(n) {
			continue // SSRF guard: a member's relay list must not aim us at internal hosts
		}
		if u.seen == nil {
			u.seen = map[string]bool{}
		}
		u.seen[n] = true
		u.out = append(u.out, n)
	}
}

// routeMembersByRelay inverts members→relays into relay→members for the inbox/DM
// subscribe streams: normalized, self-filtered, and loopback/private hosts dropped
// (the same SSRF guard urlSet.add applies to the publish side).
func (e *Engine) routeMembersByRelay(ctx context.Context, members []nostr.PubKey,
	relaysOf func(context.Context, nostr.PubKey) []string) map[string][]nostr.PubKey {
	selfHost := e.selfHost()
	routing := map[string][]nostr.PubKey{}
	for _, m := range members {
		for _, r := range relaysOf(ctx, m) {
			n := nostr.NormalizeURL(r)
			if n == "" || isLocalOrPrivateURL(n) {
				continue
			}
			if selfHost != "" && strings.Contains(n, selfHost) {
				continue
			}
			routing[n] = append(routing[n], m)
		}
	}
	return routing
}

// selfHost is torii's own hostname (scheme-stripped), used to filter it out of
// any relay set so it stays private and unadvertised.
func (e *Engine) selfHost() string {
	self := e.conf().ServiceURL
	return strings.TrimPrefix(strings.TrimPrefix(self, "wss://"), "ws://")
}

// blastTargets returns where a member's event should be published, per the outbox
// model's rule: the author's own write relays (their outbox) always, plus — for
// events that tag people (replies, mentions, reactions, reposts) — each tagged
// recipient's inbox (read) relays, so the note actually reaches their inbox and
// not just wherever the author happens to publish.
func (e *Engine) blastTargets(ctx context.Context, evt nostr.Event) []string {
	set := urlSet{skipHost: e.selfHost()}

	// 1. the author's declared outbox (their write relays).
	set.add(e.writeRelays(ctx, evt.PubKey)...)

	// 2. for a note that tags people, each tagged recipient's inbox (read) relays.
	if notifyKind(evt.Kind) {
		p := map[nostr.PubKey]bool{evt.PubKey: true}
		n := 0
		for t := range evt.Tags.FindAll("p") {
			if len(t) < 2 {
				continue
			}
			pk, err := nostr.PubKeyFromHex(t[1])
			if err != nil || p[pk] {
				continue
			}
			p[pk] = true
			set.add(e.sys.FetchInboxRelays(ctx, pk, 4)...)
			if n++; n >= maxBlastRecipients {
				break
			}
		}
	}
	return set.out
}

// writeRelays returns the author's literal NIP-65 write relays (from their
// kind:10002), not the SDK's hint-augmented set — an outbox relay should publish
// exactly where the author chose. Falls back to outbox resolution if we have no
// kind:10002 for them yet.
func (e *Engine) writeRelays(ctx context.Context, pk nostr.PubKey) []string {
	var write []string
	for evt := range e.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10002}, Limit: 1,
	}, 1) {
		_, write = nip65.ParseRelayList(evt)
	}
	if len(write) == 0 {
		return e.sys.FetchOutboxRelays(ctx, pk, maxWriteRelays) // fallback is already capped
	}
	if len(write) > maxWriteRelays {
		write = write[:maxWriteRelays] // a crafted kind:10002 listing 200 relays would fan every post out 200-wide
	}
	return write
}

// readRelays returns a member's literal NIP-65 read relays (from their
// kind:10002) — the mirror of writeRelays, used to collect their own
// inbox from exactly where they said they receive. Falls back to the SDK's
// hint-augmented inbox set only if we have no kind:10002 for them yet.
func (e *Engine) readRelays(ctx context.Context, pk nostr.PubKey) []string {
	var read []string
	for evt := range e.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10002}, Limit: 1,
	}, 1) {
		read, _ = nip65.ParseRelayList(evt)
	}
	if len(read) == 0 {
		read = e.sys.FetchInboxRelays(ctx, pk, 10)
	}
	return read
}

// DeclaredDMRelays returns a pubkey's NIP-17 DM relays from their kind:10050
// (whose tags are `["relay", "wss://…"]`, distinct from kind:10002's `r` tags).
// No SDK fallback — a DM must go exactly where the recipient said they receive it.
func (e *Engine) DeclaredDMRelays(ctx context.Context, pk nostr.PubKey) []string {
	var out []string
	for evt := range e.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10050}, Limit: 1,
	}, 1) {
		for _, tag := range evt.Tags {
			if len(tag) >= 2 && tag[0] == "relay" {
				out = append(out, tag[1])
			}
		}
		break
	}
	return out
}

func (e *Engine) recordBlast(evt nostr.Event, ok, failed []string) {
	rec := BlastRecord{
		ID: evt.ID.Hex(), Kind: int(evt.Kind), Pubkey: evt.PubKey.Hex(),
		At: time.Now().Unix(), OK: len(ok), Failed: len(failed),
	}
	for _, u := range ok {
		rec.Relays = append(rec.Relays, BlastRelay{URL: u, OK: true})
	}
	for _, u := range failed {
		rec.Relays = append(rec.Relays, BlastRelay{URL: u, OK: false})
	}
	key := rec.Pubkey
	e.blastMu.Lock()
	if e.blasts == nil {
		e.blasts = map[string][]BlastRecord{}
	}
	ring := append(e.blasts[key], rec)
	if len(ring) > blastHistory {
		ring = ring[len(ring)-blastHistory:]
	}
	e.blasts[key] = ring
	e.blastDirty = true // debounced writer persists it; a burst of posts is one rewrite, not one fsync-pair each
	e.blastMu.Unlock()
}

// flushBlasts persists the per-member blast rings if they changed since the last
// flush. Called on the debounced-writer ticker (and at shutdown), mirroring
// flushThreadCtx, so steady posting doesn't marshal+fsync the whole map per blast.
func (e *Engine) flushBlasts() {
	e.blastMu.Lock()
	if !e.blastDirty {
		e.blastMu.Unlock()
		return
	}
	e.blastDirty = false
	b, err := json.Marshal(e.blasts)
	e.blastMu.Unlock()
	if err == nil {
		writeFileAtomic(e.blastPath, b)
	}
}

// loadBlasts reads the persisted per-member blast rings (missing/corrupt = empty).
func loadBlasts(path string) map[string][]BlastRecord {
	m := map[string][]BlastRecord{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	for k, recs := range m {
		if len(recs) > blastHistory {
			m[k] = recs[len(recs)-blastHistory:]
		}
	}
	return m
}

// relayListIndexers are well-known relays where publishing a member's kind:10002
// makes their outbox/inbox discoverable network-wide. purplepag.es is the dedicated
// profile/relay-list indexer; the others are large general relays that reliably
// carry and serve the list.
var relayListIndexers = []string{
	"wss://purplepag.es",
	"wss://nos.lol",
	"wss://relay.primal.net",
}

// announceReplaceable stores a member's signed replaceable relay-list event and
// publishes it to `write` relays + the well-known indexers so the network learns
// it, then triggers a resolve so the new relays take effect immediately. skipHost
// keeps torii out of the published set even if the event names it. torii never
// signs — the event arrives already signed by the member's browser (NIP-07).
func (e *Engine) announceReplaceable(ctx context.Context, evt nostr.Event, write []string) (ok, failed []string) {
	_, _ = e.store.ReplaceEvent(evt)
	set := urlSet{skipHost: e.selfHost()}
	set.add(write...)
	set.add(relayListIndexers...)
	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ok, failed = e.publishAll(pctx, set.out, evt)
	e.TriggerResolve() // apply now — restart the streams with the new relays
	return ok, failed
}

// PublishRelayList publishes a member's signed kind:10002 to its own write relays.
func (e *Engine) PublishRelayList(ctx context.Context, evt nostr.Event) (ok, failed []string) {
	_, write := nip65.ParseRelayList(evt)
	return e.announceReplaceable(ctx, evt, write)
}

// PublishFollows stores and publishes a member's signed kind:3 follow list to
// their own write relays, then re-resolves so a newly followed account starts
// feeding ingestion. torii never signs it; the dashboard's NIP-07 flow does. This
// backs the "follow" action on WoT suggestions.
func (e *Engine) PublishFollows(ctx context.Context, evt nostr.Event) (ok, failed []string) {
	_, _ = e.store.ReplaceEvent(evt)
	set := urlSet{skipHost: e.selfHost()}
	set.add(e.writeRelays(ctx, evt.PubKey)...)
	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ok, failed = e.publishAll(pctx, set.out, evt)
	e.TriggerResolve()
	return ok, failed
}

// PublishDMRelayList publishes a member's signed kind:10050 to their write relays
// (a kind:10050 carries no relays of its own to publish to).
func (e *Engine) PublishDMRelayList(ctx context.Context, evt nostr.Event) (ok, failed []string) {
	return e.announceReplaceable(ctx, evt, e.writeRelays(ctx, evt.PubKey))
}

// BlastRecordsFor returns a member's recent outbox blasts, most recent first.
func (e *Engine) BlastRecordsFor(pk nostr.PubKey) []BlastRecord {
	e.blastMu.Lock()
	defer e.blastMu.Unlock()
	recs := e.blasts[pk.Hex()]
	out := make([]BlastRecord, len(recs))
	for i, r := range recs {
		out[len(recs)-1-i] = r
	}
	return out
}
