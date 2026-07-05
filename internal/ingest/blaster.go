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

const blastHistory = 50 // recent blasts kept for the dashboard

// BlastRecord is one outbox publish, surfaced on the dashboard's Outbox tab.
type BlastRecord struct {
	ID     string `json:"id"`     // event id (hex)
	Kind   int    `json:"kind"`   // event kind
	Pubkey string `json:"pubkey"` // author (hex)
	At     int64  `json:"at"`     // unix seconds
	OK     int    `json:"ok"`     // relays that accepted
	Failed int    `json:"failed"` // relays that rejected/errored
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
	go e.blast(evt)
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	relays := e.blastTargets(ctx, evt)
	if len(relays) == 0 {
		e.log.Printf("outbox: no relays for %s — not blasting %s (kind %d)",
			evt.PubKey.Hex()[:8], evt.ID.Hex()[:8], evt.Kind)
		return
	}

	ok, failed := e.publishAll(ctx, relays, evt)
	if len(failed) > 0 { // one retry pass for the flaky ones
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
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

// blastTargets returns where a member's event should be published, per the outbox
// model's rule: the author's own write relays (their outbox) always, plus — for
// events that tag people (replies, mentions, reactions, reposts) — each tagged
// recipient's inbox (read) relays, so the note actually reaches their inbox and
// not just wherever the author happens to publish.
func (e *Engine) blastTargets(ctx context.Context, evt nostr.Event) []string {
	self := e.conf().ServiceURL
	selfHost := strings.TrimPrefix(strings.TrimPrefix(self, "wss://"), "ws://")
	seen := map[string]bool{}
	var out []string
	add := func(urls []string) {
		for _, r := range urls {
			n := nostr.NormalizeURL(r)
			if n == "" || seen[n] {
				continue
			}
			if selfHost != "" && strings.Contains(n, selfHost) {
				continue // don't re-publish to ourselves
			}
			seen[n] = true
			out = append(out, n)
		}
	}

	// 1. the author's declared outbox (their write relays).
	add(e.declaredWriteRelays(ctx, evt.PubKey))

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
			add(e.sys.FetchInboxRelays(ctx, pk, 4))
			if n++; n >= maxBlastRecipients {
				break
			}
		}
	}
	return out
}

// declaredWriteRelays returns the author's literal NIP-65 write relays (from their
// kind:10002), not the SDK's hint-augmented set — an outbox relay should publish
// exactly where the author chose. Falls back to outbox resolution if we have no
// kind:10002 for them yet.
func (e *Engine) declaredWriteRelays(ctx context.Context, pk nostr.PubKey) []string {
	var write []string
	for evt := range e.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10002}, Limit: 1,
	}, 1) {
		_, write = nip65.ParseRelayList(evt)
	}
	if len(write) == 0 {
		write = e.sys.FetchOutboxRelays(ctx, pk, 10)
	}
	return write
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
	e.blastMu.Lock()
	e.blasts = append(e.blasts, rec)
	if len(e.blasts) > blastHistory {
		e.blasts = e.blasts[len(e.blasts)-blastHistory:]
	}
	snapshot := append([]BlastRecord(nil), e.blasts...)
	e.blastMu.Unlock()
	e.saveBlasts(snapshot) // persist so the Outbox tab survives a restart
}

// loadBlasts reads the persisted blast ring (missing/corrupt = empty).
func loadBlasts(path string) []BlastRecord {
	var recs []BlastRecord
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &recs)
	}
	if len(recs) > blastHistory {
		recs = recs[len(recs)-blastHistory:]
	}
	return recs
}

// saveBlasts writes the blast ring atomically (best-effort).
func (e *Engine) saveBlasts(recs []BlastRecord) {
	if e.blastPath == "" {
		return
	}
	b, err := json.Marshal(recs)
	if err != nil {
		return
	}
	tmp := e.blastPath + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, e.blastPath)
	}
}

// relayListIndexers are well-known relays that index kind:10002 relay lists;
// publishing there makes an author's outbox/inbox discoverable network-wide.
var relayListIndexers = []string{
	"wss://purplepag.es",
	"wss://relay.nostr.band",
	"wss://relay.damus.io",
}

// PublishRelayList stores a member's signed kind:10002 as the local source of
// truth and publishes it to their declared write relays plus the well-known
// indexers, so the network learns their relay list. torii never signs — the
// event arrives already signed by the member's browser (NIP-07).
func (e *Engine) PublishRelayList(ctx context.Context, evt nostr.Event) (ok, failed []string) {
	_, _ = e.store.ReplaceEvent(evt)
	_, write := nip65.ParseRelayList(evt)
	seen := map[string]bool{}
	var targets []string
	for _, r := range append(append([]string{}, write...), relayListIndexers...) {
		n := nostr.NormalizeURL(r)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		targets = append(targets, n)
	}
	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return e.publishAll(pctx, targets, evt)
}

// BlastRecords returns the recent outbox publishes, most recent first.
func (e *Engine) BlastRecords() []BlastRecord {
	e.blastMu.Lock()
	defer e.blastMu.Unlock()
	out := make([]BlastRecord, len(e.blasts))
	for i, r := range e.blasts {
		out[len(e.blasts)-1-i] = r
	}
	return out
}
