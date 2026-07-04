package ingest

import (
	"context"
	"strings"
	"time"

	"fiatjaf.com/nostr"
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

func (e *Engine) blast(evt nostr.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	relays := e.blastTargets(ctx, evt.PubKey)
	if len(relays) == 0 {
		e.log.Printf("outbox: no write relays for %s — not blasting %s (kind %d)",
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
	e.log.Printf("outbox: blasted %s (kind %d) to %d/%d write relays",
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

// blastTargets resolves the author's NIP-65 write relays, minus torii itself.
func (e *Engine) blastTargets(ctx context.Context, pk nostr.PubKey) []string {
	self := e.conf().ServiceURL
	out := make([]string, 0, 8)
	for _, r := range e.sys.FetchOutboxRelays(ctx, pk, 10) {
		if self != "" && strings.Contains(r, strings.TrimPrefix(strings.TrimPrefix(self, "wss://"), "ws://")) {
			continue // don't re-publish to ourselves
		}
		out = append(out, r)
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
	e.blastMu.Lock()
	e.blasts = append(e.blasts, rec)
	if len(e.blasts) > blastHistory {
		e.blasts = e.blasts[len(e.blasts)-blastHistory:]
	}
	e.blastMu.Unlock()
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
