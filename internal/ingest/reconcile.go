package ingest

import (
	"context"
	"iter"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/nip77"
)

// storeQuerier adapts our eventstore to nostr.Querier (no limit arg) so
// negentropy can read which event ids we already hold for a filter.
type storeQuerier struct{ store eventstore.Store }

func (q storeQuerier) QueryEvents(f nostr.Filter) iter.Seq[nostr.Event] {
	return q.store.QueryEvents(f, 1_000_000)
}

// countingTarget stores events pulled by a reconcile (no broadcast — these are
// gap-fills, not live) and counts how many were genuinely new.
type countingTarget struct {
	pub *publisher
	n   *atomic.Int64
}

func (t countingTarget) Publish(_ context.Context, evt nostr.Event) error {
	stored, err := t.pub.Store(evt)
	if err == nil && stored {
		t.n.Add(1)
	}
	return err
}

// reconcileAll runs a NIP-77 negentropy sync against each relay in the routing
// table, pulling only the events we're missing. Relays that don't speak NIP-77
// error cleanly and are recorded as unsupported (REQ backfill already covers them).
func (e *Engine) reconcileAll(ctx context.Context) {
	if !e.conf().Ingest.NegentropySync {
		return
	}
	e.mu.Lock()
	routing := e.routing
	e.mu.Unlock()
	if len(routing) == 0 {
		return
	}

	since := nostr.Timestamp(time.Now().AddDate(0, 0, -e.conf().MaxRetentionDays()).Unix())
	kinds := e.conf().IngestKinds()
	src := storeQuerier{e.store}

	var wg sync.WaitGroup
	var gained, capable atomic.Int64
	sem := make(chan struct{}, 6)
	for relayURL, batch := range routing {
		wg.Add(1)
		sem <- struct{}{}
		go func(url string, authors []nostr.PubKey) {
			defer wg.Done()
			defer func() { <-sem }()

			var n atomic.Int64
			filter := nostr.Filter{Authors: authors, Kinds: kinds, Since: since}
			rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()

			err := nip77.NegentropySync(rctx, url, filter, src, countingTarget{e.pub, &n}, nip77.SyncEventsFromIDs)
			e.prof.OnNegentropy(url, err == nil, n.Load())
			if err == nil {
				capable.Add(1)
				gained.Add(n.Load())
			}
		}(relayURL, batch)
	}
	wg.Wait()
	e.log.Printf("ingest: negentropy reconcile done — %d/%d relays NIP-77 capable, +%d events gap-filled",
		capable.Load(), len(routing), gained.Load())
}
