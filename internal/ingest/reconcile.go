package ingest

import (
	"context"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/nip77"
)

// negRecheck is how long a relay stays on the "doesn't speak NIP-77" skip list
// before we probe it again (in case it upgraded). Long enough that a full day of
// 3-hourly reconciles doesn't re-spam a relay that will just reject us.
const negRecheck = 24 * time.Hour

// IsNegNotice reports whether a relay NOTICE is just the expected complaint about
// torii's negentropy probe. Those are handled (we fall back to REQ backfill) and
// only clutter the log; genuine notices still surface. Exported so the log filter
// in main can drop them — nip77 opens its own connection and logs incapable-relay
// notices through the std logger, bypassing the pool's notice handler.
//
// NOTE: the last two substrings ("unknown envelope"/"unknown message type") are
// generic and could in theory swallow an unrelated genuine notice with that
// wording. It's a deliberate, contained trade-off: torii only ever sends standard
// messages plus NEG-*, so in practice such a notice is always the NEG probe. If a
// relay's phrasing ever needs distinguishing, tighten these to require a NEG token.
func IsNegNotice(notice string) bool {
	s := strings.ToLower(notice)
	return strings.Contains(s, "neg-open") ||
		strings.Contains(s, "neg-close") ||
		strings.Contains(s, "neg-msg") ||
		strings.Contains(s, "negentropy") ||
		strings.Contains(s, "unknown envelope") ||
		strings.Contains(s, "unknown message type")
}

// storeQuerier adapts our eventstore to nostr.Querier (no limit arg) so
// negentropy can read which event ids we already hold for a filter.
type storeQuerier struct{ store eventstore.Store }

// negLocalCap bounds how many local ids negentropy enumerates per filter. A
// single-query-plan filter (a thin one-author, one-kind batch) with an unbounded
// limit makes the LMDB backend prealloc a buffer of ~limit*2 events up front, so a
// 1_000_000 limit was ~368 MB per thin batch (×6 concurrent). This cap is far above
// any single author's event count within a retention window; overrunning it only
// costs a re-fetch of the excess, never correctness.
const negLocalCap = 100_000

func (q storeQuerier) QueryEvents(f nostr.Filter) iter.Seq[nostr.Event] {
	return q.store.QueryEvents(f, negLocalCap)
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
	defer e.recovered("reconcileAll")
	if !e.conf().Ingest.NegentropySync {
		return
	}
	// Single-flight: a pass can take many minutes when slow relays burn their 90s
	// timeouts, and it now runs as a goroutine off the ticker -- an overlapping run
	// (ticker + dashboard trigger) would double every relay dial for no gain.
	if !e.reconciling.CompareAndSwap(false, true) {
		return
	}
	defer e.reconciling.Store(false)
	e.mu.Lock()
	routing := e.routing
	e.mu.Unlock()
	if len(routing) == 0 {
		return
	}

	// Reconcile per retention tier, not one filter back to the max window: pulling a
	// kind as deep as the LARGEST window would gap-fill events already past that
	// kind's own window, which then just churn (stored, then pruned next GC pass) and
	// -- since they land below the persisted prune floor -- would escape pruning
	// entirely. Tiering here mirrors backfill and keeps the floor's invariant true:
	// nothing non-exempt is inserted older than its kind's window.
	now := time.Now()
	tiers := e.tierByWindow(e.conf().IngestKinds())
	src := storeQuerier{e.store}

	var wg sync.WaitGroup
	var gained, capable, skipped atomic.Int64
	sem := make(chan struct{}, 6)
	for relayURL, batch := range routing {
		// Don't re-probe relays we recently learned can't do NIP-77 — they'd just
		// reject us again. REQ backfill already keeps them covered.
		if e.prof.NegSkip(relayURL, negRecheck) {
			skipped.Add(1)
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(url string, authors []nostr.PubKey) {
			defer e.recovered("reconcile")
			defer wg.Done()
			defer func() { <-sem }()

			// One negentropy round per tier, each scoped to its kinds' own window.
			var n atomic.Int64
			anyOK := false
			for _, tier := range tiers {
				since := nostr.Timestamp(now.AddDate(0, 0, -tier.days).Unix())
				filter := nostr.Filter{Authors: authors, Kinds: tier.kinds, Since: since}
				rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
				err := nip77.NegentropySync(rctx, url, filter, src, countingTarget{e.pub, &n}, nip77.SyncEventsFromIDs)
				cancel()
				if err == nil {
					anyOK = true
				} else if !anyOK {
					// First contact failed with nothing gained: the relay likely can't
					// do NIP-77 at all (a connectable-but-incapable relay burns the full
					// 90s timeout), so don't pay that timeout again for every tier.
					break
				}
				if ctx.Err() != nil {
					break // engine shutting down; stop probing further tiers
				}
			}
			e.prof.OnNegentropy(url, anyOK, n.Load())
			if anyOK {
				capable.Add(1)
				gained.Add(n.Load())
			}
		}(relayURL, batch)
	}
	wg.Wait()
	e.log.Printf("ingest: negentropy reconcile done: %d/%d relays NIP-77 capable, %d skipped (known incapable), +%d events gap-filled",
		capable.Load(), len(routing)-int(skipped.Load()), skipped.Load(), gained.Load())
}
