// Package ingest continuously pulls the follow-graph's events into local storage
// using the outbox model, deduplicates them, and broadcasts new ones to clients.
package ingest

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/sdk"

	"torii/internal/config"
)

// Engine resolves the aggregated follow graph and keeps a live outbox
// subscription running for it, writing everything into the local store.
type Engine struct {
	cfg   *config.Config
	sys   *sdk.System
	relay *khatru.Relay
	log   *log.Logger

	mu        sync.Mutex
	current   []nostr.PubKey
	genCancel context.CancelFunc

	ingested atomic.Uint64
}

// New builds an ingestion engine bound to the relay's store and broadcast surface.
func New(cfg *config.Config, relay *khatru.Relay, store eventstore.Store, logger *log.Logger) *Engine {
	sys := sdk.NewSystem()
	sys.Store = store // FetchFeedPage/loaders query the local store first

	e := &Engine{cfg: cfg, sys: sys, relay: relay, log: logger}

	// Every ingested event flows through this sink: replace-aware persistence
	// (coordinate-collapse for replaceable/addressable kinds) plus a live
	// broadcast to connected clients for anything genuinely new.
	sys.Publisher = &publisher{store: store, relay: relay, onStored: func(nostr.Event) {
		e.ingested.Add(1)
	}}

	// Optional override of the discovery ("phone book") relays.
	if len(cfg.Discovery.Relays) > 0 {
		rs := sdk.NewRelayStream(cfg.Discovery.Relays...)
		sys.RelayListRelays = rs
		sys.FollowListRelays = rs
		sys.MetadataRelays = rs
		sys.FallbackRelays = rs
	}

	return e
}

// Run resolves the graph, starts the live feed, and re-resolves periodically
// until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	e.refresh(ctx)

	ticker := time.NewTicker(time.Duration(e.cfg.Ingest.RefreshMinutes) * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			e.stopStream()
			return
		case <-ticker.C:
			e.refresh(ctx)
			e.log.Printf("ingest: %d events stored so far", e.ingested.Load())
		}
	}
}

// Ingested reports the number of new events stored since startup.
func (e *Engine) Ingested() uint64 { return e.ingested.Load() }

// Close stops the live feed and releases SDK resources.
func (e *Engine) Close() {
	e.stopStream()
	e.sys.Close()
}

// refresh re-resolves the author set and restarts the live feed if it changed.
func (e *Engine) refresh(ctx context.Context) {
	authors := e.resolveAuthors(ctx)
	if len(authors) == 0 {
		e.log.Printf("ingest: no authors resolved yet (follow lists not found)")
		return
	}

	e.mu.Lock()
	unchanged := samePubkeys(e.current, authors)
	e.mu.Unlock()
	if unchanged {
		return
	}

	e.log.Printf("ingest: (re)starting live feed for %d authors across their write relays", len(authors))
	e.startStream(ctx, authors)
}

// resolveAuthors is the union of each ingesting member and their follows.
func (e *Engine) resolveAuthors(ctx context.Context) []nostr.PubKey {
	set := make(map[nostr.PubKey]struct{})
	for _, member := range e.cfg.IngestPubkeys() {
		set[member] = struct{}{} // include the member's own posts
		fl := e.sys.FetchFollowList(ctx, member)
		for _, item := range fl.Items {
			set[item.Pubkey] = struct{}{}
		}
	}
	out := make([]nostr.PubKey, 0, len(set))
	for pk := range set {
		out = append(out, pk)
	}
	return out
}

func (e *Engine) startStream(ctx context.Context, authors []nostr.PubKey) {
	e.stopStream()

	streamCtx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.genCancel = cancel
	e.current = authors
	e.mu.Unlock()

	ch, err := e.sys.StreamLiveFeed(streamCtx, authors, e.cfg.IngestKinds())
	if err != nil {
		e.log.Printf("ingest: StreamLiveFeed error: %v", err)
		cancel()
		return
	}

	// Persistence and broadcast happen in the publisher; we drain the returned
	// channel so the SDK's per-relay goroutines don't block.
	go func() {
		for range ch {
		}
	}()
}

func (e *Engine) stopStream() {
	e.mu.Lock()
	if e.genCancel != nil {
		e.genCancel()
		e.genCancel = nil
	}
	e.mu.Unlock()
}

func samePubkeys(a, b []nostr.PubKey) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[nostr.PubKey]struct{}, len(a))
	for _, pk := range a {
		m[pk] = struct{}{}
	}
	for _, pk := range b {
		if _, ok := m[pk]; !ok {
			return false
		}
	}
	return true
}
