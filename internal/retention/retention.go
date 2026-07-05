// Package retention enforces bounded storage: kind-tiered age pruning of regular
// events plus a best-effort global size backstop.
package retention

import (
	"context"
	"log"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"

	storepkg "torii/internal/store"
)

// GC periodically deletes events that have aged past their kind's window.
// Only regular kinds are pruned; replaceable/addressable kinds are bounded to one
// current version per coordinate and are always kept.
type GC struct {
	store   eventstore.Store
	dataDir string
	log     *log.Logger

	mu          sync.RWMutex          // guards the policy, which SetPolicy swaps on reload
	windows     map[nostr.Kind]int    // regular kind -> retention days
	maxDays     int
	globalBytes int64
	exempt      map[nostr.PubKey]bool // member pubkeys — their own events are never auto-pruned
}

// SetPolicy replaces the retention policy live (on settings reload).
func (g *GC) SetPolicy(windows map[nostr.Kind]int, maxDays int, globalBytes int64) {
	g.mu.Lock()
	g.windows, g.maxDays, g.globalBytes = windows, maxDays, globalBytes
	g.mu.Unlock()
}

func (g *GC) policy() (map[nostr.Kind]int, int, int64) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.windows, g.maxDays, g.globalBytes
}

// SetMembers updates the set of member pubkeys whose own events are exempt from
// all automatic pruning — kept until an explicit NIP-09 deletion. Swapped whole
// on reload, so readers can hold the returned reference safely.
func (g *GC) SetMembers(members map[nostr.PubKey]bool) {
	g.mu.Lock()
	g.exempt = members
	g.mu.Unlock()
}

func (g *GC) exemptSet() map[nostr.PubKey]bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.exempt
}

// New builds a GC. windows maps regular kinds to their retention in days; members
// are the pubkeys whose own events are never age-pruned.
func New(store eventstore.Store, dataDir string, windows map[nostr.Kind]int, maxDays int, globalBytes int64, members map[nostr.PubKey]bool, logger *log.Logger) *GC {
	return &GC{
		store:       store,
		dataDir:     dataDir,
		windows:     windows,
		maxDays:     maxDays,
		globalBytes: globalBytes,
		exempt:      members,
		log:         logger,
	}
}

// Run prunes once immediately, then on every interval until ctx is cancelled.
func (g *GC) Run(ctx context.Context, interval time.Duration) {
	g.Once(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.Once(ctx)
		}
	}
}

// Once runs a single prune pass.
func (g *GC) Once(ctx context.Context) {
	now := time.Now()
	windows, _, _ := g.policy()
	exempt := g.exemptSet()
	deleted := 0
	for kind, days := range windows {
		cutoff := nostr.Timestamp(now.AddDate(0, 0, -days).Unix())
		deleted += g.pruneOlderThan(ctx, kind, cutoff, exempt)
		if ctx.Err() != nil {
			return
		}
	}
	if deleted > 0 {
		g.log.Printf("gc: pruned %d aged-out events", deleted)
	}
	g.enforceGlobalCap(ctx, now, exempt)
}

// pruneOlderThan deletes events of kind with created_at <= cutoff, except those
// authored by a member (their own events are kept until they delete them). It
// pages backward by a created_at cursor rather than relying on deletion to
// advance the window: exempt events are left in place and would otherwise be
// re-returned by every query, looping forever.
func (g *GC) pruneOlderThan(ctx context.Context, kind nostr.Kind, cutoff nostr.Timestamp, exempt map[nostr.PubKey]bool) int {
	const batch = 1000
	total := 0
	until := cutoff
	for {
		if ctx.Err() != nil {
			return total
		}
		ids := make([]nostr.ID, 0, batch)
		oldest := until
		got := 0
		for evt := range g.store.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{kind}, Until: until}, batch) {
			got++
			if evt.CreatedAt < oldest {
				oldest = evt.CreatedAt
			}
			if exempt[evt.PubKey] {
				continue // never auto-delete a member's own events
			}
			ids = append(ids, evt.ID)
		}
		for _, id := range ids {
			if err := g.store.DeleteEvent(id); err == nil {
				total++
			}
		}
		if got < batch || oldest >= until {
			return total // exhausted the range (or can't advance past a same-timestamp page)
		}
		until = oldest - 1
	}
}

// enforceGlobalCap is a best-effort backstop. LMDB does not return freed space to
// the OS, so this bounds the high-water mark rather than shrinking the file: when
// actual disk usage exceeds the cap we prune the oldest regular events (halving the
// window) so logical growth stops and freed pages get reused.
func (g *GC) enforceGlobalCap(ctx context.Context, now time.Time, exempt map[nostr.PubKey]bool) {
	windows, maxDays, globalBytes := g.policy()
	if globalBytes <= 0 {
		return
	}
	used := g.diskUsage()
	if used <= globalBytes {
		return
	}
	g.log.Printf("gc: WARNING disk usage %d MiB exceeds cap %d MiB — emergency pruning oldest regular events "+
		"(members' own events are exempt; consider shortening retention windows)", used>>20, globalBytes>>20)
	// Prune everything older than half the largest window across all regular kinds.
	cutoff := nostr.Timestamp(now.AddDate(0, 0, -maxDays/2).Unix())
	pruned := 0
	for kind := range windows {
		pruned += g.pruneOlderThan(ctx, kind, cutoff, exempt)
		if ctx.Err() != nil {
			return
		}
	}
	g.log.Printf("gc: emergency prune removed %d events (high-water bounded; file will not shrink)", pruned)
}

// diskUsage returns actual allocated bytes for the store directory.
func (g *GC) diskUsage() int64 { return storepkg.DirBytes(g.dataDir) }
