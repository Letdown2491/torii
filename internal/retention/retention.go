// Package retention enforces bounded storage: kind-tiered age pruning of regular
// events plus a best-effort global size backstop.
package retention

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
)

// GC periodically deletes events that have aged past their kind's window.
// Only regular kinds are pruned; replaceable/addressable kinds are bounded to one
// current version per coordinate and are always kept.
type GC struct {
	store       eventstore.Store
	dataDir     string
	windows     map[nostr.Kind]int // regular kind -> retention days
	maxDays     int
	globalBytes int64
	log         *log.Logger
}

// New builds a GC. windows maps regular kinds to their retention in days.
func New(store eventstore.Store, dataDir string, windows map[nostr.Kind]int, maxDays int, globalBytes int64, logger *log.Logger) *GC {
	return &GC{
		store:       store,
		dataDir:     dataDir,
		windows:     windows,
		maxDays:     maxDays,
		globalBytes: globalBytes,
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
	deleted := 0
	for kind, days := range g.windows {
		cutoff := nostr.Timestamp(now.AddDate(0, 0, -days).Unix())
		deleted += g.pruneOlderThan(ctx, kind, cutoff)
		if ctx.Err() != nil {
			return
		}
	}
	if deleted > 0 {
		g.log.Printf("gc: pruned %d aged-out events", deleted)
	}
	g.enforceGlobalCap(ctx, now)
}

// pruneOlderThan deletes all events of kind with created_at <= cutoff.
func (g *GC) pruneOlderThan(ctx context.Context, kind nostr.Kind, cutoff nostr.Timestamp) int {
	const batch = 1000
	total := 0
	for {
		if ctx.Err() != nil {
			return total
		}
		filter := nostr.Filter{Kinds: []nostr.Kind{kind}, Until: cutoff}
		ids := make([]nostr.ID, 0, batch)
		for evt := range g.store.QueryEvents(filter, batch) {
			ids = append(ids, evt.ID)
		}
		for _, id := range ids {
			if err := g.store.DeleteEvent(id); err == nil {
				total++
			}
		}
		if len(ids) < batch {
			return total
		}
	}
}

// enforceGlobalCap is a best-effort backstop. LMDB does not return freed space to
// the OS, so this bounds the high-water mark rather than shrinking the file: when
// actual disk usage exceeds the cap we prune the oldest regular events (halving the
// window) so logical growth stops and freed pages get reused.
func (g *GC) enforceGlobalCap(ctx context.Context, now time.Time) {
	if g.globalBytes <= 0 {
		return
	}
	used := g.diskUsage()
	if used <= g.globalBytes {
		return
	}
	g.log.Printf("gc: WARNING disk usage %d MiB exceeds cap %d MiB — emergency pruning oldest regular events "+
		"(consider shortening retention windows)", used>>20, g.globalBytes>>20)
	// Prune everything older than half the largest window across all regular kinds.
	cutoff := nostr.Timestamp(now.AddDate(0, 0, -g.maxDays/2).Unix())
	pruned := 0
	for kind := range g.windows {
		pruned += g.pruneOlderThan(ctx, kind, cutoff)
		if ctx.Err() != nil {
			return
		}
	}
	g.log.Printf("gc: emergency prune removed %d events (high-water bounded; file will not shrink)", pruned)
}

// diskUsage returns actual allocated bytes for the store directory (sparse-aware,
// so LMDB's reserved-but-unused map space isn't counted).
func (g *GC) diskUsage() int64 {
	var total int64
	_ = filepath.Walk(g.dataDir, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += st.Blocks * 512 // actual blocks on disk, not apparent size
		}
		return nil
	})
	return total
}
