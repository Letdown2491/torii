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

	"torii/internal/config"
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

	pruneMu sync.Mutex                  // serializes prune passes (ticker + manual "Prune now")
	cleaned map[nostr.Kind]nostr.Timestamp // per-kind: created_at below which non-exempt events are already pruned

	protectedIDs func() map[nostr.ID]bool // optional: extra event ids to keep (private-list refs)
}

// SetProtectedIDs registers a provider of extra event ids to exempt from pruning,
// unioned with the ids derived from members' public lists. Used for private-list
// references the dashboard decrypts and submits (torii can't read them itself).
func (g *GC) SetProtectedIDs(fn func() map[nostr.ID]bool) {
	g.mu.Lock()
	g.protectedIDs = fn
	g.mu.Unlock()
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
		cleaned:     map[nostr.Kind]nostr.Timestamp{},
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
	g.pruneMu.Lock()
	defer g.pruneMu.Unlock()

	now := time.Now()
	windows, _, _ := g.policy()
	exempt := g.exemptSet()
	refIDs := g.referencedIDs(exempt)
	deleted := 0
	for kind, days := range windows {
		cutoff := nostr.Timestamp(now.AddDate(0, 0, -days).Unix())
		// Don't re-walk below where a prior pass already cleaned all non-exempt
		// events: backfill never inserts a kind older than its retention window,
		// so the deep tail is only exempt (member/imported) events. The floor is
		// in-memory (reset on restart, where the first pass runs full).
		deleted += g.pruneOlderThan(ctx, kind, cutoff, g.cleaned[kind], exempt, refIDs)
		if ctx.Err() != nil {
			return
		}
		g.cleaned[kind] = cutoff
	}
	if deleted > 0 {
		g.log.Printf("gc: pruned %d aged-out events", deleted)
	}
	g.enforceGlobalCap(ctx, now, exempt, refIDs)
}

// listScanCap bounds how many member list events referencedIDs scans per pass.
// Generous (a member has at most a handful of lists plus per-category sets); a
// warning fires if it's ever hit so protection can't silently go incomplete.
const listScanCap = 4096

// referencedIDs collects the event ids that members' lists point at. Those notes
// aren't the members' own events, so they'd age out of their kind tier; keeping
// them is what makes a listed/bookmarked note stay resolvable. Rebuilt each prune
// pass, so removing an entry (or deleting the list) lets its note age out again.
func (g *GC) referencedIDs(members map[nostr.PubKey]bool) map[nostr.ID]bool {
	if len(members) == 0 {
		return nil
	}
	authors := make([]nostr.PubKey, 0, len(members))
	for pk := range members {
		authors = append(authors, pk)
	}
	ids := make(map[nostr.ID]bool)
	scanned := 0
	for evt := range g.store.QueryEvents(nostr.Filter{Authors: authors, Kinds: config.ContentListKinds}, listScanCap) {
		scanned++
		for t := range evt.Tags.FindAll("e") {
			if len(t) >= 2 {
				if id, err := nostr.IDFromHex(t[1]); err == nil {
					ids[id] = true
				}
			}
		}
	}
	if scanned >= listScanCap {
		g.log.Printf("gc: WARNING list scan hit the %d cap; some listed events may not be protected from pruning", listScanCap)
	}
	// Union the private-list references the dashboard decrypted (torii can't read
	// those lists itself).
	g.mu.RLock()
	extra := g.protectedIDs
	g.mu.RUnlock()
	if extra != nil {
		for id := range extra() {
			ids[id] = true
		}
	}
	return ids
}

// pruneOlderThan deletes events of kind with created_at <= cutoff (but > floor),
// except those authored by a member (their own events are kept until they delete
// them) or referenced by a member's bookmark/pin list. It pages backward by a
// created_at cursor rather than relying on deletion to advance the window: exempt
// events are left in place and would otherwise be re-returned by every query,
// looping forever.
func (g *GC) pruneOlderThan(ctx context.Context, kind nostr.Kind, cutoff, floor nostr.Timestamp, exempt map[nostr.PubKey]bool, refIDs map[nostr.ID]bool) int {
	const batch = 1000
	total := 0
	until := cutoff
	for {
		if until <= floor || ctx.Err() != nil {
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
			if refIDs[evt.ID] {
				continue // kept: referenced by a member's bookmark/pin list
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
func (g *GC) enforceGlobalCap(ctx context.Context, now time.Time, exempt map[nostr.PubKey]bool, refIDs map[nostr.ID]bool) {
	windows, maxDays, globalBytes := g.policy()
	if globalBytes <= 0 {
		return
	}
	used := g.diskUsage()
	if used <= globalBytes {
		return
	}
	g.log.Printf("gc: WARNING disk usage %d MiB exceeds cap %d MiB, emergency pruning oldest regular events "+
		"(members' own and listed events are exempt; consider shortening retention windows)", used>>20, globalBytes>>20)
	// Prune everything older than half the largest window across all regular kinds.
	// floor=0: the emergency cutoff is deeper than the per-kind ones, so scan full.
	// refIDs is honored here too: a member listed an event on purpose, so even disk
	// pressure won't prune it (they can shorten windows or curate their lists).
	// Half the largest window, but at least 1 day: if every window were 1 day,
	// maxDays/2 would be 0 and the cutoff would collapse to "now", deleting all
	// non-exempt events instead of the intended half-window.
	half := maxDays / 2
	if half < 1 {
		half = 1
	}
	cutoff := nostr.Timestamp(now.AddDate(0, 0, -half).Unix())
	pruned := 0
	for kind := range windows {
		pruned += g.pruneOlderThan(ctx, kind, cutoff, 0, exempt, refIDs)
		if ctx.Err() != nil {
			return
		}
	}
	g.log.Printf("gc: emergency prune removed %d events (high-water bounded; file will not shrink)", pruned)
}

// diskUsage returns actual allocated bytes for the store directory.
func (g *GC) diskUsage() int64 { return storepkg.DirBytes(g.dataDir) }
