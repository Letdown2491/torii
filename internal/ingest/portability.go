package ingest

import (
	"context"
	"encoding/json"
	"io"
	"iter"
	"sync"

	"fiatjaf.com/nostr"
)

// fileImporting single-flights file imports per member so one member can't run
// several 100k-verify imports at once (each verifies Schnorr signatures inline).
var fileImporting sync.Map // memberHex -> struct{}

// BeginFileImport claims the single-flight slot for member; false means one is
// already running. Pair with EndFileImport.
func (e *Engine) BeginFileImport(member nostr.PubKey) bool {
	_, loaded := fileImporting.LoadOrStore(member.Hex(), struct{}{})
	return !loaded
}

func (e *Engine) EndFileImport(member nostr.PubKey) { fileImporting.Delete(member.Hex()) }

// Data portability: export a member's events for download, and import a JSONL of
// signed events back. Both are keyless (export is a scoped read; import verifies
// already-signed events and stores them) and self-scoped by the caller's session.

// exportPageSize bounds each export sub-query. A single-query-plan filter (empty,
// or Authors-only, or #p+kind) with an unbounded limit makes the LMDB backend
// preallocate a buffer of ~limit*2 events up front (a 1<<30 limit is ~395 GB, a
// fatal OOM regardless of how few events exist). Export instead pages backward on
// created_at like backfill and pruning already do, keeping every query bounded.
const exportPageSize = 2000

// maxImportEvents bounds a single file import so one upload can't run unbounded
// signature verification. Larger archives can be pulled via the relay import.
const maxImportEvents = 100000

// pagedStore streams every stored event matching base, newest-first, by paging
// backward on the created_at cursor so no single underlying query carries an
// unbounded limit. Events sharing the cursor's boundary timestamp are de-duplicated
// by id across pages, so a same-second run that straddles a page boundary is fully
// enumerated (unlike backfill's -1 cursor step, which would drop it — tolerable
// there because backfill re-runs). Two backend-imposed truncations remain, both
// only reachable with crafted/garbage timestamps that real unix-second events never
// hit: (1) more than a full page of events at ONE identical created_at can't be
// advanced past (Until is the only cursor, no secondary id key), so the overflow is
// dropped; (2) created_at 0 is the "no upper bound" sentinel, so events dated <=0
// are dropped once the cursor reaches the floor rather than looping forever.
func (e *Engine) pagedStore(ctx context.Context, base nostr.Filter) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		var until nostr.Timestamp      // 0 == newest-first, no upper bound (backend sentinel)
		var edge map[nostr.ID]struct{} // ids already yielded at exactly `until`
		for {
			f := base
			f.Limit = exportPageSize
			if until > 0 {
				f.Until = until
			}
			got, oldest := 0, until
			newEdge := map[nostr.ID]struct{}{}
			for ev := range e.store.QueryEvents(f, exportPageSize) {
				got++
				if _, dup := edge[ev.ID]; dup {
					continue // re-fetched from the previous page's boundary
				}
				if oldest == 0 || ev.CreatedAt < oldest {
					oldest, newEdge = ev.CreatedAt, map[nostr.ID]struct{}{}
				}
				if ev.CreatedAt == oldest {
					newEdge[ev.ID] = struct{}{}
				}
				if ctx.Err() != nil || !yield(ev) {
					return
				}
			}
			if got < exportPageSize {
				return // exhausted
			}
			// Advance the cursor. Both branches must keep it > 0: stepping to <=0
			// would re-enter the "no upper bound" sentinel and restart from newest,
			// looping forever and re-yielding everything. A boundary at created_at
			// <=1 is only reachable with crafted/garbage timestamps, so dropping that
			// degenerate tail is safe (real events are far above it).
			if oldest == until {
				// The whole page shares the cursor second (>pageSize events at one
				// timestamp): an inclusive re-fetch can't progress, so step past it.
				if oldest <= 1 {
					return
				}
				until, edge = oldest-1, nil
				continue
			}
			if oldest <= 0 {
				return // a <=0 boundary can't be expressed as an upper bound
			}
			until, edge = oldest, newEdge // re-fetch the boundary second, dedup via edge
		}
	}
}

// ExportEvents streams a member's events for download, self-scoped. full=false
// exports only the member's own authored events (plus their received DMs when dms
// is set); full=true exports their whole entitled view (their events + follows +
// inbox), which is larger and mostly re-fetchable. kind:1059 gift wraps are
// included only when dms is set.
func (e *Engine) ExportEvents(ctx context.Context, member nostr.PubKey, full, dms bool) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		if full {
			src := func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
				return e.pagedStore(ctx, f)
			}
			for ev := range e.ScopeRead(ctx, member, nostr.Filter{}, src) {
				if ev.Kind == 1059 && !dms {
					continue
				}
				if !yield(ev) {
					return
				}
			}
			return
		}
		// own scope: the member's authored events (never gift wraps).
		for ev := range e.pagedStore(ctx, nostr.Filter{Authors: []nostr.PubKey{member}}) {
			if ctx.Err() != nil || !yield(ev) {
				return
			}
		}
		if dms {
			for ev := range e.pagedStore(ctx, nostr.Filter{Kinds: []nostr.Kind{1059}, Tags: nostr.TagMap{"p": []string{member.Hex()}}}) {
				if ctx.Err() != nil || !yield(ev) {
					return
				}
			}
		}
	}
}

// ImportEventsJSONL loads a stream of JSON events (newline-delimited or
// concatenated) into the store, verifying each event's id and signature. Returns
// how many were newly stored, were already present, or failed verification.
// Invalid events are skipped; a malformed stream stops the import at that point.
// Bounded by maxImportEvents. Entitlement still governs who can later read an
// imported event, so importing a stranger's signed event just stores it.
func (e *Engine) ImportEventsJSONL(r io.Reader) (imported, duplicate, invalid int) {
	dec := json.NewDecoder(r)
	for imported+duplicate+invalid < maxImportEvents {
		var ev nostr.Event
		if err := dec.Decode(&ev); err != nil {
			if err != io.EOF {
				invalid++ // a broken stream can't be resynced past this point
			}
			break
		}
		if !ev.CheckID() || !ev.VerifySignature() {
			invalid++
			continue
		}
		if stored, _ := e.pub.Store(ev); stored {
			imported++
		} else {
			duplicate++
		}
	}
	if imported > 0 {
		e.notifyImport() // a JSONL archive can hold events older than a retention window; let GC re-walk
	}
	return
}
