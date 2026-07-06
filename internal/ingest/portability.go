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

// exportCap is an effectively-unlimited per-query bound. The LMDB backend batches
// its result buffer, so a large value here does not cause a huge allocation.
const exportCap = 1 << 30

// maxImportEvents bounds a single file import so one upload can't run unbounded
// signature verification. Larger archives can be pulled via the relay import.
const maxImportEvents = 100000

// ExportEvents streams a member's events for download, self-scoped. full=false
// exports only the member's own authored events (plus their received DMs when dms
// is set); full=true exports their whole entitled view (their events + follows +
// inbox), which is larger and mostly re-fetchable. kind:1059 gift wraps are
// included only when dms is set.
func (e *Engine) ExportEvents(ctx context.Context, member nostr.PubKey, full, dms bool) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		if full {
			src := func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
				return e.store.QueryEvents(f, exportCap)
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
		for ev := range e.store.QueryEvents(nostr.Filter{Authors: []nostr.PubKey{member}}, exportCap) {
			if ctx.Err() != nil || !yield(ev) {
				return
			}
		}
		if dms {
			for ev := range e.store.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{1059}, Tags: nostr.TagMap{"p": []string{member.Hex()}}}, exportCap) {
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
	return
}
