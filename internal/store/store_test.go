package store

import (
	"io"
	"log"
	"path/filepath"
	"testing"

	"fiatjaf.com/nostr"
)

func mkEvent(t testing.TB, content string) nostr.Event {
	t.Helper()
	sk := nostr.Generate()
	ev := nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Content: content}
	if err := ev.Sign(sk); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return ev
}

// TestDeleteEventsBatch: the batched delete removes exactly the listed ids (and is
// a no-op for an id that isn't stored), matching per-id DeleteEvent semantics.
func TestDeleteEventsBatch(t *testing.T) {
	h, err := OpenHandle(t.TempDir(), 1<<30, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer h.Close()

	var evs []nostr.Event
	for i := 0; i < 20; i++ {
		e := mkEvent(t, "n")
		if err := h.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
		evs = append(evs, e)
	}

	// Delete the first 10 plus one id that was never stored (must be ignored).
	del := []nostr.ID{mkEvent(t, "ghost").ID}
	for _, e := range evs[:10] {
		del = append(del, e.ID)
	}
	if err := h.DeleteEvents(del); err != nil {
		t.Fatalf("DeleteEvents: %v", err)
	}

	remaining := 0
	for ev := range h.QueryEvents(nostr.Filter{}, 1<<20) {
		remaining++
		for _, d := range evs[:10] {
			if ev.ID == d.ID {
				t.Errorf("event %s should have been deleted", ev.ID.Hex()[:8])
			}
		}
	}
	if remaining != 10 {
		t.Fatalf("after batch delete: %d events remain, want 10", remaining)
	}
}

// TestCopyCompactToPreservesData: the vendored live-env compacting copy produces a
// valid database holding exactly the live (non-deleted) events. This is the
// correctness core of MaybeCompact's swap: the copy must lose nothing.
func TestCopyCompactToPreservesData(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenLMDB(dir, 1<<30)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	var evs []nostr.Event
	for i := 0; i < 50; i++ {
		e := mkEvent(t, "x")
		if err := db.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
		evs = append(evs, e)
	}
	// Delete half to create dead pages the compaction should drop.
	for _, e := range evs[:25] {
		if err := db.DeleteEvent(e.ID); err != nil {
			t.Fatalf("delete: %v", err)
		}
	}

	tmp := filepath.Join(t.TempDir(), "compacted")
	if err := db.CopyCompactTo(tmp); err != nil {
		t.Fatalf("CopyCompactTo: %v", err)
	}
	db.Close()

	// Reopen the compacted copy: it must be valid and hold exactly the 25 survivors.
	comp, err := OpenLMDB(tmp, 1<<30)
	if err != nil {
		t.Fatalf("open compacted: %v", err)
	}
	defer comp.Close()

	got := map[nostr.ID]bool{}
	for ev := range comp.QueryEvents(nostr.Filter{}, 1<<20) {
		got[ev.ID] = true
	}
	if len(got) != 25 {
		t.Fatalf("compacted copy holds %d events, want 25 (survivors preserved)", len(got))
	}
	for _, e := range evs[25:] {
		if !got[e.ID] {
			t.Errorf("survivor %s missing from compacted copy (data lost)", e.ID.Hex()[:8])
		}
	}
	for _, e := range evs[:25] {
		if got[e.ID] {
			t.Errorf("deleted event %s present in compacted copy", e.ID.Hex()[:8])
		}
	}
}
