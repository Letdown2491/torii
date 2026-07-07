package store

import (
	"fmt"
	"io"
	"log"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

func testLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// benchDelete measures deleting a page of `page` events, either one-per-id (a
// synced LMDB txn each) or as one batched transaction. Events are pre-signed once
// and re-saved (timer stopped) before each timed deletion.
func benchDelete(b *testing.B, page int, batch bool) {
	evs := make([]nostr.Event, page)
	ids := make([]nostr.ID, page)
	for i := range evs {
		evs[i] = mkEvent(b, "bench")
		ids[i] = evs[i].ID
	}
	db, err := OpenLMDB(b.TempDir(), 1<<31)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer db.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		for _, e := range evs {
			_ = db.SaveEvent(e)
		}
		b.StartTimer()
		if batch {
			if err := db.DeleteEvents(ids); err != nil {
				b.Fatalf("DeleteEvents: %v", err)
			}
		} else {
			for _, id := range ids {
				_ = db.DeleteEvent(id)
			}
		}
	}
	// Report per-event cost so the two variants compare directly.
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*page), "ns/event")
}

func BenchmarkDeletePerID_1000(b *testing.B) { benchDelete(b, 1000, false) }
func BenchmarkDeleteBatch_1000(b *testing.B) { benchDelete(b, 1000, true) }

// BenchmarkCompactCopy measures the compacting copy (CopyCompactTo) of a populated
// store, reporting throughput. This is the long part of compaction that now runs
// while the store keeps serving reads (see TestCompactionReadsDuringCopy).
func BenchmarkCompactCopy(b *testing.B) {
	const n = 100_000
	db, err := OpenLMDB(b.TempDir(), 1<<31)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer db.Close()
	for i := 0; i < n; i++ {
		e := mkEvent(b, fmt.Sprintf("compact-bench-%d-padding-to-give-the-copy-real-bytes-to-move", i))
		if err := db.SaveEvent(e); err != nil {
			b.Fatalf("save: %v", err)
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := filepath.Join(b.TempDir(), fmt.Sprintf("c%d", i))
		if err := db.CopyCompactTo(dst); err != nil {
			b.Fatalf("CopyCompactTo: %v", err)
		}
	}
	b.ReportMetric(float64(n), "events/copy")
}

// TestCompactionReadsDuringCopy demonstrates the freeze-free property: while a
// compacting copy of the live env runs, concurrent reads keep completing. (The copy
// is the multi-GB, seconds-long part; before this change it was under the exclusive
// lock and froze all reads.)
func TestCompactionReadsDuringCopy(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping copy-concurrency test in -short")
	}
	h, err := OpenHandle(t.TempDir(), 1<<31, testLogger())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer h.Close()
	const n = 20_000
	for i := 0; i < n; i++ {
		if err := h.SaveEvent(mkEvent(t, "reads-during-copy-padding-payload")); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	var reads int64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			c := 0
			for range h.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{1}, Limit: 50}, 50) {
				c++
			}
			if c > 0 {
				atomic.AddInt64(&reads, 1)
			}
		}
	}()

	// Run the copy on the live env the way MaybeCompact does (write gate held, reads
	// unaffected). Time it, then confirm reads kept flowing throughout.
	liveBytes := fileBytes(h.dir)
	start := time.Now()
	h.writeGate.Lock()
	dst := filepath.Join(t.TempDir(), "compacted")
	if err := h.b.CopyCompactTo(dst); err != nil {
		h.writeGate.Unlock()
		t.Fatalf("CopyCompactTo: %v", err)
	}
	h.writeGate.Unlock()
	copyDur := time.Since(start)

	close(stop)
	<-done
	got := atomic.LoadInt64(&reads)

	// Swap cost = what reads DO wait for now (close + reopen; the two renames are
	// O(1) metadata ops). Measure close+reopen of the compacted copy as a proxy.
	swapStart := time.Now()
	cp, err := OpenLMDB(dst, 1<<31)
	if err != nil {
		t.Fatalf("reopen compacted: %v", err)
	}
	cp.Close()
	swapProxy := time.Since(swapStart)

	mbps := float64(liveBytes) / 1e6 / copyDur.Seconds()
	t.Logf("live=%s copy=%s (%.0f MB/s) swap≈%s; %d read-batches completed DURING the copy (old design: 0, all blocked)",
		humanMB(liveBytes), copyDur.Round(time.Millisecond), mbps, swapProxy.Round(time.Millisecond), got)
	t.Logf("extrapolated read-freeze avoided at a 1 GB live set: ~%s (copy) shrinks to ~%s (swap)",
		(time.Duration(float64(time.Second)*(1e9/1e6)/mbps)).Round(10*time.Millisecond), swapProxy.Round(time.Millisecond))
	if got == 0 {
		t.Fatal("no reads completed during the copy — reads were blocked (the freeze this change removes)")
	}
}
