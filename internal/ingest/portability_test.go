package ingest

import (
	"context"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
)

// storeWith opens a temp LMDB and saves count events at the given created_at,
// returning an Engine wired to it. Distinct ids come from the signature.
func storeWith(t *testing.T, at nostr.Timestamp, count int) *Engine {
	t.Helper()
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	t.Cleanup(db.Close)
	for i := 0; i < count; i++ {
		sk := nostr.Generate()
		ev := nostr.Event{Kind: 1, CreatedAt: at}
		if err := ev.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		if err := db.SaveEvent(ev); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	e := engineWithMember(t, nostr.Generate().Public())
	e.store = db
	return e
}

func drainPaged(t *testing.T, e *Engine) []nostr.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var got []nostr.Event
	seen := map[nostr.ID]bool{}
	for ev := range e.pagedStore(ctx, nostr.Filter{}) {
		if seen[ev.ID] {
			t.Fatalf("pagedStore yielded a duplicate id %s", ev.ID.Hex()[:8])
		}
		seen[ev.ID] = true
		got = append(got, ev)
		if len(got) > 10*exportPageSize {
			t.Fatal("pagedStore is not terminating (looped past 10x the store size)")
		}
	}
	return got
}

// TestPagedStoreFullCoverage: a store spanning several pages at distinct
// timestamps is fully and uniquely enumerated.
func TestPagedStoreFullCoverage(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	t.Cleanup(db.Close)
	const n = exportPageSize*2 + 137 // spans three pages, last partial
	for i := 0; i < n; i++ {
		sk := nostr.Generate()
		ev := nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(1_700_000_000 + i)} // distinct seconds
		if err := ev.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		if err := db.SaveEvent(ev); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	e := engineWithMember(t, nostr.Generate().Public())
	e.store = db
	if got := drainPaged(t, e); len(got) != n {
		t.Fatalf("pagedStore enumerated %d events, want %d", len(got), n)
	}
}

// TestPagedStoreSameTimestampBoundary: a sub-page cluster of events sharing one
// created_at, straddling a page boundary, must be fully enumerated without drops
// or duplicates (the edge-dedup path). The store totals more than a page so the
// cluster genuinely spans the boundary; the cluster itself is < exportPageSize, so
// the inclusive re-fetch + edge-dedup can advance through it.
func TestPagedStoreSameTimestampBoundary(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	t.Cleanup(db.Close)
	const clusterTS = 1_700_000_000
	const cluster = 100                // < exportPageSize, so pageable via edge-dedup
	const n = exportPageSize + cluster // forces the cluster to span the page-1 boundary
	for i := 0; i < n; i++ {
		ts := nostr.Timestamp(clusterTS) // the newest `cluster` events share one second
		if i >= cluster {
			ts = nostr.Timestamp(clusterTS - 1 - (i - cluster)) // the rest at distinct older seconds
		}
		sk := nostr.Generate()
		ev := nostr.Event{Kind: 1, CreatedAt: ts}
		if err := ev.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		if err := db.SaveEvent(ev); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	e := engineWithMember(t, nostr.Generate().Public())
	e.store = db
	if got := drainPaged(t, e); len(got) != n {
		t.Fatalf("pagedStore enumerated %d events, want %d (same-timestamp boundary)", len(got), n)
	}
}

// TestPagedStoreDegenerateTimestampTerminates: a full page of events at
// created_at==1 (reachable via import of crafted events) must terminate rather
// than re-enter the "no upper bound" sentinel and loop forever. The degenerate
// tail may be truncated, but the call must return.
func TestPagedStoreDegenerateTimestampTerminates(t *testing.T) {
	e := storeWith(t, 1, exportPageSize+50)
	got := drainPaged(t, e) // drainPaged fails if it loops past 10x the store
	if len(got) > exportPageSize+50 {
		t.Fatalf("pagedStore yielded %d events, more than exist", len(got))
	}
}
