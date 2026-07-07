package ingest

import (
	"context"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/codec/betterbinary"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
)

// TestCoordinateCollapse is the correctness centerpiece of Phase 2: two versions
// of the same addressable event (same kind:pubkey:d, different ids and
// timestamps) must collapse to a single stored event — the newest — exactly as
// they would arrive from two different relays. This is the Satori double-render
// bug, verified fixed at the ingestion sink.
func TestCoordinateCollapse(t *testing.T) {
	db := &lmdb.LMDBBackend{Path: t.TempDir(), MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	relay := khatru.NewRelay()
	relay.UseEventstore(db, 500)
	p := &publisher{store: db, relay: relay}

	sk := nostr.Generate()

	makeArticle := func(created nostr.Timestamp, content string) nostr.Event {
		evt := nostr.Event{
			Kind:      30023, // addressable long-form article
			CreatedAt: created,
			Tags:      nostr.Tags{{"d", "my-article"}},
			Content:   content,
		}
		if err := evt.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return evt
	}

	older := makeArticle(1000, "first draft")
	newer := makeArticle(2000, "edited version")
	if older.ID == newer.ID {
		t.Fatal("test setup: the two versions must have different ids")
	}

	// Feed newest first, then the older one, to prove ordering doesn't matter.
	for _, evt := range []nostr.Event{newer, older} {
		if err := p.Publish(context.Background(), evt); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}

	filter := nostr.Filter{Kinds: []nostr.Kind{30023}, Authors: []nostr.PubKey{sk.Public()}}
	var got []nostr.Event
	for evt := range db.QueryEvents(filter, 10) {
		got = append(got, evt)
	}

	if len(got) != 1 {
		t.Fatalf("expected exactly 1 collapsed event, got %d", len(got))
	}
	if got[0].Content != "edited version" {
		t.Fatalf("expected the newest version to win, got content %q", got[0].Content)
	}
}

// TestRegularDedup confirms regular kinds dedup by id (idempotent re-ingest).
func TestRegularDedup(t *testing.T) {
	db := &lmdb.LMDBBackend{Path: t.TempDir(), MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	relay := khatru.NewRelay()
	relay.UseEventstore(db, 500)
	p := &publisher{store: db, relay: relay}

	sk := nostr.Generate()
	note := nostr.Event{Kind: 1, CreatedAt: 1000, Content: "hello"}
	if err := note.Sign(sk); err != nil {
		t.Fatalf("sign: %v", err)
	}

	first, err := p.save(note)
	if err != nil || !first {
		t.Fatalf("first save: stored=%v err=%v", first, err)
	}
	second, err := p.save(note) // same id again, as if from another relay
	if err != nil {
		t.Fatalf("second save err: %v", err)
	}
	if second {
		t.Fatal("re-ingesting the same id should not count as newly stored")
	}

	count := 0
	for range db.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{1}, Authors: []nostr.PubKey{sk.Public()}}, 10) {
		count++
	}
	if count != 1 {
		t.Fatalf("expected 1 stored note, got %d", count)
	}
}

// TestStorableInCodecMatchesStore is the correctness property behind the ingest
// content guard: an event storableInCodec accepts must actually store, and one it
// rejects must actually fail at the store. If the guard and the codec ever disagree,
// oversized events slip through and die deep in the store with a misleading
// disk/map-full log (the bug this guards against).
func TestStorableInCodecMatchesStore(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer db.Close()

	mk := func(n int) nostr.Event {
		sk := nostr.Generate()
		ev := nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Content: strings.Repeat("x", n)}
		if err := ev.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return ev
	}

	// At the codec's content limit: the guard must accept it AND the store must store it.
	atLimit := mk(betterbinary.MaxContentSize)
	if !storableInCodec(&atLimit) {
		t.Fatal("guard rejected a max-size event the codec accepts")
	}
	if err := db.SaveEvent(atLimit); err != nil {
		t.Fatalf("store rejected a max-size event the guard accepted: %v", err)
	}

	// One byte over: the guard must reject it, matching the store (which errors).
	over := mk(betterbinary.MaxContentSize + 1)
	if storableInCodec(&over) {
		t.Fatal("guard accepted an over-size event the codec rejects (would fail at store)")
	}
	if err := db.SaveEvent(over); err == nil {
		t.Fatal("store unexpectedly accepted an over-size event")
	}
}
