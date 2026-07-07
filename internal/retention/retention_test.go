package retention

import (
	"context"
	"io"
	"log"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
)

func TestAgePruneRegularKeepsAddressable(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	sk := nostr.Generate()
	now := time.Now()
	mk := func(kind nostr.Kind, ageDays int, tags nostr.Tags) nostr.Event {
		evt := nostr.Event{
			Kind:      kind,
			CreatedAt: nostr.Timestamp(now.AddDate(0, 0, -ageDays).Unix()),
			Tags:      tags,
			Content:   "x",
		}
		if err := evt.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return evt
	}

	oldNote := mk(1, 100, nil)   // regular, well past a 30d window
	freshNote := mk(1, 1, nil)   // regular, inside the window
	oldArticle := mk(30023, 400, nostr.Tags{{"d", "a"}}) // addressable, must survive regardless of age

	for _, e := range []nostr.Event{oldNote, freshNote} {
		if err := db.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	if _, err := db.ReplaceEvent(oldArticle); err != nil {
		t.Fatalf("replace: %v", err)
	}

	gc := New(db, dir, map[nostr.Kind]int{1: 30}, 365, 0, nil, log.New(io.Discard, "", 0))
	gc.Once(context.Background())

	count := func(kind nostr.Kind) int {
		n := 0
		for range db.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{kind}, Authors: []nostr.PubKey{sk.Public()}}, 100) {
			n++
		}
		return n
	}

	if got := count(1); got != 1 {
		t.Fatalf("kind:1 after GC = %d, want 1 (old pruned, fresh kept)", got)
	}
	if got := count(30023); got != 1 {
		t.Fatalf("kind:30023 after GC = %d, want 1 (addressable must never be age-pruned)", got)
	}
}

func TestExemptsMemberOwnEvents(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	member, stranger := nostr.Generate(), nostr.Generate()
	now := time.Now()
	mk := func(sk nostr.SecretKey, ageDays int) nostr.Event {
		evt := nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(now.AddDate(0, 0, -ageDays).Unix()), Content: "x"}
		if err := evt.Sign(sk); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return evt
	}
	// Both old and well past the 30d window.
	for _, e := range []nostr.Event{mk(member, 100), mk(stranger, 100)} {
		if err := db.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	gc := New(db, dir, map[nostr.Kind]int{1: 30}, 365,
		0, map[nostr.PubKey]bool{member.Public(): true}, log.New(io.Discard, "", 0))
	gc.Once(context.Background())

	count := func(pk nostr.PubKey) int {
		n := 0
		for range db.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{1}, Authors: []nostr.PubKey{pk}}, 100) {
			n++
		}
		return n
	}
	if got := count(member.Public()); got != 1 {
		t.Fatalf("member's old note after GC = %d, want 1 (own events are exempt)", got)
	}
	if got := count(stranger.Public()); got != 0 {
		t.Fatalf("stranger's old note after GC = %d, want 0 (others are pruned)", got)
	}
}

func TestKeepsBookmarkedEvents(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	member, stranger := nostr.Generate(), nostr.Generate()
	now := time.Now()
	mkNote := func(content string) nostr.Event {
		evt := nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(now.AddDate(0, 0, -100).Unix()), Content: content}
		if err := evt.Sign(stranger); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return evt
	}
	// All old (past the 30d window), by a stranger; distinct content -> distinct ids.
	bookmarked, curated, orphan := mkNote("bookmarked"), mkNote("curated"), mkNote("orphan")

	// A bookmark list (10003) and a curation set (30004, addressable) each point at
	// one of the notes by id: both must be kept ("any list", not just bookmarks).
	bm := nostr.Event{Kind: 10003, CreatedAt: nostr.Timestamp(now.Unix()),
		Tags: nostr.Tags{{"e", bookmarked.ID.Hex()}}}
	cur := nostr.Event{Kind: 30004, CreatedAt: nostr.Timestamp(now.Unix()),
		Tags: nostr.Tags{{"d", "my-set"}, {"e", curated.ID.Hex()}}}
	for _, e := range []*nostr.Event{&bm, &cur} {
		if err := e.Sign(member); err != nil {
			t.Fatalf("sign list: %v", err)
		}
	}
	for _, e := range []nostr.Event{bookmarked, curated, orphan, bm, cur} {
		if err := db.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	gc := New(db, dir, map[nostr.Kind]int{1: 30}, 365,
		0, map[nostr.PubKey]bool{member.Public(): true}, log.New(io.Discard, "", 0))
	gc.Once(context.Background())

	exists := func(id nostr.ID) bool {
		for range db.QueryEvents(nostr.Filter{IDs: []nostr.ID{id}}, 1) {
			return true
		}
		return false
	}
	if !exists(bookmarked.ID) {
		t.Errorf("bookmarked note pruned; want kept (referenced by member's bookmark list)")
	}
	if !exists(curated.ID) {
		t.Errorf("curated note pruned; want kept (referenced by member's curation set)")
	}
	if exists(orphan.ID) {
		t.Errorf("un-listed old note kept; want pruned")
	}
}

// The private-list protected-id provider (dashboard-decrypted refs) is unioned
// into the retention keep-set.
func TestKeepsPrivateListRefs(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	member, stranger := nostr.Generate(), nostr.Generate()
	now := time.Now()
	mk := func(content string) nostr.Event {
		e := nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(now.AddDate(0, 0, -100).Unix()), Content: content}
		if err := e.Sign(stranger); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return e
	}
	protectedNote, orphan := mk("protected"), mk("orphan")
	for _, e := range []nostr.Event{protectedNote, orphan} {
		if err := db.SaveEvent(e); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	gc := New(db, dir, map[nostr.Kind]int{1: 30}, 365,
		0, map[nostr.PubKey]bool{member.Public(): true}, log.New(io.Discard, "", 0))
	gc.SetProtectedIDs(func() map[nostr.ID]bool { return map[nostr.ID]bool{protectedNote.ID: true} })
	gc.Once(context.Background())

	exists := func(id nostr.ID) bool {
		for range db.QueryEvents(nostr.Filter{IDs: []nostr.ID{id}}, 1) {
			return true
		}
		return false
	}
	if !exists(protectedNote.ID) {
		t.Errorf("private-list-protected note pruned; want kept")
	}
	if exists(orphan.ID) {
		t.Errorf("unprotected old note kept; want pruned")
	}
}

// TestCleanedFloorPersistence: a completed prune pass persists the per-kind floor,
// a fresh GC on the same dir loads it (so a restart resumes instead of rescanning),
// and ResetFloor clears it (so the next pass re-walks after an import).
func TestCleanedFloorPersistence(t *testing.T) {
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	gc := New(db, dir, map[nostr.Kind]int{1: 30}, 365, 0, nil, log.New(io.Discard, "", 0))
	gc.Once(context.Background()) // sets cleaned[1] to the kind-1 cutoff and persists it
	if gc.cleaned[1] == 0 {
		t.Fatal("Once did not set the kind-1 prune floor")
	}
	want := gc.cleaned[1]

	// A fresh GC on the same dir loads the persisted floor.
	gc2 := New(db, dir, map[nostr.Kind]int{1: 30}, 365, 0, nil, log.New(io.Discard, "", 0))
	if got := gc2.cleaned[1]; got != want {
		t.Fatalf("restart loaded floor %d, want %d (should resume, not rescan from 0)", got, want)
	}

	// ResetFloor clears it, so the next pass re-walks (an import may have added old events).
	gc2.ResetFloor()
	if got := gc2.cleaned[1]; got != 0 {
		t.Fatalf("ResetFloor left floor at %d, want 0", got)
	}
	gc3 := New(db, dir, map[nostr.Kind]int{1: 30}, 365, 0, nil, log.New(io.Discard, "", 0))
	if got := gc3.cleaned[1]; got != 0 {
		t.Fatalf("after ResetFloor a restart loaded floor %d, want 0 (persisted reset)", got)
	}
}
