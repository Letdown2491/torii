package ingest

import (
	"strings"
	"testing"

	"fiatjaf.com/nostr"
)

func TestReferencePointers(t *testing.T) {
	root := strings.Repeat("a", 64)
	parent := strings.Repeat("b", 64)
	quote := strings.Repeat("c", 64)

	has := func(ps []nostr.Pointer, id string) bool {
		for _, p := range ps {
			if p.AsTagReference() == id {
				return true
			}
		}
		return false
	}

	// A reply that quotes a note: expect parent + root + quote.
	reply := nostr.Event{Kind: 1, Tags: nostr.Tags{
		{"e", root, "", "root"},
		{"e", parent, "", "reply"},
		{"q", quote},
	}}
	ps := referencePointers(reply)
	for _, want := range []string{root, parent, quote} {
		if !has(ps, want) {
			t.Errorf("reply refs missing %s (got %d refs)", want[:8], len(ps))
		}
	}

	// A plain note references nothing.
	if n := len(referencePointers(nostr.Event{Kind: 1, Tags: nostr.Tags{{"t", "nostr"}}})); n != 0 {
		t.Errorf("plain note: got %d refs, want 0", n)
	}

	// A bookmark list (10003) references its contents by e (note) and a (article);
	// a t tag is not a reference. Expect exactly those two.
	note := strings.Repeat("d", 64)
	coord := "30023:" + nostr.Generate().Public().Hex() + ":my-article"
	bm := nostr.Event{Kind: 10003, Tags: nostr.Tags{{"e", note}, {"a", coord}, {"t", "ignored"}}}
	bps := referencePointers(bm)
	if !has(bps, note) {
		t.Errorf("bookmark: missing e ref %s", note[:8])
	}
	if len(bps) != 2 {
		t.Errorf("bookmark: got %d refs, want 2 (e + a)", len(bps))
	}
	// The bookmark gate is load-bearing: a non-list kind carrying an e tag is not a
	// hydration source (it would be handled only by the reply/quote paths).
	if n := len(referencePointers(nostr.Event{Kind: 30023, Tags: nostr.Tags{{"e", note}}})); n != 0 {
		t.Errorf("non-list kind with e tag: got %d refs, want 0", n)
	}

	// A repost references the reposted event.
	repost := nostr.Event{Kind: 6, Tags: nostr.Tags{{"e", quote}}}
	if ps := referencePointers(repost); !has(ps, quote) {
		t.Errorf("repost: missing reposted event ref")
	}
}

func TestStripPrivateHints(t *testing.T) {
	id, _ := nostr.IDFromHex(strings.Repeat("e", 64))
	ptr := nostr.EventPointer{ID: id, Relays: []string{
		"wss://relay.example.com",
		"ws://127.0.0.1:7000", // loopback: must be dropped (SSRF)
		"ws://10.1.2.3",       // private: must be dropped
		"wss://good.example",
	}}
	got := stripPrivateHints(ptr).(nostr.EventPointer).Relays
	if len(got) != 2 {
		t.Fatalf("stripPrivateHints kept %v, want the 2 public relays", got)
	}
	for _, r := range got {
		if r == "ws://127.0.0.1:7000" || r == "ws://10.1.2.3" {
			t.Errorf("private/loopback hint %q survived", r)
		}
	}
}
