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

	// A repost references the reposted event.
	repost := nostr.Event{Kind: 6, Tags: nostr.Tags{{"e", quote}}}
	if ps := referencePointers(repost); !has(ps, quote) {
		t.Errorf("repost: missing reposted event ref")
	}
}
