package ingest

import (
	"fmt"
	"testing"

	"fiatjaf.com/nostr"
)

func TestDMAllow(t *testing.T) {
	me := nostr.Generate()
	e := engineWithMember(t, me.Public())

	if !e.dmAllow(me.Public(), "a") {
		t.Fatal("first send of a wrap should be allowed")
	}
	if e.dmAllow(me.Public(), "a") {
		t.Error("replay of the same wrap id should be dropped")
	}

	// Distinct sends beyond the per-member window limit must be rate-limited.
	allowed := 1 // "a" above
	for i := 0; i < dmRateMax+5; i++ {
		if e.dmAllow(me.Public(), fmt.Sprintf("id%d", i)) {
			allowed++
		}
	}
	if allowed > dmRateMax {
		t.Errorf("allowed %d sends in the window, want <= %d", allowed, dmRateMax)
	}
}

func TestRouteOnly(t *testing.T) {
	member, stranger := nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, member.Public())

	mk := func(kind nostr.Kind, ptags ...nostr.PubKey) nostr.Event {
		var tags nostr.Tags
		for _, p := range ptags {
			tags = append(tags, nostr.Tag{"p", p.Hex()})
		}
		return nostr.Event{Kind: kind, Tags: tags}
	}
	cases := []struct {
		name string
		evt  nostr.Event
		want bool
	}{
		{"gift wrap to member (received / self-copy) — keep", mk(1059, member.Public()), false},
		{"gift wrap to non-member (junk) — route only", mk(1059, stranger.Public()), true},
		{"gift wrap to member among others — keep", mk(1059, stranger.Public(), member.Public()), false},
		{"regular note is not a DM — always store", mk(1, stranger.Public()), false},
		{"gift wrap with no p-tag — route only", mk(1059), true},
	}
	for _, c := range cases {
		if got := e.RouteOnly(c.evt); got != c.want {
			t.Errorf("%s: RouteOnly = %v, want %v", c.name, got, c.want)
		}
	}
}
