package ingest

import (
	"strings"
	"testing"

	"fiatjaf.com/nostr"
)

func TestProtectedIDs(t *testing.T) {
	id1, id2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	e := &Engine{priv: map[string]privRefs{
		"m1": {Tags: []nostr.Tag{{"e", id1}, {"a", "30023:x:d"}}}, // a-tag is not a protected id
		"m2": {Tags: []nostr.Tag{{"e", id2}}},
	}}
	got := e.ProtectedIDs()
	if len(got) != 2 {
		t.Fatalf("ProtectedIDs len = %d, want 2 (e refs only, across members)", len(got))
	}
	for _, h := range []string{id1, id2} {
		want, _ := nostr.IDFromHex(h)
		if !got[want] {
			t.Errorf("missing protected id %s", h[:8])
		}
	}
}

func TestPointersFromTags(t *testing.T) {
	id := strings.Repeat("c", 64)
	coord := "30023:" + nostr.Generate().Public().Hex() + ":my-article"
	ptrs := pointersFromTags([]nostr.Tag{
		{"e", id}, {"a", coord}, {"t", "ignored"}, {"e"}, // t skipped; trailing e is malformed (len<2)
	})
	if len(ptrs) != 2 {
		t.Fatalf("pointersFromTags len = %d, want 2 (valid e + a)", len(ptrs))
	}
}
