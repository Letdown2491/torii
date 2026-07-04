package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"fiatjaf.com/nostr"

	"torii/internal/config"
)

func engineWithMember(t *testing.T, member nostr.PubKey) *Engine {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	toml := fmt.Sprintf("data_dir = %q\n[[members]]\npubkey = %q\n", dir, member.Hex())
	if err := os.WriteFile(path, []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	e := &Engine{}
	e.cfg.Store(cfg)
	return e
}

func TestBlastable(t *testing.T) {
	member, stranger := nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, member.Public())

	mk := func(sk nostr.SecretKey, kind nostr.Kind) nostr.Event {
		return nostr.Event{PubKey: sk.Public(), Kind: kind}
	}
	cases := []struct {
		name string
		evt  nostr.Event
		want bool
	}{
		{"member note", mk(member, 1), true},
		{"member profile", mk(member, 0), true},
		{"member relay list", mk(member, 10002), true},
		{"member repost", mk(member, 6), true},
		{"member ephemeral", mk(member, 20000), false},
		{"member gift-wrap DM", mk(member, 1059), false},
		{"member legacy DM", mk(member, 4), false},
		{"stranger note", mk(stranger, 1), false},
	}
	for _, c := range cases {
		if got := e.blastable(c.evt); got != c.want {
			t.Errorf("%s: blastable = %v, want %v", c.name, got, c.want)
		}
	}
}
