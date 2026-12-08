// Writes a 0.38 event store (data_dir/events) with torii 0.38's own store
// code, plus a manifest of what went in, for the 0.39 converter's tests.
//
//	go run ./cmd/legacygen <out dir>
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"fiatjaf.com/nostr"
	"torii/internal/store"
)

func key(label string) nostr.SecretKey {
	return nostr.SecretKey(sha256.Sum256([]byte("torii-legacy-" + label)))
}

const base = 1_780_000_000 // 2026-05-28; tests turn retention off

func main() {
	out := os.Args[1]
	h, err := store.OpenHandle(filepath.Join(out, "events"), 1<<30, log.Default())
	if err != nil {
		log.Fatal(err)
	}
	a, b, c, e := key("a"), key("b"), key("c"), key("ephemeral")
	pk := func(k nostr.SecretKey) string { return nostr.GetPublicKey(k).Hex() }
	events := map[string]nostr.Event{}
	n := 0
	mk := func(k nostr.SecretKey, kind nostr.Kind, content string, tags nostr.Tags) nostr.Event {
		n++
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(base + n), Content: content, Tags: tags}
		if ev.Tags == nil {
			ev.Tags = nostr.Tags{}
		}
		if err := ev.Sign(k); err != nil {
			log.Fatal(err)
		}
		return ev
	}
	put := func(label string, ev nostr.Event) {
		var err error
		if ev.Kind.IsReplaceable() || ev.Kind.IsAddressable() {
			_, err = h.ReplaceEvent(ev)
		} else {
			err = h.SaveEvent(ev)
		}
		if err != nil {
			log.Fatalf("%s: %v", label, err)
		}
		if label != "" {
			events[label] = ev
		}
	}

	put("profile_old", mk(a, 0, `{"name":"a, before"}`, nil))
	put("profile", mk(a, 0, `{"name":"a"}`, nil)) // replaces profile_old
	delete(events, "profile_old")
	// A follow list big enough that its tag offsets pass 65535, which the
	// 0.38 codec stores with a wrapping u16.
	follows := nostr.Tags{{"p", pk(c)}}
	for i := 0; i < 1200; i++ {
		s := sha256.Sum256([]byte(fmt.Sprint("follow-", i)))
		follows = append(follows, nostr.Tag{"p", hex.EncodeToString(s[:]), "wss://relay.example.com/", fmt.Sprint("pet", i)})
	}
	put("follows", mk(a, 3, "", follows))
	put("b_follows", mk(b, 3, "", nostr.Tags{{"p", pk(a)}}))
	note := mk(a, 1, "héllo 🌸 from 0.38", nil)
	put("note", note)
	put("long", mk(a, 1, strings.Repeat("long note. ", 5900), nil)) // 64 900 bytes
	put("empty", mk(a, 1, "", nil))
	put("many_items", mk(a, 1, "a tag with many items", nostr.Tags{{"x", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}, {"t", "torii"}, {"t", ""}}))
	// The tag-offset edge cases: the last tag starts before a 64 KiB boundary
	// and ends past it (so only the section length wraps), and one tag is
	// bigger than 64 KiB on its own.
	put("edge_tag", mk(a, 1, "content after a tag across 64 KiB", nostr.Tags{{"x", strings.Repeat("a", 65000)}, {"y", strings.Repeat("b", 1000)}}))
	put("huge_tag", mk(a, 1, "content after a huge tag", nostr.Tags{{"x", strings.Repeat("a", 40000), strings.Repeat("b", 40000)}, {"t", "z"}}))
	put("article", mk(a, 30023, "# An article", nostr.Tags{{"d", "my-article"}, {"title", "An article"}}))
	put("app_data", mk(a, 30078, "secret settings", nostr.Tags{{"d", "com.example.app"}}))
	put("reply", mk(b, 1, "a reply from b", nostr.Tags{{"e", note.ID.Hex(), "", "root"}, {"p", pk(a)}}))
	put("dm", mk(e, 1059, "opaque-ciphertext", nostr.Tags{{"p", pk(a)}}))
	put("expired", mk(a, 1, "gone by now", nostr.Tags{{"expiration", fmt.Sprint(base + 100)}}))
	// A note A deleted: 0.38 removed it and kept the deletion request.
	gone := mk(a, 1, "deleted later", nil)
	put("deletion", mk(a, 5, "", nostr.Tags{{"e", gone.ID.Hex()}, {"k", "1"}}))
	// Enough of a follow's feed for several batches.
	for i := 0; i < 1500; i++ {
		put("", mk(c, 1, fmt.Sprint("feed note ", i), nil))
	}
	h.Close()

	keys := map[string]string{"a": hex.EncodeToString(a[:]), "b": hex.EncodeToString(b[:]), "c": hex.EncodeToString(c[:])}
	m, _ := json.MarshalIndent(map[string]any{"keys": keys, "events": events, "deleted": gone, "feed_notes": 1500}, "", " ")
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), m, 0o644); err != nil {
		log.Fatal(err)
	}
}
