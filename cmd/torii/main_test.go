package main

import (
	"testing"

	"fiatjaf.com/nostr"
)

// A panic while iterating a scoped query must not escape (khatru's per-message
// goroutine has no recover, so an escaping panic would crash the whole relay).
func TestRecoverSeqContainsPanic(t *testing.T) {
	boom := func(yield func(nostr.Event) bool) {
		yield(nostr.Event{}) // one good event, then blow up mid-iteration
		panic("boom")
	}

	got := 0
	// If recoverSeq didn't contain the panic, this range would crash the test binary.
	for range recoverSeq(boom) {
		got++
	}
	if got != 1 {
		t.Fatalf("yielded %d events before the recovered panic, want 1", got)
	}
}
