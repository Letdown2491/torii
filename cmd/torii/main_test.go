package main

import (
	"iter"
	"testing"

	"fiatjaf.com/nostr"
)

// A panic while iterating OR constructing a scoped query must not escape (khatru's
// per-message goroutine has no recover, so an escaping panic crashes the relay).
func TestRecoverSeqContainsPanic(t *testing.T) {
	// panic mid-iteration: events yielded before it are kept, the panic is contained.
	iterPanic := func() iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			yield(nostr.Event{})
			panic("boom mid-iteration")
		}
	}
	got := 0
	for range recoverSeq(iterPanic) {
		got++
	}
	if got != 1 {
		t.Fatalf("yielded %d events before the recovered panic, want 1", got)
	}

	// panic during construction (eager work, e.g. ScopeRead setup) is also contained.
	buildPanic := func() iter.Seq[nostr.Event] { panic("boom at construction") }
	n := 0
	for range recoverSeq(buildPanic) {
		n++
	}
	if n != 0 {
		t.Fatalf("construction panic yielded %d events, want 0", n)
	}
}
