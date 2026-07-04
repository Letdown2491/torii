package relay

import (
	"context"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

// readGate requires a NIP-42-authenticated connection whose pubkey is in the
// allowlist before any REQ or COUNT is served. Returning the "auth-required:"
// prefix makes khatru send an AUTH challenge and a CLOSED, so the client can
// authenticate and retry; "restricted:" is the terminal rejection for an
// authenticated but non-member key.
//
// Signature matches both Relay.OnRequest and Relay.OnCount: (ctx, filter) -> (reject, msg).
func readGate(allowed map[nostr.PubKey]bool) func(context.Context, nostr.Filter) (bool, string) {
	return func(ctx context.Context, _ nostr.Filter) (bool, string) {
		pk, ok := khatru.GetAuthed(ctx)
		if !ok {
			return true, "auth-required: authenticate to read from this private relay"
		}
		if !allowed[pk] {
			return true, "restricted: your key is not authorized on this relay"
		}
		return false, ""
	}
}

// writeGate is the same membership check for incoming EVENTs.
// Signature matches Relay.OnEvent: (ctx, event) -> (reject, msg).
//
// Ingestion writes directly to the store and never passes through OnEvent, so
// this only governs external client publishes (the write-mirror path, Phase 6).
func writeGate(allowed map[nostr.PubKey]bool) func(context.Context, nostr.Event) (bool, string) {
	return func(ctx context.Context, _ nostr.Event) (bool, string) {
		pk, ok := khatru.GetAuthed(ctx)
		if !ok {
			return true, "auth-required: authenticate to write to this private relay"
		}
		if !allowed[pk] {
			return true, "restricted: your key is not authorized on this relay"
		}
		return false, ""
	}
}
