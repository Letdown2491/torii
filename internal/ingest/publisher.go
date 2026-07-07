package ingest

import (
	"context"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/eventstore/codec/betterbinary"
	"fiatjaf.com/nostr/khatru"
)

const (
	// maxFutureSkew rejects an ingested event dated more than this far ahead of now:
	// a far-future created_at would pin the event to the top of every feed forever
	// and never age-prune (the retention cutoff is always in the past).
	maxFutureSkew = 15 * time.Minute
)

// publisher is the sink for every ingested event. It persists with the correct
// NIP-01 semantics per kind, then broadcasts genuinely-new events to clients.
//
//   - ephemeral kinds      -> not stored (broadcast only)
//   - regular kinds        -> SaveEvent (id-dedup; ErrDupEvent is a no-op)
//   - replaceable/addressable -> ReplaceEvent (coordinate-collapse: newest per
//     kind:pubkey:d wins, so cross-relay edits arriving with different ids
//     don't double up)
type publisher struct {
	store    eventstore.Store
	relay    *khatru.Relay
	onStored func(nostr.Event)

	errMu       sync.Mutex
	lastErrLog  time.Time // rate-limits the store-write-failed log
	lastSkipLog time.Time // rate-limits the too-large-to-store log
}

// Publish is the live path: store, then broadcast new events to clients.
func (p *publisher) Publish(_ context.Context, evt nostr.Event) error {
	stored, err := p.save(evt)
	if err != nil {
		return err
	}
	if stored {
		p.relay.BroadcastEvent(evt)
		p.count(evt)
	}
	return nil
}

// Store is the backfill path: persist without broadcasting (old events shouldn't
// appear to clients as new). Reports whether it was a new addition.
func (p *publisher) Store(evt nostr.Event) (bool, error) {
	stored, err := p.save(evt)
	if err == nil && stored {
		p.count(evt)
	}
	return stored, err
}

func (p *publisher) count(evt nostr.Event) {
	if p.onStored != nil {
		p.onStored(evt)
	}
}

// applyDeletion applies a NIP-09 kind:5 to the local store, removing each event it
// references (by e-tag id or a-tag coordinate) that is authored by the SAME pubkey
// as the deletion. torii's interactive delete paths (client wire writes via khatru,
// dashboard via PublishDeletion) already handle this; applyDeletion covers the
// aggregator path, where a member's kind:5 arrives by backfill.
func (p *publisher) applyDeletion(del nostr.Event) {
	// Collect target ids first, then delete: don't call DeleteEvent (a write) inside
	// a QueryEvents iterator (a read), matching the drain-then-delete pattern the GC
	// uses so a nested store lock can never bite.
	var toDelete []nostr.ID
	for _, tag := range del.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "e":
			id, err := nostr.IDFromHex(tag[1])
			if err != nil {
				continue
			}
			for ev := range p.store.QueryEvents(nostr.Filter{IDs: []nostr.ID{id}}, 1) {
				if ev.PubKey == del.PubKey { // only the author may delete their own event
					toDelete = append(toDelete, id)
				}
			}
		case "a":
			k, pk, d, ok := parseCoordinate(tag[1])
			if !ok || pk != del.PubKey {
				continue // only the coordinate's own author may delete it
			}
			for ev := range p.store.QueryEvents(nostr.Filter{
				Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{k}, Tags: nostr.TagMap{"d": []string{d}},
			}, 1) {
				if ev.CreatedAt <= del.CreatedAt { // a newer version published after the delete survives
					toDelete = append(toDelete, ev.ID)
				}
			}
		}
	}
	for _, id := range toDelete {
		_ = p.store.DeleteEvent(id)
	}
}

// parseCoordinate splits a NIP-01 addressable coordinate "kind:pubkey:d" into its
// parts (the d identifier may itself contain colons).
func parseCoordinate(s string) (nostr.Kind, nostr.PubKey, string, bool) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return 0, nostr.PubKey{}, "", false
	}
	k, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, nostr.PubKey{}, "", false
	}
	pk, err := nostr.PubKeyFromHex(parts[1])
	if err != nil {
		return 0, nostr.PubKey{}, "", false
	}
	return nostr.Kind(k), pk, parts[2], true
}

// save persists evt and reports whether it was a new addition to the store.
func (p *publisher) save(evt nostr.Event) (bool, error) {
	if !ingestAcceptable(evt) {
		// Pathological event from a source relay; drop it. A far-future timestamp is
		// dropped silently, but an event the store codec physically can't hold gets a
		// throttled log so the operator isn't left with the (misleading) disk/map-full
		// message it would otherwise trigger deep in the store.
		if !storableInCodec(&evt) {
			p.logUnstorable(&evt)
		}
		return false, nil
	}
	if evt.Kind == 5 {
		// NIP-09: an ingested deletion must actually remove the deleted event
		// locally, or a backfilled note the author deleted elsewhere resurrects.
		// Applied even on a dup kind:5, so a re-backfilled target gets re-removed.
		p.applyDeletion(evt)
	}
	switch {
	case evt.Kind.IsEphemeral():
		return false, nil
	case evt.Kind.IsRegular():
		err := p.store.SaveEvent(evt)
		if err == eventstore.ErrDupEvent {
			return false, nil
		}
		if err != nil {
			p.logStoreErr(err)
		}
		return err == nil, err
	default: // replaceable + addressable
		if _, err := p.store.ReplaceEvent(evt); err != nil {
			p.logStoreErr(err)
			return false, err
		}
		return true, nil
	}
}

// ingestAcceptable rejects pathological events pulled from source relays: a
// far-future timestamp (immortal, feed-pinning), or one the store codec can't
// encode. Ingested events bypass khatru's write policies, so this is the only guard
// on that path. Client writes go through khatru, not here.
func ingestAcceptable(evt nostr.Event) bool {
	if int64(evt.CreatedAt) > time.Now().Add(maxFutureSkew).Unix() {
		return false
	}
	return storableInCodec(&evt)
}

// storableInCodec reports whether the LMDB betterbinary codec can actually encode
// evt. That codec stores content and tag-item lengths as uint16 and tag-item counts
// as uint8, so anything past those limits fails at SaveEvent with "content is too
// large" (or similar). We reject it at the gate so it doesn't die deep in the store
// under the misleading disk/map-full log -- and it couldn't be stored either way.
// Raising these caps is an on-disk-format change (backlog / upstream betterbinary).
func storableInCodec(evt *nostr.Event) bool {
	if len(evt.Content) > betterbinary.MaxContentSize {
		return false
	}
	if len(evt.Tags) > betterbinary.MaxTagCount {
		return false
	}
	for _, tag := range evt.Tags {
		if len(tag) > betterbinary.MaxTagItemCount {
			return false
		}
		for _, item := range tag {
			if len(item) > betterbinary.MaxTagItemSize {
				return false
			}
		}
	}
	return true
}

// logStoreErr reports a store write failure (disk full, MDB_MAP_FULL, ...) at most
// once per interval, so a wedged store is visible to the operator instead of the
// relay silently dropping every event while looking healthy.
func (p *publisher) logStoreErr(err error) {
	now := time.Now()
	p.errMu.Lock()
	quiet := now.Sub(p.lastErrLog) < 30*time.Second
	if !quiet {
		p.lastErrLog = now
	}
	p.errMu.Unlock()
	if !quiet {
		log.Printf("store: WRITE FAILED, events are being dropped: %v (disk full or map full? raise map_size_gb / free disk)", err)
	}
}

// logUnstorable reports, at most once a minute, that an ingested event was skipped
// because it exceeds the store codec's fixed limits (chiefly content > 65535 bytes).
// Distinct from logStoreErr: this is a per-event format limit, not a wedged store,
// so it must not read as "disk full / raise map_size_gb".
func (p *publisher) logUnstorable(evt *nostr.Event) {
	now := time.Now()
	p.errMu.Lock()
	quiet := now.Sub(p.lastSkipLog) < time.Minute
	if !quiet {
		p.lastSkipLog = now
	}
	p.errMu.Unlock()
	if !quiet {
		log.Printf("ingest: skipped an event the store codec can't hold (content %d bytes, %d tags; codec caps content at %d); larger events can't be stored in this format",
			len(evt.Content), len(evt.Tags), betterbinary.MaxContentSize)
	}
}
