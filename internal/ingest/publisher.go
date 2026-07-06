package ingest

import (
	"context"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/khatru"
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
		return err == nil, err
	default: // replaceable + addressable
		if _, err := p.store.ReplaceEvent(evt); err != nil {
			return false, err
		}
		return true, nil
	}
}
