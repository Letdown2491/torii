package ingest

import (
	"context"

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

// save persists evt and reports whether it was a new addition to the store.
func (p *publisher) save(evt nostr.Event) (bool, error) {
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
