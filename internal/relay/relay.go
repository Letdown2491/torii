// Package relay builds the khatru relay surface (NIP-01/11/42) from config.
package relay

import (
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/eventstore/codec/betterbinary"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip11"

	"torii/internal/config"
)

// Version is reported in the NIP-11 document.
const Version = "0.35.1"

// New constructs the relay: NIP-11 info, storage wiring, and access control.
//
// Reads, counts, and writes are all NIP-42 AUTH-gated to the member allowlist
// (see the OnRequest/OnCount/OnEvent wiring below), and the NIP-11 document
// advertises the private, auth-required posture.
func New(cfg *config.Config, store eventstore.Store) (*khatru.Relay, *Access) {
	relay := khatru.NewRelay()

	relay.Info.Name = cfg.RelayInfo.Name
	relay.Info.Description = cfg.RelayInfo.Description
	relay.Info.Icon = cfg.RelayInfo.Icon
	relay.Info.Contact = cfg.RelayInfo.Contact
	relay.Info.Software = "https://github.com/Letdown2491/torii"
	relay.Info.Version = Version
	// Advertise what the relay actually serves to clients: core (1), deletes (9),
	// info (11), expiration (40), auth (42), COUNT (45), protected (70), negentropy
	// (77). NIP-86 (management) is appended by wireManagement. NIP-50 (search) and
	// NIP-67 (completeness) are intentionally absent — unimplemented / blocked upstream.
	relay.Info.SupportedNIPs = []any{1, 9, 11, 40, 42, 45, 70, 77}
	// Advertise the private posture: auth required to read, writes restricted.
	// This is a read-aggregator, not a public write target, so it should never be
	// listed in anyone's kind:10002.
	relay.Info.Limitation = &nip11.RelayLimitationDocument{
		AuthRequired:     true,
		RestrictedWrites: true,
		MaxLimit:         cfg.MaxQueryLimit,
		// The LMDB betterbinary codec stores content length as a uint16, so an event
		// with content past this can't be persisted; advertise it so clients don't
		// publish something that would be rejected at the store.
		MaxContentLength: betterbinary.MaxContentSize,
	}

	if cfg.ServiceURL != "" {
		relay.ServiceURL = cfg.ServiceURL
	}

	// Wire storage. UseEventstore routes replaceable (0,3,1xxxx) and addressable
	// (3xxxx) kinds through store.ReplaceEvent, giving coordinate-collapse
	// (kind:pubkey:d, newest wins) for events written through the relay.
	relay.UseEventstore(store, cfg.MaxQueryLimit)

	// Access control: NIP-42 AUTH gated to the trusted-group allowlist.
	// Reads, counts, and writes are all gated so no query or COUNT metadata
	// leaks to unauthenticated or non-member connections.
	acc := NewAccess(cfg.AllowedReaders())
	relay.OnRequest = readGate(acc)
	relay.OnCount = readGate(acc)
	relay.OnEvent = writeGate(acc)

	// Offer NIP-77 negentropy reconciliation to clients (auto-advertised in
	// NIP-11). khatru routes NEG-OPEN through OnRequest, so it inherits the same
	// AUTH + allowlist gate as REQ — no unauthenticated set reconciliation.
	relay.Negentropy = true

	// The operational dashboard is mounted on relay.Router() by main once the
	// ingestion engine (which supplies live profiler stats) exists.

	return relay, acc
}
