package relay

import (
	"sync"

	"fiatjaf.com/nostr"
)

// Access is the live allowlist of member pubkeys permitted to read via NIP-42.
// It's swapped atomically on settings reload so membership changes take effect
// without a restart.
type Access struct {
	mu      sync.RWMutex
	allowed map[nostr.PubKey]bool
}

// NewAccess creates an allowlist from the given set.
func NewAccess(m map[nostr.PubKey]bool) *Access { return &Access{allowed: m} }

// Set replaces the allowlist.
func (a *Access) Set(m map[nostr.PubKey]bool) {
	a.mu.Lock()
	a.allowed = m
	a.mu.Unlock()
}

func (a *Access) allows(pk nostr.PubKey) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.allowed[pk]
}

// Allows reports whether pk is a member (exported for NIP-86 gating).
func (a *Access) Allows(pk nostr.PubKey) bool { return a.allows(pk) }
