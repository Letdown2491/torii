package ingest

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"fiatjaf.com/nostr"
)

// PublishDeletion applies a member's signed NIP-09 deletion: it records the
// tombstone, removes the referenced events from the local store (only those the
// member actually authored — deletions are author-only), and blasts the kind:5
// to the member's write relays so the deletion propagates to the network.
func (e *Engine) PublishDeletion(ctx context.Context, del nostr.Event) (deleted int, ok, failed []string) {
	_ = e.store.SaveEvent(del) // keep the tombstone

	for tag := range del.Tags.FindAll("e") {
		if len(tag) < 2 {
			continue
		}
		id, err := nostr.IDFromHex(tag[1])
		if err != nil {
			continue
		}
		for target := range e.store.QueryEvents(nostr.Filter{IDs: []nostr.ID{id}}, 1) {
			if target.PubKey == del.PubKey { // author-only — never delete someone else's event
				if e.store.DeleteEvent(id) == nil {
					deleted++
				}
			}
		}
	}

	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	relays := e.declaredWriteRelays(pctx, del.PubKey)
	ok, failed = e.publishAll(pctx, relays, del)
	return deleted, ok, failed
}

// maxDismissedPerMember bounds a member's dismissed-inbox set so it can't grow
// without limit (each dismiss rewrites the file, so this also bounds that cost).
const maxDismissedPerMember = 5000

// DismissInbox hides an event from a member's inbox view without deleting it from
// the store (it may still belong to another member's inbox or feed — isolation).
// Persisted per-member and applied as a display filter in EventPage. Caller must
// pass a validated event id.
func (e *Engine) DismissInbox(member nostr.PubKey, id string) {
	mh := member.Hex()
	e.dismissMu.Lock()
	if e.dismissed == nil {
		e.dismissed = map[string]map[string]bool{}
	}
	if e.dismissed[mh] == nil {
		e.dismissed[mh] = map[string]bool{}
	}
	if _, exists := e.dismissed[mh][id]; !exists && len(e.dismissed[mh]) >= maxDismissedPerMember {
		e.dismissMu.Unlock()
		return // cap reached — ignore further dismissals rather than grow unbounded
	}
	e.dismissed[mh][id] = true
	e.dismissMu.Unlock()
	e.saveDismissed()
}

func (e *Engine) dismissedBy(memberHex, id string) bool {
	e.dismissMu.RLock()
	defer e.dismissMu.RUnlock()
	m := e.dismissed[memberHex]
	return m != nil && m[id]
}

func loadDismissed(path string) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (e *Engine) saveDismissed() {
	e.dismissMu.RLock()
	b, err := json.Marshal(e.dismissed)
	e.dismissMu.RUnlock()
	if err == nil {
		writeFileAtomic(e.dismissPath, b)
	}
}

// writeFileAtomic writes b to path via a temp file + rename (best-effort). No-op
// on an empty path. Callers marshal under their own locking, then hand off here.
func writeFileAtomic(path string, b []byte) {
	if path == "" {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}
