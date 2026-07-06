package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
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
	relays := e.writeRelays(pctx, del.PubKey)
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
	loadJSONFile(path, &m)
	return m
}

// loadJSONFile reads a JSON state file into dst. A missing file is normal (empty
// state). A present-but-corrupt file is logged loudly rather than silently reset:
// for the protection sets (private-list refs, kept comments) a silent reset can let
// the next GC prune something that should have been kept, so the operator needs a
// signal. The corrupt file is left in place (a later save overwrites it).
func loadJSONFile(path string, dst any) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if err := json.Unmarshal(b, dst); err != nil {
		log.Printf("state: %s is corrupt and is being ignored (%v); it will be overwritten on the next save", path, err)
	}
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
// writeFileAtomic writes b to path via a UNIQUE temp file + rename, so two
// concurrent writers (different members saving state at once) can't interleave into
// a shared ".tmp" and corrupt it. Failures are logged, not swallowed: a read-only
// or full data dir would otherwise silently stop persisting dashboard state.
func writeFileAtomic(path string, b []byte) {
	if path == "" {
		return
	}
	dir, base := filepath.Split(path)
	f, err := os.CreateTemp(dir, base+".*.tmp")
	if err != nil {
		log.Printf("state: cannot write %s: %v", path, err)
		return
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	serr := f.Sync() // flush to disk before the rename, so a crash can't leave a torn/zero-length file
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmp)
		log.Printf("state: cannot write %s: %v", path, cmp.Or(werr, serr, cerr))
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		log.Printf("state: cannot persist %s: %v", path, err)
		return
	}
	// fsync the directory so the rename itself is durable across a power loss.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
