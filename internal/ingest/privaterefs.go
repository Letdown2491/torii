package ingest

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"fiatjaf.com/nostr"
)

// privRefs holds the e/a tags decrypted from a member's private (NIP-51 encrypted)
// lists. torii is keyless and can't decrypt these, so the dashboard (which has the
// member's NIP-07 signer) decrypts and submits them; persisting the set lets
// retention protect the referenced events and survives restarts. Stored as tags
// (not bare ids) so relay hints are kept for fetching.
type privRefs struct {
	Tags []nostr.Tag `json:"tags"`
}

// maxPrivRefsPerMember bounds a member's private-ref set (each update rewrites the
// file, so this also bounds that cost).
const maxPrivRefsPerMember = 20000

// SetPrivateRefs replaces member's private-list reference set with the e/a tags the
// dashboard decrypted, persists it, and hydrates the referenced items. Replace (not
// merge), so removing a private bookmark drops it from protection on the next sync.
func (e *Engine) SetPrivateRefs(member nostr.PubKey, tags []nostr.Tag) {
	kept := make([]nostr.Tag, 0, len(tags))
	seen := make(map[string]bool, len(tags))
	for _, t := range tags {
		if len(t) < 2 || (t[0] != "e" && t[0] != "a") {
			continue // only event / addressable references are hydratable
		}
		key := t[0] + t[1]
		if seen[key] {
			continue
		}
		seen[key] = true
		kept = append(kept, t)
		if len(kept) >= maxPrivRefsPerMember {
			break
		}
	}

	e.privMu.Lock()
	if e.priv == nil {
		e.priv = map[string]privRefs{}
	}
	e.priv[member.Hex()] = privRefs{Tags: kept}
	e.privMu.Unlock()
	e.savePrivRefs()

	if ptrs := pointersFromTags(kept); len(ptrs) > 0 {
		go e.hydratePointers(ptrs)
	}
}

// ProtectedIDs returns the union of every member's private-list event ids, for
// retention (so privately-listed notes aren't age-pruned). Addressable (a) targets
// are replaceable and never age-pruned, so only e refs are included.
func (e *Engine) ProtectedIDs() map[nostr.ID]bool {
	e.privMu.RLock()
	defer e.privMu.RUnlock()
	out := make(map[nostr.ID]bool)
	for _, refs := range e.priv {
		for _, t := range refs.Tags {
			if len(t) >= 2 && t[0] == "e" {
				if id, err := nostr.IDFromHex(t[1]); err == nil {
					out[id] = true
				}
			}
		}
	}
	// Comments backfilled onto members' own addressable content are kept as long as
	// the content, so exempt them from the age prune too.
	e.protMu.RLock()
	for _, set := range e.protComments {
		for h := range set {
			if id, err := nostr.IDFromHex(h); err == nil {
				out[id] = true
			}
		}
	}
	e.protMu.RUnlock()
	return out
}

func pointersFromTags(tags []nostr.Tag) []nostr.Pointer {
	ptrs := make([]nostr.Pointer, 0, len(tags))
	for _, t := range tags {
		if p, ok := pointerFromTag(t); ok {
			ptrs = append(ptrs, p)
		}
	}
	return ptrs
}

// hydratePointers fetches a batch of referenced pointers into the store, bounded by
// the engine-wide hydrateSem so many concurrent syncs can't multiply outbound fan-
// out. Best-effort back-fill of missing items (resolvePointer checks the store
// first and dedups).
func (e *Engine) hydratePointers(ptrs []nostr.Pointer) {
	defer e.recovered("hydratePointers")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	for _, ptr := range ptrs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		e.hydrateSem <- struct{}{}
		go func(p nostr.Pointer) {
			defer e.recovered("hydratePointer")
			defer wg.Done()
			defer func() { <-e.hydrateSem }()
			e.resolvePointer(ctx, p)
		}(ptr)
	}
	wg.Wait()
}

// hydrateAllPrivateRefs re-hydrates every member's persisted private refs, so a
// restart back-fills them without waiting for the next dashboard sync.
func (e *Engine) hydrateAllPrivateRefs() {
	e.privMu.RLock()
	var ptrs []nostr.Pointer
	for _, refs := range e.priv {
		ptrs = append(ptrs, pointersFromTags(refs.Tags)...)
	}
	e.privMu.RUnlock()
	if len(ptrs) > 0 {
		e.hydratePointers(ptrs)
	}
}

func loadPrivRefs(path string) map[string]privRefs {
	m := map[string]privRefs{}
	loadJSONFile(path, &m)
	return m
}

func (e *Engine) savePrivRefs() {
	e.privMu.RLock()
	snap := make(map[string]privRefs, len(e.priv))
	for k, v := range e.priv {
		snap[k] = v
	}
	e.privMu.RUnlock()
	// Marshal the snapshot outside the lock (a maxed set is multi-MB).
	if b, err := json.Marshal(snap); err == nil {
		writeFileAtomic(e.privPath, b)
	}
}
