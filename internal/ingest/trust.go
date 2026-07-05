package ingest

import (
	"encoding/json"
	"os"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/sdk"
)

// Manual trust overrides refine the web-of-trust inbox filter per member: an
// allowed pubkey is always shown (rescues a legit account the graph missed), a
// blocked pubkey is always hidden (kills a false positive, or someone in your WoT
// you're done hearing from). Overrides only take effect while wot_inbox is on, so
// the Trust tab is a companion to the filter. Persisted per-member.

// trustSet is one member's overrides, held as maps for O(1) query-time lookup.
type trustSet struct {
	allow map[nostr.PubKey]struct{}
	block map[nostr.PubKey]struct{}
}

// trustJSON is the on-disk form (hex pubkey lists).
type trustJSON struct {
	Allow []string `json:"allow"`
	Block []string `json:"block"`
}

// maxTrustPerMember bounds each list so the file can't grow without limit.
const maxTrustPerMember = 5000

// TrustOverrides returns member's allow/block lists as hex pubkeys, for the
// dashboard Trust tab.
func (e *Engine) TrustOverrides(member nostr.PubKey) (allow, block []string) {
	e.trustMu.RLock()
	defer e.trustMu.RUnlock()
	ts := e.trust[member.Hex()]
	if ts == nil {
		return nil, nil
	}
	for pk := range ts.allow {
		allow = append(allow, pk.Hex())
	}
	for pk := range ts.block {
		block = append(block, pk.Hex())
	}
	return allow, block
}

// SetTrust sets the override for target on member's list: mode "allow", "block",
// or "clear". Copy-on-write so a query holding a trustFor snapshot is unaffected.
// Returns false (leaving the lists unchanged) when a full list can't take the new
// entry, so the caller can report it instead of silently dropping.
func (e *Engine) SetTrust(member, target nostr.PubKey, mode string) bool {
	e.trustMu.Lock()
	if e.trust == nil {
		e.trust = map[string]*trustSet{}
	}
	old := e.trust[member.Hex()]
	next := &trustSet{allow: map[nostr.PubKey]struct{}{}, block: map[nostr.PubKey]struct{}{}}
	if old != nil {
		for pk := range old.allow {
			next.allow[pk] = struct{}{}
		}
		for pk := range old.block {
			next.block[pk] = struct{}{}
		}
	}
	ok := true
	switch mode {
	case "allow":
		if _, has := next.allow[target]; !has && len(next.allow) >= maxTrustPerMember {
			ok = false
		} else {
			delete(next.block, target)
			next.allow[target] = struct{}{}
		}
	case "block":
		if _, has := next.block[target]; !has && len(next.block) >= maxTrustPerMember {
			ok = false
		} else {
			delete(next.allow, target)
			next.block[target] = struct{}{}
		}
	case "clear":
		delete(next.allow, target)
		delete(next.block, target)
	default:
		ok = false
	}
	if ok {
		e.trust[member.Hex()] = next
	}
	e.trustMu.Unlock()
	if ok {
		e.saveTrust()
	}
	return ok
}

// trustFor snapshots a member's overrides for a query (nil if none). Safe to hold
// across the query since SetTrust replaces rather than mutates.
func (e *Engine) trustFor(member nostr.PubKey) *trustSet {
	e.trustMu.RLock()
	defer e.trustMu.RUnlock()
	return e.trust[member.Hex()]
}

// inboxHidden decides whether an inbox event from author is hidden from member,
// combining the manual overrides with the web-of-trust filter. The caller applies
// this only when wot_inbox is on and the event is an inbox kind. Precedence: block
// wins, otherwise it's exactly wotFiltered (allow, then follow, then WoT).
func inboxHidden(member, author nostr.PubKey, fs map[nostr.PubKey]struct{}, wf sdk.WotXorFilter, ts *trustSet) bool {
	if ts != nil {
		if _, ok := ts.block[author]; ok {
			return true
		}
	}
	return wotFiltered(member, author, fs, wf, ts)
}

// wotFiltered reports whether an inbox event is hidden by the WoT graph AND the
// member hasn't already decided it (not allowed, not blocked, not a follow). These
// are the review candidates the Trust tab lists for allow/block. Caller applies it
// only when wot_inbox is on and the event is an inbox kind.
func wotFiltered(member, author nostr.PubKey, fs map[nostr.PubKey]struct{}, wf sdk.WotXorFilter, ts *trustSet) bool {
	if author == member {
		return false
	}
	if ts != nil {
		if _, ok := ts.block[author]; ok {
			return false
		}
		if _, ok := ts.allow[author]; ok {
			return false
		}
	}
	if _, follow := fs[author]; follow {
		return false
	}
	if wf.Items == 0 {
		return false
	}
	return !wf.Contains(author)
}

func loadTrust(path string) map[string]*trustSet {
	out := map[string]*trustSet{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var raw map[string]trustJSON
	if json.Unmarshal(b, &raw) != nil {
		return out
	}
	for mh, tj := range raw {
		if _, err := nostr.PubKeyFromHex(mh); err != nil {
			continue // skip a garbage / hand-edited member key
		}
		ts := &trustSet{allow: map[nostr.PubKey]struct{}{}, block: map[nostr.PubKey]struct{}{}}
		for _, h := range tj.Allow {
			if pk, err := nostr.PubKeyFromHex(h); err == nil {
				ts.allow[pk] = struct{}{}
			}
		}
		for _, h := range tj.Block {
			if pk, err := nostr.PubKeyFromHex(h); err == nil {
				ts.block[pk] = struct{}{}
			}
		}
		out[mh] = ts
	}
	return out
}

// saveTrust snapshots the overrides under a read lock, then marshals and writes
// outside it (matching savePrivRefs/saveDismissed) so file I/O doesn't hold the
// lock the query hot path reads under.
func (e *Engine) saveTrust() {
	e.trustMu.RLock()
	raw := make(map[string]trustJSON, len(e.trust))
	for mh, ts := range e.trust {
		var tj trustJSON
		for pk := range ts.allow {
			tj.Allow = append(tj.Allow, pk.Hex())
		}
		for pk := range ts.block {
			tj.Block = append(tj.Block, pk.Hex())
		}
		raw[mh] = tj
	}
	e.trustMu.RUnlock()
	if b, err := json.Marshal(raw); err == nil {
		writeFileAtomic(e.trustPath, b)
	}
}
