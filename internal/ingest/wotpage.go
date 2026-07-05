package ingest

import (
	"encoding/json"
	"sort"

	"fiatjaf.com/nostr"
)

// Backing data for the WoT page: display names pulled straight from the store
// (no network, so a list of hundreds is cheap) and the filtered inbox grouped by
// sender for per-account triage. Real profile pictures are deliberately not
// resolved here: torii proxies each one through itself, so fetching dozens at
// once would be a fetch storm. The page shows a name plus a deterministic chip.

// ProfileCard is the minimal display identity for one pubkey.
type ProfileCard struct {
	Name    string `json:"name"`
	Picture string `json:"picture"`
}

type kind0Content struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Picture     string `json:"picture"`
}

// ProfileCards resolves display names for a batch of pubkeys from the newest
// kind:0 already in the store. Store-only on purpose: it never blocks on the
// network, so a WoT page with many nodes stays fast; unknown accounts simply come
// back with an empty name and the UI falls back to a short key.
func (e *Engine) ProfileCards(pks []nostr.PubKey) map[nostr.PubKey]ProfileCard {
	out := make(map[nostr.PubKey]ProfileCard, len(pks))
	if len(pks) == 0 {
		return out
	}
	// One query for all authors; QueryEvents yields newest-first, so the first
	// kind:0 seen per author is the current one.
	for ev := range e.store.QueryEvents(nostr.Filter{Authors: pks, Kinds: []nostr.Kind{0}}, len(pks)*4) {
		if _, done := out[ev.PubKey]; done {
			continue
		}
		var m kind0Content
		if err := json.Unmarshal([]byte(ev.Content), &m); err != nil {
			out[ev.PubKey] = ProfileCard{}
			continue
		}
		name := m.Name
		if name == "" {
			name = m.DisplayName
		}
		out[ev.PubKey] = ProfileCard{Name: name, Picture: m.Picture}
	}
	return out
}

// SenderCount aggregates the inbox events one account had hidden from a member's
// web-of-trust view: how many, when last, and a sample, so the WoT page can offer
// per-sender triage (allow/block a whole account) instead of one item at a time.
type SenderCount struct {
	Pubkey string `json:"pubkey"`
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Last   int64  `json:"last"`
	Kind   int    `json:"kind"`
	Sample string `json:"sample"`
}

// FilteredSenders scans a member's inbox for events the web-of-trust filter is
// currently hiding, groups them by author, and returns the busiest senders first
// (ties broken by most recent). Self-scoped and bounded by maxCountScan so a large
// inbox can't stall the page. Returns nil when filtering is off.
func (e *Engine) FilteredSenders(member nostr.PubKey, limit int) []SenderCount {
	if !e.conf().WoTInboxEnabled() {
		return nil
	}
	wotFilter := e.wotFor(member)
	e.followMu.RLock()
	wotFollows := e.follows[member]
	e.followMu.RUnlock()
	ts := e.trustFor(member)

	filter := nostr.Filter{Tags: nostr.TagMap{"p": []string{member.Hex()}}, Kinds: inboxKinds}
	memberHex := member.Hex()
	type agg struct {
		count  int
		last   int64
		kind   int
		sample string
	}
	byAuthor := make(map[nostr.PubKey]*agg)
	for ev := range e.store.QueryEvents(filter, maxCountScan) {
		if e.dismissedBy(memberHex, ev.ID.Hex()) {
			continue
		}
		if !wotFiltered(member, ev.PubKey, wotFollows, wotFilter, ts) {
			continue // in trust, or already decided via allow/block
		}
		a := byAuthor[ev.PubKey]
		if a == nil {
			a = &agg{}
			byAuthor[ev.PubKey] = a
		}
		a.count++
		if int64(ev.CreatedAt) > a.last {
			a.last = int64(ev.CreatedAt)
			a.kind = int(ev.Kind)
			s := ev.Content
			if r := []rune(s); len(r) > 140 {
				s = string(r[:140])
			}
			a.sample = s
		}
	}

	authors := make([]nostr.PubKey, 0, len(byAuthor))
	for pk := range byAuthor {
		authors = append(authors, pk)
	}
	names := e.ProfileCards(authors)
	out := make([]SenderCount, 0, len(byAuthor))
	for pk, a := range byAuthor {
		out = append(out, SenderCount{
			Pubkey: pk.Hex(), Name: names[pk].Name, Count: a.count,
			Last: a.last, Kind: a.kind, Sample: a.sample,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Last > out[j].Last
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
