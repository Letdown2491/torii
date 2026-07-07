package ingest

import (
	"sort"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/sdk"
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
		m, err := sdk.ParseMetadata(ev)
		if err != nil {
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

type filteredEntry struct {
	senders []SenderCount
	at      time.Time
}

// filteredTTL caches the (bounded but still full-inbox) filtered-sender scan so a
// burst of trust toggles, each of which re-fetches /api/trust, doesn't re-scan the
// store every time.
const filteredTTL = 20 * time.Second

// FilteredSenders returns the accounts whose notifications the member's web-of-trust
// filter is currently hiding, busiest first (ties broken by most recent). limit<=0
// returns the full list; a positive limit truncates. Self-scoped, store-only, and
// memoized for filteredTTL. Returns nil when filtering is off.
func (e *Engine) FilteredSenders(member nostr.PubKey, limit int) []SenderCount {
	if !e.conf().WoTInboxEnabled() {
		return nil
	}
	e.filteredMu.Lock()
	if c, ok := e.filteredCache[member]; ok && time.Since(c.at) < filteredTTL {
		e.filteredMu.Unlock()
		return clampSenders(c.senders, limit)
	}
	e.filteredMu.Unlock()

	full := e.scanFilteredSenders(member)

	e.filteredMu.Lock()
	if e.filteredCache == nil {
		e.filteredCache = map[nostr.PubKey]filteredEntry{}
	}
	e.filteredCache[member] = filteredEntry{senders: full, at: time.Now()}
	e.filteredMu.Unlock()
	return clampSenders(full, limit)
}

func clampSenders(s []SenderCount, limit int) []SenderCount {
	if limit > 0 && len(s) > limit {
		return s[:limit]
	}
	return s
}

// scanFilteredSenders does the actual store scan (bounded by maxCountScan), grouping
// the member's WoT-hidden inbox by author and resolving names.
func (e *Engine) scanFilteredSenders(member nostr.PubKey) []SenderCount {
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
		if e.repliesToOwnNote(member, &ev) {
			continue // a direct reply to the member's own note is shown, not held back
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
			a.sample = sample(ev.Content, 140)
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
	return out
}

// sample truncates content to at most n runes without allocating a rune slice for
// short strings (the common case).
func sample(s string, n int) string {
	if len(s) <= n { // bytes <= n implies runes <= n
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
