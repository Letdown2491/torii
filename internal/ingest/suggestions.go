package ingest

import (
	"context"
	"sort"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

// "Your circle also follows": the useful signal in the trust neighborhood. A node
// graph of a 20k-account web of trust is an unreadable hairball, but the accounts
// many of your follows follow (and you don't) are a genuine, actionable list of
// people to consider following. Computed from the same follow-of-follow tally,
// ranked by how many of your follows vouch.

const (
	maxSuggestScan  = 300  // follows sampled for the tally (bounds cost, like the old graph)
	maxFollowTags   = 5000 // p-tags read per kind:3; a follow list is third-party data
	minSuggestVouch = 2    // an account needs this many vouching follows to suggest
	maxSuggestKeep  = 40   // cache/resolve at most this many; matches what the UI shows
)

// Suggestion is one recommendation: an account followed by many of the member's
// follows but not by the member, with the voucher count that ranks it.
type Suggestion struct {
	Pubkey   string `json:"pubkey"`
	Npub     string `json:"npub"`
	Name     string `json:"name"`
	Vouchers int    `json:"vouchers"`
}

type suggestEntry struct {
	list []Suggestion
	at   time.Time
}

// suggestTTL caches the follow-of-follow tally, which reads up to maxSuggestScan
// kind:3s. The WoT tab reloads on every trust toggle, so without this a burst of
// blocks would re-run the whole tally each time.
const suggestTTL = 30 * time.Second

// CircleSuggestions ranks degree-2 accounts (followed by the member's follows, not
// by the member) by voucher count. Self-scoped, store-only, bounded, and memoized
// for suggestTTL. Excludes the member and anyone they have blocked. Note the tally
// reads e.follows, which only refreshes on the resolve cycle, so an account the
// member just followed via the keyless flow can linger here until the next resolve.
func (e *Engine) CircleSuggestions(member nostr.PubKey, limit int) []Suggestion {
	e.suggestMu.Lock()
	if c, ok := e.suggestCache[member]; ok && time.Since(c.at) < suggestTTL {
		e.suggestMu.Unlock()
		return clampSuggest(c.list, limit)
	}
	e.suggestMu.Unlock()

	full := e.scanSuggestions(member)

	e.suggestMu.Lock()
	if e.suggestCache == nil {
		e.suggestCache = map[nostr.PubKey]suggestEntry{}
	}
	e.suggestCache[member] = suggestEntry{list: full, at: time.Now()}
	e.suggestMu.Unlock()
	return clampSuggest(full, limit)
}

func clampSuggest(s []Suggestion, limit int) []Suggestion {
	if limit > 0 && len(s) > limit {
		return s[:limit]
	}
	return s
}

// scanSuggestions does the actual follow-of-follow tally (uncached).
func (e *Engine) scanSuggestions(member nostr.PubKey) []Suggestion {
	e.followMu.RLock()
	d1set := e.follows[member]
	deg1 := make([]nostr.PubKey, 0, len(d1set))
	for pk := range d1set {
		if pk != member {
			deg1 = append(deg1, pk)
		}
	}
	e.followMu.RUnlock()
	if len(deg1) == 0 {
		return nil
	}
	// Bound the sampled follow set deterministically so the tally can't blow up.
	sort.Slice(deg1, func(i, j int) bool { return deg1[i].Hex() < deg1[j].Hex() })
	if len(deg1) > maxSuggestScan {
		deg1 = deg1[:maxSuggestScan]
	}
	isD1 := make(map[nostr.PubKey]bool, len(deg1))
	for _, pk := range deg1 {
		isD1[pk] = true
	}

	// One store query for all follow lists; count how many follows follow each
	// degree-2 account. The per-event p-tag cap guards against a huge kind:3.
	vouch := make(map[nostr.PubKey]int)
	seen := make(map[nostr.PubKey]bool, len(deg1))
	for ev := range e.store.QueryEvents(nostr.Filter{Authors: deg1, Kinds: []nostr.Kind{3}}, len(deg1)*2) {
		if seen[ev.PubKey] {
			continue
		}
		seen[ev.PubKey] = true
		for n, t := range ev.Tags {
			if n >= maxFollowTags {
				break // bound total iteration: a kind:3 is third-party data of any size
			}
			if len(t) < 2 || t[0] != "p" {
				continue
			}
			if pk, err := nostr.PubKeyFromHex(t[1]); err == nil && pk != member && !isD1[pk] {
				vouch[pk]++
			}
		}
	}

	ts := e.trustFor(member)
	out := make([]Suggestion, 0, len(vouch))
	for pk, v := range vouch {
		if v < minSuggestVouch {
			continue
		}
		if ts != nil {
			if _, blocked := ts.block[pk]; blocked {
				continue // don't suggest someone you've deliberately blocked
			}
		}
		out = append(out, Suggestion{Pubkey: pk.Hex(), Vouchers: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Vouchers != out[j].Vouchers {
			return out[i].Vouchers > out[j].Vouchers
		}
		return out[i].Pubkey < out[j].Pubkey // stable ordering for equal vouch
	})
	if len(out) > maxSuggestKeep {
		out = out[:maxSuggestKeep] // only resolve names for the top slice we might show
	}

	pks := make([]nostr.PubKey, 0, len(out))
	for _, s := range out {
		if pk, err := nostr.PubKeyFromHex(s.Pubkey); err == nil {
			pks = append(pks, pk)
		}
	}
	cards := e.ProfileCards(pks)
	for i := range out {
		if pk, err := nostr.PubKeyFromHex(out[i].Pubkey); err == nil {
			out[i].Npub = nip19.EncodeNpub(pk)
			out[i].Name = cards[pk].Name
		}
	}
	e.resolveNames(out) // fetch kind:0 for the ones the store didn't have
	return out
}

// resolveNames fills empty display names by fetching kind:0 over the network,
// bounded by concurrency and its own deadline. Suggested accounts are degree-2, so
// torii often hasn't ingested their profile; a name makes the list legible.
// FetchProfileMetadata persists what it finds, so later loads are store-only. Its
// context is detached from the request on purpose: a client disconnect must not
// abort in-flight fetches (they still populate the cache) nor let the SDK negative-
// cache a blank profile globally. Each goroutine writes a distinct slice index.
func (e *Engine) resolveNames(out []Suggestion) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	for i := range out {
		if out[i].Name != "" {
			continue
		}
		pk, err := nostr.PubKeyFromHex(out[i].Pubkey)
		if err != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, pk nostr.PubKey) {
			defer wg.Done()
			defer func() { <-sem }()
			pm := e.sys.FetchProfileMetadata(ctx, pk)
			if pm.Name != "" {
				out[i].Name = pm.Name
			} else {
				out[i].Name = pm.DisplayName
			}
		}(i, pk)
	}
	wg.Wait()
}
