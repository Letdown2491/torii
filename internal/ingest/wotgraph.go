package ingest

import (
	"sort"

	"fiatjaf.com/nostr"
)

// The WoT constellation: a bounded graph of a member's trust neighborhood, drawn
// from the follow lists already in the store. The web-of-trust filter itself is a
// probabilistic membership set (a binary XOR filter) that can't be enumerated, so
// the edges come from raw kind:3s instead: you -> your follows, follows -> each
// other, and follows -> notable degree-2 accounts. Filtered senders (the accounts
// outside your trust that are pinging you) ride along as marked, edgeless nodes so
// you can see and triage them in the same view.

// Bounds. A force layout stays legible into the low hundreds of nodes; past that
// it is a hairball, so we cap each tier and report how many were dropped.
const (
	maxGraphDeg1     = 300  // your follows (bounded up front so the tally can't blow up)
	maxGraphBridges  = 120  // degree-2 accounts, strongest bridges first
	maxGraphFiltered = 60   // filtered senders shown as outside nodes
	minBridgeVouch   = 2    // a degree-2 node needs this many vouching follows to show
	maxFollowTags    = 5000 // p-tags read per kind:3; a follow list is third-party data
)

// GraphNode is one account in the constellation. Deg is 0 for the member, 1 for a
// follow, 2 for a bridge (a degree-2 account vouched for by follows), and -1 for a
// filtered sender (outside the web of trust). Vouchers is how many of the member's
// follows follow this node (drives node size); Filtered is how many of the
// member's notifications this account had hidden.
type GraphNode struct {
	Pubkey   string `json:"pubkey"`
	Name     string `json:"name"`
	Deg      int    `json:"deg"`
	Vouchers int    `json:"vouchers"`
	Filtered int    `json:"filtered"`
	Trust    string `json:"trust,omitempty"` // "allow" | "block"
}

// GraphEdge connects two nodes by their index in the Nodes slice.
type GraphEdge struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// WoTGraph is the whole bounded neighborhood plus a count of what the caps dropped.
type WoTGraph struct {
	Nodes   []GraphNode `json:"nodes"`
	Edges   []GraphEdge `json:"edges"`
	Omitted int         `json:"omitted"`
}

// WoTGraph builds the member's bounded trust constellation. Self-scoped and
// store-only (no network): it reads the member's follows from memory and each
// follow's kind:3 from the store, so it is safe to compute on a dashboard request.
func (e *Engine) WoTGraph(member nostr.PubKey) WoTGraph {
	e.followMu.RLock()
	d1set := e.follows[member]
	deg1 := make([]nostr.PubKey, 0, len(d1set))
	for pk := range d1set {
		if pk != member {
			deg1 = append(deg1, pk)
		}
	}
	e.followMu.RUnlock()

	// Bound the follow set up front (deterministically, by hex) so the whole tally
	// below is bounded no matter how many accounts the member follows.
	sort.Slice(deg1, func(i, j int) bool { return deg1[i].Hex() < deg1[j].Hex() })
	omitted := 0
	if len(deg1) > maxGraphDeg1 {
		omitted += len(deg1) - maxGraphDeg1
		deg1 = deg1[:maxGraphDeg1]
	}

	isD1 := make(map[nostr.PubKey]bool, len(deg1))
	for _, pk := range deg1 {
		isD1[pk] = true
	}

	// Each follow's follow list, newest kind:3 per author, in one store query. The
	// per-event p-tag cap keeps a single hostile or huge kind:3 from blowing up the
	// tally: a follow list is third-party data with no size guarantee.
	followList := make(map[nostr.PubKey][]nostr.PubKey, len(deg1))
	if len(deg1) > 0 {
		seen := make(map[nostr.PubKey]bool, len(deg1))
		for ev := range e.store.QueryEvents(nostr.Filter{Authors: deg1, Kinds: []nostr.Kind{3}}, len(deg1)*2) {
			if seen[ev.PubKey] {
				continue // already have this author's newest
			}
			seen[ev.PubKey] = true
			fl := make([]nostr.PubKey, 0, 64)
			for _, t := range ev.Tags {
				if len(t) < 2 || t[0] != "p" {
					continue
				}
				if pk, err := nostr.PubKeyFromHex(t[1]); err == nil {
					fl = append(fl, pk)
				}
				if len(fl) >= maxFollowTags {
					break
				}
			}
			followList[ev.PubKey] = fl
		}
	}

	// How many of the member's follows follow each degree-2 account (drives node
	// size and bridge selection).
	vouch := make(map[nostr.PubKey]int)
	for _, f := range deg1 {
		for _, t := range followList[f] {
			if t == member || isD1[t] {
				continue
			}
			vouch[t]++
		}
	}

	// Pick the strongest bridges (degree-2 accounts vouched for by >= minBridgeVouch
	// follows), highest voucher count first.
	bridges := make([]nostr.PubKey, 0, len(vouch))
	for pk, v := range vouch {
		if v >= minBridgeVouch {
			bridges = append(bridges, pk)
		}
	}
	sort.Slice(bridges, func(i, j int) bool { return vouch[bridges[i]] > vouch[bridges[j]] })
	if len(bridges) > maxGraphBridges {
		omitted += len(bridges) - maxGraphBridges
		bridges = bridges[:maxGraphBridges]
	}

	// Filtered senders (accounts outside trust that are pinging you). The full list
	// is cached; take the top maxGraphFiltered and count the rest as omitted so the
	// "N more not shown" note is honest.
	filtered := e.FilteredSenders(member, 0)
	if len(filtered) > maxGraphFiltered {
		omitted += len(filtered) - maxGraphFiltered
		filtered = filtered[:maxGraphFiltered]
	}

	// Assemble nodes with a stable pubkey -> index map.
	idx := make(map[nostr.PubKey]int)
	g := WoTGraph{Omitted: omitted}
	add := func(pk nostr.PubKey, deg int) int {
		if i, ok := idx[pk]; ok {
			return i
		}
		i := len(g.Nodes)
		idx[pk] = i
		g.Nodes = append(g.Nodes, GraphNode{Pubkey: pk.Hex(), Deg: deg, Vouchers: vouch[pk]})
		return i
	}
	add(member, 0)
	for _, pk := range deg1 {
		add(pk, 1)
	}
	for _, pk := range bridges {
		add(pk, 2)
	}
	for _, s := range filtered {
		pk, err := nostr.PubKeyFromHex(s.Pubkey)
		if err != nil {
			continue
		}
		i, ok := idx[pk]
		if !ok {
			i = add(pk, -1) // an outside account, not in your degree-2 graph
		}
		g.Nodes[i].Filtered = s.Count
		if s.Name != "" && g.Nodes[i].Name == "" {
			g.Nodes[i].Name = s.Name
		}
	}

	// Edges only between included nodes: you -> follows, and follow -> anyone we kept.
	meIdx := idx[member]
	for _, f := range deg1 {
		fi := idx[f]
		g.Edges = append(g.Edges, GraphEdge{From: meIdx, To: fi})
		for _, t := range followList[f] {
			if ti, ok := idx[t]; ok && ti != fi && ti != meIdx {
				g.Edges = append(g.Edges, GraphEdge{From: fi, To: ti})
			}
		}
	}

	// Names (store-only) and manual trust state for everything we kept.
	pks := make([]nostr.PubKey, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		if pk, err := nostr.PubKeyFromHex(n.Pubkey); err == nil {
			pks = append(pks, pk)
		}
	}
	cards := e.ProfileCards(pks)
	allow, block := e.TrustOverrides(member)
	allowSet := make(map[string]bool, len(allow))
	for _, h := range allow {
		allowSet[h] = true
	}
	blockSet := make(map[string]bool, len(block))
	for _, h := range block {
		blockSet[h] = true
	}
	for i := range g.Nodes {
		if pk, err := nostr.PubKeyFromHex(g.Nodes[i].Pubkey); err == nil {
			if g.Nodes[i].Name == "" {
				g.Nodes[i].Name = cards[pk].Name
			}
		}
		switch {
		case blockSet[g.Nodes[i].Pubkey]:
			g.Nodes[i].Trust = "block"
		case allowSet[g.Nodes[i].Pubkey]:
			g.Nodes[i].Trust = "allow"
		}
	}
	return g
}
