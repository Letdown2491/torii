// Package profile tracks per-relay productivity and latency for ingestion,
// surfacing which source relays actually deliver events and which are dead weight.
package profile

import (
	"sort"
	"sync"
	"time"
)

// RelayStat is a snapshot of one source relay's ingestion performance.
type RelayStat struct {
	URL         string
	Authors     int       // authors routed to this relay
	Events      int64     // events it has delivered
	SubbedAt    time.Time // when we first subscribed this generation
	LastEventAt time.Time
	EOSEMillis  int64 // first-EOSE latency
	eosed       bool
	gen         int // routing generation this relay belongs to

	NegChecked   bool      // a negentropy reconcile has been attempted
	NegSupported bool      // relay speaks NIP-77
	NegCheckedAt time.Time // when we last probed NIP-77 support
	NegGained    int64     // events pulled via negentropy
	negFails     int       // consecutive failed passes; a proven-capable relay gets one free flake
}

// DeadWeight is true for a relay we routed authors to that has produced nothing
// after a reasonable window — the "52% deliver ~0 events" cohort.
func (s RelayStat) DeadWeight() bool {
	return s.Authors > 0 && s.Events == 0 && time.Since(s.SubbedAt) > 20*time.Second
}

// Profiler tracks per-relay stats for the current routing generation. A relay is
// only counted while it's part of the live routing (its gen matches the current
// one), so the fleet reflects the actual current fan-out, not every relay ever
// touched.
type Profiler struct {
	mu     sync.Mutex
	relays map[string]*RelayStat
	gen    int
}

func New() *Profiler { return &Profiler{relays: make(map[string]*RelayStat)} }

// StartGeneration marks the beginning of a new routing table; relays not
// re-subscribed under it stop counting toward the fleet.
func (p *Profiler) StartGeneration() {
	p.mu.Lock()
	p.gen++
	p.mu.Unlock()
}

func (p *Profiler) OnSubscribe(url string, authors int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.relays[url]
	if s == nil {
		s = &RelayStat{URL: url}
		p.relays[url] = s
	}
	s.Authors = authors
	s.SubbedAt = time.Now()
	s.eosed = false
	s.gen = p.gen
}

func (p *Profiler) OnEvent(url string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.relays[url]
	if s == nil {
		s = &RelayStat{URL: url, SubbedAt: time.Now()}
		p.relays[url] = s
	}
	s.Events++
	s.LastEventAt = time.Now()
}

func (p *Profiler) OnEOSE(url string, latency time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.relays[url]; s != nil && !s.eosed {
		s.eosed = true
		s.EOSEMillis = latency.Milliseconds()
	}
}

// OnNegentropy records the outcome of a NIP-77 reconcile against a relay. A relay
// that has proven capable keeps its status through ONE failed pass (a Tor circuit
// flake or mid-restart relay shouldn't cost it the 24h NegSkip blacklist,
// especially since reconcile now bails after the first failed tier); two
// consecutive failures demote it. A never-capable relay is marked unsupported on
// its first failure, unchanged.
func (p *Profiler) OnNegentropy(url string, supported bool, gained int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.relays[url]
	if s == nil {
		s = &RelayStat{URL: url}
		p.relays[url] = s
	}
	s.NegChecked = true
	s.NegCheckedAt = time.Now()
	s.NegGained += gained
	if supported {
		s.NegSupported = true
		s.negFails = 0
		return
	}
	s.negFails++
	if !s.NegSupported || s.negFails >= 2 {
		s.NegSupported = false
	}
}

// NegSkip reports whether a NIP-77 probe to url can be skipped right now: we
// already checked it within `recheck` and it turned out not to speak negentropy.
// Capable relays are never skipped, and an incapable one is re-probed once the
// window elapses (in case it upgraded).
func (p *Profiler) NegSkip(url string, recheck time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.relays[url]
	if s == nil || !s.NegChecked || s.NegSupported {
		return false
	}
	return time.Since(s.NegCheckedAt) < recheck
}

// Snapshot returns all relay stats, most productive first.
func (p *Profiler) Snapshot() []RelayStat {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]RelayStat, 0, len(p.relays))
	for _, s := range p.relays {
		if s.gen == p.gen {
			out = append(out, *s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Events > out[j].Events })
	return out
}

// Totals summarizes the fleet: total relays, how many are productive vs dead
// weight, and total events delivered.
func (p *Profiler) Totals() (relays, productive, dead int, events int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.relays {
		if s.gen != p.gen {
			continue
		}
		relays++
		events += s.Events
		if s.Events > 0 {
			productive++
		} else if s.DeadWeight() {
			dead++
		}
	}
	return
}
