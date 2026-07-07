package ingest

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Reputation is a persistent per-relay productivity profile — the server-side
// analogue of Satori's relay-latency.ts. The signal that matters is events
// delivered (ev): a relay that delivers ~nothing for your feed across enough
// samples is dead weight and gets dropped from the routing fan-out. EWMA
// recency + a recovery window mean the verdict self-heals when a relay comes back.
type Reputation struct {
	mu    sync.Mutex
	m     map[string]*relayRep
	last  map[string]int64 // last cumulative event count sampled (session-only)
	path  string
	dirty bool
}

type relayRep struct {
	Ev float64 `json:"ev"` // EWMA of events delivered per sample interval
	N  int     `json:"n"`  // samples
	At int64   `json:"at"` // last-updated (unix seconds)
}

const (
	repAlpha    = 0.3           // EWMA weight for a new sample
	repNMin     = 5             // samples before the profile is trusted
	repEvEmpty  = 1.0           // avg events/sample below this ≈ empty for your feed
	repMaxRelay = 2000          // LRU-ish cap
	repRecovery = 6 * time.Hour // re-probe a relay this long after its last sample
)

// LoadReputation reads the persisted profile from path (missing/corrupt = empty).
func LoadReputation(path string) *Reputation {
	r := &Reputation{m: map[string]*relayRep{}, last: map[string]int64{}, path: path}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &r.m)
	}
	return r
}

// Sample records a relay's cumulative event count; the delta since the last
// sample becomes one observation of events-delivered.
func (r *Reputation) Sample(url string, cumEvents int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.last[url]
	delta := cumEvents - prev
	if delta < 0 { // profiler reset (restart) — treat cumulative as the delta
		delta = cumEvents
	}
	r.last[url] = cumEvents

	rep := r.m[url]
	if rep == nil {
		rep = &relayRep{Ev: float64(delta)}
		r.m[url] = rep
		r.evict()
	} else {
		rep.Ev = rep.Ev*(1-repAlpha) + float64(delta)*repAlpha
	}
	rep.N++
	rep.At = time.Now().Unix()
	r.dirty = true
}

// IsEmpty reports whether a relay has proven to deliver ~nothing — enough
// samples, EWMA below the empty threshold, and sampled recently enough that the
// verdict is still trusted (stale verdicts expire so the relay gets re-probed).
func (r *Reputation) IsEmpty(url string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := r.m[url]
	if rep == nil || rep.N < repNMin {
		return false
	}
	if time.Now().Unix()-rep.At > int64(repRecovery.Seconds()) {
		return false // stale — give it another chance
	}
	return rep.Ev < repEvEmpty
}

func (r *Reputation) evict() {
	for len(r.m) > repMaxRelay {
		// drop the oldest by At
		var oldest string
		var oldestAt int64 = 1<<63 - 1
		for u, rep := range r.m {
			if rep.At < oldestAt {
				oldest, oldestAt = u, rep.At
			}
		}
		delete(r.m, oldest)
	}
}

// Save persists the profile to disk (best-effort). Marshals under the lock, then
// writes to disk lock-free — the same discipline as flushBlasts/saveDismissed, so
// a slow disk never stalls readers.
func (r *Reputation) Save() {
	r.mu.Lock()
	if !r.dirty || r.path == "" {
		r.mu.Unlock()
		return
	}
	b, err := json.Marshal(r.m)
	r.dirty = false
	path := r.path
	r.mu.Unlock()
	if err == nil {
		writeFileAtomic(path, b)
	}
}
