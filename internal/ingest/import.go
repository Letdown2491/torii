package ingest

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/netx"
)

// maxImportExtraRelays caps the member-supplied relay list so an import can't be
// pointed at an unbounded set of hosts.
const maxImportExtraRelays = 20

// sanitizeImportRelays bounds and cleans the extra relays a member names for an
// import: it drops loopback/private/link-local hosts (an SSRF vector — those are
// never legitimate public relays) and caps the count.
func sanitizeImportRelays(extra []string) []string {
	out := make([]string, 0, len(extra))
	for _, r := range extra {
		if len(out) >= maxImportExtraRelays {
			break
		}
		n := nostr.NormalizeURL(r)
		if n == "" || isLocalOrPrivateURL(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// isLocalOrPrivateURL is the SSRF guard for outbound relay dials. It delegates to
// netx.IsPrivateURL, which also resolves hostnames (so a name pointing into private
// space is rejected, not just a literal private IP). The one exception is the
// test-only loopback escape (netx.LoopbackRelaysEnv), which admits literal
// loopback IPs so the black-box suite can run fake upstream relays.
func isLocalOrPrivateURL(raw string) bool {
	if netx.LoopbackRelaysAllowed() && netx.IsLoopbackIPURL(raw) {
		return false
	}
	return netx.IsPrivateURL(raw)
}

// maxImportPages bounds how deep an import walks each relay — generous, since the
// whole point is to reach back through a member's history, not just the recent
// window the normal backfill covers.
const maxImportPages = 500

// importTimeout caps a background import so a wedged relay can't run forever.
const importTimeout = 30 * time.Minute

// ImportProgress is the dashboard-facing status of a member's history import.
type ImportProgress struct {
	Running   bool   `json:"running"`
	Finished  bool   `json:"finished"`
	Pulled    int64  `json:"pulled"`  // events stored so far
	Relays    int    `json:"relays"`  // relays being swept
	Done      int    `json:"done"`    // relays finished
	Percent   int    `json:"percent"` // 0-100 of the time window; -1 when since=0 (indeterminate)
	Oldest    int64  `json:"oldest"`  // oldest created_at reached (unix), 0 if none
	Since     int64  `json:"since"`   // requested lower bound (0 = everything)
	StartedAt int64  `json:"startedAt"`
	Error     string `json:"error,omitempty"`
}

// importJob tracks one running/last import for a member. Progress is derived from
// each relay's backward cursor: import sweeps the window [since, now], so the
// cursor's position in that window is an accurate fraction of the range covered.
type importJob struct {
	since, now, started int64
	pulled              atomic.Uint64
	running             atomic.Bool

	mu      sync.Mutex // guards cursors/dones/err
	cursors []int64    // per-relay current cursor (unix), starts at now, walks toward since
	dones   []bool
	err     string
}

func (j *importJob) status() ImportProgress {
	p := ImportProgress{
		Running: j.running.Load(), Pulled: int64(j.pulled.Load()),
		Since: j.since, StartedAt: j.started,
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	p.Relays = len(j.cursors)
	p.Error = j.err
	oldest := j.now
	var sweep float64
	for i := range j.cursors {
		if j.dones[i] {
			p.Done++
			sweep += 1
		} else if j.since > 0 {
			f := float64(j.now-j.cursors[i]) / float64(j.now-j.since)
			if f < 0 {
				f = 0
			} else if f > 1 {
				f = 1
			}
			sweep += f
		}
		if j.cursors[i] < oldest {
			oldest = j.cursors[i]
		}
	}
	p.Finished = !p.Running && p.Relays > 0
	if j.since <= 0 {
		p.Percent = -1 // no fixed endpoint — indeterminate
	} else if p.Relays > 0 {
		p.Percent = int(100 * sweep / float64(p.Relays))
	}
	if oldest < j.now {
		p.Oldest = oldest
	}
	return p
}

// StartImport kicks off (or no-ops if one is already running for the member) a
// background import of the member's own events from `since` (0 = everything) to
// now, from their write relays plus any extra relays. Returns immediately; poll
// ImportStatus for progress.
func (e *Engine) StartImport(member nostr.PubKey, since int64, extra []string) {
	e.importMu.Lock()
	if e.imports == nil {
		e.imports = map[nostr.PubKey]*importJob{}
	}
	if j := e.imports[member]; j != nil && j.running.Load() {
		e.importMu.Unlock()
		return // already importing for this member
	}
	now := time.Now().Unix()
	j := &importJob{since: since, now: now, started: now}
	j.running.Store(true)
	e.imports[member] = j
	e.importMu.Unlock()

	go e.runImport(member, since, extra, j)
}

// ImportStatus returns the member's current/last import progress (zero value if
// none has ever run).
func (e *Engine) ImportStatus(member nostr.PubKey) ImportProgress {
	e.importMu.Lock()
	j := e.imports[member]
	e.importMu.Unlock()
	if j == nil {
		return ImportProgress{Percent: -1}
	}
	return j.status()
}

func (e *Engine) runImport(member nostr.PubKey, since int64, extra []string, j *importJob) {
	defer e.recovered("runImport")
	defer j.running.Store(false)

	ctx, cancel := context.WithTimeout(e.bgCtx, importTimeout)
	defer cancel()

	// Build the target list. Two kinds of pull, each a (relay, filter) pair:
	//   - the member's authored events, from their write relays + sanitized extras
	//   - the member's NIP-17 DMs (opaque gift wraps), from their kind:10050 relays
	// So "import your history" claims events *and* DMs in one deep pass.
	events := nostr.Filter{Authors: []nostr.PubKey{member}} // all kinds — their archive
	dms := nostr.Filter{Tags: nostr.TagMap{"p": []string{member.Hex()}}, Kinds: dmKinds}

	var targets []importTarget
	ws := urlSet{skipHost: e.selfHost()}
	ws.add(e.writeRelays(ctx, member)...)
	ws.add(sanitizeImportRelays(extra)...)
	for _, u := range ws.out {
		targets = append(targets, importTarget{url: u, filter: events})
	}
	dm := urlSet{skipHost: e.selfHost()}
	dm.add(e.dmRelays(ctx, member)...)
	for _, u := range dm.out {
		targets = append(targets, importTarget{url: u, filter: dms})
	}

	j.mu.Lock()
	j.cursors = make([]int64, len(targets))
	j.dones = make([]bool, len(targets))
	for i := range j.cursors {
		j.cursors[i] = j.now
	}
	if len(targets) == 0 {
		j.err = "no relays found; add an extra relay"
	}
	j.mu.Unlock()
	if len(targets) == 0 {
		return
	}

	from := nostr.Now()
	horizon := nostr.Timestamp(since)

	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, tg importTarget) {
			defer e.recovered("importTarget")
			defer wg.Done()
			defer func() { <-sem }()
			e.backfillPages(ctx, tg.url, tg.filter, from, horizon, maxImportPages, false, &j.pulled,
				func(cursor nostr.Timestamp) {
					j.mu.Lock()
					j.cursors[idx] = int64(cursor)
					j.mu.Unlock()
				})
			j.mu.Lock()
			j.dones[idx] = true // counts as a full sweep in status(); cursor kept for "oldest reached"
			j.mu.Unlock()
		}(i, t)
	}
	wg.Wait()

	// Now that the member's bookmark/pin lists have landed, hydrate the notes they
	// point at so a torii-only client can render them (the lists reference events
	// by id that torii otherwise never ingested).
	e.hydrateMemberLists(member)

	e.log.Printf("import: pulled %d events+DMs for %s across %d targets (since %d)",
		j.pulled.Load(), member.Hex()[:8], len(targets), since)
	e.notifyImport() // a deep pull can land events older than a retention window; let GC re-walk
}

// importTarget is one (relay, filter) pull in an import job — an author-scoped
// event pull from a write relay, or a #p-scoped DM pull from a kind:10050 relay.
type importTarget struct {
	url    string
	filter nostr.Filter
}
