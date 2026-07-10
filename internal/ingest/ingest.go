// Package ingest continuously pulls the follow-graph's events into local storage
// using the outbox model, deduplicates them, and broadcasts new ones to clients.
package ingest

import (
	"context"
	"log"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/sdk"

	"torii/internal/config"
	"torii/internal/profile"
)

// Engine resolves the aggregated follow graph and keeps a live outbox
// subscription running for it, writing everything into the local store.
type Engine struct {
	cfg   atomic.Pointer[config.Config] // swapped on Reload; always read a snapshot
	sys   *sdk.System
	relay *khatru.Relay
	log   *log.Logger

	store eventstore.Store
	pub   *publisher
	prof  *profile.Profiler
	rep   *Reputation

	// importHook fires when an import finishes. Wired to the GC's ResetFloor so the
	// next prune re-walks: imports can insert events older than a retention window,
	// which the persisted prune floor would otherwise skip forever. Set once at
	// startup before any import can run, so it needs no lock.
	importHook func()

	mu        sync.Mutex
	current   []nostr.PubKey
	routing   map[string][]nostr.PubKey
	genCancel context.CancelFunc
	runCtx    context.Context

	// keepRelays is the set of relay URLs that back live subscriptions (feed +
	// inbox + DM), rebuilt each resolve. prunePool closes pool connections outside
	// it so the pool doesn't grow monotonically toward every relay ever contacted
	// (blast targets, DM/import/hydrate relays) over uptime. keepCand gives a
	// one-cycle grace so a relay used transiently just before a prune isn't closed
	// mid-use. Both guarded by keepMu.
	keepMu     sync.Mutex
	keepRelays map[string]struct{}
	keepCand   map[string]time.Time // relay URL -> when it was first seen outside the keep-set

	// bgCtx scopes fire-and-forget jobs (outbox blasts, imports, hydration) that
	// don't belong to a stream generation, so Close can cancel them on shutdown
	// before the store closes (rather than letting them write into a closing DB).
	bgCtx    context.Context
	bgCancel context.CancelFunc

	// streamMu serializes startStream so concurrent resolves can't interleave and
	// leak a subscription generation (stop→build→store must be atomic). resolveGate
	// coalesces bursts of TriggerResolve into at most one trailing re-run.
	streamMu       sync.Mutex
	resolveGateMu  sync.Mutex
	resolveActive  bool
	resolvePending bool

	// follows maps each member to the set of pubkeys they follow (plus themselves).
	// It backs per-member read isolation: a member may only read events by accounts
	// they follow, their own posts, and events that tag them. Rebuilt every resolve.
	followMu sync.RWMutex
	follows  map[nostr.PubKey]map[nostr.PubKey]struct{}

	wotMu        sync.RWMutex
	wot          map[nostr.PubKey]sdk.WotXorFilter // per-member web-of-trust membership (degree<=2), for inbox filtering
	wotResolving atomic.Bool                       // guards against overlapping resolveWoT runs
	reconciling  atomic.Bool                       // guards against overlapping reconcileAll runs

	trustMu   sync.RWMutex
	trust     map[string]*trustSet // memberHex -> manual allow/block overrides on the WoT filter
	trustPath string

	// ownNotes holds each member's own note/comment ids, so a stranger's DIRECT
	// reply to a member's note can pass the WoT inbox filter (a reply to you is
	// almost never spam, and silently dropping it is the filter's worst surprise).
	// Checked with a map lookup under ownMu on the serve path — never a store read,
	// which would recursively RLock the store Handle inside its own query iterator.
	// Built from the store at startup and on config reload; maintained
	// incrementally by noteOwn (publisher onStored hook) in between, so the inner
	// maps mutate in place — readers must hold ownMu.RLock across their whole
	// lookup, not snapshot-and-release. A deleted own note lingers until the next
	// full rebuild; the only effect is replies to it keep passing the carve-out.
	ownMu    sync.RWMutex
	ownNotes map[nostr.PubKey]map[nostr.ID]struct{}

	ingested atomic.Uint64

	seriesMu sync.Mutex
	series   []int // per-minute stored counts (ring), for the ingestion sparkline

	blastMu    sync.Mutex
	blasts     map[string][]BlastRecord // memberHex -> recent outbox blasts (per-member ring)
	blastDirty bool                     // blasts changed since the last flush (debounced save)
	blastPath  string                   // where the blast rings are persisted across restarts
	blastRate  map[string][]int64       // memberHex -> recent blast times (per-member rate limit)
	blastSem   chan struct{}            // caps concurrent outbox blast goroutines

	importMu sync.Mutex
	imports  map[nostr.PubKey]*importJob // in-flight/last history import per member

	dismissMu   sync.RWMutex
	dismissed   map[string]map[string]bool // memberHex -> inbox event ids hidden from their view
	dismissPath string

	dmMu   sync.Mutex
	dmNeg  map[nostr.PubKey]int64 // pubkey -> unix time we last found no kind:10050 (negative cache)
	dmSeen map[string]bool        // recently-routed gift-wrap ids (replay guard)
	dmRate map[string][]int64     // memberHex -> recent send times (per-member rate limit)

	memberStatMu sync.Mutex
	memberStat   map[nostr.PubKey]memberStatEntry // short-TTL cache for the dashboard poll

	filteredMu    sync.Mutex
	filteredCache map[nostr.PubKey]filteredEntry // short-TTL cache for the WoT filtered-sender scan

	suggestMu    sync.Mutex
	suggestCache map[nostr.PubKey]suggestEntry // short-TTL cache for the "circle also follows" tally

	resolveMu   sync.Mutex
	resolveQ    chan nostr.Event    // referenced events to hydrate (parents, quotes, reposts)
	resolveSeen map[string]struct{} // ids already resolved this session
	hydrateSem  chan struct{}       // shared ceiling on outbound list/private-ref hydration fetches

	privMu   sync.RWMutex
	priv     map[string]privRefs // memberHex -> ids/coords decrypted from their private lists
	privPath string

	threadMu    sync.RWMutex
	threadCtx   map[string]map[string]bool // memberHex -> event ids readable as this member's thread context
	threadDirty bool                       // threadCtx changed since the last flush (debounced save)
	threadPath  string
	threadQ     chan threadJob // conversations a member is in, queued for full-subtree backfill

	protMu       sync.RWMutex
	protComments map[string]map[string]bool // coordinate -> comment ids (hex) kept past age pruning; rebuilt per sweep
	protDirty    bool
	protPath     string
}

// New builds an ingestion engine bound to the relay's store and broadcast surface.
func New(cfg *config.Config, relay *khatru.Relay, store eventstore.Store, dataDir string, logger *log.Logger) *Engine {
	sys := sdk.NewSystem()
	sys.Store = store // FetchFeedPage/loaders query the local store first
	// Remember relays that refuse to connect and back off from re-dialing them every
	// resolve, so a dead relay in a follow's list doesn't get hammered forever.
	sys.Pool.StartPenaltyBox()

	e := &Engine{sys: sys, relay: relay, log: logger, store: store,
		prof: profile.New(), series: make([]int, 30),
		rep:       LoadReputation(filepath.Join(dataDir, "relay-reputation.json")),
		blastPath: filepath.Join(dataDir, "blasts.json")}
	e.blasts = loadBlasts(e.blastPath) // survive restarts so the Outbox tab isn't empty
	e.dismissPath = filepath.Join(dataDir, "dismissed.json")
	e.dismissed = loadDismissed(e.dismissPath)
	e.privPath = filepath.Join(dataDir, "privaterefs.json")
	e.priv = loadPrivRefs(e.privPath)
	e.trustPath = filepath.Join(dataDir, "trustoverrides.json")
	e.trust = loadTrust(e.trustPath)
	e.threadPath = filepath.Join(dataDir, "threads.json")
	e.threadCtx = loadThreadCtx(e.threadPath)
	e.threadQ = make(chan threadJob, threadQueue)
	e.protPath = filepath.Join(dataDir, "protectedcomments.json")
	e.protComments = loadProtComments(e.protPath)
	// Init here (not in startResolver) so the dashboard's /api/privatelists path,
	// which can arrive before Run starts the resolver, never writes a nil map.
	e.resolveSeen = make(map[string]struct{})
	e.hydrateSem = make(chan struct{}, 8)
	e.blastSem = make(chan struct{}, maxConcurrentBlasts)
	e.bgCtx, e.bgCancel = context.WithCancel(context.Background())
	e.cfg.Store(cfg)

	// Every ingested event flows through this sink: replace-aware persistence
	// (coordinate-collapse for replaceable/addressable kinds) plus a live
	// broadcast to connected clients for anything genuinely new.
	e.pub = &publisher{store: store, relay: relay, onStored: func(evt nostr.Event) {
		e.recordStore()
		e.noteOwn(&evt) // keep the reply-to-you carve-out set current incrementally
	}}
	sys.Publisher = e.pub

	// Point the SDK's discovery ("phone book") resolvers at our own relay set, never
	// the SDK's built-in defaults (which hardcode soon-dead relays like damus). The
	// operator's [discovery].relays wins; otherwise our damus-free default.
	disc := cfg.Discovery.Relays
	if len(disc) == 0 {
		disc = defaultDiscoveryRelays
	}
	rs := sdk.NewRelayStream(disc...)
	sys.RelayListRelays = rs
	sys.FollowListRelays = rs
	sys.MetadataRelays = rs
	sys.FallbackRelays = rs

	return e
}

// Run resolves the graph, starts the live feed, and re-resolves periodically
// until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	e.mu.Lock()
	e.runCtx = ctx
	e.mu.Unlock()

	e.startResolver(ctx)       // background hydration of referenced (parent/quoted/reposted) events
	e.startThreadFetcher(ctx)  // background backfill of reply subtrees for conversations a member is in
	e.startCommentSweeper(ctx) // periodic backfill of comments on members' own addressable content

	// Back-fill bookmark/pin list references for lists already in the store, after
	// a short warm-up so relay connections (and any Tor circuit) are up first.
	afterWarmup(ctx, 30*time.Second, func() {
		e.hydrateAllMemberLists()
		e.hydrateAllPrivateRefs()
	})

	// Build the own-notes set (backing the WoT direct-reply carve-out) BEFORE the
	// first stream starts serving: it used to be built by the first 15-minute
	// refresh tick, which left a window after every restart where strangers'
	// replies to a member's own notes were wrongly WoT-filtered. It's a local
	// LMDB scan (no network), so doing it synchronously here is cheap. From here
	// on it's maintained incrementally by the publisher's onStored hook; a full
	// rebuild recurs only on config reload (member set may have changed).
	e.rebuildOwnNotes(ctx)

	// Initial resolution + a warm-up pass. On a cold or flaky start — notably
	// over Tor, where the follow-list and per-follow kind:10002 lookups are slow
	// and sometimes come back thin — the routing can resolve to only a handful of
	// relays. warmup re-resolves every couple of minutes (as the SDK's outbox
	// cache expires) while routing still looks degraded, so the full relay set
	// converges in minutes rather than waiting for the first periodic refresh.
	authors := e.resolveAuthors(ctx)
	go e.prefetchRelayLists(ctx, authors) // batched NIP-65 fetch so we can fan out
	e.startStream(ctx, authors, false)
	go e.warmup(ctx)

	refresh := time.NewTicker(time.Duration(e.conf().Ingest.RefreshMinutes) * time.Minute)
	defer refresh.Stop()
	reconcile := time.NewTicker(time.Duration(e.conf().Ingest.ReconcileHours) * time.Hour)
	defer reconcile.Stop()
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	sample := time.NewTicker(3 * time.Minute) // feed the per-relay reputation profile
	defer sample.Stop()
	// Web-of-trust changes slowly and the SDK caches follow lists (~daily), so
	// resolving it every follow-graph refresh would be wasted rebuilds. Own ticker.
	wotTick := time.NewTicker(time.Hour)
	defer wotTick.Stop()

	// Load web-of-trust filters for inbox filtering (if enabled), after a warm-up
	// so the follow-list fetches have relays to hit. No-op when wot_inbox is off.
	afterWarmup(ctx, 20*time.Second, func() { e.resolveWoT(ctx) })

	// Kick an initial negentropy reconcile once live + backfill have populated.
	if e.conf().Ingest.NegentropySync {
		afterWarmup(ctx, 45*time.Second, func() { e.reconcileAll(ctx) })
	}

	for {
		select {
		case <-ctx.Done():
			e.stopStream()
			return
		case <-refresh.C:
			e.refresh(ctx)
			e.log.Printf("ingest: %d events stored so far", e.ingested.Load())
		case <-wotTick.C:
			go e.resolveWoT(ctx)
		case <-reconcile.C:
			// Async: a pass can run tens of minutes when relays stall on their
			// timeouts; running it inline would freeze the refresh/stats tickers
			// for the duration. Single-flighted inside reconcileAll.
			go e.reconcileAll(ctx)
		case <-minute.C:
			e.seriesMu.Lock()
			e.series = append(e.series[1:], 0) // advance the ingestion sparkline
			e.seriesMu.Unlock()
		case <-sample.C:
			for _, st := range e.prof.Snapshot() {
				e.rep.Sample(st.URL, st.Events)
			}
			e.rep.Save()
		}
	}
}

// afterWarmup runs fn once after d, unless ctx is cancelled first. Defers startup
// work (WoT load, negentropy kick, list back-fill) until relay connections are up.
func afterWarmup(ctx context.Context, d time.Duration, fn func()) {
	go func() {
		select {
		case <-time.After(d):
			fn()
		case <-ctx.Done():
		}
	}()
}

func (e *Engine) recordStore() {
	e.ingested.Add(1)
	e.seriesMu.Lock()
	if n := len(e.series); n > 0 {
		e.series[n-1]++
	}
	e.seriesMu.Unlock()
}

// Ingested reports the number of new events stored since startup.
func (e *Engine) Ingested() uint64 { return e.ingested.Load() }

// Profile returns display metadata (picture, name, short npub) for a pubkey,
// resolving from the SDK's cache/local store and fetching from the network if
// needed. Used by the dashboard to show the signed-in user's avatar.
func (e *Engine) Profile(ctx context.Context, pk nostr.PubKey) (picture, name, npub string) {
	pm := e.sys.FetchProfileMetadata(ctx, pk)
	return pm.Picture, pm.ShortName(), pm.NpubShort()
}

// IngestSeries returns per-minute stored counts for the ingestion sparkline.
func (e *Engine) IngestSeries() []int {
	e.seriesMu.Lock()
	defer e.seriesMu.Unlock()
	out := make([]int, len(e.series))
	copy(out, e.series)
	return out
}

// TriggerBackfill runs a one-off backfill pass over the current routing table.
func (e *Engine) TriggerBackfill() {
	e.mu.Lock()
	routing, ctx := e.routing, e.runCtx
	e.mu.Unlock()
	if routing == nil || ctx == nil {
		return
	}
	from := nostr.Timestamp(time.Now().
		Add(-time.Duration(e.conf().Ingest.InitialLookbackHours) * time.Hour).Unix())
	go e.backfill(ctx, routing, from)
}

// TriggerReconcile runs a one-off negentropy reconcile pass.
func (e *Engine) TriggerReconcile() {
	e.mu.Lock()
	ctx := e.runCtx
	e.mu.Unlock()
	if ctx != nil {
		go e.reconcileAll(ctx)
	}
}

// TriggerResolve re-resolves the follow graph and restarts the live feed. Fully
// async (resolveAuthors does network lookups) and coalesced: a burst of triggers
// — e.g. a member spamming relay-list publishes — collapses into at most one
// in-flight resolve plus one trailing re-run, instead of a pile of concurrent
// resolves that would hammer source relays and thrash every member's streams.
func (e *Engine) TriggerResolve() {
	e.resolveGateMu.Lock()
	if e.resolveActive {
		e.resolvePending = true // a resolve is running — fold this request into it
		e.resolveGateMu.Unlock()
		return
	}
	e.resolveActive = true
	e.resolveGateMu.Unlock()

	e.mu.Lock()
	ctx := e.runCtx
	e.mu.Unlock()

	go func() {
		for {
			if ctx != nil {
				e.startStream(ctx, e.resolveAuthors(ctx), true)
			}
			e.resolveGateMu.Lock()
			if !e.resolvePending {
				e.resolveActive = false
				e.resolveGateMu.Unlock()
				return
			}
			e.resolvePending = false // consume the coalesced request and re-run once
			e.resolveGateMu.Unlock()
		}
	}()
}

// Profiler exposes per-relay ingestion stats for the dashboard.
func (e *Engine) Profiler() *profile.Profiler { return e.prof }

// AuthorCount is the number of authors currently being ingested.
func (e *Engine) AuthorCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.current)
}

// conf returns the current config snapshot.
func (e *Engine) conf() *config.Config { return e.cfg.Load() }

const (
	maxConcurrentDials = 24               // live subscriptions connecting at once (bounds the resolve dial burst)
	dialGateHold       = 10 * time.Second // release a dial slot after this even without an EOSE
	// maxFollowsPerMember caps how many follows a single member's kind:3 contributes
	// to the ingestion union and their read-scope set. Very generous (real follow
	// lists sit well under it); the cap only fires on a corrupt or adversarial
	// multi-hundred-thousand-entry list that would otherwise blow up the union.
	maxFollowsPerMember = 100_000
	// backfillPageTimeout bounds one backfill page's FetchMany so a relay that
	// withholds EOSE can't pin a backfill slot indefinitely (mirrors reconcile's
	// per-relay deadline).
	backfillPageTimeout = 90 * time.Second
	// pruneGrace is how long a pool connection may sit outside the live routing set
	// before prunePool closes it. Generous so a transient blast/import/hydration on
	// an off-routing relay finishes first; the footprint still settles to routing.
	pruneGrace = 30 * time.Minute
)

// safeCall runs fn with panic recovery, logging any panic. Ingestion goroutines
// parse events (tags, pointers) from arbitrary source relays, so a crafted event
// that panics an SDK parser would otherwise crash the whole relay. The client-
// facing khatru hooks are already recover-wrapped; this extends that to ingestion.
func (e *Engine) safeCall(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			e.log.Printf("recovered panic in %s: %v", name, r)
		}
	}()
	fn()
}

// recovered is deferred at the top of a background function so a panic in it (or a
// callee) is logged and swallowed instead of crashing the process.
func (e *Engine) recovered(name string) {
	if r := recover(); r != nil {
		e.log.Printf("recovered panic in %s: %v", name, r)
	}
}

// Reload swaps in a new config and re-resolves the graph so member/kind/
// discovery changes take effect without a restart.
func (e *Engine) Reload(nc *config.Config) {
	e.cfg.Store(nc)
	// The sys.*Relays streams are set once in New and deliberately NOT reassigned
	// here: the SDK reads those fields lock-free from ingestion goroutines, so
	// swapping them live would be a data race. A change to [discovery].relays
	// therefore takes effect on restart (the dashboard save note says as much).
	go func() {
		defer e.recovered("rebuildOwnNotes")
		e.rebuildOwnNotes(e.bgCtx) // member set may have changed; refresh the carve-out sets
	}()
	e.TriggerResolve()
}

// Close stops the live feed, persists the reputation profile, and releases SDK resources.
func (e *Engine) Close() {
	if e.bgCancel != nil {
		e.bgCancel() // stop blasts/imports/hydration before the store closes
	}
	e.stopStream()
	e.flushThreadCtx()    // persist synchronously: the debounced writer's ctx-done
	e.flushProtComments() // flush races process exit, so don't rely on it alone
	e.flushBlasts()       // same: the last posts' rings must survive shutdown
	e.rep.Save()
	e.sys.Close()
}

// refresh re-resolves the author set and restarts the live feed if it changed.
func (e *Engine) refresh(ctx context.Context) {
	defer e.recovered("refresh")
	authors := e.resolveAuthors(ctx)
	if len(authors) == 0 {
		e.log.Printf("ingest: no authors resolved yet (follow lists not found)")
		return
	}

	e.mu.Lock()
	unchanged := samePubkeys(e.current, authors)
	e.mu.Unlock()
	if unchanged {
		return
	}

	e.log.Printf("ingest: (re)starting live feed for %d authors across their write relays", len(authors))
	e.startStream(ctx, authors, true)
}

// maxOwnNotesPerMember caps the per-member own-note id set that backs the reply-to-
// you WoT carve-out. Generous for a personal relay; if a member's history exceeds
// it, only their oldest notes lose the carve-out (replies to them stay WoT-filtered
// until curated), never a correctness or isolation issue.
const maxOwnNotesPerMember = 50_000

// noteOwn incrementally records a just-stored member note/comment id into
// ownNotes, keeping the reply-to-you carve-out current between full rebuilds
// without rescanning up to 50k events per member every refresh. Called from the
// publisher's onStored hook (i.e. per stored event), so the fast paths — non-
// replyable kind, non-member author — bail before taking the lock.
func (e *Engine) noteOwn(evt *nostr.Event) {
	if evt.Kind != 1 && evt.Kind != 1111 {
		return
	}
	if !e.conf().IsMember(evt.PubKey) {
		return
	}
	e.ownMu.Lock()
	defer e.ownMu.Unlock()
	if e.ownNotes == nil {
		e.ownNotes = map[nostr.PubKey]map[nostr.ID]struct{}{}
	}
	m := e.ownNotes[evt.PubKey]
	if m == nil {
		m = make(map[nostr.ID]struct{})
		e.ownNotes[evt.PubKey] = m
	}
	if len(m) < maxOwnNotesPerMember {
		m[evt.ID] = struct{}{}
	}
}

// rebuildOwnNotes reloads each member's own note/comment ids from the store into
// ownNotes, backing repliesToOwnNote. Runs at startup (before the first stream
// serves) and on config reload; between rebuilds noteOwn maintains the set
// incrementally. Off the serve iterator, so its store reads don't nest inside a
// Handle query.
func (e *Engine) rebuildOwnNotes(ctx context.Context) {
	members := memberPubkeys(e.conf())
	next := make(map[nostr.PubKey]map[nostr.ID]struct{}, len(members))
	for _, m := range members {
		if ctx.Err() != nil {
			return
		}
		ids := make(map[nostr.ID]struct{})
		for ev := range e.store.QueryEvents(nostr.Filter{
			Authors: []nostr.PubKey{m}, Kinds: replyableKinds,
		}, maxOwnNotesPerMember) {
			ids[ev.ID] = struct{}{}
		}
		next[m] = ids
	}
	e.ownMu.Lock()
	// Merge, don't blind-swap: noteOwn runs concurrently with the (lock-free) store
	// scan above, so a note stored after its member was scanned but before this swap
	// would exist only in the old map and be silently dropped -- and with rebuilds
	// now rare (startup/reload, not every refresh), that miss would persist. Union
	// the old sets in; members absent from next (removed from config) still drop.
	for m, old := range e.ownNotes {
		ids, ok := next[m]
		if !ok {
			continue
		}
		for id := range old {
			if len(ids) >= maxOwnNotesPerMember {
				break
			}
			ids[id] = struct{}{}
		}
	}
	e.ownNotes = next
	e.ownMu.Unlock()
}

// SetImportHook registers a callback fired when an import completes (wired to the
// GC's ResetFloor). Call once at startup, before Run.
func (e *Engine) SetImportHook(fn func()) { e.importHook = fn }

// notifyImport fires the import hook if one is set.
func (e *Engine) notifyImport() {
	if e.importHook != nil {
		e.importHook()
	}
}

// RelayCount is the number of source relays currently in the routing table.
func (e *Engine) RelayCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.routing)
}

// warmup re-resolves early while routing still looks thin, so the full relay set
// converges within a few minutes on a cold or Tor-flaky start.
func (e *Engine) warmup(ctx context.Context) {
	defer e.recovered("warmup")
	for i := 0; i < 5; i++ {
		select {
		case <-time.After(2 * time.Minute):
		case <-ctx.Done():
			return
		}
		if e.RelayCount() >= 10 {
			break // routing looks healthy
		}
		e.log.Printf("ingest: routing still thin (%d relays), re-resolving", e.RelayCount())
		e.startStream(ctx, e.resolveAuthors(ctx), false)
	}
	e.TriggerBackfill()
}

// pickLiveRelays keeps up to n of an author's write relays, dropping those the
// reputation profile has proven to be dead weight. If all of them are dead, it
// keeps the first n anyway — so the author is never dropped, and those relays get
// re-sampled (for recovery) rather than silently abandoned.
func (e *Engine) pickLiveRelays(relays []string, n int) []string {
	take := func(rs []string) []string {
		if len(rs) > n {
			return rs[:n]
		}
		return rs
	}
	if !e.conf().Ingest.AvoidDeadRelays {
		return take(relays)
	}
	live := make([]string, 0, n)
	for _, r := range relays {
		if !e.rep.IsEmpty(r) {
			if live = append(live, r); len(live) >= n {
				return live
			}
		}
	}
	if len(live) == 0 {
		return take(relays)
	}
	return live
}

// fallbackRelays is where authors with no resolvable outbox (kind:10002) get
// routed: the user's own [discovery].relays if configured, otherwise a small
// built-in default so a fresh install still converges. Set discovery relays in
// config to avoid the defaults entirely.
func (e *Engine) fallbackRelays() []string {
	if d := e.conf().Discovery.Relays; len(d) > 0 {
		return d
	}
	return defaultDiscoveryRelays
}

// defaultDiscoveryRelays is torii's built-in "phone book", used when the operator
// leaves [discovery].relays empty: for looking up profiles / follow lists / relay
// lists, and as the outbox for authors whose own relays can't be resolved. Kept
// damus-free on purpose (relay.damus.io is winding down) and pointed at healthy
// relays. A user's own kind:10002 is still honored even if THEY list damus -- we
// only avoid hardcoding it as OUR default. purplepag.es is the dedicated relay-list
// indexer (great for lookups); note routing filters it out via pickLiveRelays.
var defaultDiscoveryRelays = []string{"wss://purplepag.es", "wss://nos.lol", "wss://relay.primal.net"}

// prefetchRelayLists fetches everyone's NIP-65 (kind:10002) and profiles (kind:0)
// in a single batched query per discovery relay, rather than one trickled lookup
// per author. Receiving them populates the SDK hint DB, so the next resolve can
// fan out to each follow's real write relays instead of the fallback — this is
// what makes outbox routing actually converge, especially over Tor.
func (e *Engine) prefetchRelayLists(ctx context.Context, authors []nostr.PubKey) {
	defer e.recovered("prefetchRelayLists")
	disc := e.fallbackRelays()
	if len(disc) == 0 || len(authors) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	filter := nostr.Filter{Authors: authors, Kinds: []nostr.Kind{10002, 0}}
	n := 0
	for ev := range e.sys.Pool.FetchMany(ctx, disc, filter,
		nostr.SubscriptionOptions{Label: "torii-relaylists"}) {
		_ = e.sys.Publisher.Publish(ctx, ev.Event)
		n++
	}
	e.log.Printf("ingest: prefetched %d relay-list/profile events for outbox routing", n)
}

// resolveAuthors is the union of each ingesting member and their follows. As a
// side effect it rebuilds the per-member follow sets that back read isolation:
// every member's follow list is fetched (cheap — one kind:3 each) so their reads
// can be scoped, but only *ingesting* members' follows feed the ingestion union.
func (e *Engine) resolveAuthors(ctx context.Context) []nostr.PubKey {
	ingesting := make(map[nostr.PubKey]bool)
	for _, m := range e.conf().IngestPubkeys() {
		ingesting[m] = true
	}

	// Fetch every member's follow list concurrently: on a cold start these are
	// uncached network round trips, and doing them serially delays the first stream
	// by their sum. Bounded fan-out; results land in per-member slots (distinct
	// indices, no shared-map race), then aggregate single-threaded below.
	members := memberPubkeys(e.conf())
	followItems := make([][]sdk.ProfileRef, len(members))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, member := range members {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, member nostr.PubKey) {
			defer e.recovered("resolveFollowList")
			defer wg.Done()
			defer func() { <-sem }()
			followItems[i] = e.sys.FetchFollowList(ctx, member).Items
		}(i, member)
	}
	wg.Wait()

	union := make(map[nostr.PubKey]struct{})
	perMember := make(map[nostr.PubKey]map[nostr.PubKey]struct{})
	for i, member := range members {
		fs := map[nostr.PubKey]struct{}{member: {}} // a member always sees their own posts
		items := followItems[i]
		if len(items) > maxFollowsPerMember {
			e.log.Printf("ingest: member %s follows %d accounts; aggregating the first %d",
				member.Hex()[:8], len(items), maxFollowsPerMember)
			items = items[:maxFollowsPerMember]
		}
		for _, item := range items {
			fs[item.Pubkey] = struct{}{}
			if ingesting[member] {
				union[item.Pubkey] = struct{}{}
			}
		}
		perMember[member] = fs
		if ingesting[member] {
			union[member] = struct{}{}
		}
	}

	e.followMu.Lock()
	e.follows = perMember
	e.followMu.Unlock()

	out := make([]nostr.PubKey, 0, len(union))
	for pk := range union {
		out = append(out, pk)
	}
	return out
}

func (e *Engine) startStream(ctx context.Context, authors []nostr.PubKey, doBackfill bool) {
	// Serialize the whole resolve: stop→build→store must not interleave with
	// another startStream (from the refresh loop or a TriggerResolve), or a
	// superseded generation's subscriptions leak (its cancel is never called).
	e.streamMu.Lock()
	defer e.streamMu.Unlock()

	e.stopStream()

	// Group authors by their write relays so each relay gets ONE batched
	// subscription instead of one-per-author (which rate-limits popular relays).
	routing := e.buildRouting(ctx, authors)
	if len(routing) == 0 {
		e.log.Printf("ingest: no write relays resolved for %d authors", len(authors))
		return
	}

	streamCtx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.genCancel = cancel
	e.current = authors
	e.routing = routing
	e.mu.Unlock()

	// Start a fresh keep-set for this generation and seed it with the feed relays;
	// startInbox/startDMInbox add theirs, then prunePool (end of setup) closes the
	// transient connections left over from blasts/DMs/imports of prior generations.
	e.resetKeep()
	for url := range routing {
		e.keep(url)
	}

	since := nostr.Timestamp(time.Now().
		Add(-time.Duration(e.conf().Ingest.InitialLookbackHours) * time.Hour).Unix())
	kinds := e.conf().IngestKinds()
	members := memberSetOf(e.conf()) // to spot a member's own posts for thread backfill

	// Start a new profiler generation so the fleet reflects this routing, not
	// relays left over from previous (possibly different) resolutions.
	e.prof.StartGeneration()

	// One subscription per relay per author-chunk. Batching authors avoids a REQ
	// storm, but too many authors in one query gets capped-thin by the relay's
	// per-response limit — so split large batches into chunks.
	//
	// dialGate bounds how many subscriptions connect at once: on a large follow
	// graph the routing can hold hundreds of distinct relays, and opening them all
	// simultaneously on every resolve is a connection storm (and, over Tor, a burst
	// of circuit builds). Each goroutine holds a slot only until its first EOSE (or
	// a timeout, so a dead relay can't pin one), then all events stream freely.
	dialGate := make(chan struct{}, maxConcurrentDials)
	maxAuthors := e.conf().Ingest.MaxAuthorsPerReq
	for relayURL, batch := range routing {
		e.prof.OnSubscribe(relayURL, len(batch))
		for _, chunk := range chunkAuthors(batch, maxAuthors) {
			filter := nostr.Filter{Authors: chunk, Kinds: kinds, Since: since}
			go func(url string, f nostr.Filter) {
				release := e.acquireDial(dialGate)
				defer release() // if the stream ends before EOSE
				start := time.Now()
				events, eosed := e.sys.Pool.SubscribeManyNotifyEOSE(streamCtx, []string{url}, f,
					nostr.SubscriptionOptions{Label: "torii-ingest"})
				e.armDialRelease(streamCtx, url, eosed, start, release)
				for ev := range events {
					ev := ev
					e.safeCall("ingest-event", func() {
						// Persistence, dedup, and broadcast all happen in the publisher.
						_ = e.sys.Publisher.Publish(streamCtx, ev.Event)
						e.prof.OnEvent(url)
						// Hydrate the events this one references (parents, quotes, reposts)
						// so a torii-only client can render threads and quote previews.
						e.enqueueRefs(ev.Event)
						// A member's own reply/note means a conversation they're in;
						// backfill its full subtree (member-p-tagged events are caught
						// on the inbox path instead).
						if members[ev.Event.PubKey] {
							e.enqueueThread(ev.Event.PubKey, ev.Event, true)
						}
					})
				}
			}(relayURL, filter)
		}
	}

	e.log.Printf("ingest: live feed across %d relays covering %d authors (one batched REQ per relay)",
		len(routing), len(authors))

	// Mirror each member's inbox: collect events that tag them from their own
	// read relays. torii stays invisible in everyone's public relay list. Shares the
	// feed's dial gate so cold-start inbox/DM connects don't storm past the cap.
	e.startInbox(streamCtx, since, doBackfill, dialGate)

	// Collect each member's NIP-17 DMs (opaque gift wraps) from their kind:10050
	// DM relays — the blind-transport mirror of the DM outbox.
	e.startDMInbox(streamCtx, dialGate)

	// Fill history behind the live window in the background, store-only so old
	// events don't spam connected clients as if they were new.
	if doBackfill {
		go e.backfill(streamCtx, routing, since)
	}

	// The keep-set now holds every relay backing a live subscription; close pool
	// connections outside it so the footprint tracks routing, not uptime.
	e.prunePool()
}

// backfill pages backward per relay from the live window down to the retention
// horizon, reusing the relay-grouped routing table (one batched REQ per page per
// relay). Events are stored but not broadcast.
func (e *Engine) backfill(ctx context.Context, routing map[string][]nostr.PubKey, from nostr.Timestamp) {
	defer e.recovered("backfill")
	var wg sync.WaitGroup
	var total atomic.Uint64
	maxAuthors := e.conf().Ingest.MaxAuthorsPerReq
	sem := make(chan struct{}, 8) // cap concurrently-backfilling chunks

	// Backfill each kind only as deep as it's actually retained: pulling a note
	// back 365 days when notes are pruned at 30 just re-fetches events GC will
	// immediately delete again (churn). Regular kinds page to their tier window;
	// replaceable/addressable kinds (kept forever) page to the max window.
	for _, tier := range e.tierByWindow(e.conf().IngestKinds()) {
		horizon := nostr.Timestamp(time.Now().AddDate(0, 0, -tier.days).Unix())
		if from <= horizon {
			continue
		}
		for relayURL, batch := range routing {
			for _, chunk := range chunkAuthors(batch, maxAuthors) {
				wg.Add(1)
				sem <- struct{}{}
				go func(url string, authors []nostr.PubKey, kinds []nostr.Kind, h nostr.Timestamp) {
					defer e.recovered("backfillPage")
					defer wg.Done()
					defer func() { <-sem }()
					e.backfillPages(ctx, url,
						nostr.Filter{Authors: authors, Kinds: kinds}, from, h,
						e.conf().Ingest.BackfillMaxPages, true, &total, nil)
				}(relayURL, chunk, tier.kinds, horizon)
			}
		}
	}
	wg.Wait()
	if n := total.Load(); n > 0 {
		e.log.Printf("ingest: backfill added %d historical events", n)
	}
}

// backfillTier is a set of kinds that share a retention window (page depth).
type backfillTier struct {
	days  int
	kinds []nostr.Kind
}

// tierByWindow groups kinds by how deep backfill should page them: a regular
// kind's own retention window, or the max window for replaceable/addressable
// kinds (which are never age-pruned, so their history is worth keeping).
func (e *Engine) tierByWindow(kinds []nostr.Kind) []backfillTier {
	windows := e.conf().RetentionWindows() // regular kinds -> days
	max := e.conf().MaxRetentionDays()
	def := e.conf().Retention.DefaultDays
	byDays := map[int][]nostr.Kind{}
	for _, k := range kinds {
		d := max
		if k.IsRegular() {
			if w, ok := windows[k]; ok {
				d = w
			} else {
				d = def
			}
		}
		byDays[d] = append(byDays[d], k)
	}
	out := make([]backfillTier, 0, len(byDays))
	for d, ks := range byDays {
		out = append(out, backfillTier{days: d, kinds: ks})
	}
	return out
}

// backfillPages walks one relay backward for base (an Authors or #p filter), from
// `from` down to `horizon`, storing without broadcasting (old events shouldn't
// look live). attribute records deliveries against the relay's profile — on for
// the feed fleet, off for inbox relays (not part of the source fleet). Shared by
// the feed and inbox backfills.
func (e *Engine) backfillPages(ctx context.Context, url string, base nostr.Filter,
	from, horizon nostr.Timestamp, maxPages int, attribute bool, total *atomic.Uint64,
	onPage func(cursor nostr.Timestamp)) {
	until := from
	for page := 0; page < maxPages; page++ {
		if until <= horizon || ctx.Err() != nil {
			return
		}
		if onPage != nil {
			onPage(until) // report how far back we've walked (for import progress)
		}
		f := base
		f.Until = until
		f.Limit = e.conf().Ingest.BackfillPageSize
		oldest := until
		got := 0
		// Per-page deadline: FetchMany returns only on EOSE/CLOSED/ctx-cancel, so a
		// relay that accepts the REQ and then withholds EOSE would block this page
		// forever, pinning one of the 8 global backfill slots (8 such relays wedge
		// ALL backfill until the next resolve). Bound each page like reconcile bounds
		// each relay; a stall aborts this page but keeps the pages already stored.
		pctx, pcancel := context.WithTimeout(ctx, backfillPageTimeout)
		for ev := range e.sys.Pool.FetchMany(pctx, []string{url}, f,
			nostr.SubscriptionOptions{Label: "torii-backfill"}) {
			if stored, _ := e.pub.Store(ev.Event); stored {
				total.Add(1)
			}
			if attribute {
				e.prof.OnEvent(url)
			}
			if ev.CreatedAt < oldest {
				oldest = ev.CreatedAt
			}
			got++
		}
		pcancel()
		if got == 0 || oldest >= until {
			return // relay has nothing older
		}
		until = oldest - 1
	}
}

// buildRouting maps each write relay to the set of authors who publish there,
// resolving outbox relays concurrently (bounded) from each author's kind:10002.
func (e *Engine) buildRouting(ctx context.Context, authors []nostr.PubKey) map[string][]nostr.PubKey {
	var mu sync.Mutex
	grouped := make(map[string]map[nostr.PubKey]struct{})
	var uncovered atomic.Int64 // follows whose every known relay looks dead (see below)

	var wg sync.WaitGroup
	sem := make(chan struct{}, 24) // cap concurrent outbox lookups
	for _, author := range authors {
		wg.Add(1)
		sem <- struct{}{}
		go func(a nostr.PubKey) {
			defer e.recovered("buildRouting")
			defer wg.Done()
			defer func() { <-sem }()
			// Route to the author's DECLARED write relays (their kind:10002 outbox).
			// This resolves from the relay list alone, so a follow we haven't ingested
			// yet still routes to their real relays -- no prior sighting needed. (The
			// old code keyed off seen-on hints, which a not-yet-seen follow lacks even
			// when they have a perfectly good kind:10002, so it wrongly dumped them on
			// the fallback relays and could never bootstrap them.)
			relays := e.sys.FetchWriteRelays(ctx, a)
			if len(relays) == 0 {
				// No declared relay list: fall back to seen-on hints, and only if
				// there are none either (truly unresolvable) route to the user's own
				// discovery relays instead of the SDK's hardcoded default.
				relays = e.sys.FetchOutboxRelays(ctx, a, 4)
				if len(e.sys.Hints.TopN(a, 1)) == 0 {
					relays = e.fallbackRelays()
				}
			}
			// Keep up to 2 that aren't known dead weight (see pickLiveRelays).
			picked := e.pickLiveRelays(relays, 2)
			// Coverage self-heal: when EVERY relay this author is known by has
			// proven dead weight (typical over Tor: their write relays all block
			// exit IPs), pickLiveRelays falls back to those same dead relays and
			// the author would be silently missed forever. Keep them (reputation
			// goes stale after 6h, so recovery is still probed) but ALSO route the
			// author via seen-on hints or the discovery relays, where cross-posted
			// copies of their notes can still arrive.
			if e.allRelaysDead(relays) {
				uncovered.Add(1)
				extra := e.sys.Hints.TopN(a, 2)
				if len(extra) == 0 {
					extra = e.fallbackRelays()
				}
				picked = append(picked, e.pickLiveRelays(extra, 2)...)
			}
			for _, relayURL := range picked {
				mu.Lock()
				if grouped[relayURL] == nil {
					grouped[relayURL] = make(map[nostr.PubKey]struct{})
				}
				grouped[relayURL][a] = struct{}{} // set semantics: duplicate picks collapse
				mu.Unlock()
			}
		}(author)
	}
	wg.Wait()

	if n := uncovered.Load(); n > 0 {
		e.log.Printf("coverage: %d follow(s) whose relays all look dead from here (unreachable or Tor-blocked); "+
			"also routing them via seen-on hints/discovery so their notes aren't silently missed", n)
	}

	routing := make(map[string][]nostr.PubKey, len(grouped))
	for relayURL, set := range grouped {
		batch := make([]nostr.PubKey, 0, len(set))
		for pk := range set {
			batch = append(batch, pk)
		}
		routing[relayURL] = batch
	}
	return routing
}

// allRelaysDead reports whether every relay in the set has proven dead weight
// (enough samples, recently observed, ~zero delivery — see Reputation.IsEmpty).
// An empty set is not "dead": nothing is known yet, and the caller's fallback
// chain already handles the no-relays case. Requires avoid_dead_relays, since
// without it there's no dead-weight signal to act on.
func (e *Engine) allRelaysDead(relays []string) bool {
	if !e.conf().Ingest.AvoidDeadRelays || len(relays) == 0 {
		return false
	}
	for _, r := range relays {
		if !e.rep.IsEmpty(r) {
			return false
		}
	}
	return true
}

func (e *Engine) stopStream() {
	e.mu.Lock()
	if e.genCancel != nil {
		e.genCancel()
		e.genCancel = nil
	}
	e.mu.Unlock()
}

// acquireDial takes a slot on the shared dial gate before a subscription dials,
// returning an idempotent release. A nil gate (callers off the resolve path) is an
// un-throttled no-op. Pair with armDialRelease so a slow relay can't pin the slot.
func (e *Engine) acquireDial(gate chan struct{}) func() {
	if gate == nil {
		return func() {}
	}
	gate <- struct{}{}
	var released atomic.Bool
	return func() {
		if released.CompareAndSwap(false, true) {
			<-gate
		}
	}
}

// armDialRelease frees a dial slot on the first EOSE, a hold timeout, or ctx
// cancel, so a dead relay releases its slot instead of pinning it. start.IsZero()
// skips EOSE profiling (inbox/DM relays aren't part of the scored source fleet).
func (e *Engine) armDialRelease(ctx context.Context, url string, eosed <-chan struct{}, start time.Time, release func()) {
	go func() {
		select {
		case <-eosed:
			if !start.IsZero() {
				e.prof.OnEOSE(url, time.Since(start))
			}
		case <-time.After(dialGateHold):
		case <-ctx.Done():
		}
		release()
	}()
}

// resetKeep begins a fresh keep-set for a new resolve generation. Callers add the
// relays they subscribe to via keep(), then prunePool() closes the rest.
func (e *Engine) resetKeep() {
	e.keepMu.Lock()
	e.keepRelays = map[string]struct{}{}
	e.keepMu.Unlock()
}

// keep marks relay URLs as backing a live subscription this generation, so
// prunePool won't close them.
func (e *Engine) keep(urls ...string) {
	e.keepMu.Lock()
	if e.keepRelays == nil {
		e.keepRelays = map[string]struct{}{}
	}
	for _, u := range urls {
		e.keepRelays[u] = struct{}{}
	}
	e.keepMu.Unlock()
}

// prunePool closes pool connections that no longer back any live subscription, so
// the connection/goroutine footprint tracks the current routing set rather than
// growing toward every relay ever contacted (blasts, DMs, imports, hydration all
// open transient connections through the shared pool that stopStream never closes).
// A relay outside the keep-set gets one grace cycle (it may have been used by a
// blast moments ago) before it's closed; a transient connection reconnects on
// demand via EnsureRelay the next time it's needed.
func (e *Engine) prunePool() {
	e.keepMu.Lock()
	keep := e.keepRelays
	prevCand := e.keepCand
	e.keepMu.Unlock()

	// Time-based grace, not cycle-based: a burst of resolves (a member republishing
	// kind:3/10002/10050) fires prunePool back-to-back seconds apart, which would
	// collapse a one-cycle grace to seconds and could close a relay mid history-
	// import or hydration. Track when a relay was FIRST seen outside the keep-set and
	// only close it once it has stayed out for pruneGrace, regardless of cycle count.
	now := time.Now()
	newCand := map[string]time.Time{}
	closed := 0
	e.sys.Pool.Relays.Range(func(url string, relay *nostr.Relay) bool {
		if relay == nil { // penalty-box tombstone, not a live connection
			return true
		}
		if _, ok := keep[url]; ok {
			return true
		}
		firstSeen, graced := prevCand[url]
		if !graced {
			newCand[url] = now // first time outside keep: start the grace clock
			return true
		}
		if now.Sub(firstSeen) < pruneGrace {
			newCand[url] = firstSeen // still within grace: carry the original timestamp
			return true
		}
		// Outside the keep-set past the grace window: close and drop it.
		_ = relay.Close()
		e.sys.Pool.Relays.Delete(url)
		closed++
		return true
	})

	e.keepMu.Lock()
	e.keepCand = newCand
	e.keepMu.Unlock()
	if closed > 0 {
		e.log.Printf("ingest: pruned %d idle relay connection(s) outside the live routing set", closed)
	}
}

// chunkAuthors splits an author batch into groups of at most size, so a single
// relay query isn't capped-thin by the relay's per-response event limit.
func chunkAuthors(authors []nostr.PubKey, size int) [][]nostr.PubKey {
	if size <= 0 || len(authors) <= size {
		return [][]nostr.PubKey{authors}
	}
	out := make([][]nostr.PubKey, 0, (len(authors)+size-1)/size)
	for i := 0; i < len(authors); i += size {
		end := i + size
		if end > len(authors) {
			end = len(authors)
		}
		out = append(out, authors[i:end])
	}
	return out
}

func samePubkeys(a, b []nostr.PubKey) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[nostr.PubKey]struct{}, len(a))
	for _, pk := range a {
		m[pk] = struct{}{}
	}
	for _, pk := range b {
		if _, ok := m[pk]; !ok {
			return false
		}
	}
	return true
}
