// Package dashboard serves torii's built-in operational dashboard: the relay
// profiler, ingestion/storage stats, control actions, and settings.
package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"

	"torii/internal/config"
	"torii/internal/ingest"
	"torii/internal/netx"
	"torii/internal/retention"
	storepkg "torii/internal/store"
)

// Server renders the dashboard from live ingestion and store state.
type Server struct {
	cfg        atomic.Pointer[config.Config] // swapped on reload
	store      eventstore.Store
	eng        *ingest.Engine
	gc         *retention.GC
	dataDir    string
	configPath string
	version    string
	sess       *sessions    // dashboard sign-in sessions (NIP-07 / NIP-98)
	reload     func() error // applies persisted settings to the running process

	kindsMu       sync.Mutex // guards the memoized kind counts below
	kindsCache    []kindCount
	storedCache   int64
	kindsCachedAt time.Time
}

func New(cfg *config.Config, store eventstore.Store, eng *ingest.Engine, gc *retention.GC, dataDir, configPath, version string) *Server {
	s := &Server{store: store, eng: eng, gc: gc, dataDir: dataDir, configPath: configPath, version: version, sess: newSessions()}
	s.cfg.Store(cfg)
	return s
}

func (s *Server) conf() *config.Config { return s.cfg.Load() }

// SetConfig swaps the config the dashboard reports (called from the reload hook).
func (s *Server) SetConfig(nc *config.Config) { s.cfg.Store(nc) }

// SetReload registers the callback that applies persisted settings live.
func (s *Server) SetReload(fn func() error) { s.reload = fn }

// Register mounts the dashboard on the given HTTP mux. The page shell and the
// sign-in endpoints are open; data and admin endpoints are role-gated (members
// read stats, only the owner controls and edits settings). /healthz is mounted
// separately (RegisterHealth) so it can stay on the public relay port even when
// the dashboard binds to its own private address.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/", s.handleIndex) // shell only; the JS gates on /api/session
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/session", s.handleSession)
	mux.HandleFunc("/api/profile", s.require(roleMember, s.handleProfile))
	mux.HandleFunc("/api/avatar", s.require(roleMember, s.handleAvatar))
	mux.HandleFunc("/api/stats", s.require(roleMember, s.handleStats))
	mux.HandleFunc("/api/control", s.require(roleOwner, s.handleControl))
	mux.HandleFunc("/api/config", s.require(roleOwner, s.handleConfig))
	mux.HandleFunc("/api/network", s.require(roleOwner, s.handleNetwork))
	mux.HandleFunc("/api/relays", s.require(roleMember, s.handleRelays))             // per-member: your own NIP-65
	mux.HandleFunc("/api/dmrelays", s.require(roleMember, s.handleDMRelays))         // per-member: your NIP-17 kind:10050
	mux.HandleFunc("/api/events", s.require(roleMember, s.handleEvents))             // per-member: paginated inbox/outbox (+ delivery detail)
	mux.HandleFunc("/api/lists", s.require(roleMember, s.handleLists))               // per-member: raw content-list events (for private decryption)
	mux.HandleFunc("/api/privatelists", s.require(roleMember, s.handlePrivateLists)) // per-member: submit decrypted private-list refs
	mux.HandleFunc("/api/import", s.require(roleMember, s.handleImport))             // per-member: claim your history from relays
	mux.HandleFunc("/api/import/file", s.require(roleMember, s.handleFileImport))    // per-member: import a JSONL of signed events
	mux.HandleFunc("/api/export", s.require(roleMember, s.handleExport))             // per-member: download your events as JSONL
	mux.HandleFunc("/api/delete", s.require(roleMember, s.handleDelete))             // per-member: NIP-09 delete your own events
	mux.HandleFunc("/api/inbox/dismiss", s.require(roleMember, s.handleDismiss))     // per-member: hide an inbox item
	mux.HandleFunc("/api/trust", s.require(roleMember, s.handleTrust))               // per-member: web-of-trust allow/block overrides
	mux.HandleFunc("/api/wot/suggest", s.require(roleMember, s.handleSuggest))       // per-member: "your circle also follows" list
	mux.HandleFunc("/api/follows", s.require(roleMember, s.handleFollows))           // per-member: get/update your kind:3 (keyless follow)
}

// RegisterHealth mounts the unauthenticated liveness probe. It's separate from
// Register so that when the dashboard binds to its own private address, /healthz
// still lives on the public relay port for container and monitoring checks.
func (s *Server) RegisterHealth(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", s.handleHealth)
}

// handleHealth is an unauthenticated liveness probe for Docker/Start9 health checks.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	// Unauthenticated container probe — must not leak operational metadata
	// (author/ingest counts) to anyone who can reach the port.
	writeJSON(w, map[string]any{"status": "ok"})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// The shell carries no data — the login gate and all stats load via role-gated
	// XHR — so it's served to everyone; the JS shows a sign-in screen when needed.
	// A nonce-based CSP hardens the inline-script page against injected scripts
	// (defense-in-depth behind output escaping); img-src 'self' keeps avatars on
	// the same-origin proxy so nothing is fetched clearnet from the browser.
	nonce := newNonce()
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	// The dashboard is a live app redeployed often; never serve a stale cached copy.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("content-type", "text/html; charset=utf-8")
	html := strings.ReplaceAll(indexHTML, "{{VERSION}}", s.version)
	html = strings.ReplaceAll(html, "{{NONCE}}", nonce)
	_, _ = w.Write([]byte(html))
}

// handleAvatar proxies the signed-in user's profile picture through the relay:
// the browser never fetches it directly (which would leak the viewer's IP to a
// third-party host, defeating Tor), and the same-origin response satisfies the
// strict img-src CSP. The fetch uses the default transport, so it's Tor-routed
// when Tor is enabled.
// avatarClient fetches profile pictures without following redirects (so a redirect
// to a private address can't bypass the SSRF pre-check) and with its own timeout.
// Transport is nil, so it uses http.DefaultTransport at request time, which torx
// swaps for the Tor dialer when Tor is enabled: proxying stays Tor-routed.
var avatarClient = &http.Client{
	Timeout:       12 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (s *Server) handleAvatar(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	picture, _, _ := s.eng.Profile(ctx, pk)
	if !strings.HasPrefix(picture, "http://") && !strings.HasPrefix(picture, "https://") {
		http.Error(w, "no avatar", http.StatusNotFound)
		return
	}
	// SSRF guard: a member controls their own kind:0 picture URL, so refuse to let
	// torii fetch loopback/private/link-local targets (e.g. cloud metadata). The
	// check resolves hostnames too. Redirects are not followed (a 3xx would be
	// rejected below as not-an-image), so a redirect can't slip past this check.
	if netx.IsPrivateURL(picture) {
		http.Error(w, "no avatar", http.StatusNotFound)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, picture, nil)
	if err != nil {
		http.Error(w, "bad avatar url", http.StatusBadGateway)
		return
	}
	resp, err := avatarClient.Do(req)
	if err != nil {
		http.Error(w, "avatar fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(ct, "image/") {
		http.Error(w, "not an image", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20)) // 4 MiB cap
}

type statsResponse struct {
	Name       string      `json:"name"`
	Owner      string      `json:"owner"` // relay owner hex, for the Overview (not in the public NIP-11)
	ServiceURL string      `json:"serviceUrl"`
	Onion      string      `json:"onion"`
	Tor        bool        `json:"tor"`
	Members    int         `json:"members"`
	Ingested   uint64      `json:"ingested"`
	Authors    int         `json:"authors"`
	Relays     int         `json:"relays"`
	Productive int         `json:"productive"`
	Dead       int         `json:"dead"`
	Idle       int         `json:"idle"`
	Delivered  int64       `json:"delivered"`
	Stored     int64       `json:"stored"`
	DBBytes    int64       `json:"dbBytes"`
	NegCapable int         `json:"negCapable"`
	NegChecked int         `json:"negChecked"`
	NegGained  int64       `json:"negGained"`
	Series     []int       `json:"series"`
	Kinds      []kindCount `json:"kinds"`
	RelayRows  []relayRow  `json:"relayRows"`

	// Scoped member view (non-owner): only the caller's own numbers, never the
	// aggregate. Operational fields above stay zero and are withheld from members.
	Scoped     bool  `json:"scoped,omitempty"`
	Following  int   `json:"following,omitempty"`
	Notes      int64 `json:"notes,omitempty"`
	Inbox      int64 `json:"inbox,omitempty"`
	InboxTotal int64 `json:"inboxTotal,omitempty"` // inbox before WoT filtering
	WoTSize    int   `json:"wotSize,omitempty"`    // accounts in the caller's web of trust
}

type kindCount struct {
	Kind  int    `json:"kind"`
	Count uint32 `json:"count"`
}

type relayRow struct {
	URL          string `json:"url"`
	Authors      int    `json:"authors"`
	Events       int64  `json:"events"`
	EOSEMillis   int64  `json:"eoseMs"`
	LastEventAgo string `json:"lastEventAgo"`
	Dead         bool   `json:"dead"`
	Neg          string `json:"neg"`
	NegGained    int64  `json:"negGained"`
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	owner := ""
	if pk, ok := s.conf().OwnerPubkey(); ok {
		owner = pk.Hex()
	}

	// A non-owner member sees only their own scoped numbers — never the relay's
	// aggregate or operational internals (fleet, negentropy, DB size, other
	// members' data). The owner operates the relay and sees everything.
	if s.requestRole(r) < roleOwner {
		pk, _ := s.currentPubkey(r)
		ms := s.eng.MemberStats(pk)
		writeJSON(w, statsResponse{
			Name: s.conf().RelayInfo.Name, Owner: owner, ServiceURL: s.conf().ServiceURL,
			Onion: s.onionAddr(), Tor: s.conf().Tor.Enabled,
			Members:   len(s.conf().ResolvedMembers()),
			Scoped:    true,
			Following: ms.Following, Notes: ms.Notes, Inbox: ms.Inbox,
			InboxTotal: ms.InboxTotal, WoTSize: s.eng.WoTSize(pk),
		})
		return
	}

	relays, productive, dead, events := s.eng.Profiler().Totals()

	var negCap, negChk int
	var negGained int64
	rows := make([]relayRow, 0)
	for _, st := range s.eng.Profiler().Snapshot() {
		ago := "-"
		if !st.LastEventAt.IsZero() {
			ago = shortDur(time.Since(st.LastEventAt))
		}
		neg := ""
		if st.NegChecked {
			negChk++
			if st.NegSupported {
				neg = "yes"
				negCap++
			} else {
				neg = "no"
			}
		}
		negGained += st.NegGained
		rows = append(rows, relayRow{
			URL: st.URL, Authors: st.Authors, Events: st.Events,
			EOSEMillis: st.EOSEMillis, LastEventAgo: ago, Dead: st.DeadWeight(),
			Neg: neg, NegGained: st.NegGained,
		})
	}

	kinds, stored := s.kindCounts()

	writeJSON(w, statsResponse{
		Name: s.conf().RelayInfo.Name, Owner: owner, ServiceURL: s.conf().ServiceURL,
		Onion: s.onionAddr(), Tor: s.conf().Tor.Enabled, Members: len(s.conf().ResolvedMembers()),
		Ingested: s.eng.Ingested(), Authors: s.eng.AuthorCount(),
		Relays: relays, Productive: productive, Dead: dead, Idle: relays - productive - dead,
		Delivered: events, Stored: stored, DBBytes: storepkg.DirBytes(s.dataDir),
		NegCapable: negCap, NegChecked: negChk, NegGained: negGained,
		Series: s.eng.IngestSeries(), Kinds: kinds, RelayRows: rows,
	})
}

// kindCounts returns per-kind event counts (and their total), memoized for a
// TTL. Each CountEvents walks that kind's whole index (O(store) index steps), so
// recomputing often would scan ~the entire store every time; a total-event-count
// readout doesn't need per-poll precision, so the TTL is generous to keep the walk
// off the hot path as the store grows into the millions.
func (s *Server) kindCounts() ([]kindCount, int64) {
	const ttl = 2 * time.Minute
	s.kindsMu.Lock()
	defer s.kindsMu.Unlock()
	if s.kindsCache != nil && time.Since(s.kindsCachedAt) < ttl {
		return s.kindsCache, s.storedCache
	}
	kinds := make([]kindCount, 0)
	var stored int64
	// Count the feed kinds plus 1059 (DM gift wraps) — collected via the DM stream,
	// not the feed, but worth surfacing as a "DMs" row in the Sources breakdown.
	for _, k := range append(s.conf().IngestKinds(), 1059) {
		if n, err := s.store.CountEvents(nostr.Filter{Kinds: []nostr.Kind{k}}); err == nil && n > 0 {
			kinds = append(kinds, kindCount{Kind: int(k), Count: n})
			stored += int64(n)
		}
	}
	s.kindsCache, s.storedCache, s.kindsCachedAt = kinds, stored, time.Now()
	return kinds, stored
}

// handleControl triggers a one-off ingestion/maintenance action.
func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Query().Get("action") {
	case "backfill":
		s.eng.TriggerBackfill()
	case "reconcile":
		s.eng.TriggerReconcile()
	case "resolve":
		s.eng.TriggerResolve()
	case "prune":
		go s.gc.Once(context.Background())
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]string{"status": "started"})
}

// ---- settings ----

type settingsMember struct {
	Pubkey string `json:"pubkey"`
	Ingest bool   `json:"ingest"`
}

type settingsPayload struct {
	Members   []settingsMember `json:"members"`
	Kinds     []int            `json:"kinds"`
	Retention struct {
		Notes        int  `json:"notes"`
		Media        int  `json:"media"`
		LongForm     int  `json:"longform"`
		Default      int  `json:"defaultDays"`
		GCMinutes    int  `json:"gcMinutes"`
		GlobalGB     int  `json:"globalGB"`
		NotesForever bool `json:"notesForever"`
		MediaForever bool `json:"mediaForever"`
		LongForever  bool `json:"longForever"`
	} `json:"retention"`
	Tor struct {
		Enabled bool   `json:"enabled"`
		Socks5  string `json:"socks5"`
	} `json:"tor"`
	Discovery []string `json:"discovery"`
	Owner     string   `json:"owner"` // read-only: current relay owner (hex), for display
	Advanced  struct {
		RefreshMinutes       int  `json:"refreshMinutes"`
		InitialLookbackHours int  `json:"initialLookbackHours"`
		BackfillPageSize     int  `json:"backfillPageSize"`
		BackfillMaxPages     int  `json:"backfillMaxPages"`
		ReconcileHours       int  `json:"reconcileHours"`
		MaxAuthorsPerReq     int  `json:"maxAuthorsPerReq"`
		NegentropySync       bool `json:"negentropySync"`
		AvoidDeadRelays      bool `json:"avoidDeadRelays"`
		WoTInbox             bool `json:"wotInbox"`
		ThreadCompletion     bool `json:"threadCompletion"`
		CommentBackfill      bool `json:"commentBackfill"`
	} `json:"advanced"`
	WoTSize int `json:"wotSize"` // read-only: accounts in the viewer's web of trust
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.saveConfig(w, r)
		return
	}
	// GET: current editable settings
	p := settingsPayload{Kinds: s.conf().Ingest.Kinds, Discovery: s.conf().Discovery.Relays}
	if owner, ok := s.conf().OwnerPubkey(); ok {
		p.Owner = owner.Hex()
	}
	for _, m := range s.conf().Members {
		ingest := m.Ingest == nil || *m.Ingest
		p.Members = append(p.Members, settingsMember{Pubkey: m.Pubkey, Ingest: ingest})
	}
	p.Retention.Notes = tierDays(s.conf().Retention.Tiers, config.TierNotes[0], s.conf().Retention.DefaultDays)
	p.Retention.Media = tierDays(s.conf().Retention.Tiers, config.TierMedia[0], s.conf().Retention.DefaultDays)
	p.Retention.LongForm = tierDays(s.conf().Retention.Tiers, config.TierLong[0], s.conf().Retention.DefaultDays)
	p.Retention.Default = s.conf().Retention.DefaultDays
	p.Retention.GCMinutes = s.conf().Retention.GCIntervalMinutes
	p.Retention.GlobalGB = s.conf().Retention.GlobalMaxGB
	kf := kindSet(s.conf().Retention.KeepForever)
	p.Retention.NotesForever = allIn(config.TierNotes, kf)
	p.Retention.MediaForever = allIn(config.TierMedia, kf)
	p.Retention.LongForever = allIn(config.TierLong, kf)
	p.Tor.Enabled = s.conf().Tor.Enabled
	p.Tor.Socks5 = s.conf().Tor.Socks5
	ing := s.conf().Ingest
	p.Advanced.RefreshMinutes = ing.RefreshMinutes
	p.Advanced.InitialLookbackHours = ing.InitialLookbackHours
	p.Advanced.BackfillPageSize = ing.BackfillPageSize
	p.Advanced.BackfillMaxPages = ing.BackfillMaxPages
	p.Advanced.ReconcileHours = ing.ReconcileHours
	p.Advanced.MaxAuthorsPerReq = ing.MaxAuthorsPerReq
	p.Advanced.NegentropySync = ing.NegentropySync
	p.Advanced.AvoidDeadRelays = ing.AvoidDeadRelays
	p.Advanced.WoTInbox = s.conf().WoTInboxEnabled()
	p.Advanced.ThreadCompletion = s.conf().ThreadCompletionEnabled()
	p.Advanced.CommentBackfill = s.conf().CommentBackfillEnabled()
	if pk, ok := s.currentPubkey(r); ok {
		p.WoTSize = s.eng.WoTSize(pk) // 0 until the trust graph loads
	}
	writeJSON(w, p)
}

func (s *Server) saveConfig(w http.ResponseWriter, r *http.Request) {
	var p settingsPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&p); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Validate every member pubkey up front — persisting a malformed npub would
	// write a config that fails to load on the next restart (a self-inflicted DoS).
	for _, m := range p.Members {
		if _, err := config.ParsePubKey(m.Pubkey); err != nil {
			http.Error(w, "invalid member pubkey "+m.Pubkey+": "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	// Assemble a fresh config from the running one plus the edited fields, then
	// persist it and apply it live.
	nc := *s.conf()
	nc.Members = make([]config.Member, 0, len(p.Members))
	for _, m := range p.Members {
		ing := m.Ingest
		nc.Members = append(nc.Members, config.Member{Pubkey: m.Pubkey, Ingest: &ing})
	}
	nc.Ingest.Kinds = p.Kinds
	nc.Retention.Tiers = []config.RetentionTier{
		{Days: p.Retention.Notes, Kinds: config.TierNotes},
		{Days: p.Retention.Media, Kinds: config.TierMedia},
		{Days: p.Retention.LongForm, Kinds: config.TierLong},
	}
	nc.Retention.GlobalMaxGB = p.Retention.GlobalGB
	nc.Retention.DefaultDays = p.Retention.Default
	nc.Retention.GCIntervalMinutes = p.Retention.GCMinutes
	var keep []int
	if p.Retention.NotesForever {
		keep = append(keep, config.TierNotes...)
	}
	if p.Retention.MediaForever {
		keep = append(keep, config.TierMedia...)
	}
	if p.Retention.LongForever {
		keep = append(keep, config.TierLong...)
	}
	nc.Retention.KeepForever = keep
	nc.Tor.Enabled = p.Tor.Enabled
	if p.Tor.Socks5 != "" {
		nc.Tor.Socks5 = p.Tor.Socks5
	}
	nc.Discovery.Relays = p.Discovery

	// Advanced knobs. Zero/negative ints fall back to defaults on reload (config
	// validation), so a cleared field just resets to default rather than breaking.
	nc.Ingest.RefreshMinutes = p.Advanced.RefreshMinutes
	nc.Ingest.InitialLookbackHours = p.Advanced.InitialLookbackHours
	nc.Ingest.BackfillPageSize = p.Advanced.BackfillPageSize
	nc.Ingest.BackfillMaxPages = p.Advanced.BackfillMaxPages
	nc.Ingest.ReconcileHours = p.Advanced.ReconcileHours
	nc.Ingest.MaxAuthorsPerReq = p.Advanced.MaxAuthorsPerReq
	nc.Ingest.NegentropySync = p.Advanced.NegentropySync
	nc.Ingest.AvoidDeadRelays = p.Advanced.AvoidDeadRelays
	nc.Ingest.WoTInbox = &p.Advanced.WoTInbox
	nc.Ingest.ThreadCompletion = &p.Advanced.ThreadCompletion
	nc.Ingest.CommentBackfill = &p.Advanced.CommentBackfill

	if err := config.Save(&nc, s.configPath); err != nil {
		http.Error(w, "could not write config: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Apply live by re-loading the file into the running subsystems.
	if s.reload != nil {
		if err := s.reload(); err != nil {
			writeJSON(w, map[string]string{"status": "saved", "note": "saved, but live-apply failed (" + err.Error() + "); restart to apply"})
			return
		}
	}
	writeJSON(w, map[string]string{"status": "applied", "note": "applied live · disabling Tor, changing the bind address, or changing discovery relays still needs a restart"})
}

// onionAddr reads the Tor hidden-service hostname file, if configured.
func (s *Server) onionAddr() string {
	path := s.conf().Tor.OnionFile
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// kindSet turns a kind list into a lookup.
func kindSet(kinds []int) map[int]bool {
	m := make(map[int]bool, len(kinds))
	for _, k := range kinds {
		m[k] = true
	}
	return m
}

// allIn reports whether every kind in the group is in set (i.e. the whole bucket is
// pinned to keep-forever).
func allIn(group []int, set map[int]bool) bool {
	for _, k := range group {
		if !set[k] {
			return false
		}
	}
	return len(group) > 0
}

func tierDays(tiers []config.RetentionTier, kind, def int) int {
	for _, t := range tiers {
		for _, k := range t.Kinds {
			if k == kind {
				return t.Days
			}
		}
	}
	return def
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func shortDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
}
