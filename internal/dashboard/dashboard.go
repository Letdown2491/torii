// Package dashboard serves torii's built-in operational dashboard: the relay
// profiler, ingestion/storage stats, control actions, and settings.
package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"

	"torii/internal/config"
	"torii/internal/ingest"
	"torii/internal/retention"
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

// Register mounts the dashboard on the relay's HTTP mux. The page shell and the
// sign-in endpoints are open; data and admin endpoints are role-gated (members
// read stats, only the owner controls and edits settings).
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/", s.handleIndex) // shell only; the JS gates on /api/session
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/session", s.handleSession)
	mux.HandleFunc("/api/profile", s.require(roleMember, s.handleProfile))
	mux.HandleFunc("/api/stats", s.require(roleMember, s.handleStats))
	mux.HandleFunc("/api/control", s.require(roleOwner, s.handleControl))
	mux.HandleFunc("/api/config", s.require(roleOwner, s.handleConfig))
	mux.HandleFunc("/healthz", s.handleHealth)
}

// handleHealth is an unauthenticated liveness probe for Docker/Start9 health checks.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{"status": "ok", "authors": s.eng.AuthorCount(), "ingested": s.eng.Ingested()})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// The shell carries no data — the login gate and all stats load via role-gated
	// XHR — so it's served to everyone; the JS shows a sign-in screen when needed.
	// The dashboard is a live app redeployed often; never serve a stale cached copy.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("content-type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(strings.ReplaceAll(indexHTML, "{{VERSION}}", s.version)))
}

type statsResponse struct {
	Name       string      `json:"name"`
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

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	relays, productive, dead, events := s.eng.Profiler().Totals()

	var negCap, negChk int
	var negGained int64
	rows := make([]relayRow, 0)
	for _, st := range s.eng.Profiler().Snapshot() {
		ago := "—"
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

	kinds := make([]kindCount, 0)
	var stored int64
	for _, k := range s.conf().IngestKinds() {
		if n, err := s.store.CountEvents(nostr.Filter{Kinds: []nostr.Kind{k}}); err == nil && n > 0 {
			kinds = append(kinds, kindCount{Kind: int(k), Count: n})
			stored += int64(n)
		}
	}

	writeJSON(w, statsResponse{
		Name: s.conf().RelayInfo.Name, ServiceURL: s.conf().ServiceURL,
		Onion: s.onionAddr(), Tor: s.conf().Tor.Enabled, Members: len(s.conf().ResolvedMembers()),
		Ingested: s.eng.Ingested(), Authors: s.eng.AuthorCount(),
		Relays: relays, Productive: productive, Dead: dead, Idle: relays - productive - dead,
		Delivered: events, Stored: stored, DBBytes: dirSize(s.dataDir),
		NegCapable: negCap, NegChecked: negChk, NegGained: negGained,
		Series: s.eng.IngestSeries(), Kinds: kinds, RelayRows: rows,
	})
}

// handleControl triggers a one-off ingestion/maintenance action.
func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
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
		Notes    int `json:"notes"`
		Media    int `json:"media"`
		LongForm int `json:"longform"`
		GlobalGB int `json:"globalGB"`
	} `json:"retention"`
	Tor struct {
		Enabled bool   `json:"enabled"`
		Socks5  string `json:"socks5"`
	} `json:"tor"`
	Discovery []string `json:"discovery"`
	Owner     string   `json:"owner"` // read-only: current relay owner (hex), for display
}

var (
	tierNotes = []int{1, 6, 16, 1111}
	tierMedia = []int{20, 21, 22, 34235, 34236}
	tierLong  = []int{9802, 1337, 30023, 30818, 30402}
)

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
	p.Retention.Notes = tierDays(s.conf().Retention.Tiers, 1, s.conf().Retention.DefaultDays)
	p.Retention.Media = tierDays(s.conf().Retention.Tiers, 20, s.conf().Retention.DefaultDays)
	p.Retention.LongForm = tierDays(s.conf().Retention.Tiers, 30023, s.conf().Retention.DefaultDays)
	p.Retention.GlobalGB = s.conf().Retention.GlobalMaxGB
	p.Tor.Enabled = s.conf().Tor.Enabled
	p.Tor.Socks5 = s.conf().Tor.Socks5
	writeJSON(w, p)
}

func (s *Server) saveConfig(w http.ResponseWriter, r *http.Request) {
	var p settingsPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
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
		{Days: p.Retention.Notes, Kinds: tierNotes},
		{Days: p.Retention.Media, Kinds: tierMedia},
		{Days: p.Retention.LongForm, Kinds: tierLong},
	}
	nc.Retention.GlobalMaxGB = p.Retention.GlobalGB
	nc.Tor.Enabled = p.Tor.Enabled
	if p.Tor.Socks5 != "" {
		nc.Tor.Socks5 = p.Tor.Socks5
	}
	nc.Discovery.Relays = p.Discovery

	if err := config.Save(&nc, s.configPath); err != nil {
		http.Error(w, "could not write config: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Apply live by re-loading the file into the running subsystems.
	if s.reload != nil {
		if err := s.reload(); err != nil {
			writeJSON(w, map[string]string{"status": "saved", "note": "saved, but live-apply failed (" + err.Error() + ") — restart to apply"})
			return
		}
	}
	writeJSON(w, map[string]string{"status": "applied", "note": "applied live · disabling Tor or changing the bind address still needs a restart"})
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

func dirSize(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += st.Blocks * 512
		}
		return nil
	})
	return total
}
