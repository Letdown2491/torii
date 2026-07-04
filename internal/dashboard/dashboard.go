// Package dashboard serves torii's built-in operational dashboard: the relay
// profiler table plus ingestion and storage stats.
package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"

	"torii/internal/config"
	"torii/internal/ingest"
)

// Server renders the dashboard from live ingestion and store state.
type Server struct {
	cfg     *config.Config
	store   eventstore.Store
	eng     *ingest.Engine
	dataDir string
}

func New(cfg *config.Config, store eventstore.Store, eng *ingest.Engine, dataDir string) *Server {
	return &Server{cfg: cfg, store: store, eng: eng, dataDir: dataDir}
}

// Register mounts the dashboard on the relay's HTTP mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/healthz", s.handleHealth)
}

// handleHealth is an unauthenticated liveness probe for Docker/Start9 health checks.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"authors":  s.eng.AuthorCount(),
		"ingested": s.eng.Ingested(),
	})
}

func (s *Server) authorized(r *http.Request) bool {
	return s.cfg.Dashboard.Token == "" || r.URL.Query().Get("token") == s.cfg.Dashboard.Token
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "forbidden: dashboard token required", http.StatusForbidden)
		return
	}
	w.Header().Set("content-type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(indexHTML))
}

type statsResponse struct {
	Name       string      `json:"name"`
	Ingested   uint64      `json:"ingested"`
	Authors    int         `json:"authors"`
	Relays     int         `json:"relays"`
	Productive int         `json:"productive"`
	Dead       int         `json:"dead"`
	Delivered  int64       `json:"delivered"` // events attributed to relays (live + backfill)
	Stored     int64       `json:"stored"`    // actual events in the store
	DBBytes    int64       `json:"dbBytes"`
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
	Neg          string `json:"neg"` // "", "yes", "no"
	NegGained    int64  `json:"negGained"`
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	relays, productive, dead, events := s.eng.Profiler().Totals()

	rows := make([]relayRow, 0)
	for _, st := range s.eng.Profiler().Snapshot() {
		ago := "—"
		if !st.LastEventAt.IsZero() {
			ago = shortDur(time.Since(st.LastEventAt))
		}
		neg := ""
		if st.NegChecked {
			if st.NegSupported {
				neg = "yes"
			} else {
				neg = "no"
			}
		}
		rows = append(rows, relayRow{
			URL: st.URL, Authors: st.Authors, Events: st.Events,
			EOSEMillis: st.EOSEMillis, LastEventAgo: ago, Dead: st.DeadWeight(),
			Neg: neg, NegGained: st.NegGained,
		})
	}

	kinds := make([]kindCount, 0)
	var stored int64
	for _, k := range s.cfg.IngestKinds() {
		if n, err := s.store.CountEvents(nostr.Filter{Kinds: []nostr.Kind{k}}); err == nil && n > 0 {
			kinds = append(kinds, kindCount{Kind: int(k), Count: n})
			stored += int64(n)
		}
	}

	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(statsResponse{
		Name:     s.cfg.RelayInfo.Name,
		Ingested: s.eng.Ingested(), Authors: s.eng.AuthorCount(),
		Relays: relays, Productive: productive, Dead: dead,
		Delivered: events, Stored: stored,
		DBBytes: dirSize(s.dataDir), Kinds: kinds, RelayRows: rows,
	})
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

// dirSize sums actual on-disk block usage (sparse-aware) under dir.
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
