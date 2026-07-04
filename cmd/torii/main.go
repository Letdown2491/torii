// Command torii runs a private, outbox-aware nostr aggregator relay.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/config"
	"torii/internal/dashboard"
	"torii/internal/ingest"
	"torii/internal/relay"
	"torii/internal/retention"
	"torii/internal/store"
	"torii/internal/torx"
)

func main() {
	configPath := flag.String("config", "config.toml", "path to the TOML config file")
	verbose := flag.Bool("verbose", false, "keep the SDK's info-level logs (noisy)")
	health := flag.Bool("health", false, "probe /healthz and exit 0/1 (for container healthchecks)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// Health probe: hit /healthz over HTTP and exit, without touching the store
	// (LMDB is single-writer — the running process holds it).
	if *health {
		os.Exit(healthProbe(cfg.ListenAddr))
	}

	// Quiet the SDK's per-event info spam unless asked for it.
	if !*verbose {
		nostr.InfoLogger.SetOutput(io.Discard)
	}

	// Route outbound source-relay connections (incl. .onion) through Tor.
	if cfg.Tor.Enabled {
		if err := torx.Enable(cfg.Tor.Socks5); err != nil {
			log.Fatalf("tor: %v", err)
		}
		log.Printf("tor: outbound connections routed through SOCKS5 %s", cfg.Tor.Socks5)
	}
	if len(cfg.ResolvedMembers()) == 0 {
		log.Printf("WARNING: no [[members]] configured — every read will be rejected " +
			"as unauthorized. Add at least your own npub to config.")
	}

	db, err := store.OpenLMDB(filepath.Join(cfg.DataDir, "events"), cfg.MapSize())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer db.Close()

	rl := relay.New(cfg, db)

	// Ingestion engine (also the dashboard's data source).
	ingestCtx, stopIngest := context.WithCancel(context.Background())
	eng := ingest.New(cfg, rl, db, log.Default())

	// Mount the operational dashboard on the relay's HTTP mux (browsers get the
	// dashboard at /; nostr clients still get NIP-11 / websockets there).
	dashboard.New(cfg, db, eng, filepath.Join(cfg.DataDir, "events")).Register(rl.Router())

	srv := &http.Server{Addr: cfg.ListenAddr, Handler: rl}
	go func() {
		log.Printf("torii %s listening on %s (%d members, %d ingesting)",
			relay.Version, cfg.ListenAddr,
			len(cfg.ResolvedMembers()), len(cfg.IngestPubkeys()))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	go eng.Run(ingestCtx)

	// Bounded retention: kind-tiered age pruning + global-size backstop.
	gc := retention.New(db, filepath.Join(cfg.DataDir, "events"),
		cfg.RetentionWindows(), cfg.MaxRetentionDays(), cfg.GlobalMaxBytes(), log.Default())
	go gc.Run(ingestCtx, time.Duration(cfg.Retention.GCIntervalMinutes)*time.Minute)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Println("shutting down...")
	stopIngest()
	eng.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

// healthProbe GETs /healthz on the local listener and returns a process exit code.
func healthProbe(listenAddr string) int {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}
