// Command torii runs a private, outbox-aware nostr aggregator relay.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"torii/internal/config"
	"torii/internal/ingest"
	"torii/internal/relay"
	"torii/internal/retention"
	"torii/internal/store"
)

func main() {
	configPath := flag.String("config", "config.toml", "path to the TOML config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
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

	srv := &http.Server{Addr: cfg.ListenAddr, Handler: rl}

	go func() {
		log.Printf("torii %s listening on %s (%d members, %d ingesting)",
			relay.Version, cfg.ListenAddr,
			len(cfg.ResolvedMembers()), len(cfg.IngestPubkeys()))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	// Start outbox ingestion of the aggregated follow graph.
	ingestCtx, stopIngest := context.WithCancel(context.Background())
	eng := ingest.New(cfg, rl, db, log.Default())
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
