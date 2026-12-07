// Command torii runs a private, outbox-aware nostr aggregator relay.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"

	"torii/internal/config"
	"torii/internal/dashboard"
	"torii/internal/ingest"
	"torii/internal/netx"
	"torii/internal/relay"
	"torii/internal/retention"
	"torii/internal/store"
	"torii/internal/torx"
)

// negNoticeFilter wraps the log output to swallow the SDK's expected negentropy
// NOTICE lines. torii's own logs never contain "NOTICE from", so nothing of ours
// is affected. log serializes Write calls, so this needs no locking.
type negNoticeFilter struct{ w io.Writer }

func (f negNoticeFilter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("NOTICE from")) && ingest.IsNegNotice(string(p)) {
		return len(p), nil
	}
	return f.w.Write(p)
}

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

	// A public instance behind a TLS proxy needs service_url set to its wss:// URL:
	// cookieSecure() and the NIP-98 endpoint binding both key off it, so a missing
	// or non-wss value silently breaks dashboard login over TLS. Warn rather than
	// fail (the operator may still be wiring things up).
	if len(cfg.TrustedProxyPrefixes()) > 0 &&
		!strings.HasPrefix(cfg.ServiceURL, "wss") && !strings.HasPrefix(cfg.ServiceURL, "https") {
		log.Printf("WARNING: trusted_proxies is set (public TLS front) but service_url=%q is not wss://; "+
			"dashboard session cookies won't be Secure and NIP-98 login binding may not match. "+
			"Set service_url to your public wss:// URL.", cfg.ServiceURL)
	}
	// The AUTH-lockout guard: NIP-42 requires the client-signed relay URL to match
	// what the relay computes for itself. Behind a TLS proxy that doesn't forward
	// X-Forwarded-Host/Proto, torii derives ws://internal-host and rejects every
	// client's AUTH tag, so with AuthRequired the whole relay is unreachable and
	// silent. Warn on any non-loopback bind that hasn't set service_url.
	if cfg.ServiceURL == "" && isNonLoopbackBind(cfg.ListenAddr) {
		log.Printf("WARNING: listen_addr=%q is not loopback and service_url is unset. If torii is "+
			"behind a TLS-terminating proxy, clients sign NIP-42 AUTH for wss://<public-host> while "+
			"torii computes a different URL, so every AUTH is rejected and the relay is unreachable. "+
			"Set service_url to your public wss:// URL.", cfg.ListenAddr)
	}

	if netx.LoopbackRelaysAllowed() {
		log.Printf("WARNING: %s=1: torii will dial relays on loopback IPs. "+
			"This is for the black-box test suite only; never set it on a real instance.", netx.LoopbackRelaysEnv)
	}

	// Quiet the SDK's per-event info spam unless asked for it.
	if !*verbose {
		nostr.InfoLogger.SetOutput(io.Discard)
	}

	// Drop the expected negentropy NOTICEs. The nip77 sync opens its own relay
	// connection and logs incapable-relay notices through the std logger (bypassing
	// the pool's notice handler), so this filter is the only place to catch them.
	// They're handled — REQ backfill covers those relays and NegSkip stops us
	// re-probing them — so they're pure noise. Real notices still pass through.
	log.SetOutput(negNoticeFilter{log.Writer()})

	// Route outbound source-relay connections (incl. .onion) through Tor.
	if cfg.Tor.Enabled {
		if err := torx.Enable(cfg.Tor.Socks5); err != nil {
			log.Fatalf("tor: %v", err)
		}
		log.Printf("tor: outbound connections routed through SOCKS5 %s", cfg.Tor.Socks5)
	}
	if len(cfg.ResolvedMembers()) == 0 {
		log.Printf("WARNING: no [[members]] configured; every read will be rejected " +
			"as unauthorized. Add at least your own npub to config.")
	}

	db, err := store.OpenHandle(filepath.Join(cfg.DataDir, "events"), cfg.MapSize(), log.Default())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer db.Close()

	rl, acc := relay.New(cfg, db)

	// Ingestion engine + retention GC (both feed the dashboard).
	ingestCtx, stopIngest := context.WithCancel(context.Background())
	eventsDir := filepath.Join(cfg.DataDir, "events")
	eng := ingest.New(cfg, rl, db, cfg.DataDir, log.Default())
	gc := retention.New(db, eventsDir,
		cfg.RetentionWindows(), cfg.MaxRetentionDays(), cfg.GlobalMaxBytes(), cfg.AllowedReaders(), log.Default())
	// Keep events referenced by members' private (encrypted) lists, which the
	// dashboard decrypts and submits (torii is keyless and can't read them).
	gc.SetProtectedIDs(eng.ProtectedIDs)
	// An import can land events older than a retention window; reset the GC's prune
	// floor so the next pass re-walks and ages them out per policy.
	eng.SetImportHook(gc.ResetFloor)

	// Outbox blaster: re-publish a member's own signed events to their NIP-65
	// write relays (and route gift wraps to recipients' DM relays). We hook OnEvent
	// (the write gate) rather than OnEventSaved so it fires for every *accepted*
	// client publish — including one torii already has in its store (khatru returns
	// OK on a store-dup but skips OnEventSaved, and "we already have it" doesn't mean
	// it's on your other relays). OnEvent only fires for client writes; ingestion
	// bypasses it. Reaching the !reject branch means the connection is an authed
	// member (writeGate enforced it), which is how gift-wrap sends are gated —
	// their author is a random key, so pubkey can't be trusted.
	if gate := rl.OnEvent; gate != nil {
		rl.OnEvent = func(ctx context.Context, evt nostr.Event) (reject bool, msg string) {
			// khatru handles each message in its own goroutine with no recover, so
			// an unrecovered panic here is fatal to the whole relay. Contain it.
			defer func() {
				if r := recover(); r != nil {
					logRecover("OnEvent", r)
					reject, msg = true, "error: could not process event"
				}
			}()
			reject, msg = gate(ctx, evt)
			if !reject {
				who, _ := khatru.GetAuthed(ctx)
				eng.OnMemberPublish(who, evt)
			}
			return reject, msg
		}
	}

	// Per-member read isolation: scope every REQ/NEG query to the events the
	// authenticated member is entitled to see — their own posts, their follows'
	// posts, and events that tag them. Members share one store but never read
	// each other's feed or inbox. Internal lookups (deletion/expiration) bypass;
	// an unauthenticated query (should be blocked by readGate already) yields
	// nothing rather than the whole store.
	if inner := rl.QueryStored; inner != nil {
		rl.QueryStored = func(ctx context.Context, filter nostr.Filter) iter.Seq[nostr.Event] {
			return recoverSeq(func() iter.Seq[nostr.Event] {
				if khatru.IsInternalCall(ctx) {
					return inner(ctx, filter)
				}
				who, ok := khatru.GetAuthed(ctx)
				if !ok {
					return nil // no auth: yield nothing
				}
				return eng.ScopeRead(ctx, who, filter, inner)
			})
		}
	}

	// The stored (REQ) path is scoped above, but live events reach clients through a
	// separate broadcast path. Without this hook khatru pushes every ingested event
	// to any subscription whose filter matches, ignoring entitlement, which would
	// leak one member's feed/inbox (and DM gift-wrap metadata) to another on a live
	// subscription. Gate the live path with the same per-member rules as ScopeRead.
	rl.PreventBroadcast = func(ws *khatru.WebSocket, _ nostr.Filter, evt nostr.Event) (prevent bool) {
		defer func() {
			if r := recover(); r != nil {
				logRecover("PreventBroadcast", r)
				prevent = true // on any panic, fail closed (don't deliver)
			}
		}()
		// A live listener can only exist for an authenticated member (readGate
		// rejects an unauthed/non-member REQ before a subscription is registered),
		// so gating on "has an authed key" is sufficient; CanServe scopes the rest.
		n := len(ws.AuthedPublicKeys)
		if n == 0 {
			return true // unauthenticated connection: deliver nothing
		}
		return !eng.CanServe(ws.AuthedPublicKeys[n-1], &evt)
	}
	// NIP-40 expiration is already wired by UseEventstore (relay.go), which starts
	// khatru's expiration manager and advertises NIP-40. torii's contribution is the
	// serve-time expired() filter in ScopeRead/CanServe, so an expired event is never
	// served even in the window before the manager deletes it from the store.

	// Route-only for other people's mail: a member sending a NIP-17 DM publishes a
	// gift wrap addressed to the recipient (a non-member). torii forwards it (via
	// blastDM in OnEvent) but shouldn't *keep* it — no member can ever read it.
	// Skip storing those; wraps addressed to a member (received / sent self-copies)
	// are kept. Ingestion writes via the publisher, not StoreEvent, so this only
	// touches client publishes.
	if inner := rl.StoreEvent; inner != nil {
		rl.StoreEvent = func(ctx context.Context, evt nostr.Event) (err error) {
			defer func() {
				if r := recover(); r != nil {
					logRecover("StoreEvent", r)
					err = errors.New("error: could not store event")
				}
			}()
			if eng.RouteOnly(evt) {
				return nil // accepted (client gets OK) + routed, just not stored
			}
			return inner(ctx, evt)
		}
	}

	// COUNT (NIP-45) takes a different code path than REQ and would otherwise
	// bypass the scoping above — leaking another member's archive/inbox size or
	// probing event existence by id. Only allow a member to count their own data.
	if innerCount := rl.Count; innerCount != nil {
		rl.Count = func(ctx context.Context, filter nostr.Filter) (n uint32, err error) {
			defer func() {
				if r := recover(); r != nil {
					logRecover("Count", r)
					// Return an error, not a misleading 0 (which reads as "you have
					// no events"); the client sees the count failed.
					n, err = 0, errors.New("error: count failed")
				}
			}()
			if khatru.IsInternalCall(ctx) {
				return innerCount(ctx, filter)
			}
			who, ok := khatru.GetAuthed(ctx)
			if !ok || !eng.CountAllowed(who, filter) {
				return 0, nil
			}
			// When the WoT filter is on, a self inbox count must match what REQ
			// returns (entitlement + WoT), not the raw store total.
			if c, ok := eng.WoTCount(who, filter); ok {
				return c, nil
			}
			return innerCount(ctx, filter)
		}
	}

	// Log raw websocket connects so a client reaching torii is visible even
	// before it does anything — a bare "can I open the socket?" check never
	// triggers NIP-42 auth, so without this it would leave no trace.
	// Per-IP connection cap for public instances: bound anonymous connection
	// floods (reads/writes are already AUTH-gated, so an unauthenticated flood is
	// the main lever left). Disabled by default; loopback/proxy sources exempt.
	climit := netx.NewConnLimiter(cfg.MaxConnsPerIP, cfg.TrustedProxyPrefixes())
	rl.RejectConnection = func(r *http.Request) bool {
		ip, admitted, logReject := climit.Acquire(r)
		if admitted {
			return false
		}
		if logReject {
			log.Printf("conn: rejecting connections from %s (per-IP cap %d reached)", ip, cfg.MaxConnsPerIP)
		}
		return true
	}

	clog := &connLogger{}
	rl.OnConnect = func(ctx context.Context) {
		ip := khatru.GetIP(ctx)
		if conn := khatru.GetConnection(ctx); conn != nil {
			ip = climit.ClientIP(conn.Request)
		}
		clog.log(ip)
	}

	rl.OnDisconnect = func(ctx context.Context) {
		if conn := khatru.GetConnection(ctx); conn != nil {
			climit.Release(conn.Request)
		}
	}

	// Log NIP-42 authentications so you can see who's actually connected (and
	// spot a client authenticating with the wrong key — it'll show as a
	// non-member whose reads/writes then get restricted).
	rl.OnAuth = func(_ context.Context, pk nostr.PubKey) {
		if acc.Allows(pk) {
			log.Printf("auth: member %s connected", pk.Hex()[:8])
		} else {
			log.Printf("auth: non-member %s authenticated, reads/writes restricted", pk.Hex()[:8])
		}
	}

	// Mount the operational dashboard on the relay's HTTP mux (browsers get the
	// dashboard at /; nostr clients still get NIP-11 / websockets there).
	dash := dashboard.New(cfg, db, eng, gc, eventsDir, *configPath, relay.Version)

	// Live-apply settings saved from the dashboard, without a restart: swap the
	// allowlist, retention policy, engine graph/config, and (if newly enabled) Tor.
	reload := func() error {
		nc, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		acc.Set(nc.AllowedReaders())
		gc.SetPolicy(nc.RetentionWindows(), nc.MaxRetentionDays(), nc.GlobalMaxBytes())
		gc.SetMembers(nc.AllowedReaders())
		eng.Reload(nc)
		eng.RefreshWoT() // pick up a wot_inbox toggle promptly (no-op when off)
		dash.SetConfig(nc)
		if nc.Tor.Enabled && !torx.Active() {
			if err := torx.Enable(nc.Tor.Socks5); err != nil {
				log.Printf("tor: enable via settings failed: %v", err)
			} else {
				log.Printf("tor: outbound routing enabled via settings (%s)", nc.Tor.Socks5)
			}
		}
		log.Printf("settings: reloaded and applied live")
		return nil
	}
	dash.SetReload(reload)

	// NIP-86 relay management API (member allow/ban/list), gated to the owner.
	wireManagement(rl, *configPath, reload)

	// /healthz always lives on the (public) relay port for container/monitoring
	// checks. When dashboard.listen_addr is set, the dashboard UI + API bind to
	// that private address instead of the relay port, so a public relay doesn't
	// expose the login/settings control plane; otherwise they share the port.
	dash.RegisterHealth(rl.Router())
	var dashSrv *http.Server
	if addr := cfg.Dashboard.ListenAddr; addr != "" {
		dmux := http.NewServeMux()
		dash.Register(dmux)
		dashSrv = hardenedServer(addr, dmux)
		go func() {
			log.Printf("dashboard on private listener %s (relay port serves the wire protocol + healthz only)", addr)
			if err := dashSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("dashboard http server: %v", err)
			}
		}()
	} else {
		dash.Register(rl.Router())
	}

	srv := hardenedServer(cfg.ListenAddr, rl)
	go func() {
		log.Printf("torii %s listening on %s (%d members, %d ingesting)",
			relay.Version, cfg.ListenAddr,
			len(cfg.ResolvedMembers()), len(cfg.IngestPubkeys()))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	// When routing over Tor, wait for a working circuit before the first
	// resolution so it doesn't race Tor's bootstrap and cache empty results.
	if cfg.Tor.Enabled {
		log.Printf("tor: waiting for a circuit before resolving the follow graph...")
		if torx.WaitReady(cfg.Tor.Socks5, 120*time.Second) {
			log.Printf("tor: circuit ready")
		} else {
			log.Printf("tor: WARNING no circuit after 120s, resolution may be degraded")
		}
	}

	go eng.Run(ingestCtx)
	go gc.Run(ingestCtx, time.Duration(cfg.Retention.GCIntervalMinutes)*time.Minute)

	// Reclaim dead LMDB pages without a restart: periodically compact the store
	// in place when it has bloated past its live size (a no-op below the floor).
	// The startup pass (in OpenHandle) is a safety net for a store left bloated
	// across a restart; this steady-state ticker is what actually holds the file
	// down, since a fresh ingestion burst re-inflates the high-water mark and the
	// startup compaction alone would be undone within minutes.
	go func() {
		t := time.NewTicker(2 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ingestCtx.Done():
				return
			case <-t.C:
				db.MaybeCompact(log.Default())
			}
		}
	}()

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
	if dashSrv != nil {
		if err := dashSrv.Shutdown(ctx); err != nil {
			log.Printf("dashboard shutdown: %v", err)
		}
	}
}

// connLogger rate-limits the "client connected" line. A public instance sees
// constant scan/connect noise, so emit at most once per interval and fold in how
// many connects were swallowed since, keeping a trace without flooding the log
// (or handing an attacker a log-IO amplifier via connection churn).
type connLogger struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func (c *connLogger) log(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.last.IsZero() && time.Since(c.last) < 5*time.Second {
		c.suppressed++
		return
	}
	msg := fmt.Sprintf("client connected: %s (awaiting NIP-42 auth)", ip)
	if c.suppressed > 0 {
		msg += fmt.Sprintf(" (+%d more since)", c.suppressed)
	}
	log.Print(msg)
	c.last = time.Now()
	c.suppressed = 0
}

// logRecover reports a contained panic from one of torii's khatru hooks.
func logRecover(hook string, r any) { log.Printf("panic in %s (recovered): %v", hook, r) }

// isNonLoopbackBind reports whether a listen address is bound to something other
// than loopback (all-interfaces, a LAN/Tailscale IP, or a non-localhost host),
// i.e. a bind where a missing service_url could break NIP-42 AUTH behind a proxy.
func isNonLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true // all interfaces
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return host != "localhost" // a hostname other than localhost
}

// recoverSeq wraps event-query construction AND iteration so a panic in either is
// logged and ends the sequence, instead of propagating up khatru's per-message
// goroutine (which has no recover of its own) and taking down the whole relay.
// build runs inside the deferred recover, so eager work (ScopeRead's setup) is
// covered too, not just yield-time panics.
func recoverSeq(build func() iter.Seq[nostr.Event]) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		defer func() {
			if r := recover(); r != nil {
				logRecover("QueryStored", r)
			}
		}()
		if seq := build(); seq != nil {
			seq(yield)
		}
	}
}

// hardenedServer builds an edge-facing http.Server for the relay and (when split
// out) the dashboard. ReadHeaderTimeout bounds how long a client may dribble
// request headers before the websocket upgrade is hijacked, the cheap slow-loris
// defense; IdleTimeout reaps idle plain-HTTP keep-alive connections but does not
// apply to an already-hijacked websocket. We deliberately omit ReadTimeout/
// WriteTimeout: a nostr REQ subscription (and NIP-77 negentropy) is a long-lived,
// mostly-idle websocket that a whole-connection deadline would sever mid-stream.
// Full-request timeouts and per-IP rate limits belong at the reverse proxy in
// front of a public instance (see deploy/Caddyfile.example); this is defense-in-depth.
func hardenedServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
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
