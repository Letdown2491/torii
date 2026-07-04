// Package torx routes torii's outbound connections through a SOCKS5 (Tor) proxy.
package torx

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

var active atomic.Bool

// Active reports whether outbound Tor routing is currently installed.
func Active() bool { return active.Load() }

// WaitReady blocks until a TCP connection can be built through the SOCKS proxy
// — i.e. Tor has a working circuit — or the timeout elapses. This prevents the
// first follow-graph resolution from racing Tor's bootstrap (which would fail
// and poison the SDK caches with empty results).
func WaitReady(socks5Addr string, timeout time.Duration) bool {
	dialer, err := proxy.SOCKS5("tcp", socks5Addr, nil, proxy.Direct)
	if err != nil {
		return false
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := dialer.Dial("tcp", "relay.primal.net:443"); err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(3 * time.Second)
	}
	return false
}

// Enable installs a SOCKS5 dialer on http.DefaultTransport so every outbound
// connection — the source-relay websockets, including .onion hosts — is dialed
// through the proxy at socks5Addr (e.g. Tor at 127.0.0.1:9050 or tor:9050).
//
// The relay Pool dials with http.DefaultClient (which falls back to
// http.DefaultTransport), so replacing the transport's dialer transparently
// Tor-routes all of it. Host names are passed to the proxy for resolution, so
// .onion addresses resolve inside Tor.
func Enable(socks5Addr string) error {
	dialer, err := proxy.SOCKS5("tcp", socks5Addr, nil, proxy.Direct)
	if err != nil {
		return fmt.Errorf("building SOCKS5 dialer for %s: %w", socks5Addr, err)
	}
	cd, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return fmt.Errorf("SOCKS5 dialer does not support contexts")
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("http.DefaultTransport is not *http.Transport; cannot install Tor dialer")
	}
	t := base.Clone()
	t.DialContext = cd.DialContext
	http.DefaultTransport = t
	active.Store(true)
	return nil
}
