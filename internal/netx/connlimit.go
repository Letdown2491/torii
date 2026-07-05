package netx

import (
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// ConnLimiter caps concurrent websocket connections per client IP. Reads and
// writes are already NIP-42 AUTH-gated, so on a public instance the main abuse
// vector an anonymous attacker has left is opening many connections and never
// authenticating; this bounds that. Loopback and trusted-proxy sources are never
// capped because they aggregate many real clients (localhost, Tor, an onion, or
// a reverse proxy that didn't forward X-Forwarded-For).
//
// A nil limiter, or one built with max <= 0, is disabled: every method is a
// no-op that admits the connection.
type ConnLimiter struct {
	max     int
	trusted []netip.Prefix
	mu      sync.Mutex
	count   map[string]int
	lastLog time.Time // throttles rejection logging
}

// NewConnLimiter returns a limiter capping each non-exempt client IP to max
// concurrent connections. max <= 0 disables it.
func NewConnLimiter(max int, trusted []netip.Prefix) *ConnLimiter {
	return &ConnLimiter{max: max, trusted: trusted, count: make(map[string]int)}
}

// ClientIP resolves a request's client IP using the limiter's trusted-proxy set
// (see the package ClientIP function). Lets callers log the same address the cap
// keys off without re-threading the prefix list.
func (c *ConnLimiter) ClientIP(r *http.Request) string {
	if c == nil {
		return ClientIP(r, nil)
	}
	return ClientIP(r, c.trusted)
}

// key returns the counting key for a request, or "" when the limiter is disabled
// or the source is exempt (loopback or a trusted proxy). Unspecified/degenerate
// addresses are deliberately NOT exempt: a client could otherwise spoof
// "X-Forwarded-For: ::" through a proxy that forwards it and buy an exemption.
func (c *ConnLimiter) key(r *http.Request) string {
	if c == nil || c.max <= 0 {
		return ""
	}
	ip := ClientIP(r, c.trusted)
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsLoopback() || contains(c.trusted, a) {
		return ""
	}
	return ip
}

// Acquire admits or rejects a new connection and, when admitting, counts it.
// Call it from the pre-upgrade RejectConnection hook so the limit check and the
// increment are a single atomic step: a peek-then-count split would let a
// concurrent burst all pass the peek before any increment and blow past the cap
// (the exact flood this defends against). It returns the resolved client IP (for
// logging), whether the connection was admitted, and whether the caller should
// log this rejection. Reject logging is throttled to at most once per second so
// an attacker parked at the cap can't turn the log line into an IO amplifier.
//
// Each admitted connection must be paired with exactly one Release. khatru fires
// OnDisconnect once per upgraded connection, so wiring Release there is correct;
// a connection that passes the hook but then fails to upgrade leaks one count,
// but only against its own (attacker's) IP bucket, which self-limits.
func (c *ConnLimiter) Acquire(r *http.Request) (ip string, admitted, logReject bool) {
	k := c.key(r)
	if k == "" {
		return k, true, false // disabled or exempt: admit, don't count
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.count[k] >= c.max {
		if now := time.Now(); now.Sub(c.lastLog) >= time.Second {
			c.lastLog = now
			logReject = true
		}
		return k, false, logReject
	}
	c.count[k]++
	return k, true, false
}

// Release records a closed connection. Call it from OnDisconnect.
func (c *ConnLimiter) Release(r *http.Request) {
	k := c.key(r)
	if k == "" {
		return
	}
	c.mu.Lock()
	if c.count[k] <= 1 {
		delete(c.count, k)
	} else {
		c.count[k]--
	}
	c.mu.Unlock()
}
