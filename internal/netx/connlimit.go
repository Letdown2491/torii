package netx

import (
	"net/http"
	"net/netip"
	"sync"
)

// ConnLimiter caps concurrent websocket connections per client IP. Reads and
// writes are already NIP-42 AUTH-gated, so on a public instance the main abuse
// vector an anonymous attacker has left is opening many connections and never
// authenticating; this bounds that. Loopback, unspecified, and trusted-proxy
// sources are never capped because they aggregate many real clients (localhost,
// Tor, an onion, or a reverse proxy that didn't forward X-Forwarded-For).
//
// A nil limiter, or one built with max <= 0, is disabled: every method is a
// no-op that admits the connection.
type ConnLimiter struct {
	max     int
	trusted []netip.Prefix
	mu      sync.Mutex
	count   map[string]int
}

// NewConnLimiter returns a limiter capping each non-exempt client IP to max
// concurrent connections. max <= 0 disables it.
func NewConnLimiter(max int, trusted []netip.Prefix) *ConnLimiter {
	return &ConnLimiter{max: max, trusted: trusted, count: make(map[string]int)}
}

// key returns the counting key for a request, or "" when the limiter is disabled
// or the source is exempt (and thus never counted or capped).
func (c *ConnLimiter) key(r *http.Request) string {
	if c == nil || c.max <= 0 {
		return ""
	}
	ip := ClientIP(r, c.trusted)
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsLoopback() || a.IsUnspecified() || contains(c.trusted, a) {
		return ""
	}
	return ip
}

// Allowed reports whether a new connection from r may proceed. It only peeks, so
// call it from the pre-upgrade RejectConnection hook; Acquire does the counting.
func (c *ConnLimiter) Allowed(r *http.Request) bool {
	k := c.key(r)
	if k == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count[k] < c.max
}

// Acquire records an established connection. Pair it with Release; call it from
// OnConnect (which fires once per successfully upgraded connection).
func (c *ConnLimiter) Acquire(r *http.Request) {
	k := c.key(r)
	if k == "" {
		return
	}
	c.mu.Lock()
	c.count[k]++
	c.mu.Unlock()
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
