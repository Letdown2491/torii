// Package netx holds small networking helpers shared across torii.
package netx

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP returns the source IP to use for per-IP rate limiting and connection
// caps. It honors X-Forwarded-For only when the direct TCP peer (RemoteAddr) is
// one of the trusted reverse-proxy prefixes; otherwise the header is ignored so
// a directly connected client cannot spoof its address. When trusted, it walks
// the XFF chain right to left and returns the first entry that is not itself a
// trusted proxy (the real client behind the trusted hops), falling back to the
// peer address. With no trusted prefixes configured it always returns the peer.
//
// khatru's own GetIPFromRequest trusts XFF unconditionally, so torii uses this
// for anything security-sensitive rather than the connection's reported IP.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || len(trusted) == 0 || !contains(trusted, peer) {
		return host
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err == nil && !contains(trusted, ip) {
			return ip.String()
		}
	}
	return host
}

// ParsePrefix parses a CIDR (192.0.2.0/24) or a bare address (192.0.2.5, ::1)
// treated as a single-host prefix. Shared so config parsing and its tests apply
// the exact same rule for what counts as a trusted proxy.
func ParsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func contains(trusted []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
