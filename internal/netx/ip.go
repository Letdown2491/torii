// Package netx holds small networking helpers shared across torii.
package netx

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"torii/internal/torx"
)

type dnsGuardEntry struct {
	private bool
	at      time.Time
}

var (
	dnsGuardCache sync.Map // host -> dnsGuardEntry
	dnsGuardTTL   = 60 * time.Second
)

// IsPrivateURL reports whether raw points at a loopback / private / link-local
// host. Literal IPs (v4, v6, ULA, IPv4-mapped, bracketed) are checked directly;
// hostnames are resolved so a name that maps into private space is caught too.
// Used as an SSRF guard before torii makes an outbound fetch (avatar proxy, relay
// dials). Fails safe: an unparseable URL is treated as private; a DNS failure is
// treated as public, since the dial then fails on its own.
//
// When Tor is active it does NOT resolve hostnames locally: that would leak the
// name to the local resolver (defeating Tor), and it is unnecessary because
// outbound dials go through the SOCKS proxy and resolve at the exit, which cannot
// reach torii's own LAN or loopback. Hostname lookups are memoized briefly so the
// per-(member,relay) routing path doesn't re-resolve the same host repeatedly.
func IsPrivateURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	host := u.Hostname()
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	if torx.Active() {
		return false // don't resolve locally under Tor; the exit can't reach internal hosts
	}
	if v, ok := dnsGuardCache.Load(host); ok {
		if e := v.(dnsGuardEntry); time.Since(e.at) < dnsGuardTTL {
			return e.private
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	private := false
	for _, a := range ips {
		if isPrivateIP(a.IP) {
			private = true
			break
		}
	}
	dnsGuardCache.Store(host, dnsGuardEntry{private: private, at: time.Now()})
	return private
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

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
