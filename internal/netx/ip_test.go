package netx

import (
	"net/http"
	"net/netip"
	"testing"
)

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				t.Fatalf("bad prefix %q", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out
}

func TestClientIP(t *testing.T) {
	cases := []struct {
		name    string
		remote  string
		xff     string
		trusted []string
		want    string
	}{
		{"no trusted, xff ignored (anti-spoof)", "203.0.113.9:5000", "1.2.3.4", nil, "203.0.113.9"},
		{"untrusted peer, xff ignored (anti-spoof)", "203.0.113.9:5000", "1.2.3.4", []string{"127.0.0.1"}, "203.0.113.9"},
		{"trusted peer, single xff", "127.0.0.1:5000", "1.2.3.4", []string{"127.0.0.1"}, "1.2.3.4"},
		{"trusted peer, chain skips trusted proxies", "127.0.0.1:5000", "1.2.3.4, 10.0.0.2, 127.0.0.1", []string{"127.0.0.1", "10.0.0.0/8"}, "1.2.3.4"},
		{"trusted peer, empty xff falls back to peer", "127.0.0.1:5000", "", []string{"127.0.0.1"}, "127.0.0.1"},
		{"trusted peer, garbage xff falls back to peer", "127.0.0.1:5000", "not-an-ip", []string{"127.0.0.1"}, "127.0.0.1"},
		{"cidr trusted range", "10.0.0.7:5000", "8.8.8.8", []string{"10.0.0.0/8"}, "8.8.8.8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{RemoteAddr: tc.remote, Header: http.Header{}}
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			got := ClientIP(r, prefixes(t, tc.trusted...))
			if got != tc.want {
				t.Errorf("ClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}
