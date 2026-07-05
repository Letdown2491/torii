package netx

import (
	"net/http"
	"testing"
)

func req(remote, xff string) *http.Request {
	r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestConnLimiterDisabled(t *testing.T) {
	c := NewConnLimiter(0, nil) // 0 = disabled
	r := req("203.0.113.9:5000", "")
	for i := 0; i < 100; i++ {
		if !c.Allowed(r) {
			t.Fatal("disabled limiter must always allow")
		}
		c.Acquire(r)
	}
}

func TestConnLimiterCapsPerIP(t *testing.T) {
	c := NewConnLimiter(2, nil)
	a := req("203.0.113.9:5000", "")
	b := req("198.51.100.7:5000", "")

	if !c.Allowed(a) {
		t.Fatal("first conn should be allowed")
	}
	c.Acquire(a)
	c.Acquire(a) // now at 2
	if c.Allowed(a) {
		t.Fatal("third conn from same IP must be rejected")
	}
	if !c.Allowed(b) {
		t.Fatal("a different IP must not be affected")
	}
	c.Release(a) // back to 1
	if !c.Allowed(a) {
		t.Fatal("after release the IP should be admitted again")
	}
}

func TestConnLimiterExemptsLoopbackAndProxy(t *testing.T) {
	trusted := prefixes(t, "10.0.0.0/8")
	c := NewConnLimiter(1, trusted)

	// loopback: never capped
	lo := req("127.0.0.1:5000", "")
	c.Acquire(lo)
	c.Acquire(lo)
	if !c.Allowed(lo) {
		t.Fatal("loopback must never be capped")
	}

	// trusted proxy with no XFF resolves to the proxy IP -> exempt
	prox := req("10.0.0.2:5000", "")
	c.Acquire(prox)
	c.Acquire(prox)
	if !c.Allowed(prox) {
		t.Fatal("trusted-proxy source (no XFF) must be exempt")
	}

	// real client behind the trusted proxy (via XFF) IS capped
	client := req("10.0.0.2:5000", "203.0.113.5")
	c.Acquire(client)
	if c.Allowed(client) {
		t.Fatal("real client behind proxy should be capped at 1")
	}
}
