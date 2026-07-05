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

func admit(t *testing.T, c *ConnLimiter, r *http.Request) bool {
	t.Helper()
	_, ok, _ := c.Acquire(r)
	return ok
}

func TestConnLimiterDisabled(t *testing.T) {
	c := NewConnLimiter(0, nil) // 0 = disabled
	r := req("203.0.113.9:5000", "")
	for i := 0; i < 100; i++ {
		if !admit(t, c, r) {
			t.Fatal("disabled limiter must always admit")
		}
	}
}

func TestConnLimiterCapsPerIP(t *testing.T) {
	c := NewConnLimiter(2, nil)
	a := req("203.0.113.9:5000", "")
	b := req("198.51.100.7:5000", "")

	if !admit(t, c, a) || !admit(t, c, a) {
		t.Fatal("first two conns should be admitted")
	}
	if admit(t, c, a) {
		t.Fatal("third conn from same IP must be rejected")
	}
	if !admit(t, c, b) {
		t.Fatal("a different IP must not be affected")
	}
	c.Release(a) // back to 1
	if !admit(t, c, a) {
		t.Fatal("after release the IP should be admitted again")
	}
}

// Acquire must be atomic: a burst of checks with no interleaved Release must not
// exceed the cap (the pre-fix peek/increment split let bursts blow past it).
func TestConnLimiterAtomicUnderBurst(t *testing.T) {
	c := NewConnLimiter(3, nil)
	r := req("203.0.113.9:5000", "")
	admitted := 0
	for i := 0; i < 50; i++ {
		if ok := admit(t, c, r); ok {
			admitted++
		}
	}
	if admitted != 3 {
		t.Fatalf("cap=3 admitted %d connections, want exactly 3", admitted)
	}
}

func TestConnLimiterRejectLogThrottled(t *testing.T) {
	c := NewConnLimiter(1, nil)
	r := req("203.0.113.9:5000", "")
	admit(t, c, r) // fill to cap
	if _, ok, logIt := c.Acquire(r); ok || !logIt {
		t.Fatal("first rejection should be logged")
	}
	if _, ok, logIt := c.Acquire(r); ok || logIt {
		t.Fatal("a rejection within 1s of the last must not be logged")
	}
}

func TestConnLimiterExemptsLoopbackAndProxy(t *testing.T) {
	trusted := prefixes(t, "10.0.0.0/8")
	c := NewConnLimiter(1, trusted)

	// loopback: never capped
	lo := req("127.0.0.1:5000", "")
	admit(t, c, lo)
	admit(t, c, lo)
	if !admit(t, c, lo) {
		t.Fatal("loopback must never be capped")
	}

	// trusted proxy with no XFF resolves to the proxy IP -> exempt
	prox := req("10.0.0.2:5000", "")
	admit(t, c, prox)
	admit(t, c, prox)
	if !admit(t, c, prox) {
		t.Fatal("trusted-proxy source (no XFF) must be exempt")
	}

	// real client behind the trusted proxy (via XFF) IS capped
	client := req("10.0.0.2:5000", "203.0.113.5")
	if !admit(t, c, client) {
		t.Fatal("first real client should be admitted")
	}
	if admit(t, c, client) {
		t.Fatal("real client behind proxy should be capped at 1")
	}
}
