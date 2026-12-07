package netx

import (
	"net"
	"net/url"
	"os"
)

// LoopbackRelaysEnv names the environment variable that lets torii dial relays
// on literal loopback IPs (127.0.0.0/8, ::1). It exists only for the black-box
// test suite in tests/blackbox, which runs fake upstream relays on loopback to
// exercise outbox routing, inbox collection, ingest and DM routing. Hostnames
// (including "localhost") and every other private range stay blocked, and the
// avatar proxy never consults it. The dashboard cannot set it.
const LoopbackRelaysEnv = "TORII_TEST_ALLOW_LOOPBACK_RELAYS"

var loopbackRelaysAllowed = os.Getenv(LoopbackRelaysEnv) == "1"

// LoopbackRelaysAllowed reports whether the test-only loopback escape is on.
func LoopbackRelaysAllowed() bool { return loopbackRelaysAllowed }

// IsLoopbackIPURL reports whether raw's host is a literal loopback IP.
func IsLoopbackIPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
