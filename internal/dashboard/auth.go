package dashboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/netx"
)

// Dashboard access is gated by nostr identity. A client signs a NIP-98 HTTP-auth
// event (kind 27235) with its NIP-07 browser extension; the server verifies the
// signature, maps the pubkey to a role, and issues a session cookie so the
// extension isn't re-prompted on every 5s poll.

type role int

const (
	roleNone role = iota // rejected
	roleMember           // read-only: dashboard + stats
	roleOwner            // full: settings + controls
)

func (r role) String() string {
	switch r {
	case roleOwner:
		return "owner"
	case roleMember:
		return "member"
	default:
		return "none"
	}
}

const (
	sessionCookie   = "torii_session"
	sessionTTL      = 12 * time.Hour
	nip98Kind       = 27235
	authWindow      = 60 * time.Second // NIP-98 event freshness
	loginRateWindow = time.Minute      // per-IP sign-in rate window
	loginRateMax    = 20               // max sign-in attempts per IP per window
)

type session struct {
	pubkey nostr.PubKey
	expiry time.Time
}

type loginWindow struct {
	start time.Time
	count int
}

// sessions is an in-memory session + replay + login-rate store. All of it is
// lost on restart (users just sign in again), which is fine for a single-operator
// relay.
type sessions struct {
	mu    sync.Mutex
	m     map[string]session
	seen  map[nostr.ID]time.Time  // NIP-98 event ids seen recently (replay guard)
	login map[string]*loginWindow // per-IP sign-in attempt counters
}

func newSessions() *sessions {
	return &sessions{m: map[string]session{}, seen: map[nostr.ID]time.Time{}, login: map[string]*loginWindow{}}
}

// allowLogin rate-limits sign-in attempts per client IP so an unauthenticated
// caller can't force unbounded signature verifications.
func (s *sessions) allowLogin(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, w := range s.login {
		if now.Sub(w.start) > loginRateWindow {
			delete(s.login, k)
		}
	}
	w := s.login[ip]
	if w == nil || now.Sub(w.start) > loginRateWindow {
		s.login[ip] = &loginWindow{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= loginRateMax
}

func (s *sessions) create(pk nostr.PubKey) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	s.m[tok] = session{pubkey: pk, expiry: time.Now().Add(sessionTTL)}
	s.mu.Unlock()
	return tok, nil
}

func (s *sessions) lookup(tok string) (nostr.PubKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[tok]
	if !ok {
		return nostr.PubKey{}, false
	}
	if time.Now().After(sess.expiry) {
		delete(s.m, tok)
		return nostr.PubKey{}, false
	}
	return sess.pubkey, true
}

// newNonce returns a random hex nonce for the page's Content-Security-Policy.
func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *sessions) drop(tok string) {
	s.mu.Lock()
	delete(s.m, tok)
	s.mu.Unlock()
}

// markFresh records a NIP-98 event id, returning false if it was already used
// within the freshness window (a replay).
func (s *sessions) markFresh(id nostr.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, t := range s.seen {
		if now.Sub(t) > 2*authWindow {
			delete(s.seen, k)
		}
	}
	if _, used := s.seen[id]; used {
		return false
	}
	s.seen[id] = now
	return true
}

// roleFor maps a pubkey to its dashboard role from the current config.
func (s *Server) roleFor(pk nostr.PubKey) role {
	c := s.conf()
	switch {
	case c.IsOwner(pk):
		return roleOwner
	case c.IsMember(pk):
		return roleMember
	default:
		return roleNone
	}
}

// currentPubkey returns the signed-in pubkey from the session cookie, if any.
func (s *Server) currentPubkey(r *http.Request) (nostr.PubKey, bool) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return nostr.PubKey{}, false
	}
	return s.sess.lookup(ck.Value)
}

// requestRole resolves the effective role of a request from its session cookie,
// re-checked against the live config so a revoked member loses access at once.
// With no members configured the relay is fully locked (roleNone): the first
// member must be seeded in config.toml, never claimed anonymously over the wire
// (which, with the onion mapping to this same port, would be a remote-takeover
// window).
func (s *Server) requestRole(r *http.Request) role {
	pk, ok := s.currentPubkey(r)
	if !ok {
		return roleNone
	}
	return s.roleFor(pk)
}

// clientIP extracts the request's source IP for rate-limiting, honoring a
// trusted reverse proxy's X-Forwarded-For (see config trusted_proxies). Without
// a trusted proxy configured it uses the direct peer, so XFF can't be spoofed.
func (s *Server) clientIP(r *http.Request) string {
	return netx.ClientIP(r, s.conf().TrustedProxyPrefixes())
}

// cookieSecure reports whether session cookies should carry the Secure flag —
// only when the relay is fronted by TLS (ServiceURL wss://…/https://…), since a
// Secure cookie would be dropped over plain-http localhost/onion access.
func (s *Server) cookieSecure() bool {
	u := s.conf().ServiceURL
	return strings.HasPrefix(u, "wss") || strings.HasPrefix(u, "https")
}

// require wraps a handler with a minimum-role gate.
func (s *Server) require(min role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch have := s.requestRole(r); {
		case have >= min:
			h(w, r)
		case have == roleNone:
			http.Error(w, "unauthorized: sign in with your nostr key", http.StatusUnauthorized)
		default:
			http.Error(w, "forbidden: relay owner only", http.StatusForbidden)
		}
	}
}

// verifyNIP98 parses and validates a NIP-98 auth event from body, returning the
// signed-in pubkey.
func (s *Server) verifyNIP98(r *http.Request, body []byte) (nostr.PubKey, error) {
	var evt nostr.Event
	if err := json.Unmarshal(body, &evt); err != nil {
		return nostr.PubKey{}, fmt.Errorf("malformed auth event")
	}
	if evt.Kind != nip98Kind {
		return nostr.PubKey{}, fmt.Errorf("not a NIP-98 auth event")
	}
	if !evt.CheckID() || !evt.VerifySignature() {
		return nostr.PubKey{}, fmt.Errorf("invalid signature")
	}
	if age := time.Since(evt.CreatedAt.Time()); age > authWindow || age < -authWindow {
		return nostr.PubKey{}, fmt.Errorf("auth event is stale, check your clock and retry")
	}
	if m := evt.Tags.Find("method"); len(m) < 2 || !strings.EqualFold(m[1], http.MethodPost) {
		return nostr.PubKey{}, fmt.Errorf("auth event method mismatch")
	}
	// Bind the signature to this exact endpoint: the u-tag (required) must match
	// both the request host and path, so a NIP-98 event signed for another
	// service (or another torii endpoint) can't be replayed to /api/login.
	u := evt.Tags.Find("u")
	if len(u) < 2 {
		return nostr.PubKey{}, fmt.Errorf("auth event missing u tag")
	}
	if parsed, err := url.Parse(u[1]); err != nil || parsed.Host != r.Host || parsed.Path != r.URL.Path {
		return nostr.PubKey{}, fmt.Errorf("auth event was signed for a different endpoint")
	}
	if !s.sess.markFresh(evt.ID) {
		return nostr.PubKey{}, fmt.Errorf("auth event already used")
	}
	return evt.PubKey, nil
}

// handleLogin verifies a NIP-98 event and, if the signer is a member, issues a
// session cookie.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.sess.allowLogin(s.clientIP(r)) {
		http.Error(w, "too many sign-in attempts, wait a minute", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	pk, err := s.verifyNIP98(r, body)
	if err != nil {
		http.Error(w, "sign-in failed: "+err.Error(), http.StatusUnauthorized)
		return
	}
	rl := s.roleFor(pk)
	if rl == roleNone {
		http.Error(w, "your key is not a member of this relay", http.StatusForbidden)
		return
	}
	tok, err := s.sess.create(pk)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.cookieSecure(),
		Expires: time.Now().Add(sessionTTL),
	})
	writeJSON(w, map[string]any{
		"role": rl.String(), "pubkey": pk.Hex(),
		"wot": s.conf().WoTInboxEnabled(),
	})
}

// handleLogout clears the session.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		s.sess.drop(ck.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

// handleSession is the whoami endpoint the frontend uses to decide what to show.
// It's cheap (no network); the avatar/profile is fetched separately.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	m := map[string]any{
		"role":  s.requestRole(r).String(),
		"gated": s.conf().DashboardGated(),
		"setup": !s.conf().DashboardGated(), // no members yet → seed one in config.toml
		"wot":   s.conf().WoTInboxEnabled(),   // inbox web-of-trust filter available
	}
	if pk, ok := s.currentPubkey(r); ok {
		m["pubkey"] = pk.Hex()
		m["wotSize"] = s.eng.WoTSize(pk)
	}
	writeJSON(w, m)
}

// handleProfile resolves the signed-in user's avatar/name for the header. It may
// hit the network (via the SDK), so it's separate from the fast session check.
func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		writeJSON(w, map[string]any{})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	picture, name, npub := s.eng.Profile(ctx, pk)
	writeJSON(w, map[string]any{"pubkey": pk.Hex(), "picture": picture, "name": name, "npub": npub})
}
