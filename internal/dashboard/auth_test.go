package dashboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/config"
)

const testHost = "example.test"
const testURL = "http://example.test/api/login"

func signLogin(t *testing.T, sk nostr.SecretKey, u, method string, at time.Time) []byte {
	t.Helper()
	evt := nostr.Event{
		Kind:      nip98Kind,
		CreatedAt: nostr.Timestamp(at.Unix()),
		Tags:      nostr.Tags{{"u", u}, {"method", method}},
		PubKey:    sk.Public(),
	}
	if err := evt.Sign(sk); err != nil {
		t.Fatalf("sign: %v", err)
	}
	b, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// testServer builds a Server whose config lists owner then member (owner is the
// first member, so it's resolved as the relay owner).
func testServer(t *testing.T, owner, member nostr.PubKey) *Server {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	toml := fmt.Sprintf("data_dir = %q\n[[members]]\npubkey = %q\n[[members]]\npubkey = %q\n",
		dir, owner.Hex(), member.Hex())
	if err := os.WriteFile(path, []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	s := &Server{sess: newSessions()}
	s.cfg.Store(cfg)
	return s
}

func postLogin(s *Server, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, testURL, bytes.NewReader(body))
	r.Host = testHost
	w := httptest.NewRecorder()
	s.handleLogin(w, r)
	return w
}

func TestLoginRoles(t *testing.T) {
	ownerSK, memberSK, strangerSK := nostr.Generate(), nostr.Generate(), nostr.Generate()
	s := testServer(t, ownerSK.Public(), memberSK.Public())
	now := time.Now()

	cases := []struct {
		name string
		sk   nostr.SecretKey
		code int
		role string
	}{
		{"owner", ownerSK, http.StatusOK, "owner"},
		{"member", memberSK, http.StatusOK, "member"},
		{"stranger", strangerSK, http.StatusForbidden, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := postLogin(s, signLogin(t, c.sk, testURL, "POST", now))
			if w.Code != c.code {
				t.Fatalf("code = %d, want %d (%s)", w.Code, c.code, w.Body.String())
			}
			if c.role != "" {
				var resp map[string]string
				json.Unmarshal(w.Body.Bytes(), &resp)
				if resp["role"] != c.role {
					t.Fatalf("role = %q, want %q", resp["role"], c.role)
				}
				if ck := w.Result().Cookies(); len(ck) == 0 || ck[0].Name != sessionCookie {
					t.Fatalf("expected a session cookie")
				}
			}
		})
	}
}

func TestLoginRejects(t *testing.T) {
	ownerSK := nostr.Generate()
	s := testServer(t, ownerSK.Public(), nostr.Generate().Public())
	now := time.Now()

	// stale event
	if w := postLogin(s, signLogin(t, ownerSK, testURL, "POST", now.Add(-5*time.Minute))); w.Code != http.StatusUnauthorized {
		t.Fatalf("stale: code = %d, want 401", w.Code)
	}
	// wrong host in u tag
	if w := postLogin(s, signLogin(t, ownerSK, "http://evil.test/api/login", "POST", now)); w.Code != http.StatusUnauthorized {
		t.Fatalf("host mismatch: code = %d, want 401", w.Code)
	}
	// tampered signature (flip a byte of the event after signing)
	body := signLogin(t, ownerSK, testURL, "POST", now)
	var evt nostr.Event
	json.Unmarshal(body, &evt)
	evt.Content = "tampered"
	bad, _ := json.Marshal(evt)
	if w := postLogin(s, bad); w.Code != http.StatusUnauthorized {
		t.Fatalf("tampered: code = %d, want 401", w.Code)
	}
	// replay: the same valid event can't be used twice
	good := signLogin(t, ownerSK, testURL, "POST", now)
	if w := postLogin(s, good); w.Code != http.StatusOK {
		t.Fatalf("first use: code = %d, want 200", w.Code)
	}
	if w := postLogin(s, good); w.Code != http.StatusUnauthorized {
		t.Fatalf("replay: code = %d, want 401", w.Code)
	}
}

func TestGating(t *testing.T) {
	ownerSK, memberSK, strangerSK := nostr.Generate(), nostr.Generate(), nostr.Generate()
	s := testServer(t, ownerSK.Public(), memberSK.Public())

	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	// build a request carrying a fresh session for pk
	req := func(pk *nostr.PubKey) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://example.test/api/stats", nil)
		if pk != nil {
			tok, _ := s.sess.create(*pk)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		}
		return r
	}
	check := func(name string, h http.HandlerFunc, r *http.Request, want int) {
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want {
			t.Fatalf("%s: code = %d, want %d", name, w.Code, want)
		}
	}

	op := ownerSK.Public()
	mp := memberSK.Public()
	sp := strangerSK.Public()

	// stats: member-min
	check("stats/owner", s.require(roleMember, ok), req(&op), http.StatusOK)
	check("stats/member", s.require(roleMember, ok), req(&mp), http.StatusOK)
	check("stats/stranger", s.require(roleMember, ok), req(&sp), http.StatusUnauthorized)
	check("stats/anon", s.require(roleMember, ok), req(nil), http.StatusUnauthorized)

	// config/control: owner-only
	check("config/owner", s.require(roleOwner, ok), req(&op), http.StatusOK)
	check("config/member", s.require(roleOwner, ok), req(&mp), http.StatusForbidden)
	check("config/stranger", s.require(roleOwner, ok), req(&sp), http.StatusUnauthorized)
}
