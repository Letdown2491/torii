package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"fiatjaf.com/nostr"

	"torii/internal/config"
)

// relayEntry is one line of the signed-in user's NIP-65 relay list, with its
// read/write markers, for the Relays editor.
type relayEntry struct {
	URL   string `json:"url"`
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
}

// handleRelays reads or updates the signed-in member's NIP-65 relay list. GET
// returns the current list (parsed from their kind:10002 in the store). POST
// accepts a NIP-07-signed kind:10002 — torii never signs — and publishes it to
// the declared write relays + indexers. Self-scoped: you only ever see or change
// your own list.
func (s *Server) handleRelays(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if r.Method == http.MethodPost {
		evt, ok := readSignedEvent(w, r, pk, 10002)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		okRelays, failed := s.eng.PublishRelayList(ctx, evt)
		writeJSON(w, map[string]any{
			"published": len(okRelays), "failed": len(failed),
			"ok": okRelays, "failedRelays": failed,
		})
		return
	}

	// GET: current relay list, parsed per-relay from the newest kind:10002.
	entries := make([]relayEntry, 0)
	for evt := range s.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{10002}, Limit: 1,
	}, 1) {
		for _, tag := range evt.Tags {
			if len(tag) < 2 || tag[0] != "r" {
				continue
			}
			e := relayEntry{URL: tag[1], Read: true, Write: true}
			if len(tag) >= 3 {
				switch tag[2] {
				case "read":
					e.Write = false
				case "write":
					e.Read = false
				}
			}
			entries = append(entries, e)
		}
		break
	}
	writeJSON(w, entries)
}

// handleDMRelays gets (GET) or updates (POST a signed kind:10050) the caller's
// NIP-17 DM relay list — where they receive encrypted DMs. Self-scoped.
func (s *Server) handleDMRelays(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost {
		evt, ok := readSignedEvent(w, r, pk, 10050)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		okRelays, failed := s.eng.PublishDMRelayList(ctx, evt)
		writeJSON(w, map[string]any{"published": len(okRelays), "failed": len(failed)})
		return
	}

	out := s.eng.DeclaredDMRelays(r.Context(), pk)
	if out == nil {
		out = []string{}
	}
	writeJSON(w, out)
}

// handleEvents serves one paginated page of the caller's own inbox or outbox
// (self-scoped). Query params: view=inbox|outbox, before=<unix cursor>, limit.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	wotOnly := q.Get("all") != "1"       // inbox WoT filter on by default; all=1 shows everything
	hiddenOnly := q.Get("hidden") == "1" // review mode: only the WoT-filtered items
	items, next := s.eng.EventPage(pk, q.Get("view"), before, limit, wotOnly, hiddenOnly)
	writeJSON(w, map[string]any{"items": items, "nextBefore": next})
}

// handleTrust manages the caller's manual web-of-trust overrides (Trust tab). GET
// returns {allow, block} hex pubkey lists; POST {pubkey, mode: allow|block|clear}
// sets one. Self-scoped: overrides are always the caller's own.
func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Pubkey string `json:"pubkey"`
			Mode   string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil {
			http.Error(w, "malformed body", http.StatusBadRequest)
			return
		}
		target, err := config.ParsePubKey(body.Pubkey)
		if err != nil {
			http.Error(w, "invalid pubkey", http.StatusBadRequest)
			return
		}
		if body.Mode != "allow" && body.Mode != "block" && body.Mode != "clear" {
			http.Error(w, "invalid mode", http.StatusBadRequest)
			return
		}
		if !s.eng.SetTrust(pk, target, body.Mode) {
			http.Error(w, "trust list is full (max 5000)", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	allow, block := s.eng.TrustOverrides(pk)
	ms := s.eng.MemberStats(pk) // caller's own numbers, so the WoT tab works for the owner too
	writeJSON(w, map[string]any{
		"allow": s.withNames(allow), "block": s.withNames(block),
		"senders": s.eng.FilteredSenders(pk, 60),
		"wotSize": s.eng.WoTSize(pk), "inbox": ms.Inbox, "inboxTotal": ms.InboxTotal,
	})
}

// handleExport streams the caller's events as newline-delimited JSON (JSONL) for
// download. Self-scoped: scope=own (default, your authored events) or full (your
// whole entitled view); dms=1 includes your kind:1059 gift wraps.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	full := q.Get("scope") == "full"
	dms := q.Get("dms") == "1"
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="torii-export.jsonl"`)
	enc := json.NewEncoder(w)
	for ev := range s.eng.ExportEvents(r.Context(), pk, full, dms) {
		if enc.Encode(ev) != nil {
			return // client disconnected
		}
	}
}

// handleFileImport loads an uploaded JSONL of signed events into the store,
// verifying each. The file is the raw request body. Self-scoped by session;
// entitlement governs who can later read the imported events.
func (s *Server) handleFileImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.eng.BeginFileImport(pk) {
		http.Error(w, "an import is already running", http.StatusConflict)
		return
	}
	defer s.eng.EndFileImport(pk)
	// Bound a slow-dribbled upload: without a read deadline the body read could pin
	// a goroutine indefinitely (the relay sets no server ReadTimeout, for websockets).
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetReadDeadline(time.Now().Add(3 * time.Minute))
	}
	imported, duplicate, invalid := s.eng.ImportEventsJSONL(io.LimitReader(r.Body, 100<<20))
	writeJSON(w, map[string]int{"imported": imported, "duplicate": duplicate, "invalid": invalid})
}

// handleSuggest returns the caller's "your circle also follows" list: accounts
// many of their follows follow that they don't, ranked by voucher count.
// Self-scoped and store-only.
func (s *Server) handleSuggest(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, s.eng.CircleSuggestions(pk, 40))
}

// handleFollows gets (GET) or updates (POST a signed kind:3) the caller's own
// follow list, backing the "follow" action on WoT suggestions. GET returns the
// current list's tags + content for the client to append to; POST publishes a
// NIP-07-signed kind:3 to the caller's write relays. Self-scoped; torii never signs.
func (s *Server) handleFollows(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost {
		evt, ok := readSignedEvent(w, r, pk, 3)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		okRelays, failed := s.eng.PublishFollows(ctx, evt)
		writeJSON(w, map[string]any{"published": len(okRelays), "failed": len(failed)})
		return
	}
	out := map[string]any{"tags": nostr.Tags{}, "content": ""}
	for evt := range s.store.QueryEvents(nostr.Filter{
		Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{3}, Limit: 1,
	}, 1) {
		out["tags"] = evt.Tags
		out["content"] = evt.Content
		break
	}
	writeJSON(w, out)
}

// namedPub is a pubkey with its resolved display name, for the WoT override lists.
type namedPub struct {
	Pubkey string `json:"pubkey"`
	Name   string `json:"name"`
}

// withNames pairs each hex pubkey with its store-resolved display name so the WoT
// allow/block lists can show who an entry is instead of a bare key.
func (s *Server) withNames(hexes []string) []namedPub {
	out := make([]namedPub, 0, len(hexes))
	pks := make([]nostr.PubKey, 0, len(hexes))
	for _, h := range hexes {
		if pk, err := config.ParsePubKey(h); err == nil {
			pks = append(pks, pk)
		}
	}
	cards := s.eng.ProfileCards(pks)
	for _, pk := range pks {
		out = append(out, namedPub{Pubkey: pk.Hex(), Name: cards[pk].Name})
	}
	return out
}

// handleLists returns the caller's own content-list events (bookmarks, pins,
// curation sets), raw, so the dashboard can decrypt their private (encrypted)
// entries with the member's signer and submit the referenced ids to
// /api/privatelists.
func (s *Server) handleLists(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, s.eng.MemberLists(pk))
}

// handlePrivateLists (POST) receives the e/a tags the dashboard decrypted from the
// caller's private lists and replaces torii's stored set for them, so torii can
// hydrate the referenced items and protect them from retention. torii is keyless,
// so this client-assisted path is the only way it learns private-list contents.
func (s *Server) handlePrivateLists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var body struct {
		Tags []nostr.Tag `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		http.Error(w, "malformed body", http.StatusBadRequest)
		return
	}
	s.eng.SetPrivateRefs(pk, body.Tags)
	w.WriteHeader(http.StatusNoContent)
}

// handleImport runs (POST) or reports (GET) a member's history import. POST starts
// a background job — pulling the caller's own past events (all kinds) from `since`
// to now, from their write relays plus any extras — and returns immediately; the
// client polls with GET for progress. Self-scoped: the author is always the caller.
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Since  int64    `json:"since"`
			Relays []string `json:"relays"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
		s.eng.StartImport(pk, body.Since, body.Relays)
	}
	writeJSON(w, s.eng.ImportStatus(pk))
}

// handleDelete applies a member's signed NIP-09 deletion of their own events:
// verifies the kind:5 is theirs, then removes the referenced events locally and
// propagates the deletion to their write relays.
func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	evt, ok := readSignedEvent(w, r, pk, 5)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	deleted, okRelays, failed := s.eng.PublishDeletion(ctx, evt)
	writeJSON(w, map[string]any{"deleted": deleted, "published": len(okRelays), "failed": len(failed)})
}

// readSignedEvent reads a NIP-07-signed event of the given kind from the request
// body, verifying it belongs to pk (id + signature checked). On any failure it
// writes the error response and returns ok=false. Centralizing the verify keeps
// the next signed-event handler from forgetting CheckID/VerifySignature.
func readSignedEvent(w http.ResponseWriter, r *http.Request, pk nostr.PubKey, kind nostr.Kind) (nostr.Event, bool) {
	// 64 KiB suits relay lists and deletions; a kind:3 follow list needs more.
	max := int64(64 << 10)
	if kind == 3 {
		max = 1 << 20 // a follow list of thousands of p-tags
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, max))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return nostr.Event{}, false
	}
	var evt nostr.Event
	if err := json.Unmarshal(body, &evt); err != nil {
		http.Error(w, "malformed event", http.StatusBadRequest)
		return nostr.Event{}, false
	}
	if evt.Kind != kind {
		http.Error(w, "unexpected event kind", http.StatusBadRequest)
		return nostr.Event{}, false
	}
	if evt.PubKey != pk {
		http.Error(w, "you can only publish your own events", http.StatusForbidden)
		return nostr.Event{}, false
	}
	if !evt.CheckID() || !evt.VerifySignature() {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return nostr.Event{}, false
	}
	return evt, true
}

// handleDismiss hides an inbox item from the caller's own inbox (self-scoped).
func (s *Server) handleDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pk, ok := s.currentPubkey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	id, err := nostr.IDFromHex(body.ID)
	if err != nil {
		http.Error(w, "invalid event id", http.StatusBadRequest)
		return
	}
	s.eng.DismissInbox(pk, id.Hex())
	writeJSON(w, map[string]any{"ok": true})
}
