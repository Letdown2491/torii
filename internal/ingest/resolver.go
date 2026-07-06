package ingest

import (
	"context"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip10"
	"fiatjaf.com/nostr/nip27"
	"fiatjaf.com/nostr/sdk"

	"torii/internal/config"
)

// Reference resolution ("feed hydration") makes a torii-only feed self-contained.
// torii ingests events authored by your follows, but a follow's reply points at
// a parent authored by someone you don't follow, and a quote/repost points at a
// note by a non-follow — events torii never ingested. Without them a client
// pointed only at torii shows empty "in reply to" boxes. So when we ingest a
// follow's event, we fetch the events it references (parent, thread root, quoted,
// reposted) plus those authors' profiles into the local store.
//
// Depth is 1 by construction: we only enqueue events received on the primary
// ingestion path (the live/backfill subscriptions); resolved events are stored
// via a different path (pub.Store), so they never re-enqueue.

const (
	resolveWorkers = 4
	resolveQueue   = 512
	maxResolveRefs = 8 // cap refs per event so a tag-spam note can't fan out
	resolveSeenCap = 8000
	resolveTimeout = 20 * time.Second
)

// maxListRefs caps how many references torii hydrates from a single bookmark or
// pin list. Generous (these lists are meant to be deep) but bounded so a
// pathological list can't fan out without limit.
const maxListRefs = 500

// isContentList reports whether a kind is one of the member lists torii hydrates
// (fetches referenced items for) and retention protects: see config.ContentListKinds.
func isContentList(k nostr.Kind) bool { return slices.Contains(config.ContentListKinds, k) }

// pointerFromTag maps a NIP-51 e/a reference tag to its pointer; ok is false for a
// non-reference (p/t/word/relay) or malformed tag. Single source of the "which tags
// are hydratable, and to what pointer type" rule.
func pointerFromTag(t nostr.Tag) (nostr.Pointer, bool) {
	if len(t) < 2 {
		return nil, false
	}
	switch t[0] {
	case "e":
		if p, err := nostr.EventPointerFromTag(t); err == nil {
			return p, true
		}
	case "a":
		if p, err := nostr.EntityPointerFromTag(t); err == nil {
			return p, true
		}
	}
	return nil, false
}

// stripPrivateHints returns ptr with any loopback/private relay hints removed, so a
// hint from an untrusted tag can't aim torii's outbound fetch at an internal host.
func stripPrivateHints(ptr nostr.Pointer) nostr.Pointer {
	switch p := ptr.(type) {
	case nostr.EventPointer:
		p.Relays = publicHints(p.Relays)
		return p
	case nostr.EntityPointer:
		p.Relays = publicHints(p.Relays)
		return p
	case nostr.ProfilePointer:
		p.Relays = publicHints(p.Relays)
		return p
	}
	return ptr
}

func publicHints(relays []string) []string {
	if len(relays) == 0 {
		return relays
	}
	out := make([]string, 0, len(relays))
	for _, r := range relays {
		if !isLocalOrPrivateURL(r) {
			out = append(out, r)
		}
	}
	return out
}

func (e *Engine) startResolver(ctx context.Context) {
	e.resolveMu.Lock()
	if e.resolveQ != nil { // already started
		e.resolveMu.Unlock()
		return
	}
	e.resolveQ = make(chan nostr.Event, resolveQueue)
	e.resolveMu.Unlock()
	for i := 0; i < resolveWorkers; i++ {
		go e.resolveWorker(ctx)
	}
}

// enqueueRefs queues a primary (follow-authored) event for reference resolution.
// Best-effort: if the queue is full it drops rather than blocking ingestion.
func (e *Engine) enqueueRefs(evt nostr.Event) {
	e.resolveMu.Lock()
	q := e.resolveQ
	e.resolveMu.Unlock()
	if q == nil {
		return
	}
	select {
	case q <- evt:
	default:
	}
}

func (e *Engine) resolveWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-e.resolveQ:
			e.safeCall("resolveRefs", func() { e.resolveRefs(ctx, evt) })
		}
	}
}

func (e *Engine) resolveRefs(ctx context.Context, evt nostr.Event) {
	ptrs := referencePointers(evt)
	refLimit := maxResolveRefs
	if isContentList(evt.Kind) {
		refLimit = maxListRefs // bookmark/pin lists are meant to be deep
	}
	if len(ptrs) > refLimit {
		if isContentList(evt.Kind) {
			e.log.Printf("resolve: list %s references %d items, hydrating the first %d",
				evt.ID.Hex()[:8], len(ptrs), refLimit)
		}
		ptrs = ptrs[:refLimit]
	}
	for _, ptr := range ptrs {
		e.resolvePointer(ctx, ptr)
	}
}

// resolvePointer fetches one referenced pointer into the local store (an event via
// FetchSpecificEvent, or a bare profile mention). Deduped by AsTagReference across
// the session. Shared by feed hydration and private-list hydration.
func (e *Engine) resolvePointer(ctx context.Context, ptr nostr.Pointer) {
	if !e.markResolveSeen(ptr.AsTagReference()) {
		return
	}
	// Drop loopback/private relay hints before handing the pointer to the SDK: the
	// hints come from untrusted tags (a followed author's event, or a member's own
	// bookmark) and would otherwise let torii be aimed at internal hosts (SSRF).
	ptr = stripPrivateHints(ptr)
	// A bare mention (nostr:npub / nprofile): hydrate the profile so the name
	// renders; there's no event to fetch.
	if pp, ok := ptr.(nostr.ProfilePointer); ok {
		pctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		e.sys.FetchProfileMetadata(pctx, pp.PublicKey)
		cancel()
		return
	}
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	// Default params: check the local store first (free dedup), fetch from the
	// event/author relays otherwise, don't auto-publish (we store it ourselves
	// without broadcasting: it's old context, not a new feed item).
	fetched, _, err := e.sys.FetchSpecificEvent(rctx, ptr, sdk.FetchSpecificEventParameters{})
	cancel()
	if err != nil || fetched == nil {
		return
	}
	stored, err := e.pub.Store(*fetched)
	if err != nil {
		return
	}
	if stored {
		e.log.Printf("resolve: hydrated referenced %s (kind %d) into the local feed", fetched.ID.Hex()[:8], fetched.Kind)
	}
	// Hydrate the author's profile so the preview shows a name/avatar, not a bare
	// pubkey. FetchProfileMetadata checks the store first and persists the kind:0
	// it fetches, so this is cheap when we already have it.
	pctx, pcancel := context.WithTimeout(ctx, resolveTimeout)
	e.sys.FetchProfileMetadata(pctx, fetched.PubKey)
	pcancel()
}

// referencePointers extracts what an event points at: for notes, the reply parent
// + thread root (NIP-10), quoted notes (NIP-18 q tags), repost targets (kind
// 6/16), and the nostr:nevent/note/naddr/npub references embedded in the content
// (the coverage tags alone miss). For bookmark/pin lists, the e (events) and a
// (addressable) entries they collect. Event references come first so a note full
// of @mentions can't crowd a linked note out of the per-event cap.
func referencePointers(evt nostr.Event) []nostr.Pointer {
	var events, profiles []nostr.Pointer
	addEvent := func(p nostr.Pointer) {
		if p != nil {
			events = append(events, p)
		}
	}
	addTagRefs := func(tag string) {
		for t := range evt.Tags.FindAll(tag) {
			if p, ok := pointerFromTag(t); ok {
				addEvent(p)
			}
		}
	}
	if evt.Kind == 1 || evt.Kind == 1111 {
		addEvent(nip10.GetImmediateParent(evt.Tags))
		addEvent(nip10.GetThreadRoot(evt.Tags))
		for b := range nip27.Parse(evt.Content) {
			switch b.Pointer.(type) {
			case nil:
				// plain text
			case nostr.ProfilePointer:
				profiles = append(profiles, b.Pointer)
			default:
				events = append(events, b.Pointer)
			}
		}
	}
	if evt.Kind == 6 || evt.Kind == 16 {
		if t := evt.Tags.Find("e"); t != nil {
			if p, err := nostr.EventPointerFromTag(t); err == nil {
				addEvent(p)
			}
		}
	}
	// NIP-18 quotes are event references under the q tag name.
	for t := range evt.Tags.FindAll("q") {
		if p, err := nostr.EventPointerFromTag(t); err == nil {
			addEvent(p)
		}
	}
	// Bookmark/pin lists point at their contents by e (events) and a (addressable
	// coordinates); hydrate both so a torii-only client can render the list.
	if isContentList(evt.Kind) {
		addTagRefs("e")
		addTagRefs("a")
	}
	return append(events, profiles...)
}

// hydrateMemberLists enqueues a member's stored bookmark/pin lists for reference
// resolution, so the notes they point at get fetched into the local store. Used
// after an import lands (those lists reference events by id that torii never
// ingested); live list publishes are hydrated via OnMemberPublish.
func (e *Engine) hydrateMemberLists(member nostr.PubKey) {
	for evt := range e.store.QueryEvents(nostr.Filter{Authors: []nostr.PubKey{member}, Kinds: config.ContentListKinds}, 128) {
		e.enqueueRefs(evt)
	}
}

// MemberLists returns a member's own content-list events (config.ContentListKinds),
// raw, so the dashboard can decrypt the private (encrypted-content) entries torii
// can't read itself.
func (e *Engine) MemberLists(member nostr.PubKey) []nostr.Event {
	var out []nostr.Event
	for evt := range e.store.QueryEvents(nostr.Filter{Authors: []nostr.PubKey{member}, Kinds: config.ContentListKinds}, 256) {
		out = append(out, evt)
	}
	return out
}

// hydrateAllMemberLists back-fills reference resolution for every member's stored
// bookmark/pin lists. Run once at startup so lists imported before this
// capability existed (or before any restart) get their notes fetched without
// needing a re-import. Cheap to repeat: the resolver checks the local store first
// and dedups, so already-hydrated references are skipped.
func (e *Engine) hydrateAllMemberLists() {
	for _, m := range e.conf().ResolvedMembers() {
		e.hydrateMemberLists(m.Pubkey)
	}
}

func (e *Engine) markResolveSeen(key string) bool {
	e.resolveMu.Lock()
	defer e.resolveMu.Unlock()
	if _, ok := e.resolveSeen[key]; ok {
		return false
	}
	if len(e.resolveSeen) >= resolveSeenCap {
		e.resolveSeen = make(map[string]struct{}) // crude bound: reset when full
	}
	e.resolveSeen[key] = struct{}{}
	return true
}
