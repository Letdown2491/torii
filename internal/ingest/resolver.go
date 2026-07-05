package ingest

import (
	"context"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip10"
	"fiatjaf.com/nostr/nip27"
	"fiatjaf.com/nostr/sdk"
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

// bookmarkKinds are the member lists whose referenced events torii actively
// fetches so a client pointed only at torii can render them: pinned notes
// (10001), bookmarks (10003), and categorized bookmark sets (30003). Retention
// protects a broader set (any NIP-51 list, see retention.listKinds): torii keeps
// a listed event if it's already present, but only hydrates these three.
var bookmarkKinds = []nostr.Kind{10001, 10003, 30003}

func isBookmarkKind(k nostr.Kind) bool { return slices.Contains(bookmarkKinds, k) }

func (e *Engine) startResolver(ctx context.Context) {
	e.resolveMu.Lock()
	if e.resolveQ != nil { // already started
		e.resolveMu.Unlock()
		return
	}
	e.resolveQ = make(chan nostr.Event, resolveQueue)
	e.resolveSeen = make(map[string]struct{})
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
			e.resolveRefs(ctx, evt)
		}
	}
}

func (e *Engine) resolveRefs(ctx context.Context, evt nostr.Event) {
	ptrs := referencePointers(evt)
	refLimit := maxResolveRefs
	if isBookmarkKind(evt.Kind) {
		refLimit = maxListRefs // bookmark/pin lists are meant to be deep
	}
	if len(ptrs) > refLimit {
		if isBookmarkKind(evt.Kind) {
			e.log.Printf("resolve: list %s references %d items, hydrating the first %d",
				evt.ID.Hex()[:8], len(ptrs), refLimit)
		}
		ptrs = ptrs[:refLimit]
	}
	for _, ptr := range ptrs {
		if !e.markResolveSeen(ptr.AsTagReference()) {
			continue
		}
		// A bare mention (nostr:npub / nprofile) — hydrate the profile so the name
		// renders; there's no event to fetch.
		if pp, ok := ptr.(nostr.ProfilePointer); ok {
			pctx, cancel := context.WithTimeout(ctx, resolveTimeout)
			e.sys.FetchProfileMetadata(pctx, pp.PublicKey)
			cancel()
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		// Default params: check the local store first (free dedup), fetch from the
		// event/author relays otherwise, don't auto-publish (we store it ourselves
		// without broadcasting — it's old context, not a new feed item).
		fetched, _, err := e.sys.FetchSpecificEvent(rctx, ptr, sdk.FetchSpecificEventParameters{})
		cancel()
		if err != nil || fetched == nil {
			continue
		}
		stored, err := e.pub.Store(*fetched)
		if err != nil {
			continue
		}
		if stored {
			e.log.Printf("resolve: hydrated referenced %s (kind %d) into the local feed", fetched.ID.Hex()[:8], fetched.Kind)
		}
		// Hydrate the author's profile so the preview shows a name/avatar, not a
		// bare pubkey. FetchProfileMetadata checks the store first and persists the
		// kind:0 it fetches, so this is cheap when we already have it.
		pctx, pcancel := context.WithTimeout(ctx, resolveTimeout)
		e.sys.FetchProfileMetadata(pctx, fetched.PubKey)
		pcancel()
	}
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
	evPtr := func(t nostr.Tag) (nostr.Pointer, error) { return nostr.EventPointerFromTag(t) }
	enPtr := func(t nostr.Tag) (nostr.Pointer, error) { return nostr.EntityPointerFromTag(t) }
	addTagRefs := func(tag string, from func(nostr.Tag) (nostr.Pointer, error)) {
		for t := range evt.Tags.FindAll(tag) {
			if p, err := from(t); err == nil {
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
	addTagRefs("q", evPtr)
	// Bookmark/pin lists point at their contents by e (events) and a (addressable
	// coordinates); hydrate both so a torii-only client can render the list.
	if isBookmarkKind(evt.Kind) {
		addTagRefs("e", evPtr)
		addTagRefs("a", enPtr)
	}
	return append(events, profiles...)
}

// hydrateMemberLists enqueues a member's stored bookmark/pin lists for reference
// resolution, so the notes they point at get fetched into the local store. Used
// after an import lands (those lists reference events by id that torii never
// ingested); live list publishes are hydrated via OnMemberPublish.
func (e *Engine) hydrateMemberLists(member nostr.PubKey) {
	for evt := range e.store.QueryEvents(nostr.Filter{Authors: []nostr.PubKey{member}, Kinds: bookmarkKinds}, 128) {
		e.enqueueRefs(evt)
	}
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
