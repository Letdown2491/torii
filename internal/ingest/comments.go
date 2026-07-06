package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"fiatjaf.com/nostr"
)

// Comments on your own addressable content (articles, wikis, classifieds, ...).
// These are anchored to the content's addressable coordinate (NIP-22 `A` tag =
// kind:pubkey:d), not to an event id, so neither the inbox (which only catches
// comments that p-tag you, and only ~30 days back) nor the event-thread backfill
// (which is `e`-anchored) gathers them. Worse, the content is kept forever
// (addressable) while comments are a 30-day regular kind, so an old article
// structurally outlives its comment history. This sweeps a member's own
// addressable content and backfills the full comment tree by coordinate, records
// the comments as readable thread context, and protects them from the age prune so
// they persist as long as the content does.

// commentableKinds are the addressable content kinds a member can author that carry
// NIP-22 comment threads.
var commentableKinds = []nostr.Kind{30023, 30818, 30402, 34235, 34236}

const (
	maxMemberArticles    = 500              // addressable events swept per member
	commentSweepDelay    = 90 * time.Second // let the store fill after startup before the first sweep
	commentSweepInterval = 6 * time.Hour    // re-sweep so new comments on old content are picked up
	maxProtectedCoords   = 2000             // distinct coordinates whose comments are kept (bounds total)
)

// startCommentSweeper backfills comments on members' own addressable content: once
// shortly after startup (so the store has had time to ingest the content), then on
// a slow ticker so comments posted later still get pulled.
func (e *Engine) startCommentSweeper(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(commentSweepDelay):
		}
		e.safeCall("sweepComments", func() { e.sweepComments(ctx) })
		t := time.NewTicker(commentSweepInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.safeCall("sweepComments", func() { e.sweepComments(ctx) })
			}
		}
	}()
}

func (e *Engine) sweepComments(ctx context.Context) {
	if !e.conf().CommentBackfillEnabled() {
		return
	}
	for _, m := range memberPubkeys(e.conf()) {
		if ctx.Err() != nil {
			return
		}
		e.backfillMemberComments(m)
	}
}

// backfillMemberComments enqueues a comment backfill for each of a member's own
// addressable content coordinates found in the store, and first drops protection
// for any coordinate the member no longer has (a deleted/replaced article), so the
// protected set self-heals like the list-ref protection does. Bounded per member.
func (e *Engine) backfillMemberComments(member nostr.PubKey) {
	live := make(map[string]bool)
	for ev := range e.store.QueryEvents(nostr.Filter{Authors: []nostr.PubKey{member}, Kinds: commentableKinds}, maxMemberArticles) {
		if coord := coordinateOf(ev); coord != "" {
			live[coord] = true
		}
		if len(live) >= maxMemberArticles {
			e.log.Printf("comments: member %s has more than %d addressable items; sweeping the newest", member.Hex()[:8], maxMemberArticles)
			break
		}
	}
	e.pruneMemberCoords(member.Hex(), live) // deleted articles stop protecting their comments
	for coord := range live {
		select {
		case e.threadQ <- threadJob{member: member, coord: coord}:
		default: // queue full: this coordinate waits for the next sweep
			return
		}
	}
}

// coordinateOf builds the addressable coordinate (kind:pubkey:d) for an addressable
// event, or "" if it isn't addressable.
func coordinateOf(ev nostr.Event) string {
	if ev.Kind < 30000 || ev.Kind >= 40000 {
		return ""
	}
	d := ""
	if t := ev.Tags.Find("d"); len(t) >= 2 {
		d = t[1]
	}
	return fmt.Sprintf("%d:%s:%s", ev.Kind, ev.PubKey.Hex(), d)
}

// fetchCoordComments fetches the comment tree for one addressable coordinate. NIP-22
// stamps the root scope (`A`) on every comment in the thread, so one query per tag
// convention gathers the whole tree; kind 1 covers legacy `a`-tag comments. Fetched
// comments become readable thread context for the member and are protected from the
// age prune.
func (e *Engine) fetchCoordComments(ctx context.Context, job threadJob, relays []string) {
	seen := make(map[nostr.ID]bool)
	ids := make([]string, 0, 64)
	capped := false
	// `A` is the spec-correct root scope tag; `a` catches clients that use the
	// lowercase form for the root too.
	for _, tag := range []string{"A", "a"} {
		f := nostr.Filter{
			Kinds: []nostr.Kind{1, 1111},
			Tags:  nostr.TagMap{tag: []string{job.coord}},
			Limit: maxThreadEvents,
		}
		for ev := range e.sys.Pool.FetchMany(ctx, relays, f, nostr.SubscriptionOptions{Label: "torii-comments"}) {
			if seen[ev.ID] || !eventRefsCoord(ev.Event, job.coord) {
				continue // skip anything the relay returned that doesn't actually cite this coordinate
			}
			if len(seen) >= maxThreadEvents {
				capped = true
				break
			}
			seen[ev.ID] = true
			_, _ = e.pub.Store(ev.Event) // quiet: backfilled context, not a live feed item
			ids = append(ids, ev.ID.Hex())
		}
		if capped {
			break
		}
	}
	if capped {
		e.log.Printf("comments: %s has more than %d comments; keeping the newest", job.coord, maxThreadEvents)
	}
	e.allowThread(job.member, ids) // readable past isolation
	e.protectCoord(job.coord, ids) // kept as long as the content
}

// protectCoord replaces the protected-comment set for one coordinate, so a re-sweep
// reflects the current comments (deleted comments drop out) rather than only ever
// accumulating. The per-coordinate cap (maxThreadEvents) bounds any single article's
// spam, so one article can't exhaust protection for another member's content.
func (e *Engine) protectCoord(coord string, ids []string) {
	e.protMu.Lock()
	defer e.protMu.Unlock()
	if e.protComments == nil {
		e.protComments = map[string]map[string]bool{}
	}
	if _, exists := e.protComments[coord]; !exists && len(e.protComments) >= maxProtectedCoords {
		e.log.Printf("comments: at the %d-coordinate protection cap; %s not kept past pruning", maxProtectedCoords, coord)
		return
	}
	if len(ids) == 0 {
		delete(e.protComments, coord)
	} else {
		set := make(map[string]bool, len(ids))
		for _, h := range ids {
			set[h] = true
		}
		e.protComments[coord] = set
	}
	e.protDirty = true
}

// pruneMemberCoords drops protection for the member's coordinates that are no longer
// live (article deleted or replaced away), keyed by the pubkey embedded in the coord.
func (e *Engine) pruneMemberCoords(memberHex string, live map[string]bool) {
	e.protMu.Lock()
	defer e.protMu.Unlock()
	for coord := range e.protComments {
		if coordMember(coord) == memberHex && !live[coord] {
			delete(e.protComments, coord)
			e.protDirty = true
		}
	}
}

// eventRefsCoord reports whether ev actually cites coord via an A or a tag, so a
// relay can't slip unrelated events into the store and protection set.
func eventRefsCoord(ev nostr.Event, coord string) bool {
	for _, name := range []string{"A", "a"} {
		for t := range ev.Tags.FindAll(name) {
			if len(t) >= 2 && t[1] == coord {
				return true
			}
		}
	}
	return false
}

// coordMember returns the pubkey hex embedded in a kind:pubkey:d coordinate.
func coordMember(coord string) string {
	first := strings.IndexByte(coord, ':')
	if first < 0 {
		return ""
	}
	rest := coord[first+1:]
	if second := strings.IndexByte(rest, ':'); second >= 0 {
		return rest[:second]
	}
	return ""
}

// flushProtComments persists the protected-comment set if it changed. Called by the
// same debounced writer as threadCtx.
func (e *Engine) flushProtComments() {
	e.protMu.Lock()
	if !e.protDirty {
		e.protMu.Unlock()
		return
	}
	e.protDirty = false
	b, err := json.Marshal(e.protComments)
	e.protMu.Unlock()
	if err == nil {
		writeFileAtomic(e.protPath, b)
	}
}

func loadProtComments(path string) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	loadJSONFile(path, &m)
	return m
}
