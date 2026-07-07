package ingest

import (
	"context"
	"encoding/json"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip10"

	"torii/internal/config"
)

// Thread completeness. Reference hydration (resolver.go) pulls a reply's parent and
// root, but not the rest of the conversation, so a torii-only client viewing a
// thread you're in can miss sibling and deeper replies (the ones that didn't p-tag
// you, so they never reached your inbox). This backfills the full reply subtree for
// conversations a member participates in: any note they authored or that p-tags
// them. The fetched replies are recorded per-member in threadCtx so ScopeRead will
// serve them (they'd otherwise fail entitlement, being from accounts you don't
// follow) without widening isolation for anyone else. Bounded on every axis: which
// threads (only yours), how many replies (maxThreadEvents), how deep (maxThreadRounds).

const (
	maxThreadEvents       = 300   // replies backfilled per thread
	maxThreadRounds       = 3     // breadth-first expansions down the reply tree
	maxThreadRelays       = 8     // relays queried per thread
	maxThreadEChunk       = 50    // #e values per query (relays cap tag lists)
	maxThreadCtxPerMember = 50000 // per-member readable-id cap (bounds memory + file)
	threadWorkers         = 2
	threadQueue           = 256
	threadTimeout         = 25 * time.Second
	threadFlush           = 10 * time.Second // debounce interval for persisting threadCtx
)

// threadJob is a queued backfill of one conversation for one member. Either root
// (an event-anchored NIP-10 thread) or coord (an addressable coordinate whose
// NIP-22 comments we want, e.g. an article's comment tree) is set, not both.
type threadJob struct {
	member    nostr.PubKey
	root      nostr.ID
	coord     string   // addressable coordinate (kind:pubkey:d) for comment backfill
	ancestors []string // root + parent ids to also make readable (they may be from strangers)
}

// enqueueThread schedules a thread backfill for member, for the conversation evt
// belongs to. trustRoot says whether evt's own thread tags may be trusted: true
// only when the MEMBER authored evt (they control their tags, and can already read
// any event by id anyway). When false (member merely p-tagged by a stranger's
// event), the root is pinned to evt itself and no self-asserted ancestors are
// allowed, so an attacker can't aim the backfill at an unrelated thread or inject
// unfetched ids into the member's readable set. Deduped per member+root/session.
func (e *Engine) enqueueThread(member nostr.PubKey, evt nostr.Event, trustRoot bool) {
	if !e.conf().ThreadCompletionEnabled() {
		return
	}
	if evt.Kind != 1 && evt.Kind != 1111 {
		return
	}
	root := evt.ID
	var ancestors []string
	if trustRoot {
		if ep, ok := nip10.GetThreadRoot(evt.Tags).(nostr.EventPointer); ok {
			root = ep.ID
			ancestors = append(ancestors, ep.ID.Hex())
		}
		if ep, ok := nip10.GetImmediateParent(evt.Tags).(nostr.EventPointer); ok {
			ancestors = append(ancestors, ep.ID.Hex())
		}
	}
	if !e.markResolveSeen("thread:" + member.Hex() + ":" + root.Hex()) {
		return
	}
	select {
	case e.threadQ <- threadJob{member: member, root: root, ancestors: ancestors}:
	default: // queue full: drop, the thread just stays as complete as the inbox made it
	}
}

// enqueueThreadFrom enqueues a thread backfill for whichever configured members the
// event involves: its author (a member's own note, whose tags we trust) or any
// member it p-tags (a reply/mention addressed to them, whose claimed root we do
// NOT trust). Only those members get the thread as readable context, so a shared
// relay never leaks one member's conversation to another. members is prebuilt by
// the caller so this stays cheap on the hot inbox path.
func (e *Engine) enqueueThreadFrom(evt nostr.Event, members map[nostr.PubKey]bool) {
	if !e.conf().ThreadCompletionEnabled() {
		return
	}
	if evt.Kind != 1 && evt.Kind != 1111 {
		return
	}
	if members[evt.PubKey] {
		e.enqueueThread(evt.PubKey, evt, true) // member's own note: trust its thread root
	}
	for tag := range evt.Tags.FindAll("p") {
		if len(tag) < 2 {
			continue
		}
		if pk, err := nostr.PubKeyFromHex(tag[1]); err == nil && pk != evt.PubKey && members[pk] {
			e.enqueueThread(pk, evt, false) // only p-tagged: pin root to this event
		}
	}
}

// memberSetOf builds a lookup of configured member pubkeys, for cheap membership
// tests on the hot ingest path (built once per stream generation, not per event).
func memberSetOf(c *config.Config) map[nostr.PubKey]bool {
	ms := c.ResolvedMembers()
	out := make(map[nostr.PubKey]bool, len(ms))
	for _, m := range ms {
		out[m.Pubkey] = true
	}
	return out
}

func (e *Engine) startThreadFetcher(ctx context.Context) {
	for i := 0; i < threadWorkers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-e.threadQ:
					e.safeCall("fetchThread", func() { e.fetchThread(ctx, job) })
				}
			}
		}()
	}
	// Debounced writer: allowThread only marks the set dirty, so a burst of thread
	// backfills coalesces into one file rewrite instead of one per thread.
	go func() {
		t := time.NewTicker(threadFlush)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				e.flushThreadCtx() // persist whatever the last interval accrued
				e.flushProtComments()
				e.flushBlasts()
				return
			case <-t.C:
				e.flushThreadCtx()
				e.flushProtComments()
				e.flushBlasts()
			}
		}
	}()
}

// fetchThread breadth-first walks the reply tree from job.root, storing each reply
// and recording its id as readable thread context for job.member. Bounded by event
// count, depth, and relay count so a viral thread can't blow up the fetch.
func (e *Engine) fetchThread(ctx context.Context, job threadJob) {
	fctx, cancel := context.WithTimeout(ctx, threadTimeout)
	defer cancel()
	relays := e.threadRelays(fctx, job.member)
	if len(relays) == 0 {
		return
	}
	if job.coord != "" {
		e.fetchCoordComments(fctx, job, relays)
		return
	}

	known := map[nostr.ID]bool{job.root: true}
	frontier := []nostr.ID{job.root}
	allow := make([]string, 0, 64)
	allow = append(allow, job.ancestors...) // root + parent, which may be from non-follows

	for round := 0; round < maxThreadRounds && len(frontier) > 0 && len(known) < maxThreadEvents; round++ {
		var next []nostr.ID
		for _, chunk := range chunkIDs(frontier, maxThreadEChunk) {
			f := nostr.Filter{Kinds: []nostr.Kind{1, 1111}, Tags: nostr.TagMap{"e": chunk}}
			for ev := range e.sys.Pool.FetchMany(fctx, relays, f, nostr.SubscriptionOptions{Label: "torii-thread"}) {
				if known[ev.ID] {
					continue
				}
				known[ev.ID] = true
				_, _ = e.pub.Store(ev.Event) // quiet: thread context, not a new feed item
				allow = append(allow, ev.ID.Hex())
				next = append(next, ev.ID)
				if len(known) >= maxThreadEvents {
					break
				}
			}
			if len(known) >= maxThreadEvents {
				break
			}
		}
		frontier = next
	}
	e.allowThread(job.member, allow)
}

// threadRelays picks a bounded relay set to look for replies on: the member's own
// read relays (where conversations they're in tend to land), falling back to the
// global set. Self host is skipped.
func (e *Engine) threadRelays(ctx context.Context, member nostr.PubKey) []string {
	set := urlSet{skipHost: e.selfHost()}
	set.add(e.readRelays(ctx, member)...)
	if len(set.out) == 0 {
		set.add(e.fallbackRelays()...)
	}
	if len(set.out) > maxThreadRelays {
		return set.out[:maxThreadRelays]
	}
	return set.out
}

// chunkIDs splits event ids into hex-string batches of at most n, so a #e filter
// stays under relays' tag-list limits.
func chunkIDs(ids []nostr.ID, n int) [][]string {
	var out [][]string
	cur := make([]string, 0, n)
	for _, id := range ids {
		cur = append(cur, id.Hex())
		if len(cur) == n {
			out = append(out, cur)
			cur = make([]string, 0, n)
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// allowThread records event ids as readable thread context for a member, so
// ScopeRead serves them even though the member neither follows the author nor was
// p-tagged. Copy-on-write: a member's id set is replaced, never mutated in place,
// so ScopeRead can snapshot it lock-free. Capped per member; at the cap it stops
// adding (older threads then stay inbox-only) and logs once so the degrade isn't
// silent. Marks dirty for the debounced writer rather than saving inline.
func (e *Engine) allowThread(member nostr.PubKey, ids []string) {
	if len(ids) == 0 {
		return
	}
	mh := member.Hex()
	e.threadMu.Lock()
	if e.threadCtx == nil {
		e.threadCtx = map[string]map[string]bool{}
	}
	old := e.threadCtx[mh]
	capped := false
	var toAdd []string
	for _, id := range ids {
		if old[id] {
			continue
		}
		if len(old)+len(toAdd) >= maxThreadCtxPerMember {
			capped = true
			break
		}
		toAdd = append(toAdd, id)
	}
	if len(toAdd) > 0 {
		m := make(map[string]bool, len(old)+len(toAdd))
		for k := range old {
			m[k] = true
		}
		for _, id := range toAdd {
			m[id] = true
		}
		e.threadCtx[mh] = m
		e.threadDirty = true
	}
	e.threadMu.Unlock()
	if capped {
		e.log.Printf("thread: member %s at thread-context cap (%d); older threads stay inbox-only", mh[:8], maxThreadCtxPerMember)
	}
}

// threadSet snapshots a member's readable thread-context ids. The returned map is
// immutable (allowThread replaces, never mutates), so ScopeRead can read it without
// per-event locking, mirroring how the follow set is snapshotted once per query.
func (e *Engine) threadSet(memberHex string) map[string]bool {
	e.threadMu.RLock()
	defer e.threadMu.RUnlock()
	return e.threadCtx[memberHex]
}

// flushThreadCtx persists the thread-context sets if they changed since the last
// flush. Called on a ticker (and at shutdown) by the debounced writer.
func (e *Engine) flushThreadCtx() {
	e.threadMu.Lock()
	if !e.threadDirty {
		e.threadMu.Unlock()
		return
	}
	e.threadDirty = false
	b, err := json.Marshal(e.threadCtx)
	e.threadMu.Unlock()
	if err == nil {
		writeFileAtomic(e.threadPath, b)
	}
}

func loadThreadCtx(path string) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	loadJSONFile(path, &m)
	return m
}
