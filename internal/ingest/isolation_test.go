package ingest

import (
	"context"
	"iter"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/sdk"
	"github.com/FastFilter/xorfilter"
)

func TestEntitled(t *testing.T) {
	me, friend, stranger := nostr.Generate(), nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, me.Public())
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{
		me.Public(): {me.Public(): {}, friend.Public(): {}},
	}

	pTagKind := func(kind nostr.Kind, pk nostr.PubKey) nostr.Event {
		return nostr.Event{PubKey: stranger.Public(), Kind: kind,
			Tags: nostr.Tags{{"p", pk.Hex()}}}
	}
	myFollows := e.follows[me.Public()]
	cases := []struct {
		name string
		evt  nostr.Event
		want bool
	}{
		{"own post", nostr.Event{PubKey: me.Public(), Kind: 1}, true},
		{"followed author", nostr.Event{PubKey: friend.Public(), Kind: 1}, true},
		{"stranger", nostr.Event{PubKey: stranger.Public(), Kind: 1}, false},
		{"stranger reply tagging me (inbox)", pTagKind(1, me.Public()), true},
		{"stranger tagging someone else", pTagKind(1, friend.Public()), false},
		// A contact list (kind:3) p-tags everyone the author follows — it must NOT
		// leak just because it tags me (the follow-graph isolation fix).
		{"contact list tagging me is NOT inbox", pTagKind(3, me.Public()), false},
		{"mute list tagging me is NOT inbox", pTagKind(10000, me.Public()), false},
	}
	for _, c := range cases {
		if got := entitled(myFollows, me.Public(), &c.evt); got != c.want {
			t.Errorf("%s: entitled = %v, want %v", c.name, got, c.want)
		}
	}

	// A member with no resolved follow set still sees their own posts + inbox.
	if !entitled(nil, friend.Public(), &nostr.Event{PubKey: friend.Public(), Kind: 1}) {
		t.Error("unknown member should still see their own post")
	}
	if entitled(nil, friend.Public(), &nostr.Event{PubKey: me.Public(), Kind: 1}) {
		t.Error("unknown member must not see another member's post")
	}
}

func TestCountAllowed(t *testing.T) {
	me, friend, stranger := nostr.Generate(), nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, me.Public())
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{
		me.Public(): {me.Public(): {}, friend.Public(): {}},
	}
	hex := func(pk nostr.PubKey) []string { return []string{pk.Hex()} }

	cases := []struct {
		name   string
		filter nostr.Filter
		want   bool
	}{
		{"own authors", nostr.Filter{Authors: []nostr.PubKey{me.Public()}}, true},
		{"followed author", nostr.Filter{Authors: []nostr.PubKey{friend.Public()}}, true},
		{"other member authors", nostr.Filter{Authors: []nostr.PubKey{stranger.Public()}}, false},
		{"own inbox #p", nostr.Filter{Tags: nostr.TagMap{"p": hex(me.Public())}}, true},
		{"other member #p", nostr.Filter{Tags: nostr.TagMap{"p": hex(stranger.Public())}}, false},
		{"unscoped count", nostr.Filter{Kinds: []nostr.Kind{1}}, false},
		{"id existence probe", nostr.Filter{IDs: []nostr.ID{{0x01}}}, false},
	}
	for _, c := range cases {
		if got := e.CountAllowed(me.Public(), c.filter); got != c.want {
			t.Errorf("%s: CountAllowed = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestScopeReadFiltersAndPassesById(t *testing.T) {
	me, friend, stranger := nostr.Generate(), nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, me.Public())
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{
		me.Public(): {me.Public(): {}, friend.Public(): {}},
	}

	all := []nostr.Event{
		{PubKey: friend.Public(), Kind: 1},   // entitled (followed)
		{PubKey: stranger.Public(), Kind: 1}, // not entitled
		{PubKey: me.Public(), Kind: 1},       // entitled (own)
	}
	source := func(_ context.Context, _ nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			for _, ev := range all {
				if !yield(ev) {
					return
				}
			}
		}
	}

	// A normal query drops the stranger's event.
	var got []nostr.Event
	for ev := range e.ScopeRead(context.Background(), me.Public(), nostr.Filter{Kinds: []nostr.Kind{1}}, source) {
		got = append(got, ev)
	}
	if len(got) != 2 {
		t.Fatalf("scoped query returned %d events, want 2 (stranger filtered)", len(got))
	}
	for _, ev := range got {
		if ev.PubKey == stranger.Public() {
			t.Error("stranger's event leaked through scoping")
		}
	}

	// A by-id query passes through untouched (thread/quote hydration).
	var byID []nostr.Event
	f := nostr.Filter{IDs: []nostr.ID{{0x01}}}
	for ev := range e.ScopeRead(context.Background(), me.Public(), f, source) {
		byID = append(byID, ev)
	}
	if len(byID) != len(all) {
		t.Fatalf("by-id query returned %d, want %d (must bypass scoping)", len(byID), len(all))
	}
}

func TestScopeReadWoTFilter(t *testing.T) {
	me, friend, trusted := nostr.Generate(), nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, me.Public())
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{
		me.Public(): {me.Public(): {}, friend.Public(): {}},
	}
	// A web-of-trust filter containing only `trusted`.
	xf, err := xorfilter.Populate([]uint64{sdk.PubKeyToShid(trusted.Public())})
	if err != nil {
		t.Fatalf("populate: %v", err)
	}
	wf := sdk.WotXorFilter{Items: 1, Xor8: *xf}
	e.wot = map[nostr.PubKey]sdk.WotXorFilter{me.Public(): wf}
	// The XOR filter has false positives; pick a spammer that is a true negative so
	// the test is deterministic.
	var spammer nostr.SecretKey
	for {
		if spammer = nostr.Generate(); !wf.Contains(spammer.Public()) {
			break
		}
	}

	inbox := func(kind nostr.Kind, author nostr.SecretKey) nostr.Event {
		return nostr.Event{PubKey: author.Public(), Kind: kind, Tags: nostr.Tags{{"p", me.Public().Hex()}}}
	}
	all := []nostr.Event{
		inbox(1, trusted),    // in WoT: keep
		inbox(1, spammer),    // outside WoT: drop
		inbox(1, friend),     // a follow: keep (WoT check bypassed for follows)
		inbox(1059, spammer), // a DM is not an inbox kind: never WoT-filtered, keep
	}
	source := func(_ context.Context, _ nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			for _, ev := range all {
				if !yield(ev) {
					return
				}
			}
		}
	}

	var got []nostr.Event
	for ev := range e.ScopeRead(context.Background(), me.Public(), nostr.Filter{Kinds: []nostr.Kind{1, 1059}}, source) {
		got = append(got, ev)
	}
	if len(got) != 3 {
		t.Fatalf("WoT-scoped query returned %d events, want 3 (spammer's mention filtered)", len(got))
	}
	for _, ev := range got {
		if ev.PubKey == spammer.Public() && ev.Kind == 1 {
			t.Error("spammer's non-WoT inbox mention leaked through the WoT filter")
		}
	}
}

// A stranger's DIRECT reply to the member's own note passes the WoT filter (the
// carve-out), while a mention/reaction from the same stranger stays filtered, and a
// blocked stranger's reply stays hidden.
func TestInboxReplyToOwnNoteCarveOut(t *testing.T) {
	me := nostr.Generate()
	e := engineWithMember(t, me.Public())
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{me.Public(): {me.Public(): {}}}

	// Empty-but-non-zero WoT: nobody is trusted, so every non-follow inbox author is
	// filtered unless the carve-out (or an override) lets them through.
	xf, err := xorfilter.Populate([]uint64{sdk.PubKeyToShid(me.Public())})
	if err != nil {
		t.Fatalf("populate: %v", err)
	}
	wf := sdk.WotXorFilter{Items: 1, Xor8: *xf}
	e.wot = map[nostr.PubKey]sdk.WotXorFilter{me.Public(): wf}
	var stranger nostr.SecretKey
	for {
		if stranger = nostr.Generate(); !wf.Contains(stranger.Public()) {
			break
		}
	}

	// The member owns note `myNote`; the stranger replies to it, mentions the member
	// separately, and reacts to the note.
	myNote := nostr.ID{0xab, 0xcd}
	e.ownNotes = map[nostr.PubKey]map[nostr.ID]struct{}{me.Public(): {myNote: {}}}
	reply := nostr.Event{PubKey: stranger.Public(), Kind: 1,
		Tags: nostr.Tags{{"e", myNote.Hex()}, {"p", me.Public().Hex()}}}
	mention := nostr.Event{PubKey: stranger.Public(), Kind: 1, Tags: nostr.Tags{{"p", me.Public().Hex()}}}
	reaction := nostr.Event{PubKey: stranger.Public(), Kind: 7,
		Tags: nostr.Tags{{"e", myNote.Hex()}, {"p", me.Public().Hex()}}}

	fs := e.follows[me.Public()]
	if e.inboxSuppressed(me.Public(), &reply, fs, wf, nil) {
		t.Error("a stranger's direct reply to the member's own note was filtered (carve-out failed)")
	}
	if !e.inboxSuppressed(me.Public(), &mention, fs, wf, nil) {
		t.Error("a stranger's bare mention passed the WoT filter (should stay filtered)")
	}
	if !e.inboxSuppressed(me.Public(), &reaction, fs, wf, nil) {
		t.Error("a stranger's reaction to the note passed the filter (only replies get the carve-out)")
	}

	// An explicit block wins over the carve-out.
	blocked := &trustSet{allow: map[nostr.PubKey]struct{}{}, block: map[nostr.PubKey]struct{}{stranger.Public(): {}}}
	if !e.inboxSuppressed(me.Public(), &reply, fs, wf, blocked) {
		t.Error("a blocked stranger's reply passed the filter (block must win over the reply carve-out)")
	}
}

func TestInboxHiddenOverrides(t *testing.T) {
	me, follow, trusted, allowed, blocked := nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate()
	fs := map[nostr.PubKey]struct{}{follow.Public(): {}}
	// WoT contains `trusted` and `blocked` (to prove block wins even for a member).
	xf, err := xorfilter.Populate([]uint64{sdk.PubKeyToShid(trusted.Public()), sdk.PubKeyToShid(blocked.Public())})
	if err != nil {
		t.Fatalf("populate: %v", err)
	}
	wf := sdk.WotXorFilter{Items: 2, Xor8: *xf}
	ts := &trustSet{
		allow: map[nostr.PubKey]struct{}{allowed.Public(): {}},
		block: map[nostr.PubKey]struct{}{blocked.Public(): {}},
	}
	var spammer nostr.SecretKey
	for {
		if spammer = nostr.Generate(); !wf.Contains(spammer.Public()) {
			break
		}
	}

	cases := []struct {
		name   string
		author nostr.PubKey
		hidden bool
	}{
		{"self", me.Public(), false},
		{"follow", follow.Public(), false},
		{"in WoT", trusted.Public(), false},
		{"allow rescues a non-WoT account", allowed.Public(), false},
		{"block hides even a WoT member", blocked.Public(), true},
		{"non-WoT with no override", spammer.Public(), true},
	}
	for _, c := range cases {
		if got := inboxHidden(me.Public(), c.author, fs, wf, ts); got != c.hidden {
			t.Errorf("%s: inboxHidden = %v, want %v", c.name, got, c.hidden)
		}
	}
}

func TestCountScopedWoT(t *testing.T) {
	me, friend, trusted := nostr.Generate(), nostr.Generate(), nostr.Generate()
	dir := t.TempDir()
	db := &lmdb.LMDBBackend{Path: dir, MapSize: 1 << 30}
	if err := db.Init(); err != nil {
		t.Fatalf("lmdb init: %v", err)
	}
	defer db.Close()

	e := engineWithMember(t, me.Public())
	e.store = db
	e.follows = map[nostr.PubKey]map[nostr.PubKey]struct{}{
		me.Public(): {me.Public(): {}, friend.Public(): {}},
	}
	xf, err := xorfilter.Populate([]uint64{sdk.PubKeyToShid(trusted.Public())})
	if err != nil {
		t.Fatalf("populate: %v", err)
	}
	wf := sdk.WotXorFilter{Items: 1, Xor8: *xf}
	e.wot = map[nostr.PubKey]sdk.WotXorFilter{me.Public(): wf}
	var spammer nostr.SecretKey
	for {
		if spammer = nostr.Generate(); !wf.Contains(spammer.Public()) {
			break
		}
	}

	mk := func(author nostr.SecretKey, content string) nostr.Event {
		ev := nostr.Event{Kind: 1, CreatedAt: 1700000000, Content: content, Tags: nostr.Tags{{"p", me.Public().Hex()}}}
		if err := ev.Sign(author); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return ev
	}
	for _, ev := range []nostr.Event{mk(trusted, "t"), mk(friend, "f"), mk(spammer, "s")} {
		if err := db.SaveEvent(ev); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	// trusted (in WoT) + friend (a follow) count; the spammer does not.
	inbox := nostr.Filter{Tags: nostr.TagMap{"p": []string{me.Public().Hex()}}, Kinds: inboxKinds}
	if got := e.countScoped(me.Public(), inbox); got != 2 {
		t.Fatalf("countScoped = %d, want 2 (spammer excluded, matches the filtered view)", got)
	}
	// WoTCount intercepts a self inbox count and returns the same.
	if c, ok := e.WoTCount(me.Public(), inbox); !ok || c != 2 {
		t.Fatalf("WoTCount = (%d, %v), want (2, true)", c, ok)
	}
	// A non-inbox filter falls through to the raw store count.
	if _, ok := e.WoTCount(me.Public(), nostr.Filter{Authors: []nostr.PubKey{me.Public()}}); ok {
		t.Error("WoTCount intercepted a non-inbox filter; should fall through")
	}
}

// noteOwn keeps the reply-to-you carve-out current incrementally: a member's
// freshly stored note is immediately recognized by repliesToOwnNote, a
// non-member's is not.
func TestNoteOwnIncremental(t *testing.T) {
	me, stranger := nostr.Generate(), nostr.Generate()
	e := engineWithMember(t, me.Public())

	mine := nostr.Event{ID: nostr.ID{0x11}, PubKey: me.Public(), Kind: 1}
	theirs := nostr.Event{ID: nostr.ID{0x22}, PubKey: stranger.Public(), Kind: 1}
	reaction := nostr.Event{ID: nostr.ID{0x33}, PubKey: me.Public(), Kind: 7}
	e.noteOwn(&mine)
	e.noteOwn(&theirs)   // non-member: ignored
	e.noteOwn(&reaction) // not a replyable kind: ignored

	reply := func(to nostr.ID) *nostr.Event {
		return &nostr.Event{PubKey: stranger.Public(), Kind: 1,
			Tags: nostr.Tags{{"e", to.Hex()}, {"p", me.Public().Hex()}}}
	}
	if !e.repliesToOwnNote(me.Public(), reply(mine.ID)) {
		t.Error("reply to a freshly noteOwn'd member note not recognized (incremental carve-out broken)")
	}
	if e.repliesToOwnNote(me.Public(), reply(theirs.ID)) {
		t.Error("a non-member's note leaked into the member's ownNotes set")
	}
	if e.repliesToOwnNote(me.Public(), reply(reaction.ID)) {
		t.Error("a non-replyable kind leaked into ownNotes")
	}
}

// allRelaysDead only fires when every relay in the set has PROVEN dead weight;
// unknown relays, mixed sets, and empty sets must all report false (fail open:
// normal routing already covers those).
func TestAllRelaysDead(t *testing.T) {
	e := engineWithMember(t, nostr.Generate().Public())
	e.rep = LoadReputation("") // in-memory, empty

	dead1, dead2, unknown := "wss://dead1.example", "wss://dead2.example", "wss://fresh.example"
	for i := 0; i < 6; i++ { // past repNMin samples of zero delivery
		e.rep.Sample(dead1, 0)
		e.rep.Sample(dead2, 0)
	}

	if !e.allRelaysDead([]string{dead1, dead2}) {
		t.Error("two proven-dead relays should report allRelaysDead")
	}
	if e.allRelaysDead([]string{dead1, unknown}) {
		t.Error("an unsampled relay must not count as dead (fail open)")
	}
	if e.allRelaysDead(nil) {
		t.Error("an empty set is not dead — nothing is known")
	}
}
